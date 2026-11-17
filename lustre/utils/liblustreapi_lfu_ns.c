// SPDX-License-Identifier: LGPL-2.1+

/*
 * Copyright (c) 2026, The Lustre Collective.
 */

/*
 * A namespace walk as a source of an LFU Object Stream, for
 * llapi_scan_open(): LFU_SOURCE_NAMESPACE.
 *
 * llapi_scan_namespace() pushes its records into a callback and cannot be
 * paused, so it runs in a thread of its own.  Its callback waits for a
 * read to be in progress and writes each record straight into that read's
 * buffer; when the buffer is full it hands the read back and waits, with
 * the record still in hand, for the next one.  The walk's own threads, if
 * lfsp_thread_count asks for them, take turns at the buffer.
 *
 * A walk has no position to resume from: the cursor is the count of objects
 * the stream has accounted for, and a read must start where the last one
 * stopped.  Any other cursor is -ESTALE, an empty one too once the walk has
 * started, so a consumer that loses its place closes the stream and opens
 * it again to read the walk from its start.  For the same reason a
 * namespace stream has only one shard.
 *
 * A walk goes on past a directory it cannot read and returns the error at
 * its end, as llapi_scan_namespace() does.  The read that ends it sends
 * what it placed, without eof, and the next read returns the error.
 *
 * A record carries the object's path below the start point in LfuEa.path,
 * and its layout, directory stripe, HSM state and lazy size as the EAs the
 * MDT stores, rebuilt from what the walk gathered, so that a consumer
 * decodes them as it does a device stream's: those the consumer selected.
 * A walk reads no trusted.link and no LMA, and the MDT index has no field
 * in the stream.  Not every scalar is known for every object, so a walk
 * needs LFU_FEATURE_PARTIAL_RECORDS, for li_valid to say which are.
 *
 * Author: Artem Blagodarenko <ablagodarenko@thelustrecollective.com>
 */

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <asm/byteorder.h>
#include <linux/lustre/lustre_fid.h>
#include <linux/lustre/lustre_idl.h>
#include <linux/lustre/lustre_user.h>

#include <lustre/lustreapi.h>

#include "lstddef.h"
#include "lustreapi_internal.h"
#include "lustreapi_lfu.h"

#define LFU_NS_CURSOR_MAGIC	0x6e55464cU	/* "LFUn" */
#define LFU_NS_CURSOR_VERSION	1

struct lfu_ns_cursor {
	__u32	nc_magic;
	__u8	nc_version;
	__u8	nc_source;		/* LFU_SOURCE_NAMESPACE */
	__u16	nc_padding;
	__u64	nc_token;		/* which stream wrote it */
	__u64	nc_seq;			/* objects accounted for */
};

static_assert(sizeof(struct lfu_ns_cursor) <= LLAPI_SCAN_CURSOR_MAX,
	      "a namespace cursor fits the room a reply keeps for it");

/* the most bytes a rebuilt EA takes, a striped directory's being largest */
#define LFU_NS_LMV_MAX	(sizeof(struct lmv_mds_md_v1) +			\
			 LMV_MAX_STRIPE_COUNT * sizeof(struct lu_fid))

struct lfu_ns {
	pthread_mutex_t		 ln_lock;
	pthread_cond_t		 ln_cond;
	pthread_t		 ln_thread;
	bool			 ln_started;
	char			*ln_root;
	size_t			 ln_root_len;
	struct llapi_scan_param	 ln_sp;
	struct llapi_scan	*ln_lfu;
	llapi_scan_cb_t		 ln_filter;	/* the scan's lfsp_filter */
	void			*ln_data;	/* and its data */
	__u32			 ln_eas;	/* LFU_EA_BIT()s to send */
	__u64			 ln_token;
	__u64			 ln_seq;
	/* the read in progress, or NULL while none is */
	struct lfu_fill		*ln_fill;
	int			 ln_fill_rc;	/* why the read ended */
	bool			 ln_cancel;	/* atomic: read unlocked */
	bool			 ln_done;	/* the walk returned */
	int			 ln_walk_rc;
	bool			 ln_rc_due;	/* the next read returns it */
	/* the EAs rebuilt for the record being placed */
	struct lmv_mds_md_v1	*ln_lmv;
	struct hsm_attrs	 ln_hsm;
	struct lustre_som_attrs	 ln_som;
	struct llapi_scan_stats	 ln_stats;	/* the walk's */
};

static void lfu_ns_cursor_put(const struct lfu_ns *ln, __u64 seq,
			      struct lfu_ns_cursor *c)
{
	memset(c, 0, sizeof(*c));
	c->nc_magic = __cpu_to_le32(LFU_NS_CURSOR_MAGIC);
	c->nc_version = LFU_NS_CURSOR_VERSION;
	c->nc_source = LFU_SOURCE_NAMESPACE;
	c->nc_token = __cpu_to_le64(ln->ln_token);
	c->nc_seq = __cpu_to_le64(seq);
}

static int lfu_ns_cursor_check(const struct lfu_ns *ln, const void *buf,
			       __u32 len)
{
	struct lfu_ns_cursor c;

	if (len == 0)
		return ln->ln_seq == 0 ? 0 : -ESTALE;
	if (len != sizeof(c))
		return -ESTALE;
	memcpy(&c, buf, sizeof(c));
	if (__le32_to_cpu(c.nc_magic) != LFU_NS_CURSOR_MAGIC ||
	    c.nc_version != LFU_NS_CURSOR_VERSION ||
	    c.nc_source != LFU_SOURCE_NAMESPACE ||
	    __le64_to_cpu(c.nc_token) != ln->ln_token ||
	    __le64_to_cpu(c.nc_seq) != ln->ln_seq)
		return -ESTALE;
	return 0;
}

/*
 * trusted.lmv from what LL_IOC_LMV_GETSTRIPE answered: the header in disk
 * order, and the shard FIDs the walk has, in as many slots as the count
 * says.  A foreign LMV is already its stored form.  Return its length, or
 * 0 when there is nothing to send.
 */
static __u32 lfu_ns_lmv(struct lfu_ns *ln, const struct llapi_scan_rec *rec)
{
	const struct lmv_user_md *lum = rec->lfsr_lmv;
	struct lmv_mds_md_v1 *md = ln->ln_lmv;
	__u32 count;
	__u32 have;
	__u32 i;

	if (lum == NULL || !(rec->lfsr_valid & LLAPI_SCAN_LMV))
		return 0;
	if (rec->lfsr_valid & LLAPI_SCAN_LMV_FOREIGN) {
		const struct lmv_foreign_md *lfm =
			(const void *)rec->lfsr_lmv;
		struct lmv_foreign_md *out = (void *)md;
		__u32 len = rec->lfsr_lmvsize;

		if (len < offsetof(struct lmv_foreign_md, lfm_value) ||
		    len > LFU_NS_LMV_MAX)
			return 0;
		memcpy(out, lfm, len);
		out->lfm_magic = __cpu_to_le32(lfm->lfm_magic);
		out->lfm_length = __cpu_to_le32(lfm->lfm_length);
		out->lfm_type = __cpu_to_le32(lfm->lfm_type);
		out->lfm_flags = __cpu_to_le32(lfm->lfm_flags);
		return len;
	}
	if (lum->lum_magic != LMV_MAGIC_V1 || lum->lum_stripe_count <= 0)
		return 0;

	count = lum->lum_stripe_count;
	if (count > LMV_MAX_STRIPE_COUNT)
		return 0;
	have = 0;
	if (rec->lfsr_lmvsize > sizeof(*lum))
		have = (rec->lfsr_lmvsize - sizeof(*lum)) /
		       sizeof(struct lmv_user_mds_data);
	if (have > count)
		have = count;

	memset(md, 0, sizeof(*md) + count * sizeof(struct lu_fid));
	md->lmv_magic = __cpu_to_le32(LMV_MAGIC_V1);
	md->lmv_stripe_count = __cpu_to_le32(count);
	md->lmv_master_mdt_index = __cpu_to_le32(lum->lum_stripe_offset);
	md->lmv_hash_type = __cpu_to_le32(lum->lum_hash_type);
	memcpy(md->lmv_pool_name, lum->lum_pool_name,
	       sizeof(md->lmv_pool_name));
	for (i = 0; i < have; i++)
		fid_cpu_to_le(&md->lmv_stripe_fids[i],
			      &lum->lum_objects[i].lum_fid);
	return sizeof(*md) + count * sizeof(struct lu_fid);
}

/* the path below the start point: "" for the start point itself */
static void lfu_ns_path(const struct lfu_ns *ln,
			const struct llapi_scan_rec *rec,
			struct llapi_scan_inode *li)
{
	const char *path = rec->lfsr_path;

	if (path == NULL || strncmp(path, ln->ln_root, ln->ln_root_len) != 0)
		return;
	path += ln->ln_root_len;
	while (*path == '/')
		path++;
	li->li_ea[LFU_EA_PATH].ld_buf = path;
	li->li_ea[LFU_EA_PATH].ld_len = strlen(path);
}

/*
 * The record as an LfuInode.  The layout a walk reads is the lov_user_md
 * llapi_layout_get_by_xattr() takes, in host order: on a little-endian
 * client the stored layout, but for what llite fills in (a composite
 * layout's lcm_padding2, a DoM component's lmm_stripe_offset).  A
 * big-endian client would have to convert it, which
 * layout_swab_lov_user_md() does not do in that direction, so it sends no
 * layout rather than one in the wrong order.
 */
static bool lfu_ns_inode(struct lfu_ns *ln, const struct llapi_scan_rec *rec,
			 struct llapi_scan_inode *li)
{
	const lstatx_t *stx = &rec->lfsr_stx;
	__u32 len;

	if (!(rec->lfsr_valid & LLAPI_SCAN_FID)) {
		memset(li, 0, sizeof(*li));
		return false;
	}
	lfu_rec_scalars(rec, li);

	/*
	 * la_rdev, which a device stream sends, is the client's
	 * old_encode_dev() form, (major << 8) | minor.  The V1 ioctl splits
	 * it with major() and minor(), which give those two back; the V2 one
	 * with the kernel's MAJOR() and MINOR(), which leave it all in the
	 * minor, as its major is never above 0xfff.  So a major of 0 is
	 * already the whole value.
	 */
	if (S_ISCHR(stx->stx_mode) || S_ISBLK(stx->stx_mode))
		li->li_rdev = stx->stx_rdev_major != 0 ?
			      (stx->stx_rdev_major << 8) |
			      (stx->stx_rdev_minor & 0xff) :
			      stx->stx_rdev_minor;
	if (stx->stx_mask & STATX_TYPE)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_RDEV);

	if (ln->ln_eas & LFU_EA_BIT(LFU_EA_PATH))
		lfu_ns_path(ln, rec, li);

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	/*
	 * scan_rec_mdt() keeps any layout the ioctl returned, asked or not.
	 * It is sent as it is, and @rec outlives the record being placed.
	 */
	if ((ln->ln_eas & LFU_EA_BIT(LFU_EA_LOV)) && rec->lfsr_lmm != NULL &&
	    (rec->lfsr_valid & LLAPI_SCAN_LAYOUT) &&
	    rec->lfsr_lmmsize <= XATTR_SIZE_MAX) {
		li->li_ea[LFU_EA_LOV].ld_buf = rec->lfsr_lmm;
		li->li_ea[LFU_EA_LOV].ld_len = rec->lfsr_lmmsize;
	}
#endif

	len = (ln->ln_eas & LFU_EA_BIT(LFU_EA_LMV)) ? lfu_ns_lmv(ln, rec) : 0;
	if (len != 0) {
		li->li_ea[LFU_EA_LMV].ld_buf = ln->ln_lmv;
		li->li_ea[LFU_EA_LMV].ld_len = len;
	}

	if ((ln->ln_eas & LFU_EA_BIT(LFU_EA_HSM)) &&
	    (rec->lfsr_valid & LLAPI_SCAN_HSM)) {
		memset(&ln->ln_hsm, 0, sizeof(ln->ln_hsm));
		ln->ln_hsm.hsm_flags = __cpu_to_le32(rec->lfsr_hsm_states);
		ln->ln_hsm.hsm_arch_id =
			__cpu_to_le64(rec->lfsr_hsm_archive_id);
		li->li_ea[LFU_EA_HSM].ld_buf = &ln->ln_hsm;
		li->li_ea[LFU_EA_HSM].ld_len = sizeof(ln->ln_hsm);
	}

	/* a lazy size is the MDT's SOM, and says so as the MDT stores it */
	if ((ln->ln_eas & LFU_EA_BIT(LFU_EA_SOM)) &&
	    (rec->lfsr_valid & (LLAPI_SCAN_LAZY_SIZE |
				LLAPI_SCAN_LAZY_BLOCKS))) {
		memset(&ln->ln_som, 0, sizeof(ln->ln_som));
		ln->ln_som.lsa_valid = __cpu_to_le16(SOM_FL_LAZY);
		ln->ln_som.lsa_size = __cpu_to_le64(stx->stx_size);
		ln->ln_som.lsa_blocks = __cpu_to_le64(stx->stx_blocks);
		li->li_ea[LFU_EA_SOM].ld_buf = &ln->ln_som;
		li->li_ea[LFU_EA_SOM].ld_len = sizeof(ln->ln_som);
	}
	return true;
}

/*
 * The walk passes its own data to the filter: give the scan's back, or to
 * llapi_scan_open()'s filter the object with its path.  Called on the
 * walk's threads, which is the caller's to allow for.
 */
static int lfu_ns_filter(const struct llapi_scan_rec *rec, void *data)
{
	struct lfu_ns *ln = data;
	struct llapi_scan *lfu = ln->ln_lfu;
	struct llapi_scan_inode li;

	/*
	 * An object the filter drops never reaches lfu_ns_cb(), so a walk
	 * that drops every object left would not see a close otherwise.
	 */
	if (__atomic_load_n(&ln->ln_cancel, __ATOMIC_ACQUIRE))
		return -ECANCELED;
	if (lfu->lf_filter == NULL)
		return ln->ln_filter(rec, ln->ln_data);
	lfu_rec_scalars(rec, &li);
	lfu_ns_path(ln, rec, &li);
	return lfu->lf_filter(&li, lfu->lf_data);
}

/* Wait for a read to fill.  Called with ln_lock held; false: cancelled. */
static bool lfu_ns_wait_read(struct lfu_ns *ln)
{
	while (ln->ln_fill == NULL &&
	       !__atomic_load_n(&ln->ln_cancel, __ATOMIC_ACQUIRE))
		pthread_cond_wait(&ln->ln_cond, &ln->ln_lock);
	return !__atomic_load_n(&ln->ln_cancel, __ATOMIC_ACQUIRE);
}

/* End the read in progress and wake its reader. */
static void lfu_ns_end_read(struct lfu_ns *ln, int rc)
{
	ln->ln_fill_rc = rc;
	ln->ln_fill = NULL;
	pthread_cond_broadcast(&ln->ln_cond);
}

static int lfu_ns_cb(const struct llapi_scan_rec *rec, void *data)
{
	struct lfu_ns *ln = data;
	struct lfu_ns_cursor cur;
	struct llapi_scan_inode li;
	bool send;
	int rc;

	pthread_mutex_lock(&ln->ln_lock);
	for (;;) {
		if (!lfu_ns_wait_read(ln)) {
			pthread_mutex_unlock(&ln->ln_lock);
			return -ECANCELED;
		}

		ln->ln_fill->lff_scanned++;
		/* the stream names objects by FID: one without is counted */
		send = lfu_ns_inode(ln, rec, &li);
		if (!send) {
			ln->ln_fill->lff_errors++;
			break;
		}

		lfu_ns_cursor_put(ln, ln->ln_seq, &cur);
		rc = lfu_fill_inode(ln->ln_fill, &li, &cur, sizeof(cur));
		if (rc >= 0)
			break;
		/* the read is full: the next one starts with this object */
		lfu_ns_end_read(ln, rc);
	}
	ln->ln_seq++;
	pthread_mutex_unlock(&ln->ln_lock);
	return 0;
}

/*
 * The walk calls back for none of the objects its filter dropped or it
 * could not read.  Count them in the last chunks, as a device stream counts
 * them in theirs, so that the totals agree with one.  A chunk counts at
 * most UINT32_MAX.  Called with ln_lock held.
 */
static void lfu_ns_count_rest(struct lfu_ns *ln)
{
	__u64 scanned = ln->ln_stats.ss_filtered + ln->ln_stats.ss_skipped;
	__u64 errors = ln->ln_stats.ss_skipped;
	struct lfu_ns_cursor cur;

	while (scanned != 0 && lfu_ns_wait_read(ln)) {
		struct lfu_fill *f = ln->ln_fill;
		__u32 n;
		__u32 e;

		if (!lfu_fill_open(f)) {
			lfu_ns_end_read(ln, 0);
			continue;
		}
		n = min_t(__u64, scanned, UINT32_MAX - f->lff_scanned);
		e = min_t(__u64, errors, n);
		f->lff_scanned += n;
		f->lff_errors += e;
		scanned -= n;
		errors -= e;
		if (scanned == 0) {
			f->lff_sum->lss_filtered = ln->ln_stats.ss_filtered;
		} else {
			lfu_ns_cursor_put(ln, ln->ln_seq, &cur);
			lfu_fill_close(f, &cur, sizeof(cur));
		}
	}
}

static void *lfu_ns_walk(void *arg)
{
	struct lfu_ns *ln = arg;
	int rc;

	rc = llapi_scan_namespace(ln->ln_root, &ln->ln_sp, lfu_ns_cb, ln);

	pthread_mutex_lock(&ln->ln_lock);
	lfu_ns_count_rest(ln);
	ln->ln_done = true;
	ln->ln_walk_rc = rc;
	ln->ln_rc_due = rc < 0;
	if (ln->ln_fill != NULL)
		lfu_ns_end_read(ln, 0);
	pthread_cond_broadcast(&ln->ln_cond);
	pthread_mutex_unlock(&ln->ln_lock);
	return NULL;
}

static int lfu_ns_read(struct llapi_scan *lfu, const void *cursor,
		       __u32 cursor_len, void *buf, __u32 max_slots,
		       struct llapi_scan_reply *reply)
{
	struct lfu_ns *ln = lfu->lf_priv;
	struct lfu_ns_cursor cur;
	struct lfu_fill fill;
	int rc;

	pthread_mutex_lock(&ln->ln_lock);
	rc = lfu_ns_cursor_check(ln, cursor, cursor_len);
	if (rc != 0)
		goto out;
	/* the walk ended on an error, after the last read sent its objects */
	if (ln->ln_done && ln->ln_walk_rc < 0 && !ln->ln_rc_due) {
		rc = ln->ln_walk_rc;
		goto out;
	}

	if (!ln->ln_started) {
		rc = pthread_create(&ln->ln_thread, NULL, lfu_ns_walk, ln);
		if (rc != 0) {
			rc = -rc;
			goto out;
		}
		ln->ln_started = true;
	}

	lfu_fill_init(&fill, lfu, buf, max_slots);
	if (!ln->ln_done) {
		lfu_fill_open(&fill);
		ln->ln_fill = &fill;
		ln->ln_fill_rc = 0;
		pthread_cond_broadcast(&ln->ln_cond);
		while (ln->ln_fill != NULL)
			pthread_cond_wait(&ln->ln_cond, &ln->ln_lock);
	}

	if (ln->ln_fill_rc == -EOVERFLOW) {
		reply->lsr_need_slots = fill.lff_need_slots;
		rc = -EOVERFLOW;
		goto out;
	}

	lfu_ns_cursor_put(ln, ln->ln_seq, &cur);
	lfu_fill_close(&fill, &cur, sizeof(cur));
	reply->lsr_slots = fill.lff_next_slot;
	/* what the walk sent before its error goes, and the error after it */
	reply->lsr_eof = ln->ln_done && ln->ln_walk_rc >= 0;
	if (ln->ln_done)
		ln->ln_rc_due = false;
	reply->lsr_cursor_len = sizeof(cur);
	memcpy(reply->lsr_cursor, &cur, sizeof(cur));
out:
	pthread_mutex_unlock(&ln->ln_lock);
	return rc;
}

static void lfu_ns_free(struct lfu_ns *ln)
{
	pthread_mutex_destroy(&ln->ln_lock);
	pthread_cond_destroy(&ln->ln_cond);
	free(ln->ln_lmv);
	free(ln->ln_root);
	free(ln);
}

static void lfu_ns_close(struct llapi_scan *lfu)
{
	struct llapi_scan_param *sp = lfu->lf_scan;
	struct lfu_ns *ln = lfu->lf_priv;

	pthread_mutex_lock(&ln->ln_lock);
	__atomic_store_n(&ln->ln_cancel, true, __ATOMIC_RELEASE);
	pthread_cond_broadcast(&ln->ln_cond);
	pthread_mutex_unlock(&ln->ln_lock);
	if (ln->ln_started)
		pthread_join(ln->ln_thread, NULL);

	lfu->lf_sum.lss_filtered = ln->ln_stats.ss_filtered;
	if (sp->lfsp_stats != NULL) {
		__u32 size = sp->lfsp_stats->ss_size;

		if (size > sizeof(ln->ln_stats))
			size = sizeof(ln->ln_stats);
		size = scan_stats_whole(size);
		ln->ln_stats.ss_size = size;
		memcpy(sp->lfsp_stats, &ln->ln_stats, size);
	}
	lfu_ns_free(ln);
}

static const struct lfu_stream_ops lfu_ns_ops = {
	.lso_read	= lfu_ns_read,
	.lso_close	= lfu_ns_close,
};

/**
 * scan_namespace_lfu_open() - open a directory as an LFU Object Stream source
 * @path:	the start point of the walk
 * @lfu:	the stream; its lf_info and lf_scan are set
 * @lp:		the caller's parameters, already checked
 *
 * Return: 0, or a negative errno: -EINVAL for a shard of more than one, or
 * a flag a namespace scan does not have; -ENOTDIR or what stat(2) returns
 * for @path; -EXDEV for a @path in another filesystem than lfsp_fsname.
 */
int scan_namespace_lfu_open(const char *path, struct llapi_scan *lfu,
			    const struct llapi_scan_open_param *lp)
{
	struct llapi_scan_param *sp = lfu->lf_scan;
	struct timespec ts;
	struct lfu_ns *ln;
	struct stat st;
	__u64 want;
	size_t len;

	if (lp->lsop_shard_count > 1)
		return -EINVAL;
	if (sp->lfsp_flags & ~LLAPI_SCAN_F_KNOWN_NS)
		return -EINVAL;
	/* not every scalar is known for every object of a walk */
	if (!(lfu->lf_info.lsi_features &
	      LFU_FEATURE_BIT(LFU_FEATURE_PARTIAL_RECORDS)))
		return -EINVAL;
	if (stat(path, &st) != 0)
		return -errno;
	if (!S_ISDIR(st.st_mode))
		return -ENOTDIR;
	if (sp->lfsp_fsname != NULL) {
		char fsname[LUSTRE_MAXFSNAME + 1];
		int rc;

		rc = llapi_search_fsname(path, fsname);
		if (rc != 0)
			return rc;
		if (strcmp(fsname, sp->lfsp_fsname) != 0) {
			llapi_error(LLAPI_MSG_ERROR | LLAPI_MSG_NO_ERRNO,
				    -EXDEV,
				    "%s is in '%s', not in '%s': FIDs from one filesystem resolve on another and would print its paths",
				    path, fsname, sp->lfsp_fsname);
			return -EXDEV;
		}
	}

	ln = calloc(1, sizeof(*ln));
	if (ln == NULL)
		return -ENOMEM;
	pthread_mutex_init(&ln->ln_lock, NULL);
	pthread_cond_init(&ln->ln_cond, NULL);
	ln->ln_root = strdup(path);
	ln->ln_lmv = malloc(LFU_NS_LMV_MAX);
	if (ln->ln_root == NULL || ln->ln_lmv == NULL) {
		lfu_ns_free(ln);
		return -ENOMEM;
	}
	/* as llapi_scan_namespace() trims the start point */
	len = strlen(ln->ln_root);
	while (len > 1 && ln->ln_root[len - 1] == '/')
		ln->ln_root[--len] = '\0';
	ln->ln_root_len = len;

	/*
	 * The walk's own parameters: its stats are copied to the caller's at
	 * close, as a device stream's are, and not written from its thread.
	 */
	ln->ln_lfu = lfu;
	ln->ln_sp = *sp;
	ln->ln_sp.lfsp_got = NULL;
	ln->ln_stats.ss_size = sizeof(ln->ln_stats);
	ln->ln_sp.lfsp_stats = &ln->ln_stats;
	if (sp->lfsp_filter != NULL) {
		ln->ln_filter = sp->lfsp_filter;
		ln->ln_data = lfu->lf_scan_data;
		ln->ln_sp.lfsp_filter = lfu_ns_filter;
	}
	/* the stream names objects by FID, so it is always asked for */
	want = scan_want_widen(sp->lfsp_want != 0 ? sp->lfsp_want :
						    LLAPI_SCAN_WANT_DEFAULT);
	want |= LLAPI_SCAN_FID;
	ln->ln_sp.lfsp_want = want;
	ln->ln_eas = LFU_EA_BIT(LFU_EA_PATH) & lfu->lf_eas;
	if (want & LLAPI_SCAN_LAYOUT)
		ln->ln_eas |= LFU_EA_BIT(LFU_EA_LOV) & lfu->lf_eas;
	if (want & (LLAPI_SCAN_LMV | LLAPI_SCAN_LMV_FOREIGN))
		ln->ln_eas |= LFU_EA_BIT(LFU_EA_LMV) & lfu->lf_eas;
	if (want & LLAPI_SCAN_HSM)
		ln->ln_eas |= LFU_EA_BIT(LFU_EA_HSM) & lfu->lf_eas;
	if (want & (LLAPI_SCAN_LAZY_SIZE | LLAPI_SCAN_LAZY_BLOCKS))
		ln->ln_eas |= LFU_EA_BIT(LFU_EA_SOM) & lfu->lf_eas;
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
	ln->ln_eas &= ~LFU_EA_BIT(LFU_EA_LOV);
#endif
	/* a token tells this stream's cursors from another's */
	clock_gettime(CLOCK_REALTIME, &ts);
	ln->ln_token = ((__u64)ts.tv_sec << 30) ^ (__u64)ts.tv_nsec ^
		       ((__u64)getpid() << 40) ^ (__u64)(uintptr_t)ln;

	lfu->lf_info.lsi_kind = LFU_KIND_MDT_INODES;
	lfu->lf_info.lsi_source = LFU_SOURCE_NAMESPACE;
	lfu->lf_want = want & LLAPI_SCAN_WANT_KNOWN_NS &
		       ~(__u64)(LLAPI_SCAN_MDT_INDEX | STATX_INO);
	lfu->lf_info.lsi_attrs = lfu_want_attrs(lfu->lf_want);
	lfu->lf_info.lsi_eas = ln->ln_eas;
	snprintf(lfu->lf_info.lsi_target, sizeof(lfu->lf_info.lsi_target),
		 "%s", ln->ln_root);
	lfu->lf_ops = &lfu_ns_ops;
	lfu->lf_priv = ln;
	return 0;
}

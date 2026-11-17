// SPDX-License-Identifier: LGPL-2.1+

/*
 * Copyright (c) 2026, The Lustre Collective.
 */

/*
 * llapi_scan_open(), llapi_scan_read() and llapi_scan_close(): a scan read as
 * an LFU Object Stream, many objects per read, into the caller's buffer.
 *
 * This is one hop of lfu.capnp's "Operation" as a function call: open
 * stands for LfuOpen and its reply, read for LfuRead, close for LfuClose.
 * The chunks are written straight into the buffer the caller passes to
 * read, so the only copy is the scanner's own, of each object into its
 * record, which lfu.capnp lists as what still copies.  A source -- a
 * device or a namespace -- does the reading; this file checks what the
 * caller passed, keeps the totals, and lays the source's records out in
 * slots, starting a new chunk when one is full.
 *
 * Author: Artem Blagodarenko <ablagodarenko@thelustrecollective.com>
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>

#include <lustre/lustreapi.h>

#include "lstddef.h"
#include "lustreapi_internal.h"
#include "lustreapi_lfu.h"

/* the features a local source can grant; the rest it never sends */
#define LFU_FEATURES_LOCAL						\
	(LFU_FEATURE_BIT(LFU_FEATURE_JUMBO_CHUNKS) |			\
	 LFU_FEATURE_BIT(LFU_FEATURE_PARTIAL_RECORDS) |		\
	 LFU_FEATURE_BIT(LFU_FEATURE_SKIPPED))

static __u64 lfu_now_usec(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

void lfu_fill_init(struct lfu_fill *f, struct llapi_scan *lfu, void *buf,
		   __u32 max_slots)
{
	memset(f, 0, sizeof(*f));
	f->lff_buf = buf;
	f->lff_chunk_size = lfu->lf_info.lsi_chunk_size;
	f->lff_max_slots = max_slots;
	f->lff_jumbo = lfu->lf_info.lsi_features &
		       LFU_FEATURE_BIT(LFU_FEATURE_JUMBO_CHUNKS);
	f->lff_skipped = lfu->lf_info.lsi_features &
			 LFU_FEATURE_BIT(LFU_FEATURE_SKIPPED);
	f->lff_sum = &lfu->lf_sum;
}

/* Open a chunk of one slot.  False when the read has no slot left. */
bool lfu_fill_open(struct lfu_fill *f)
{
	if (f->lff_open_slots != 0)
		return true;
	if (f->lff_next_slot >= f->lff_max_slots)
		return false;

	lfu_build_begin(&f->lff_b, f->lff_buf +
			(size_t)f->lff_next_slot * f->lff_chunk_size,
			f->lff_chunk_size);
	f->lff_open_slots = 1;
	f->lff_next_slot++;
	f->lff_scanned = 0;
	f->lff_errors = 0;
	return true;
}

/* Close the open chunk, with the cursor of the position just after it. */
void lfu_fill_close(struct lfu_fill *f, const void *cursor, __u32 len)
{
	if (f->lff_open_slots == 0)
		return;

	lfu_build_finish(&f->lff_b, f->lff_scanned, f->lff_errors, cursor,
			 len);
	f->lff_sum->lss_slots += f->lff_open_slots;
	f->lff_sum->lss_scanned += f->lff_scanned;
	f->lff_sum->lss_errors += f->lff_errors;
	f->lff_open_slots = 0;
}

static bool lfu_fill_is_empty(const struct lfu_fill *f)
{
	return f->lff_b.lb_count == 0 && f->lff_b.lb_nskip == 0;
}

/* an object no chunk can carry: name it, if the consumer reads names */
static int lfu_fill_skip(struct lfu_fill *f, const struct llapi_scan_inode *li)
{
	f->lff_errors++;
	if (f->lff_skipped)
		(void)lfu_build_skipped(&f->lff_b, &li->li_fid, -EOVERFLOW);
	return 1;
}

/**
 * lfu_fill_inode() - lay one record out in the read's slots
 * @f:		the read
 * @li:		the record, already counted in f->lff_scanned
 * @cursor:	the position of this object, for a chunk that ends before it
 * @cursor_len:	its length
 *
 * Return:
 * * %0		- placed
 * * %1		- not sent: too large for a slot, and the consumer reads no
 *		  jumbo chunks.  Counted in the chunk's errors.
 * * %-ENOSPC	- the read is full.  Its last chunk ends before this
 *		  object, which a source reads again at the next read.
 * * %-EOVERFLOW - the object needs f->lff_need_slots slots in a read of
 *		  fewer, and nothing has been placed in this one.
 */
int lfu_fill_inode(struct lfu_fill *f, const struct llapi_scan_inode *li,
		   const void *cursor, __u32 cursor_len)
{
	size_t need;
	__u32 slots;
	__u32 first;

	if (!lfu_fill_open(f))
		return -ENOSPC;
	if (lfu_build_inode(&f->lff_b, li) == 0)
		goto placed;

	/* full: this object starts the next chunk */
	if (!lfu_fill_is_empty(f)) {
		f->lff_scanned--;
		lfu_fill_close(f, cursor, cursor_len);
		if (!lfu_fill_open(f))
			return -ENOSPC;
		f->lff_scanned = 1;
		if (lfu_build_inode(&f->lff_b, li) == 0)
			goto placed;
	}

	/* larger than a slot */
	if (!f->lff_jumbo)
		return lfu_fill_skip(f, li);

	need = lfu_build_inode_bytes(li);
	slots = (need + f->lff_chunk_size - 1) / f->lff_chunk_size;
	first = f->lff_next_slot - 1;
	if (first + slots > f->lff_max_slots) {
		/* the open chunk holds no record, and is given back */
		if (first == 0 && f->lff_scanned == 1) {
			f->lff_need_slots = slots;
			f->lff_open_slots = 0;
			f->lff_next_slot = 0;
			return -EOVERFLOW;
		}
		f->lff_scanned--;
		if (f->lff_scanned == 0 && f->lff_errors == 0) {
			f->lff_open_slots = 0;
			f->lff_next_slot--;
		} else {
			lfu_fill_close(f, cursor, cursor_len);
		}
		return -ENOSPC;
	}

	/* a jumbo chunk: the open one, grown to span the slots it needs */
	lfu_build_begin(&f->lff_b, f->lff_buf + (size_t)first *
			f->lff_chunk_size,
			(size_t)slots * f->lff_chunk_size);
	f->lff_open_slots = slots;
	f->lff_next_slot = first + slots;
	if (lfu_build_inode(&f->lff_b, li) != 0)
		return lfu_fill_skip(f, li);	/* cannot happen */

placed:
	f->lff_sum->lss_emitted++;
	return 0;
}

/* LFU_ATTR_* as the LLAPI_SCAN_* fields a scan fills them from */
static const struct {
	enum lfu_attr	attr;
	__u64		want;
} lfu_attr_want[] = {
	{ LFU_ATTR_SIZE,	LLAPI_SCAN_SIZE },
	{ LFU_ATTR_BLOCKS,	LLAPI_SCAN_BLOCKS },
	{ LFU_ATTR_ATIME,	LLAPI_SCAN_ATIME },
	{ LFU_ATTR_MTIME,	LLAPI_SCAN_MTIME },
	{ LFU_ATTR_CTIME,	LLAPI_SCAN_CTIME },
	{ LFU_ATTR_BTIME,	LLAPI_SCAN_BTIME },
	{ LFU_ATTR_MODE,	LLAPI_SCAN_MODE | LLAPI_SCAN_TYPE },
	{ LFU_ATTR_UID,		LLAPI_SCAN_UID },
	{ LFU_ATTR_GID,		LLAPI_SCAN_GID },
	{ LFU_ATTR_PROJID,	LLAPI_SCAN_PROJID },
	{ LFU_ATTR_NLINK,	LLAPI_SCAN_NLINK },
	{ LFU_ATTR_FLAGS,	LLAPI_SCAN_ATTRS },
	{ LFU_ATTR_RDEV,	LLAPI_SCAN_TYPE },
	{ LFU_ATTR_INO,		LLAPI_SCAN_INO },
};

/* and the EAs, as the fields that read them */
static const struct {
	enum lfu_ea	ea;
	__u64		want;
} lfu_ea_want[] = {
	{ LFU_EA_FID,	LLAPI_SCAN_OWNER },
	{ LFU_EA_LINK,	LLAPI_SCAN_LINKEA },
	{ LFU_EA_LOV,	LLAPI_SCAN_LAYOUT },
	{ LFU_EA_LMV,	LLAPI_SCAN_LMV | LLAPI_SCAN_LMV_FOREIGN },
	{ LFU_EA_HSM,	LLAPI_SCAN_HSM },
	{ LFU_EA_SOM,	LLAPI_SCAN_LAZY_SIZE | LLAPI_SCAN_LAZY_BLOCKS },
	{ LFU_EA_LMA,	LLAPI_SCAN_LMA },
	{ LFU_EA_ENC,	LLAPI_SCAN_NAMES_ENC },
};

/*
 * The demand mask a selection comes to.  Nothing selected is the source's
 * default, 0; otherwise the FID and the type, which every stream needs,
 * and what the selection names.
 */
static __u64 lfu_select_want(__u32 attrs, __u32 eas)
{
	__u64 want = LLAPI_SCAN_FID | LLAPI_SCAN_TYPE;
	unsigned int i;

	if (attrs == 0 && eas == 0)
		return 0;
	for (i = 0; i < ARRAY_SIZE(lfu_attr_want); i++)
		if (attrs & LFU_ATTR_BIT(lfu_attr_want[i].attr))
			want |= lfu_attr_want[i].want;
	for (i = 0; i < ARRAY_SIZE(lfu_ea_want); i++)
		if (eas & LFU_EA_BIT(lfu_ea_want[i].ea))
			want |= lfu_ea_want[i].want;
	return want;
}

/* The scalars a demand mask fills, as LFU_ATTR_BIT()s. */
__u32 lfu_want_attrs(__u64 want)
{
	__u32 attrs = 0;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(lfu_attr_want); i++)
		if ((want & lfu_attr_want[i].want) == lfu_attr_want[i].want)
			attrs |= LFU_ATTR_BIT(lfu_attr_want[i].attr);
	return attrs;
}

/**
 * lfu_rec_scalars() - a record's scalars as an LfuInode
 * @rec:	from a scan, at any stage
 * @li:		filled in: the FID if @rec has one, and the scalars, with
 *		li_valid saying which, whatever the stream's features
 */
void lfu_rec_scalars(const struct llapi_scan_rec *rec,
		     struct llapi_scan_inode *li)
{
	const lstatx_t *stx = &rec->lfsr_stx;
	__u32 mask = stx->stx_mask;

	memset(li, 0, sizeof(*li));
	if (rec->lfsr_valid & LLAPI_SCAN_FID)
		li->li_fid = rec->lfsr_fid;
	li->li_size = stx->stx_size;
	li->li_blocks = stx->stx_blocks;
	li->li_atime = stx->stx_atime.tv_sec;
	li->li_mtime = stx->stx_mtime.tv_sec;
	li->li_ctime = stx->stx_ctime.tv_sec;
	li->li_btime = stx->stx_btime.tv_sec;
	li->li_atime_nsec = stx->stx_atime.tv_nsec;
	li->li_mtime_nsec = stx->stx_mtime.tv_nsec;
	li->li_ctime_nsec = stx->stx_ctime.tv_nsec;
	li->li_btime_nsec = stx->stx_btime.tv_nsec;
	if (rec->lfsr_valid & LLAPI_SCAN_INO)
		li->li_ino = rec->lfsr_ino;
	li->li_mode = stx->stx_mode;
	li->li_uid = stx->stx_uid;
	li->li_gid = stx->stx_gid;
	li->li_nlink = stx->stx_nlink;
	if (rec->lfsr_valid & LLAPI_SCAN_PROJID)
		li->li_projid = rec->lfsr_projid;
	if (rec->lfsr_valid & LLAPI_SCAN_ATTRS) {
		__u64 attrs = stx->stx_attributes & stx->stx_attributes_mask;

		li->li_flags = attrs & (STATX_ATTR_IMMUTABLE |
					STATX_ATTR_APPEND);
		if (attrs & STATX_ATTR_ENCRYPTED)
			li->li_flags |= LUSTRE_ENCRYPT_FL;
	}

	if (mask & STATX_SIZE)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_SIZE);
	if (mask & STATX_BLOCKS)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_BLOCKS);
	if (mask & STATX_ATIME)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_ATIME);
	if (mask & STATX_MTIME)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_MTIME);
	if (mask & STATX_CTIME)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_CTIME);
	if (mask & STATX_BTIME)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_BTIME);
	if (mask & (STATX_MODE | STATX_TYPE))
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_MODE);
	if (mask & STATX_UID)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_UID);
	if (mask & STATX_GID)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_GID);
	if (mask & STATX_NLINK)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_NLINK);
	if (rec->lfsr_valid & LLAPI_SCAN_PROJID)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_PROJID);
	if (rec->lfsr_valid & LLAPI_SCAN_ATTRS)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_FLAGS);
	if (rec->lfsr_valid & LLAPI_SCAN_INO)
		li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_INO);
}

/* llapi_scan_open()'s filter, given the record a source's scan filters */
static int lfu_filter_rec(const struct llapi_scan_rec *rec, void *data)
{
	struct llapi_scan *lfu = data;
	struct llapi_scan_inode li;

	lfu_rec_scalars(rec, &li);
	return lfu->lf_filter(&li, lfu->lf_data);
}

/*
 * Copy a structure the library fills to one the caller sized: as much as
 * both know of, and zeroes past what the library knows.  @dst starts with
 * its size, which must reach at least @min.
 */
static int lfu_copyout(void *dst, const void *src, __u32 len, __u32 min)
{
	__u32 size = *(__u32 *)dst;

	if (size < min || size > LLAPI_SCAN_PARAM_MAX_SIZE)
		return -EINVAL;
	memcpy(dst, src, size < len ? size : len);
	if (size > len)
		memset((char *)dst + len, 0, size - len);
	*(__u32 *)dst = size;
	return 0;
}

static int lfu_open_common(const char *target,
			   struct llapi_scan_open_param *lpl,
			   struct llapi_scan *lfu, struct llapi_scan **lfup)
{
	__u32 cs;
	int rc;

	cs = lpl->lsop_chunk_size != 0 ? lpl->lsop_chunk_size :
					LFU_CHUNK_SIZE_DEFAULT;
	if (cs < LFU_CHUNK_SIZE_MIN || cs > LFU_CHUNK_SIZE_MAX ||
	    (cs & (cs - 1)) != 0)
		return -EINVAL;
	if (lpl->lsop_shard_count > 1 &&
	    lpl->lsop_shard_index >= lpl->lsop_shard_count)
		return -EINVAL;
	if (lpl->lsop_shard_count <= 1 && lpl->lsop_shard_index != 0)
		return -EINVAL;

	lfu->lf_info.lsi_size = sizeof(lfu->lf_info);
	lfu->lf_info.lsi_chunk_size = cs;
	lfu->lf_info.lsi_features = lpl->lsop_features & LFU_FEATURES_LOCAL;
	lfu->lf_sum.lss_size = sizeof(lfu->lf_sum);
	lfu->lf_start_usec = lfu_now_usec();

	/* a directory is walked, anything else read as a target */
	if (lpl->lsop_source == LFU_SOURCE_ANY) {
		struct stat st;

		lpl->lsop_source = stat(target, &st) == 0 &&
				  S_ISDIR(st.st_mode) ? LFU_SOURCE_NAMESPACE :
							LFU_SOURCE_DEVICE;
	}

	switch (lpl->lsop_source) {
	case LFU_SOURCE_NAMESPACE:
		lfu->lf_info.lsi_source = LFU_SOURCE_NAMESPACE;
		rc = scan_namespace_lfu_open(target, lfu, lpl);
		break;
	case LFU_SOURCE_DEVICE:
		lfu->lf_info.lsi_source = LFU_SOURCE_DEVICE;
		rc = scan_device_lfu_open(target, lfu, lpl);
		break;
	default:
		rc = -ENOENT;
		break;
	}
	if (rc != 0)
		return rc;

	if (lfu->lf_scan->lfsp_got != NULL)
		*lfu->lf_scan->lfsp_got = lfu->lf_want;
	*lfup = lfu;
	return 0;
}

/**
 * llapi_scan_open() - open a scan as an LFU Object Stream
 * @target:	a device for LFU_SOURCE_DEVICE, a directory for
 *		LFU_SOURCE_NAMESPACE, or either for LFU_SOURCE_ANY
 * @lp:		what to scan and how to send it
 * @lfup:	the stream, for llapi_scan_read() and llapi_scan_close()
 *
 * Return: 0, or a negative errno: -EINVAL for a parameter this library
 * cannot honour, -ENOENT for a source it does not have, -EXDEV for a
 * target of another filesystem than lsop_fsname, or what the source's own
 * open returns.
 */
int llapi_scan_open(const char *target, const struct llapi_scan_open_param *lp,
		    struct llapi_scan **lfup)
{
	struct llapi_scan_open_param lpl = { 0 };
	struct llapi_scan_param *sp;
	struct llapi_scan *lfu;
	int rc;

	if (target == NULL || lp == NULL || lfup == NULL)
		return -EINVAL;
	*lfup = NULL;

	/* a longer struct is taken if what this library does not know is 0 */
	if (lp->lsop_size < sizeof(lpl) ||
	    lp->lsop_size > LLAPI_SCAN_PARAM_MAX_SIZE)
		return -EINVAL;
	if (lp->lsop_size > sizeof(lpl)) {
		const unsigned char *tail = (const unsigned char *)lp +
					    sizeof(lpl);
		__u32 i;

		for (i = 0; i < lp->lsop_size - sizeof(lpl); i++)
			if (tail[i] != 0)
				return -EINVAL;
	}
	memcpy(&lpl, lp, sizeof(lpl));
	lpl.lsop_size = sizeof(lpl);
	if (lpl.lsop_padding != 0 ||
	    (lpl.lsop_flags & ~LLAPI_SCAN_OPEN_F_INTERNAL))
		return -EINVAL;

	lfu = calloc(1, sizeof(*lfu));
	sp = calloc(1, sizeof(*sp));
	if (lfu == NULL || sp == NULL) {
		rc = -ENOMEM;
		goto out_free;
	}

	/* the scan the selection comes to */
	sp->lfsp_size = sizeof(*sp);
	sp->lfsp_want = lfu_select_want(lpl.lsop_attrs, lpl.lsop_eas);
	if (lpl.lsop_flags & LLAPI_SCAN_OPEN_F_INTERNAL)
		sp->lfsp_flags |= LLAPI_SCAN_F_INTERNAL;
	sp->lfsp_thread_count = lpl.lsop_thread_count > 255 ? 255 :
				lpl.lsop_thread_count;
	sp->lfsp_fsname = lpl.lsop_fsname;
	if (lpl.lsop_filter != NULL) {
		sp->lfsp_filter = lfu_filter_rec;
		lfu->lf_scan_data = lfu;
		lfu->lf_filter = lpl.lsop_filter;
		lfu->lf_data = lpl.lsop_data;
	}
	lfu->lf_scan = sp;
	lfu->lf_eas = lpl.lsop_attrs == 0 && lpl.lsop_eas == 0 ? ~0U :
							       lpl.lsop_eas;

	rc = lfu_open_common(target, &lpl, lfu, lfup);
	if (rc == 0)
		return 0;
out_free:
	free(sp);
	free(lfu);
	return rc;
}

/**
 * lfu_open_scan() - open a stream over a scan the library set up
 * @target:	as for llapi_scan_open()
 * @lp:		the stream's source, features, slot size and shard
 * @sp:		the scan, as llapi_scan_device() takes it; its lfsp_got is
 *		set at open and its lfsp_stats filled at close
 * @sp_data:	given to @sp's lfsp_filter
 * @lfup:	the stream
 *
 * Return: as llapi_scan_open().
 */
int lfu_open_scan(const char *target, const struct llapi_scan_open_param *lp,
		  const struct llapi_scan_param *sp, void *sp_data,
		  struct llapi_scan **lfup)
{
	struct llapi_scan_open_param lpl = { 0 };
	struct llapi_scan *lfu;
	int rc;

	if (target == NULL || lp == NULL || sp == NULL || lfup == NULL)
		return -EINVAL;
	*lfup = NULL;
	memcpy(&lpl, lp, sizeof(lpl));

	lfu = calloc(1, sizeof(*lfu));
	if (lfu == NULL)
		return -ENOMEM;
	lfu->lf_scan = calloc(1, sizeof(*lfu->lf_scan));
	if (lfu->lf_scan == NULL) {
		rc = -ENOMEM;
		goto out_free;
	}
	/* the source checks the flags it knows */
	rc = scan_param_copyin(lfu->lf_scan, sp, ~0ULL);
	if (rc != 0)
		goto out_free;
	if (lfu->lf_scan->lfsp_stats != NULL &&
	    lfu->lf_scan->lfsp_stats->ss_size < LLAPI_SCAN_STATS_MIN_SIZE) {
		rc = -EINVAL;
		goto out_free;
	}
	lfu->lf_scan_data = sp_data;
	lfu->lf_eas = ~0U;

	rc = lfu_open_common(target, &lpl, lfu, lfup);
	if (rc == 0)
		return 0;
out_free:
	free(lfu->lf_scan);
	free(lfu);
	return rc;
}

/**
 * llapi_scan_info() - what an open stream is
 * @lfu:	the stream
 * @info:	filled in: its kind, source, slot size, features in effect
 *		and what its records carry.  lsi_size is the caller's.
 *
 * Return: 0, or -EINVAL.
 */
int llapi_scan_info(const struct llapi_scan *lfu, struct llapi_scan_info *info)
{
	if (lfu == NULL || info == NULL)
		return -EINVAL;
	return lfu_copyout(info, &lfu->lf_info, sizeof(lfu->lf_info),
			   LLAPI_SCAN_INFO_MIN_SIZE);
}

/**
 * llapi_scan_read() - read the next chunks of a stream
 * @lfu:	the stream
 * @cursor:	where to start: a cursor from an earlier reply or chunk, or
 *		NULL for the start of the shard
 * @cursor_len:	its length
 * @buf:	@max_slots slots of the stream's chunk size, 8-byte aligned
 * @max_slots:	at least 1
 * @reply:	filled in; lsr_size is the caller's
 *
 * Fills @buf with whole chunks, as many as fit, and says in @reply how
 * many slots are valid and where to read on from.  A read that reaches
 * the end of the shard sets lsr_eof and the totals.  A read that fails
 * sends nothing and leaves @cursor in @reply, so the idiom of passing
 * the reply's cursor back retries from the same place.
 *
 * Return: 0; -EOVERFLOW when the next object needs reply->lsr_need_slots
 * slots, more than @max_slots, and nothing was sent; -ESTALE for a cursor
 * this stream cannot resume from; or a negative errno that ended the scan.
 */
int llapi_scan_read(struct llapi_scan *lfu, const void *cursor,
		    __u32 cursor_len, void *buf, __u32 max_slots,
		    struct llapi_scan_reply *reply)
{
	unsigned char cur[LLAPI_SCAN_CURSOR_MAX];
	struct llapi_scan_reply r = { 0 };
	struct llapi_scan_summary sum;
	int rc;

	if (lfu == NULL || buf == NULL || reply == NULL || max_slots == 0 ||
	    ((unsigned long)buf & 7) != 0 ||
	    cursor_len > LLAPI_SCAN_CURSOR_MAX ||
	    (cursor == NULL && cursor_len != 0) ||
	    reply->lsr_size < LLAPI_SCAN_REPLY_MIN_SIZE ||
	    reply->lsr_size > LLAPI_SCAN_PARAM_MAX_SIZE)
		return -EINVAL;

	/* the cursor may be the one in @reply, from the read before */
	if (cursor_len != 0)
		memcpy(cur, cursor, cursor_len);
	r.lsr_size = sizeof(r);
	/* a failed read sends nothing, so it counts nothing either */
	sum = lfu->lf_sum;
	rc = lfu->lf_ops->lso_read(lfu, cur, cursor_len, buf, max_slots, &r);
	if (rc != 0) {
		lfu->lf_sum = sum;
		r.lsr_slots = 0;
		r.lsr_eof = 0;
		r.lsr_cursor_len = cursor_len;
		memcpy(r.lsr_cursor, cur, cursor_len);
	} else if (r.lsr_eof) {
		lfu->lf_sum.lss_elapsed_usec = lfu_now_usec() -
					       lfu->lf_start_usec;
		r.lsr_summary = lfu->lf_sum;
	}
	lfu_copyout(reply, &r, sizeof(r), LLAPI_SCAN_REPLY_MIN_SIZE);
	/* the summary is the reply's tail, so it is as long as that is */
	if (r.lsr_eof && reply->lsr_size < sizeof(r))
		reply->lsr_summary.lss_size = reply->lsr_size -
					      offsetof(struct llapi_scan_reply,
						       lsr_summary);
	return rc;
}

/**
 * llapi_scan_close() - close a stream
 * @lfu:	the stream
 * @sum:	its totals, or NULL; lss_size is the caller's
 *
 * Return: 0, or -EINVAL for a @sum too small, the stream being closed
 * all the same.
 */
int llapi_scan_close(struct llapi_scan *lfu, struct llapi_scan_summary *sum)
{
	struct llapi_scan_summary s;
	int rc = 0;

	if (lfu == NULL)
		return -EINVAL;

	lfu->lf_ops->lso_close(lfu);
	if (sum != NULL) {
		s = lfu->lf_sum;
		s.lss_elapsed_usec = lfu_now_usec() - lfu->lf_start_usec;
		rc = lfu_copyout(sum, &s, sizeof(s),
				 LLAPI_SCAN_SUMMARY_MIN_SIZE);
	}
	free(lfu->lf_scan);
	free(lfu);
	return rc;
}

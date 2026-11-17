// SPDX-License-Identifier: LGPL-2.1+

/*
 * Copyright (c) 2026, The Lustre Collective.
 */

/*
 * llapi_scan_device(): llapi_scan_namespace()'s records, read off a
 * target instead of walked from a client.  A backend reads the objects
 * (lustreapi_scan_backend.h) and everything Lustre knows about them is
 * here, which is what keeps libext2fs out of this library.
 *
 * Author: Hiroshi Nishida <hnishida@thelustrecollective.com>
 */

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <asm/byteorder.h>
#include <linux/lustre/lustre_fid.h>
#include <linux/lustre/lustre_idl.h>
#include <linux/lustre/lustre_user.h>

#include <lustre/lustreapi.h>

#include "lstddef.h"
#include "lustreapi_internal.h"
#include "lustreapi_lfu.h"
#include "lustreapi_scan_backend.h"

#ifdef PLUGIN_DIR
#include <dlfcn.h>
#endif

/* One scan.  Shared by every worker; only sd_cursor, sd_end, sd_stop_rc and
 * sd_error are written after the workers start, and those are atomic.
 */
struct scan_dev {
	const struct llapi_scan_backend	*sd_be;
	void				*sd_tgt;
	struct llapi_scan_tgt		 sd_tgt_info;
	llapi_scan_cb_t			 sd_cb;
	llapi_scan_cb_t			 sd_filter;
	void				*sd_data;
	__u64				 sd_want;
	__u64				 sd_flags;
	enum llapi_scan_class		 sd_visible;
	__u32				 sd_want_xattr;
	__u64				 sd_cursor;	/* next chunk out */
	__u64				 sd_end;	/* one past the last */
	int				 sd_stop_rc;	/* consumer's value */
	int				 sd_error;	/* backend's, first */
};

/*
 * Room for one converted directory stripe: the header and a zeroed entry for
 * every stripe a directory can have, so lum_stripe_count never claims more
 * entries than the buffer holds.  The shard FIDs are not filled.  It is
 * XATTR_SIZE_MAX, so any foreign LMV an MDT can store fits whole.
 */
#define SCAN_LMV_BUF	XATTR_SIZE_MAX
static_assert(sizeof(struct lmv_user_md) +
	      LMV_MAX_STRIPE_COUNT * sizeof(struct lmv_user_mds_data) <=
	      SCAN_LMV_BUF, "SCAN_LMV_BUF holds every stripe");

/* One worker: its own backend context, its own counters, its own name
 * buffer, so that nothing but the merge at the end is shared.
 */
struct scan_worker {
	struct scan_dev		*sw_dev;
	void			*sw_bectx;
	struct llapi_scan_stats	 sw_stats;
	char			 sw_name[NAME_MAX + 1];
	/*
	 * The record's LMV is an lmv_user_md, or an lmv_foreign_md for a
	 * foreign directory, and the target holds the on-disk form:
	 * scan_lmv_to_user() converts into here.  A union rather than a
	 * bare char[], which would carry neither structure's alignment and
	 * leave the cast at the call site assuming one.
	 */
	union {
		struct lmv_user_md	 sl_user;
		struct lmv_foreign_md	 sl_foreign;
		char			 sl_buf[SCAN_LMV_BUF];
	}			 sw_lmv;
	pthread_t		 sw_thread;
};

/*
 * The xattrs a demand mask implies.  trusted.lma and trusted.link are always
 * read: an object without an LMA has no FID and no class, and on an MDT one
 * with a namespace FID but no link is the target's own and not a file's --
 * see scan_classify().  A size needs two, trusted.lov to say whether the
 * object's own size is the file's and trusted.som to answer when it is not.
 */
static __u32 scan_want_xattr(__u64 want)
{
	__u32 xa = LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_LMA) |
		   LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_LINK);

	if (want & LLAPI_SCAN_LAYOUT)
		xa |= LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_LOV);
	if (want & (LLAPI_SCAN_LMV | LLAPI_SCAN_LMV_SHARD))
		xa |= LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_LMV);
	/*
	 * trusted.lmv with it: a striped directory's own size is not the
	 * directory's, and scan_size() has no other way to tell one.
	 */
	if (want & (LLAPI_SCAN_SIZE | LLAPI_SCAN_BLOCKS |
		    LLAPI_SCAN_LAZY_SIZE | LLAPI_SCAN_LAZY_BLOCKS))
		xa |= LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_LOV) |
		      LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_SOM) |
		      LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_LMV);
	if (want & LLAPI_SCAN_HSM)
		xa |= LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_HSM);
	if (want & LLAPI_SCAN_OWNER)
		xa |= LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_PFID);
	if (want & LLAPI_SCAN_NAMES_ENC)
		xa |= LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_ENC);

	return xa;
}

static const void *scan_xattr(const struct llapi_scan_obj *obj,
			      enum llapi_scan_xattr x, size_t *len)
{
	if (!(obj->so_xa_valid & LLAPI_SCAN_XA_BIT(x)))
		return NULL;
	*len = obj->so_xattr[x].sv_len;
	return obj->so_xattr[x].sv_buf;
}

/* Whether the object has a trusted.link, as every name in the namespace does */
static bool scan_has_link(const struct llapi_scan_obj *obj)
{
	size_t len;

	return scan_xattr(obj, LLAPI_SCAN_XA_LINK, &len) != NULL;
}

/*
 * The LMA as it is on disk is little-endian, which is what osd_get_lma()
 * undoes on the way in.  Never trust the length: this is a structure read
 * out of a device buffer that may have been written while we read it.
 */
static bool scan_decode_lma(const struct llapi_scan_obj *obj,
			    struct lustre_mdt_attrs *lma)
{
	const struct lustre_mdt_attrs *disk;
	size_t len = 0;

	disk = scan_xattr(obj, LLAPI_SCAN_XA_LMA, &len);
	if (disk == NULL || len < sizeof(*lma))
		return false;

	lma->lma_compat = __le32_to_cpu(disk->lma_compat);
	lma->lma_incompat = __le32_to_cpu(disk->lma_incompat);
	lma->lma_self_fid.f_seq = __le64_to_cpu(disk->lma_self_fid.f_seq);
	lma->lma_self_fid.f_oid = __le32_to_cpu(disk->lma_self_fid.f_oid);
	lma->lma_self_fid.f_ver = __le32_to_cpu(disk->lma_self_fid.f_ver);

	return true;
}

/*
 * What an object is, following osd_scrub_get_fid() and, for the visible
 * answer, fid_is_namespace_visible().  A FID is never invented for an object
 * without an LMA: reconstructing one is LFSCK's job.
 *
 * fid_is_namespace_visible() goes by the FID alone, which is not enough on
 * an MDT: the target's own files outside ROOT -- CONFIGS/mountdata with an
 * IGIF, the update logs with a normal FID -- pass it.  What they lack is a
 * name in the namespace, so an MDT object with such a FID and no trusted.link
 * is the target's own.  So is a user file whose trusted.link was lost: it is
 * reachable, but nothing here says so.
 */
static enum llapi_scan_class scan_classify(const struct lustre_mdt_attrs *lma,
					   bool have_lma, bool mdt,
					   bool have_link)
{
	__u64 seq;

	if (!have_lma)
		return LLAPI_SCAN_CLS_NO_LMA;

	if (lma->lma_incompat & ~(__u32)LMA_INCOMPAT_SUPP)
		return LLAPI_SCAN_CLS_BAD;
	if (lma->lma_compat & LMAC_NOT_IN_OI)
		return LLAPI_SCAN_CLS_INTERNAL;
	if (lma->lma_incompat & LMAI_AGENT)
		return LLAPI_SCAN_CLS_AGENT;
	/*
	 * An O/<seq>/LAST_ID has f_oid 0 and its sequence's own f_seq, so it
	 * would otherwise look like an ordinary object of that sequence.
	 * fid_is_namespace_visible() excludes it and so must this, or the
	 * target's own counter is delivered as its subject matter -- and
	 * before the OST tests, not after: osd_object_create() sets
	 * LMAC_FID_ON_OST for it, fid_is_on_ost() being true of a LAST_ID,
	 * so on an OST the counter answered as a data object.
	 */
	if (fid_is_last_id(&lma->lma_self_fid))
		return LLAPI_SCAN_CLS_INTERNAL;
	if (lma->lma_compat & LMAC_FID_ON_OST)
		return LLAPI_SCAN_CLS_OST_OBJ;

	seq = lma->lma_self_fid.f_seq;
	if (fid_seq_is_idif(seq))
		return LLAPI_SCAN_CLS_OST_OBJ;
	/*
	 * PENDING keeps a link to an open-unlinked file, so it has a normal
	 * FID and would otherwise read as visible.  Last of the tests, so
	 * only what would have been visible changes class.
	 */
	if (lma->lma_incompat & LMAI_ORPHAN)
		return LLAPI_SCAN_CLS_ORPHAN;
	/*
	 * The root itself, not its whole sequence: fid_is_namespace_visible()
	 * uses fid_is_root(), one FID out of FID_SEQ_ROOT, so a wider test
	 * here would classify the echo client's root -- FID_OID_ECHO_ROOT in
	 * the same sequence -- as namespace-visible where the MDT would not.
	 */
	if (fid_is_root(&lma->lma_self_fid) || fid_seq_is_dot(seq))
		return LLAPI_SCAN_CLS_VISIBLE;
	if (fid_seq_is_norm(seq) || fid_seq_is_igif(seq))
		return mdt && !have_link ? LLAPI_SCAN_CLS_INTERNAL :
					   LLAPI_SCAN_CLS_VISIBLE;

	return LLAPI_SCAN_CLS_INTERNAL;
}

/*
 * A striped directory's shard: its trusted.lmv is LMV_MAGIC_STRIPE, which
 * scan_lmv_to_user() has no user form for and answers 0 to.  It is worth
 * saying so anyway -- a shard has a linkea and looks like a directory to
 * anything walking one, and it is not a directory the filesystem has a path
 * for.
 */
static bool scan_lmv_is_shard(const void *disk, __u32 len)
{
	__u32 magic;

	if (len < sizeof(magic))
		return false;

	memcpy(&magic, disk, sizeof(magic));

	return __le32_to_cpu(magic) == LMV_MAGIC_STRIPE;
}

/*
 * The master object of a striped directory: trusted.lmv holding an
 * lmv_mds_md_v1, which is what lmv_dir_striped() tests on the client side.
 * A shard's own LMV_MAGIC_STRIPE and a foreign LMV are neither.
 */
static bool scan_lmv_is_striped(const struct llapi_scan_obj *obj)
{
	size_t len = 0;
	__u32 magic;
	const void *lmv;

	lmv = scan_xattr(obj, LLAPI_SCAN_XA_LMV, &len);
	if (lmv == NULL || len < sizeof(magic))
		return false;

	memcpy(&magic, lmv, sizeof(magic));

	return __le32_to_cpu(magic) == LMV_MAGIC_V1;
}

/*
 * The directory stripe, converted to the form the record declares.
 *
 * A target holds trusted.lmv as lmv_mds_md_v1, little-endian; the record's
 * lfsr_lmv is an lmv_user_md, which is what a namespace scan puts there and
 * what every consumer of this API reads.  They are different structures --
 * lum_type and lum_max_inherit sit where lmv_layout_version and
 * lmv_migrate_offset do, and the pool name is at a different offset -- so
 * handing the raw bytes over would make the field mean one thing from one
 * scanner and another from the other.
 *
 * The shard FIDs are not carried: the user form names each stripe by FID and
 * MDT index, and the index is an FLD lookup, which a scan of a target has no
 * client to make.  A consumer that needs them reads the directory through a
 * mount.
 *
 * Returns the bytes written at @out, or 0 if there is nothing a consumer of
 * lmv_user_md could read -- a slave stripe's own LMV_MAGIC_STRIPE, an
 * unknown magic, or a value too large for @outlen.
 */
static __u32 scan_lmv_to_user(const void *disk, __u32 len, void *out,
			      __u32 outlen)
{
	const struct lmv_mds_md_v1 *md = disk;
	struct lmv_user_md *lmv = out;
	__u32 stripes, room;
	__u32 magic;

	if (len < sizeof(__u32))
		return 0;

	memcpy(&magic, disk, sizeof(magic));
	magic = __le32_to_cpu(magic);

	if (magic == LMV_MAGIC_FOREIGN) {
		/*
		 * Same structure on both sides, so this is a copy with the
		 * header put in host order.  lfm_value is opaque bytes and
		 * stays as it is.
		 */
		struct lmv_foreign_md *lfm = out;

		if (len < offsetof(struct lmv_foreign_md, lfm_value) ||
		    len > outlen)
			return 0;
		memcpy(out, disk, len);
		lfm->lfm_magic = magic;
		lfm->lfm_length = __le32_to_cpu(lfm->lfm_length);
		lfm->lfm_type = __le32_to_cpu(lfm->lfm_type);
		lfm->lfm_flags = __le32_to_cpu(lfm->lfm_flags);
		if (lfm->lfm_length >
		    len - offsetof(struct lmv_foreign_md, lfm_value))
			return 0;
		return len;
	}

	if (magic != LMV_MAGIC_V1 || len < sizeof(*md) ||
	    outlen < lmv_user_md_size(0, LMV_USER_MAGIC))
		return 0;

	/*
	 * The header is not the whole of what a reader may touch.  One
	 * buffer serves every object a worker meets, and a consumer sizing
	 * lum_objects[] by lum_stripe_count -- which is what
	 * lmv_dump_user_lmm() does -- reads past the header into whatever
	 * the last object left there, a preceding foreign LMV's value
	 * included.  The buffer holds at least LMV_MAX_STRIPE_COUNT entries, so
	 * the whole shard area the count claims is cleared.
	 *
	 * The count comes off a device, so the room bounds it before it
	 * measures anything.
	 */
	stripes = __le32_to_cpu(md->lmv_stripe_count);
	/*
	 * A count no Lustre directory can have is not a count: refused here
	 * rather than carried, because lmv_user_md_size() returns unsigned
	 * int and a count whose product with sizeof(struct lmv_user_mds_data)
	 * is a multiple of 2^32 -- 0x20000000 and its multiples -- computes
	 * back to the bare header size, so every bound built from it reads
	 * as "the array is there" for an array that is not.
	 */
	if (stripes > LMV_MAX_STRIPE_COUNT)
		return 0;
	room = (outlen - lmv_user_md_size(0, LMV_USER_MAGIC)) /
	       sizeof(struct lmv_user_mds_data);
	memset(out, 0, lmv_user_md_size(stripes < room ? stripes : room,
					LMV_USER_MAGIC_SPECIFIC));
	/*
	 * LMV_MAGIC_V1 and not LMV_USER_MAGIC: this is the directory's own
	 * stripe, read from trusted.lmv, and the rest of the library uses
	 * LMV_USER_MAGIC for a *default* LMV -- which lives in trusted.dmv
	 * and is not asked for here.  lmv_dump_user_lmm() keys off it for the
	 * "(Default)" prefix and for which fields a bare -v shows, and llite
	 * fills LMV_MAGIC_V1 for LL_IOC_LMV_GETSTRIPE, so the two scanners
	 * would otherwise describe one striped directory differently.  The
	 * size is the same either way: lmv_user_md_size() only grows for
	 * LMV_USER_MAGIC_SPECIFIC.
	 */
	lmv->lum_magic = LMV_MAGIC_V1;
	lmv->lum_stripe_count = __le32_to_cpu(md->lmv_stripe_count);
	lmv->lum_stripe_offset = __le32_to_cpu(md->lmv_master_mdt_index);
	lmv->lum_hash_type = __le32_to_cpu(md->lmv_hash_type);
	memcpy(lmv->lum_pool_name, md->lmv_pool_name,
	       sizeof(lmv->lum_pool_name));
	lmv->lum_pool_name[sizeof(lmv->lum_pool_name) - 1] = '\0';

	return lmv_user_md_size(0, LMV_USER_MAGIC);
}

/*
 * The entry of a raw trusted.link at *offp, advancing *offp past it, so a
 * caller reading every name walks the buffer once.  *offp 0 is the first
 * entry.  0 at the end of the buffer or at an entry whose length cannot be
 * trusted; the header is the caller's to have checked.
 */
int scan_linkea_next(const void *buf, size_t len, size_t *offp,
		     char *name, size_t namesize, struct lu_fid *parent)
{
	const struct link_ea_entry *lee;
	size_t off = *offp != 0 ? *offp : sizeof(struct link_ea_header);
	int reclen, namelen;

	if (!buf || off + sizeof(*lee) > len)
		return 0;

	lee = (const struct link_ea_entry *)((const char *)buf + off);
	reclen = (lee->lee_reclen[0] << 8) | lee->lee_reclen[1];
	namelen = reclen - (int)sizeof(*lee);
	/* never trust a length read off a device */
	if (reclen <= (int)sizeof(*lee) || off + reclen > len)
		return 0;

	if (parent) {
		memcpy(parent, lee->lee_parent_fid, sizeof(*parent));
		parent->f_seq = __be64_to_cpu(parent->f_seq);
		parent->f_oid = __be32_to_cpu(parent->f_oid);
		parent->f_ver = __be32_to_cpu(parent->f_ver);
	}
	if (name) {
		if ((size_t)namelen >= namesize)
			namelen = namesize - 1;
		memcpy(name, lee->lee_name, namelen);
		name[namelen] = '\0';
	}
	*offp = off + reclen;

	return 1;
}

/*
 * Walk trusted.link, mirroring linkea_init() and linkea_entry_unpack():
 * entries are big-endian, the header is not necessarily.  Returns the entry
 * count, filling @name and @parent from entry @idx.
 *
 * 0 is two answers: no usable linkea at all, and an entry @idx whose
 * reclen does not fit what the xattr holds.  A caller cannot tell them
 * apart and does not need to -- neither yields a name -- but it should not
 * read 0 as "the header said there are none".
 *
 * A name is not a path.  Turning one into the other is a walk of its own
 * and is not this scan's to do.
 */
int scan_linkea_entry(const void *buf, size_t len, unsigned int idx,
		      char *name, size_t namesize, struct lu_fid *parent)
{
	const struct link_ea_header *leh = buf;
	const struct link_ea_entry *lee;
	unsigned int reccount;
	size_t off = 0;
	__u32 magic;
	unsigned int i;

	if (leh == NULL || len < sizeof(*leh))
		return 0;

	magic = leh->leh_magic;
	reccount = leh->leh_reccount;
	if (magic == __swab32(LINK_EA_MAGIC)) {
		magic = LINK_EA_MAGIC;
		reccount = __swab32(reccount);
	}
	if (magic != LINK_EA_MAGIC || reccount == 0)
		return 0;

	/* a count off the device is not a count the buffer can hold */
	if (reccount > (len - sizeof(*leh)) / sizeof(*lee))
		reccount = (len - sizeof(*leh)) / sizeof(*lee);

	if (!name && !parent)
		return reccount;

	for (i = 0; i <= idx; i++)
		if (!scan_linkea_next(buf, len, &off,
				      i == idx ? name : NULL, namesize,
				      i == idx ? parent : NULL))
			return 0;

	return reccount;
}

/*
 * Past MAX_LINKEA_SIZE the MDT stops storing names and sets
 * leh_overflow_time instead, so a name the file has may be missing.
 */
bool scan_linkea_overflowed(const void *buf, size_t len)
{
	const struct link_ea_header *leh = buf;

	if (!leh || len < sizeof(*leh))
		return false;
	if (leh->leh_magic != LINK_EA_MAGIC &&
	    leh->leh_magic != __swab32(LINK_EA_MAGIC))
		return false;

	return leh->leh_overflow_time != 0;
}

/* The record's view of trusted.link: each part only when asked for. */
static void scan_linkea(const struct llapi_scan_obj *obj, __u64 want,
			char *name, size_t namesize, struct llapi_scan_rec *rec)
{
	struct lu_fid parent = { 0 };
	size_t len = 0;
	const void *buf;

	if (!(want & (LLAPI_SCAN_LINKEA | LLAPI_SCAN_PARENT | LLAPI_SCAN_NAME)))
		return;
	buf = scan_xattr(obj, LLAPI_SCAN_XA_LINK, &len);
	if (!buf)
		return;

	if (scan_linkea_entry(buf, len, 0, name, namesize, &parent) == 0)
		return;

	if (want & LLAPI_SCAN_LINKEA) {
		rec->lfsr_linkea = buf;
		rec->lfsr_linkeasize = len;
		rec->lfsr_valid |= LLAPI_SCAN_LINKEA;
	}

	if ((want & LLAPI_SCAN_PARENT) && fid_is_sane(&parent)) {
		rec->lfsr_parent_fid = parent;
		rec->lfsr_valid |= LLAPI_SCAN_PARENT;
	}

	if ((want & LLAPI_SCAN_NAME) && name[0] != '\0') {
		rec->lfsr_name = name;
		rec->lfsr_valid |= LLAPI_SCAN_NAME;
	}
}

/*
 * The file an OST data object belongs to, from trusted.fid or, where the
 * OSD put it there instead, from the LMA.
 *
 * Every version of trusted.fid begins with ff_parent -- filter_fid_18_23,
 * _24_29, _210 and filter_fid all lead with it -- so only the lu_fid at the
 * front is read and the rest is left to whatever wrote it.  The bytes are
 * little-endian on disk in both places, as ll_decode_filter_fid(8) reads
 * them.
 *
 * f_ver is not a version here.  filter_fid documents it as the object's
 * stripe index in the owner's layout (f_stripe_idx is #defined to f_ver),
 * so it is dropped: what is wanted is a FID a lookup will accept, and
 * carrying the stripe index in the version would make every object of a
 * striped file a different FID.
 */
static void scan_owner(const struct llapi_scan_obj *obj,
		       struct llapi_scan_rec *rec)
{
	const struct lustre_ost_attrs *loa;
	const struct lu_fid *pfid = NULL;
	const struct filter_fid *ff;
	size_t len = 0;

	/* an OST data object's xattr, and only meaningful on one: the field
	 * is what a pathname lookup is pointed at, so it is not filled from
	 * whatever else might carry that name
	 */
	if (rec->lfsr_class != LLAPI_SCAN_CLS_OST_OBJ)
		return;

	ff = scan_xattr(obj, LLAPI_SCAN_XA_PFID, &len);
	if (ff != NULL && len >= sizeof(struct lu_fid)) {
		pfid = &ff->ff_parent;
	} else if ((rec->lfsr_valid & LLAPI_SCAN_LMA) &&
		   (rec->lfsr_lma_compat & LMAC_STRIPE_INFO)) {
		/*
		 * An OST whose inodes are 256 bytes or smaller has no
		 * trusted.fid at all: osd_xattr_set_pfid() packs the parent
		 * into the LMA as a struct lustre_ost_attrs and removes the
		 * separate xattr, which is what LMAC_STRIPE_INFO says it did.
		 * mkfs.lustre defaults to -I 512 now, but -I 256 is still
		 * accepted and older OSTs were built that way, and without
		 * this every object on one has no owner and so no pathname.
		 * ll_decode_filter_fid(8) reads the same two places.
		 *
		 * The LMA buffer is already in hand -- scan_decode_lma() read
		 * it -- so this costs no second xattr.  Length is checked
		 * against the end of loa_parent_fid rather than the whole
		 * structure: loa_comp_* follow it under LMAC_COMP_INFO and
		 * are not wanted here.
		 */
		loa = scan_xattr(obj, LLAPI_SCAN_XA_LMA, &len);
		if (loa != NULL &&
		    len >= offsetof(struct lustre_ost_attrs, loa_stripe_size))
			pfid = &loa->loa_parent_fid;
	}
	if (pfid == NULL)
		return;

	rec->lfsr_owner_fid.f_seq = __le64_to_cpu(pfid->f_seq);
	rec->lfsr_owner_fid.f_oid = __le32_to_cpu(pfid->f_oid);
	rec->lfsr_owner_fid.f_ver = 0;

	if (fid_is_sane(&rec->lfsr_owner_fid))
		rec->lfsr_valid |= LLAPI_SCAN_OWNER;
	else
		memset(&rec->lfsr_owner_fid, 0, sizeof(rec->lfsr_owner_fid));
}

/*
 * HSM state, from trusted.hsm.  Its flags are the HS_* values the MDT hands
 * to llapi_hsm_state_get(), and the archive id narrows the same way there,
 * so both producers answer alike.
 */
static void scan_hsm(const struct llapi_scan_obj *obj,
		     struct llapi_scan_rec *rec)
{
	const struct hsm_attrs *hsm;
	size_t len = 0;

	hsm = scan_xattr(obj, LLAPI_SCAN_XA_HSM, &len);
	if (hsm == NULL || len < sizeof(*hsm))
		return;

	rec->lfsr_hsm_states = __le32_to_cpu(hsm->hsm_flags);
	rec->lfsr_hsm_archive_id = __le64_to_cpu(hsm->hsm_arch_id);
	rec->lfsr_valid |= LLAPI_SCAN_HSM;
}

/*
 * Whether a directory's entries have encrypted names: byte 2 of an fscrypt
 * context, v1 or v2, is the filenames mode, and Lustre writes
 * LLCRYPT_MODE_NULL (0) there when only the contents are encrypted.
 */
static void scan_names_enc(const struct llapi_scan_obj *obj, __u64 want,
			   struct llapi_scan_rec *rec)
{
	const __u8 *ctx;
	size_t len = 0;

	if (!(want & LLAPI_SCAN_NAMES_ENC))
		return;
	ctx = scan_xattr(obj, LLAPI_SCAN_XA_ENC, &len);
	if (ctx == NULL || len < 4 || (ctx[0] != 1 && ctx[0] != 2))
		return;
	if (ctx[2] != 0)
		rec->lfsr_valid |= LLAPI_SCAN_NAMES_ENC;
}

/*
 * Whether HSM has released the file, decided as mdt_hsm_is_released()
 * does: every component released.  The bytes are raw from the target.
 */
static bool scan_lov_released(const void *buf, size_t len)
{
	const struct lov_comp_md_v1 *comp = buf;
	const struct lov_user_md_v1 *v1 = buf;
	__u32 magic;
	__u16 count;
	__u16 i;

	if (len < sizeof(*v1))
		return false;

	magic = __le32_to_cpu(v1->lmm_magic);
	if (magic == LOV_MAGIC_V1 || magic == LOV_MAGIC_V3)
		return __le32_to_cpu(v1->lmm_pattern) & LOV_PATTERN_F_RELEASED;
	if (magic != LOV_MAGIC_COMP_V1 || len < sizeof(*comp))
		return false;

	count = __le16_to_cpu(comp->lcm_entry_count);
	if (len < sizeof(*comp) + count * sizeof(comp->lcm_entries[0]))
		return false;
	for (i = 0; i < count; i++) {
		__u32 off = __le32_to_cpu(comp->lcm_entries[i].lcme_offset);

		if (off > len - sizeof(*v1))
			return false;
		v1 = (const struct lov_user_md_v1 *)((const char *)buf + off);
		if (!(__le32_to_cpu(v1->lmm_pattern) & LOV_PATTERN_F_RELEASED))
			return false;
	}
	return true;
}

/*
 * Whether every instantiated component is on the MDT, as
 * mdt_lmm_dom_entry_check() decides for is_dom_only: then the MDT inode
 * holds the data, the MDT keeps no SOM for it (mdt_som.c), and the inode's
 * own size is the file's.  The bytes are raw from the target.
 */
static bool scan_lov_dom_only(const void *buf, size_t len)
{
	const struct lov_comp_md_v1 *comp = buf;
	const struct lov_user_md_v1 *v1;
	bool dom = false;
	__u16 count;
	__u16 i;

	if (len < sizeof(*comp) ||
	    __le32_to_cpu(comp->lcm_magic) != LOV_MAGIC_COMP_V1)
		return false;

	count = __le16_to_cpu(comp->lcm_entry_count);
	if (len < sizeof(*comp) + count * sizeof(comp->lcm_entries[0]))
		return false;
	for (i = 0; i < count; i++) {
		const struct lov_comp_md_entry_v1 *e = &comp->lcm_entries[i];
		__u32 off = __le32_to_cpu(e->lcme_offset);

		if (!(__le32_to_cpu(e->lcme_flags) & LCME_FL_INIT))
			continue;
		if (off > len - sizeof(*v1))
			return false;
		v1 = (const struct lov_user_md_v1 *)((const char *)buf + off);
		if (!(__le32_to_cpu(v1->lmm_pattern) & LOV_PATTERN_MDT))
			return false;
		dom = true;
	}
	return dom;
}

/*
 * Size and blocks.  The object's own size is the file's when the file has
 * no layout, HSM has released it, or all its data is on the MDT; trusted.som
 * answers otherwise, and answers lazily, which is what LLAPI_SCAN_LAZY_SIZE
 * already means.
 */
static void scan_size(const struct llapi_scan_obj *obj, __u64 want,
		      bool ost, struct llapi_scan_rec *rec)
{
	const struct lustre_som_attrs *som;
	const void *lov;
	size_t len = 0;
	__u16 valid;

	/*
	 * Only when asked for: without the demand mask naming a size, no
	 * layout was read, so nothing here knows whether the object's own
	 * size is the file's.
	 */
	if (!(want & (LLAPI_SCAN_SIZE | LLAPI_SCAN_BLOCKS |
		      LLAPI_SCAN_LAZY_SIZE | LLAPI_SCAN_LAZY_BLOCKS)))
		return;

	/*
	 * A striped directory's size and blocks are aggregated by the client
	 * across its shards, so the master object's own are not the
	 * directory's: ll_dir_ioctl() drops STATX_SIZE and STATX_BLOCKS for
	 * one, and a scan of a target, which holds only the master, answers
	 * "not known" as well rather than a number of its own.
	 */
	if (S_ISDIR(obj->so_mode) && scan_lmv_is_striped(obj))
		return;

	if (!S_ISREG(obj->so_mode) ||
	    !(obj->so_xa_valid & LLAPI_SCAN_XA_BIT(LLAPI_SCAN_XA_LOV))) {
		/* nothing is striped out from under it */
		rec->lfsr_stx.stx_size = obj->so_size;
		/*
		 * A regular file with no layout has no data blocks on an MDT:
		 * the inode's own are its xattrs, which mdt_pack_attr2body()
		 * does not report either.  On an OST the object is the data,
		 * so its own blocks are exactly what that target holds, which
		 * is what llapi_scan_device.3 promises for one.
		 */
		rec->lfsr_stx.stx_blocks = S_ISREG(obj->so_mode) && !ost ? 0 :
					   obj->so_blocks;
		rec->lfsr_stx.stx_mask |= STATX_SIZE | STATX_BLOCKS;
		return;
	}

	/* released: the MDT inode holds the size; one block, as for a client */
	lov = scan_xattr(obj, LLAPI_SCAN_XA_LOV, &len);
	if (lov != NULL && scan_lov_released(lov, len)) {
		rec->lfsr_stx.stx_size = obj->so_size;
		rec->lfsr_stx.stx_blocks = obj->so_size == 0 ? 0 : 1;
		rec->lfsr_stx.stx_mask |= STATX_SIZE | STATX_BLOCKS;
		return;
	}
	/* Data-on-MDT only: the inode is the data, as an OST object is */
	if (lov != NULL && scan_lov_dom_only(lov, len)) {
		rec->lfsr_stx.stx_size = obj->so_size;
		rec->lfsr_stx.stx_blocks = obj->so_blocks;
		rec->lfsr_stx.stx_mask |= STATX_SIZE | STATX_BLOCKS;
		return;
	}

	som = scan_xattr(obj, LLAPI_SCAN_XA_SOM, &len);
	if (som == NULL || len < sizeof(*som))
		return;

	valid = __le16_to_cpu(som->lsa_valid);
	if (!(valid & (SOM_FL_STRICT | SOM_FL_LAZY | SOM_FL_STALE)))
		return;

	rec->lfsr_stx.stx_size = __le64_to_cpu(som->lsa_size);
	rec->lfsr_stx.stx_blocks = __le64_to_cpu(som->lsa_blocks);
	/*
	 * SOM_FL_STRICT is "known strictly correct", and the MDT hands that
	 * one to a client as a real size: mdt_pack_attr2body() sets
	 * OBD_MD_FLSIZE and OBD_MD_FLBLOCKS for it while
	 * mdt_enable_strict_som is on, which it is by default.  Collapsing
	 * all three states to lazy would report the same file as approximate
	 * from a target and exact from a namespace, which is the difference
	 * the two bits exist to carry.
	 */
	if (valid & SOM_FL_STRICT)
		rec->lfsr_stx.stx_mask |= STATX_SIZE | STATX_BLOCKS;
	else
		rec->lfsr_valid |= LLAPI_SCAN_LAZY_SIZE |
				   LLAPI_SCAN_LAZY_BLOCKS;
}

/* The attributes the object carries itself, before any xattr is read. */
static void scan_rec_obj(const struct scan_dev *dev,
			 const struct llapi_scan_obj *obj,
			 struct llapi_scan_rec *rec)
{
	memset(rec, 0, sizeof(*rec));
	rec->lfsr_size = sizeof(*rec);
	rec->lfsr_parent_fd = -1;
	rec->lfsr_fd = -1;

	rec->lfsr_ino = obj->so_id;
	rec->lfsr_stx.stx_mode = obj->so_mode;
	rec->lfsr_stx.stx_nlink = obj->so_nlink;
	rec->lfsr_stx.stx_uid = obj->so_uid;
	rec->lfsr_stx.stx_gid = obj->so_gid;
	/*
	 * la_rdev holds the client's old_encode_dev() value; decode it as
	 * ll_update_inode() does, so this is what stat(2) shows.
	 */
	if (S_ISCHR(obj->so_mode) || S_ISBLK(obj->so_mode)) {
		rec->lfsr_stx.stx_rdev_major = (obj->so_rdev >> 8) & 0xff;
		rec->lfsr_stx.stx_rdev_minor = obj->so_rdev & 0xff;
	}
	rec->lfsr_stx.stx_blksize = getpagesize();	/* as ll_dir_ioctl() */
	/* the nanoseconds are 0 where the target keeps whole seconds */
	rec->lfsr_stx.stx_atime.tv_sec = obj->so_atime;
	rec->lfsr_stx.stx_atime.tv_nsec = obj->so_atime_nsec;
	rec->lfsr_stx.stx_mtime.tv_sec = obj->so_mtime;
	rec->lfsr_stx.stx_mtime.tv_nsec = obj->so_mtime_nsec;
	rec->lfsr_stx.stx_ctime.tv_sec = obj->so_ctime;
	rec->lfsr_stx.stx_ctime.tv_nsec = obj->so_ctime_nsec;
	rec->lfsr_stx.stx_mask = STATX_MODE | STATX_TYPE | STATX_NLINK |
			       STATX_UID | STATX_GID | STATX_ATIME |
			       STATX_MTIME | STATX_CTIME;
	/*
	 * What this backend can answer for, as statx means it: the two do not
	 * support the same set, so the declaration is the backend's and not
	 * one constant here.  Narrowed to it for the same reason
	 * scan_rec_mdt() narrows the MDT's, so a record never reports a bit
	 * it does not also declare.  A backend that declares nothing leaves
	 * LLAPI_SCAN_ATTRS clear rather than having the record claim
	 * attributes nothing vouches for.
	 */
	rec->lfsr_stx.stx_attributes_mask = obj->so_attrs_mask;
	rec->lfsr_stx.stx_attributes = obj->so_flags & obj->so_attrs_mask;
	rec->lfsr_valid = LLAPI_SCAN_INO;
	if (obj->so_attrs_mask != 0)
		rec->lfsr_valid |= LLAPI_SCAN_ATTRS;

	if (obj->so_valid & LLAPI_SCAN_SO_BTIME) {
		rec->lfsr_stx.stx_btime.tv_sec = obj->so_btime;
		rec->lfsr_stx.stx_btime.tv_nsec = obj->so_btime_nsec;
		rec->lfsr_stx.stx_mask |= STATX_BTIME;
	}
	if (obj->so_valid & LLAPI_SCAN_SO_PROJID) {
		rec->lfsr_projid = obj->so_projid;
		rec->lfsr_valid |= LLAPI_SCAN_PROJID;
	}

	/*
	 * Only when the label really named an MDT and gave its number: an
	 * OST has no MDT index, and an unregistered target has none yet.
	 */
	if ((dev->sd_tgt_info.tt_flags &
	     (LLAPI_SCAN_TGT_MDT | LLAPI_SCAN_TGT_INDEX)) ==
	    (LLAPI_SCAN_TGT_MDT | LLAPI_SCAN_TGT_INDEX)) {
		rec->lfsr_mdt_index = dev->sd_tgt_info.tt_index;
		rec->lfsr_valid |= LLAPI_SCAN_MDT_INDEX;
	}
}

/*
 * Is an inode with no LMA an IGIF here?  Only on MDT0000.
 *
 * osd_scrub_get_fid() builds one only under os_convert_igif, which
 * osd_scrub_setup() sets for MDT0 alone, and says why: on another MDT the
 * object may be FID-on-OST, or carry a FID that a file-level restore has
 * already invalidated, and "we do not know which is the right FID for the
 * object".  An OST's no-LMA object is named by the IDIF in its trusted.fid,
 * which osd_get_idif() reads rather than computes -- the OST object id is in
 * the O/<seq>/d<n>/ directory entry that names the inode, not in the inode,
 * so a scan of inodes has the target's own id for it and no more.
 */
static bool scan_tgt_has_igif(const struct scan_dev *dev)
{
	__u32 need = LLAPI_SCAN_TGT_MDT | LLAPI_SCAN_TGT_INDEX;

	return (dev->sd_tgt_info.tt_flags & need) == need &&
	       dev->sd_tgt_info.tt_index == 0;
}

/*
 * An OST without OBD_ROCOMPAT_IDX_IN_IDIF (formatted before 2.6) stores its
 * IDIFs with OST index 0.  osd_check_lma() puts the index back, and so here.
 */
static void scan_idif_set_index(const struct scan_dev *dev, struct lu_fid *fid)
{
	__u32 need = LLAPI_SCAN_TGT_OST | LLAPI_SCAN_TGT_INDEX;
	__u32 idx = dev->sd_tgt_info.tt_index;

	if ((dev->sd_tgt_info.tt_flags & need) != need || idx == 0 ||
	    idx > 0xffff || !fid_is_idif(fid) || fid_idif_ost_idx(fid) != 0)
		return;

	fid->f_seq = fid_idif_seq(fid_idif_id(fid->f_seq, fid->f_oid,
					      fid->f_ver), idx);
}

/*
 * The object's FID: its LMA's, or with no LMA the IGIF of MDT0000.  True
 * when @fid names the object; @fid may be set even when it does not.
 */
static bool scan_obj_fid(const struct scan_dev *dev,
			 const struct llapi_scan_obj *obj,
			 const struct lustre_mdt_attrs *lma, bool have_lma,
			 struct lu_fid *fid)
{
	if (have_lma) {
		*fid = lma->lma_self_fid;
		scan_idif_set_index(dev, fid);
		return fid_is_sane(fid);
	}
	if (!(obj->so_valid & LLAPI_SCAN_SO_GEN) || !scan_tgt_has_igif(dev))
		return false;

	/*
	 * No LMA, so no FID of its own recorded: on MDT0000 the inode number
	 * and its generation are an IGIF, which is the FID such an object
	 * has.  osd_scrub.c answers one the same way rather than leaving a
	 * caller to assemble it.  The build takes a 32-bit inode, which is
	 * what a backend with a generation carries -- a ZFS object id is
	 * wider and has no IGIF form, and leaves LLAPI_SCAN_SO_GEN clear.
	 */
	lu_igif_build(fid, (__u32)obj->so_id, obj->so_gen);
	/*
	 * fid_is_igif() and not fid_is_sane(): an inode numbered 1 to 11
	 * builds a sequence fid_seq_is_rsvd() calls sane, and lustre_idl.h
	 * reserves those precisely because they are not inode numbers:
	 * lost+found would be [0xb:0x0:0x0], which is FID_SEQ_RSVD and names
	 * something else entirely.  Below the IGIF range there is no IGIF,
	 * and the object is left with the target's own id for it.
	 */
	return fid_is_igif(fid);
}

/* The cheap stage: what the object carries, before any xattr is read. */
static int scan_sink_prefilter(void *ctx, const struct llapi_scan_obj *obj)
{
	struct scan_worker *w = ctx;
	struct scan_dev *dev = w->sw_dev;
	struct llapi_scan_rec rec;
	int rc;

	w->sw_stats.ss_seen++;

	if (__atomic_load_n(&dev->sd_stop_rc, __ATOMIC_ACQUIRE) != 0)
		return -1;

	if (dev->sd_filter == NULL)
		return 0;

	scan_rec_obj(dev, obj, &rec);
	rc = dev->sd_filter(&rec, dev->sd_data);
	if (rc > 0) {
		w->sw_stats.ss_filtered++;
		return 1;
	}
	if (rc < 0) {
		int zero = 0;

		__atomic_compare_exchange_n(&dev->sd_stop_rc, &zero, rc, false,
					    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
		return -1;
	}
	return 0;
}

/*
 * The record of an object the scan keeps: its own attributes, then what its
 * xattrs say.  @w holds the buffers the record's pointers point into.
 */
static void scan_rec_build(const struct scan_dev *dev, struct scan_worker *w,
			   const struct llapi_scan_obj *obj,
			   const struct lustre_mdt_attrs *lma, bool have_lma,
			   enum llapi_scan_class cls,
			   struct llapi_scan_rec *rec)
{
	size_t len = 0;
	const void *val;

	scan_rec_obj(dev, obj, rec);

	rec->lfsr_class = cls;
	rec->lfsr_valid |= LLAPI_SCAN_CLASS;
	if (have_lma) {
		rec->lfsr_lma_compat = lma->lma_compat;
		rec->lfsr_lma_incompat = lma->lma_incompat;
		rec->lfsr_valid |= LLAPI_SCAN_LMA;
		/* the OSD keeps encryption in the LMA, not in the inode */
		rec->lfsr_stx.stx_attributes_mask |= STATX_ATTR_ENCRYPTED;
		if (lma->lma_incompat & LMAI_ENCRYPT)
			rec->lfsr_stx.stx_attributes |= STATX_ATTR_ENCRYPTED;
		rec->lfsr_valid |= LLAPI_SCAN_ATTRS;
	}
	if (scan_obj_fid(dev, obj, lma, have_lma, &rec->lfsr_fid))
		rec->lfsr_valid |= LLAPI_SCAN_FID;

	/* Raw, as on disk: llapi_layout_get_by_xattr() swabs it. */
	val = scan_xattr(obj, LLAPI_SCAN_XA_LOV, &len);
	if (val != NULL) {
		rec->lfsr_lmm = val;
		rec->lfsr_lmmsize = len;
		rec->lfsr_valid |= LLAPI_SCAN_LAYOUT;
	}
	val = scan_xattr(obj, LLAPI_SCAN_XA_LMV, &len);
	if (val != NULL) {
		__u32 ulen = scan_lmv_to_user(val, len, w->sw_lmv.sl_buf,
					      sizeof(w->sw_lmv.sl_buf));

		if (ulen != 0) {
			const struct lmv_user_md *lmv = &w->sw_lmv.sl_user;

			rec->lfsr_lmv = lmv;
			rec->lfsr_lmvsize = ulen;
			rec->lfsr_valid |= LLAPI_SCAN_LMV;
			/*
			 * scan_lmv_to_user() converts an lmv_mds_md_v1, but a
			 * foreign LMV has no such form and is copied out as
			 * the lmv_foreign_md it is.
			 */
			if (lmv_is_foreign(lmv->lum_magic))
				rec->lfsr_valid |= LLAPI_SCAN_LMV_FOREIGN;
		} else if (scan_lmv_is_shard(val, len)) {
			/* no lfsr_lmv: there is no lmv_user_md for a shard.
			 * The bit is the whole answer, and what a consumer
			 * composing a pathname needs.
			 */
			rec->lfsr_valid |= LLAPI_SCAN_LMV_SHARD;
		}
	}

	scan_linkea(obj, dev->sd_want, w->sw_name, sizeof(w->sw_name), rec);
	scan_hsm(obj, rec);
	if (dev->sd_want & LLAPI_SCAN_OWNER)
		scan_owner(obj, rec);
	scan_names_enc(obj, dev->sd_want, rec);
	scan_size(obj, dev->sd_want,
		  dev->sd_tgt_info.tt_flags & LLAPI_SCAN_TGT_OST, rec);
}

static int scan_sink_object(void *ctx, const struct llapi_scan_obj *obj)
{
	struct scan_worker *w = ctx;
	struct scan_dev *dev = w->sw_dev;
	struct lustre_mdt_attrs lma = { 0 };
	struct llapi_scan_rec rec;
	enum llapi_scan_class cls;
	bool have_lma;
	int rc;

	have_lma = scan_decode_lma(obj, &lma);
	cls = scan_classify(&lma, have_lma,
			    dev->sd_tgt_info.tt_flags & LLAPI_SCAN_TGT_MDT,
			    scan_has_link(obj));
	w->sw_stats.ss_class[cls]++;

	/*
	 * Only the target's own subject matter: the namespace-visible objects
	 * on an MDT, the data objects on an OST, which has no namespace at
	 * all.  The rest is counted and kept back unless it was asked for.
	 */
	if (cls != dev->sd_visible &&
	    !(dev->sd_flags & LLAPI_SCAN_F_INTERNAL))
		return 0;

	scan_rec_build(dev, w, obj, &lma, have_lma, cls, &rec);

	/* counted as handed over, as a walk counts it: a stop included */
	w->sw_stats.ss_emitted++;
	rc = dev->sd_cb(&rec, dev->sd_data);
	if (rc != 0) {
		int zero = 0;

		/* first stopper wins: several workers can decide at once */
		__atomic_compare_exchange_n(&dev->sd_stop_rc, &zero, rc, false,
					    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
		return -1;
	}

	return 0;
}

static void scan_sink_skip(void *ctx, enum llapi_scan_skip why)
{
	struct scan_worker *w = ctx;

	/*
	 * ss_seen is counted in the pre-filter, so only a skip raised before
	 * the object ever got there is counted here as well: a consumer
	 * checking its accounting needs emitted, filtered and skipped to be
	 * parts of seen rather than a separate tally.  SKIP_XATTR is raised
	 * after the pre-filter has run and its object is already in ss_seen,
	 * so counting it again would inflate exactly the torn-read case
	 * these counters exist to describe.
	 */
	if (why != LLAPI_SCAN_SKIP_XATTR)
		w->sw_stats.ss_seen++;
	w->sw_stats.ss_skipped++;
}

static void *scan_worker_run(void *arg)
{
	struct scan_worker *w = arg;
	struct scan_dev *dev = w->sw_dev;
	struct llapi_scan_sink sink = {
		.sk_ctx		= w,
		.sk_want_xattr	= dev->sd_want_xattr,
		.sk_prefilter	= scan_sink_prefilter,
		.sk_object	= scan_sink_object,
		.sk_skip	= scan_sink_skip,
	};

	for (;;) {
		__u64 idx;
		int done = 0;
		int rc;

		if (__atomic_load_n(&dev->sd_stop_rc, __ATOMIC_ACQUIRE) != 0 ||
		    __atomic_load_n(&dev->sd_error, __ATOMIC_ACQUIRE) != 0)
			break;

		idx = __atomic_fetch_add(&dev->sd_cursor, 1, __ATOMIC_RELAXED);
		if (idx >= __atomic_load_n(&dev->sd_end, __ATOMIC_ACQUIRE))
			break;

		rc = dev->sd_be->sb_scan_chunk(dev->sd_tgt, w->sw_bectx, idx,
					       0, &sink, &done);
		if (rc < 0) {
			int zero = 0;

			/* a consumer's stop is already recorded; anything
			 * else ends the scan, for every worker
			 */
			if (__atomic_load_n(&dev->sd_stop_rc,
					    __ATOMIC_ACQUIRE) == 0)
				__atomic_compare_exchange_n(&dev->sd_error,
							    &zero, rc, false,
							    __ATOMIC_ACQ_REL,
							    __ATOMIC_ACQUIRE);
			break;
		}

		/*
		 * The backend knows there is nothing at or beyond this
		 * chunk.  Chunks are handed out in order, so that is the end
		 * of the target for every worker, not just this one.
		 */
		if (done) {
			__u64 end = __atomic_load_n(&dev->sd_end,
						    __ATOMIC_ACQUIRE);

			while (idx + 1 < end &&
			       !__atomic_compare_exchange_n(&dev->sd_end, &end,
							    idx + 1, false,
							    __ATOMIC_ACQ_REL,
							    __ATOMIC_ACQUIRE))
				;
			break;
		}
	}

	return NULL;
}

static void scan_stats_merge(struct llapi_scan_stats *to,
			     const struct llapi_scan_stats *from)
{
	unsigned int i;

	to->ss_seen += from->ss_seen;
	to->ss_emitted += from->ss_emitted;
	to->ss_skipped += from->ss_skipped;
	to->ss_filtered += from->ss_filtered;
	for (i = 0; i < LLAPI_SCAN_CLS_MAX; i++)
		to->ss_class[i] += from->ss_class[i];
}

/*
 * The backend, loaded once: a plugin beside mount_osd_ldiskfs.so, found the
 * same way, or linked in where plugins are disabled.
 */
#ifndef PLUGIN_DIR
#ifdef HAVE_LDISKFS_SCAN
static struct llapi_scan_backend scan_backend_ldiskfs = {
	.sb_open	= scan_ldiskfs_open,
	.sb_close	= scan_ldiskfs_close,
	.sb_worker_init	= scan_ldiskfs_worker_init,
	.sb_worker_fini	= scan_ldiskfs_worker_fini,
	.sb_scan_chunk	= scan_ldiskfs_scan_chunk,
};
#endif /* HAVE_LDISKFS_SCAN */
#endif /* !PLUGIN_DIR */

static pthread_once_t scan_backend_once = PTHREAD_ONCE_INIT;
static struct llapi_scan_backend *scan_backend;

#ifdef PLUGIN_DIR
#define SCAN_DLSYM(handle, ops, func)					\
	((ops)->sb_##func = (typeof((ops)->sb_##func))			\
			    dlsym(handle, "scan_ldiskfs_" #func))

static void scan_backend_load(void)
{
	struct llapi_scan_backend *be;
	char filename[PATH_MAX];
	const char *dirname;
	const __u32 *abi;
	void *handle;

	snprintf(filename, sizeof(filename), PLUGIN_DIR"/scan_osd_ldiskfs.so");
	handle = dlopen(filename, RTLD_NOW);

	/* $LUSTRE is how test-framework points at a build tree */
	if (handle == NULL) {
		dirname = secure_getenv("LUSTRE");
		if (dirname != NULL) {
			snprintf(filename, sizeof(filename),
				 "%s/utils/scan_osd_ldiskfs.so", dirname);
			handle = dlopen(filename, RTLD_NOW);
		}
	}
	if (handle == NULL) {
		/* worth saying out loud: the caller asked for a scan */
		llapi_error(LLAPI_MSG_ERROR | LLAPI_MSG_NO_ERRNO, -ENOTSUP,
			    "no device scan backend: %s", dlerror());
		return;
	}

	abi = dlsym(handle, "scan_ldiskfs_abi");
	if (abi == NULL || *abi != LLAPI_SCAN_BACKEND_ABI) {
		llapi_error(LLAPI_MSG_ERROR | LLAPI_MSG_NO_ERRNO, -ENOTSUP,
			    "%s was built for another liblustreapi; install the matching lustre-osd-ldiskfs-mount",
			    filename);
		dlclose(handle);
		return;
	}

	be = calloc(1, sizeof(*be));
	if (be == NULL) {
		dlclose(handle);
		return;
	}

	SCAN_DLSYM(handle, be, open);
	SCAN_DLSYM(handle, be, close);
	SCAN_DLSYM(handle, be, worker_init);
	SCAN_DLSYM(handle, be, worker_fini);
	SCAN_DLSYM(handle, be, scan_chunk);

	/*
	 * Every pointer, not dlerror(): glibc clears the pending error at the
	 * start of each _dlerror_run(), so a dlsym() that succeeds wipes what
	 * a failing one left behind and only the last of the five could be
	 * reported.  This library and the plugin ship in separate RPMs, and
	 * the $LUSTRE fallback above loads whatever a build tree has, so a
	 * scan_osd_ldiskfs.so out of step with this library is a real
	 * arrival -- and a symbol missing from it would be called through
	 * NULL.
	 */
	if (be->sb_open == NULL || be->sb_close == NULL ||
	    be->sb_worker_init == NULL || be->sb_worker_fini == NULL ||
	    be->sb_scan_chunk == NULL) {
		llapi_error(LLAPI_MSG_ERROR | LLAPI_MSG_NO_ERRNO, -ENOTSUP,
			    "%s is not a device scan backend", filename);
		dlclose(handle);
		free(be);
		return;
	}

	scan_backend = be;
}
#else /* !PLUGIN_DIR */
static void scan_backend_load(void)
{
#ifdef HAVE_LDISKFS_SCAN
	scan_backend = &scan_backend_ldiskfs;
#endif
}
#endif /* PLUGIN_DIR */

/* A Lustre target sets dirdata, which stock libext2fs refuses to open. */
static void scan_open_error(const char *device, int rc)
{
	if (rc == -ENOPKG)
		llapi_error(LLAPI_MSG_ERROR | LLAPI_MSG_NO_ERRNO, rc,
			    "%s: unsupported features; needs Lustre's e2fsprogs",
			    device);
	else
		llapi_error(LLAPI_MSG_ERROR, rc, "cannot open %s", device);
}

/*
 * What the backend says about a target, without scanning it.
 *
 * A search has to know what it is reading before it can say whether a
 * predicate can be answered at all -- llapi_find_device() decides --ost and
 * --mdt against the label this reports.  An open and a close, which reads
 * the superblock and the group descriptors and no inode; llapi_scan_device()
 * opens the target again for itself, which also keeps this from holding it
 * open meanwhile.
 *
 * Return: 0 with @tgt filled, or a negative errno.
 */
int scan_device_target(const char *device, struct llapi_scan_tgt *tgt)
{
	struct llapi_scan_backend *be;
	void *handle = NULL;
	int rc;

	if (!device || !tgt)
		return -EINVAL;

	pthread_once(&scan_backend_once, scan_backend_load);
	be = scan_backend;
	if (!be)
		return -ENOTSUP;

	memset(tgt, 0, sizeof(*tgt));
	rc = be->sb_open(device, &handle, tgt);
	if (rc < 0) {
		scan_open_error(device, rc);
		return rc;
	}
	be->sb_close(handle);

	return 0;
}

/*
 * One sweep of the target: every chunk once, delivered to whatever @dev
 * names as the consumer.
 */
static int scan_device_sweep(struct scan_dev *dev, struct scan_worker *workers,
			     unsigned int nworkers,
			     struct llapi_scan_stats *stats)
{
	unsigned int started;
	unsigned int i;
	int rc = 0;

	/* the caller's thread is one of the workers */
	for (started = 1; started < nworkers; started++) {
		rc = pthread_create(&workers[started].sw_thread, NULL,
				    scan_worker_run, &workers[started]);
		if (rc != 0) {
			/*
			 * Degraded, not failed: the cursor feeds whatever
			 * workers exist and the scan still covers everything,
			 * so this must not turn a complete result into an
			 * error a caller would retry.
			 */
			llapi_error(LLAPI_MSG_WARN | LLAPI_MSG_NO_ERRNO, -rc,
				    "scanning with %u of %u threads",
				    started, nworkers);
			rc = 0;
			break;
		}
	}

	scan_worker_run(&workers[0]);

	for (i = 1; i < started; i++)
		pthread_join(workers[i].sw_thread, NULL);

	for (i = 0; i < nworkers; i++)
		scan_stats_merge(stats, &workers[i].sw_stats);
	if (rc == 0)
		rc = dev->sd_error;

	/* a consumer that stopped the sweep hears its own value back */
	return dev->sd_stop_rc != 0 ? dev->sd_stop_rc : rc;
}

/*
 * The fsname is everything before the label's last eight characters,
 * which are the target and the separator mkfs.lustre writes to say how it
 * was last registered: "testfs-MDT0000" once registered, "testfs:MDT0000"
 * never mounted, "testfs=MDT0000" after writeconf, "testfs+MDT0000" after
 * --nolocallogs.  scan_ldiskfs_label() cuts the same eight, and the
 * caller has checked that the label parsed.
 *
 * A mount of another filesystem cannot be caught any later: FID sequences
 * are not unique across filesystems -- FID_SEQ_ROOT is a constant and
 * every controller starts from FID_SEQ_NORMAL -- so fld_client_lookup()
 * would find a range and answer with a pathname from the wrong filesystem.
 *
 * Return: 0 if @fsname is NULL or the target's, -EXDEV otherwise.
 */
static int scan_check_fsname(const char *device,
			     const struct llapi_scan_tgt *tgt,
			     const char *fsname)
{
	size_t flen = strlen(tgt->tt_label);

	if (fsname == NULL)
		return 0;
	if (flen > 8 && strlen(fsname) == flen - 8 &&
	    strncmp(tgt->tt_label, fsname, flen - 8) == 0)
		return 0;

	llapi_error(LLAPI_MSG_ERROR | LLAPI_MSG_NO_ERRNO, -EXDEV,
		    "%s is a target of '%.*s', not of '%s': FIDs from one filesystem resolve on another and would print its paths",
		    device, flen > 8 ? (int)(flen - 8) : 0, tgt->tt_label,
		    fsname);
	return -EXDEV;
}

/**
 * llapi_scan_device() - scan a target's own objects, one record per object
 * @device:	block device, image or snapshot holding an MDT or OST
 * @sp:		scan parameters, or NULL for the defaults
 * @cb:		called once per object
 * @data:	passed to @cb and to sp->lfsp_filter untouched
 *
 * The target is opened read-only and is neither mounted nor coordinated
 * with.  It may be in service, at the cost of a stale view and the odd
 * object caught mid-update.  One that is unreadable or plainly invalid is
 * skipped and counted in lfsp_stats; another can give an inconsistent record.
 *
 * Records carry no path: a device holds names and parent FIDs, in lfsr_name
 * and lfsr_parent_fid.  The callback contract is llapi_scan_namespace()'s,
 * thread-safety included.
 *
 * lfsp_fsname, when not NULL, is the filesystem the caller resolves FIDs
 * against; a target of any other is refused with -EXDEV.
 *
 * Return: 0 on success, or a negative errno.  -ENOTSUP means this build
 * has no backend for the target; -ENOPKG means the backend is here and
 * refused the target, which is a different thing to tell a user and a
 * different thing for a test to skip on.  A callback returning non-zero
 * stops the scan, and its value is returned unchanged.
 */
int llapi_scan_device(const char *device, const struct llapi_scan_param *sp,
		      llapi_scan_cb_t cb, void *data)
{
	struct llapi_scan_param spl = { 0 };
	struct llapi_scan_stats stats = { 0 };
	struct scan_worker *workers;
	struct scan_dev dev = { 0 };
	unsigned int nworkers;
	unsigned int i;
	__u64 known;
	int rc;

	if (device == NULL || cb == NULL)
		return -EINVAL;

	if (sp != NULL) {
		rc = scan_param_copyin(&spl, sp, LLAPI_SCAN_F_KNOWN_DEV);
		if (rc != 0)
			return rc;
		sp = &spl;
		/* only now: a short lfsp_size may not reach lfsp_stats */
		if (spl.lfsp_stats != NULL &&
		    spl.lfsp_stats->ss_size < LLAPI_SCAN_STATS_MIN_SIZE)
			return -EINVAL;
	}

	pthread_once(&scan_backend_once, scan_backend_load);
	if (scan_backend == NULL)
		return -ENOTSUP;

	dev.sd_be = scan_backend;
	dev.sd_cb = cb;
	dev.sd_data = data;
	dev.sd_filter = sp != NULL ? sp->lfsp_filter : NULL;
	dev.sd_flags = sp != NULL ? sp->lfsp_flags : 0;
	/* everything: no field here costs a read of its own, only the
	 * object's xattrs, which are one read whatever is asked of them
	 */
	dev.sd_want = scan_want_widen(sp != NULL && sp->lfsp_want != 0 ?
				      sp->lfsp_want : ~0ULL);
	dev.sd_want_xattr = scan_want_xattr(dev.sd_want);

	rc = dev.sd_be->sb_open(device, &dev.sd_tgt, &dev.sd_tgt_info);
	if (rc < 0) {
		scan_open_error(device, rc);
		return rc;
	}

	/*
	 * Which objects are the target's subject matter depends on what the
	 * target is, so a device whose label names neither is refused rather
	 * than guessed at: on a filesystem that is not a Lustre target no
	 * object has an LMA, every one of them classifies as CLS_NO_LMA, and
	 * a scan that delivered nothing would return 0 and read as an empty
	 * target.  Neither ENOTSUP, the answer for a build with no backend,
	 * nor ENOPKG, the answer for a target the backend refused: a
	 * caller keys its own behaviour off all three.
	 */
	if (!(dev.sd_tgt_info.tt_flags &
	      (LLAPI_SCAN_TGT_MDT | LLAPI_SCAN_TGT_OST))) {
		llapi_error(LLAPI_MSG_ERROR | LLAPI_MSG_NO_ERRNO, -EINVAL,
			    "%s: label '%s' names no MDT or OST", device,
			    dev.sd_tgt_info.tt_label);
		rc = -EINVAL;
		goto out_close;
	}

	rc = scan_check_fsname(device, &dev.sd_tgt_info, spl.lfsp_fsname);
	if (rc != 0)
		goto out_close;

	/*
	 * The target is known now, so the demand mask can be answered for
	 * this scan rather than for the entry point: what a scan of a device
	 * fills, less the fields only the other kind of target has, less the
	 * MDT index where the label did not carry one.
	 */
	known = LLAPI_SCAN_WANT_KNOWN_DEV;
	if (dev.sd_tgt_info.tt_flags & LLAPI_SCAN_TGT_MDT)
		known &= ~(__u64)LLAPI_SCAN_WANT_OST_ONLY;
	else
		known &= ~(__u64)LLAPI_SCAN_WANT_MDT_ONLY;
	if (!(dev.sd_tgt_info.tt_flags & LLAPI_SCAN_TGT_INDEX))
		known &= ~(__u64)LLAPI_SCAN_MDT_INDEX;
	scan_param_report_got(sp, dev.sd_want, known);

	dev.sd_end = dev.sd_tgt_info.tt_chunks;
	dev.sd_visible = dev.sd_tgt_info.tt_flags & LLAPI_SCAN_TGT_OST ?
			 LLAPI_SCAN_CLS_OST_OBJ : LLAPI_SCAN_CLS_VISIBLE;

	nworkers = sp != NULL && sp->lfsp_thread_count > 1 ?
		   sp->lfsp_thread_count : 1;
	workers = calloc(nworkers, sizeof(*workers));
	if (workers == NULL) {
		rc = -ENOMEM;
		goto out_close;
	}

	for (i = 0; i < nworkers; i++) {
		workers[i].sw_dev = &dev;
		rc = dev.sd_be->sb_worker_init(dev.sd_tgt,
					       &workers[i].sw_bectx);
		if (rc < 0) {
			/*
			 * Degraded, not failed, once one worker exists: the
			 * same reasoning as the pthread_create() arm below.
			 * A backend opens the device again per worker, and
			 * lfsp_thread_count is a __u8, so running out here is
			 * a caller asking for more than the node has.
			 */
			if (i == 0)
				goto out_workers;
			llapi_error(LLAPI_MSG_WARN | LLAPI_MSG_NO_ERRNO, rc,
				    "scanning with %u of %u workers",
				    i, nworkers);
			nworkers = i;
			rc = 0;
			break;
		}
	}

	rc = scan_device_sweep(&dev, workers, nworkers, &stats);

	if (sp != NULL && sp->lfsp_stats != NULL) {
		struct llapi_scan_stats *out = sp->lfsp_stats;
		__u32 size = out->ss_size;

		if (size > sizeof(stats))
			size = sizeof(stats);
		/* a whole counter, never half of one */
		size = scan_stats_whole(size);
		stats.ss_size = size;
		memcpy(out, &stats, size);
	}

out_workers:
	for (i = 0; i < nworkers; i++) {
		if (workers[i].sw_bectx != NULL)
			dev.sd_be->sb_worker_fini(dev.sd_tgt,
						  workers[i].sw_bectx);
	}
	free(workers);
out_close:
	dev.sd_be->sb_close(dev.sd_tgt);

	return rc;
}

/*
 * The device as a source of an LFU Object Stream, for llapi_scan_open().
 *
 * A read runs in the caller's thread, with one backend worker per stream:
 * a consumer that wants more threads opens more shards, which is how
 * lfu.capnp parallelises a scan.  The backend's units of work are the
 * stream's positions.  A shard is a range of them, and a cursor names a
 * unit and the first object id in it not yet sent, so a read can stop
 * when its buffer is full and the next one go on from the same object:
 * within a unit a backend hands objects over in increasing id order.
 *
 * Records carry the object's attributes and its EAs as the target stores
 * them, and are read back into the same struct llapi_scan_rec a callback
 * gets.  An object without a FID is sent with a zero FID, and its inode
 * number on the target, li_ino, names it.
 *
 * A read that fails after it placed records returns them, with the cursor
 * of the position after the last object it accounted for, and the error
 * comes from the next read, which starts there.  So a filter that stops
 * the scan, or an inode table that cannot be read at all, loses no object
 * read before it, as llapi_scan_device() delivers those too.
 */
#define LFU_DEV_CURSOR_MAGIC	0x6455464cU	/* "LFUd" */
#define LFU_DEV_CURSOR_VERSION	1

/* Little-endian on the wire, like the chunk it travels in. */
struct lfu_dev_cursor {
	__u32	dc_magic;
	__u8	dc_version;
	__u8	dc_source;		/* LFU_SOURCE_DEVICE */
	__u16	dc_padding;
	__u32	dc_shard_index;
	__u32	dc_shard_count;
	__u32	dc_target;		/* lfu_dev_target_id() */
	__u32	dc_padding2;
	__u64	dc_unit;		/* the backend's unit of work */
	__u64	dc_next;		/* first object id not sent, or 0 */
};

static_assert(sizeof(struct lfu_dev_cursor) == LLAPI_SCAN_CURSOR_MAX,
	      "a device cursor fills the room a chunk keeps for it");
/* LfuInode.flags are LUSTRE_*_FL, so_flags the STATX_ATTR_* of the same */
static_assert(STATX_ATTR_IMMUTABLE == LUSTRE_IMMUTABLE_FL &&
	      STATX_ATTR_APPEND == LUSTRE_APPEND_FL,
	      "a backend's inode flags are Lustre's");

struct lfu_dev {
	struct scan_dev		 ld_dev;
	void			*ld_bectx;
	struct llapi_scan_stats	 ld_stats;
	__u64			 ld_begin;	/* the shard's units */
	__u64			 ld_end;
	__u32			 ld_shard_index;
	__u32			 ld_shard_count;
	__u32			 ld_target;
	__u32			 ld_ea;		/* LFU_EA_* bits to send */
	bool			 ld_partial;
	/* the buffers of a record read back by scan_device_lfu_rec() */
	struct scan_worker	*ld_rec;
	/* the read in progress */
	struct lfu_fill		 ld_fill;
	__u64			 ld_unit;
	__u64			 ld_resume;	/* ids below it were sent */
	bool			 ld_quiet;	/* skips are of those */
	int			 ld_full;	/* -ENOSPC or -EOVERFLOW */
	__u64			 ld_full_id;
	__u64			 ld_passed;	/* and if lfsp_filter passed it */
	/*
	 * The position after the last object this read accounted for, and
	 * the counters as they were then: where a read that fails later
	 * stops instead, so that what it placed is not lost.
	 */
	bool			 ld_marked;
	bool			 ld_mark_bare;	/* no object met since */
	__u64			 ld_mark_unit;
	__u64			 ld_mark_next;
	__u32			 ld_mark_scanned;	/* the open chunk's */
	__u32			 ld_mark_errors;
	struct llapi_scan_summary ld_mark_sum;
	struct llapi_scan_stats	 ld_mark_stats;
};

/* FNV-1a: not a secret, only enough to tell one target's cursor from another */
static __u32 lfu_dev_hash(const void *buf, size_t len)
{
	const unsigned char *p = buf;
	__u32 h = 2166136261U;

	while (len-- > 0) {
		h ^= *p++;
		h *= 16777619U;
	}
	return h;
}

/*
 * What tells one target from another in a cursor.  The filesystem's UUID,
 * where the backend reads one: a label does not, as two filesystems left
 * with the default fsname have the same labels, and a target reformatted
 * under its old name keeps its label.  Without a UUID, the label, but
 * with its separator made one: mkfs.lustre's ":" becomes "-" at the first
 * mount, and "=" or "+" after a writeconf, and the target is the same.
 */
static __u32 lfu_dev_target_id(const struct llapi_scan_tgt *tgt)
{
	static const __u8 zero[sizeof(tgt->tt_uuid)];
	char label[sizeof(tgt->tt_label)];
	size_t len;

	if (memcmp(tgt->tt_uuid, zero, sizeof(zero)) != 0)
		return lfu_dev_hash(tgt->tt_uuid, sizeof(tgt->tt_uuid));

	snprintf(label, sizeof(label), "%s", tgt->tt_label);
	len = strlen(label);
	if (len >= 8 && strchr(":-=+", label[len - 8]) != NULL)
		label[len - 8] = '-';
	return lfu_dev_hash(label, len);
}

static void lfu_dev_cursor_put(const struct lfu_dev *ld, __u64 unit,
			       __u64 next, struct lfu_dev_cursor *c)
{
	memset(c, 0, sizeof(*c));
	c->dc_magic = __cpu_to_le32(LFU_DEV_CURSOR_MAGIC);
	c->dc_version = LFU_DEV_CURSOR_VERSION;
	c->dc_source = LFU_SOURCE_DEVICE;
	c->dc_shard_index = __cpu_to_le32(ld->ld_shard_index);
	c->dc_shard_count = __cpu_to_le32(ld->ld_shard_count);
	c->dc_target = __cpu_to_le32(ld->ld_target);
	c->dc_unit = __cpu_to_le64(unit);
	c->dc_next = __cpu_to_le64(next);
}

/*
 * A cursor is the consumer's to hand back, so it is checked like anything
 * else that crossed a hop: one this stream did not write is -ESTALE, which
 * lfu.capnp says means "start the shard over".
 */
static int lfu_dev_cursor_get(const struct lfu_dev *ld, const void *buf,
			      __u32 len, __u64 *unit, __u64 *next)
{
	struct lfu_dev_cursor c;

	if (len == 0) {
		*unit = ld->ld_begin;
		*next = 0;
		return 0;
	}
	if (len != sizeof(c))
		return -ESTALE;

	memcpy(&c, buf, sizeof(c));
	if (__le32_to_cpu(c.dc_magic) != LFU_DEV_CURSOR_MAGIC ||
	    c.dc_version != LFU_DEV_CURSOR_VERSION ||
	    c.dc_source != LFU_SOURCE_DEVICE ||
	    __le32_to_cpu(c.dc_shard_index) != ld->ld_shard_index ||
	    __le32_to_cpu(c.dc_shard_count) != ld->ld_shard_count ||
	    __le32_to_cpu(c.dc_target) != ld->ld_target)
		return -ESTALE;

	*unit = __le64_to_cpu(c.dc_unit);
	*next = __le64_to_cpu(c.dc_next);
	if (*unit < ld->ld_begin || *unit > ld->ld_end)
		return -ESTALE;
	return 0;
}

/*
 * The EAs a demand mask needs sent: what scan_rec_build() reads from them
 * for the fields asked for.  A size needs the layout, SOM and the directory
 * stripe, as scan_want_xattr() says.
 */
static __u32 lfu_dev_ea_want(__u64 want, __u64 flags)
{
	__u32 ea = 0;

	if (want & (LLAPI_SCAN_LMA | LLAPI_SCAN_CLASS | LLAPI_SCAN_ATTRS))
		ea |= LFU_EA_BIT(LFU_EA_LMA);
	if (want & (LLAPI_SCAN_LINKEA | LLAPI_SCAN_PARENT))
		ea |= LFU_EA_BIT(LFU_EA_LINK);
	/* an OST object's file, from trusted.fid */
	if (want & LLAPI_SCAN_OWNER)
		ea |= LFU_EA_BIT(LFU_EA_FID);
	/* the class of an internal object depends on whether it has one */
	if ((want & LLAPI_SCAN_CLASS) && (flags & LLAPI_SCAN_F_INTERNAL))
		ea |= LFU_EA_BIT(LFU_EA_LINK);
	if (want & LLAPI_SCAN_LAYOUT)
		ea |= LFU_EA_BIT(LFU_EA_LOV);
	if (want & (LLAPI_SCAN_LMV | LLAPI_SCAN_LMV_FOREIGN |
		    LLAPI_SCAN_LMV_SHARD))
		ea |= LFU_EA_BIT(LFU_EA_LMV);
	if (want & LLAPI_SCAN_HSM)
		ea |= LFU_EA_BIT(LFU_EA_HSM);
	if (want & LLAPI_SCAN_NAMES_ENC)
		ea |= LFU_EA_BIT(LFU_EA_ENC);
	if (want & (LLAPI_SCAN_SIZE | LLAPI_SCAN_BLOCKS |
		    LLAPI_SCAN_LAZY_SIZE | LLAPI_SCAN_LAZY_BLOCKS))
		ea |= LFU_EA_BIT(LFU_EA_LOV) | LFU_EA_BIT(LFU_EA_SOM) |
		      LFU_EA_BIT(LFU_EA_LMV);
	return ea;
}

/*
 * The xattrs a backend reads and the LFU EAs they are sent as.  A record is
 * written with it and read back with it, so the two cannot disagree.
 */
static const struct {
	enum llapi_scan_xattr	xa;
	enum lfu_ea		ea;
} lfu_dev_xa_ea[] = {
	{ LLAPI_SCAN_XA_LMA,	LFU_EA_LMA },
	{ LLAPI_SCAN_XA_LOV,	LFU_EA_LOV },
	{ LLAPI_SCAN_XA_LMV,	LFU_EA_LMV },
	{ LLAPI_SCAN_XA_SOM,	LFU_EA_SOM },
	{ LLAPI_SCAN_XA_LINK,	LFU_EA_LINK },
	{ LLAPI_SCAN_XA_HSM,	LFU_EA_HSM },
	{ LLAPI_SCAN_XA_PFID,	LFU_EA_FID },
	{ LLAPI_SCAN_XA_ENC,	LFU_EA_ENC },
};

static void lfu_dev_inode(const struct lfu_dev *ld,
			  const struct llapi_scan_obj *obj,
			  const struct lustre_mdt_attrs *lma, bool have_lma,
			  const struct lu_fid *fid, struct llapi_scan_inode *li)
{
	unsigned int i;

	memset(li, 0, sizeof(*li));
	li->li_fid = *fid;
	li->li_size = obj->so_size;
	li->li_blocks = obj->so_blocks;
	li->li_atime = obj->so_atime;
	li->li_mtime = obj->so_mtime;
	li->li_ctime = obj->so_ctime;
	li->li_atime_nsec = obj->so_atime_nsec;
	li->li_mtime_nsec = obj->so_mtime_nsec;
	li->li_ctime_nsec = obj->so_ctime_nsec;
	li->li_ino = obj->so_id;
	li->li_mode = obj->so_mode;
	li->li_uid = obj->so_uid;
	li->li_gid = obj->so_gid;
	li->li_nlink = obj->so_nlink;
	/* the inode's flags, and encryption, which the OSD keeps in the LMA */
	li->li_flags = obj->so_flags & obj->so_attrs_mask;
	if (have_lma && (lma->lma_incompat & LMAI_ENCRYPT))
		li->li_flags |= LUSTRE_ENCRYPT_FL;
	/* la_rdev, the client's old_encode_dev() form */
	li->li_rdev = obj->so_rdev;
	if (obj->so_valid & LLAPI_SCAN_SO_BTIME) {
		li->li_btime = obj->so_btime;
		li->li_btime_nsec = obj->so_btime_nsec;
	}
	if (obj->so_valid & LLAPI_SCAN_SO_PROJID)
		li->li_projid = obj->so_projid;

	if (ld->ld_partial) {
		li->li_valid = LFU_ATTR_BIT(LFU_ATTR_SIZE) |
			       LFU_ATTR_BIT(LFU_ATTR_BLOCKS) |
			       LFU_ATTR_BIT(LFU_ATTR_ATIME) |
			       LFU_ATTR_BIT(LFU_ATTR_MTIME) |
			       LFU_ATTR_BIT(LFU_ATTR_CTIME) |
			       LFU_ATTR_BIT(LFU_ATTR_MODE) |
			       LFU_ATTR_BIT(LFU_ATTR_UID) |
			       LFU_ATTR_BIT(LFU_ATTR_GID) |
			       LFU_ATTR_BIT(LFU_ATTR_NLINK) |
			       LFU_ATTR_BIT(LFU_ATTR_FLAGS) |
			       LFU_ATTR_BIT(LFU_ATTR_RDEV) |
			       LFU_ATTR_BIT(LFU_ATTR_INO);
		if (obj->so_valid & LLAPI_SCAN_SO_BTIME)
			li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_BTIME);
		if (obj->so_valid & LLAPI_SCAN_SO_PROJID)
			li->li_valid |= LFU_ATTR_BIT(LFU_ATTR_PROJID);
	}

	for (i = 0; i < ARRAY_SIZE(lfu_dev_xa_ea); i++) {
		const void *val;
		size_t len = 0;

		if (!(ld->ld_ea & LFU_EA_BIT(lfu_dev_xa_ea[i].ea)))
			continue;
		val = scan_xattr(obj, lfu_dev_xa_ea[i].xa, &len);
		if (val == NULL)
			continue;
		li->li_ea[lfu_dev_xa_ea[i].ea].ld_buf = val;
		li->li_ea[lfu_dev_xa_ea[i].ea].ld_len = len;
	}
}

static int lfu_dev_prefilter(void *ctx, const struct llapi_scan_obj *obj)
{
	struct lfu_dev *ld = ctx;
	struct scan_dev *dev = &ld->ld_dev;
	struct llapi_scan_rec rec;
	int rc;

	/* sent by an earlier read, which stopped inside this unit */
	if (obj->so_id < ld->ld_resume)
		return 1;
	ld->ld_resume = 0;
	ld->ld_quiet = false;
	ld->ld_mark_bare = false;

	ld->ld_stats.ss_seen++;
	ld->ld_fill.lff_scanned++;
	if (dev->sd_filter == NULL)
		return 0;
	/* the object the last read had no room for passed already */
	if (ld->ld_passed != 0 && ld->ld_passed == obj->so_id) {
		ld->ld_passed = 0;
		return 0;
	}
	ld->ld_passed = 0;

	scan_rec_obj(dev, obj, &rec);
	rc = dev->sd_filter(&rec, dev->sd_data);
	if (rc > 0) {
		ld->ld_stats.ss_filtered++;
		ld->ld_fill.lff_sum->lss_filtered++;
		return 1;
	}
	if (rc < 0) {
		dev->sd_stop_rc = rc;
		return -1;
	}
	return 0;
}

/* @unit and @next are where a read goes on after what it accounted for */
static void lfu_dev_mark(struct lfu_dev *ld, __u64 unit, __u64 next)
{
	ld->ld_marked = true;
	ld->ld_mark_bare = true;
	ld->ld_mark_unit = unit;
	ld->ld_mark_next = next;
	ld->ld_mark_scanned = ld->ld_fill.lff_scanned;
	ld->ld_mark_errors = ld->ld_fill.lff_errors;
	ld->ld_mark_sum = *ld->ld_fill.lff_sum;
	ld->ld_mark_stats = ld->ld_stats;
}

static int lfu_dev_object(void *ctx, const struct llapi_scan_obj *obj)
{
	struct lfu_dev *ld = ctx;
	struct scan_dev *dev = &ld->ld_dev;
	struct lustre_mdt_attrs lma = { 0 };
	struct lfu_dev_cursor cur;
	struct llapi_scan_inode li;
	enum llapi_scan_class cls;
	struct lu_fid fid = { 0 };
	bool have_lma;
	int rc;

	have_lma = scan_decode_lma(obj, &lma);
	cls = scan_classify(&lma, have_lma,
			    dev->sd_tgt_info.tt_flags & LLAPI_SCAN_TGT_MDT,
			    scan_has_link(obj));
	ld->ld_stats.ss_class[cls]++;

	if (cls != dev->sd_visible &&
	    !(dev->sd_flags & LLAPI_SCAN_F_INTERNAL))
		return 0;
	/* one without a FID is sent with a zero FID, named by its li_ino */
	if (!scan_obj_fid(dev, obj, &lma, have_lma, &fid))
		memset(&fid, 0, sizeof(fid));

	lfu_dev_inode(ld, obj, &lma, have_lma, &fid, &li);
	lfu_dev_cursor_put(ld, ld->ld_unit, obj->so_id, &cur);
	rc = lfu_fill_inode(&ld->ld_fill, &li, &cur, sizeof(cur));
	if (rc >= 0) {
		if (rc == 0)
			ld->ld_stats.ss_emitted++;
		/* ids grow within a unit: the next read starts past it */
		lfu_dev_mark(ld, ld->ld_unit, obj->so_id + 1);
		return 0;
	}

	/* the read is full: this object is the next read's first */
	ld->ld_full = rc;
	ld->ld_full_id = obj->so_id;
	ld->ld_passed = obj->so_id;
	ld->ld_stats.ss_seen--;
	ld->ld_stats.ss_class[cls]--;
	return -1;
}

static void lfu_dev_skip(void *ctx, enum llapi_scan_skip why)
{
	struct lfu_dev *ld = ctx;

	/*
	 * Before the first object past the cursor, a skip is of an object
	 * an earlier read already counted.  The backend does not say which
	 * object it skipped; it hands them over in order, so every skip
	 * before that object is of one below it.
	 */
	if (ld->ld_quiet)
		return;
	/* as scan_sink_skip(): a skipped xattr read is of an object seen */
	if (why != LLAPI_SCAN_SKIP_XATTR) {
		ld->ld_stats.ss_seen++;
		ld->ld_fill.lff_scanned++;
	}
	ld->ld_stats.ss_skipped++;
	ld->ld_fill.lff_errors++;

	/*
	 * A read that stops goes back to the mark, and the next read starts
	 * there quietly, so a skip between the mark and the next object
	 * would be counted by neither: count it in the mark too.
	 */
	if (!ld->ld_marked || !ld->ld_mark_bare || ld->ld_mark_next == 0)
		return;
	if (why != LLAPI_SCAN_SKIP_XATTR) {
		ld->ld_mark_stats.ss_seen++;
		ld->ld_mark_scanned++;
	}
	ld->ld_mark_stats.ss_skipped++;
	ld->ld_mark_errors++;
}

static int lfu_dev_read(struct llapi_scan *lfu, const void *cursor,
			__u32 cursor_len, void *buf, __u32 max_slots,
			struct llapi_scan_reply *reply)
{
	struct lfu_dev *ld = lfu->lf_priv;
	struct scan_dev *dev = &ld->ld_dev;
	struct llapi_scan_sink sink = {
		.sk_ctx		= ld,
		.sk_want_xattr	= dev->sd_want_xattr,
		.sk_prefilter	= lfu_dev_prefilter,
		.sk_object	= lfu_dev_object,
		.sk_skip	= lfu_dev_skip,
	};
	struct llapi_scan_stats saved;
	struct lfu_dev_cursor cur;
	__u64 unit;
	__u64 next;
	int rc;

	rc = lfu_dev_cursor_get(ld, cursor, cursor_len, &unit, &next);
	if (rc != 0)
		return rc;

	/* a failed read is read again, so it counts nothing */
	saved = ld->ld_stats;
	/* a read from anywhere else meets that object afresh */
	if (next != ld->ld_passed)
		ld->ld_passed = 0;
	lfu_fill_init(&ld->ld_fill, lfu, buf, max_slots);
	ld->ld_full = 0;
	ld->ld_marked = false;
	dev->sd_stop_rc = 0;
	if (unit < ld->ld_end)
		lfu_fill_open(&ld->ld_fill);

	while (unit < ld->ld_end) {
		int done = 0;

		ld->ld_unit = unit;
		ld->ld_resume = next;
		ld->ld_quiet = next != 0;
		rc = dev->sd_be->sb_scan_chunk(dev->sd_tgt, ld->ld_bectx, unit,
					       next, &sink, &done);
		if (ld->ld_full != 0)
			break;
		if (dev->sd_stop_rc != 0)
			rc = dev->sd_stop_rc;
		if (rc < 0)
			goto stopped;
		/* no unit after this one has an object, for any shard */
		if (done && unit + 1 < ld->ld_end)
			ld->ld_end = unit + 1;
		unit++;
		next = 0;
		lfu_dev_mark(ld, unit, 0);
	}

	if (ld->ld_full == -EOVERFLOW) {
		reply->lsr_need_slots = ld->ld_fill.lff_need_slots;
		rc = -EOVERFLOW;
		goto failed;
	}

	next = ld->ld_full != 0 ? ld->ld_full_id : 0;
	lfu_dev_cursor_put(ld, unit, next, &cur);
	lfu_fill_close(&ld->ld_fill, &cur, sizeof(cur));

	reply->lsr_slots = ld->ld_fill.lff_next_slot;
	reply->lsr_eof = ld->ld_full == 0;
	reply->lsr_cursor_len = sizeof(cur);
	memcpy(reply->lsr_cursor, &cur, sizeof(cur));
	return 0;

stopped:
	/*
	 * Send what was placed, up to the last object accounted for; the
	 * next read starts there and meets the error again, with nothing
	 * before it to send.
	 */
	if (ld->ld_marked) {
		ld->ld_stats = ld->ld_mark_stats;
		*ld->ld_fill.lff_sum = ld->ld_mark_sum;
		ld->ld_fill.lff_scanned = ld->ld_mark_scanned;
		ld->ld_fill.lff_errors = ld->ld_mark_errors;
		ld->ld_passed = 0;
		lfu_dev_cursor_put(ld, ld->ld_mark_unit, ld->ld_mark_next,
				   &cur);
		lfu_fill_close(&ld->ld_fill, &cur, sizeof(cur));
		reply->lsr_slots = ld->ld_fill.lff_next_slot;
		reply->lsr_eof = 0;
		reply->lsr_cursor_len = sizeof(cur);
		memcpy(reply->lsr_cursor, &cur, sizeof(cur));
		return 0;
	}
failed:
	ld->ld_stats = saved;
	return rc;
}

static void lfu_dev_close(struct llapi_scan *lfu)
{
	struct lfu_dev *ld = lfu->lf_priv;
	struct scan_dev *dev = &ld->ld_dev;
	struct llapi_scan_param *sp = lfu->lf_scan;

	dev->sd_be->sb_worker_fini(dev->sd_tgt, ld->ld_bectx);
	dev->sd_be->sb_close(dev->sd_tgt);

	if (sp->lfsp_stats != NULL) {
		__u32 size = sp->lfsp_stats->ss_size;

		if (size > sizeof(ld->ld_stats))
			size = sizeof(ld->ld_stats);
		size = scan_stats_whole(size);
		ld->ld_stats.ss_size = size;
		memcpy(sp->lfsp_stats, &ld->ld_stats, size);
	}
	free(ld->ld_rec);
	free(ld);
}

static const struct lfu_stream_ops lfu_dev_ops = {
	.lso_read	= lfu_dev_read,
	.lso_close	= lfu_dev_close,
};

/**
 * scan_device_lfu_rec() - a device stream's record, as llapi_scan_device()
 * would have delivered it
 * @lfu:	the device stream the record was read from
 * @li:		the record, from llapi_scan_chunk_inode()
 * @rec:	filled in; lfsr_name and lfsr_lmv are valid until the next
 *		call, lfsr_lmm and lfsr_linkea while @li's chunk is in the
 *		buffer
 *
 * The record is put back into the object a backend hands over, and built
 * by scan_rec_build(), so the two paths read the bytes alike.  A record
 * with a zero FID is an object without one, named by its inode number.  An
 * object is sent with its linkea only when the demand mask needs it;
 * without it the class is the one a stream sends unless
 * LLAPI_SCAN_F_INTERNAL is set.
 *
 * Return: 0, or -EINVAL for a stream that is not a device's.
 */
int scan_device_lfu_rec(struct llapi_scan *lfu,
			const struct llapi_scan_inode *li,
			struct llapi_scan_rec *rec)
{
	struct lustre_mdt_attrs lma = { 0 };
	struct llapi_scan_obj obj = { 0 };
	enum llapi_scan_class cls;
	struct lfu_dev *ld;
	struct scan_dev *dev;
	bool have_lma;
	unsigned int i;

	if (lfu == NULL || lfu->lf_ops != &lfu_dev_ops || li == NULL ||
	    rec == NULL)
		return -EINVAL;
	ld = lfu->lf_priv;
	dev = &ld->ld_dev;

	obj.so_id = li->li_ino;
	obj.so_mode = li->li_mode;
	obj.so_nlink = li->li_nlink;
	obj.so_uid = li->li_uid;
	obj.so_gid = li->li_gid;
	obj.so_projid = li->li_projid;
	obj.so_rdev = li->li_rdev;
	obj.so_size = li->li_size;
	obj.so_blocks = li->li_blocks;
	obj.so_atime = li->li_atime;
	obj.so_mtime = li->li_mtime;
	obj.so_ctime = li->li_ctime;
	obj.so_btime = li->li_btime;
	obj.so_atime_nsec = li->li_atime_nsec;
	obj.so_mtime_nsec = li->li_mtime_nsec;
	obj.so_ctime_nsec = li->li_ctime_nsec;
	obj.so_btime_nsec = li->li_btime_nsec;
	/*
	 * The inode flags LfuInode.flags can say.  A record does not carry
	 * the mask its backend declared, so this is the ldiskfs backend's,
	 * the only one: a backend that declares fewer bits would need the
	 * stream to carry its mask, or a flag it cannot say would read back
	 * as not set.  LUSTRE_ENCRYPT_FL, which lfu_dev_inode() also sends,
	 * is the LMA's, and scan_rec_build() reads it from there.
	 */
	if (!ld->ld_partial || (li->li_valid & LFU_ATTR_BIT(LFU_ATTR_FLAGS)))
		obj.so_attrs_mask = STATX_ATTR_IMMUTABLE | STATX_ATTR_APPEND;
	obj.so_flags = li->li_flags & obj.so_attrs_mask;
	if (!ld->ld_partial ||
	    (li->li_valid & LFU_ATTR_BIT(LFU_ATTR_BTIME)))
		obj.so_valid |= LLAPI_SCAN_SO_BTIME;
	if (!ld->ld_partial ||
	    (li->li_valid & LFU_ATTR_BIT(LFU_ATTR_PROJID)))
		obj.so_valid |= LLAPI_SCAN_SO_PROJID;
	for (i = 0; i < ARRAY_SIZE(lfu_dev_xa_ea); i++) {
		enum llapi_scan_xattr xa = lfu_dev_xa_ea[i].xa;
		const struct llapi_scan_data *ea;

		ea = &li->li_ea[lfu_dev_xa_ea[i].ea];
		if (ea->ld_buf == NULL)
			continue;
		obj.so_xattr[xa].sv_buf = ea->ld_buf;
		obj.so_xattr[xa].sv_len = ea->ld_len;
		obj.so_xa_valid |= LLAPI_SCAN_XA_BIT(xa);
	}

	have_lma = scan_decode_lma(&obj, &lma);
	if (ld->ld_ea & LFU_EA_BIT(LFU_EA_LINK))
		cls = scan_classify(&lma, have_lma,
				    dev->sd_tgt_info.tt_flags &
				    LLAPI_SCAN_TGT_MDT,
				    scan_has_link(&obj));
	else
		cls = dev->sd_visible;

	scan_rec_build(dev, ld->ld_rec, &obj, &lma, have_lma, cls, rec);
	/*
	 * The producer's FID, which also covers an IGIF it built.  A zero
	 * one is an object without a FID; li_ino, now lfsr_ino, names it.
	 */
	rec->lfsr_fid = li->li_fid;
	if (fid_is_zero(&li->li_fid))
		rec->lfsr_valid &= ~(__u64)LLAPI_SCAN_FID;
	else
		rec->lfsr_valid |= LLAPI_SCAN_FID;
	return 0;
}

/**
 * scan_device_lfu_open() - open a device as an LFU Object Stream source
 * @device:	block device, image or snapshot holding an MDT or OST
 * @lfu:	the stream; its lf_scan is set, and its lf_info and lf_want
 *		are filled here
 * @lp:		the caller's parameters, already checked
 *
 * Return: 0, or a negative errno as llapi_scan_device() returns one.
 * lfsp_thread_count above 1 is -EINVAL: a stream reads in the caller's
 * thread, and is read in parallel by opening its shards.
 */
int scan_device_lfu_open(const char *device, struct llapi_scan *lfu,
			 const struct llapi_scan_open_param *lp)
{
	const struct llapi_scan_param *sp = lfu->lf_scan;
	struct lfu_dev *ld;
	struct scan_dev *dev;
	__u64 known;
	__u64 n;
	int rc;

	if ((sp->lfsp_flags & ~LLAPI_SCAN_F_KNOWN_DEV) ||
	    sp->lfsp_thread_count > 1)
		return -EINVAL;

	pthread_once(&scan_backend_once, scan_backend_load);
	if (scan_backend == NULL)
		return -ENOTSUP;

	ld = calloc(1, sizeof(*ld));
	if (ld == NULL)
		return -ENOMEM;
	dev = &ld->ld_dev;
	dev->sd_be = scan_backend;
	dev->sd_filter = sp->lfsp_filter;
	dev->sd_data = lfu->lf_scan_data;
	dev->sd_flags = sp->lfsp_flags;
	dev->sd_want = scan_want_widen(sp->lfsp_want != 0 ? sp->lfsp_want :
							    ~0ULL);
	dev->sd_want_xattr = scan_want_xattr(dev->sd_want);
	ld->ld_stats.ss_size = sizeof(ld->ld_stats);

	rc = dev->sd_be->sb_open(device, &dev->sd_tgt, &dev->sd_tgt_info);
	if (rc < 0) {
		scan_open_error(device, rc);
		goto out_free;
	}
	/* as llapi_scan_device(): neither an MDT nor an OST is refused */
	if (!(dev->sd_tgt_info.tt_flags &
	      (LLAPI_SCAN_TGT_MDT | LLAPI_SCAN_TGT_OST))) {
		llapi_error(LLAPI_MSG_ERROR | LLAPI_MSG_NO_ERRNO, -EINVAL,
			    "%s: label '%s' names no MDT or OST", device,
			    dev->sd_tgt_info.tt_label);
		rc = -EINVAL;
		goto out_close;
	}
	rc = scan_check_fsname(device, &dev->sd_tgt_info, sp->lfsp_fsname);
	if (rc != 0)
		goto out_close;

	/* as llapi_scan_device() answers lfsp_got, for this target */
	known = LLAPI_SCAN_WANT_KNOWN_DEV;
	if (dev->sd_tgt_info.tt_flags & LLAPI_SCAN_TGT_MDT)
		known &= ~(__u64)LLAPI_SCAN_WANT_OST_ONLY;
	else
		known &= ~(__u64)LLAPI_SCAN_WANT_MDT_ONLY;
	if (!(dev->sd_tgt_info.tt_flags & LLAPI_SCAN_TGT_INDEX))
		known &= ~(__u64)LLAPI_SCAN_MDT_INDEX;
	lfu->lf_want = dev->sd_want & known;

	if (dev->sd_tgt_info.tt_flags & LLAPI_SCAN_TGT_OST) {
		dev->sd_visible = LLAPI_SCAN_CLS_OST_OBJ;
		lfu->lf_info.lsi_kind = LFU_KIND_OST_OBJECTS;
	} else {
		dev->sd_visible = LLAPI_SCAN_CLS_VISIBLE;
		lfu->lf_info.lsi_kind = LFU_KIND_MDT_INODES;
	}
	snprintf(lfu->lf_info.lsi_target, sizeof(lfu->lf_info.lsi_target),
		 "%s", dev->sd_tgt_info.tt_label);

	/* shard i of n is the i-th n-th of the units, which are disjoint */
	n = lp->lsop_shard_count > 1 ? lp->lsop_shard_count : 1;
	ld->ld_shard_index = lp->lsop_shard_index;
	ld->ld_shard_count = n;
	ld->ld_begin = dev->sd_tgt_info.tt_chunks * ld->ld_shard_index / n;
	ld->ld_end = dev->sd_tgt_info.tt_chunks * (ld->ld_shard_index + 1) /
		     n;
	ld->ld_target = lfu_dev_target_id(&dev->sd_tgt_info);
	/* what the scan reads, of what the consumer selected */
	ld->ld_ea = lfu_dev_ea_want(dev->sd_want, dev->sd_flags) &
		    lfu->lf_eas;
	ld->ld_rec = calloc(1, sizeof(*ld->ld_rec));
	if (ld->ld_rec == NULL) {
		rc = -ENOMEM;
		goto out_close;
	}
	ld->ld_rec->sw_dev = dev;
	ld->ld_partial = lfu->lf_info.lsi_features &
			 LFU_FEATURE_BIT(LFU_FEATURE_PARTIAL_RECORDS);
	/* an inode holds every scalar; li_valid says where one is not */
	lfu->lf_info.lsi_attrs = LFU_ATTRS_ALL;
	lfu->lf_info.lsi_eas = ld->ld_ea;

	rc = dev->sd_be->sb_worker_init(dev->sd_tgt, &ld->ld_bectx);
	if (rc < 0)
		goto out_close;

	lfu->lf_ops = &lfu_dev_ops;
	lfu->lf_priv = ld;
	return 0;

out_close:
	dev->sd_be->sb_close(dev->sd_tgt);
out_free:
	free(ld->ld_rec);
	free(ld);
	return rc;
}

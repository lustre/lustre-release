/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * (C) Copyright 2012 Commissariat a l'energie atomique et aux energies
 *     alternatives
 *
 * Copyright (c) 2016, 2017, Intel Corporation.
 */
/*
 *
 * lustre/utils/lustreapi_internal.h
 *
 * Author: Aurelien Degremont <aurelien.degremont@cea.fr>
 * Author: JC Lafoucriere <jacques-charles.lafoucriere@cea.fr>
 * Author: Thomas Leibovici <thomas.leibovici@cea.fr>
 */

#ifndef _LUSTREAPI_INTERNAL_H_
#define _LUSTREAPI_INTERNAL_H_

#include <assert.h>
#include <dirent.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include <libcfs/util/ioctl.h>
#include <libcfs/util/param.h>

#include <linux/lustre/lustre_idl.h>
#include <linux/lustre/lustre_kernelcomm.h>

#include <lustre/lustreapi.h>

struct cYAML;

int llapi_verify_pin_xattr_object(struct cYAML *yaml);
int llapi_dump_pin_object(struct cYAML *yaml, char *buff, int buflen);
struct cYAML *llapi_read_pin_xattr_object(const char *path);
struct cYAML *llapi_read_pin_xattr_object_fd(int fd);
int llapi_yaml_get_device_index(const char *source);

#define MAX_IOC_BUFLEN	8192
#define MAX_INSTANCE_LEN  32

#define WANT_PATH   0x1
#define WANT_FSNAME 0x2
#define WANT_FD     0x4
#define WANT_INDEX  0x8
#define WANT_ERROR  0x10
#define WANT_DEV    0x20
#define WANT_NID    0x40

/* Define a fixed 4096-byte encryption unit size */
#define LUSTRE_ENCRYPTION_BLOCKBITS   12
#define LUSTRE_ENCRYPTION_UNIT_SIZE   ((size_t)1 << LUSTRE_ENCRYPTION_BLOCKBITS)
#define LUSTRE_ENCRYPTION_MASK        (~(LUSTRE_ENCRYPTION_UNIT_SIZE - 1))

#define OBD_NOT_FOUND	(-1)

/* mount point listings in /proc/mounts */
#ifndef PROC_MOUNTS
#define PROC_MOUNTS "/proc/mounts"
#endif

int get_root_path(int want, char *fsname, int *outfd, char *path, int index,
		  dev_t *dev, char **out_nid);
struct obd_ioctl_data;
int llapi_ioctl_pack(struct obd_ioctl_data *data, char **pbuf, int max_len);
int llapi_ioctl_dev(int dev_id, unsigned int cmd, void *buf);
int llapi_obdname2devno(const char *name);
int llapi_ioctl_unpack(struct obd_ioctl_data *data, char *pbuf, int max_len);
int llapi_mirror_truncate_copy(int fd, unsigned int id, off_t pos);
int sattr_cache_get_defaults(const char *const fsname,
			     const char *const pathname, unsigned int *scount,
			     unsigned int *ssize, unsigned int *soffset);

/*
 * Often when determining the parameter path in sysfs/procfs we
 * are often only interest set of data. This enum gives use the
 * ability to return data of parameters for:
 *
 * FILTER_BY_FS_NAME: a specific file system mount
 * FILTER_BY_PATH:    Using a Lustre file path to determine which
 *		      file system is of interest
 * FILTER_BY_EXACT:   The default behavior. Search the parameter
 *		      path as is.
 */
enum param_filter {
	FILTER_BY_NONE,
	FILTER_BY_EXACT,
	FILTER_BY_FS_NAME,
	FILTER_BY_PATH
};

int get_lustre_param_path(const char *obd_type, const char *filter,
			  enum param_filter type, const char *param_name,
			  glob_t *param);
int get_lustre_param_value(const char *obd_type, const char *filter,
			   enum param_filter type, const char *param_name,
			   char *value, size_t val_len);

static inline int
poolpath(glob_t *pool_path, const char *fsname, char *pathname)
{
	int rc;

	if (fsname != NULL)
		rc = get_lustre_param_path("lov", fsname, FILTER_BY_FS_NAME,
					   "pools", pool_path);
	else
		rc = get_lustre_param_path("lov", pathname, FILTER_BY_PATH,
					   "pools", pool_path);
	return rc;
}

#define LLAPI_LAYOUT_MAGIC 0x11AD1107 /* LLAPILOT */

/* Helper functions for testing validity of stripe attributes. */

static inline bool llapi_stripe_size_is_aligned(uint64_t size)
{
	return (size & (LOV_MIN_STRIPE_SIZE - 1)) == 0;
}

static inline bool llapi_stripe_size_is_too_big(uint64_t size)
{
	return size >= (1ULL << 32);
}

static inline bool llapi_stripe_count_is_valid(int64_t count)
{
	return count >= LLAPI_OVERSTRIPE_COUNT_MAX &&
	       count <= LOV_MAX_STRIPE_COUNT;
}

static inline bool llapi_stripe_index_is_valid(int64_t index)
{
	return index >= -1 && index <= LOV_V1_INSANE_STRIPE_INDEX;
}

static inline bool llapi_dir_stripe_count_is_valid(int64_t count)
{
	return count >= LMV_OVERSTRIPE_COUNT_MAX &&
	       count <= LMV_MAX_STRIPE_COUNT;
}

static inline bool llapi_dir_stripe_index_is_valid(int64_t index)
{
	return index >= -1 && index < LMV_MAX_STRIPE_COUNT;
}

static inline bool llapi_dir_hash_type_is_valid(int64_t hash)
{
	int64_t _hash = hash & LMV_HASH_TYPE_MASK;

	return _hash >= LMV_HASH_TYPE_UNKNOWN && _hash <  LMV_HASH_TYPE_MAX;
}

/*
 * Kernel communication for Changelogs and HSM requests.
 */
int libcfs_ukuc_start(struct lustre_kernelcomm *l, int groups, int rfd_flags);
int libcfs_ukuc_stop(struct lustre_kernelcomm *l);
int libcfs_ukuc_get_rfd(struct lustre_kernelcomm *link);
int libcfs_ukuc_msg_get(struct lustre_kernelcomm *l, char *buf, int maxsize,
			int transport);

enum lctl_param_flags {
	PARAM_FLAGS_YAML_FORMAT		= 0x0001,
	PARAM_FLAGS_SHOW_SOURCE		= 0x0002,
	PARAM_FLAGS_EXTRA_DETAILS	= 0x0004,
	PARAM_FLAGS_EXTRA_IGNORE_ERROR	= 0x0008,
};

int llapi_param_display_value(char *path, int version,
			      enum lctl_param_flags flags, FILE *fp);
int llapi_param_set_value(char *path, char *value, int version,
			  enum lctl_param_flags flags, FILE *fp);

enum get_lmd_info_type {
	GET_LMD_INFO = 1,
	GET_LMD_STRIPE = 2,
};

int get_lmd_info_fd(const char *path, int parentfd, int dirfd,
		    void *lmd_buf, int lmd_len, enum get_lmd_info_type type);

int lov_comp_md_size(struct lov_comp_md_v1 *lcm);
bool lov_comp_md_is_ec(const struct lov_comp_md_v1 *comp_v1);

/*
 * For 'lfs mirror read' RAID0 dump of a parity mirror only (not public).
 * Fold concatenated dump @pos into STRIPE scope @stripe and RAID10 @ec_pos.
 */
int llapi_layout_parity_pos_to_io(struct llapi_layout *layout,
				  uint32_t mirror_id, uint64_t data_size,
				  uint64_t pos, unsigned int *stripe,
				  uint64_t *ec_pos, uint64_t *chunk);

int open_parent(const char *path);

static inline bool is_mgs(void)
{
	glob_t path;
	int rc;

	rc = cfs_get_param_paths(&path, "mgs/MGS/exports");
	if (!rc) {
		cfs_free_param_data(&path);
		return true;
	}

	return false;
}

static inline bool is_mds(void)
{
	glob_t path;
	int rc;

	rc = cfs_get_param_paths(&path, "mdt/*-MDT*/exports");
	if (!rc) {
		cfs_free_param_data(&path);
		return true;
	}

	return false;
}

static inline bool is_oss(void)
{
	glob_t path;
	int rc;

	rc = cfs_get_param_paths(&path, "obdfilter/*-OST*/exports");
	if (!rc) {
		cfs_free_param_data(&path);
		return true;
	}

	return false;
}

static inline bool lmv_is_foreign(__u32 magic)
{
	return magic == LMV_MAGIC_FOREIGN;
}

static inline struct lov_user_md *
lov_comp_entry(struct lov_comp_md_v1 *comp_v1, int ent_idx)
{
	return (struct lov_user_md *)((char *)comp_v1 +
			comp_v1->lcm_entries[ent_idx].lcme_offset);
}

static inline struct lov_user_ost_data_v1 *
lov_v1v3_objects(struct lov_user_md *v1)
{
	if (v1->lmm_magic == LOV_USER_MAGIC_V3)
		return ((struct lov_user_md_v3 *)v1)->lmm_objects;
	else
		return v1->lmm_objects;
}

static inline void
lov_v1v3_pool_name(struct lov_user_md *v1, char *pool_name)
{
	if (v1->lmm_magic == LOV_USER_MAGIC_V3)
		snprintf(pool_name, LOV_MAXPOOLNAME + 1, "%s",
			 ((struct lov_user_md_v3 *)v1)->lmm_pool_name);
	else
		pool_name[0] = '\0';
}

int find_value_cmp(unsigned long long file, unsigned long long limit, int sign,
		   int negopt, unsigned long long margin, bool mds);
int find_comp_end_cmp(unsigned long long end, struct find_param *param);
void validate_printf_str(struct find_param *param);
int param_callback(char *path, llapi_find_cb_t cb_init,
		   llapi_find_cb_t cb_fini, struct find_param *param);
int cb_find_init(char *path, int p, int *dp, struct find_param *param,
		 struct dirent64 *de);
int cb_common_fini(char *path, int p, int *dp, struct find_param *param,
		   struct dirent64 *de);
/* @d keeps its number, but the ENOTTY retry may reopen what it names */
int cb_get_dirstripe(char *path, int d, struct find_param *param);
int get_projid(const char *path, int *fd, mode_t mode, __u32 *projid);

/*
 * The scan record: one object, as lfs find judges it, and what the LFU
 * Object Stream's producers read a namespace walk or a target into before
 * they write chunks (see llapi_scan_open(3)).  Internal to the library:
 * the stream is the public interface.
 */

/*
 * Which fields of struct llapi_scan_rec are set.
 *
 * The low 32 bits name fields of lfsr_stx and are the kernel's STATX_*
 * values, aliased rather than copied so that the two cannot drift.  Their
 * answer is lfsr_stx.stx_mask, where the MDT already put it; lfsr_valid's own
 * low half is reserved and always zero.  So one vocabulary asks for a
 * field and two masks report, each owning the half of the record it
 * describes rather than both describing the same field twice.
 */
#define LLAPI_SCAN_TYPE		((__u64)STATX_TYPE)  /* S_IFMT of stx_mode */
#define LLAPI_SCAN_MODE		((__u64)STATX_MODE)
#define LLAPI_SCAN_NLINK	((__u64)STATX_NLINK)
#define LLAPI_SCAN_UID		((__u64)STATX_UID)
#define LLAPI_SCAN_GID		((__u64)STATX_GID)
#define LLAPI_SCAN_ATIME	((__u64)STATX_ATIME)
#define LLAPI_SCAN_MTIME	((__u64)STATX_MTIME)
#define LLAPI_SCAN_CTIME	((__u64)STATX_CTIME)
#define LLAPI_SCAN_SIZE		((__u64)STATX_SIZE)
#define LLAPI_SCAN_BLOCKS	((__u64)STATX_BLOCKS)
#define LLAPI_SCAN_BTIME	((__u64)STATX_BTIME)
/* The whole of that half, whether this API has a name for the bit or not. */
#define LLAPI_SCAN_STATX_MASK	0x00000000ffffffffULL

/*
 * The high half is this API's own, and is what lfsr_valid reports.
 *
 * STATX_INO is deliberately not among the aliases above: LLAPI_SCAN_INO
 * below is the object's id on the target it was read from, and stx_ino is
 * the client's inode number for the same object.  Two different numbers
 * cannot share one bit.
 */
#define LLAPI_SCAN_FID		0x0000000100000000ULL
/* stx_attributes, masked by stx_attributes_mask; statx has no bit for it */
#define LLAPI_SCAN_ATTRS	0x0000000200000000ULL
/*
 * lfsr_lmm.  For a directory this is the *default* layout new files under
 * it inherit, never a layout of its own, and it carries no objects.  A
 * directory with no default layout of its own has none, as in a device
 * scan, except through the V1 ioctl of an old client, which reports the
 * filesystem root's default instead.
 */
#define LLAPI_SCAN_LAYOUT	0x0000000400000000ULL
/* costs an open per regular file: gathered only when named in lfsp_want */
#define LLAPI_SCAN_MDT_INDEX	0x0000000800000000ULL
/* the directory stripe, lfsr_lmv */
#define LLAPI_SCAN_LMV		0x0000001000000000ULL
/*
 * lfsr_lmv is a struct lmv_foreign_md, not an lmv_user_md.  Set only with
 * LLAPI_SCAN_LMV, and asking for it asks for that too.  A consumer that
 * reads lum_stripe_count or lum_stripe_offset without checking it gets
 * lfm_length and lfm_type.
 */
#define LLAPI_SCAN_LMV_FOREIGN	0x0000002000000000ULL
/*
 * A striped directory's shard, whose trusted.lmv is LMV_MAGIC_STRIPE: an
 * object with a linkea of its own -- name "<DFID>:<index>", parent the
 * master -- that is not a directory the filesystem has a path for.  Set
 * without LLAPI_SCAN_LMV, there being no lmv_user_md form of it, and only
 * by a scan of a target: a namespace walk never sees a shard.  A consumer
 * composing pathnames steps over it to the master, as mdt_path_current()
 * does.
 */
#define LLAPI_SCAN_LMV_SHARD	0x0000800000000000ULL
/*
 * lfsr_stx.stx_size/stx_blocks hold a lazy SOM value, which is why stx_mask
 * does not claim the field: the number is there and it is the MDT's
 * approximation, not a glimpse.
 */
#define LLAPI_SCAN_LAZY_SIZE	0x0000004000000000ULL
#define LLAPI_SCAN_LAZY_BLOCKS	0x0000008000000000ULL
/* costs an open per object on a namespace scan: named in lfsp_want or not
 * gathered, as for LLAPI_SCAN_MDT_INDEX.  A scanner reading a target's
 * inodes directly answers it for free, which is what the demand mask is
 * for: the same field is not the same cost to every scanner.
 */
#define LLAPI_SCAN_PROJID	0x0000010000000000ULL
/* lfsr_hsm_states and lfsr_hsm_archive_id.  A namespace scan pays an ioctl per
 * object for these; a scan of a target reads them from trusted.hsm.
 */
#define LLAPI_SCAN_HSM		0x0000020000000000ULL
/*
 * The object as the target holds it: its id there, the parent and name its
 * linkea records, and its LMA.
 */
#define LLAPI_SCAN_INO		0x0000040000000000ULL	/* lfsr_ino */
#define LLAPI_SCAN_PARENT	0x0000080000000000ULL	/* lfsr_parent_fid */
#define LLAPI_SCAN_LINKEA	0x0000100000000000ULL	/* lfsr_linkea */
#define LLAPI_SCAN_LMA		0x0000200000000000ULL	/* lfsr_lma_* */
#define LLAPI_SCAN_CLASS	0x0000400000000000ULL	/* lfsr_class */
#define LLAPI_SCAN_OWNER	0x0001000000000000ULL	/* lfsr_owner_fid */
#define LLAPI_SCAN_NAME		0x0020000000000000ULL	/* lfsr_name */
/*
 * A directory whose entries' names are encrypted, from its fscrypt context:
 * the bit is the whole answer, as LLAPI_SCAN_LMV_SHARD's is.
 */
#define LLAPI_SCAN_NAMES_ENC	0x0040000000000000ULL

/* Fields the scanner can answer without touching the MDT. */
#define LLAPI_SCAN_DIRENT_MASK	(LLAPI_SCAN_TYPE | LLAPI_SCAN_NAME)

/**
 * enum llapi_scan_class - what an object is, for a scanner that sees them all
 *
 * Besides the objects a client can name, a target holds the ones the
 * filesystem keeps for itself, and a consumer that acts on what it is
 * given has to be able to tell them apart.
 */
enum llapi_scan_class {
	LLAPI_SCAN_CLS_VISIBLE = 0,	/* reachable from the namespace */
	LLAPI_SCAN_CLS_INTERNAL = 1,	/* the OSD's own object */
	LLAPI_SCAN_CLS_OST_OBJ = 2,	/* an OST data object */
	LLAPI_SCAN_CLS_AGENT = 3,	/* DNE agent inode: a remote entry's
					 * local stand-in (LMAI_AGENT)
					 */
	/*
	 * no LMA.  lfsr_fid is the IGIF the inode number and its generation
	 * make, but only on MDT0000: nowhere else is that the FID such an
	 * object has, and LLAPI_SCAN_FID is clear instead.
	 */
	LLAPI_SCAN_CLS_NO_LMA = 4,
	LLAPI_SCAN_CLS_BAD = 5,		/* LMA has an unknown incompat bit */
	/*
	 * in PENDING: an open-unlinked file, or a volatile one a migrate,
	 * resync or HSM restore is using.  It keeps a link and a FID, so it
	 * would otherwise read as visible, but no name reaches it.
	 */
	LLAPI_SCAN_CLS_ORPHAN = 6,
	LLAPI_SCAN_CLS_MAX = 7
};

/* entries in ss_class, fixed so the struct can grow after it */
#define LLAPI_SCAN_CLS_SLOTS	16

/**
 * struct llapi_scan_rec - one scanned object
 *
 * Valid only for the duration of the callback it is passed to.  lfsr_path,
 * lfsr_name, lfsr_lmm and lfsr_lmv point into scanner-owned memory and must
 * be copied by a consumer that keeps them.
 *
 * The pointer fields carry their own answer: lfsr_path is NULL where no
 * namespace was walked, and lfsr_name is NULL where no name was recovered
 * or, on a device scan, LLAPI_SCAN_NAME was not asked for.
 * A path is not a scan's to invent.
 *
 * This is an in-process record and not a serialization.  It holds pointers
 * into scanner-owned memory and open descriptors, so it cannot be written to
 * a file, sent over a network or passed across the kernel boundary: the
 * Object Stream, which can, is a separate flat encoding of the same
 * information and not this structure.
 *
 * Fields are only ever appended, and one a scanner cannot answer for leaves
 * its bit clear rather than reading as zero, so the record grows without
 * breaking a consumer built against an older definition of it.  An object
 * that is a mirror of another, which LMR (LU-16742, LU-17820) will make
 * possible, is not distinguishable here yet; when there is a flag for it, it
 * arrives that way too.
 */
struct llapi_scan_rec {
	/*
	 * What stat(2) answers for, in the form the MDT already uses.
	 * stx_mask says which of its fields are set, except stx_attributes,
	 * which statx gives no mask bit and LLAPI_SCAN_ATTRS covers.
	 *
	 * Embedded rather than unpacked into fields of our own: the MDT
	 * ioctl fills a statx already and lfs find's predicates read one, so
	 * a record between them that is neither costs a conversion each way
	 * and loses what it cannot carry -- the timestamps here are whole
	 * struct statx_timestamp, though tv_nsec is 0 until the MDT reports
	 * nanoseconds.
	 *
	 * First, so that a record is a struct statx to anything that takes
	 * one and &rec->lfsr_stx is not the only way to say so.  That puts
	 * every field below at an offset sizeof(struct statx) decides, which
	 * is why liblustreapi_scan.c asserts both that this field starts the
	 * record and that the statx is still the 256 bytes it has been since
	 * Linux 4.11: a statx that grew would move the rest of this struct
	 * under a consumer already built against it, and lfsr_size cannot
	 * report that a field moved.
	 */
	lstatx_t		 lfsr_stx;
	__u32			 lfsr_size;	/* sizeof(*rec) */
	__u32			 lfsr_lmmsize;	/* bytes at lfsr_lmm */
	/* the LLAPI_SCAN_* bits above LLAPI_SCAN_STATX_MASK; the rest of
	 * the answer is lfsr_stx.stx_mask
	 */
	__u64			 lfsr_valid;
	struct lu_fid		 lfsr_fid;
	const char		*lfsr_path;	/* path as walked */
	const char		*lfsr_name;	/* basename within lfsr_path */
	__u32			 lfsr_projid;
	__u32			 lfsr_mdt_index;
	__u32			 lfsr_lmvsize;	/* bytes at lfsr_lmv */
	/*
	 * Three __u32 precede the pointer below, so name the fourth rather
	 * than leave the compiler's hole unnamed: these bytes are already
	 * inside lfsr_size, and a field carved out of them later can only be
	 * used if a consumer could not have been reading something else
	 * there.  Zero until then.
	 */
	__u32			 lfsr_padding;
	const struct lov_user_md *lfsr_lmm;	/* raw layout, or NULL */
	/*
	 * The directory stripe, in the lmv_user_md form unless
	 * LLAPI_SCAN_LMV_FOREIGN says otherwise: a foreign LMV has no such
	 * form and is delivered as the struct lmv_foreign_md it is, which
	 * is what that bit is for.
	 *
	 * The shard FIDs may be absent, naming a stripe needing an MDT
	 * index and so an FLD lookup, so lum_objects[] is measured by
	 * lfsr_lmvsize and never by lum_stripe_count: the count is the
	 * directory's real one either way, and the two sizes differ by 24
	 * bytes a stripe.
	 */
	const struct lmv_user_md *lfsr_lmv;	/* dir stripe, or NULL */
	/* open parent dir, or -1 */
	__s32			 lfsr_parent_fd;
	/* an open fd on the object if the scan holds one, else -1 */
	__s32			 lfsr_fd;
	/* enum hsm_states, HS_* */
	__u32			 lfsr_hsm_states;
	__u32			 lfsr_hsm_archive_id;
	/* from here on, the object as the target holds it */
	__u64			 lfsr_ino;	/* object id on the target */
	/* first linkea parent */
	struct lu_fid		 lfsr_parent_fid;
	const void		*lfsr_linkea;	/* raw trusted.link */
	/* bytes at lfsr_linkea */
	__u32			 lfsr_linkeasize;
	__u32			 lfsr_class;	/* enum llapi_scan_class */
	__u32			 lfsr_lma_compat;	/* LMAC_* */
	__u32			 lfsr_lma_incompat; /* LMAI_* */
	/*
	 * The MDT FID of the file an OST data object belongs to, from the
	 * object's own trusted.fid, or from trusted.lma where there is none
	 * (an OST with 256-byte inodes).  It is what names such an object: its
	 * own FID is an OST-sequence one, which resolves only by asking the
	 * OST that holds it -- and a scan of a target reads it precisely
	 * when that target is out of service.  The owner resolves against
	 * the MDT instead, which is up.
	 *
	 * The stripe index is not carried: filter_fid keeps it in
	 * ff_parent's f_ver, which this field zeroes so it is a FID a
	 * lookup accepts.
	 */
	/* with LLAPI_SCAN_OWNER */
	struct lu_fid		 lfsr_owner_fid;
};

/**
 * struct llapi_scan_stats - what a scan did, filled in on return
 *
 * A scan of a live target skips objects it cannot trust rather than
 * reporting them wrong, so the count of what it dropped is part of its
 * answer and not a diagnostic.  ss_size must be set to sizeof(*stats).
 *
 * Every object the scan looked at is accounted for exactly once, so on a
 * completed scan ss_seen == ss_filtered + ss_skipped + sum(ss_class).
 * ss_class has LLAPI_SCAN_CLS_SLOTS entries, more than there are classes,
 * so a class added later does not move a counter added after ss_class.
 * Entries from LLAPI_SCAN_CLS_MAX on are zero.
 * ss_emitted is not a fourth part of that sum: it counts the records the
 * callback was handed, which is the ss_class entries that are the
 * target's own subject matter, plus the rest when
 * LLAPI_SCAN_F_INTERNAL is set.
 */
struct llapi_scan_stats {
	__u32			 ss_size;
	__u32			 ss_padding;
	__u64			 ss_seen;	/* objects examined */
	__u64			 ss_emitted;	/* records delivered */
	__u64			 ss_skipped;	/* unreadable or inconsistent */
	__u64			 ss_filtered;	/* rejected by lfsp_filter */
	__u64			 ss_class[LLAPI_SCAN_CLS_SLOTS];
};

/* struct llapi_scan_param flags (lfsp_flags). */
#define LLAPI_SCAN_F_STOP_ON_ERROR	0x00000001ULL
/* deliver objects that are not namespace-visible, which a scan of a target's
 * own objects otherwise keeps to itself (see enum llapi_scan_class)
 */
#define LLAPI_SCAN_F_INTERNAL		0x00000002ULL

/**
 * llapi_scan_cb_t - consumer callback
 *
 * Called once per object.  Return 0 to continue the scan; any other value
 * stops it and is returned to the caller of scan_namespace().  With more
 * than one scan thread this is called concurrently and must be
 * thread-safe.
 *
 * As lfsp_filter it is called before any I/O on the object, so the record
 * carries only what the scan already had: the directory entry for a
 * namespace walk, the object's own inode for a scan of a target.
 *
 * There the return values are 0 to gather and deliver the object, 1 to skip
 * it without gathering (descent into a directory is unaffected), and
 * negative to stop the scan.
 */
typedef int (*llapi_scan_cb_t)(const struct llapi_scan_rec *rec, void *data);

/**
 * struct llapi_scan_param - how to scan
 *
 * lfsp_size must be set to sizeof(struct llapi_scan_param), and the caller
 * must own that many bytes, because the library reads them.  A caller
 * built against an older, shorter definition of the structure works: the
 * fields it did not know about read as zero.  A longer one works too, as
 * long as the bytes past the end of this library's definition are zero --
 * which is the caller saying it set no field this library could not
 * honour -- and is refused with -EINVAL when any of them is not.
 *
 * So the size is not a version number.  An application built against a
 * newer header runs against an older library for as long as it asks only
 * for what that library has, and a field appended here does not break the
 * applications that do not use it.
 *
 * An lfsp_flags bit this library does not define is refused with -EINVAL:
 * setting a flag does not change lfsp_size, so this is what keeps a newer
 * caller's flag from being silently ignored.  lfsp_want is the other case
 * and is not refused -- a field is asked for, not commanded, and what is
 * answered comes back through lfsp_got.
 * lfsp_padding must be zero, which is what lets a field be carved out of
 * it later: those bytes are already counted in lfsp_size, so a caller
 * setting one would otherwise be ignored without a word.
 *
 * lfsp_filter is a callback, which is what an in-process consumer needs.  A
 * filter that has to cross a process, network or kernel boundary has to be
 * data rather than a function, and is expected to arrive as a field beside
 * this one rather than as a change to it.
 *
 * lfsp_want is the demand mask: which LLAPI_SCAN_* fields the consumer will
 * read.  0 means the scanner's own default, and the two are not the same
 * -- what each leaves out is what costs it I/O.  A field not asked for
 * may still arrive.
 */
struct llapi_scan_param {
	__u32			 lfsp_size;
	/*
	 * How far below the start point to walk, as find(1) counts: 1 is
	 * the start point and its children, 2 their children in turn.  0
	 * is unlimited, so a walk of the start point alone is not asked
	 * for here.
	 */
	__u32			 lfsp_max_depth;
	__u64			 lfsp_flags;	/* LLAPI_SCAN_F_* */
	__u64			 lfsp_want;	/* LLAPI_SCAN_*; 0: all */
	llapi_scan_cb_t		 lfsp_filter;	/* pre-I/O filter, or NULL */
	/* 0 or 1: the caller's own thread */
	__u8			 lfsp_thread_count;
	__u8			 lfsp_padding[7];	/* must be zero */
	/*
	 * Filled before the first record with the subset of lfsp_want this
	 * scan will answer for, or NULL if the caller does not want to know.
	 * An out-parameter reached through a pointer, as lfsp_stats is,
	 * because the parameter block itself is const to the scan.
	 *
	 * Per scan and not a property of the library: what a scan can answer
	 * depends on which entry point it is and on the target it opened --
	 * an OST answers LLAPI_SCAN_OWNER where an MDT answers
	 * LLAPI_SCAN_LMV -- so this is the answer for the scan actually
	 * being run.  A bit the library does not define, or this scan cannot
	 * answer for, is dropped rather than refused, so a caller built
	 * against a newer header may ask for more than it gets.  Where
	 * lfsp_want is 0, meaning the scanner's own default, lfsp_got reports
	 * what that default came to.
	 */
	__u64			*lfsp_got;
	/* filled in when the scan ends.  NULL: not wanted */
	struct llapi_scan_stats	*lfsp_stats;
	/*
	 * The filesystem the caller means to resolve this target's FIDs
	 * against, as llapi_search_fsname(3) answers for its mount.  The scan
	 * refuses a target whose label names another one; NULL leaves it
	 * unchecked, which is the old behaviour.
	 *
	 * There is no way to make this test afterwards.  FID sequences are
	 * not unique across filesystems -- FID_SEQ_ROOT is a constant and
	 * every controller starts from FID_SEQ_NORMAL -- so a lookup on the
	 * wrong mount succeeds and answers with that filesystem's pathname.
	 * Only the scan sees the target's label, so only the scan can say no.
	 */
	const char		*lfsp_fsname;
};

int scan_namespace(const char *path, const struct llapi_scan_param *sp,
		   llapi_scan_cb_t cb, void *data);

/* liblustreapi_scan.c: the record front-end lfs find shares with the scanner */
/* the shortest struct llapi_scan_param a scan will act on: everything up to
 * and including the demand mask.  Anything after it may be missing, and is
 * read as zero.
 */
#define LLAPI_SCAN_PARAM_MIN_SIZE					\
	((__u32)(offsetof(struct llapi_scan_param, lfsp_want) +		\
		 sizeof(((struct llapi_scan_param *)0)->lfsp_want)))
/* and the longest: no definition of the struct will reach a page, so a size
 * past it is a caller's mistake, refused before its tail is read
 */
#define LLAPI_SCAN_PARAM_MAX_SIZE	4096
/* every lfsp_flags bit a namespace scan knows.  One mask per scanner, so that
 * a flag only one of them can act on cannot be quietly accepted by the other.
 * The exception is LLAPI_SCAN_F_STOP_ON_ERROR, which a device scan
 * accepts and ignores.
 * Deliberately not public: a caller that built against an "all flags" value
 * would mean a different set of bits by it than the library it is linked
 * against.
 */
#define LLAPI_SCAN_F_KNOWN_NS	(LLAPI_SCAN_F_STOP_ON_ERROR)
/* a device scan knows those, and the ones only it can act on */
#define LLAPI_SCAN_F_KNOWN_DEV	(LLAPI_SCAN_F_KNOWN_NS |		\
				 LLAPI_SCAN_F_INTERNAL)
/* and the shortest struct llapi_scan_stats a scan will write back */
#define LLAPI_SCAN_STATS_MIN_SIZE					\
	((__u32)(offsetof(struct llapi_scan_stats, ss_seen) +		\
		 sizeof(((struct llapi_scan_stats *)0)->ss_seen)))
/*
 * The smallest struct llapi_scan_info, _summary and _reply a caller may
 * pass: each as first released, so that a program built against that
 * header keeps working as the structures grow.  The reply's summary is its
 * last field, so the reply grows with it.
 */
#define LLAPI_SCAN_INFO_MIN_SIZE					\
	((__u32)(offsetof(struct llapi_scan_info, lsi_target) +		\
		 sizeof(((struct llapi_scan_info *)0)->lsi_target)))
#define LLAPI_SCAN_SUMMARY_MIN_SIZE					\
	((__u32)(offsetof(struct llapi_scan_summary, lss_filtered) +	\
		 sizeof(((struct llapi_scan_summary *)0)->lss_filtered)))
#define LLAPI_SCAN_REPLY_MIN_SIZE					\
	((__u32)(offsetof(struct llapi_scan_reply, lsr_summary) +	\
		 LLAPI_SCAN_SUMMARY_MIN_SIZE))
/*
 * What a namespace scan has to reach the MDT for.  The rest of what it can
 * answer for comes from the directory entry and is LLAPI_SCAN_DIRENT_MASK,
 * which lfsp_filter runs against.  Enumerated rather
 * than derived from "every bit up to the last one defined", so that a
 * field added for a scanner reading a device directly does not silently
 * become a field this one claims to fill.
 *
 * LLAPI_SCAN_LMV_FOREIGN is here because the gather sets it, and a mask
 * that did not name it would have scan_param_report_got() promise less
 * than the scan delivers.  Asked for alone it brings LLAPI_SCAN_LMV with
 * it: see scan_want_widen().
 *
 * STATX_INO is named here rather than through an alias: the ioctl fills
 * stx_ino, and nothing else does, so a demand mask of STATX_INO alone has
 * to reach the MDT.  LLAPI_SCAN_STATX_MASK promises the whole low half,
 * named or not, so asking for it alone is legal.
 */
#define LLAPI_SCAN_MDT_MASK	(LLAPI_SCAN_FID | LLAPI_SCAN_MODE |	\
				 ((__u64)STATX_INO) |			\
				 LLAPI_SCAN_NLINK | LLAPI_SCAN_UID |	\
				 LLAPI_SCAN_GID | LLAPI_SCAN_SIZE |	\
				 LLAPI_SCAN_BLOCKS | LLAPI_SCAN_ATIME |	\
				 LLAPI_SCAN_MTIME | LLAPI_SCAN_CTIME |	\
				 LLAPI_SCAN_BTIME | LLAPI_SCAN_ATTRS |	\
				 LLAPI_SCAN_LAYOUT | LLAPI_SCAN_LMV |	\
				 LLAPI_SCAN_LMV_FOREIGN |		\
				 LLAPI_SCAN_MDT_INDEX |			\
				 LLAPI_SCAN_PROJID |			\
				 LLAPI_SCAN_HSM |			\
				 LLAPI_SCAN_LAZY_SIZE |			\
				 LLAPI_SCAN_LAZY_BLOCKS)
/*
 * Which lfsp_want bits scan_namespace() can answer for, and not
 * public: a caller that built against an "everything" value would mean a
 * different set of bits by it than the library it is linked against.
 *
 * A bit outside it is dropped rather than refused (see lfsp_got), so
 * this is what the scanner may fill and nothing more.
 * Enumerated from the fields the gather actually sets.
 */
#define LLAPI_SCAN_WANT_KNOWN_NS	(LLAPI_SCAN_DIRENT_MASK |	\
					 LLAPI_SCAN_MDT_MASK)

/*
 * How much of the caller's struct to copy: whole fields only.
 *
 * lfsp_size is the caller's, and a size that stops inside a field leaves it
 * neither the caller's value nor zero.  lfsp_filter is where that bites: it
 * is a function pointer the scan then calls, and the range test alone does
 * not catch it, lfsp_filter ending at 32 where the minimum is 24, so 25..31
 * passes.  Every pointer this struct gains later is the same case.
 *
 * Rounded down rather than refused, because a short size is already how a
 * caller says "this field is missing" -- one that stops mid-field is the
 * same statement made imprecisely, and the field it stops in is exactly the
 * one to drop.
 */
static inline __u32 scan_param_whole(__u32 size)
{
#define SCAN_PF_END(f)							\
	((__u32)(offsetof(struct llapi_scan_param, f) +			\
		 sizeof(((struct llapi_scan_param *)0)->f)))
	static const __u32 ends[] = {
		SCAN_PF_END(lfsp_want), SCAN_PF_END(lfsp_filter),
		SCAN_PF_END(lfsp_thread_count), SCAN_PF_END(lfsp_padding),
		SCAN_PF_END(lfsp_got),
		SCAN_PF_END(lfsp_stats), SCAN_PF_END(lfsp_fsname),
	};
	static_assert(SCAN_PF_END(lfsp_fsname) ==
		      sizeof(struct llapi_scan_param),
		      "a field was added without a row in ends[]");
#undef SCAN_PF_END
	__u32 whole = ends[0];
	unsigned int i;

	for (i = 0; i < sizeof(ends) / sizeof(ends[0]); i++)
		if (ends[i] <= size)
			whole = ends[i];

	return whole;
}

/*
 * The same, for struct llapi_scan_stats, which a caller also sizes with its
 * own ss_size.  Rounding down to a whole counter matters more here than it
 * looks: an ss_size that stops inside one -- 20 passes
 * LLAPI_SCAN_STATS_MIN_SIZE and lands in the middle of ss_emitted -- would
 * otherwise leave the caller the low half of a number and its own bytes in
 * the high half, which is neither the library's value nor zero.
 */
static inline __u32 scan_stats_whole(__u32 size)
{
#define SCAN_SF_END(f)							\
	((__u32)(offsetof(struct llapi_scan_stats, f) +			\
		 sizeof(((struct llapi_scan_stats *)0)->f)))
	static const __u32 ends[] = {
		SCAN_SF_END(ss_padding), SCAN_SF_END(ss_seen),
		SCAN_SF_END(ss_emitted), SCAN_SF_END(ss_skipped),
		SCAN_SF_END(ss_filtered), SCAN_SF_END(ss_class),
	};
	static_assert(LLAPI_SCAN_CLS_MAX <= LLAPI_SCAN_CLS_SLOTS,
		      "ss_class has no room for a new class");
	static_assert(SCAN_SF_END(ss_class) ==
		      sizeof(struct llapi_scan_stats),
		      "a counter was added without a row in ends[]");
	const __u32 class_start = SCAN_SF_END(ss_filtered);
#undef SCAN_SF_END
	__u32 whole = ends[0];
	unsigned int i;

	for (i = 0; i < sizeof(ends) / sizeof(ends[0]); i++)
		if (ends[i] <= size)
			whole = ends[i];

	/* inside ss_class, keep each whole element the caller has room for */
	if (whole == class_start && size > class_start)
		whole += (size - class_start) / sizeof(__u64) * sizeof(__u64);

	return whole;
}

/*
 * The reserved bytes are documented must-be-zero, so that a field carved
 * out of them later cannot be set by a newer caller and silently ignored
 * here: they are already inside lfsp_size, which is what catches an
 * appended field.
 */
static inline bool scan_param_padding_ok(const struct llapi_scan_param *sp)
{
	unsigned int i;

	for (i = 0; i < sizeof(sp->lfsp_padding); i++)
		if (sp->lfsp_padding[i] != 0)
			return false;

	return true;
}

/*
 * Take the caller's parameter block, whatever version of the struct it was
 * built against, and say whether this library can act on it.
 *
 * A shorter block than ours is the easy half: the fields it stops before
 * read as zero, which is what a caller built against an older header means
 * by not having them.  A longer one is the interoperability case -- an
 * application built against a newer header, running against this library --
 * and it is accepted as long as every byte past the end of our definition
 * is zero.  That is the caller demonstrating it set no field we could not
 * honour; one that did set such a field is refused, which is the same
 * answer an undefined lfsp_flags bit gets and for the same reason.
 *
 * Reading those bytes takes the caller at its word that lfsp_size describes
 * memory it owns, as every size-carrying interface does, up to
 * LLAPI_SCAN_PARAM_MAX_SIZE.
 *
 * The demand mask is not policed here.  A want bit this library does not
 * know is not an error -- it is dropped, and lfsp_got reports the rest --
 * because a field is asked for, where a flag is commanded.
 */
static inline int scan_param_copyin(struct llapi_scan_param *dst,
				    const struct llapi_scan_param *src,
				    __u64 known_flags)
{
	const unsigned char *tail;
	__u32 i;

	memset(dst, 0, sizeof(*dst));

	if (src->lfsp_size < LLAPI_SCAN_PARAM_MIN_SIZE ||
	    src->lfsp_size > LLAPI_SCAN_PARAM_MAX_SIZE)
		return -EINVAL;
	if (src->lfsp_flags & ~known_flags)
		return -EINVAL;

	if (src->lfsp_size > (__u32)sizeof(*dst)) {
		tail = (const unsigned char *)src + sizeof(*dst);
		for (i = 0; i < src->lfsp_size - (__u32)sizeof(*dst); i++)
			if (tail[i] != 0)
				return -EINVAL;
		memcpy(dst, src, sizeof(*dst));
	} else {
		memcpy(dst, src, scan_param_whole(src->lfsp_size));
	}
	/* ours from here on, whatever the caller's was */
	dst->lfsp_size = sizeof(*dst);

	if (!scan_param_padding_ok(dst))
		return -EINVAL;

	return 0;
}

/*
 * What a scan will answer for, reported to the caller before the first
 * record.  @known is the entry point's mask, already narrowed to the
 * target where the scan knows it.  A bit here says the scan may fill the
 * field, not that any one object has it: an object with no project id
 * still leaves LLAPI_SCAN_PROJID clear in lfsr_valid.
 */
/*
 * LLAPI_SCAN_LMV_FOREIGN describes lfsr_lmv, so asking for it asks for that.
 * LLAPI_SCAN_LMV_SHARD does not: a shard has no lfsr_lmv, and the device
 * scanner reads trusted.lmv for it without LLAPI_SCAN_LMV.
 */
static inline __u64 scan_want_widen(__u64 want)
{
	if (want & LLAPI_SCAN_LMV_FOREIGN)
		want |= LLAPI_SCAN_LMV;
	return want;
}

static inline void scan_param_report_got(const struct llapi_scan_param *sp,
					 __u64 want, __u64 known)
{
	if (sp != NULL && sp->lfsp_got != NULL)
		*sp->lfsp_got = want & known;
}

/* what scan_namespace() gathers when lfsp_want is 0: everything,
 * except the fields that cost an ioctl or an open per object and have to
 * be named.
 */
#define LLAPI_SCAN_WANT_DEFAULT						\
	(~0ULL & ~(LLAPI_SCAN_MDT_INDEX | LLAPI_SCAN_PROJID |		\
		   LLAPI_SCAN_HSM))

/*
 * And what a device scan can answer for, which is not the same set:
 * a scan of a target reads the object itself, so it answers for fields a
 * walk pays an ioctl or an open for, and for the class and linkea a
 * namespace has no need of.  Narrowed again by what the target turns out
 * to be -- only an MDT has a layout or a directory stripe, only an OST an
 * owner -- so lfsp_got is answered for the scan actually being run.
 */
#define LLAPI_SCAN_WANT_KNOWN_DEV					\
	(LLAPI_SCAN_TYPE | LLAPI_SCAN_MODE | LLAPI_SCAN_NLINK |		\
	 LLAPI_SCAN_UID | LLAPI_SCAN_GID | LLAPI_SCAN_ATIME |		\
	 LLAPI_SCAN_MTIME | LLAPI_SCAN_CTIME | LLAPI_SCAN_BTIME |	\
	 LLAPI_SCAN_SIZE | LLAPI_SCAN_BLOCKS | LLAPI_SCAN_ATTRS |	\
	 LLAPI_SCAN_LAZY_SIZE | LLAPI_SCAN_LAZY_BLOCKS |		\
	 LLAPI_SCAN_FID | LLAPI_SCAN_LAYOUT | LLAPI_SCAN_LMV |		\
	 LLAPI_SCAN_LMV_FOREIGN | LLAPI_SCAN_LMV_SHARD |		\
	 LLAPI_SCAN_MDT_INDEX | LLAPI_SCAN_PROJID | LLAPI_SCAN_HSM |	\
	 LLAPI_SCAN_INO | LLAPI_SCAN_PARENT | LLAPI_SCAN_LINKEA |	\
	 LLAPI_SCAN_LMA | LLAPI_SCAN_CLASS |				\
	 LLAPI_SCAN_OWNER | LLAPI_SCAN_NAME | LLAPI_SCAN_NAMES_ENC)
/* and what only one kind of target has, so a scan of the other never
 * answers for it: the layout, the directory stripe, the HSM state, the lazy
 * SOM size, the MDT index and the linkea with the name and parent it holds
 * are the MDT's, and an OST data object's owner is the OST's.
 */
#define LLAPI_SCAN_WANT_MDT_ONLY					\
	(LLAPI_SCAN_LAYOUT | LLAPI_SCAN_LMV | LLAPI_SCAN_LMV_FOREIGN |	\
	 LLAPI_SCAN_LMV_SHARD | LLAPI_SCAN_HSM |			\
	 LLAPI_SCAN_LAZY_SIZE | LLAPI_SCAN_LAZY_BLOCKS |		\
	 LLAPI_SCAN_MDT_INDEX | LLAPI_SCAN_LINKEA | LLAPI_SCAN_PARENT |	\
	 LLAPI_SCAN_NAME | LLAPI_SCAN_NAMES_ENC)
#define LLAPI_SCAN_WANT_OST_ONLY	(LLAPI_SCAN_OWNER)

void scan_rec_dirent(struct llapi_scan_rec *rec, const char *path,
		     int p, int d, const struct dirent64 *de);
int scan_rec_gather_begin(struct find_param *param, char *path, int d,
			  __u64 want, bool *have_lmv);
int scan_rec_gather_finish(struct find_param *param, char *path, int p,
			   int d, int *fdp, __u64 want, bool have_lmv,
			   struct llapi_scan_rec *rec);
int scan_rec_gather(struct find_param *param, char *path, int p,
		    int d, int *fdp, __u64 want,
		    struct llapi_scan_rec *rec);
/* liblustreapi_layout.c: a layout as it is on disk, in host order */
void layout_swab_lov_user_md(struct lov_user_md *lum, int lum_size);
int layout_ost_fid_get(const struct llapi_layout *layout,
		       uint64_t stripe_number, struct lu_fid *fid);

/*
 * struct scan_tgt_check - what a target has to be, for a caller that cannot
 * use the other kind: answered from the label the scan's own open reads.
 */
struct scan_tgt_check {
	__u32	 tc_tgt_flags;	/* LLAPI_SCAN_TGT_* it has to carry; 0: any */
	int	 tc_rc;		/* what the call fails with otherwise */
	bool	*tc_refused;	/* out or NULL: set when tc_rc was returned */
	char	*tc_label;	/* out or NULL: the target's label, 64 bytes */
	/* out or NULL: ROOT's FID, an IGIF on a filesystem from before 2.4,
	 * set before any object is delivered
	 */
	struct lu_fid *tc_root;
};

/* liblustreapi_scan_names.c: a target scan's pathnames, as it goes */
struct scan_names;
struct scan_name_cand {
	struct lu_fid	 snc_parent;	/* NULL name: the OST object's owner */
	const char	*snc_name;
};
/* print @blob, the output of one match, with @path where it goes */
typedef void (*scan_names_render_t)(const void *blob, size_t len,
				    const char *path, void *data);

int scan_names_init(struct scan_names **snp, int mnt_fd, const char *mnt_path,
		    const struct lu_fid *top, const struct lu_fid *fsroot,
		    size_t wait_max, scan_names_render_t render, void *data);
bool scan_names_is_root(const struct scan_names *sn,
			const struct lu_fid *fid);
int scan_names_print_root(struct scan_names *sn, const void *blob,
			  size_t len);
int scan_names_dir(struct scan_names *sn, const struct lu_fid *fid,
		   const struct lu_fid *parent, const char *name,
		   bool names_enc);
#define SCAN_NAMES_ALL	0x1	/* once under each name */
#define SCAN_NAMES_ENC	0x2	/* an encrypted OST object: look it up */
int scan_names_emit(struct scan_names *sn, const struct lu_fid *fid,
		    const struct scan_name_cand *c, unsigned int nc,
		    unsigned int flags, const void *blob, size_t bloblen);
int scan_names_finish(struct scan_names *sn, __u64 *nameless,
		      __u64 *outside);
void scan_names_free(struct scan_names *sn);
bool scan_names_waiting(const struct scan_names *sn);
int scan_names_lost(const struct scan_names *sn);
void scan_names_lookup_mount(struct scan_names *sn, int mnt_fd,
			     const char *mnt_path);

/* liblustreapi_scan_device.c: one entry of a raw trusted.link */
int scan_linkea_entry(const void *buf, size_t len, unsigned int idx,
		      char *name, size_t namesize, struct lu_fid *parent);
/* and the next one, for a caller reading them all */
int scan_linkea_next(const void *buf, size_t len, size_t *offp,
		     char *name, size_t namesize, struct lu_fid *parent);
/* true if trusted.link dropped names when it overflowed */
bool scan_linkea_overflowed(const void *buf, size_t len);
/* liblustreapi_scan_device.c: the target's label and index, without a scan */
struct llapi_scan_tgt;
int scan_device_target(const char *device, struct llapi_scan_tgt *tgt);
int common_param_init(struct find_param *param, char *path);
void find_param_fini(struct find_param *param);
int parallel_find(char *path, llapi_find_cb_t cb_init, llapi_find_cb_t cb_fini,
		  struct find_param *param);
int work_unit_create_and_add(const char *path, struct find_param *param,
			     struct dirent64 *dent);
int llapi_semantic_traverse(char *path, int size, int parent,
			    llapi_find_cb_t sem_init,
			    llapi_find_cb_t sem_fini, void *data,
			    struct dirent64 *de);

#ifndef NSEC_PER_SEC
#define NSEC_PER_SEC 1000000000UL
#endif
#ifndef ONE_MB
#define ONE_MB (1024 * 1024)
#endif
#define DEFAULT_IO_BUFLEN (64 * ONE_MB)

static inline struct timespec timespec_sub(struct timespec *before,
					   struct timespec *after)
{
	struct timespec ret;

	ret.tv_sec = after->tv_sec - before->tv_sec;
	if (after->tv_nsec < before->tv_nsec) {
		ret.tv_sec--;
		ret.tv_nsec = NSEC_PER_SEC + after->tv_nsec - before->tv_nsec;
	} else {
		ret.tv_nsec = after->tv_nsec - before->tv_nsec;
	}

	return ret;
}

/*
 * EC parity-stripe I/O via LL_IO_SCOPE_STRIPE. @parity_idx is the index
 * among the p parity stripes that share one file offset, not a data
 * stripe of the file. Keep out of lustreapi.h until the parity layout
 * and STRIPE scope settle (LU-20690).
 *
 * @ios_flags are LL_IO_SCOPE_FL_* flags of the I/O scope, as for the
 * llapi_mirror_*_flags() variants of the mirror I/O functions.
 */
ssize_t llapi_mirror_read_parity(int fd, unsigned int id,
				 unsigned int parity_idx, __u32 ios_flags,
				 void *buf, size_t count, off_t pos);
ssize_t llapi_mirror_write_parity(int fd, unsigned int id,
				  unsigned int parity_idx, __u32 ios_flags,
				  const void *buf, size_t count, off_t pos);
ssize_t llapi_mirror_read_flags(int fd, unsigned int id, __u32 ios_flags,
				void *buf, size_t count, off_t pos);
int llapi_mirror_punch_flags(int fd, unsigned int id, __u32 ios_flags,
			     off_t start, size_t length);
off_t llapi_mirror_data_seek_flags(int fd, unsigned int id, __u32 ios_flags,
				   off_t pos, size_t *size);
/* not ready to expose as official APIs yet, but want to share code */
void llapi_bandwidth_throttle(struct timespec *now, struct timespec *start_time,
			      uint64_t bandwidth_bytes_sec,
			      uint64_t total_bytes_written);
void llapi_stats_log(struct timespec *now, struct timespec *start_time,
		     struct timespec *last_print, int stats_interval_sec,
		     uint64_t read_bytes, uint64_t write_bytes,
		     uint64_t offset, uint64_t file_size_bytes);

#ifndef BIT
#define BIT(nr) (1ULL << (nr))
#endif
int llapi_convert_mask2str(char *str, int size, __u64 mask,
			   const char *(*bit2str)(int), char sep);
int llapi_convert_str2mask(const char *str, const char *(*bit2str)(int bit),
			   __u64 *oldmask, __u64 minmask, __u64 allmask,
			   __u64 defmask);
int llapi_name_verify(const char *name, const char *extra_char,
		      unsigned int maxlen, const char *type);
#define llint_pool_name_verify(pool) \
	llapi_name_verify(pool, "-_", LOV_MAXPOOLNAME, "Pool")
#define llint_lqa_name_verify(lqa) \
	llapi_name_verify(lqa, "_", LQA_NAME_MAX, "LQA")
int llapi_pcc_rw_ok(const char *cmd);

/* liblustreapi_dne.c */
__u32 migrate_mdt_fini_count(const char *path, __u32 count);
int migrate_mdt_stripe_count(const char *path, struct lmv_user_md *lmu);

#endif /* _LUSTREAPI_INTERNAL_H_ */

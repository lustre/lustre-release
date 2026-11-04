/* SPDX-License-Identifier: LGPL-2.1+ */

/*
 * Copyright (c) 2004, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2011, 2017, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 */

#ifndef _LUSTREAPI_H_
#define _LUSTREAPI_H_

/** \defgroup llapi llapi
 *
 * @{
 */

#include <glob.h>
#include <regex.h>
#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <linux/lustre/lustre_user.h>
#include <linux/lustre/lustre_lfu_capnp.h>
#include <fcntl.h>

#if defined(__cplusplus)
extern "C" {
#endif

#ifndef LL_MAXQUOTAS
#define LL_MAXQUOTAS 3
#endif

#ifndef SEL_UNIT_SIZE
#define SEL_UNIT_SIZE 1024llu
#endif

#ifndef LOV_PATTERN_DEFAULT
#define LOV_PATTERN_DEFAULT	0xffffffff
#endif

#ifndef fallthrough
# if defined(__GNUC__) && __GNUC__ >= 7
#  define fallthrough  __attribute__((fallthrough)) /* fallthrough */
# else
#  define fallthrough do {} while (0)  /* fallthrough */
# endif
#endif

typedef struct statx lstatx_t;

#define lustre_fid struct lu_fid

/*
 * BUILD_BUG_ON() is Compile-time check which verifies correctness at
 * compile-time rather than runtime. If "cond" is true, (1 - 2*!!(cond))
 * will be a negative value, which will cause the compiler to complain.
 */
#ifndef BUILD_BUG_ON
#define BUILD_BUG_ON(cond) ((void)sizeof(char[1 - 2*!!(cond)]))
#endif

/* Currently external applications can access this but in the
 * future this will no longer be exposed for the user. Instead
 * if you want to know if the library is initialized just call
 * llapi_liblustreapi_initialized() which is now available.
 */
extern bool liblustreapi_initialized;

typedef void (*llapi_cb_t)(char *obd_type_name, char *obd_name, char *obd_uuid,
			   void *args);

/* lustreapi message severity level */
enum llapi_message_level {
	LLAPI_MSG_OFF    = 0,
	LLAPI_MSG_FATAL  = 1,
	LLAPI_MSG_ERROR  = 2,
	LLAPI_MSG_WARN   = 3,
	LLAPI_MSG_NORMAL = 4,
	LLAPI_MSG_INFO   = 5,
	LLAPI_MSG_DEBUG  = 6,
	LLAPI_MSG_MAX
};

typedef void (*llapi_log_callback_t)(enum llapi_message_level level, int err,
				     const char *fmt, va_list ap);

static inline bool llapi_liblustreapi_initialized(void)
{
	return liblustreapi_initialized;
}

/* the bottom three bits reserved for llapi_message_level */
#define LLAPI_MSG_MASK          0x00000007
#define LLAPI_MSG_NO_ERRNO      0x00000010

static inline const char *llapi_msg_level2str(enum llapi_message_level level)
{
	static const char *levels[LLAPI_MSG_MAX] = {"OFF", "FATAL", "ERROR",
						    "WARNING", "NORMAL",
						    "INFO", "DEBUG"};

	if (level >= LLAPI_MSG_MAX)
		return NULL;

	return levels[level];
}

void llapi_msg_set_level(int level);
int llapi_msg_get_level(void);
llapi_log_callback_t llapi_error_callback_set(llapi_log_callback_t cb);
llapi_log_callback_t llapi_info_callback_set(llapi_log_callback_t cb);

void llapi_error(enum llapi_message_level level, int err, const char *fmt, ...)
	__attribute__((__format__(__printf__, 3, 4)));
#define llapi_err_noerrno(level, fmt, a...)			\
	llapi_error((level) | LLAPI_MSG_NO_ERRNO, 0, fmt, ## a)
void llapi_printf(enum llapi_message_level level, const char *fmt, ...)
	__attribute__((__format__(__printf__, 2, 3)));
/** Check if a string contains valid alphanumeric plus extra characters
 *
 * @name        String to check for validity
 * @extra_chars Extra characters to allow in @name
 * @maxlen      Maximum number of characters in @name
 * @return 0 if @name has only alphanumeric and extra chars,
 *        -ve errno otherwise
 */
int llapi_name_validate(const char *name, const char *extra_chars,
			unsigned int maxlen);

/** Check if string contains valid pool name, stripping off fsname
 *
 * The @pool_name argument is verified locally against allowed characters in
 * the string (alphanumeric, '-' and '_').  If it starts with an `fsname.`
 * prefix then @pool_name is advanced to the start of the actual pool name.
 *
 * @pool_name        String pointer to check for pool name
 * @return 0 if @pool_name is valid or negative errno otherwise
 */
int llapi_pool_name_validate(const char **pool_name);

struct llapi_stripe_param {
	unsigned long long	lsp_stripe_size;
	char			*lsp_pool;
	int			lsp_stripe_offset;
	union {
		enum lov_pattern	lsp_stripe_pattern;
		enum lmv_hash_type	lsp_hash_type;
	};
	/* Number of stripes. Size of lsp_osts[] if lsp_specific is true.*/
	int			lsp_stripe_count;
	bool			lsp_is_specific;
	bool			lsp_is_create;
	__u8			lsp_max_inherit;
	__u8			lsp_max_inherit_rr;
	__u32			lsp_osts[];
};

#define lsp_tgts	lsp_osts

enum llapi_migration_flags {
	LLAPI_MIGRATION_NONBLOCK	= 0x0001,
	LLAPI_MIGRATION_MIRROR		= 0x0002,
	LLAPI_MIGRATION_NONDIRECT	= 0x0004,
	LLAPI_MIGRATION_VERBOSE		= 0x0008,
	LLAPI_MIGRATION_FLAG_MAX	= 0x8000000000000000ULL,
};

enum lov_pattern llapi_pattern_to_lov(uint64_t pattern);

int llapi_file_open_param(const char *name, int flags, mode_t mode,
			  const struct llapi_stripe_param *param);
int llapi_file_is_encrypted(int fd);
int llapi_file_create_foreign(const char *name, mode_t mode, __u32 type,
			      __u32 flags, char *foreign_lov);
int llapi_file_create(const char *name, unsigned long long stripe_size,
		      int stripe_offset, int stripe_count,
		      enum lov_pattern stripe_pattern);
int llapi_file_open(const char *name, int flags, int mode,
		    unsigned long long stripe_size, int stripe_offset,
		    int stripe_count, enum lov_pattern stripe_pattern);
int llapi_file_create_pool(const char *name, unsigned long long stripe_size,
			   int stripe_offset, int stripe_count,
			   enum lov_pattern stripe_pattern, char *pool_name);
int llapi_file_open_pool(const char *name, int flags, int mode,
			 unsigned long long stripe_size, int stripe_offset,
			 int stripe_count, enum lov_pattern stripe_pattern,
			 char *pool_name);
int llapi_poollist(const char *name);
int llapi_get_poolbuf(const char *name, char **buf,
		      char ***poolist, int *poolcount);
int llapi_get_poollist(const char *name, char **poollist, int list_size,
		       char *buffer, int buffer_size);
int llapi_get_poolmembers(const char *poolname, char **members, int list_size,
			  char *buffer, int buffer_size);
int llapi_file_get_stripe(const char *path, struct lov_user_md *lum);
int llapi_file_lookup(int dirfd, const char *name);
void llapi_set_command_name(const char *cmd);
void llapi_clear_command_name(void);
int llapi_get_lmm_from_path(const char *path, struct lov_user_md_v1 **lmmbuf);

enum llapi_layout_verbose  {
	VERBOSE_STRIPE_COUNT	=      0x1,
	VERBOSE_STRIPE_SIZE	=      0x2,
	VERBOSE_STRIPE_OFFSET	=      0x4,
	VERBOSE_POOL		=      0x8,
	VERBOSE_DETAIL		=     0x10,
	VERBOSE_OBJID		=     0x20,
	VERBOSE_GENERATION	=     0x40,
	VERBOSE_MDTINDEX	=     0x80,
	VERBOSE_PATTERN		=    0x100,
	VERBOSE_COMP_COUNT	=    0x200,
	VERBOSE_COMP_FLAGS	=    0x400,
	VERBOSE_COMP_START	=    0x800,
	VERBOSE_COMP_END	=   0x1000,
	VERBOSE_COMP_ID		=   0x2000,
	VERBOSE_DFID		=   0x4000,
	VERBOSE_HASH_TYPE	=   0x8000,
	VERBOSE_MIRROR_COUNT	=  0x10000,
	VERBOSE_MIRROR_ID	=  0x20000,
	VERBOSE_EXT_SIZE	=  0x40000,
	VERBOSE_INHERIT		=  0x80000,
	VERBOSE_INHERIT_RR	= 0x100000,
	VERBOSE_COMPRESS_TYPE	= 0x200000,
	VERBOSE_COMPRESS_LEVEL	= 0x400000,
	VERBOSE_COMPRESS_CHUNK	= 0x800000,
	VERBOSE_EC_COUNT	= 0x1000000,
	VERBOSE_EC_MAP		= 0x2000000,
	VERBOSE_DEFAULT		= VERBOSE_STRIPE_COUNT | VERBOSE_STRIPE_SIZE |
				  VERBOSE_STRIPE_OFFSET | VERBOSE_POOL |
				  VERBOSE_OBJID | VERBOSE_GENERATION |
				  VERBOSE_PATTERN | VERBOSE_HASH_TYPE |
				  VERBOSE_COMP_COUNT | VERBOSE_COMP_FLAGS |
				  VERBOSE_COMP_START | VERBOSE_COMP_END |
				  VERBOSE_COMP_ID | VERBOSE_MIRROR_COUNT |
				  VERBOSE_MIRROR_ID | VERBOSE_EXT_SIZE |
				  VERBOSE_INHERIT | VERBOSE_INHERIT_RR |
				  VERBOSE_EC_COUNT | VERBOSE_EC_MAP
};

enum {
	NEWERXY_ATIME = 0,	/* neweraY */
	NEWERXY_MTIME = 1,	/* newermY */
	NEWERXY_CTIME = 2,	/* newercY */
	NEWERXY_BTIME = 3,	/* newerbY | newerBY */
	NEWERXY_MAX,
};

enum lfs_find_perm {
	LFS_FIND_PERM_EXACT = -2,
	LFS_FIND_PERM_ANY   = -1,
	LFS_FIND_PERM_OFF   =  0,
	LFS_FIND_PERM_ALL   =  1,
};

/* struct for buffers and matching info for -xattr arguments to lfs find */
struct xattr_match_info {
	/* number of -xattr args specified (and size of xattr_regex_ arrays) */
	int			xattr_regex_count;
	/* negation (!) can be specified separately for each -xattr arg */
	bool			*xattr_regex_exclude;
	/* which regexes have already matched, when multiple specified */
	bool			*xattr_regex_matched;
	regex_t			**xattr_regex_name;
	regex_t			**xattr_regex_value;
	char			*xattr_name_buf;       /* [XATTR_LIST_MAX] */
	char			*xattr_value_buf;      /* [XATTR_SIZE_MAX] */
};

/*
 * new fields should be added to the end of this struct (unless filling a hole
 * such as in a bitfield), to preserve the ABI
 */
struct find_param {
	unsigned int		 fp_max_depth;
	unsigned int		 fp_min_depth;
	dev_t			 fp_dev;
	mode_t			 fp_type; /* S_IFIFO,... */
	uid_t			 fp_uid;
	gid_t			 fp_gid;
	mode_t			 fp_perm;
	time_t			 fp_atime;
	time_t			 fp_mtime;
	time_t			 fp_ctime;
	/* {a,m,c,b}sign cannot be bitfields due to using pointers to
	 * access them during argument parsing.
	 */
	int			 fp_asign;
	int			 fp_msign;
	int			 fp_csign;
	/* these need to be signed values */
	int			 fp_size_sign:2,
				 fp_stripe_size_sign:2,
				 fp_stripe_count_sign:2,
				 fp_comp_start_sign:2,
				 fp_comp_end_sign:2,
				 fp_comp_count_sign:2,
				 fp_mirror_count_sign:2,
				 fp_mirror_index_sign:2,
				 fp_mirror_id_sign:2,
				 fp_mdt_count_sign:2,
				 fp_blocks_sign:2,
				 fp_ext_size_sign:2,
				 fp_perm_sign:2,
				 fp_nlink_sign:2,   /* Once used we must add  */
				 fp_unused3_sign:2, /* a separate flag field  */
				 fp_unused4_sign:2; /* at end of the struct.  */
	unsigned long long	 fp_size;
	unsigned long long	 fp_size_units;

	unsigned long long	 fp_zero_end:1,
				 fp_recursive:1,
				 fp_exclude_pattern:1,
				 fp_exclude_type:1,
				 fp_exclude_obd:1,
				 fp_exclude_mdt:1,
				 fp_exclude_gid:1,
				 fp_exclude_uid:1,
				 fp_check_gid:1,
				 fp_check_uid:1,
				 fp_check_pool:1,	/* LOV pool name */
				 fp_check_size:1,	/* file size */
				 fp_exclude_pool:1,
				 fp_exclude_size:1,
				 fp_exclude_atime:1,
				 fp_exclude_mtime:1,
				 fp_exclude_ctime:1,
				 fp_get_lmv:1,	/* get MDT list from LMV */
				 fp_raw:1,	/* do not fill in defaults */
				 fp_check_stripe_size:1, /* LOV stripe size */
				 fp_exclude_stripe_size:1,
				 fp_check_stripe_count:1, /* LOV stripe count */
				 fp_exclude_stripe_count:1,
				 fp_check_layout:1,
				 fp_exclude_layout:1,
				 fp_get_default_lmv:1, /* Get default LMV */
				 fp_migrate:1,
				 fp_check_projid:1,
				 fp_exclude_projid:1,
				 fp_check_comp_count:1,
				 fp_exclude_comp_count:1,
				 fp_check_mirror_count:1,
				 fp_exclude_mirror_count:1,
				 fp_check_comp_flags:1,
				 fp_check_mirror_state:1,
				 fp_check_comp_start:1,
				 fp_exclude_comp_start:1,
				 fp_check_comp_end:1,
				 fp_exclude_comp_end:1,
				 fp_check_comp_id:1,
				 fp_exclude_comp_id:1,
				 fp_check_mirror_id:1,
				 fp_exclude_mirror_id:1,
				 fp_check_mirror_index:1,
				 fp_exclude_mirror_index:1,
				 fp_check_mdt_count:1,
				 fp_exclude_mdt_count:1,
				 fp_check_hash_flag:1,
				 fp_exclude_hash_type:1,
				 fp_yaml:1,	/* output layout in YAML */
				 fp_check_blocks:1,
				 fp_exclude_blocks:1,
				 fp_check_foreign:1,
				 fp_exclude_foreign:1,
				 fp_check_ext_size:1, /* extension size */
				 fp_exclude_ext_size:1,
				 fp_lazy:1,
				 fp_newerxy:1,
				 fp_exclude_btime:1,
				 fp_exclude_perm:1,
				 fp_stop_on_error:1, /* stop iteration on err */
				 fp_exclude_nlink:1,
				 fp_exclude_attrs:1,
				 fp_ec_map_only:1;   /* --ec-map only dump */
	/* No spare bits left above; add new flags at the end of the struct. */

	enum llapi_layout_verbose fp_verbose;
	int			 fp_quiet;

	/* regular expression */
	char			*fp_pattern;

	struct  obd_uuid	*fp_obd_uuid;
	int			 fp_num_obds;
	int			 fp_num_alloc_obds;
	int			 fp_obd_index;
	int			*fp_obd_indexes;

	struct  obd_uuid	*fp_mdt_uuid;
	int			 fp_num_mdts;
	int			 fp_num_alloc_mdts;
	int			 fp_mdt_index;
	int			*fp_mdt_indexes;
	int			 fp_file_mdt_index;

	size_t			 fp_lum_size;
	struct  lov_user_mds_data *fp_lmd;

	char			 fp_poolname[LOV_MAXPOOLNAME + 1];

	__u32			 fp_lmv_stripe_count;
	struct lmv_user_md	*fp_lmv_md;

	unsigned long long	 fp_stripe_size;
	unsigned long long	 fp_stripe_size_units;
	unsigned long long	 fp_stripe_count;
	__u32			 fp_layout;

	__u32			 fp_comp_count;
	__u32			 fp_mirror_count;
	__u32			 fp_comp_flags;
	__u32			 fp_comp_neg_flags;
	__u16			 fp_mirror_state;
	__u16			 fp_mirror_neg_state;
	__u32			 fp_comp_id;
	__u16			 fp_mirror_id;
	__u16			 fp_mirror_index;
	unsigned long long	 fp_comp_start;
	unsigned long long	 fp_comp_start_units;
	unsigned long long	 fp_comp_end;
	unsigned long long	 fp_comp_end_units;
	unsigned long long	 fp_mdt_count;
	unsigned int		 fp_projid;
	unsigned int		 fp_unused_int;
	unsigned long long	 fp_blocks;
	unsigned long long	 fp_blocks_units;

	unsigned long		 fp_got_uuids:1,
				 fp_obds_printed:1,
				 fp_no_follow:1,
				 fp_hex_idx:1,
				 fp_local_targets:1,	/* --local */
				 fp_scan_internal:1,	/* --internal */
				 fp_unused_bits:26;
	unsigned int		 fp_depth;
	unsigned int		 fp_hash_type;
	unsigned int		 fp_time_margin; /* time margin in seconds */
	__u32			 fp_foreign_type;
	__u32			 fp_unused_u32;
	unsigned long long	 fp_ext_size;
	unsigned long long	 fp_ext_size_units;

	/*
	 * fp_newery[NEWERXY_MAX][0]: --newerXY reference
	 * fp_newery[NEWERXY_MAX][1]: ! -- newerXY reference
	 */
	time_t			 fp_newery[NEWERXY_MAX][2];

	time_t			 fp_btime;
	int			 fp_bsign;
	unsigned int		 fp_hash_inflags;
	unsigned int		 fp_hash_exflags;
	__u8			 fp_thread_count;
	__u8			 fp_unused_byte1;
	__u8			 fp_unused_byte2;
	__u8			 fp_unused_byte3;
	/* Print all information (lfs find only) */
	char			 *fp_format_printf_str;
	nlink_t			 fp_nlink;
	__u64			 fp_attrs;
	__u64			 fp_neg_attrs;

	unsigned int		 fp_compr_type;
	unsigned int		 fp_compr_lvl;
	unsigned int		 fp_compr_chunk;

	unsigned int		 fp_check_compr_type:1,
				 fp_exclude_compr_type:1,
				 fp_check_compr_lvl:1,
				 fp_exclude_compr_lvl:1,
				 fp_check_compr_chunk:1,
				 fp_exclude_compr_chunk:1,
				 /*
				  * lfs find --print-fid: print each match's
				  * FID, not its pathname.
				  */
				 fp_print_fid:1,
				 /*
				  * lfs find --all-links: a target scan prints
				  * every name of a hardlinked file, not the
				  * first.  A walk reaches each name anyway.
				  */
				 fp_all_links:1,
				 fp_unused_bit3:1,  /* once used, we must add */
				 fp_unused_bit4:1,  /* a separate flag field  */
				 fp_unused_bits2:22; /* at the end of struct  */

	long long		 fp_compr_lvl_sign:2,
				 fp_compr_chunk_sign:2,
				 fp_unused1_sign:2,  /* add sperarate field */
				 fp_unused_signs:50; /* once used up. */

	unsigned char		 fp_skip_percent;
	unsigned long long	 fp_skip_total;
	unsigned long long	 fp_skip_count;
	struct xattr_match_info	*fp_xattr_match_info;
	struct find_work_queue	*fp_queue;
	void			*fp_cb_data; /* Callback data */
	/*
	 * lfs find --device, --target and --fsname: a target read directly
	 * rather than a namespace walked.  Only lfs uses these: its parser
	 * returns everything it reads in this struct.  The library ignores
	 * them.
	 */
	char			*fp_device;
	char			*fp_target;
	char			*fp_fsname;
	/*
	 * lfs find --fid2path: a client mount of the same filesystem, the
	 * prefix of a target scan's pathnames and what names an OST's
	 * objects.  NULL: an MDT's paths start with "./".
	 */
	const char		*fp_fid2path_mnt;
};

/* Work unit for parallel directory processing */
struct find_work_unit {
	struct find_work_unit *fwu_next;
	struct find_param *fwu_param;
	struct dirent64 *fwu_de;
	char *fwu_path;
};

/* Callback function for semantic traversal
 *   @path  Full path to the current file/directory being processed
 *   @p     File descriptor of the parent directory (-1 if not available)
 *   @d     Pointer to file descriptor of current entry (NULL for non-dirs)
 *   @param Pointer to the find_param structure (field fp_cb_data is used to
 *	    pass callback data)
 *   @de    Directory entry structure (NULL for the root path)
 * Return values of the init callback:
 *   0      Continue traversal normally
 *   1      Skip descending into this directory (for directories only)
 *   -1     Stop traversal
 *   Other  Error code
 * Return values of the fini callback:
 *   <0     Reported as the traversal error (the first one is returned by
 *	    llapi_find_with_cb()); it does not stop the walk by itself
 *   >=0    Ignored
 */
typedef int (*llapi_find_cb_t)(char *path, int p, int *d,
			       struct find_param *param, struct dirent64 *de);

/* Check if we have C11 atomics available */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
    #include <stdatomic.h>
    #define HAS_STDATOMIC 1
#else
    #define HAS_STDATOMIC 0
#endif

/* Define atomic fetch and add operation */
#if HAS_STDATOMIC
    #define ll_atomic_fetch_add(ptr, val) atomic_fetch_add(ptr, val)
    #define ll_atomic_fetch_sub(ptr, val) atomic_fetch_sub(ptr, val)
#else
    #define ll_atomic_fetch_add(ptr, val) __sync_fetch_and_add(ptr, val)
    #define ll_atomic_fetch_sub(ptr, val) __sync_fetch_and_sub(ptr, val)
#endif

/* Work queue for managing parallel processing */
struct find_work_queue {
	struct find_work_unit *fwq_head; /* Take work from head */
	struct find_work_unit *fwq_tail; /* ... add to tail */
	pthread_mutex_t fwq_lock;
	pthread_cond_t fwq_sleep_cond;
	pthread_cond_t fwq_done_cond;	 /* Last unit done, or shutdown */
	/* Atomic counter, active work units */
#if HAS_STDATOMIC
	atomic_int fwq_active_units;
#else
	int fwq_active_units;
#endif
	bool fwq_shutdown;		 /* Flag to signal shutdown */
	int fwq_error;			 /* error code if failed */
	/* Callbacks for worker threads */
	llapi_find_cb_t fwq_cb_init;	 /* Callback for processing entries */
	llapi_find_cb_t fwq_cb_fini;	 /* Callback for finalization */
	int fwq_max_units; /* threads traverse subdirs inline above that */
	int fwq_inline_depth_max; /* subdir levels a thread traverses itself */
};

int llapi_ostlist(char *path, struct find_param *param);
int llapi_uuid_match(const char *real_uuid, const char *search_uuid);
int llapi_getstripe(char *path, struct find_param *param);
int llapi_find(char *path, struct find_param *param);
int llapi_find_with_cb(char *path, struct find_param *param,
		       llapi_find_cb_t cb_init, llapi_find_cb_t cb_fini);
struct find_param *llapi_find_param_alloc(void);
void llapi_find_param_free(struct find_param *param);

/*
 * Namespace scanning: one record per object, to a consumer callback.
 *
 * This is the client-side Input Scanner of the Lustre Find Utility.  The
 * record below is an in-memory structure with a validity mask, not a
 * serialization: a consumer reads the fields it needs and copies anything
 * it keeps.  Fields are only ever appended, and lfsr_size says how many of
 * them the scanner filled, so a consumer built against an older definition
 * keeps working.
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
 * it inherit, never a layout of its own -- and where the directory has none,
 * what the filesystem root's default is, which may describe nothing about
 * this directory at all.  It carries no objects either way.  That is a
 * namespace scan's answer; a device scan gives the stored trusted.lov,
 * see llapi_scan_device(3).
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
 * stops it and is returned to the caller of llapi_scan_namespace() or
 * llapi_scan_device().  With more than one scan thread this is called
 * concurrently and must be thread-safe.
 *
 * As lfsp_filter it is called before any I/O on the object, so the record
 * carries only what the scan already had: the directory entry for a
 * namespace walk, the object's own inode for a scan of a target.  Which
 * fields that is, is each scanner's, and its page says so.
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
 * -- what each leaves out is what costs it I/O, so each scanner's page
 * says which.  A field not asked for may still arrive.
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

int llapi_scan_namespace(const char *path, const struct llapi_scan_param *sp,
			 llapi_scan_cb_t cb, void *data);
int llapi_scan_device(const char *device, const struct llapi_scan_param *sp,
		      llapi_scan_cb_t cb, void *data);
int llapi_find_device(const char *target, struct find_param *param,
		      const struct llapi_scan_param *sp);

int llapi_scan_rec_path(int mnt_fd, const char *mnt_path,
			const struct llapi_scan_rec *rec,
			char *buf, size_t buflen);
/*
 * The LFU Object Stream: many objects at once, in chunks of the Cap'n Proto
 * format that lfu.capnp defines and lustre_lfu_capnp.h describes.  Unlike
 * struct llapi_scan_rec, a chunk is flat and position-independent, so it
 * can be written to a file, passed between processes, or later cross the
 * kernel and the network as it is.
 */

/* the longest cursor a Lustre producer writes */
#define LLAPI_SCAN_CURSOR_MAX	40

/* room in struct llapi_scan_inode for LfuEa's Data fields, and later ones */
#define LLAPI_SCAN_EA_SLOTS	16

/* A Data field: bytes inside a chunk, or ld_buf NULL when it is null. */
struct llapi_scan_data {
	const void	*ld_buf;
	__u32		 ld_len;
	__u32		 ld_padding;
};

/**
 * struct llapi_scan_inode - one LfuInode, decoded
 *
 * The scalars are LfuInode's, in host order.  li_valid holds LFU_ATTR_BIT()
 * of those that are filled, when the stream has LFU_FEATURE_PARTIAL_RECORDS;
 * otherwise every scalar is.  li_ea[] are indexed by enum lfu_ea, the Data
 * fields only: those below LFU_EA_DATA_MAX.  LfuEa.xattrs is a list, is not
 * decoded, and leaves its slot empty.  The EAs point into the chunk, so they
 * are valid as long as it is.  Their bytes are the EA values as the target
 * stores them.
 *
 * The times are seconds, and li_*_nsec the nanoseconds within them.  li_ino
 * is the object's inode number on its target, which is neither unique
 * across targets nor what a client sees.
 *
 * li_spare[] and the slots of li_ea[] from LFU_EA_DATA_MAX on are room for
 * what a later schema adds, and are zero until then.  The reader fills the
 * whole struct, so a program built against this header goes on working
 * with a library that knows more fields.
 */
struct llapi_scan_inode {
	struct lu_fid		li_fid;
	__u64			li_size;
	__u64			li_blocks;
	__s64			li_atime;
	__s64			li_mtime;
	__s64			li_ctime;
	__s64			li_btime;
	__u32			li_mode;
	__u32			li_uid;
	__u32			li_gid;
	__u32			li_projid;
	__u32			li_nlink;
	__u32			li_flags;	/* LUSTRE_*_FL */
	__u32			li_rdev;
	__u32			li_valid;	/* LFU_ATTR_BIT() */
	__u64			li_ino;		/* on the target */
	__u32			li_atime_nsec;
	__u32			li_mtime_nsec;
	__u32			li_ctime_nsec;
	__u32			li_btime_nsec;
	__u64			li_spare[8];
	struct llapi_scan_data	li_ea[LLAPI_SCAN_EA_SLOTS];
};

/**
 * struct llapi_scan_chunk - one chunk of a bulk, as llapi_scan_chunk_parse()
 * found it
 *
 * lc_slots is how far to step to the next chunk.  lc_which says which
 * member of LfuChunk's union this chunk carries; only LFU_CHUNK_INODES
 * is decoded, with lc_count records.  lc_private is the reader's own state,
 * and not part of the interface.
 */
struct llapi_scan_chunk {
	__u32			lc_slots;
	__u32			lc_scanned;	/* LfuChunk.scanned */
	__u32			lc_errors;	/* LfuChunk.errors */
	__u32			lc_which;	/* enum lfu_chunk_which */
	__u32			lc_count;	/* records */
	__u32			lc_skipped;	/* entries of skipped */
	struct llapi_scan_data	lc_cursor;
	__u64			lc_private[6];
};

int llapi_scan_chunk_parse(const void *buf, size_t len, __u32 chunk_size,
			   struct llapi_scan_chunk *ch);
int llapi_scan_chunk_inode(const struct llapi_scan_chunk *ch, __u32 idx,
			   struct llapi_scan_inode *li);
int llapi_scan_chunk_skipped(const struct llapi_scan_chunk *ch, __u32 idx,
			     struct lu_fid *fid, int *error);

/*
 * A stream, read as LfuOpen, LfuRead and LfuClose read it: open says what
 * to scan, each read fills the caller's buffer with whole chunks and says
 * where to go on from, close gives the totals.
 */
struct llapi_scan;

/*
 * The object a stream's filter is asked about, before any of its EAs is
 * read: the scalars the source has by then, li_valid saying which, and for
 * a namespace walk LFU_EA_PATH.  No EA has been read, so li_fid is zero.
 * Return 0 to send the object, 1 to drop it, or a negative errno to stop
 * the stream, which llapi_scan_read() returns.
 */
typedef int (*llapi_scan_filter_t)(const struct llapi_scan_inode *li,
				   void *data);

/* lsop_flags: LLAPI_SCAN_OPEN_F_INTERNAL sends the target's own objects */
#define LLAPI_SCAN_OPEN_F_INTERNAL	0x00000001U

/**
 * struct llapi_scan_open_param - what llapi_scan_open() is asked to scan
 *
 * lsop_size must be sizeof(*lp); a larger one is taken if what this
 * library does not know of is zero.  lsop_features are LFU_FEATURE_BIT()s
 * the consumer can read; llapi_scan_info() says which are in effect.
 * lsop_attrs and lsop_eas select the scalars (LFU_ATTR_BIT()) and the
 * EAs (LFU_EA_BIT()) the records are to carry; both 0 asks for the
 * source's default.  A source may send more scalars than were selected,
 * and lsi_attrs says which it sends.  lsop_filter, if not NULL, is
 * called with lsop_data for each object before it is read.  lsop_fsname,
 * if not NULL, is the filesystem the consumer resolves the target's FIDs
 * against: a target of another is refused.
 */
struct llapi_scan_open_param {
	__u32			 lsop_size;
	__u32			 lsop_source;	/* enum lfu_source */
	__u64			 lsop_features;
	__u32			 lsop_chunk_size; /* 0: the default */
	__u32			 lsop_shard_index;
	__u32			 lsop_shard_count; /* 0, 1: the whole */
	__u32			 lsop_flags;	/* LLAPI_SCAN_OPEN_F_* */
	__u32			 lsop_attrs;	/* LFU_ATTR_BIT()s */
	__u32			 lsop_eas;	/* LFU_EA_BIT()s */
	__u32			 lsop_thread_count; /* 0, 1: the caller's */
	__u32			 lsop_padding;	/* must be zero */
	llapi_scan_filter_t	 lsop_filter;	/* or NULL */
	void			*lsop_data;	/* for lsop_filter */
	const char		*lsop_fsname;	/* or NULL */
};

/*
 * The structures below are filled by the library, and start with their
 * size, which the caller sets: the library fills as much as both it and
 * the caller know of, so either may be built against a newer header.
 */

/* struct llapi_scan_info - what a stream is, as LfuOpenReply says */
struct llapi_scan_info {
	__u32		lsi_size;	/* sizeof(*info) */
	__u32		lsi_kind;	/* enum lfu_kind */
	__u32		lsi_source;	/* enum lfu_source */
	__u32		lsi_chunk_size;
	__u64		lsi_features;	/* LFU_FEATURE_BIT()s in effect */
	__u32		lsi_attrs;	/* LFU_ATTR_BIT()s the records carry */
	__u32		lsi_eas;	/* LFU_EA_BIT()s they may carry */
	char		lsi_target[64];	/* the target's label, or path */
};

/* struct llapi_scan_summary - a stream's totals, LfuSummary */
struct llapi_scan_summary {
	__u32		lss_size;	/* sizeof(*sum) */
	__u32		lss_padding;
	__u64		lss_scanned;	/* sum of LfuChunk.scanned */
	__u64		lss_emitted;	/* records sent */
	__u64		lss_errors;	/* sum of LfuChunk.errors */
	__u64		lss_slots;	/* slots sent */
	__u64		lss_elapsed_usec;
	__u64		lss_filtered;	/* dropped by lsop_filter */
};

/* struct llapi_scan_reply - what one read returned, LfuReadReply */
struct llapi_scan_reply {
	__u32			 lsr_size;	/* sizeof(*reply) */
	__u32			 lsr_slots;	/* valid slots in the buffer */
	__u32			 lsr_need_slots; /* with -EOVERFLOW */
	__u32			 lsr_eof;	/* the shard is exhausted */
	__u32			 lsr_cursor_len;
	__u32			 lsr_padding;
	unsigned char		 lsr_cursor[LLAPI_SCAN_CURSOR_MAX];
	struct llapi_scan_summary lsr_summary;	/* set with lsr_eof */
};

int llapi_scan_open(const char *target, const struct llapi_scan_open_param *lp,
		    struct llapi_scan **lfup);
int llapi_scan_info(const struct llapi_scan *lfu, struct llapi_scan_info *info);
int llapi_scan_read(struct llapi_scan *lfu, const void *cursor,
		    __u32 cursor_len, void *buf, __u32 max_slots,
		    struct llapi_scan_reply *reply);
int llapi_scan_close(struct llapi_scan *lfu, struct llapi_scan_summary *sum);

int llapi_file_fget_mdtidx(int fd, int *mdtidx);
int llapi_dir_set_default_lmv(const char *name,
			      const struct llapi_stripe_param *param);
int llapi_dir_set_default_lmv_stripe(const char *name, int stripe_offset,
				     int stripe_count,
				     enum lmv_hash_type hash_type,
				     const char *pool_name);
int llapi_dir_create(const char *name, mode_t mode,
		     const struct llapi_stripe_param *param);
int llapi_dir_create_foreign(const char *name, mode_t mode, __u32 type,
			     __u32 flags, const char *value);
int llapi_dir_create_pool(const char *name, int flags, int stripe_offset,
			  int stripe_count, enum lov_pattern stripe_pattern,
			  const char *poolname);
int llapi_direntry_remove(char *dname);
int llapi_unlink_foreign(char *dname);

int llapi_obd_fstatfs(int fd, __u32 type, __u32 index,
		      struct obd_statfs *stat_buf, struct obd_uuid *uuid_buf);
int llapi_obd_statfs(char *path, __u32 type, __u32 index,
		     struct obd_statfs *stat_buf, struct obd_uuid *uuid_buf);
int llapi_ping(char *obd_type, char *obd_name);
int llapi_target_check(int num_types, char **obd_types, char *dir);
int llapi_file_get_lov_uuid(const char *path, struct obd_uuid *lov_uuid);
int llapi_file_get_lmv_uuid(const char *path, struct obd_uuid *lmv_uuid);
int llapi_file_fget_lov_uuid(int fd, struct obd_uuid *lov_uuid);
int llapi_file_fget_lmv_uuid(int fd, struct obd_uuid *lov_uuid);
int llapi_lov_get_uuids(int fd, struct obd_uuid *uuidp, int *ost_count);
int llapi_lmv_get_uuids(int fd, struct obd_uuid *uuidp, int *mdt_count);
enum tgt_type {
       LOV_TYPE = 1,
       LMV_TYPE = 2,
       CLI_TYPE = 3,
};
int llapi_get_target_uuids(int fd, struct obd_uuid *uuidp, int *indices,
			   char **status, int *ost_count, enum tgt_type type);
int llapi_file_get_type_uuid(const char *path, enum tgt_type type,
			struct obd_uuid *uuid);
int llapi_file_fget_type_uuid(int fd, enum tgt_type type,
			struct obd_uuid *uuid);
int llapi_is_lustre_mnttype(const char *type);
int llapi_search_tgt(const char *fsname, const char *poolname,
		     const char *tgtname, bool is_mdt);
int llapi_search_mdt(const char *fsname, const char *poolname,
		     const char *mdtname);
int llapi_search_ost(const char *fsname, const char *poolname,
		     const char *ostname);
int llapi_get_obd_count(char *mnt, int *count, int is_mdt);
int llapi_parse_size(const char *optarg, unsigned long long *size,
		     unsigned long long *size_units, int bytes_spec);
int llapi_search_mounts(const char *pathname, int index, char *mntdir,
			char *fsname);
int llapi_search_fsname(const char *pathname, char *fsname);
int llapi_get_fsname_instance(const char *path, char *fsname, size_t fsname_len,
			      char *instance, size_t instance_len);
int llapi_get_instance(const char *path, char *instance, size_t instance_len);
int llapi_get_fsname(const char *path, char *fsname, size_t fsname_len);
int llapi_getname(const char *path, char *name, size_t namelen);
int llapi_search_fileset(const char *pathname, char *fileset);

int llapi_search_rootpath(char *pathname, const char *fsname);
int llapi_search_rootpath_by_dev(char *pathname, dev_t dev);
int llapi_nodemap_exists(const char *name);
int llapi_migrate_mdt(char *path, struct find_param *param);
int llapi_mv(char *path, struct find_param *param);

struct mntent;

#define HAVE_LLAPI_IS_LUSTRE_MNT
int llapi_is_lustre_mnt(struct mntent *mnt);
int llapi_quotactl(char *mnt, struct if_quotactl *qctl);
int llapi_target_iterate(int type_num, char **obd_type, void *args,
			 llapi_cb_t cb);
int llapi_get_connect_flags(const char *mnt, __u64 *flags);
int llapi_cp(int argc, char *argv[]);
int llapi_ls(int argc, char *argv[]);
int llapi_fid_parse(const char *fidstr, struct lu_fid *fid, char **endptr);
int llapi_fid2path_at(int mnt_fd, const struct lu_fid *fid, char *path,
		      int pathlen, long long *recno, int *linkno);
int llapi_fid2path(const char *device, const char *fidstr, char *path,
		   int pathlen, long long *recno, int *linkno);
int llapi_path2fid(const char *path, struct lu_fid *fid);
unsigned long llapi_fid_hash(const struct lu_fid *f, unsigned int shift);
int llapi_get_mdt_index_by_fid(int fd, const struct lu_fid *fid,
			       int *mdt_index);
int llapi_get_lum_file(const char *path, __u64 *valid, lstatx_t *statx,
		       struct lov_user_md *lum, size_t lumsize);
int llapi_get_lum_dir(const char *path, __u64 *valid, lstatx_t *statx,
		      struct lov_user_md *lum, size_t lumsize);
int llapi_get_lum_file_fd(int dir_fd, const char *fname, __u64 *valid,
			  lstatx_t *statx, struct lov_user_md *lum,
			  size_t lumsize);
int llapi_get_lum_dir_fd(int dir_fd, __u64 *valid, lstatx_t *statx,
			 struct lov_user_md *lum, size_t lumsize);

int llapi_fd2fid(int fd, struct lu_fid *fid);

/* get FID of parent dir + the related name of entry in this parent dir */
int llapi_path2parent(const char *path, unsigned int linkno,
		      struct lu_fid *parent_fid, char *name, size_t name_size);
int llapi_fd2parent(int fd, unsigned int linkno, struct lu_fid *parent_fid,
		    char *name, size_t name_size);
int llapi_rmfid(const char *path, struct fid_array *fa);
int llapi_rmfid_at(int fd, struct fid_array *fa);
int llapi_root_path_open(const char *device, int *outfd);
int llapi_chomp_string(char *buf);


int llapi_handle_to_fid(struct file_handle **handle, const struct lu_fid *fid);
int llapi_fid_to_handle(struct file_handle **handle, const struct lu_fid *fid);
int llapi_open_by_fid_at(int lustre_fd, const struct lu_fid *fid,
			 int open_flags);
int llapi_open_by_fid(const char *lustre_dir, const struct lu_fid *fid,
		      int open_flags);
int llapi_get_version_string(char *version, unsigned int version_size);
/* llapi_get_version() is deprecated, use llapi_get_version_string() instead */
int llapi_get_version(char *buffer, int buffer_size, char **version)
	__attribute__((deprecated("use llapi_get_version_string() instead")));
int llapi_get_data_version(int fd, __u64 *data_version, __u64 flags);
int llapi_file_flush(int fd);
int llapi_fsync(int fd);
extern int llapi_get_ost_layout_version(int fd, __u32 *layout_version);
int llapi_hsm_data_version_set(int fd, __u64 data_version);
int llapi_hsm_state_get_fd(int fd, struct hsm_user_state *hus);
int llapi_hsm_state_get(const char *path, struct hsm_user_state *hus);
int llapi_hsm_state_set_fd(int fd, __u64 setmask, __u64 clearmask,
			   __u32 archive_id);
int llapi_hsm_state_set(const char *path, __u64 setmask, __u64 clearmask,
			__u32 archive_id);
int llapi_hsm_register_event_fifo(const char *path);
int llapi_hsm_unregister_event_fifo(const char *path);
void llapi_hsm_log_error(enum llapi_message_level level, int _rc,
			 const char *fmt, va_list args);

int llapi_get_agent_uuid(char *path, char *buf, size_t bufsize);

int llapi_file_open_volatile_idx(const char *directory, int mdt_idx,
				 int open_flags);
int llapi_file_open_volatile_param(const char *directory, int mdt_idx,
				int open_flags, mode_t mode,
				const struct llapi_stripe_param *stripe_param);
static inline int llapi_file_open_volatile(const char *directory,
					   int open_flags)
{
	return llapi_file_open_volatile_idx(directory, -1, open_flags);
}

/* llapi_create_volatile*() deprecated in 2.18.0, use the equivalent
 * llapi_file_open_volatile*() instead.  These are kept as real functions
 * in the library so that applications already linked against it still
 * resolve the old symbols.
 */
int llapi_create_volatile_idx(const char *directory, int mdt_idx,
			      int open_flags)
	__attribute__((deprecated("use llapi_file_open_volatile_idx()")));
int llapi_create_volatile_param(const char *directory, int mdt_idx,
				int open_flags, mode_t mode,
				const struct llapi_stripe_param *stripe_param)
	__attribute__((deprecated("use llapi_file_open_volatile_param()")));
static inline __attribute__((deprecated("use llapi_file_open_volatile()")))
int llapi_create_volatile(const char *directory, int open_flags)
{
	return llapi_file_open_volatile_idx(directory, -1, open_flags);
}

int llapi_fswap_layouts_grouplock(int fd1, int fd2, __u64 dv1, __u64 dv2,
				  int gid,
				  enum lustre_swap_layouts_flags flags);
int llapi_fswap_layouts(int fd1, int fd2, __u64 dv1, __u64 dv2,
			enum lustre_swap_layouts_flags flags);
int llapi_swap_layouts(const char *path1, const char *path2, __u64 dv1,
		       __u64 dv2,
		       enum lustre_swap_layouts_flags flags);
int llapi_fswap_layout_fids(int fd_src, int fd_volatile,
			    const struct lu_fid *fid_src,
			    const struct lu_fid *fid_volatile,
			    __u64 dv_src, __u64 dv_volatile,
			    enum lustre_swap_layouts_flags flags);

/* Changelog interface. priv is private connection state, managed internally */

/* Records received are in extended format now, though most of them are still
 * written in disk in changelog_rec format (to save space and time), it's
 * converted to extended format in the lustre api to ease changelog analysis.
 */
#define HAVE_CHANGELOG_EXTEND_REC 1

enum changelog_send_extra_flag {
	/* Pack uid/gid into the changelog record */
	CHANGELOG_EXTRA_FLAG_UIDGID	= CLFE_UIDGID,
	/* Pack nid into the changelog record */
	CHANGELOG_EXTRA_FLAG_NID	= CLFE_NID,
	/* Pack open mode into the changelog record */
	CHANGELOG_EXTRA_FLAG_OMODE	= CLFE_OPEN,
	/* Pack xattr name into the changelog record */
	CHANGELOG_EXTRA_FLAG_XATTR	= CLFE_XATTR,
};

int llapi_changelog_register(const char *mdtname, const char *username,
			    const char *usermask, char *regname, size_t reglen);
int llapi_changelog_deregister(const char *mdtname, const char *regname);
int llapi_changelog_start(void **priv, enum changelog_send_flag flags,
			  const char *mdtname, long long startrec);
int llapi_changelog_start_user(void **priv, enum changelog_send_flag flags,
			       const char *mdtname, const char *username,
			       __u64 mask, long long startrec);
int llapi_changelog_fini(void **priv);
int llapi_changelog_recv(void *priv, struct changelog_rec **rech);
int llapi_changelog_in_buf(void *priv);
int llapi_changelog_free(struct changelog_rec **rech);
int llapi_changelog_get_fd(void *priv);
/* Allow records up to endrec to be destroyed; requires registered id. */
int llapi_changelog_clear(const char *mdtname, const char *idstr,
			  long long endrec);
int llapi_changelog_set_xflags(void *priv,
			       enum changelog_send_extra_flag extra_flags);
struct changelog_rec *
llapi_changelog_repack_rec(const struct changelog_rec *rec,
			   enum changelog_rec_flags crf_wanted,
			   enum changelog_rec_extra_flags cref_want);

#ifndef changelog_remap_rec
static inline void changelog_remap_rec(struct changelog_rec *rec,
				       enum changelog_rec_flags crf_wanted,
				       enum changelog_rec_extra_flags cref_want)
{
	struct changelog_rec *new_rec;

	new_rec = llapi_changelog_repack_rec((const struct changelog_rec *)rec,
					     crf_wanted, cref_want);
	if (new_rec) {
		size_t len = changelog_rec_size(rec) + rec->cr_namelen;

		memcpy(rec, new_rec, len);
		free(new_rec);
	}
}
#endif

/* HSM copytool interface.
 * priv is private state, managed internally by these functions
 */
struct hsm_copytool_private;
struct hsm_copyaction_private;

int llapi_hsm_copytool_register(struct hsm_copytool_private **priv,
				const char *mnt, int archive_count,
				int *archives, int rfd_flags);
int llapi_hsm_copytool_unregister(struct hsm_copytool_private **priv);
int llapi_hsm_copytool_get_fd(struct hsm_copytool_private *ct);
int llapi_hsm_copytool_recv(struct hsm_copytool_private *priv,
			    struct hsm_action_list **hal, int *msgsize);
int llapi_hsm_action_begin(struct hsm_copyaction_private **phcp,
			   const struct hsm_copytool_private *ct,
			   const struct hsm_action_item *hai,
			   int restore_mdt_index, int restore_open_flags,
			   bool is_error);
int llapi_hsm_action_end(struct hsm_copyaction_private **phcp,
			 const struct hsm_extent *he, int hp_flags, int errval);
int llapi_hsm_action_progress(struct hsm_copyaction_private *hcp,
			      const struct hsm_extent *he, __u64 total,
			      int hp_flags);
int llapi_hsm_action_get_dfid(const struct hsm_copyaction_private *hcp,
			      struct lu_fid *fid);
int llapi_hsm_action_get_fd(const struct hsm_copyaction_private *hcp);
int llapi_hsm_import(const char *dst, int archive, const struct stat *st,
		     unsigned long long stripe_size, int stripe_offset,
		     int stripe_count, enum lov_pattern stripe_pattern,
		     char *pool_name, struct lu_fid *newfid);

/* HSM user interface */
struct hsm_user_request *llapi_hsm_user_request_alloc(int itemcount,
						      int data_len);
int llapi_hsm_request(const char *path, const struct hsm_user_request *request);
int llapi_hsm_current_action(const char *path, struct hsm_current_action *hca);

/* JSON handling */
enum llapi_json_types {
	LLAPI_JSON_INTEGER = 1,
	LLAPI_JSON_BIGNUM,
	LLAPI_JSON_REAL,
	LLAPI_JSON_STRING
};

struct llapi_json_item {
	char			*lji_key;
	__u32			lji_type;
	union {
		int		lji_integer;
		__u64		lji_u64;
		double		lji_real;
		char		*lji_string;
	};
	struct llapi_json_item	*lji_next;
};

struct llapi_json_item_list {
	int			ljil_item_count;
	struct llapi_json_item	*ljil_items;
};

int llapi_json_init_list(struct llapi_json_item_list **item_list);
int llapi_json_destroy_list(struct llapi_json_item_list **item_list);
int llapi_json_add_item(struct llapi_json_item_list **item_list, char *key,
			__u32 type, void *val);
int llapi_json_write_list(struct llapi_json_item_list **item_list, FILE *fp);

/* File lease */
int llapi_lease_acquire(int fd, enum ll_lease_mode mode);
int llapi_lease_release_intent(int fd, struct ll_ioc_lease *data);
int llapi_lease_release(int fd);
int llapi_lease_set(int fd, const struct ll_ioc_lease *data);
int llapi_lease_check(int fd);
int llapi_lease_get(int fd, int mode); /* obsoleted */
int llapi_lease_put(int fd); /* obsoleted */

/* Group lock */
int llapi_group_lock(int fd, int gid);
int llapi_group_unlock(int fd, int gid);
int llapi_group_lock64(int fd, __u64 gid);
int llapi_group_unlock64(int fd, __u64 gid);

bool llapi_file_is_sparse(int fd);
off_t llapi_data_seek(int src_fd, off_t offset, size_t *length);
int llapi_hole_punch(int fd, off_t start, size_t length);

/* Ladvise */
int llapi_ladvise(int fd, unsigned long long flags, int num_advise,
		  struct llapi_lu_ladvise *ladvise);

/* PCC */
int llapi_pcc_attach(const char *path, __u32 id, enum lu_pcc_type type);
int llapi_pcc_attach_fid(const char *mntpath, const struct lu_fid *fid,
			 __u32 id, enum lu_pcc_type type);
int llapi_pcc_attach_fid_str(const char *mntpath, const char *fidstr,
			     __u32 id, enum lu_pcc_type type);
int llapi_pcc_detach_fd(int fd, __u32 flags);
int llapi_pcc_detach_fid(const char *mntpath, const struct lu_fid *fid,
			 __u32 flags);
int llapi_pcc_detach_fid_str(const char *mntpath, const char *fidstr,
			     __u32 flags);
int llapi_pcc_detach_file(const char *path, __u32 flags);
int llapi_pcc_detach_at(int dirfd, const struct lu_fid *fid,
			enum lu_pcc_detach_flags flags);
int llapi_pcc_state_get_fd(int fd, struct lu_pcc_state *state);
int llapi_pcc_state_get(const char *path, struct lu_pcc_state *state);
int llapi_pccdev_set(const char *mntpath, const char *cmd);
int llapi_pccdev_get(const char *mntpath);
int llapi_pcc_del(const char *mntpath, const char *pccpath,
		  enum lu_pcc_cleanup_flags flags);
int llapi_pcc_clear(const char *mntpath, enum lu_pcc_cleanup_flags flags);
int llapi_pcc_pin_file(const char *path, __u32 id);
int llapi_pcc_unpin_file(const char *path, __u32 id);
int llapi_pcc_backend_id_get(const char *path, enum lu_pcc_type type,
			     __u32 *id);

int llapi_pool_pin_fd(int fd, const char *pool_name);
int llapi_pool_pin_file(const char *path, const char *pool_name);
int llapi_pool_pin_fid(const char *lustre_dir, const struct lu_fid *fid,
		       const char *pool_name);
int llapi_pool_unpin_fd(int fd, const char *pool_name);
int llapi_pool_unpin_file(const char *path, const char *pool_name);
int llapi_pool_unpin_fid(const char *lustre_dir, const struct lu_fid *fid,
		       const char *pool_name);
int llapi_pool_undeny_fd(int fd, const char *pool_name);
int llapi_pool_pin_only_fd(int fd, const char *pool_name);
int llapi_pool_deny_fd(int fd, const char *pool_name);
int llapi_pool_is_pinned_fd(int fd, const char *pool_name);
int llapi_pool_is_pinned_file(const char *path, const char *pool_name);
int llapi_pool_is_pinned_fid(const char *lustre_dir,
		      const struct lu_fid *fid, const char *pool_name);

/** @} llapi */

/* llapi_layout user interface */

/**
 * An array element storing component info to be resynced during mirror
 * resynchronization.
 */
struct llapi_resync_comp {
	uint64_t lrc_start;
	uint64_t lrc_end;
	uint32_t lrc_mirror_id;
	uint32_t lrc_id;	/* component id */
	bool lrc_synced;
};

/** Opaque data type abstracting the layout of a Lustre file. */
struct llapi_layout;

int llapi_mirror_truncate(int fd, unsigned int id, off_t length);
ssize_t llapi_mirror_write(int fd, unsigned int id, const void *buf,
			   size_t count, off_t pos);
int llapi_mirror_find(struct llapi_layout *layout, uint64_t file_start,
		      uint64_t file_end, uint64_t *endp);
int llapi_layout_get_last_init_comp(struct llapi_layout *layout);
int llapi_layout_mirror_inherit(struct llapi_layout *f_layout,
				struct llapi_layout *m_layout);
int llapi_mirror_find_stale(struct llapi_layout *layout,
			    struct llapi_resync_comp *comp, size_t comp_size,
			    __u16 *mirror_ids, int ids_nr);
int llapi_mirror_find_stale_flags(struct llapi_layout *layout,
				  struct llapi_resync_comp *comp,
				  size_t comp_size, __u16 *mirror_ids,
				  int ids_nr,
				  uint32_t flags);
int llapi_mirror_resync_many_params(int fd, struct llapi_layout *layout,
				    struct llapi_resync_comp *comp_array,
				    int comp_size, uint64_t start, uint64_t end,
				    unsigned long stats_interval_sec,
				    uint64_t bandwidth_bytes_sec);
int llapi_ec_verify_comps(int fd, struct llapi_layout *layout,
			  __u32 *ecs, int ec_count);
int llapi_mirror_resync_many(int fd, struct llapi_layout *layout,
			     struct llapi_resync_comp *comp_array,
			     int comp_size, uint64_t start, uint64_t end);
int llapi_mirror_extend(int fd, const struct llapi_layout *layout);

/*
 * Flags to control how layouts are retrieved.
 */

enum llapi_layout_get_flags {
	/** Replace non-specified values with expected inherited values. */
	LLAPI_LAYOUT_GET_EXPECTED	= 0x0001,
	/** Use a temporary buffer to swab and return xattrs. */
	LLAPI_LAYOUT_GET_COPY		= 0x0002,
	/** Verify xattr contains sane layout values. */
	LLAPI_LAYOUT_GET_CHECK		= 0x0004,
};
/* compatibility macros for old interfaces */
#define LAYOUT_GET_EXPECTED	LLAPI_LAYOUT_GET_EXPECTED
#define LLAPI_LXF_COPY		LLAPI_LAYOUT_GET_COPY
#define LLAPI_LXF_CHECK		LLAPI_LAYOUT_GET_CHECK

/**
 * Return a pointer to a newly-allocated opaque data structure containing
 * the layout for the file at \a path.  The pointer should be freed with
 * llapi_layout_free() when it is no longer needed. Failure is indicated
 * by a NULL return value and an appropriate error code stored in errno.
 */
struct llapi_layout *llapi_layout_get_by_path(const char *path,
					     enum llapi_layout_get_flags flags);

/**
 * Return a pointer to a newly-allocated opaque data type containing the
 * layout for the file referenced by open file descriptor \a fd.  The
 * pointer should be freed with llapi_layout_free() when it is no longer
 * needed. Failure is indicated by a NULL return value and an
 * appropriate error code stored in errno.
 */
struct llapi_layout *llapi_layout_get_by_fd(int fd,
					    enum llapi_layout_get_flags flags);

/**
 * Set \p layout on the file descriptor \p fd and write the layout on the
 * file referenced by the file descriptor.
 *
 * Return -1 on error and set errno.
 */
int llapi_layout_set_by_fd(int fd, struct llapi_layout *layout);


/**
 * Return a pointer to a newly-allocated opaque data type containing the
 * layout for the file associated with Lustre file identifier
 * \a fid.  The string \a path must name a path within the
 * filesystem that contains the file being looked up, such as the
 * filesystem root.  The returned pointer should be freed with
 * llapi_layout_free() when it is no longer needed.  Failure is
 * indicated with a NULL return value and an appropriate error code
 * stored in errno.
 */
struct llapi_layout *llapi_layout_get_by_fid(const char *path,
					     const struct lu_fid *fid,
					     enum llapi_layout_get_flags flags);

/**
 * Return a pointer to a newly-allocated opaque data type containing the
 * layout for the file associated with extended attribute \a lov_xattr.  The
 * length of the extended attribute is \a lov_xattr_size. The \a lov_xattr
 * should be raw xattr without being swapped, since this function will swap it
 * properly. Thus, \a lov_xattr will be modified during the process. If the
 * \a LLAPI_LXF_CHECK flag of \a flags is set, this function will check whether
 * the objects count in lum is consistent with the stripe count in lum. This
 * check only apply to regular file, so \a LLAPI_LAYOUT_GET_CHECK flag should
 * be cleared if the xattr belongs to a directory. If the flag \a
 * LLAPI_LAYOUT_GET_COPY is set, this function will use a temporary buffer for
 * byte swapping when necessary, leaving \a lov_xattr untouched. Otherwise, the
 * byte swapping will be done to the \a lov_xattr buffer directly.  The returned
 * pointer should be freed with llapi_layout_free() when it is no longer
 * needed.  Failure is  * indicated with a NULL return value and an appropriate
 * error code stored in errno.
 */
struct llapi_layout *llapi_layout_get_by_xattr(void *lov_xattr,
					     ssize_t lov_xattr_size,
					     enum llapi_layout_get_flags flags);

/**
 * Set \p lum on the file descriptor \p fd and write the lum on the file
 * referenced by the file descriptor
 *
 * \retval -1 on error and set errno
 */
int llapi_layout_set_by_xattr(int fd, struct lov_user_md *lum);

/**
 * Allocate a new layout. Use this when creating a new file with
 * llapi_layout_file_create().
 */
struct llapi_layout *llapi_layout_alloc(void);

/**
 * Free memory allocated for \a layout.
 */
void llapi_layout_free(struct llapi_layout *layout);

/**
 * llapi_layout_merge() - Merge a composite layout into another one.
 * @dst_layout: Destination composite layout.
 * @src_layout: Source composite layout.
 *
 * This function copies all of the components from @src_layout and
 * appends them to @dst_layout.
 *
 * Return: 0 on success or -1 on failure.
 */
int llapi_layout_merge(struct llapi_layout **dst_layout,
		       const struct llapi_layout *src_layout);

/** Not a valid stripe size, offset, or RAID pattern. */
#define LLAPI_LAYOUT_INVALID	0x1000000000000001ULL

/**
 * When specified or returned as the value for stripe count,
 * stripe size, offset, or RAID pattern, the filesystem-wide
 * default behavior will apply.
 */
#define LLAPI_LAYOUT_DEFAULT	(LLAPI_LAYOUT_INVALID + 1)

/**
 * When specified or returned as the value for stripe count, all
 * available OSTs will be used.
 */
#define LLAPI_OVERSTRIPE_COUNT_MIN    ((__s16)LOV_ALL_STRIPES)      /*  -1 */
#define LLAPI_OVERSTRIPE_COUNT_MAX    ((__s16)LOV_ALL_STRIPES_WIDE) /* -32 */
#define LLAPI_LAYOUT_WIDE_MIN (LLAPI_LAYOUT_DEFAULT + \
			       (-LLAPI_OVERSTRIPE_COUNT_MIN))
#define LLAPI_LAYOUT_WIDE_MAX (LLAPI_LAYOUT_DEFAULT + \
			       (-LLAPI_OVERSTRIPE_COUNT_MAX))
#define LLAPI_LAYOUT_WIDE     LLAPI_LAYOUT_WIDE_MIN /* backward compatibility */

/**
 * When specified as the value for layout pattern, file objects will be
 * stored using RAID0.  That is, data will be split evenly and without
 * redundancy across all OSTs in the layout.
 */
#define LLAPI_LAYOUT_RAID0		0x00000000ULL
#define LLAPI_LAYOUT_MDT		0x00000002ULL
#define LLAPI_LAYOUT_OVERSTRIPING	0x00000004ULL
#define LLAPI_LAYOUT_FOREIGN		0x00000008ULL
#define LLAPI_LAYOUT_COMPRESS		0x00000010ULL
#define LLAPI_LAYOUT_PARITY		0x00000020ULL

/**
 * The layout includes a specific set of OSTs on which to allocate.
 */
#define LLAPI_LAYOUT_SPECIFIC	0x2000000000000000ULL

/**
 * A valid ost index should be less than maximum valid OST index (UINT_MAX).
 */
#define LLAPI_LAYOUT_IDX_MAX	0x00000000FFFFFFFFULL

/**
 * Mirror link ID value meaning "not linked to any parity component".
 */
#define LLAPI_MIRROR_LINK_NONE	0

/**
 * Flags to modify how layouts are retrieved.
 */
/******************** Stripe Count ********************/

/**
 * Store the stripe count of \a layout in \a count.
 *
 * \retval  0 Success
 * \retval -1 Error with status code in errno.
 */
int llapi_layout_stripe_count_get(const struct llapi_layout *layout,
				  uint64_t *count);

/**
 * Set the stripe count of \a layout to \a count.
 *
 * \retval  0 Success.
 * \retval -1 Invalid argument, errno set to EINVAL.
 */
int llapi_layout_stripe_count_set(struct llapi_layout *layout, uint64_t count);

/**
 * Check if the stripe count \a stripe_count \a is valid.
 */
bool llapi_layout_stripe_count_is_valid(int64_t stripe_count);
/******************** Stripe Size ********************/

/**
 * Store the stripe size of \a layout in \a size.
 *
 * \retval  0 Success.
 * \retval -1 Invalid argument, errno set to EINVAL.
 */
int llapi_layout_stripe_size_get(const struct llapi_layout *layout,
				 uint64_t *size);

/**
 * Set the stripe size of \a layout to \a stripe_size.
 *
 * \retval  0 Success.
 * \retval -1 Invalid argument, errno set to EINVAL.
 */
int llapi_layout_stripe_size_set(struct llapi_layout *layout, uint64_t size);


/******************** Extension Size ********************/

/**
 * Store the extension size of \a layout in \a size.
 *
 * \retval  0 Success.
 * \retval -1 Invalid argument, errno set to EINVAL.
 */
int llapi_layout_extension_size_get(const struct llapi_layout *layout,
				    uint64_t *size);

/**
 * Set the extension size of \a layout to \a stripe_size.
 *
 * \retval  0 Success.
 * \retval -1 Invalid argument, errno set to EINVAL.
 */
int llapi_layout_extension_size_set(struct llapi_layout *layout, uint64_t size);


/******************** Stripe Pattern ********************/

/**
 * Store the stripe pattern of \a layout in \a pattern.
 *
 * \retval 0  Success.
 * \retval -1 Error with status code in errno.
 */
int llapi_layout_pattern_get(const struct llapi_layout *layout,
			     uint64_t *pattern);

/**
 * Set the stripe pattern of \a layout to \a pattern.
 *
 * \retval  0 Success.
 * \retval -1 Invalid argument, errno set to EINVAL.
 */
int llapi_layout_pattern_set(struct llapi_layout *layout, uint64_t pattern);

/******************** OST Index ********************/

/**
 * Store the index of the OST where stripe number \a stripe_number is stored
 * in \a index.
 *
 * An error return value will result from a NULL layout, if \a
 * stripe_number is out of range, or if \a layout was not initialized
 * with llapi_layout_lookup_by{path,fd,fid}().
 *
 * \retval  0 Success
 * \retval -1 Invalid argument, errno set to EINVAL.
 */
int llapi_layout_ost_index_get(const struct llapi_layout *layout,
			       uint64_t stripe_number, uint64_t *index);

/**
 * Set the OST index associated with stripe number \a stripe_number to
 * \a ost_index.
 * NB: This is currently supported only for \a stripe_number = 0 and
 * other usage will return ENOTSUPP in errno.  A NULL \a layout or
 * out-of-range \a stripe_number will return EINVAL in errno.
 *
 * \retval  0 Success.
 * \retval -1 Error with errno set to non-zero value.
 */
int llapi_layout_ost_index_set(struct llapi_layout *layout, int stripe_number,
			       uint64_t index);

/**
 * Reset the OST index on all components in \a layout to LLAPI_LAYOUT_DEFAULT.
 *
 * This is useful when reusing a file layout that was copied from an existing
 * file and to be used for a new file (e.g. when mirroring or migrating or
 * copying a file), so the objects are allocated on different OSTs.
 *
 * \retval  0 Success.
 * \retval -1 Error with errno set to non-zero value.
 */
int llapi_layout_ost_index_reset(struct llapi_layout *layout);

/******************** Pool Name ********************/

/**
 * Store up to \a pool_name_len characters of the name of the pool of
 * OSTs associated with \a layout into the buffer pointed to by
 * \a pool_name.
 *
 * The correct calling form is:
 *
 *   llapi_layout_pool_name_get(layout, pool_name, sizeof(pool_name));
 *
 * A pool defines a set of OSTs from which file objects may be
 * allocated for a file using \a layout.
 *
 * On success, the number of bytes stored is returned, excluding the
 * terminating '\0' character (zero indicates that \a layout does not
 * have an associated OST pool).  On error, -1 is returned and errno is
 * set appropriately. Possible sources of error include a NULL pointer
 * argument or insufficient space in \a dest to store the pool name,
 * in which cases errno will be set to EINVAL.
 *
 * \retval 0+		The number of bytes stored in \a dest.
 * \retval -1		Invalid argument, errno set to EINVAL.
 */
int llapi_layout_pool_name_get(const struct llapi_layout *layout,
			      char *pool_name, size_t pool_name_len);

/**
 * Set the name of the pool of OSTs from which file objects will be
 * allocated to \a pool_name.
 *
 * If the pool name uses "fsname.pool" notation to qualify the pool name
 * with a filesystem name, the "fsname." portion will be silently
 * discarded before storing the value. No validation that \a pool_name
 * is an existing non-empty pool in filesystem \a fsname will be
 * performed.  Such validation can be performed by the application if
 * desired using the llapi_search_ost() function.  The maximum length of
 * the stored value is defined by the constant LOV_MAXPOOLNAME.
 *
 * \retval  0	Success.
 * \retval -1	Invalid argument, errno set to EINVAL.
 */
int llapi_layout_pool_name_set(struct llapi_layout *layout,
			       const char *pool_name);

/******************** File Creation ********************/

/**
 * Open an existing file at \a path, or create it with the specified
 * \a layout and \a mode.
 *
 * One access mode and zero or more file creation flags and file status
 * flags May be bitwise-or'd in \a open_flags (see open(2)).  Return an
 * open file descriptor for the file.  If \a layout is non-NULL and
 * \a path is not on a Lustre filesystem this function will fail and set
 * errno to ENOTTY.
 *
 * An already existing file may be opened with this function, but
 * \a layout and \a mode will not be applied to it.  Callers requiring a
 * guarantee that the opened file is created with the specified
 * \a layout and \a mode should use llapi_layout_file_create().
 *
 * A NULL \a layout may be specified, in which case the standard Lustre
 * behavior for assigning layouts to newly-created files will apply.
 *
 * \retval 0+ An open file descriptor.
 * \retval -1 Error with status code in errno.
 */
int llapi_layout_file_open(const char *path, int open_flags, mode_t mode,
			   const struct llapi_layout *layout);

/**
 * Create a new file at \a path with the specified \a layout and \a mode.
 *
 * One access mode and zero or more file creation flags and file status
 * flags May be bitwise-or'd in \a open_flags (see open(2)).  Return an
 * open file descriptor for the file.  If \a layout is non-NULL and
 * \a path is not on a Lustre filesystem this function will fail and set
 * errno to ENOTTY.
 *
 * The function call
 *
 *   llapi_layout_file_create(path, open_flags, mode, layout)
 *
 * shall be equivalent to:
 *
 *   llapi_layout_file_open(path, open_flags|O_CREAT|O_EXCL, mode, layout)
 *
 * It is an error if \a path specifies an existing file.
 *
 * A NULL \a layout may be specified, in which the standard Lustre
 * behavior for assigning layouts to newly-created files will apply.
 *
 * \retval 0+ An open file descriptor.
 * \retval -1 Error with status code in errno.
 */
int llapi_layout_file_create(const char *path, int open_flags, int mode,
			     const struct llapi_layout *layout);

/**
 * Create volatile file in \a directory with specified \a layout and
 * \a mode on the specified \a mdt_idx (-1 selects MDT automatically).
 *
 * One access mode and zero or more file creation flags and file status
 * flags May be bitwise-or'd in \a open_flags (see open(2)).  A read-only
 * access mode is promoted to O_RDWR, and O_CREAT, O_EXCL and O_NOFOLLOW
 * are always added, since the file has to be created to be returned.
 * Return an open file descriptor for the file.  If \a layout is non-NULL
 * and \a directory is not on a Lustre filesystem this function will fail
 * and set errno to ENOTTY.
 *
 * The file has no name in \a directory and is removed once all open file
 * descriptors to it are closed.
 *
 * \param[in]	directory	directory from which to inherit layout/MDT idx
 * \param[in]	mdt_idx		MDT index on which the file is created,
 *				\a mdt_idx == -1 means no specific MDT
 * \param[in]	open_flags	standard open(2) flags
 * \param[in]	mode		standard open(2) mode
 * \param[in]	layout		layout for the new file, default if NULL
 *
 * \retval	0+ An open file descriptor.
 * \retval	-errno on error (errno is also set).  NB this differs from
 *		llapi_layout_file_open() and llapi_layout_file_create()
 *		above, which return -1.
 */
int llapi_layout_file_open_volatile(const char *directory, int mdt_idx,
				int open_flags, mode_t mode,
				const struct llapi_layout *layout);

/**
 * Set flags to the header of component layout.
 */
int llapi_layout_flags_set(struct llapi_layout *layout, uint32_t flags);
int llapi_layout_flags_get(struct llapi_layout *layout, uint32_t *flags);
const char *llapi_layout_flags_string(uint32_t flags);
__u16 llapi_layout_string_flags(char *string);
char *llapi_lov_pattern_string(enum lov_pattern pattern, char *buf,
			       size_t buflen);
int llapi_lov_string_pattern(const char *string, enum lov_pattern *pattern);

/**
 * llapi_layout_mirror_count_get() - Get mirror count from the header of
 *				     a layout.
 * @layout: Layout to get mirror count from.
 * @count:  Returned mirror count value.
 *
 * This function gets mirror count from the header of a layout.
 *
 * Return: 0 on success or -1 on failure.
 */
int llapi_layout_mirror_count_get(struct llapi_layout *layout,
				  uint16_t *count);

/**
 * llapi_layout_mirror_count_set() - Set mirror count to the header of a layout.
 * @layout: Layout to set mirror count in.
 * @count:  Mirror count value to be set.
 *
 * This function sets mirror count to the header of a layout.
 *
 * Return: 0 on success or -1 on failure.
 */
int llapi_layout_mirror_count_set(struct llapi_layout *layout,
				  uint16_t count);

/**
 * llapi_layout_mirror_count_sync() - Synchronize mirror count from components
 * @layout: layout to synchronize
 *
 * Iterates over all components and counts mirror boundaries (components with
 * extent start == 0). Updates the layout's mirror count and each component's
 * mirror ID accordingly.
 *
 * Return: 0 on success or -1 on failure.
 */
int llapi_layout_mirror_count_sync(struct llapi_layout *layout);

/**
 * Fetch the start and end offset of the current layout component.
 */
int llapi_layout_comp_extent_get(const struct llapi_layout *layout,
				 uint64_t *start, uint64_t *end);
/**
 * Set the extent of current layout component.
 */
int llapi_layout_comp_extent_set(struct llapi_layout *layout,
				 uint64_t start, uint64_t end);

/* PFL component flags table */
static const struct comp_flag_name {
	enum lov_comp_md_entry_flags cfn_flag;
	const char *cfn_name;
} comp_flags_table[] = {
	{ LCME_FL_INIT,		"init" },
	{ LCME_FL_STALE,	"stale" },
	{ LCME_FL_PREF_RW,	"prefer" },
	{ LCME_FL_PREF_RD,	"prefrd" },
	{ LCME_FL_PREF_WR,	"prefwr" },
	{ LCME_FL_OFFLINE,	"offline" },
	{ LCME_FL_NOSYNC,	"nosync" },
	{ LCME_FL_EXTENSION,	"extension" },
	{ LCME_FL_PARITY,	"parity" },
	{ LCME_FL_COMPRESS,	"compress" },
	{ LCME_FL_PARTIAL,	"partial" },
	{ LCME_FL_NOCOMPR,	"nocompr" },
	{ LCME_FL_IS_LINK_ID,	"link_id" },
};

/* HSM component flags table */
static const struct hsm_flag_name {
	enum hsm_states	 hfn_flag;
	const char	*hfn_name;
} hsm_flags_table[] = {
	{ HS_NONE,	"none" },
	{ HS_EXISTS,	"exists" },
	{ HS_DIRTY,	"dirty" },
	{ HS_RELEASED,	"released" },
	{ HS_ARCHIVED,	"archived" },
	{ HS_NORELEASE,	"norelease" },
	{ HS_NOARCHIVE,	"noarchive" },
	{ HS_LOST,	"lost" },
	{ HS_PCCRW,	"pccrw" },
	{ HS_PCCRO,	"pccro" },
};

/* Currently known file attributes.
 * Update if more attributes are added in lustre_user.h.
 */
static const struct attrs_name {
	uint64_t	 an_attr;
	const char	*an_name;
	const char	 an_shortname;
} attrs_array[] = {
	{ STATX_ATTR_COMPRESSED, "Compressed",	'c' },
	{ STATX_ATTR_IMMUTABLE,	 "Immutable",	'i' },
	{ STATX_ATTR_APPEND,	 "Append_Only", 'a' },
	{ STATX_ATTR_NODUMP,	 "No_Dump",	'd' },
	{ STATX_ATTR_ENCRYPTED,  "Encrypted",	'E' },
	{ STATX_ATTR_AUTOMOUNT,  "Automount",	'M' },
	{ 0,			 NULL,		 0  }
};

/**
 * Gets the attribute flags of the current component.
 */
int llapi_layout_comp_flags_get(const struct llapi_layout *layout,
				uint32_t *flags);
/**
 * Sets the specified flags of the current component leaving other flags as-is.
 */
int llapi_layout_comp_flags_set(struct llapi_layout *layout, uint32_t flags);
/**
 * Clears the flags specified in the flags leaving other flags as-is.
 */
int llapi_layout_comp_flags_clear(struct llapi_layout *layout, uint32_t flags);
/**
 * Fetches the file-unique component ID of the current layout component.
 */
int llapi_layout_comp_id_get(const struct llapi_layout *layout, uint32_t *id);
/**
 * Fetches the mirror ID of the current layout component.
 */
int llapi_layout_mirror_id_get(const struct llapi_layout *layout, uint32_t *id);
/**
 * Fetches the mirror link ID of the current layout component.
 * Returns LLAPI_MIRROR_LINK_NONE if not linked to any parity component.
 */
int llapi_layout_comp_mirror_link_id_get(const struct llapi_layout *layout,
					 uint16_t *id);
/**
 * Adds one component to the existing composite or plain layout.
 */
int llapi_layout_comp_add(struct llapi_layout *layout);
/**
 * Adds one component to the existing composite or plain layout with extent.
 */
int llapi_layout_comp_add_extent(struct llapi_layout *layout,
				 uint64_t start, uint64_t end);
/**
 * Adds one EC component to the existing composite or plain layout.
 */
int llapi_layout_comp_add_ec(struct llapi_layout *layout, uint32_t mirror_id,
			     uint64_t start, uint64_t end,
			     uint8_t dstripe_count, uint8_t cstripe_count);
/**
 * Adds one EC parity component bound to a data mirror outside the layout.
 */
int llapi_layout_comp_add_parity_only(struct llapi_layout *layout,
				      uint16_t target_mirror_id,
				      uint64_t start, uint64_t end,
				      uint8_t dstripe_count,
				      uint8_t cstripe_count,
				      uint64_t stripe_size,
				      uint64_t data_stripe_count,
				      const char *pool_name);
/**
 * Get EC coding stripe count from the current component.
 */
int llapi_layout_ec_cstripe_count_get(const struct llapi_layout *layout,
				      uint8_t *cstripe_count);
/**
 * Get EC data stripe count from the current component.
 */
int llapi_layout_ec_dstripe_count_get(const struct llapi_layout *layout,
				      uint8_t *dstripe_count);
/**
 * Check whether a mirror of the layout is an EC parity mirror.
 */
int llapi_layout_is_parity_mirror(const struct llapi_layout *layout,
				  uint32_t mirror_id);
/**
 * Adds a first component of a mirror to the existing composite layout.
 */
int llapi_layout_add_first_comp(struct llapi_layout *layout);
/**
 * Deletes the current layout component from the composite layout.
 */
int llapi_layout_comp_del(struct llapi_layout *layout);

enum llapi_layout_comp_use {
	LLAPI_LAYOUT_COMP_USE_FIRST = 1,
	LLAPI_LAYOUT_COMP_USE_LAST = 2,
	LLAPI_LAYOUT_COMP_USE_NEXT = 3,
	LLAPI_LAYOUT_COMP_USE_PREV = 4,

	/* ensure -fshort-enums keeps u32 size for interop */
	_LLAPI_LAYOUT_COMP_TYPE_SIZE = (__u32)-1,
};

/**
 * Set the currently active component to the specified component ID.
 */
int llapi_layout_comp_use_id(struct llapi_layout *layout, uint32_t id);
/**
 * Select the currently active component at the specified position.
 */
int llapi_layout_comp_use(struct llapi_layout *layout,
			  enum llapi_layout_comp_use pos);
/**
 * Add layout components to an existing file.
 */
int llapi_layout_file_comp_add(const char *path,
			       const struct llapi_layout *layout);
/**
 * Delete component(s) by the specified component id or flags.
 */
int llapi_layout_file_comp_del(const char *path, uint32_t id, uint32_t flags);
/**
 * Change flags or other parameters of the component(s) by component ID of an
 * existing file. The component to be modified is specified by the
 * comp->lcme_id value, which must be an unique component ID. The new
 * attributes are passed in by @comp and @valid is used to specify which
 * attributes in the component are going to be changed.
 */
int llapi_layout_file_comp_set(const char *path, uint32_t *ids, uint32_t *flags,
			       size_t count);
/**
 * Check if the file layout is composite.
 */
bool llapi_layout_is_composite(struct llapi_layout *layout);

enum {
	LLAPI_LAYOUT_ITER_CONT = 0,
	LLAPI_LAYOUT_ITER_STOP = 1,
};

/**
 * Iteration callback function.
 *
 * \retval LLAPI_LAYOUT_ITER_CONT	Iteration proceeds
 * \retval LLAPI_LAYOUT_ITER_STOP	Stop iteration
 * \retval < 0				error code
 */
typedef int (*llapi_layout_iter_cb)(struct llapi_layout *layout, void *cbdata);

/**
 * Iterate every components in the @layout and call callback function @cb.
 *
 * \param[in] layout	component layout list.
 * \param[in] cb	callback function called for each component
 * \param[in] cbdata	callback data passed to the callback function
 *
 * \retval < 0				error happens during the iteration
 * \retval LLAPI_LAYOUT_ITER_CONT	finished the iteration w/o error
 * \retval LLAPI_LAYOUT_ITER_STOP	got something, stop the iteration
 */
int llapi_layout_comp_iterate(struct llapi_layout *layout,
			      llapi_layout_iter_cb cb, void *cbdata);

int llapi_verify_pool_name(struct llapi_layout *layout, void *arg);

/* I/O scope */
int llapi_io_scope_set(int fd, const struct ll_ioc_io_scope *scope);
int llapi_io_scope_clear(int fd);

/**
 * FLR: mirror operation APIs
 */
int llapi_mirror_set(int fd, unsigned int id);
int llapi_mirror_clear(int fd);
ssize_t llapi_mirror_read(int fd, unsigned int id,
			   void *buf, size_t count, off_t pos);
ssize_t llapi_mirror_copy_many(int fd, __u16 src, __u16 *dst, size_t count);
int llapi_mirror_copy(int fd, unsigned int src, unsigned int dst,
		      off_t pos, size_t count);
off_t llapi_mirror_data_seek(int fd, unsigned int id, off_t pos, size_t *size);
int llapi_mirror_punch(int fd, unsigned int id, off_t start, size_t length);
bool llapi_mirror_is_sparse(int fd, unsigned int id);

int llapi_heat_get(int fd, struct lu_heat *heat);
int llapi_heat_set(int fd, __u64 flags);

int llapi_ioctl(int fd, unsigned int cmd, void *buf);

int llapi_layout_sanity(struct llapi_layout *layout, bool incomplete, bool flr);
int llapi_layout_v2_sanity(struct llapi_layout *layout, bool incomplete,
			   bool flr, char *fsname);
void llapi_layout_sanity_perror(int error);
int llapi_layout_dom_size(struct llapi_layout *layout, uint64_t *size);

enum llapi_param_flags {
	/* also match MODULE/PARAM in /sys/module/MODULE/parameters/PARAM */
	LLAPI_PARAM_MODULES		= 0x0001,
	/* if no Lustre parameter matches, try Lustre/LNet module parameters */
	LLAPI_PARAM_MODULES_FALLBACK	= 0x0002,
	/* MODULES already includes what MODULES_FALLBACK would find */
	LLAPI_PARAM_ALL			= LLAPI_PARAM_MODULES,
};

int llapi_param_get_paths(const char *pattern, glob_t *paths);
int llapi_param_get_paths_flags(const char *pattern, glob_t *paths,
				enum llapi_param_flags flags);
int llapi_param_get_value(const char *path, char **buf, size_t *buflen);
void llapi_param_paths_free(glob_t *paths);

#define MAXPROJNAME	32

enum ll_project_valid {
	LPRJ_VALID_SIZE		= 0x0001,
	LPRJ_VALID_ID		= 0x0002,
	LPRJ_VALID_NAME		= 0x0004,
	LPRJ_VALID_SUPPORTED	= LPRJ_VALID_SIZE|LPRJ_VALID_NAME|LPRJ_VALID_ID,
};

struct ll_project {
	__u16			lprj_valid;
	__u16			lprj_size;
	__u32			lprj_projid;
	char			lprj_projname[MAXPROJNAME];
	__u64			lprj_padding[27];
};

struct ll_project_handle;

/* open project mapping file and maintain state across calls in @hdl */
int llapi_project_open(const char *name, struct ll_project_handle **hdl,
		       char *mode);
/* close project mapping file and release state in @hdl */
int llapi_project_close(struct ll_project_handle *hdl);
/* populate remaining fields in @lprj from open @hdl based on valid fields */
int llapi_project_get(struct ll_project_handle *hdl, struct ll_project *lprj);
/* free any allocated memory in @lprj */
int llapi_project_put(struct ll_project_handle *hdl, struct ll_project *lprj,
		      int flags);
/* populate fields in @lprj based on requested @name from open @hdl */
int llapi_project_fgetnam(struct ll_project_handle *hdl, struct ll_project *prj,
			  const char *name);
/* populate fields in @lprj based on requested @name */
int llapi_project_getnam(struct ll_project *prj, const char *name);
/* populate fields in @lprj based on requested @name from open @hdl */
int llapi_project_fgetprjid(struct ll_project_handle *hdl,
			    struct ll_project *prj, const unsigned int prjid);
/* populate fields in @lprj based on requested @prjid */
int llapi_project_getprjid(struct ll_project *prj, __u32 prjid);
/** @} llapi */

#if defined(__cplusplus)
}
#endif

#endif

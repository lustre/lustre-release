/* SPDX-License-Identifier: GPL-2.0 */

/*
 * Copyright (c) 2003, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2011, 2017, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 */

#ifndef LLITE_INTERNAL_H
#define LLITE_INTERNAL_H

#include <obd.h>
#include <lustre_disk.h>  /* for s2sbi */
#include <lustre_linkea.h>

/* for struct cl_lock_descr and struct cl_io */
#include <cl_object.h>
#include <lustre_lmv.h>
#include <lustre_mdc.h>
#include <lustre_intent.h>
#include <linux/compat.h>
#include <linux/aio.h>
#include <linux/parser.h>
#include <linux/seqlock.h>
#include <linux/xattr.h>
#include <linux/posix_acl_xattr.h>
#include <lustre_compat.h>
#include <lustre_crypto.h>
#include <range_lock.h>

#include "vvp_internal.h"
#include "pcc.h"
#include "foreign_symlink.h"

/** Only used on client-side for indicating the tail of dir hash/offset. */
#define LL_DIR_END_OFF          0x7fffffffffffffffULL
#define LL_DIR_END_OFF_32BIT    0x7fffffffUL

/* 4UL * 1024 * 1024 */
#define LL_MAX_BLKSIZE_BITS 22

#define LL_IT2STR(it) ((it) ? ldlm_it2str((it)->it_op) : "0")

#define TIMES_SET_FLAGS (ATTR_MTIME_SET | ATTR_ATIME_SET | ATTR_CTIME_SET | \
			 ATTR_TIMES_SET)

struct ll_dentry_data {
	unsigned int			lld_sa_generation;
	unsigned int			lld_invalid:1;
	struct rcu_head			lld_rcu_head;
};

#define ll_d2d(de) ((struct ll_dentry_data *)((de)->d_fsdata))

static inline void set_lld_invalid(struct dentry *de, int flag)
{
	struct ll_dentry_data *lld;

	rcu_read_lock();
	lld = ll_d2d(de);
	if (lld)
		lld->lld_invalid = flag;
	rcu_read_unlock();
}

#define LLI_INODE_MAGIC                 0x111d0de5
#define LLI_INODE_DEAD                  0xdeadd00d

struct ll_getname_data {
	struct dir_context	ctx;
	struct ll_sb_info *lgd_sbi;	/* for error reporting */
	char		*lgd_name;	/* points to buf with NAME_MAX+1 size */
	struct lu_fid	lgd_fid;	/* target fid we are looking for */
	struct lu_dirent *lgd_lde;	/* dirent currently passed to filldir */
	int		lgd_found;	/* inode matched? */
};

struct ll_grouplock {
	struct lu_env	*lg_env;
	struct cl_io	*lg_io;
	struct cl_lock	*lg_lock;
	unsigned long	 lg_gid;
};

/* See comment on trunc_sem_down_read_nowait */
struct ll_trunc_sem {
	/* when positive, this is a count of readers, when -1, it indicates
	 * the semaphore is held for write, and 0 is unlocked
	 */
	atomic_t	ll_trunc_readers;
	/* this tracks a count of waiting writers */
	atomic_t	ll_trunc_waiters;
};

enum ll_sa_pattern {
	LSA_PATTERN_NONE		= 0x0000,
	/* once detected, and found no statahead pattern matched */
	LSA_PATTERN_INVALID		= 0x0001,
	/* do the directory listing. i.e ls $dir */
	LSA_PATTERN_LIST		= 0x0002,
	/* regularized file name scanning, i.e. mdtest.$i */
	LSA_PATTERN_FNAME		= 0x0004,
	/* statahead advise via statahead hint from users */
	LSA_PATTERN_ADVISE		= 0x0008,
	/* have called opendir() on the parent dir */
	LSA_PATTERN_OPENDIR		= 0x0010,
	/* not first dirent, or is "." for listing */
	LSA_PATTERN_LS_NOT_FIRST_DE	= 0x0100,
	/* the file names of stat() calls has regularized predictable format */
	LSA_PATTERN_FN_PREDICT		= 0x1000,
	/* fname statahead workload similar to mdtest shared dir stat() */
	LSA_PATTERN_FN_SHARED		= 0x2000,
	/* fname statahead workload similar to mdtest unique dir stat() */
	LSA_PATTERN_FN_UNIQUE		= 0x4000,
	/* fname statahead workload with stride regularized naming format */
	LSA_PATTERN_FN_STRIDE		= 0x8000,
	LSA_PATTERN_MASK		= (LSA_PATTERN_LIST |
					   LSA_PATTERN_FNAME |
					   LSA_PATTERN_ADVISE),
	LSA_PATTERN_SFNAME		= (LSA_PATTERN_FNAME |
					   LSA_PATTERN_FN_SHARED),
	LSA_PATTERN_MAX,
};

struct ll_inode_info {
	__u32				lli_inode_magic;
	rwlock_t			lli_lock;

	__u32				lli_projid;   /* project id */

	/* BIT(enum ll_file_internal_flags) */
	volatile unsigned long		lli_flags;
	struct posix_acl		*lli_posix_acl;

	/* identifying fields for both metadata and data stacks. */
	struct lu_fid			lli_fid;
	/* master inode fid for stripe directory */
	struct lu_fid			lli_pfid;

	/* Need all three because every inode may be opened in different mode */
	struct obd_client_handle       *lli_mds_read_och;
	struct obd_client_handle       *lli_mds_write_och;
	struct obd_client_handle       *lli_mds_exec_och;
	__u64				lli_open_fd_read_count;
	__u64				lli_open_fd_write_count;
	__u64				lli_open_fd_exec_count;

	/* Protects access to och pointers and their usage counters */
	struct mutex			lli_och_mutex;

	struct inode			lli_vfs_inode;

	/* the most recent timestamps obtained from mds */
	s64				lli_atime;
	s64				lli_mtime;
	s64				lli_ctime;
	s64				lli_btime;
	spinlock_t			lli_agl_lock;
	/* need to ll_mdsync() newly created inode to MDT */
	unsigned int			lli_need_sync_to_mds:1;
	/* need to ll_fsync() file writes for "sync_on_close" */
	unsigned int			lli_need_sync_to_oss:1;

	/* inode specific open lock caching threshold */
	u32				lli_open_thrsh_count;
	/* Number of times this inode was opened */
	u64				lli_open_fd_count;
	/* When last close was performed on this inode */
	ktime_t				lli_close_fd_time;

	/* Try to make the d::member and f::member are aligned. Before using
	 * these members, make clear whether it is directory or not.
	 */
	union {
		/* for directory */
		struct {
			/* metadata statahead */
			/* since parent-child threads can share the same @file
			 * struct, "opendir_key" is the token when dir close for
			 * case of parent exit before child -- it is me should
			 * cleanup the dir readahead.
			 */
			void			       *lli_opendir_key;
			struct ll_statahead_info       *lli_sai;
			struct ll_statahead_context    *lli_sax;
			/* protect statahead stuff. */
			spinlock_t			lli_sa_lock;
			/* "stat_pid" is the token when lookup/revalid
			 * -- I am the owner of dir statahead.
			 */
			pid_t				lli_stat_pid;
			/* directory depth to ROOT */
			unsigned short			lli_dir_depth;
			/* directory depth to ancestor whose default LMV is
			 * inherited.
			 */
			unsigned short			lli_inherit_depth;
			/* stat will try to access statahead entries or start
			 * statahead if this flag is set, and this flag will be
			 * set upon dir open, and cleared when dir is closed,
			 * statahead hit ratio is too low, or start statahead
			 * thread failed.
			 */
			unsigned short			lli_sa_enabled:1,
			/* default LMV is explicitly set in inode on MDT, this
			 * is for old server, or default LMV is set by
			 * "lfs setdirstripe -D".
			 */
							lli_def_lsm_obj_set:1;
			/* generation for statahead */
			unsigned int			lli_sa_generation;
			/* access pattern for statahead */
			enum ll_sa_pattern		lli_sa_pattern;
			/*
			 * suffix index number of the latest stat dentry. It
			 * is used for the detection of the file name statahead
			 * pattern.
			 */
			__u32				lli_sa_fname_index;
			/*
			 * indicate the count that the suffix index number
			 * matched continuously. This field is using for the
			 * detection of the file name statahead pattern.
			 */
			unsigned int			lli_sa_match_count;
			/* rw lock protects lli_lsm_md */
			struct rw_semaphore		lli_lsm_sem;
			/* directory stripe information */
			struct lmv_stripe_object	*lli_lsm_obj;
			/* directory default LMV */
			struct lmv_stripe_object	*lli_def_lsm_obj;
		};

		/* for non-directory */
		struct {
			struct range_lock_tree	lli_write_tree;
			struct mutex		lli_size_mutex;
			/*
			 * File KMS bound for fast reads. Updated under the
			 * cl_object attribute lock, read without it.
			 */
			loff_t			lli_kms;
			char			*lli_symlink_name;
			struct ll_trunc_sem	lli_trunc_sem;
			struct mutex		lli_setattr_mutex;

			struct rw_semaphore	lli_glimpse_sem;
			ktime_t			lli_glimpse_time;
			struct list_head	lli_agl_list;
			__u64			lli_agl_index;

			/* for writepage() only to communicate to fsync */
			int			lli_async_rc;

			__u32			lli_heat_flags;
			/* protect the file heat fields */
			spinlock_t		lli_heat_lock;
			struct obd_heat_instance lli_heat_instances[OBD_HEAT_COUNT];

			/*
			 * Whenever a process try to read/write the file, the
			 * jobid, uid and gid of the process will be saved here,
			 * and it'll be packed into write RPC when flush later.
			 *
			 * So the read/write statistics or TBF rules for jobid,
			 * uid or gid will not be accurate if the file is shared
			 * by different jobs.
			 */
			seqlock_t		lli_jobinfo_seqlock;
			struct job_info		lli_jobinfo;

			struct mutex		lli_pcc_lock;
			enum lu_pcc_state_flags	lli_pcc_state;
			atomic_t		lli_pcc_mapcnt;
			/*
			 * A file previously opened before attach into PCC or
			 * once opened while in ATTACHING state falls back to
			 * Lustre OSTs for mmap() I/O; read, write and splice
			 * pick up the PCC copy once the inode is attached.
			 * For a later mmap() on the file, the mmap I/O also
			 * needs to fallback and cannot read from PCC directly
			 * until all fallback file handles are closed as we
			 * replace the mmaping of the PCC copy with the one of
			 * Lustre file when mmaped a file.
			 */
			atomic_t		 lli_pcc_mapneg;
			enum pcc_dataset_flags	 lli_pcc_dsflags;
			/*
			 * @lli_pcc_generation saves the gobal PCC generation
			 * when the file was successfully attached into PCC.
			 * The flags of the PCC dataset are saved in
			 * @lli_pcc_dsflags.
			 * The gobal PCC generation will be increased when add
			 * or delete a PCC backend, or change the configuration
			 * parameters for PCC.
			 * If @lli_pcc_generation is same as the gobal PCC
			 * generation, we can use the saved flags of the PCC
			 * dataset to determine whether need to try auto attach
			 * safely.
			 */
			__u64			 lli_pcc_generation;
			struct pcc_inode	*lli_pcc_inode;

			struct mutex		 lli_group_mutex;
			__u64			 lli_group_users;
			unsigned long		 lli_group_gid;

			__u64			 lli_attr_valid;
			__u64			 lli_lazysize;
			__u64			 lli_lazyblocks;
			/* strict SOM size, valid with OBD_MD_FLSIZE */
			__u64			 lli_som_size;
		};
	};

	/* XXX: For following frequent used members, although they maybe special
	 *      used for non-directory object, it is some time-wasting to check
	 *      whether the object is directory or not before using them. On the
	 *      other hand, currently, sizeof(f) > sizeof(d), it cannot reduce
	 *      the "ll_inode_info" size even if moving those members into u.f.
	 *      So keep them out side.
	 *
	 *      In the future, if more members are added only for directory,
	 *      some of the following members can be moved into u.f.
	 */
	struct cl_object		*lli_clob;

	/* mutex to request for layout lock exclusively. */
	struct mutex			lli_layout_mutex;
	/* Layout version, protected by lli_layout_lock */
	__u32				lli_layout_gen;
	spinlock_t			lli_layout_lock;

	struct rw_semaphore		lli_xattrs_list_rwsem;
	struct mutex			lli_xattrs_enq_lock;
	struct list_head		lli_xattrs; /* ll_xattr_entry->xe_list*/
	struct list_head		lli_lccs; /* list of ll_cl_context */
	seqlock_t			lli_page_inv_lock;
};

static inline void lli_jobinfo_cpy(const struct ll_inode_info *lli,
				   struct job_info *out)
{
	unsigned int seq;

	do {
		seq = read_seqbegin(&lli->lli_jobinfo_seqlock);
		memcpy(out, &lli->lli_jobinfo, sizeof(*out));
	} while (read_seqretry(&lli->lli_jobinfo_seqlock, seq));
}

/* This function checks if any flag is set, not all the flags are set */
static inline bool iocb_ki_flags_check(const struct kiocb *iocb,
				       unsigned int flags)
{
	return iocb ? iocb->ki_flags & flags : 0;
}

static inline void ll_trunc_sem_init(struct ll_trunc_sem *sem)
{
	atomic_set(&sem->ll_trunc_readers, 0);
	atomic_set(&sem->ll_trunc_waiters, 0);
}

/* This version of down read ignores waiting writers, meaning if the semaphore
 * is already held for read, this down_read will 'join' that reader and also
 * take the semaphore.
 *
 * This lets us avoid an unusual deadlock.
 *
 * We must take lli_trunc_sem in read mode on entry in to various i/o paths
 * in Lustre, in order to exclude truncates.  Some of these paths then need to
 * take the mmap_lock, while still holding the trunc_sem.  The problem is that
 * page faults hold the mmap_lock when calling in to Lustre, and then must also
 * take the trunc_sem to exclude truncate.
 *
 * This means the locking order for trunc_sem and mmap_lock is sometimes AB,
 * sometimes BA.  This is almost OK because in both cases, we take the trunc
 * sem for read, so it doesn't block.
 *
 * However, if a write mode user (truncate, a setattr op) arrives in the
 * middle of this, the second reader on the truncate_sem will wait behind that
 * writer.
 *
 * So we have, on our truncate sem, in order (where 'reader' and 'writer' refer
 * to the mode in which they take the semaphore):
 * reader (holding mmap_lock, needs truncate_sem)
 * writer
 * reader (holding truncate sem, waiting for mmap_lock)
 *
 * And so the readers deadlock.
 *
 * The solution is this modified semaphore, where this down_read ignores
 * waiting write operations, and all waiters are woken up at once, so readers
 * using down_read_nowait cannot get stuck behind waiting writers, regardless
 * of the order they arrived in.
 *
 * down_read_nowait is only used in the page fault case, where we already hold
 * the mmap_lock, and for the read into a discard iterator that rebuilds a
 * faulting EC page from parity, which runs without the mmap_lock but may be in
 * the user copy of a read() or write() that holds the truncate sem of another
 * file.  This is because otherwise repeated read and write operations
 * (which take the truncate sem) could prevent a truncate from ever starting.
 * This could still happen with page faults, but without an even more complex
 * mechanism, this is unavoidable.
 *
 * LU-12460
 */
static inline void trunc_sem_down_read_nowait(struct ll_trunc_sem *sem)
{
	wait_var_event(&sem->ll_trunc_readers,
		       atomic_inc_unless_negative(&sem->ll_trunc_readers));
}

static inline void trunc_sem_down_read(struct ll_trunc_sem *sem)
{
	wait_var_event(&sem->ll_trunc_readers,
		       atomic_read(&sem->ll_trunc_waiters) == 0 &&
		       atomic_inc_unless_negative(&sem->ll_trunc_readers));
}

static inline void trunc_sem_up_read(struct ll_trunc_sem *sem)
{
	if (atomic_dec_return(&sem->ll_trunc_readers) == 0 &&
	    atomic_read(&sem->ll_trunc_waiters))
		wake_up_var(&sem->ll_trunc_readers);
}

static inline void trunc_sem_down_write(struct ll_trunc_sem *sem)
{
	atomic_inc(&sem->ll_trunc_waiters);
	wait_var_event(&sem->ll_trunc_readers,
		       atomic_cmpxchg(&sem->ll_trunc_readers, 0, -1) == 0);
	atomic_dec(&sem->ll_trunc_waiters);
}

static inline void trunc_sem_up_write(struct ll_trunc_sem *sem)
{
	atomic_set(&sem->ll_trunc_readers, 0);
	/* match the smp_mb() in wait_var_event()->prepare_to_wait() */
	smp_mb();
	wake_up_var(&sem->ll_trunc_readers);
}

static inline __u32 ll_layout_version_get(struct ll_inode_info *lli)
{
	__u32 gen;

	spin_lock(&lli->lli_layout_lock);
	gen = lli->lli_layout_gen;
	spin_unlock(&lli->lli_layout_lock);

	return gen;
}

static inline void ll_layout_version_set(struct ll_inode_info *lli, __u32 gen)
{
	spin_lock(&lli->lli_layout_lock);
	lli->lli_layout_gen = gen;
	spin_unlock(&lli->lli_layout_lock);
}

enum ll_file_internal_flags {
	/* File data is modified. */
	LLIF_DATA_MODIFIED      = 0,
	/* File is being restored */
	LLIF_FILE_RESTORING	= 1,
	/* Xattr cache is attached to the file */
	LLIF_XATTR_CACHE	= 2,
	/* Project inherit */
	LLIF_PROJECT_INHERIT	= 3,
	/* update atime from MDS even if it's older than local inode atime. */
	LLIF_UPDATE_ATIME	= 4,
	/* foreign file/dir can be unlinked unconditionnaly */
	LLIF_FOREIGN_REMOVABLE	= 5,
	/* lli_posix_acl reflects the authoritative state (LU-17238) */
	LLIF_ACL_VALID		= 6,
	/* Xattr cache is filled */
	LLIF_XATTR_CACHE_FILLED	= 7,
	/* ciphertext written with O_CIPHERTEXT, clear text size unknown */
	LLIF_CIPHERTEXT_WRITTEN	= 8,
	/* MDT refused PCC-RO for this file, skip auto attach */
	LLIF_PCC_RO_REFUSED	= 9,
	/* layout has parity, large folios are disabled */
	LLIF_LAYOUT_HAS_PARITY	= 10,
	/* New flags added to this enum potentially need to be handled in
	 * ll_inode2ext_flags/ll_set_inode_flags
	 */
};

#ifdef CONFIG_LUSTRE_FS_POSIX_ACL
static inline void lli_clear_acl(struct ll_inode_info *lli)
{
	if (lli->lli_posix_acl) {
		posix_acl_release(lli->lli_posix_acl);
		lli->lli_posix_acl = NULL;
	}
	clear_bit(LLIF_ACL_VALID, &lli->lli_flags);
}

/* Install @acl into lli_posix_acl (transfers ownership; @acl may be NULL)
 * and mark the cached state authoritative. Caller handles inode->i_acl.
 */
static inline void lli_install_acl(struct ll_inode_info *lli,
				   struct posix_acl *acl)
{
	write_lock(&lli->lli_lock);
	if (lli->lli_posix_acl)
		posix_acl_release(lli->lli_posix_acl);
	lli->lli_posix_acl = acl;
	set_bit(LLIF_ACL_VALID, &lli->lli_flags);
	write_unlock(&lli->lli_lock);
}

static inline void lli_replace_acl(struct ll_inode_info *lli,
				   struct posix_acl *acl)
{
	lli_install_acl(lli, acl);
	if (!acl) {
		forget_cached_acl(&lli->lli_vfs_inode, ACL_TYPE_ACCESS);
		forget_cached_acl(&lli->lli_vfs_inode, ACL_TYPE_DEFAULT);
	}
}
#else
static inline void lli_clear_acl(struct ll_inode_info *lli)
{
}

static inline void lli_install_acl(struct ll_inode_info *lli,
				   struct posix_acl *acl)
{
}

static inline void lli_replace_acl(struct ll_inode_info *lli,
				   struct posix_acl *acl)
{
}
#endif

int ll_xattr_cache_destroy(struct inode *inode);
int ll_xattr_cache_empty(struct inode *inode);

int ll_xattr_cache_get(struct inode *inode,
		       const char *name,
		       char *buffer,
		       size_t size,
		       __u64 valid);

int ll_xattr_cache_insert(struct inode *inode,
			  const char *name,
			  char *buffer,
			  size_t size);

static inline bool obd_connect_has_secctx(struct obd_connect_data *data)
{
#ifdef CONFIG_SECURITY
	return data->ocd_connect_flags & OBD_CONNECT_FLAGS2 &&
		data->ocd_connect_flags2 & OBD_CONNECT2_FILE_SECCTX;
#else
	return false;
#endif
}

static inline void obd_connect_set_secctx(struct obd_connect_data *data)
{
#ifdef CONFIG_SECURITY
	data->ocd_connect_flags2 |= OBD_CONNECT2_FILE_SECCTX;
#endif
}

static inline bool ll_security_xattr_wanted(struct inode *in)
{
#ifdef CONFIG_SECURITY
	return in->i_security && in->i_sb->s_security;
#else
	return false;
#endif
}

/* Only smack and selinux is known to use security contexts */
static inline bool ll_xattr_is_seclabel(const char *name)
{
	return !strcmp(name, XATTR_NAME_SELINUX) ||
		!strcmp(name, XATTR_NAME_SMACK);
}

static inline bool ll_xattr_suffix_is_seclabel(const char *suffix)
{
	return !strcmp(suffix, XATTR_SELINUX_SUFFIX) ||
		!strcmp(suffix, XATTR_SMACK_SUFFIX);
}

int ll_dentry_init_security(struct dentry *dentry, int mode,
			    const struct qstr *name,
			    const char **secctx_name, __u32 *secctx_name_size,
			    void **secctx, __u32 *secctx_size,
			    int *secctx_slot);

int ll_inode_init_security(struct dentry *dentry, struct inode *inode,
			   struct inode *dir);

int ll_inode_notifysecctx(struct inode *inode,
			  void *secctx, __u32 secctxlen);

void ll_secctx_name_free(struct ll_sb_info *sbi);

int ll_secctx_name_store(struct inode *in);

__u32 ll_secctx_name_get(struct ll_sb_info *sbi, const char **secctx_name);

int ll_security_secctx_name_filter(struct ll_sb_info *sbi, int xattr_type,
				   const char *suffix);

static inline bool obd_connect_has_unaligned_dio(struct obd_connect_data *data)
{
	return data->ocd_connect_flags & OBD_CONNECT_FLAGS2 &&
		data->ocd_connect_flags2 & OBD_CONNECT2_UNALIGNED_DIO;
}

static inline bool obd_connect_has_enc(struct obd_connect_data *data)
{
#ifdef HAVE_LUSTRE_CRYPTO
	return data->ocd_connect_flags & OBD_CONNECT_FLAGS2 &&
		data->ocd_connect_flags2 & OBD_CONNECT2_ENCRYPT;
#else
	return false;
#endif
}

static inline void obd_connect_set_enc(struct obd_connect_data *data)
{
#ifdef HAVE_LUSTRE_CRYPTO
	data->ocd_connect_flags2 |= OBD_CONNECT2_ENCRYPT;
#endif
}

static inline bool obd_connect_has_name_enc(struct obd_connect_data *data)
{
#ifdef HAVE_LUSTRE_CRYPTO
	return data->ocd_connect_flags & OBD_CONNECT_FLAGS2 &&
		data->ocd_connect_flags2 & OBD_CONNECT2_ENCRYPT_NAME;
#else
	return false;
#endif
}

static inline void obd_connect_set_name_enc(struct obd_connect_data *data)
{
#ifdef HAVE_LUSTRE_CRYPTO
	data->ocd_connect_flags2 |= OBD_CONNECT2_ENCRYPT_NAME;
#endif
}

static inline void obd_connect_set_enc_fid2path(struct obd_connect_data *data)
{
#ifdef HAVE_LUSTRE_CRYPTO
	data->ocd_connect_flags2 |= OBD_CONNECT2_ENCRYPT_FID2PATH;
#endif
}

static inline bool obd_connect_has_no_append(struct obd_connect_data *data)
{
	return data->ocd_connect_flags & OBD_CONNECT_FLAGS2 &&
		data->ocd_connect_flags2 & OBD_CONNECT2_NO_APPEND;
}

/*
 * Locking to guarantee consistency of non-atomic updates to long long i_size,
 * consistency between file size and KMS.
 *
 * Implemented by ->lli_size_mutex and ->lsm_lock, nested in that order.
 */
void ll_inode_size_lock(struct inode *inode);
void ll_inode_size_unlock(struct inode *inode);
int ll_inode_size_trylock(struct inode *inode);

static inline struct ll_inode_info *ll_i2info(struct inode *inode)
{
	return container_of(inode, struct ll_inode_info, lli_vfs_inode);
}

static inline struct pcc_inode *ll_i2pcci(struct inode *inode)
{
	return ll_i2info(inode)->lli_pcc_inode;
}

/* default to use at least 16M for fast read if possible */
#define RA_REMAIN_WINDOW_MIN			MiB_TO_PAGES(16UL)

/* default read-ahead on a given client mountpoint. */
#define SBI_DEFAULT_READ_AHEAD_MAX		MiB_TO_PAGES(1024UL)
/* on small nodes (ie, testing VMs), we need at least this much to make
 * readahead easily testable
 */
#define SBI_DEFAULT_READ_AHEAD_MIN		MiB_TO_PAGES(256UL)

/* default read-ahead for a single file descriptor */
#define SBI_DEFAULT_READ_AHEAD_PER_FILE_MAX	MiB_TO_PAGES(256UL)

/* default read-ahead full files smaller than limit on the second read */
#define SBI_DEFAULT_READ_AHEAD_WHOLE_MAX	MiB_TO_PAGES(4UL)

/* default range pages */
#define SBI_DEFAULT_RA_RANGE_PAGES		MiB_TO_PAGES(1ULL)

/* Min range pages */
#define RA_MIN_MMAP_RANGE_PAGES			16UL

enum ra_stat {
	RA_STAT_HIT = 0,
	RA_STAT_MISS,
	RA_STAT_DISTANT_READPAGE,
	RA_STAT_MISS_IN_WINDOW,
	RA_STAT_FAILED_GRAB_PAGE,
	RA_STAT_FAILED_MATCH,
	RA_STAT_DISCARDED,
	RA_STAT_ZERO_LEN,
	RA_STAT_ZERO_WINDOW,
	RA_STAT_EOF,
	RA_STAT_MAX_IN_FLIGHT,
	RA_STAT_WRONG_GRAB_PAGE,
	RA_STAT_FAILED_REACH_END,
	RA_STAT_ASYNC,
	RA_STAT_FAILED_FAST_READ,
	RA_STAT_MMAP_RANGE_READ,
	RA_STAT_READAHEAD_PAGES,
	RA_STAT_FORCEREAD_PAGES,
	_NR_RA_STAT,
};

/* MDS open lock (open cache) statistics */
enum oc_stat {
	/* open was served from a cached open handle, no open RPC needed */
	OC_STAT_HIT = 0,
	/* open needed an open RPC to the MDS */
	OC_STAT_MISS,
	/* MDS_OPEN_LOCK requested due to opencache_threshold_count */
	OC_STAT_LOCK_COUNT,
	/* MDS_OPEN_LOCK requested from reopen within opencache_threshold_ms */
	OC_STAT_LOCK_MS,
	/* time from the last close to a reopen that needed an open RPC */
	OC_STAT_MISS_REOPEN,
	_NR_OC_STAT,
};

struct ll_ra_info {
	atomic_t	ra_cur_pages;
	unsigned long	ra_max_pages;
	unsigned long	ra_max_pages_per_file;
	unsigned long	ra_range_pages;
	unsigned long	ra_max_read_ahead_whole_pages;
	struct workqueue_struct  *ll_readahead_wq;
	/*
	 * Max number of active works could be triggered
	 * for async readahead.
	 */
	unsigned int ra_async_max_active;
	/* how many async readahead triggered in flight */
	atomic_t ra_async_inflight;
	/* Threshold to control when to trigger async readahead */
	unsigned long ra_async_pages_per_file_threshold;
};

/* ra_io_arg will be filled in the beginning of ll_readahead with
 * ras_lock, then the following ll_read_ahead_pages will read RA
 * pages according to this arg, all the items in this structure are
 * counted by page index.
 */
struct ra_io_arg {
	pgoff_t		ria_start_idx;	/* start offset of read-ahead*/
	pgoff_t		ria_end_idx;	/* end offset of read-ahead*/
	unsigned long	ria_reserved;	/* reserved pages for read-ahead */
	pgoff_t		ria_end_idx_min;/* minimum end to cover current read */
	bool		ria_eof;	/* reach end of file */
	/* If stride read pattern is detected, ria_stoff is the byte offset
	 * where stride read is started. Note: for normal read-ahead, the
	 * value here is meaningless, and also it will not be accessed
	 */
	loff_t		ria_stoff;
	/* ria_length and ria_bytes are the length and pages length in the
	 * stride I/O mode. And they will also be used to check whether
	 * it is stride I/O read-ahead in the read-ahead pages
	 */
	loff_t		ria_length;
	loff_t		ria_bytes;
	/*
	 * list of cl_read_aheads used during read-ahead, used to release DLM
	 * locks acquired during read-ahead.
	 */
	struct list_head	ria_cl_ra_list;
};

/* LL_HIST_MAX=32 causes an overflow */
#define LL_HIST_MAX 28
#define LL_HIST_START 12 /* buckets start at 2^12 = 4k */
#define LL_PROCESS_HIST_MAX 10
struct per_process_info {
	pid_t pid;
	struct obd_histogram pp_r_hist;
	struct obd_histogram pp_w_hist;
};

/* pp_extents[LL_PROCESS_HIST_MAX] will hold the combined process info */
struct ll_rw_extents_info {
	ktime_t pp_init;
	struct per_process_info pp_extents[LL_PROCESS_HIST_MAX + 1];
};

#define LL_OFFSET_HIST_MAX 100
struct ll_rw_process_info {
	pid_t			rw_pid;
	int			rw_op;
	loff_t			rw_range_start;
	loff_t			rw_range_end;
	loff_t			rw_last_file_pos;
	loff_t			rw_offset;
	size_t			rw_smallest_extent;
	size_t			rw_largest_extent;
	struct ll_file_data	*rw_last_file;
};

enum stats_track_type {
	STATS_TRACK_ALL = 0,  /* track all processes */
	STATS_TRACK_PID,      /* track process with this pid */
	STATS_TRACK_PPID,     /* track processes with this ppid */
	STATS_TRACK_GID,      /* track processes with this gid */
	STATS_TRACK_LAST,
};

/* flags for sbi->ll_flags */
enum ll_sbi_flags {
	LL_SBI_32BIT_API,		/* generate 32 bit inodes. */
	/* LOCALFLOCK and FLOCK should be 1 and 2 to minimize fops_array[]
	 * size in ll_select_file_operations()
	 */
#define LL_SBI_NOFLOCK		      0 /* flock support is disabled */
	LL_SBI_LOCALFLOCK,		/* local flocks instead of fs-wide */
	LL_SBI_FLOCK,			/* flock enabled */
	LL_SBI_ALWAYS_PING,		/* ping even if server suppress_pings */
	LL_SBI_APPEND_LAYOUT,		/* use mdd.*.append_* layout */
	LL_SBI_CHECKSUM,		/* checksum each page as it's written */
	LL_SBI_ENCRYPT,			/* client side encryption */
	LL_SBI_FOREIGN_SYMLINK,		/* foreign fake-symlink support */
	LL_SBI_FOREIGN_SYMLINK_UPCALL,	/* foreign fake-symlink upcall set */
	LL_SBI_LAZYSTATFS,		/* lazystatfs mount option */
	LL_SBI_LRU_RESIZE,		/* lru resize support */
	LL_SBI_NOLCK,			/* DLM locking disabled directio-only */
	LL_SBI_STATFS_PROJECT,		/* statfs returns project quota */
	LL_SBI_SYNC_ON_CLOSE,		/* files sync data on close */
	LL_SBI_TEST_DUMMY_ENCRYPTION,	/* test dummy encryption */
	/*
	 * LL_SBI_USER_DISABLE_ROOT_SQUASH: A dedicated, static client
	 * mount-time option ("disable_rootsquash") mainly for GSSIAM. It allows
	 * the user to explicitly disable root squashing for this mount.
	 *
	 * Distinction from LL_SBI_NOROOTSQUASH:
	 * LL_SBI_NOROOTSQUASH is standard Lustre's dynamic peer-squash flag
	 * (computed at runtime based on whether local client NIDs match the
	 * server's "nosquash_nids" configured via the MGS).
	 */
	LL_SBI_USER_DISABLE_ROOT_SQUASH,
	LL_SBI_USER_FID2PATH,		/* fid2path by unprivileged users */
	LL_SBI_USER_PRINCIPAL,		/* user principal for IAM */
	LL_SBI_USER_XATTR,		/* support user xattr */
	LL_SBI_VERBOSE,			/* verbose mount/umount */
	LL_SBI_NUM_MOUNT_OPT,

	LL_SBI_64BIT_HASH,		/* support 64-bits dir hash/offset */
	LL_SBI_ACL,			/* support ACL */
	LL_SBI_AGL_ENABLED,		/* enable agl */
	LL_SBI_ENCRYPT_NAME,		/* name encryption */
	LL_SBI_FAST_READ,		/* fast read support */
	LL_SBI_FILE_HEAT,		/* file heat support */
	LL_SBI_FILE_SECCTX,		/* file security context at create */
	LL_SBI_HYBRID_IO,		/* allow BIO as DIO */
	LL_SBI_LARGE_FOLIOS,		/* allow large folio support */
	LL_SBI_LAYOUT_LOCK,		/* layout lock support */
	LL_SBI_NOROOTSQUASH,		/* do not apply root squash */
	LL_SBI_OST_NO_UNALIGNED_DIO,	/* an OST without unaligned DIO */
	LL_SBI_P2PDMA,			/* PCI P2P DMA direct I/O */
	LL_SBI_PARALLEL_DIO,		/* parallel (async) O_DIRECT RPCs */
	LL_SBI_TINY_WRITE,		/* tiny write support */
	LL_SBI_UNALIGNED_DIO,		/* unaligned DIO */
	LL_SBI_XATTR_CACHE,		/* support for xattr cache */
	LL_SBI_NUM_FLAGS
};

int ll_sbi_flags_seq_show(struct seq_file *m, void *v);

/* This is embedded into llite super-blocks to keep track of connect
 * flags (capabilities) supported by all imports given mount is
 * connected to.
 */
struct lustre_client_ocd {
	/* This is conjunction of connect_flags across all imports
	 * (LOVs) this mount is connected to. This field is updated by
	 * cl_ocd_update() under ->lco_lock.
	 */
	__u64			 lco_flags;
	struct mutex		 lco_lock;
	struct obd_export	*lco_md_exp;
	struct obd_export	*lco_dt_exp;
};

struct ll_sb_info {
	/* this protects pglist and ra_info.  It isn't safe to
	 * grab from interrupt contexts
	 */
	spinlock_t		 ll_lock;
	spinlock_t		 ll_pp_extent_lock; /* pp_extent entry*/
	spinlock_t		 ll_process_lock; /* ll_rw_process_info */
	struct lustre_sb_info    *lsi;
	struct obd_uuid		 ll_sb_uuid;
	struct obd_export	*ll_md_exp;
	struct obd_export	*ll_dt_exp;
	struct obd_device	*ll_md_obd;
	struct obd_device	*ll_dt_obd;
	struct dentry		*ll_debugfs_entry;
	struct lu_fid		 ll_root_fid; /* root object fid */
	struct mnt_namespace	*ll_mnt_ns;

	DECLARE_BITMAP(ll_flags, LL_SBI_NUM_FLAGS); /* enum ll_sbi_flags */
	gid_t			 ll_enable_setstripe_gid; /*  */
	unsigned int		 ll_checksum_set:1,
				 ll_client_common_fill_super_succeeded:1,
				 ll_dir_open_read:1,
				 ll_enable_erasure_coding:1,
				 ll_enable_statahead_fname:1,
				 ll_hybrid_io_set:1, /* already set to 0/1 */
				 ll_inode_cache_enabled:1,
				 ll_intent_mkdir_enabled:1,
				 ll_sync_on_close:1,
				 ll_xattr_cache_enabled:1,
				 ll_xattr_cache_set:1; /* already set to 0/1 */

	struct lustre_client_ocd ll_lco;

	struct lprocfs_stats     *ll_stats; /* lprocfs stats counter */

	/* Used to track "unstable" pages on a client, and maintain a
	 * LRU list of clean pages. An "unstable" page is defined as
	 * any page which is sent to a server as part of a bulk request,
	 * but is uncommitted to stable storage.
	 */
	struct cl_client_cache	 *ll_cache;

	struct lprocfs_stats     *ll_ra_stats;
	struct lprocfs_stats     *ll_oc_stats;

	struct ll_ra_info         ll_ra_info;
	unsigned int              ll_namelen;
	const struct file_operations *ll_fop;

	struct lu_site           *ll_site;
	struct cl_device         *ll_cl;

	/* Statistics */
	struct ll_rw_extents_info *ll_rw_extents_info;
	int			  ll_extent_process_count;
	unsigned int		  ll_offset_process_count;
	struct ll_rw_process_info *ll_rw_process_info;
	struct ll_rw_process_info *ll_rw_offset_info;
	ktime_t			  ll_process_stats_init;
	unsigned int		  ll_rw_offset_entry_count;
	int			  ll_stats_track_id;
	enum stats_track_type	  ll_stats_track_type;
	int			  ll_rw_stats_on;

	/* metadata stat-ahead */
	unsigned int		  ll_sa_running_max;/* max concurrent sa instant */
	/* max SUB request cont in a batch PTLRPC request */
	unsigned int		  ll_sa_batch_max;
	unsigned int		  ll_sa_max;     /* max statahead RPCs */
	unsigned int		  ll_sa_min;	 /* min statahead req count */
	atomic_t		  ll_sa_total;   /* sa thread started count */
	atomic_t		  ll_sa_wrong;   /* sa stopped low hit ratio */
	atomic_t		  ll_sa_running; /* running sa thread count */
	atomic_t		  ll_sa_refcnt;	 /* inuse reference count */
	spinlock_t		  ll_sa_lock;	 /* protects ll_sa_list */
	struct list_head	  ll_sa_list;	 /* running sa threads' sai */
	atomic_t		  ll_agl_total;  /* AGL thread started count */
	atomic_t		  ll_sa_hit_total;  /* total hit count */
	atomic_t		  ll_sa_miss_total; /* total miss count */
	/* statahead thread count started for directory traversing pattern. */
	atomic_t		  ll_sa_list_total;
	/* statahead thread count started for regularized file name pattern. */
	atomic_t		  ll_sa_fname_total;
	/*
	 * stop the statahead thread if it is not doing a stat() in such time
	 * period as it probably does not care too much about performance or
	 * the user is no longer using this directory.
	 */
	unsigned long		  ll_sa_timeout;
	unsigned int		  ll_sa_fname_predict_hit;
	unsigned int		  ll_sa_fname_match_hit;
	/* save s_dev before assign for clustred nfs */
	dev_t			  ll_sdev_orig;
	/* root squash */
	struct root_squash_info	  ll_squash;
	struct path		  ll_mnt;

	/* st_blksize returned by stat(2), when non-zero */
	unsigned int		  ll_stat_blksize;

	/* maximum relative age of cached statfs results */
	unsigned int		  ll_statfs_max_age;

	struct kset		  ll_kset;	/* sysfs object */
	struct completion	  ll_kobj_unregister;

	/* File heat */
	unsigned int		  ll_heat_decay_weight;
	unsigned int		  ll_heat_period_second;

	/* Opens of the same inode before we start requesting open lock */
	u32			  ll_oc_thrsh_count;

	/* Time in ms between last inode close and next open to be considered
	 * instant back to back and would trigger an open lock request
	 */
	u32			  ll_oc_thrsh_ms;

	/* Time in ms after last file close we no longer count prior opens*/
	u32			  ll_oc_max_ms;

	/* I/O size thresholds for switching from buffered I/O to direct I/O */
	u32			  ll_hybrid_io_write_threshold_bytes;
	u32			  ll_hybrid_io_read_threshold_bytes;

	/* filesystem fsname */
	char			  ll_fsname[LUSTRE_MAXFSNAME + 1];

	/* Persistent Client Cache */
	struct pcc_super	  ll_pcc_super;

	/* to protect vs updates in all following foreign symlink fields */
	struct rw_semaphore	  ll_foreign_symlink_sem;
	/* foreign symlink path prefix */
	char			 *ll_foreign_symlink_prefix;
	/* full prefix size including leading '\0' */
	size_t			  ll_foreign_symlink_prefix_size;
	/* foreign symlink path upcall */
	char			 *ll_foreign_symlink_upcall;
	/* foreign symlink path upcall infos */
	struct ll_foreign_symlink_upcall_item *ll_foreign_symlink_upcall_items;
	/* foreign symlink path upcall nb infos */
	unsigned int		  ll_foreign_symlink_upcall_nb_items;

	/* cached file security context xattr name. e.g: security.selinux */
	char *ll_secctx_name;
	__u32 ll_secctx_name_size;

	char			 *ll_user_principal;
	uid_t			  ll_loginuid;

	/* LU-14535: the list of "lfs quota -a" */
	struct list_head	 ll_all_quota_list;

	struct rhashtable	 ll_proj_sfs_htable;
	/* SSK key id */
	int			 ll_skid;
	int			 ll_folio_min;
	int			 ll_folio_max;
};

#define SBI_DEFAULT_HEAT_DECAY_WEIGHT	((80 * 256 + 50) / 100)
#define SBI_DEFAULT_HEAT_PERIOD_SECOND	(60)

#define SBI_DEFAULT_OPENCACHE_THRESHOLD_COUNT	(5)
#define SBI_DEFAULT_OPENCACHE_THRESHOLD_MS	(100) /* 0.1 second */
#define SBI_DEFAULT_OPENCACHE_THRESHOLD_MAX_MS	(60000) /* 1 minute */

/* per file-descriptor read-ahead data. */
struct ll_readahead_state {
	spinlock_t	ras_lock;
	/* End byte that read(2) try to read.  */
	loff_t		ras_last_read_end_bytes;
	/*
	 * number of bytes read after last read-ahead window reset. As window
	 * is reset on each seek, this is effectively a number of consecutive
	 * accesses. Maybe ->ras_accessed_in_window is better name.
	 *
	 * XXX nikita: window is also reset (by ras_update()) when Lustre
	 * believes that memory pressure evicts read-ahead pages. In that
	 * case, it probably doesn't make sense to expand window to
	 * PTLRPC_MAX_BRW_PAGES on the third access.
	 */
	loff_t		ras_consecutive_bytes;
	/*
	 * number of read requests after the last read-ahead window reset
	 * As window is reset on each seek, this is effectively the number
	 * on consecutive read request and is used to trigger read-ahead.
	 */
	unsigned long	ras_consecutive_requests;
	/*
	 * Parameters of current read-ahead window. Handled by
	 * ras_update(). On the initial access to the file or after a seek,
	 * window is reset to 0. After 3 consecutive accesses, window is
	 * expanded to PTLRPC_MAX_BRW_PAGES. Afterwards, window is enlarged by
	 * PTLRPC_MAX_BRW_PAGES chunks up to ->ra_max_pages.
	 */
	pgoff_t		ras_window_start_idx;
	pgoff_t		ras_window_pages;

	/* Page index where min range read starts */
	pgoff_t		ras_range_min_start_idx;
	/* Page index where mmap range read ends */
	pgoff_t		ras_range_max_end_idx;
	/* number of mmap pages where last time detected */
	pgoff_t		ras_last_range_pages;
	/* number of mmap range requests */
	pgoff_t		ras_range_requests;

	/*
	 * Optimal RPC size in pages.
	 * It decides how many pages will be sent for each read-ahead.
	 */
	unsigned long	ras_rpc_pages;
	/*
	 * Where next read-ahead should start at. This lies within read-ahead
	 * window. Read-ahead window is read in pieces rather than at once
	 * because: 1. lustre limits total number of pages under read-ahead by
	 * ->ra_max_pages (see ll_ra_count_get()), 2. client cannot read pages
	 * not covered by DLM lock.
	 */
	pgoff_t		ras_next_readahead_idx;
	/*
	 * Total number of ll_file_read requests issued, reads originating
	 * due to mmap are not counted in this total.  This value is used to
	 * trigger full file read-ahead after multiple reads to a small file.
	 */
	unsigned long	ras_requests;
	/*
	 * The following 3 items are used for detecting the stride I/O
	 * mode.
	 * In stride I/O mode,
	 * ...............|-----data-----|****gap*****|--------|******|....
	 *    offset      |-stride_bytes-|-stride_gap-|
	 * ras_stride_offset = offset;
	 * ras_stride_length = stride_bytes + stride_gap;
	 * ras_stride_bytes = stride_bytes;
	 * Note: all these three items are counted by bytes.
	 */
	loff_t		ras_stride_offset;
	loff_t		ras_stride_length;
	loff_t		ras_stride_bytes;
	/*
	 * number of consecutive stride request count, and it is similar as
	 * ras_consecutive_requests, but used for stride I/O mode.
	 * Note: only more than 2 consecutive stride request are detected,
	 * stride read-ahead will be enable
	 */
	unsigned long	ras_consecutive_stride_requests;
	/* index of the last page that async readahead starts */
	pgoff_t		ras_async_last_readpage_idx;
	/* whether we should increase readahead window */
	bool		ras_need_increase_window;
	/* we're attempting to read the whole file */
	bool		ras_whole_file_read;
};

struct ll_readahead_work {
	/** File to readahead */
	struct file			*lrw_file;
	pgoff_t				 lrw_start_idx;
	pgoff_t				 lrw_end_idx;
	pid_t				 lrw_user_pid;

	/* async worker to handler read */
	struct work_struct		 lrw_readahead_work;
	struct job_info			 lrw_jobinfo;
};

extern struct kmem_cache *ll_file_data_slab;
struct lustre_handle;
struct ll_file_data {
	struct file			*fd_file;
	__u64				lfd_pos;
	/* openhandle if lease exists for this file.
	 * Borrow lli->lli_och_mutex to protect assignment
	 */
	struct obd_client_handle	*fd_lease_och;
	struct obd_client_handle	*fd_och;
	struct ll_readahead_state	fd_ras;
	/* Indicate whether need to report failure when close.
	 * true: failure is known, not report again.
	 * false: unknown failure, should report.
	 */
	bool				fd_write_failed;
	/* a buffered write went through this open: readahead for it
	 * uses base pages, which a partial write does not drop
	 */
	bool				fd_written;
	unsigned int			lfd_lock_no_expand:1,
					lfd_hsm_agent_registered:1,
					/* opened with O_CIPHERTEXT */
					lfd_ciphertext:1;
	enum ll_file_flags		lfd_file_flags;
	enum mds_open_flags		fd_open_mode;
	/* striped directory may read partially if some stripe inaccessible,
	 * -errno is saved here, and will return to user in close().
	 */
	int				fd_partial_readdir_rc;
	/* I/O scope; FILE / zeroed = whole file.  Under fd_io_scope_lock;
	 * each operation uses a copy from ll_io_scope_snapshot().
	 */
	struct ll_ioc_io_scope		fd_io_scope;
	spinlock_t			fd_io_scope_lock;
	/* The layout version when resync starts. Resync I/O should carry this
	 * layout version for verification to OST objects
	 */
	__u32				fd_layout_version;
	struct ll_grouplock		fd_grouplock;
	struct pcc_file			fd_pcc_file;
	/* mdtest unique/shared dir stat mode: per process statahead struct. */
	struct ll_statahead_info	*fd_sai;
};

/**
 * ll_dio_ciphertext_aligned() - check the range of an O_CIPHERTEXT DIO
 * @pos: file offset of the IO
 * @bytes: length of the IO
 * @size: clear text size of the file
 * @write: the IO is a write
 *
 * O_CIPHERTEXT is transferred in whole encryption units, but a read may end
 * within the clear text, e.g. a reader that stops at st_size.
 *
 * Return: true if the range can be transferred
 */
static inline bool ll_dio_ciphertext_aligned(loff_t pos, size_t bytes,
					     loff_t size, bool write)
{
	if (pos & ~LUSTRE_ENCRYPTION_MASK)
		return false;
	if ((pos + bytes) & ~LUSTRE_ENCRYPTION_MASK &&
	    (write || pos + bytes > size))
		return false;
	return true;
}

/*
 * Direct IO of a file opened with O_CIPHERTEXT transfers the data as stored on
 * the OSTs, even when the key is loaded, so that tools such as migrate, mirror
 * resync and backup copy the ciphertext rather than the plaintext.  A read
 * may reach the end of the last encryption unit, as without the key.
 */
static inline bool ll_dio_ciphertext(struct file *file)
{
	struct ll_file_data *lfd = file->private_data;

	return IS_ENCRYPTED(file_inode(file)) && file->f_flags & O_DIRECT &&
	       lfd && lfd->lfd_ciphertext;
}

static inline bool ll_dio_enc_partial_write(struct inode *inode, loff_t pos,
					    size_t count)
{
	return IS_ENCRYPTED(inode) &&
	       ((pos & ~PAGE_MASK) ||
		((pos + count) & ~LUSTRE_ENCRYPTION_MASK));
}

void llite_tunables_unregister(void);
int llite_tunables_register(void);

static inline struct inode *ll_info2i(struct ll_inode_info *lli)
{
	return &lli->lli_vfs_inode;
}

static inline __u32 ll_i2projid(struct inode *inode)
{
	return ll_i2info(inode)->lli_projid;
}

__u32 ll_i2suppgid(struct inode *i);
void ll_i2gids(__u32 *suppgids, struct inode *i1, struct inode *i2);

static inline int ll_need_32bit_api(struct ll_sb_info *sbi)
{
#if BITS_PER_LONG == 32
	return 1;
#elif defined(CONFIG_COMPAT)
	if (unlikely(test_bit(LL_SBI_32BIT_API, sbi->ll_flags)))
		return true;

# ifdef CONFIG_X86_X32
	/* in_compat_syscall() returns true when called from a kthread
	 * and CONFIG_X86_X32 is enabled, which is wrong. So check
	 * whether the caller comes from a syscall (ie. not a kthread)
	 * before calling in_compat_syscall().
	 */
	if (current->flags & PF_KTHREAD)
		return false;
# endif

	return unlikely(in_compat_syscall());
#else
	return unlikely(test_bit(LL_SBI_32BIT_API, sbi->ll_flags));
#endif
}

static inline bool ll_sbi_has_fast_read(struct ll_sb_info *sbi)
{
	return test_bit(LL_SBI_FAST_READ, sbi->ll_flags);
}

static inline bool ll_sbi_has_tiny_write(struct ll_sb_info *sbi)
{
	return test_bit(LL_SBI_TINY_WRITE, sbi->ll_flags);
}

static inline bool ll_sbi_has_file_heat(struct ll_sb_info *sbi)
{
	return test_bit(LL_SBI_FILE_HEAT, sbi->ll_flags);
}

static inline bool ll_sbi_has_foreign_symlink(struct ll_sb_info *sbi)
{
	return test_bit(LL_SBI_FOREIGN_SYMLINK, sbi->ll_flags);
}

static inline bool ll_sbi_has_parallel_dio(struct ll_sb_info *sbi)
{
	return test_bit(LL_SBI_PARALLEL_DIO, sbi->ll_flags);
}

static inline bool ll_sbi_has_unaligned_dio(struct ll_sb_info *sbi)
{
	return test_bit(LL_SBI_UNALIGNED_DIO, sbi->ll_flags);
}

void ll_ras_enter(struct file *f, loff_t pos, size_t bytes);

/* llite/lcommon_misc.c */
int cl_ocd_update(struct obd_device *host, struct obd_device *watched,
		  enum obd_notify_event ev, void *owner);
int cl_get_grouplock(struct cl_object *obj, unsigned long gid, int nonblock,
		     struct ll_grouplock *lg);
void cl_put_grouplock(struct ll_grouplock *lg);

/* llite/lproc_llite.c */
int ll_debugfs_register_super(struct super_block *sb, const char *name);
void ll_debugfs_unregister_super(struct super_block *sb);
void ll_stats_ops_tally(struct ll_sb_info *sbi, int op, long count);
void ll_oc_stats_inc(struct ll_sb_info *sbi, enum oc_stat which);
void ll_oc_stats_add(struct ll_sb_info *sbi, enum oc_stat which, long count);
void ll_free_rw_stats_info(struct ll_sb_info *sbi);

enum {
	LPROC_LL_READ_BYTES,
	LPROC_LL_WRITE_BYTES,
	LPROC_LL_HIO_READ,
	LPROC_LL_HIO_WRITE,
	LPROC_LL_CACHED_READ,
	LPROC_LL_READ,
	LPROC_LL_WRITE,
	LPROC_LL_IOCTL,
	LPROC_LL_OPEN,
	LPROC_LL_RELEASE,
	LPROC_LL_MMAP,
	LPROC_LL_FAULT,
	LPROC_LL_MKWRITE,
	LPROC_LL_LLSEEK,
	LPROC_LL_FSYNC,
	LPROC_LL_READDIR,
	LPROC_LL_SETATTR,
	LPROC_LL_TRUNC,
	LPROC_LL_FLOCK,
	LPROC_LL_GETATTR,
	LPROC_LL_CREATE,
	LPROC_LL_LINK,
	LPROC_LL_UNLINK,
	LPROC_LL_SYMLINK,
	LPROC_LL_MKDIR,
	LPROC_LL_RMDIR,
	LPROC_LL_MKNOD,
	LPROC_LL_RENAME,
	LPROC_LL_STATFS,
	LPROC_LL_SETXATTR,
	LPROC_LL_GETXATTR,
	LPROC_LL_GETXATTR_HITS,
	LPROC_LL_LISTXATTR,
	LPROC_LL_REMOVEXATTR,
	LPROC_LL_INODE_PERM,
	LPROC_LL_FALLOCATE,
	LPROC_LL_INODE_OCOUNT,
	LPROC_LL_INODE_OPCLTM,
	LPROC_LL_PCC_ATTACH,
	LPROC_LL_PCC_DETACH,
	LPROC_LL_PCC_AUTOAT,
	LPROC_LL_PCC_HIT_BYTES,
	LPROC_LL_PCC_ATTACH_BYTES,
	LPROC_LL_HYBRID_NOSWITCH,
	LPROC_LL_HYBRID_WRITESIZE_SWITCH,
	LPROC_LL_HYBRID_READSIZE_SWITCH,
	LPROC_LL_SPLICE,
	LPROC_LL_CLOSE_NEED_RESYNC,
	LPROC_LL_FILE_OPCODES
};

/* llite/dir.c */
enum get_default_layout_type {
	GET_DEFAULT_LAYOUT_ROOT = 1,
};

extern const struct file_operations ll_dir_operations;
extern const struct inode_operations ll_dir_inode_operations;
extern struct kmem_cache *quota_iter_slab;
int ll_dir_read(struct inode *inode, __u64 *pos, struct md_op_data *op_data,
		struct dir_context *ctx, int *partial_readdir_rc,
		struct lu_dirent **dirent);
int ll_get_mdt_idx(struct inode *inode);
int ll_get_mdt_idx_by_fid(struct ll_sb_info *sbi, const struct lu_fid *fid);
struct folio *ll_get_dir_folio(struct inode *dir, struct md_op_data *op_data,
			       __u64 offset, bool is64bit,
			       int *partial_readdir_rc);
void ll_release_dir_folio(struct inode *inode, struct folio *folio,
			  bool remove);
int quotactl_ioctl(struct super_block *sb, struct if_quotactl *qctl,
		   bool limits_valid);
void ll_quota_iter_check_and_cleanup(struct ll_sb_info *sbi, bool check);

/* llite/namei.c */
extern const struct inode_operations ll_special_inode_operations;

/* Return True if (file.f_flag) has O_LOV_DELAY_CREATE(volatile) flag set */
static inline bool ll_lov_delay_create_is_set(unsigned int kernel_open_flags)
{
	return (kernel_open_flags & O_LOV_DELAY_CREATE) == O_LOV_DELAY_CREATE;
}

enum mds_open_flags ll_kernel_to_mds_open_flags(unsigned int kernel_open_flags);

struct inode *ll_iget(struct super_block *sb, ino_t hash,
		      struct lustre_md *lic);
int ll_test_inode_by_fid(struct inode *inode, void *opaque);
int ll_md_blocking_ast(struct ldlm_lock *lock, struct ldlm_lock_desc *ldesc,
		       void *data, int flag);
struct dentry *ll_splice_alias(struct inode *inode, struct dentry *de);
int ll_rmdir_entry(struct inode *dir, char *name, int namelen);
void ll_update_times(struct ptlrpc_request *request, struct inode *inode);
int ll_intent_lock(struct obd_export *exp, struct md_op_data *op_data,
		   struct lookup_intent *it, struct ptlrpc_request **reqp,
		   ldlm_blocking_callback cb_blocking, __u64 extra_lock_flags,
		   bool tryagain);

/* llite/rw.c */
int ll_writepages(struct address_space *a, struct writeback_control *wbc);
#ifdef HAVE_AOPS_READ_FOLIO
int ll_read_folio(struct file *file, struct folio *folio);
#else
int ll_readpage(struct file *file, struct page *page);
#endif
int ll_io_read_page(const struct lu_env *env, struct cl_io *io,
			   struct cl_page *page, struct file *file);
void ll_readahead_init(struct inode *inode, struct ll_readahead_state *ras);
int vvp_io_write_commit(const struct lu_env *env, struct cl_io *io,
			enum cl_io_priority prio);

enum lcc_type;
void ll_cl_add(struct inode *inode, const struct lu_env *env, struct cl_io *io,
	       enum lcc_type type);
void ll_cl_remove(struct inode *inode, const struct lu_env *env);
struct ll_cl_context *ll_cl_find(struct inode *inode);

extern const struct address_space_operations ll_aops;

/**
 * ll_mapping_has_pcc_aops() - does the file mapping use the PCC copy a_ops?
 * @inode: Lustre regular file inode
 *
 * pcc_mmap_mapping_set() gives the mapping of a Lustre file the a_ops of
 * its PCC copy for mmap(), until the file is detached from PCC.  These
 * may have no ->direct_IO method.
 *
 * Return: true if @inode->i_mapping uses the a_ops of the PCC copy
 */
static inline bool ll_mapping_has_pcc_aops(struct inode *inode)
{
	return READ_ONCE(inode->i_mapping->a_ops) != &ll_aops;
}

/* llite/file.c */
extern const struct inode_operations ll_file_inode_operations;
const struct file_operations *ll_select_file_operations(struct ll_sb_info *sbi,
							bool with_splice);
extern int ll_have_md_lock(struct obd_export *exp, struct inode *inode,
			   enum mds_ibits_locks *bits,
			   enum ldlm_mode l_req_mode,
			   enum ldlm_match_flags match_flags);
extern enum ldlm_mode ll_take_md_lock(struct inode *inode, __u64 bits,
				      struct lustre_handle *lockh, __u64 flags,
				      enum ldlm_mode mode);

int ll_file_open(struct inode *inode, struct file *file);
int ll_file_release(struct inode *inode, struct file *file);
int ll_release_openhandle(struct dentry *d, struct lookup_intent *l);
int ll_md_real_close(struct inode *inode, enum mds_open_flags fd_open_mode);
void ll_track_file_opens(struct inode *inode);
extern void ll_rw_stats_tally(struct ll_sb_info *sbi, pid_t pid,
			      struct ll_file_data *file, loff_t pos,
			      size_t count, int rw);
int ll_getattr(struct mnt_idmap *, const struct path *path,
	       struct kstat *stat, u32 request_mask, unsigned int flags);
int ll_getattr_dentry(struct dentry *de, struct kstat *stat, u32 request_mask,
		      unsigned int flags, bool foreign);
#ifdef CONFIG_LUSTRE_FS_POSIX_ACL
struct posix_acl *ll_get_acl(
#ifdef HAVE_ACL_WITH_DENTRY
	struct mnt_idmap *, struct dentry *, int);
#elif defined HAVE_GET_ACL_RCU_ARG
	struct inode *inode, int type, bool rcu);
#else
	struct inode *inode, int type);
#endif /* HAVE_GET_ACL_RCU_ARG */

struct posix_acl *
ll_get_inode_acl(struct inode *inode, int type, bool rcu);

int ll_set_acl(struct mnt_idmap *mnt_userns,
#ifdef HAVE_ACL_WITH_DENTRY
	       struct dentry *dentry,
#else
	       struct inode *inode,
#endif
	       struct posix_acl *acl, int type);
#else  /* !CONFIG_LUSTRE_FS_POSIX_ACL */
#define ll_get_acl NULL
#define ll_set_acl NULL
#endif /* CONFIG_LUSTRE_FS_POSIX_ACL */

static inline int ll_xflags_to_inode_flags(int xflags)
{
	return ((xflags & FS_XFLAG_SYNC)      ? S_SYNC      : 0) |
	       ((xflags & FS_XFLAG_NOATIME)   ? S_NOATIME   : 0) |
	       ((xflags & FS_XFLAG_APPEND)    ? S_APPEND    : 0) |
	       ((xflags & FS_XFLAG_IMMUTABLE) ? S_IMMUTABLE : 0);
}

static inline int ll_inode_flags_to_xflags(int inode_flags)
{
	return ((inode_flags & S_SYNC)      ? FS_XFLAG_SYNC      : 0) |
	       ((inode_flags & S_NOATIME)   ? FS_XFLAG_NOATIME   : 0) |
	       ((inode_flags & S_APPEND)    ? FS_XFLAG_APPEND    : 0) |
	       ((inode_flags & S_IMMUTABLE) ? FS_XFLAG_IMMUTABLE : 0);
}

int ll_migrate(struct inode *parent, struct file *file,
	       struct lmv_user_md *lum, const char *name, __u32 flags);
int ll_get_fid_by_name(struct inode *parent, const char *name,
		       int namelen, struct lu_fid *fid, struct inode **inode);
int ll_inode_permission(struct mnt_idmap *mnt, struct inode *inode, int mask);
int ll_ioctl_check_project(struct inode *inode, __u32 xflags, __u32 projid);
int ll_set_project(struct inode *inode, __u32 xflags, __u32 projid);
#ifndef HAVE_FILEATTR_GET
int ll_ioctl_fsgetxattr(struct inode *inode, unsigned int cmd,
			void __user *uarg);
int ll_ioctl_fssetxattr(struct inode *inode, unsigned int cmd,
			void __user *uarg);
#endif
int ll_ioctl_project(struct file *file, unsigned int cmd, void __user *uarg);
int ll_ioctl_ahead(struct file *file, struct llapi_lu_ladvise2 *ladvise);

int ll_lov_setstripe_ea_info(struct inode *inode, struct dentry *dentry,
			     __u64 flags, struct lov_user_md *lum,
			     ssize_t lum_size);
int ll_lov_getstripe_ea_info(struct inode *inode, const char *filename,
			     struct lov_mds_md **lmm, int *lmm_size,
			     struct ptlrpc_request **request);
int ll_dir_setstripe(struct inode *inode, struct lov_user_md *lump,
		     int set_default);
int ll_dir_get_default_layout(struct inode *inode, void **plmm, int *plmm_size,
			      struct ptlrpc_request **request, u64 valid,
			      enum get_default_layout_type type);
int ll_dir_getstripe_default(struct inode *inode, void **lmmp,
			     int *lmm_size, struct ptlrpc_request **request,
			     struct ptlrpc_request **root_request, u64 valid);
int ll_dir_getstripe(struct inode *inode, void **plmm, int *plmm_size,
		     struct ptlrpc_request **request, u64 valid);
int ll_mdsync(struct inode *inode);
int ll_fsync(struct file *file, loff_t start, loff_t end, int data);
int ll_merge_attr(const struct lu_env *env, struct inode *inode);
int ll_merge_attr_write(const struct lu_env *env, struct inode *inode);
int ll_merge_attr_try(const struct lu_env *env, struct inode *inode);
void ll_merge_blocks_try(const struct lu_env *env, struct inode *inode);
int ll_fid2path(struct inode *inode, void __user *arg);
int __ll_fid2path(struct inode *inode, struct getinfo_fid2path *gfout,
		  size_t outsize, __u32 pathlen_orig);
int ll_data_version(struct inode *inode, __u64 *data_version, int flags);
int ll_hsm_release(struct inode *inode);
int ll_hsm_state_set(struct inode *inode, struct hsm_state_set *hss);
void ll_io_scope_snapshot(const struct file *file, struct ll_ioc_io_scope *ios);
void ll_io_scope_init(struct cl_io *io, const struct file *file,
		      const struct ll_ioc_io_scope *ios);

/* llite/dcache.c */

extern const struct dentry_operations ll_d_ops;
void ll_intent_drop_lock(struct lookup_intent *lookup);
void ll_intent_release(struct lookup_intent *lookup);
void ll_prune_aliases(struct inode *inode);
void ll_lookup_finish_locks(struct lookup_intent *it, struct dentry *dentry);
int ll_revalidate_it_finish(struct ptlrpc_request *request,
			    struct lookup_intent *it, struct dentry *de);

/* llite/llite_lib.c */

extern const struct super_operations lustre_super_operations;

void ll_lli_init(struct ll_inode_info *lli);
int ll_fill_super(struct super_block *sb);
int ll_layout_patterns_check(struct ll_sb_info *sbi,
			     const struct lov_user_md *lum, size_t size);
void ll_put_super(struct super_block *sb);
void ll_kill_super(struct super_block *sb);
struct inode *ll_inode_from_resource_lock(struct ldlm_lock *lock);
void ll_dir_clear_lsm_md(struct inode *inode);
void ll_clear_inode(struct inode *inode);
int volatile_ref_file(const char *volatile_name, int volatile_len,
		      struct file **ref_file);
int ll_setattr_raw(struct dentry *dentry, struct iattr *attr,
		   enum op_xvalid xvalid, bool hsm_import);
int ll_setattr(struct mnt_idmap *map, struct dentry *de, struct iattr *attr);
int ll_statfs(struct dentry *de, struct kstatfs *sfs);
int ll_statfs_internal(struct ll_sb_info *sbi, struct obd_statfs *osfs,
		       u32 flags);
int ll_update_inode(struct inode *inode, struct lustre_md *md);
u32 ll_inode2ext_flags(struct inode *inode);
u32 ll_xflags_to_ext_flags(u32 xflags);
void ll_update_inode_flags(struct inode *inode, unsigned int ext_flags);
void ll_update_dir_depth_dmv(struct inode *dir, struct dentry *de);
int ll_read_inode2(struct inode *inode, void *opaque);
void ll_truncate_inode_pages_final(struct inode *inode);
void ll_delete_inode(struct inode *inode);
#ifdef HAVE_FILEATTR_GET
int ll_fileattr_get(struct dentry *dentry, struct file_kattr *fa);
int ll_fileattr_set(struct mnt_idmap *mnt_userns,
		    struct dentry *dentry, struct file_kattr *fa);
#endif
int ll_iocontrol(struct inode *inode, struct file *file,
		 unsigned int cmd, void __user *uarg);
int ll_flush_ctx(struct inode *inode);
void ll_umount_begin(struct super_block *sb);
int ll_show_options(struct seq_file *seq, struct dentry *dentry);
void ll_dirty_page_discard_warn(struct inode *inode, int ioret);
int ll_prep_inode(struct inode **inode, struct req_capsule *pill,
		  struct super_block *sb, struct lookup_intent *it);
int ll_obd_statfs(struct inode *inode, void __user *arg);
int ll_get_max_mdsize(struct ll_sb_info *sbi, int *max_mdsize);
int ll_get_default_mdsize(struct ll_sb_info *sbi, int *default_mdsize);
int ll_set_default_mdsize(struct ll_sb_info *sbi, int default_mdsize);

void ll_unlock_md_op_lsm(struct md_op_data *op_data);
struct md_op_data *ll_prep_md_op_data(struct md_op_data *op_data,
				      struct inode *i1, struct inode *i2,
				      const char *name, size_t namelen,
				      __u32 mode, enum md_op_code opc,
				      void *data);
void ll_finish_md_op_data(struct md_op_data *op_data);
int ll_get_obd_name(struct inode *inode, unsigned int cmd, void __user *arg);
int ll_get_sb_uuid(struct inode *inode, void __user *arg);
void ll_compute_rootsquash_state(struct ll_sb_info *sbi);
ssize_t ll_copy_user_md(const struct lov_user_md __user *md,
			struct lov_user_md **kbuf);
void ll_open_cleanup(struct super_block *sb, struct lookup_intent *it,
		     struct ptlrpc_request *req);

void ll_dom_finish_open(struct inode *inode, struct ptlrpc_request *req);
void ll_dir_finish_open(struct inode *inode, struct ptlrpc_request *req);


/* Compute expected user md size when passing in a md from user space */
static inline ssize_t ll_lov_user_md_size(const struct lov_user_md *lum)
{
	ssize_t lumlen;

	switch (lum->lmm_magic) {
	case LOV_USER_MAGIC_V1:
		return sizeof(struct lov_user_md_v1);
	case LOV_USER_MAGIC_V3:
		return sizeof(struct lov_user_md_v3);
	case LOV_USER_MAGIC_SPECIFIC:
		if (lum->lmm_stripe_count > LOV_MAX_STRIPE_COUNT)
			return -EINVAL;

		return lov_user_md_size(lum->lmm_stripe_count,
					LOV_USER_MAGIC_SPECIFIC);
	case LOV_USER_MAGIC_COMP_V1:
		lumlen = ((struct lov_comp_md_v1 *)lum)->lcm_size;
		if (unlikely(lumlen <= 0))
			return -EINVAL;
		if (unlikely(lumlen > XATTR_SIZE_MAX))
			return -EOVERFLOW;
		return lumlen;
	case LOV_USER_MAGIC_FOREIGN:
		lumlen = lov_foreign_size(lum);
		if (unlikely(lumlen <= 0))
			return -EINVAL;
		if (unlikely(lumlen > XATTR_SIZE_MAX))
			return -EOVERFLOW;
		return lumlen;
	}

	return -EINVAL;
}

/* llite/llite_nfs.c */
extern const struct export_operations lustre_export_operations;
__u32 get_uuid2int(const char *name, int len);
struct inode *search_inode_for_lustre(struct super_block *sb,
				      const struct lu_fid *fid);
int ll_dir_get_parent_fid(struct inode *dir, struct lu_fid *parent_fid);

/* llite/symlink.c */
extern const struct inode_operations ll_fast_symlink_inode_operations;

/* IO arguments for various VFS I/O interfaces. */
struct vvp_io_args {
	/** normal/sendfile/splice */
	union {
		struct {
			struct kiocb      *via_iocb;
			struct iov_iter   *via_iter;
		} normal;
	} u;
	/* I/O scope of the whole operation, see ll_io_scope_snapshot() */
	const struct ll_ioc_io_scope	*via_scope;
	/* did we switch this IO from BIO to DIO using hybrid IO? */
	unsigned int	via_hybrid_switched:1;
	/* the caller holds the range lock over the whole write */
	unsigned int	via_range_locked:1;
	/* hybrid DIO refused P2P DMA memory, redo the IO as buffered */
	unsigned int	via_hybrid_fallback:1;
};

enum lcc_type {
	LCC_RW = 1,
	LCC_MMAP
};

struct ll_cl_context {
	struct list_head	 lcc_list;
	void			*lcc_cookie;
	const struct lu_env	*lcc_env;
	struct cl_io		*lcc_io;
	struct cl_page		*lcc_page;
	enum lcc_type		 lcc_type;
	pgoff_t			 lcc_start_index;
	pgoff_t			 lcc_end_index;
};

struct ll_thread_info {
	struct vvp_io_args	lti_args;
	struct ra_io_arg	lti_ria;
	struct ll_cl_context	lti_io_ctx;
};

extern struct lu_context_key ll_thread_key;

static inline struct ll_thread_info *ll_env_info(const struct lu_env *env)
{
	struct ll_thread_info *lti;

	lti = lu_context_key_get(&env->le_ctx, &ll_thread_key);
	LASSERT(lti != NULL);

	return lti;
}

static inline struct vvp_io_args *ll_env_args(const struct lu_env *env)
{
	return &ll_env_info(env)->lti_args;
}

void ll_io_init(struct cl_io *io, struct file *file, enum cl_io_type iot,
		struct vvp_io_args *args);

/* llite/llite_mmap.c */

int ll_file_mmap(struct file *file, struct vm_area_struct *vma);
void policy_from_vma(union ldlm_policy_data *policy, struct vm_area_struct *vma,
		     unsigned long addr, size_t count);
struct vm_area_struct *our_vma(struct mm_struct *mm, unsigned long addr,
			       size_t count);

#define    ll_s2sbi(sb)        (s2lsi(sb)->lsi_llsbi)

/* don't need an addref as the sb_info should be holding one */
static inline struct obd_export *ll_s2dtexp(struct super_block *sb)
{
	return ll_s2sbi(sb)->ll_dt_exp;
}

/* don't need an addref as the sb_info should be holding one */
static inline struct obd_export *ll_s2mdexp(struct super_block *sb)
{
	return ll_s2sbi(sb)->ll_md_exp;
}

// FIXME: replace the name of this with LL_SB to conform to kernel stuff
static inline struct ll_sb_info *ll_i2sbi(struct inode *inode)
{
	return ll_s2sbi(inode->i_sb);
}

static inline bool ll_large_folios_allowed(struct inode *inode)
{
	struct ll_sb_info *sbi = ll_i2sbi(inode);

	/* LU-19895: EC recovery still locks one base page at a time, and
	 * the kernel mlocks a PTE mapped large folio only at reclaim, too
	 * late for the OSC LRU to keep it unevictable.
	 */
	return test_bit(LL_SBI_LARGE_FOLIOS, sbi->ll_flags) &&
	       !sbi->ll_cache->ccc_mlock_pages_enable &&
	       !test_bit(LLIF_LAYOUT_HAS_PARITY, &ll_i2info(inode)->lli_flags);
}

static inline struct obd_export *ll_i2dtexp(struct inode *inode)
{
	return ll_s2dtexp(inode->i_sb);
}

static inline struct obd_export *ll_i2mdexp(struct inode *inode)
{
	return ll_s2mdexp(inode->i_sb);
}

static inline struct lu_fid *ll_inode2fid(struct inode *inode)
{
	struct lu_fid *fid;

	LASSERT(inode != NULL);
	fid = &ll_i2info(inode)->lli_fid;

	return fid;
}

static inline bool ll_dir_striped_locked(struct inode *inode)
{
	bool rc;

	LASSERT(inode);

	if (!S_ISDIR(inode->i_mode))
		return false;

	rc = !!(ll_i2info(inode)->lli_lsm_obj &&
		lmv_dir_striped(ll_i2info(inode)->lli_lsm_obj));

	return rc;
}

static inline bool ll_dir_striped(struct inode *inode)
{
	bool rc;

	if (!S_ISDIR(inode->i_mode))
		return false;

	down_read(&ll_i2info(inode)->lli_lsm_sem);
	rc = ll_dir_striped_locked(inode);
	up_read(&ll_i2info(inode)->lli_lsm_sem);

	return rc;
}

static inline loff_t ll_file_maxbytes(struct inode *inode)
{
	struct cl_object *obj = ll_i2info(inode)->lli_clob;

	if (obj == NULL)
		return MAX_LFS_FILESIZE;

	return min_t(loff_t, cl_object_maxbytes(obj), MAX_LFS_FILESIZE);
}

/* llite/xattr.c */
extern const struct xattr_handler *ll_xattr_handlers[];

#define XATTR_USER_T		1
#define XATTR_TRUSTED_T		2
#define XATTR_SECURITY_T	3
#define XATTR_ACL_ACCESS_T	4
#define XATTR_ACL_DEFAULT_T	5
#define XATTR_LUSTRE_T		6
#define XATTR_OTHER_T		7
#define XATTR_ENCRYPTION_T	9

ssize_t ll_listxattr(struct dentry *dentry, char *buffer, size_t size);
int ll_xattr_list(struct inode *inode, const char *name, int type,
		  void *buffer, size_t size, u64 valid);
const struct xattr_handler *get_xattr_type(const char *name);

/* Common IO arguments for various VFS I/O interfaces. */
int cl_sb_init(struct super_block *sb);
int cl_sb_fini(struct super_block *sb);

enum ras_update_flags {
	LL_RAS_HIT  = 0x1,
	LL_RAS_MMAP = 0x2
};
void ll_ra_count_put(struct ll_sb_info *sbi, unsigned long len);
void ll_ra_stats_inc(struct inode *inode, enum ra_stat which);

/* statahead.c */

#define LL_SA_REQ_MIN           2
#define LL_SA_REQ_MIN_DEF	8
#define LL_SA_REQ_MAX		2048
#define LL_SA_REQ_MAX_DEF	128

#define LL_SA_TIMEOUT_DEF	30

/* XXX: To support more concurrent statahead instances, please consider to
 *	decentralize the RPC lists attached on related import, such as
 *	imp_{sending,delayed}_list. LU-11079
 */
#define LL_SA_RUNNING_MAX	256
#define LL_SA_RUNNING_DEF	16

#define LL_SA_BATCH_MAX		1024
#define LL_SA_BATCH_DEF		64

#define LL_SA_CACHE_BIT         6
#define LL_SA_CACHE_SIZE        (1 << LL_SA_CACHE_BIT)
#define LL_SA_CACHE_MASK        (LL_SA_CACHE_SIZE - 1)

#define LSA_FN_PREDICT_HIT_DEF	2
#define LSA_FN_MATCH_HIT_DEF	4

/* statahead controller, per process struct, for dir only */
struct ll_statahead_info {
	pid_t			sai_pid;
	struct list_head	sai_item;
	struct list_head	sai_sbi_item;	/* on ll_sa_list */
	struct dentry		*sai_dentry;
	/*
	 * The statahead context this sai was started against, holding one
	 * reference on it for the statahead thread, which drops that exact
	 * reference at teardown rather than re-reading lli->lli_sax.
	 * Invariant: ll_i2info(sai_sax->sax_inode)->lli_sax == sai_sax for
	 * the whole life of this reference.
	 */
	struct ll_statahead_context *sai_sax;
	atomic_t		sai_refcount;   /* On access, hold refcount */
	atomic_t		sai_inuse_count;/* inuse entry count */
	unsigned int		sai_max;        /* max ahead of lookup */
	__u64			sai_sent;       /* stat requests sent count */
	__u64			sai_replied;    /* stat req which recv reply */
	__u64			sai_index;      /* index of statahead entry */
	/* idx entry which is the caller is waiting for */
	__u64			sai_index_wait;
	__u64			sai_hit;        /* hit count */
	__u64			sai_miss;       /* miss count:
						 * for "ls -al" case, includes
						 * hidden dentry miss;
						 * for "ls -l" case, it does not
						 * include hidden dentry miss.
						 * "sai_miss_hidden" is used for
						 * the later case.
						 */
	unsigned int		sai_consecutive_miss; /* consecutive miss */
	/* "ls -al", but first dentry is not a hidden one */
	unsigned int		sai_miss_hidden;
	unsigned int		sai_skip_hidden;/* skipped hidden dentry cnt */
	/* "ls -al", do stat-ahead for hidden entries */
	unsigned int		sai_ls_all:1;
	wait_queue_head_t	sai_waitq;	/* stat-ahead wait queue */
	struct task_struct	*sai_task;	/* stat-ahead thread */
	struct task_struct	*sai_agl_task;	/* AGL thread */
	struct list_head	sai_entries;    /* completed entries */
	struct list_head	sai_agls;	/* AGLs to be sent */
	atomic_t		sai_cache_count; /* entry count in cache */
	struct lu_batch		*sai_bh;
	__u32			sai_max_batch_count;
	__u64			sai_index_end;

	union {
		/* for ADVISE statahead pattern */
		struct {
			__u64	sai_fstart;
			__u64	sai_fend;
		};

		/* for FNAME statahead pattern */
		struct {
			__u64	sai_fname_index;
			/*
			 * The length of file name statahead pattern where the
			 * front part is padding with 0.
			 */
			__u8	sai_fname_zeroed_len;
		};
	};
	/* match array size of llapi_lu_ladvise2:lla_buf */
	char			sai_fname[NAME_MAX + 1];
};

/* Per inode statahead information */
struct ll_statahead_context {
	struct inode		*sax_inode;
	atomic_t		 sax_refcount;
	/* Local dcache */
	struct list_head	 sax_cache[LL_SA_CACHE_SIZE];
	spinlock_t		 sax_cache_lock[LL_SA_CACHE_SIZE];
	struct list_head	 sax_sai_list;
};

int ll_revalidate_statahead(struct inode *dir, struct dentry **dentry,
			    bool unplug);
int ll_start_statahead(struct inode *dir, struct dentry *dentry, bool agl);
void ll_authorize_statahead(struct inode *dir, void *key);
void ll_deauthorize_statahead(struct inode *dir, void *key);
void ll_statahead_stop_all(struct ll_sb_info *sbi);
void ll_statahead_enter(struct inode *dir, struct dentry *dentry);

/* glimpse.c */
blkcnt_t dirty_cnt(struct inode *inode);

int __cl_glimpse_size(struct inode *inode, int agl);
int cl_glimpse_lock(const struct lu_env *env, struct cl_io *io,
		    struct inode *inode, struct cl_object *clob, int agl);

static inline int cl_glimpse_size(struct inode *inode)
{
	return __cl_glimpse_size(inode, 0);
}

/* AGL is 'async glimpse lock',is speculative lock taken as part of statahead */
static inline int cl_agl(struct inode *inode)
{
	return __cl_glimpse_size(inode, 1);
}

int ll_file_lock_ahead(struct file *file, struct llapi_lu_ladvise *ladvise);

int cl_io_get(struct inode *inode, struct lu_env **envout,
	      struct cl_io **ioout, __u16 *refcheck);

static inline int ll_glimpse_size(struct inode *inode)
{
	struct ll_inode_info *lli = ll_i2info(inode);
	int rc;

	down_read(&lli->lli_glimpse_sem);
	rc = cl_glimpse_size(inode);
	lli->lli_glimpse_time = ktime_get();
	up_read(&lli->lli_glimpse_sem);
	return rc;
}

/* dentry may statahead when statahead is enabled and current process has opened
 * parent directory, and this dentry hasn't accessed statahead cache before
 */
static inline bool
dentry_may_statahead(struct inode *dir, struct dentry *dentry)
{
	struct ll_inode_info  *lli;
	struct ll_dentry_data *ldd;

	if (ll_i2sbi(dir)->ll_sa_max == 0)
		return false;

	lli = ll_i2info(dir);

	/* statahead is not allowed for this dir, there may be three causes:
	 * 1. dir is not opened.
	 * 2. statahead hit ratio is too low.
	 * 3. previous stat started statahead thread failed.
	 */
	if (!lli->lli_sa_enabled)
		return false;

	/*
	 * When stating a dentry, kernel may trigger 'revalidate' or 'lookup'
	 * multiple times, eg. for 'getattr', 'getxattr' and etc.
	 * For patchless client, lookup intent is not accurate, which may
	 * misguide statahead. For example:
	 * The 'revalidate' call for 'getattr' and 'getxattr' of a dentry will
	 * have the same intent -- IT_GETATTR, while one dentry should access
	 * statahead cache once, otherwise statahead windows is messed up.
	 * The solution is as following:
	 * Assign 'lld_sa_generation' with 'lli_sa_generation' when a dentry
	 * IT_GETATTR for the first time, and subsequent IT_GETATTR will
	 * bypass interacting with statahead cache by checking
	 * 'lld_sa_generation == lli->lli_sa_generation'.
	 */
	rcu_read_lock();
	ldd = ll_d2d(dentry);
	if (ldd != NULL && lli->lli_sa_generation &&
	    ldd->lld_sa_generation == lli->lli_sa_generation) {
		rcu_read_unlock();
		return false;
	}
	rcu_read_unlock();

	if (lli->lli_sa_pattern & LSA_PATTERN_ADVISE)
		return true;

	if (lli->lli_sa_pattern & (LSA_PATTERN_FNAME | LSA_PATTERN_FN_PREDICT))
		return true;

	/* not the same process, don't statahead */
	if (lli->lli_stat_pid != current->pid)
		return false;

	return true;
}

int cl_sync_file_range(struct inode *inode, loff_t start, loff_t end,
		       enum cl_fsync_mode mode, int ignore_layout,
		       enum cl_io_priority prio);

static inline int ll_file_nolock(const struct file *file)
{
	struct ll_file_data *fd = file->private_data;
	struct inode *inode = file_inode((struct file *)file);

	LASSERT(fd != NULL);
	return ((fd->lfd_file_flags & LL_FILE_IGNORE_LOCK) ||
		test_bit(LL_SBI_NOLCK, ll_i2sbi(inode)->ll_flags));
}

static inline void ll_set_lock_data(struct obd_export *exp, struct inode *inode,
				    struct lookup_intent *it,
				    enum mds_ibits_locks *bits)
{
	if (!it->it_lock_set) {
		struct lustre_handle handle;

		/* If this inode is a remote object, it will get two
		 * separate locks in different namespaces, Master MDT,
		 * where the name entry is, will grant LOOKUP lock,
		 * remote MDT, where the object is, will grant
		 * UPDATE|PERM lock. The inode will be attched to both
		 * LOOKUP and PERM locks, so revoking either locks will
		 * case the dcache being cleared
		 */
		if (it->it_remote_lock_mode) {
			handle.cookie = it->it_remote_lock_handle;
			CDEBUG(D_DLMTRACE, "setting l_data to inode "DFID
			       "(%p) for remote lock %#llx\n",
			       PFID(ll_inode2fid(inode)), inode,
			       handle.cookie);
			md_set_lock_data(exp, &handle, inode, NULL);
		}

		handle.cookie = it->it_lock_handle;

		CDEBUG(D_DLMTRACE,
		       "setting l_data to inode "DFID"(%p) for lock %#llx\n",
		       PFID(ll_inode2fid(inode)), inode, handle.cookie);

		md_set_lock_data(exp, &handle, inode, &it->it_lock_bits);
		it->it_lock_set = 1;
	}

	if (bits != NULL)
		*bits = it->it_lock_bits;
}

static inline int d_lustre_invalid(const struct dentry *dentry)
{
	struct ll_dentry_data *lld;
	int rc = 1;

	rcu_read_lock();
	lld = ll_d2d(dentry);
	if (lld)
		rc = lld->lld_invalid;
	rcu_read_unlock();

	return rc;
}

/* 8 MiB is where reads are reliably better as DIO on most configs */
#define SBI_DEFAULT_HYBRID_IO_READ_THRESHOLD	(8 * 1024 * 1024) /* 8 MiB */
/* 2 MiB is where writes are reliably better as DIO on most configs */
#define SBI_DEFAULT_HYBRID_IO_WRITE_THRESHOLD	(2 * 1024 * 1024) /* 2 MiB */

/*
 * Mark dentry INVALID, if dentry refcount is zero (this is normally case for
 * ll_md_blocking_ast), it will be pruned by ll_prune_aliases() and
 * ll_prune_negative_children(); otherwise dput() of the last refcount will
 * unhash this dentry and kill it.
 */
static inline void d_lustre_invalidate(struct dentry *dentry)
{
	CDEBUG(D_DENTRY,
	       "invalidate dentry "DNAME" (%p) parent %p inode %p refc %d\n",
	       encode_fn_dentry(dentry), dentry, dentry->d_parent,
	       dentry->d_inode, d_count(dentry));

	spin_lock(&dentry->d_lock);
	set_lld_invalid(dentry, 1);
	spin_unlock(&dentry->d_lock);
}

static inline void d_lustre_revalidate(struct dentry *dentry)
{
	spin_lock(&dentry->d_lock);
	set_lld_invalid(dentry, 0);
	spin_unlock(&dentry->d_lock);
}

static inline dev_t ll_compat_encode_dev(dev_t dev)
{
	/* The compat_sys_*stat*() syscalls will fail unless the
	 * device majors and minors are both less than 256. Note that
	 * the value returned here will be passed through
	 * old_encode_dev() in cp_compat_stat(). And so we are not
	 * trying to return a valid compat (u16) device number, just
	 * one that will pass the old_valid_dev() check.
	 */

	return MKDEV(MAJOR(dev) & 0xff, MINOR(dev) & 0xff);
}

int ll_layout_conf(struct inode *inode, const struct cl_object_conf *conf);
int ll_layout_refresh(struct inode *inode, __u32 *gen);
int ll_layout_restore(struct inode *inode, loff_t start, __u64 length);
int ll_layout_write_intent(struct inode *inode, enum layout_intent_opc opc,
			   struct lu_extent *ext);

int ll_xattr_init(void);
void ll_xattr_fini(void);

int ll_page_sync_io(const struct lu_env *env, struct cl_io *io,
		    struct cl_page *page, enum cl_req_type crt);

int ll_linkea_read(struct inode *inode, struct linkea_data *ldata,
		   struct lu_buf *buf);
int ll_linkea_entry_unpack(struct linkea_data *ldata, struct lu_name *ln,
			   struct lu_fid *parent_fid);
int ll_getparent(struct file *file, struct getparent __user *arg);

/* lcommon_cl.c */
int cl_setattr_ost(struct inode *inode, const struct iattr *attr,
		   enum op_xvalid xvalid, unsigned int attr_flags,
		   time64_t prior_mtime, time64_t prior_atime);

extern struct lu_env *cl_inode_fini_env;
extern __u16 cl_inode_fini_refcheck;

int cl_file_inode_init(struct inode *inode, struct lustre_md *md);
void cl_inode_fini(struct inode *inode);

u64 cl_fid_build_ino(const struct lu_fid *fid, int api32);
u32 cl_fid_build_gen(const struct lu_fid *fid);

static inline struct pcc_super *ll_i2pccs(struct inode *inode)
{
	return &ll_i2sbi(inode)->ll_pcc_super;
}

static inline struct pcc_super *ll_info2pccs(struct ll_inode_info *lli)
{
	return ll_i2pccs(ll_info2i(lli));
}

static inline struct pcc_file *ll_file2pccf(struct file *file)
{
	return &((struct ll_file_data *)file->private_data)->fd_pcc_file;
}

/* crypto.c */
/* The digested form is made of a FID (16 bytes) followed by the second-to-last
 * ciphertext block (16 bytes), so a total length of 32 bytes.
 * That way, llcrypt does not compute a digested form of this digest.
 */
struct ll_digest_filename {
	struct lu_fid ldf_fid;
	char ldf_excerpt[LL_CRYPTO_BLOCK_SIZE];
};

int ll_prepare_lookup(struct inode *dir, struct dentry *de,
		      struct llcrypt_name *fname, struct lu_fid *fid);
int ll_setup_filename(struct inode *dir, const struct qstr *iname,
		      int lookup, struct llcrypt_name *fname,
		      struct lu_fid *fid);
#ifdef HAVE_LUSTRE_CRYPTO
const char *ll_get_symlink(struct inode *inode, const void *caddr,
			   unsigned int max_size,
			   struct delayed_call *done);
#else
#define ll_get_symlink(inode, caddr, max_size, done)   ERR_PTR(-EOPNOTSUPP)
#endif
int ll_fname_disk_to_usr(struct inode *inode,
			 u32 hash, u32 minor_hash,
			 struct llcrypt_str *iname, struct llcrypt_str *oname,
			 struct lu_fid *fid);
int ll_file_open_encrypt(struct inode *inode, struct file *filp);

static inline char *xattr_for_enc(struct inode *inode)
{
	if (ll_sbi_has_name_encrypt(ll_i2sbi(inode)))
		return LL_XATTR_NAME_ENCRYPTION_CONTEXT;

	return LL_XATTR_NAME_ENCRYPTION_CONTEXT_OLD;
}

#ifdef HAVE_LUSTRE_CRYPTO
extern const struct llcrypt_operations lustre_cryptops;
#endif

/* llite/llite_foreign.c */
int ll_manage_foreign(struct inode *inode, struct lustre_md *lmd);
bool ll_foreign_is_openable(struct dentry *dentry, unsigned int flags);
bool ll_foreign_is_removable(struct dentry *dentry, bool unset);

int ll_filemap_fault(struct vm_area_struct *vma, struct vm_fault *vmf);

bool ll_iov_iter_is_unaligned(struct iov_iter *i);

#endif /* LLITE_INTERNAL_H */

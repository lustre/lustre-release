// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (c) 2008, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2011, 2017, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * Implementation of cl_io for VVP layer.
 *
 * Author: Nikita Danilov <nikita.danilov@sun.com>
 * Author: Jinshan Xiong <jinshan.xiong@whamcloud.com>
 */

#define DEBUG_SUBSYSTEM S_LLITE

#include <obd.h>
#include <linux/folio_batch.h>
#include <linux/mm.h>
#include <linux/memcontrol.h>
#include <linux/falloc.h>
#include <linux/list_sort.h>

#include "llite_internal.h"
#include "vvp_internal.h"
#include <lustre_compat.h>

static struct vvp_io *cl2vvp_io(const struct lu_env *env,
				const struct cl_io_slice *slice)
{
	struct vvp_io *vio;

	vio = container_of(slice, struct vvp_io, vui_cl);
	LASSERT(vio == vvp_env_io(env));

	return vio;
}

/* For swapping layout. The file's layout may have changed.
 * To avoid populating pages to a wrong stripe, we have to verify the
 * correctness of layout. It works because swapping layout processes
 * have to acquire group lock.
 */
static bool can_populate_pages(const struct lu_env *env, struct cl_io *io,
				struct inode *inode)
{
	struct ll_inode_info	*lli = ll_i2info(inode);
	struct vvp_io		*vio = vvp_env_io(env);
	bool rc = true;

	switch (io->ci_type) {
	case CIT_READ:
	case CIT_WRITE:
		/* don't need lock here to check lli_layout_gen as we have held
		 * extent lock and GROUP lock has to hold to swap layout
		 */
		if (ll_layout_version_get(lli) != vio->vui_layout_gen ||
		    CFS_FAIL_CHECK_QUIET(OBD_FAIL_LLITE_LOST_LAYOUT)) {
			io->ci_need_restart = 1;
			/* this will cause a short read/write */
			io->ci_continue = 0;
			rc = false;
		}
		fallthrough;
	case CIT_FAULT:
		/* fault is okay because we've already had a page. */
		fallthrough;
	default:
		break;
	}

	return rc;
}

static void vvp_object_size_lock(struct cl_object *obj)
{
	struct inode *inode = vvp_object_inode(obj);

	ll_inode_size_lock(inode);
	cl_object_attr_lock(obj);
}

static void vvp_object_size_unlock(struct cl_object *obj)
{
	struct inode *inode = vvp_object_inode(obj);

	cl_object_attr_unlock(obj);
	ll_inode_size_unlock(inode);
}

/*
 * Helper function that if necessary adjusts file size (inode->i_size), when
 * position at the offset \a pos is accessed. File size can be arbitrary stale
 * on a Lustre client, but client at least knows KMS. If accessed area is
 * inside [0, KMS), extend file size to KMS, otherwise glimpse file size.
 *
 * Locking: i_size_lock is used to serialize changes to inode size and to
 * protect consistency between inode size and cl_object
 * attributes. cl_object_size_lock() protects consistency between cl_attr's of
 * top-object and sub-objects.
 */
static int vvp_prep_size(const struct lu_env *env, struct cl_object *obj,
			 struct cl_io *io, loff_t start, size_t bytes,
			 int *exceed)
{
	struct cl_attr *attr  = vvp_env_new_attr(env);
	struct inode *inode = vvp_object_inode(obj);
	loff_t pos = start + bytes - 1;
	loff_t kms;
	int result;

	/*
	 * Consistency guarantees: following possibilities exist for the
	 * relation between region being accessed and real file size at this
	 * moment:
	 *
	 *  (A): the region is completely inside of the file;
	 *
	 *  (B-x): x bytes of region are inside of the file, the rest is
	 *  outside;
	 *
	 *  (C): the region is completely outside of the file.
	 *
	 * This classification is stable under DLM lock already acquired by
	 * the caller, because to change the class, other client has to take
	 * DLM lock conflicting with our lock. Also, any updates to ->i_size
	 * by other threads on this client are serialized by
	 * ll_inode_size_lock(). This guarantees that short reads are handled
	 * correctly in the face of concurrent writes and truncates.
	 */
	vvp_object_size_lock(obj);
	result = cl_object_attr_get(env, obj, attr);
	if (result == 0) {
		kms = attr->cat_kms;
		/*
		 * For parity I/O, use ci_parity_eof instead of kms to
		 * determine if we're past EOF.
		 */
		if (io->ci_parity_io && exceed != NULL) {
			loff_t parity_eof = io->ci_parity_eof;
			unsigned long cur_index = start >> PAGE_SHIFT;

			if ((parity_eof == 0 && cur_index != 0) ||
			    (((parity_eof - 1) >> PAGE_SHIFT) < cur_index)) {
				*exceed = 1;
				vvp_object_size_unlock(obj);
				return 0;
			}
		}
		if (pos >= kms || !attr->cat_kms_valid) {
			/*
			 * A glimpse is necessary to determine whether we
			 * return a short read (B) or some zeroes at the end
			 * of the buffer (C).
			 */
			vvp_object_size_unlock(obj);
			result = cl_glimpse_lock(env, io, inode, obj, 0);
			if (result == 0 && exceed != NULL) {
				/* If objective page index exceed end-of-file
				 * page index, return directly. Do not expect
				 * kernel will check such case correctly.
				 * For parity I/O, use ci_parity_eof which is
				 * calculated from RAID geometry in the LOV
				 * layer.
				 */
				loff_t size = io->ci_parity_io ?
					io->ci_parity_eof : i_size_read(inode);
				unsigned long cur_index = start >> PAGE_SHIFT;

				if ((size == 0 && cur_index != 0) ||
				    (((size - 1) >> PAGE_SHIFT) < cur_index))
					*exceed = 1;
			}
			goto out_race;
		}
		/*
		 * region is within kms and, hence, within real file
		 * size (A). We need to fix i_size to cover the
		 * read region so that generic_file_read() will do its
		 * job, but that doesn't mean the kms size is
		 * _correct_, it is only the _minimum_ size. If
		 * someone does a read outside of kms - glimpse needed.
		 * size might to be wrong due lock cancelation in middle.
		 * b=11081
		 *
		 * KMS is a lower bound only: osc_lock_lvb_update() clamps
		 * it to the end of the granted lock and sub-objects with
		 * no valid KMS contribute 0.  On a composite layout it may
		 * end at the component being read, not at the file size,
		 * so only extend i_size up to it.  i_size is not an upper
		 * bound for the cached read path either, which is why that
		 * path stops at KMS rather than here.
		 */
		/*
		 * Parity I/O uses ci_parity_eof, derived from i_size. KMS is
		 * only a lower bound of the data size, so writing it here
		 * would shrink ci_parity_eof for later parity I/O.
		 */
		if (!io->ci_parity_io && i_size_read(inode) < kms) {
			i_size_write(inode, kms);
			CDEBUG(D_VFSTRACE,
			       DFID" updating i_size %llu\n",
			       PFID(lu_object_fid(&obj->co_lu)), (__u64)kms);
		}
	}

	vvp_object_size_unlock(obj);

out_race:
	/* Wake a stat() parked in ll_getattr_dentry(), now that i_size
	 * has been extended or glimpsed. Lets a test observe the size this
	 * function publishes rather than the one a later glimpse restores.
	 */
	CFS_RACE(CFS_FAIL_NAMED(LLITE_STAT_SIZE_RACE));

	return result;
}

/* io operations. */
static int vvp_io_one_lock_index(const struct lu_env *env, struct cl_io *io,
				 __u32 enqflags, enum cl_lock_mode mode,
				 pgoff_t start, pgoff_t end)
{
	struct vvp_io          *vio   = vvp_env_io(env);
	struct cl_lock_descr   *descr = &vio->vui_link.cill_descr;
	struct cl_object       *obj   = io->ci_obj;

	CLOBINVRNT(env, obj, vvp_object_invariant(obj));
	ENTRY;

	CDEBUG(D_VFSTRACE, "lock: %d [%lu, %lu]\n", mode, start, end);

	memset(&vio->vui_link, 0, sizeof(vio->vui_link));

	if (vio->vui_fd &&
	    (vio->vui_fd->lfd_file_flags & LL_FILE_GROUP_LOCKED)) {
		descr->cld_mode = CLM_GROUP;
		descr->cld_gid  = vio->vui_fd->fd_grouplock.lg_gid;
		enqflags |= CEF_LOCK_MATCH;
		/* Store gid in cl_io for CIT_EC_RD to use */
		io->ci_group_gid = vio->vui_fd->fd_grouplock.lg_gid;
	} else {
		descr->cld_mode  = mode;
	}

	descr->cld_obj   = obj;
	descr->cld_start = start;
	descr->cld_end   = end;
	descr->cld_enq_flags = enqflags;

	cl_io_lock_add(env, io, &vio->vui_link);

	RETURN(0);
}

static int vvp_io_one_lock(const struct lu_env *env, struct cl_io *io,
			   __u32 enqflags, enum cl_lock_mode mode,
			   loff_t start, loff_t end)
{
	return vvp_io_one_lock_index(env, io, enqflags, mode,
				     start >> PAGE_SHIFT, end >> PAGE_SHIFT);
}

static int vvp_io_write_iter_init(const struct lu_env *env,
				  const struct cl_io_slice *ios)
{
	struct vvp_io *vio = cl2vvp_io(env, ios);

	cl_page_list_init(&vio->u.readwrite.vui_queue);
	vio->u.readwrite.vui_written = 0;
	vio->u.readwrite.vui_from = 0;
	vio->u.readwrite.vui_to = PAGE_SIZE;

	return 0;
}

static int vvp_io_read_iter_init(const struct lu_env *env,
				 const struct cl_io_slice *ios)
{
	struct vvp_io *vio = cl2vvp_io(env, ios);

	vio->u.readwrite.vui_read = 0;

	return 0;
}

static void vvp_io_write_iter_fini(const struct lu_env *env,
				   const struct cl_io_slice *ios)
{
	struct vvp_io *vio = cl2vvp_io(env, ios);

	LASSERT(vio->u.readwrite.vui_queue.pl_entries == 0);
}

static int vvp_io_fault_iter_init(const struct lu_env *env,
				  const struct cl_io_slice *ios)
{
	struct vvp_io *vio   = cl2vvp_io(env, ios);
	struct inode  *inode = vvp_object_inode(ios->cis_obj);

	LASSERT(inode == file_inode(vio->vui_fd->fd_file));

	return 0;
}

static void vvp_io_fini(const struct lu_env *env, const struct cl_io_slice *ios)
{
	struct cl_io     *io  = ios->cis_io;
	struct cl_object *obj = io->ci_obj;
	struct vvp_io    *vio = cl2vvp_io(env, ios);
	struct inode     *inode = vvp_object_inode(obj);
	__u32		  gen = 0;
	int rc;

	ENTRY;

	CLOBINVRNT(env, obj, vvp_object_invariant(obj));

	CDEBUG(D_VFSTRACE, DFID" ignore/verify layout %d/%d, layout version %d need write layout %d, restore needed %d\n",
	       PFID(lu_object_fid(&obj->co_lu)),
	       io->ci_ignore_layout, io->ci_verify_layout,
	       vio->vui_layout_gen, io->ci_need_write_intent,
	       io->ci_restore_needed);

	if (io->ci_restore_needed) {
		/* file was detected release, we need to restore it
		 * before finishing the io
		 */
		rc = ll_layout_restore(inode, 0, OBD_OBJECT_EOF);
		/* if restore registration failed, no restart,
		 * we will return -ENODATA
		 *
		 * The layout will change after restore, so we need to
		 * block on layout lock held by the MDT
		 * as MDT will not send new layout in lvb (see LU-3124)
		 * we have to explicitly fetch it, all this will be done
		 * by ll_layout_refresh().
		 * Even if ll_layout_restore() returns zero, it doesn't mean
		 * that restore has been successful. Therefore it sets
		 * ci_verify_layout so that it will check layout at the end
		 * of this function.
		 */
		if (rc) {
			io->ci_restore_needed = 1;
			io->ci_need_restart = 0;
			io->ci_verify_layout = 0;
			io->ci_result = rc;
			GOTO(out, rc);
		}

		io->ci_restore_needed = 0;

		/* Even if ll_layout_restore() returns zero, it doesn't mean
		 * that restore has been successful. Therefore it should verify
		 * if there was layout change and restart I/O correspondingly.
		 */
		ll_layout_refresh(inode, &gen);
		io->ci_need_restart = vio->vui_layout_gen != gen;
		if (io->ci_need_restart) {
			CDEBUG(D_VFSTRACE,
			       DFID" layout changed from %d to %d.\n",
			       PFID(lu_object_fid(&obj->co_lu)),
			       vio->vui_layout_gen, gen);
			/* today successful restore is the only possible case */
			/* restore was done, clear restoring state */
			clear_bit(LLIF_FILE_RESTORING,
				  &ll_i2info(vvp_object_inode(obj))->lli_flags);
		}
		GOTO(out, 0);
	}

	/* dynamic layout change needed, send layout intent RPC. */
	if (io->ci_need_write_intent || io->ci_need_pccro_clear) {
		enum layout_intent_opc opc = LAYOUT_INTENT_WRITE;

		io->ci_need_write_intent = 0;

		LASSERT(io->ci_type == CIT_WRITE || cl_io_is_fallocate(io) ||
			cl_io_is_trunc(io) || cl_io_is_mkwrite(io));

		CDEBUG(D_VFSTRACE, DFID" write layout, type %u "DEXT"\n",
		       PFID(lu_object_fid(&obj->co_lu)), io->ci_type,
		       PEXT(&io->ci_write_intent));

		if (cl_io_is_trunc(io))
			opc = LAYOUT_INTENT_TRUNC;

		if (io->ci_need_pccro_clear) {
			io->ci_need_pccro_clear = 0;
			opc = LAYOUT_INTENT_PCCRO_CLEAR;
		}

		rc = ll_layout_write_intent(inode, opc, &io->ci_write_intent);
		io->ci_result = rc;
		if (!rc)
			io->ci_need_restart = 1;
		GOTO(out, rc);
	}

	if (!io->ci_need_restart &&
	    !io->ci_ignore_layout && io->ci_verify_layout) {
		/* check layout version */
		ll_layout_refresh(inode, &gen);
		io->ci_need_restart = vio->vui_layout_gen != gen;
		if (io->ci_need_restart) {
			CDEBUG(D_VFSTRACE,
			       DFID" layout changed from %d to %d.\n",
			       PFID(lu_object_fid(&obj->co_lu)),
			       vio->vui_layout_gen, gen);
		}
		GOTO(out, 0);
	}
out:
	EXIT;
}

static void vvp_io_fault_fini(const struct lu_env *env,
			      const struct cl_io_slice *ios)
{
	struct cl_io   *io   = ios->cis_io;
	struct cl_page *page = io->u.ci_fault.ft_page;

	CLOBINVRNT(env, io->ci_obj, vvp_object_invariant(io->ci_obj));

	if (page != NULL) {
		cl_page_put(env, page);
		io->u.ci_fault.ft_page = NULL;
	}
	vvp_io_fini(env, ios);
}

static enum cl_lock_mode vvp_mode_from_vma(struct vm_area_struct *vma)
{
	/* we only want to hold PW locks if the mmap() can generate
	 * writes back to the file and that only happens in shared
	 * writable vmas
	 */
	if ((vma->vm_flags & VM_SHARED) && (vma->vm_flags & VM_WRITE))
		return CLM_WRITE;
	return CLM_READ;
}

/* iov_iter_iovec() does not handle ITER_UBUF */
static struct iovec vvp_iter_iovec(const struct iov_iter *i)
{
	if (iter_is_ubuf(i))
		return (struct iovec) {
			.iov_base = (void __user *)iter_ubuf(i) + i->iov_offset,
			.iov_len = iov_iter_count(i),
		};
	return iov_iter_iovec(i);
}

static int vvp_mmap_locks(const struct lu_env *env,
			  struct vvp_io *vio, struct cl_io *io)
{
	struct vvp_thread_info *vti = vvp_env_info(env);
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct cl_lock_descr *descr = &vti->vti_descr;
	union ldlm_policy_data policy;
	struct iovec iov;
	struct iov_iter i;
	unsigned long addr;
	ssize_t bytes;
	int result = 0;

	ENTRY;

	LASSERT(io->ci_type == CIT_READ || io->ci_type == CIT_WRITE ||
		io->ci_type == CIT_EC_RD);

	/* nfs or loop back device write */
	if (vio->vui_iter == NULL)
		RETURN(0);

	/* No MM (e.g. NFS)? No vmas too. */
	if (mm == NULL)
		RETURN(0);

	if (!user_backed_iter(vio->vui_iter) &&
	    !iov_iter_is_kvec(vio->vui_iter))
		RETURN(0);

	for (i = *vio->vui_iter;
	     iov_iter_count(&i);
	     iov_iter_advance(&i, iov.iov_len)) {
		iov = vvp_iter_iovec(&i);
		addr = (unsigned long)iov.iov_base;
		bytes = iov.iov_len;

		if (bytes == 0)
			continue;

		bytes += addr & ~PAGE_MASK;
		addr &= PAGE_MASK;

		mmap_read_lock(mm);
		while ((vma = our_vma(mm, addr, bytes)) != NULL) {
			struct file *file = pcc_vma_file(vma);
			struct dentry *de = file_dentry(file);
			struct inode *inode = de->d_inode;
			struct cl_object *obj = ll_i2info(inode)->lli_clob;
			int flags = CEF_MUST;

			/*
			 * Only lock a mapping of the file of this IO: a lock on
			 * another object makes cl_io_lock() fail (LU-18915).
			 */
			if (!cl_object_same(io->ci_obj, obj))
				goto next;

			/* the buffer may start before the mapping */
			if (addr < vma->vm_start) {
				bytes -= vma->vm_start - addr;
				addr = vma->vm_start;
			}

			if (ll_file_nolock(file)) {
				/* For no lock case is not allowed for mmap */
				result = -EINVAL;
				break;
			}

			/* For EC recovery reads, tolerate stripes that are
			 * already in LSS_READ_ERR state on the EC object
			 * being reconstructed. CEF_HEED_ERROR tells the LOV
			 * layer to retry the OST of a stripe in LSS_READ_ERR
			 * state, or for a read-mode lock to use a client-only
			 * placeholder if the OST is inactive or the NDELAY
			 * enqueue fails.
			 * Only apply this tolerance to locks on the EC
			 * object (io->ci_obj), not to unrelated mmap buffer
			 * files.
			 */
			if (io->ci_type == CIT_EC_RD &&
			    cl_object_same(io->ci_obj, obj))
				flags |= CEF_HEED_ERROR;

			/*
			 * XXX: Required lock mode can be weakened: CIT_WRITE
			 * io only ever reads user level buffer, and CIT_READ
			 * only writes on it.
			 */
			policy_from_vma(&policy, vma, addr,
					min_t(size_t, bytes,
					      vma->vm_end - addr));
			descr->cld_mode = vvp_mode_from_vma(vma);
			descr->cld_obj = obj;
			descr->cld_start = policy.l_extent.start >> PAGE_SHIFT;
			descr->cld_end = policy.l_extent.end >> PAGE_SHIFT;
			descr->cld_enq_flags = flags;
			result = cl_io_lock_alloc_add(env, io, descr);

			CDEBUG(D_VFSTRACE, "lock: %d: [%lu, %lu]\n",
			       descr->cld_mode, descr->cld_start,
			       descr->cld_end);

			if (result < 0)
				break;
			/*
			 * The DIO is done under this lock now, so it must not
			 * drop the lock before its BRWs are done.
			 */
			if (iocb_ki_flags_check(vio->vui_iocb, IOCB_DIRECT))
				io->ci_dio_lock = 1;
next:
			if (vma->vm_end - addr >= bytes)
				break;

			bytes -= vma->vm_end - addr;
			addr = vma->vm_end;
		}
		mmap_read_unlock(mm);
		if (result < 0)
			break;
	}
	/* +1 from cl_io_lock_alloc_add() means the lock was already added */
	RETURN(result < 0 ? result : 0);
}

static void vvp_io_advance(const struct lu_env *env,
			   const struct cl_io_slice *ios, size_t bytes)
{
	struct cl_object *obj = ios->cis_io->ci_obj;
	struct vvp_io *vio = cl2vvp_io(env, ios);

	CLOBINVRNT(env, obj, vvp_object_invariant(obj));

	/*
	 * Since 3.16(26978b8b4) vfs revert iov iter to
	 * original position even io succeed, so instead
	 * of relying on VFS, we move iov iter by ourselves.
	 */
	iov_iter_advance(vio->vui_iter, bytes);
	CDEBUG(D_VFSTRACE, "advancing %ld bytes\n", bytes);
	vio->vui_tot_bytes -= bytes;
	iov_iter_reexpand(vio->vui_iter, vio->vui_tot_bytes);
}

static void vvp_io_update_iov(const struct lu_env *env,
			      struct vvp_io *vio, struct cl_io *io)
{
	size_t size = io->u.ci_rw.crw_bytes;

	if (!vio->vui_iter)
		return;

	iov_iter_truncate(vio->vui_iter, size);
}

static int vvp_io_rw_lock(const struct lu_env *env, struct cl_io *io,
			  enum cl_lock_mode mode, loff_t start, loff_t end)
{
	struct vvp_io *vio = vvp_env_io(env);
	int result;
	int ast_flags = 0;

	ENTRY;
	LASSERT(io->ci_type == CIT_READ || io->ci_type == CIT_WRITE);
	vvp_io_update_iov(env, vio, io);

	if (io->u.ci_rw.crw_nonblock)
		ast_flags |= CEF_NONBLOCK;
	if (io->ci_lock_no_expand)
		ast_flags |= CEF_LOCK_NO_EXPAND;
	if (vio->vui_fd) {
		/* Group lock held means no lockless any more */
		if (vio->vui_fd->lfd_file_flags & LL_FILE_GROUP_LOCKED)
			io->ci_dio_lock = 1;

		if (ll_file_nolock(vio->vui_fd->fd_file) ||
		    (iocb_ki_flags_check(vio->vui_iocb, IOCB_DIRECT) &&
		     !io->ci_dio_lock))
			ast_flags |= CEF_NEVER;
	}

	result = vvp_mmap_locks(env, vio, io);
	if (result == 0)
		result = vvp_io_one_lock(env, io, ast_flags, mode, start, end);

	RETURN(result);
}

static int vvp_io_read_lock(const struct lu_env *env,
			    const struct cl_io_slice *ios)
{
	struct cl_io *io = ios->cis_io;
	struct cl_io_rw_common *rd = &io->u.ci_rd.rd;
	int result;

	ENTRY;
	result = vvp_io_rw_lock(env, io, CLM_READ, rd->crw_pos,
				rd->crw_pos + rd->crw_bytes - 1);
	RETURN(result);
}

static int vvp_io_fault_lock(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct cl_io *io   = ios->cis_io;
	struct vvp_io *vio = cl2vvp_io(env, ios);
	struct folio *folio = vio->u.fault.ft_folio;
	pgoff_t start = io->u.ci_fault.ft_index;
	pgoff_t end = start;

	if (io->u.ci_fault.ft_mkwrite && folio) {
		start = folio->index;
		end = start + folio_nr_pages(folio) - 1;
	} else if (vio->u.fault.ft_vma->vm_flags & VM_HUGEPAGE) {
		pgoff_t nr;

		/* the fault may read any folio that can hold ft_index */
		nr = 1UL << mapping_max_folio_order(
			vvp_object_inode(io->ci_obj)->i_mapping);
		start = round_down(start, nr);
		end = start + nr - 1;
	}
	return vvp_io_one_lock_index(env, io, 0,
				     vvp_mode_from_vma(vio->u.fault.ft_vma),
				     start, end);
}

static int vvp_io_write_lock(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct cl_io *io = ios->cis_io;
	loff_t start;
	loff_t end;

	if (io->u.ci_wr.wr_append) {
		LASSERT(io->u.ci_wr.wr_append_lockpos >=
			io->u.ci_wr.wr.crw_pos + io->u.ci_wr.wr.crw_bytes);

		start = 0;
		end   = io->u.ci_wr.wr_append_lockpos;
	} else {
		start = io->u.ci_wr.wr.crw_pos;
		end   = start + io->u.ci_wr.wr.crw_bytes - 1;
	}

	RETURN(vvp_io_rw_lock(env, io, CLM_WRITE, start, end));
}

static int vvp_io_setattr_iter_init(const struct lu_env *env,
				    const struct cl_io_slice *ios)
{
	struct cl_io *io = ios->cis_io;
	struct cl_object *obj = io->ci_obj;
	struct cl_attr *attr = vvp_env_new_attr(env);
	struct cl_setattr_io *sa = &io->u.ci_setattr;

	/* per field: ll_merge_attr() merges mtime and atime separately */
	cl_object_attr_lock(obj);
	if (cl_object_attr_get(env, obj, attr) == 0) {
		sa->sa_cur_mtime = max_t(time64_t, sa->sa_cur_mtime,
					 attr->cat_mtime);
		sa->sa_cur_atime = max_t(time64_t, sa->sa_cur_atime,
					 attr->cat_atime);
	}
	cl_object_attr_unlock(obj);

	return 0;
}

/*
 * Implementation of cl_io_operations::cio_lock() method for CIT_SETATTR io.
 *
 * Handles "lockless io" mode when extent locking is done by server.
 */
static int vvp_io_setattr_lock(const struct lu_env *env,
			       const struct cl_io_slice *ios)
{
	struct cl_io  *io  = ios->cis_io;
	__u64 lock_start = 0;
	__u64 lock_end = OBD_OBJECT_EOF;
	__u32 enqflags = 0;

	if (cl_io_is_trunc(io)) {
		struct inode *inode = vvp_object_inode(io->ci_obj);

		/* set enqueue flags to CEF_MUST in case of encrypted file,
		 * to prevent lockless truncate
		 */
		if (S_ISREG(inode->i_mode) && IS_ENCRYPTED(inode))
			enqflags = CEF_MUST;
		else if (io->u.ci_setattr.sa_attr.lvb_size == 0)
			enqflags = CEF_DISCARD_DATA;
	} else if (cl_io_is_fallocate(io)) {
		lock_start = io->u.ci_setattr.sa_falloc_offset;
		lock_end = io->u.ci_setattr.sa_falloc_end - 1;
	} else {
		/* Extent lock only when setting mtime/atime into the past. */
		if (!(io->u.ci_setattr.sa_avalid & TIMES_SET_FLAGS) ||
		    !cl_io_setattr_time_backward(io))
			return 0;
	}

	return vvp_io_one_lock(env, io, enqflags, CLM_WRITE,
			       lock_start, lock_end);
}

static int vvp_do_vmtruncate(struct inode *inode, size_t size)
{
	int result;

	/* Only ll_inode_size_lock is taken at this level.  */
	ll_inode_size_lock(inode);
	result = inode_newsize_ok(inode, size);
	if (result < 0) {
		ll_inode_size_unlock(inode);
		return result;
	}
	i_size_write(inode, size);

	truncate_pagecache(inode, size);
	ll_inode_size_unlock(inode);
	return result;
}

static int vvp_io_setattr_time(const struct lu_env *env,
			       const struct cl_io_slice *ios)
{
	struct cl_io *io    = ios->cis_io;
	struct cl_object *obj   = io->ci_obj;
	struct cl_attr *attr  = vvp_env_new_attr(env);
	int result;
	enum cl_attr_valid valid = CAT_CTIME;

	cl_object_attr_lock(obj);
	attr->cat_ctime = io->u.ci_setattr.sa_attr.lvb_ctime;
	if (io->u.ci_setattr.sa_avalid & ATTR_ATIME_SET) {
		attr->cat_atime = io->u.ci_setattr.sa_attr.lvb_atime;
		valid |= CAT_ATIME;
	}
	if (io->u.ci_setattr.sa_avalid & ATTR_MTIME_SET) {
		attr->cat_mtime = io->u.ci_setattr.sa_attr.lvb_mtime;
		valid |= CAT_MTIME;
	}
	result = cl_object_attr_update(env, obj, attr, valid);
	cl_object_attr_unlock(obj);

	return result;
}

static int vvp_io_setattr_start(const struct lu_env *env,
				const struct cl_io_slice *ios)
{
	struct cl_io *io = ios->cis_io;
	struct inode *inode = vvp_object_inode(io->ci_obj);
	struct ll_inode_info *lli = ll_i2info(inode);
	int mode = io->u.ci_setattr.sa_falloc_mode;

	if (cl_io_is_trunc(io)) {
		trunc_sem_down_write(&lli->lli_trunc_sem);
		mutex_lock(&lli->lli_setattr_mutex);
		inode_dio_wait(inode);
	} else if (cl_io_is_fallocate(io)) {
		loff_t size;

		trunc_sem_down_write(&lli->lli_trunc_sem);
		mutex_lock(&lli->lli_setattr_mutex);
		inode_dio_wait(inode);

		ll_merge_attr(env, inode);
		size = i_size_read(inode);
		if (io->u.ci_setattr.sa_falloc_end > size &&
		    !(mode & FALLOC_FL_KEEP_SIZE)) {
			size = io->u.ci_setattr.sa_falloc_end;
			io->u.ci_setattr.sa_avalid |= ATTR_SIZE;
		}
		io->u.ci_setattr.sa_attr.lvb_size = size;
	} else {
		mutex_lock(&lli->lli_setattr_mutex);
	}

	if (io->u.ci_setattr.sa_avalid & TIMES_SET_FLAGS)
		return vvp_io_setattr_time(env, ios);

	return 0;
}

static void vvp_io_setattr_end(const struct lu_env *env,
			       const struct cl_io_slice *ios)
{
	struct cl_io *io = ios->cis_io;
	struct inode *inode = vvp_object_inode(io->ci_obj);
	struct ll_inode_info *lli = ll_i2info(inode);
	loff_t size = io->u.ci_setattr.sa_attr.lvb_size;

	if (cl_io_is_trunc(io)) {
		/* Truncate in memory pages - they must be clean pages
		 * because osc has already notified to destroy osc_extents.
		 */
		vvp_do_vmtruncate(inode, size);
		mutex_unlock(&lli->lli_setattr_mutex);
		trunc_sem_up_write(&lli->lli_trunc_sem);

		/* Update size and blocks for LSOM */
		if (!io->ci_ignore_layout)
			ll_merge_attr(env, inode);
	} else if (cl_io_is_fallocate(io)) {
		int mode = io->u.ci_setattr.sa_falloc_mode;

		if (!(mode & FALLOC_FL_KEEP_SIZE) &&
		    size > i_size_read(inode)) {
			ll_inode_size_lock(inode);
			i_size_write(inode, size);
			ll_inode_size_unlock(inode);
		}
		inode_set_ctime_current(inode);
		mutex_unlock(&lli->lli_setattr_mutex);
		trunc_sem_up_write(&lli->lli_trunc_sem);
	} else {
		mutex_unlock(&lli->lli_setattr_mutex);
	}
}

static void vvp_io_setattr_fini(const struct lu_env *env,
				const struct cl_io_slice *ios)
{
	bool restore_needed = ios->cis_io->ci_restore_needed;
	struct inode *inode = vvp_object_inode(ios->cis_obj);

	vvp_io_fini(env, ios);

	if (restore_needed && !ios->cis_io->ci_restore_needed) {
		/* restore finished, set data modified flag for HSM */
		set_bit(LLIF_DATA_MODIFIED, &ll_i2info(inode)->lli_flags);
	}
}

/**
 * vvp_io_read_trunc_sem() - take lli_trunc_sem for a read
 * @vio: VVP IO of the read
 * @lli: inode of the read
 *
 * A read into a discard iterator only fills the page cache, as the EC
 * rebuild of a faulting page does in ll_fault_ec_read().  That may be in
 * the user copy of a read() or write() of this thread on another file,
 * which holds lli_trunc_sem of that file, so like the fault itself it
 * must not wait for lli_trunc_sem behind a queued truncate (LU-12460).
 */
static void vvp_io_read_trunc_sem(struct vvp_io *vio,
				  struct ll_inode_info *lli)
{
	/* async readahead has no iterator */
	if (vio->vui_iter && iov_iter_is_discard(vio->vui_iter))
		trunc_sem_down_read_nowait(&lli->lli_trunc_sem);
	else
		trunc_sem_down_read(&lli->lli_trunc_sem);
}

static int vvp_io_read_start(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct vvp_io *vio = cl2vvp_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct cl_object *obj = io->ci_obj;
	struct inode *inode = vvp_object_inode(obj);
	struct ll_inode_info *lli = ll_i2info(inode);
	struct file *file = vio->vui_fd->fd_file;
	loff_t pos = io->u.ci_rd.rd.crw_pos;
	size_t crw_bytes = io->u.ci_rd.rd.crw_bytes;
	size_t tot_bytes = vio->vui_tot_bytes;
	struct ll_cl_context *lcc;
	unsigned int seq;
	int exceed = 0;
	int result;
	int total_bytes_read = 0;
	struct iov_iter iter;
	pgoff_t page_offset;

	ENTRY;
	CLOBINVRNT(env, obj, vvp_object_invariant(obj));

	CDEBUG(D_VFSTRACE, DNAME": read [%llu, %llu)\n",
	       encode_fn_file(file), pos, pos + crw_bytes);

	vvp_io_read_trunc_sem(vio, lli);

	if (io->ci_async_readahead) {
		file_accessed(file);
		RETURN(0);
	}

	if (!can_populate_pages(env, io, inode))
		RETURN(0);

	if (!iocb_ki_flags_check(vio->vui_iocb, IOCB_DIRECT)) {
		result = cl_io_lru_reserve(env, io, pos, crw_bytes);
		if (result)
			RETURN(result);
	}

	/* Unless this is reading a sparse file, otherwise the lock has already
	 * been acquired so vvp_prep_size() is an empty op.
	 */
	result = vvp_prep_size(env, obj, io, pos, crw_bytes, &exceed);
	if (result != 0)
		RETURN(result);
	else if (exceed != 0)
		GOTO(out, result);

	LU_OBJECT_HEADER(D_INODE, env, &obj->co_lu,
			 "Read ino %llu, %zu bytes, offset %lld, size %llu\n",
			 (u64)inode->i_ino, crw_bytes, pos, i_size_read(inode));

	/* initialize read-ahead window once per syscall */
	if (!vio->vui_ra_valid) {
		vio->vui_ra_valid = true;
		vio->vui_ra_start_idx = pos >> PAGE_SHIFT;
		vio->vui_ra_pages = 0;
		page_offset = pos & ~PAGE_MASK;
		if (page_offset) {
			vio->vui_ra_pages++;
			if (tot_bytes > PAGE_SIZE - page_offset)
				tot_bytes -= (PAGE_SIZE - page_offset);
			else
				tot_bytes = 0;
		}
		vio->vui_ra_pages += (tot_bytes + PAGE_SIZE - 1) >> PAGE_SHIFT;

		CDEBUG(D_READA, "tot %zu, ra_start %lu, ra_count %lu\n",
		       vio->vui_tot_bytes, vio->vui_ra_start_idx,
		       vio->vui_ra_pages);
	}

	/* BUG: 5972 */
	file_accessed(file);
	LASSERT(vio->vui_iocb->ki_pos == pos);
	iter = *vio->vui_iter;

	/* ll_direct_IO() stops at ci_parity_eof, and generic_file_read_iter()
	 * would read the rest up to i_size through the page cache
	 */
	if (io->ci_parity_io) {
		if (pos >= io->ci_parity_eof)
			GOTO(out, result = 0);
		iov_iter_truncate(&iter, io->ci_parity_eof - pos);
	}

	lcc = ll_cl_find(inode);

	/* Before 5.12, generic_file_buffered_read() calls ->readpage() for
	 * an uncached page before it checks i_size, so a read crossing EOF
	 * sends an RPC for the page past it.  Stop the read at i_size, which
	 * vvp_prep_size() refreshed if the read goes past KMS.
	 */
	if (!iocb_ki_flags_check(vio->vui_iocb, IOCB_DIRECT) &&
	    !io->ci_parity_io) {
		loff_t size = i_size_read(inode);

		if (pos < size && pos + iov_iter_count(&iter) > size)
			iov_iter_truncate(&iter, size - pos);
	}

	lcc->lcc_start_index = pos >> PAGE_SHIFT;
	lcc->lcc_end_index = DIV_ROUND_UP(pos + iter.count, PAGE_SIZE);
	CDEBUG(D_VFSTRACE, "count:%ld iocb pos:%lld\n", iter.count, pos);

	/* this seqlock lets us notice if a page has been deleted on this inode
	 * during the fault process, allowing us to catch an erroneous short
	 * read or EIO. See LU-16160
	 */
	do {
		seq = read_seqbegin(&ll_i2info(inode)->lli_page_inv_lock);
		result = generic_file_read_iter(vio->vui_iocb, &iter);
		if (result >= 0) {
			io->ci_bytes += result;
			total_bytes_read += result;
		}
	/* got a short read or -EIO and we raced with page invalidation retry */
	} while (read_seqretry(&ll_i2info(inode)->lli_page_inv_lock, seq) &&
		 ((result >= 0 && iov_iter_count(&iter) > 0)
		  || result == -EIO));

out:
	if (result >= 0) {
		if (total_bytes_read < crw_bytes)
			io->ci_continue = 0;
		result = 0;
	} else if (result == -EIOCBQUEUED) {
		io->ci_bytes += vio->u.readwrite.vui_read;
		vio->vui_iocb->ki_pos = pos + vio->u.readwrite.vui_read;
	}

	return result;
}

static int vvp_io_commit_sync(const struct lu_env *env, struct cl_io *io,
			      struct cl_page_list *plist, int from, int to)
{
	struct cl_2queue *queue = &io->ci_queue;
	struct cl_page *cl_page;
	unsigned int bytes = 0;
	int rc = 0;

	ENTRY;

	if (plist->pl_entries == 0)
		RETURN(0);

	if (from > 0 || to != PAGE_SIZE)
		cl_page_list_clip(env, plist, from, to);
	cl_2queue_init(queue);
	cl_page_list_splice(plist, &queue->c2_qin);
	rc = cl_io_submit_sync(env, io, CRT_WRITE, queue, 0);

	/* plist is not sorted any more */
	cl_page_list_splice(&queue->c2_qin, plist);
	cl_page_list_splice(&queue->c2_qout, plist);
	cl_2queue_fini(env, queue);

	if (rc == 0) {
		/* calculate bytes (to - from) */
		bytes = plist->pl_brw_pgs << PAGE_SHIFT;
		if (from & ~PAGE_MASK)
			bytes -= from & ~PAGE_MASK;
		if (to & ~PAGE_MASK)
			bytes -= PAGE_SIZE - (to & ~PAGE_MASK);

		while (plist->pl_entries > 0) {
			cl_page = cl_page_list_first(plist);
			cl_page_list_del(env, plist, cl_page, true);

			cl_page_clip(env, cl_page, 0, cl_page_size(cl_page));
			folio_mark_uptodate(cl_page->cp_folio);
			cl_page_disown(env, io, cl_page);

			/* held in ll_cl_init() */
			cl_page_put(env, cl_page);
		}
	}

	RETURN(bytes > 0 ? bytes : rc);
}

/* Taken from kernel set_page_dirty, __set_page_dirty_nobuffers
 * Last change to this area: b93b016313b3ba8003c3b8bb71f569af91f19fc7
 *
 * Current with Linus tip of tree (7/13/2019):
 * v5.2-rc4-224-ge01e060fe0
 *
 * Backwards compat for 3.x, 5.x kernels relating to memcg handling
 * & rename of radix tree to xarray.
 */
static void vvp_set_batch_dirty(struct cl_page_batch *clbatch)
{
	struct cl_page *cl_page = cl_page_batch_at(clbatch, 0);
	struct folio *folio = cl_page->cp_folio;
	int count = cl_page_batch_count(clbatch);
	struct address_space *mapping = folio->mapping;
#ifdef HAVE_ACCOUNT_PAGE_DIRTIED
	unsigned long irq_flags;
	unsigned long skip_pages = 0;
	int dirtied = 0;
#endif
	int i;

	ENTRY;

	LASSERTF(mapping,
		 "mapping must be set. folio %px, cl_page %px\n",
		 folio, cl_page);

	/*
	 * kernels without HAVE_KALLSYMS_LOOKUP_NAME also don't have
	 * account_dirty_page exported, and if we can't access that symbol,
	 * we can't do page dirtying in batch (taking the xarray lock only once)
	 * so we just fall back to a looped call to __set_page_dirty_nobuffers
	 */
#ifndef HAVE_ACCOUNT_PAGE_DIRTIED
	for (i = 0; i < count; i++) {
		cl_page = cl_page_batch_at(clbatch, i);
#if defined(HAVE_FOLIO_BATCH) && defined(HAVE_FILEMAP_GET_FOLIOS)
		filemap_dirty_folio(mapping, cl_page->cp_folio);
#else
		__set_page_dirty_nobuffers(fpgptr(cl_page->cp_folio));
#endif
	}
	EXIT;
#else
	BUILD_BUG_ON(FOLIO_BATCH_SIZE > BITS_PER_LONG);

	/* account_page_dirtied is available directly or via kallsyms */
	for (i = 0; i < count; i++) {
		cl_page = cl_page_batch_at(clbatch, i);
		folio = cl_page->cp_folio;
		folio_clear_reclaim(folio);
		folio_memcg_lock(folio);
		if (folio_test_set_dirty(folio)) {
			/* page is already dirty .. no extra work needed
			 * set a flag for the i'th page to be skipped
			 */
			folio_memcg_unlock(folio);
			skip_pages |= (1ul << i);
			LASSERTF(i <= BITS_PER_LONG,
				 "Limit exceeded i: %d/%d\n", i,
				 BITS_PER_LONG);
		}
	}

	xa_lock_irqsave(&mapping->i_pages, irq_flags);

	/* Notes on differences with __set_page_dirty_nobuffers:
	 * 1. We don't need to call page_mapping because we know this is a page
	 * cache page.
	 * 2. We have the pages locked, so there is no need for the careful
	 * mapping/mapping2 dance.
	 * 3. No mapping is impossible. (Race w/truncate mentioned in
	 * dirty_nobuffers should be impossible because we hold the page lock.)
	 * 4. All mappings are the same because i/o is only to one file.
	 */
	for (i = 0; i < count; i++) {
		cl_page = cl_page_batch_at(clbatch, i);
		folio = cl_page->cp_folio;
		/* if the i'th page was unlocked above, skip it here */
		if ((skip_pages >> i) & 1)
			continue;

		LASSERTF(folio->mapping == mapping,
			 "all folios must have the same mapping.  folio %px, mapping %px, first mapping %px\n",
			 folio, folio->mapping, mapping);
		WARN_ON_ONCE(!folio_test_private(folio) &&
			     !folio_test_uptodate(folio));
		account_page_dirtied(folio, mapping);
		__xa_set_mark(&mapping->i_pages, folio->index,
			      PAGECACHE_TAG_DIRTY);
		dirtied++;
		folio_memcg_unlock(folio);
	}
	xa_unlock_irqrestore(&mapping->i_pages, irq_flags);

	CDEBUG(D_VFSTRACE, "mapping %p, count %d, dirtied %d\n", mapping,
	       count, dirtied);

	if (mapping->host && dirtied) {
		/* !PageAnon && !swapper_space */
		__mark_inode_dirty(mapping->host, I_DIRTY_PAGES);
	}
#endif
	EXIT;
}

static void write_commit_callback(const struct lu_env *env, struct cl_io *io,
				  struct cl_page_batch *fbatch)
{
	struct cl_page *cl_page;
	int count = 0;
	int i = 0;

	ENTRY;

	count = cl_page_batch_count(fbatch);
	LASSERT(count > 0);

	for (i = 0; i < count; i++)
		folio_mark_uptodate(cl_page_batch_at(fbatch, i)->cp_folio);

	vvp_set_batch_dirty(fbatch);

	for (i = 0; i < count; i++) {
		cl_page = cl_page_batch_at(fbatch, i);
		cl_page_disown(env, io, cl_page);
		cl_page_put(env, cl_page);
	}

	EXIT;
}

static inline size_t cl_page_end(struct cl_page *cl_page)
{
	return cl_page->cp_folio->index + (cl_page->cp_off >> PAGE_SHIFT) +
	       cl_page_npgs_used(cl_page);
}

/* make sure the page list is contiguous */
static bool page_list_sanity_check(struct cl_object *obj,
				   struct cl_page_list *plist)
{
	struct cl_page *cl_prev = NULL;
	struct cl_page *cl_page;

	cl_page_list_for_each(cl_page, plist) {
		pgoff_t index = cl_page->cp_folio->index +
			       (cl_page->cp_off >> PAGE_SHIFT);

		if (cl_prev && index != cl_page_end(cl_prev))
			return false;
		cl_prev = cl_page;
	}
	return true;
}

/* Return how many bytes have queued or written */
int vvp_io_write_commit(const struct lu_env *env, struct cl_io *io,
			enum cl_io_priority prio)
{
	struct cl_object *obj = io->ci_obj;
	struct inode *inode = vvp_object_inode(obj);
	struct vvp_io *vio = vvp_env_io(env);
	struct cl_page_list *queue = &vio->u.readwrite.vui_queue;
	struct cl_page *cl_page;
	int rc = 0;
	int bytes = 0;
	unsigned int npages = queue->pl_brw_pgs;

	ENTRY;

	if (npages == 0)
		RETURN(0);

	CDEBUG(D_VFSTRACE, "commit async pages: %d, from %d, to %d prio %d\n",
		npages, vio->u.readwrite.vui_from, vio->u.readwrite.vui_to,
		prio);

	LASSERT(page_list_sanity_check(obj, queue));

	/* submit IO with async write */
	rc = cl_io_commit_async(env, io, queue,
				vio->u.readwrite.vui_from,
				vio->u.readwrite.vui_to,
				write_commit_callback, prio);
	npages -= queue->pl_brw_pgs; /* already committed pages */
	if (npages > 0) {
		int trim = vio->u.readwrite.vui_from & ~PAGE_MASK;
		int clip = PAGE_SIZE - (vio->u.readwrite.vui_to & ~PAGE_MASK);

		/* calculate how many bytes were written */
		bytes = npages << PAGE_SHIFT;
		/* first cl_page */
		bytes -= trim;
		/* last cl_page */
		if (queue->pl_brw_pgs == 0) {
			if (clip < PAGE_SIZE)
				bytes -= clip;
		}
		LASSERTF(bytes > 0, "bytes = %d, pages = %d\n", bytes, npages);

		vio->u.readwrite.vui_written += bytes;

		CDEBUG(D_VFSTRACE, "Committed %d pages %d bytes, tot: %ld\n",
			npages, bytes, vio->u.readwrite.vui_written);

		/* the first cl_page must have been written. */
		vio->u.readwrite.vui_from = 0;
	}
	LASSERT(page_list_sanity_check(obj, queue));
	LASSERT(ergo(rc == 0, queue->pl_entries == 0));

	/* out of quota, or a folio does not fit one RPC or the write lock:
	 * try sync write
	 */
	if (((rc == -EDQUOT || rc == -ERANGE) && !cl_io_is_mkwrite(io)) ||
	    prio > IO_PRIO_NORMAL) {
		struct ll_inode_info *lli = ll_i2info(inode);
		bool nofit = rc == -ERANGE;

		rc = vvp_io_commit_sync(env, io, queue,
					vio->u.readwrite.vui_from,
					vio->u.readwrite.vui_to);
		if (rc > 0) {
			vio->u.readwrite.vui_written += rc;
			rc = 0;
		}
		/* keep earlier writeback errors if a folio did not fit */
		if (!nofit) {
			if (lli->lli_clob != NULL)
				lov_read_and_clear_async_rc(lli->lli_clob);
			lli->lli_async_rc = 0;
		}
	}

	/* Now the pages in queue were failed to commit, discard them
	 * unless they were dirtied before.
	 */
	while (queue->pl_entries > 0) {
		cl_page = cl_page_list_first(queue);
		cl_page_list_del(env, queue, cl_page, true);

		if (!folio_test_dirty(cl_page->cp_folio))
			cl_page_discard(env, io, cl_page);

		cl_page_disown(env, io, cl_page);

		/* held in ll_cl_init() */
		cl_page_put(env, cl_page);
	}
	cl_page_list_fini(env, queue);

	RETURN(rc);
}

static int vvp_io_write_start(const struct lu_env *env,
			      const struct cl_io_slice *ios)
{
	struct vvp_io *vio = cl2vvp_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct cl_object *obj = io->ci_obj;
	struct inode *inode = vvp_object_inode(obj);
	struct ll_inode_info *lli = ll_i2info(inode);
	struct file *file = vio->vui_fd->fd_file;
	ssize_t result = 0;
	loff_t pos = io->u.ci_wr.wr.crw_pos;
	size_t crw_bytes = io->u.ci_wr.wr.crw_bytes;
	bool lock_inode = !IS_NOSEC(inode);
	size_t ci_bytes = io->ci_bytes;
	struct iov_iter iter;
	size_t written = 0;

	ENTRY;
	trunc_sem_down_read(&lli->lli_trunc_sem);

	if (!can_populate_pages(env, io, inode))
		RETURN(0);

	if (cl_io_is_append(io)) {
		/*
		 * PARALLEL IO This has to be changed for parallel IO doing
		 * out-of-order writes.
		 */
		ll_merge_attr(env, inode);
		io->u.ci_wr.wr.crw_pos = i_size_read(inode);

		if (io->u.ci_wr.wr_append_lockpos <
		    io->u.ci_wr.wr.crw_pos + io->u.ci_wr.wr.crw_bytes) {
			CDEBUG(D_VFSTRACE, "size changed during append old size %llu, new size %llu, bytes %lu\n",
			       pos, io->u.ci_wr.wr.crw_pos, io->ci_bytes);
			if (io->ci_bytes == 0)
				io->ci_need_restart = 1;
			RETURN(0);
		}

		pos = vio->vui_iocb->ki_pos = io->u.ci_wr.wr.crw_pos;
	} else {
		LASSERTF(vio->vui_iocb->ki_pos == pos,
			 "ki_pos %lld [%lld, %lld)\n",
			 vio->vui_iocb->ki_pos,
			 pos, pos + crw_bytes);
	}

	CDEBUG(D_VFSTRACE, DNAME": write [%llu, %llu) append %d append lockpos %llu\n",
	       encode_fn_file(file), pos, pos + crw_bytes,
	       cl_io_is_append(io), io->u.ci_wr.wr_append_lockpos);

	/* The maximum Lustre file size is variable, based on the OST maximum
	 * object size and number of stripes.  This needs another check in
	 * addition to the VFS checks earlier.
	 */
	if (pos + crw_bytes > ll_file_maxbytes(inode)) {
		CDEBUG(D_INODE,
		       "%s: file %s ("DFID") offset %llu > maxbytes %llu\n",
		       ll_i2sbi(inode)->ll_fsname,
		       file_dentry(file)->d_name.name,
		       PFID(ll_inode2fid(inode)), pos + crw_bytes,
		       ll_file_maxbytes(inode));
		RETURN(-EFBIG);
	}

	/* Tests to verify we take the i_mutex correctly */
	if (CFS_FAIL_CHECK(OBD_FAIL_LLITE_IMUTEX_SEC) && !lock_inode)
		RETURN(-EINVAL);

	if (CFS_FAIL_CHECK(OBD_FAIL_LLITE_IMUTEX_NOSEC) && lock_inode)
		RETURN(-EINVAL);

	if (!iocb_ki_flags_check(vio->vui_iocb, IOCB_DIRECT)) {
		result = cl_io_lru_reserve(env, io, pos, crw_bytes);
		if (result)
			RETURN(result);
	}

	if (vio->vui_iter == NULL) {
		/* from a temp io in ll_cl_init(). */
		result = 0;
	} else {
		/*
		 * When using the locked AIO function (generic_file_aio_write())
		 * testing has shown the inode mutex to be a limiting factor
		 * with multi-threaded single shared file performance. To get
		 * around this, we now use the lockless version. To maintain
		 * consistency, proper locking to protect against writes,
		 * trucates, etc. is handled in the higher layers of lustre.
		 */
		lock_inode = !IS_NOSEC(inode);
		iter = *vio->vui_iter;

		if (unlikely(lock_inode))
			inode_lock(inode);
		result = __generic_file_write_iter(vio->vui_iocb, &iter);
		if (unlikely(lock_inode))
			inode_unlock(inode);

		written = result;
		if (result > 0)
			result = generic_write_sync(vio->vui_iocb, result);
	}

	if (result > 0) {
		result = vvp_io_write_commit(env, io, IO_PRIO_NORMAL);
		/* Simulate short commit */
		if (CFS_FAULT_CHECK(OBD_FAIL_LLITE_SHORT_COMMIT)) {
			vio->u.readwrite.vui_written >>= 1;
			if (vio->u.readwrite.vui_written > 0)
				io->ci_need_restart = 1;
		}
		if (vio->u.readwrite.vui_written > 0) {
			result = vio->u.readwrite.vui_written;
			CDEBUG(D_VFSTRACE, DNAME": write bytes %zd, result: %zd\n",
			       encode_fn_file(file), io->ci_bytes, result);
			io->ci_bytes += result;
		} else {
			io->ci_continue = 0;
		}
	}
	if (vio->vui_iocb->ki_pos != (pos + io->ci_bytes - ci_bytes)) {
		CDEBUG(D_VFSTRACE,
		       DNAME": write position mismatch: ki_pos %lld vs. pos %lld, written %zd, commit %ld: rc = %zd\n",
		       encode_fn_file(file), vio->vui_iocb->ki_pos,
		       pos + io->ci_bytes - ci_bytes, written,
		       io->ci_bytes - ci_bytes, result);
		/*
		 * Rewind ki_pos and vui_iter to where it has
		 * successfully committed.
		 */
		vio->vui_iocb->ki_pos = pos + io->ci_bytes - ci_bytes;
	}
	if (result > 0 || result == -EIOCBQUEUED) {
		set_bit(LLIF_DATA_MODIFIED, &ll_i2info(inode)->lli_flags);

		if (result != -EIOCBQUEUED && result < crw_bytes)
			io->ci_continue = 0;
		if (result > 0)
			result = 0;
		/* move forward */
		if (result == -EIOCBQUEUED) {
			io->ci_bytes += vio->u.readwrite.vui_written;
			vio->vui_iocb->ki_pos = pos +
					vio->u.readwrite.vui_written;
		}
	}

	RETURN(result);
}

static void vvp_io_rw_end(const struct lu_env *env,
			  const struct cl_io_slice *ios)
{
	struct inode		*inode = vvp_object_inode(ios->cis_obj);
	struct ll_inode_info	*lli = ll_i2info(inode);

	trunc_sem_up_read(&lli->lli_trunc_sem);
}

static void vvp_io_write_end(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct inode *inode = vvp_object_inode(ios->cis_obj);
	struct cl_io *io = ios->cis_io;

	vvp_io_rw_end(env, ios);

	/* Update size and blocks for LSOM (best effort), the write only
	 * locked the stripes it covers, so i_size is not shrunk while some
	 * stripe size is unknown
	 */
	if (!io->ci_ignore_layout && cl_io_is_sync_write(io))
		ll_merge_attr_try(env, inode);
}

static int vvp_update_inode_size(struct inode *inode, loff_t *mdt_size)
{
	struct ll_sb_info *sbi = ll_i2sbi(inode);
	struct ptlrpc_request *req = NULL;
	struct md_op_data *op_data;
	struct mdt_body *body;
	int lmm_size = OBD_MAX_DEFAULT_EA_SIZE;
	int rc = 0;

	ENTRY;
	op_data = ll_prep_md_op_data(NULL, inode, NULL, NULL, 0, lmm_size,
				     LUSTRE_OPC_ANY, NULL);
	if (IS_ERR(op_data))
		RETURN(PTR_ERR(op_data));

	op_data->op_valid = OBD_MD_FLGETATTR | OBD_MD_FLEASIZE;
	rc = md_getattr(sbi->ll_md_exp, op_data, &req);
	ll_finish_md_op_data(op_data);
	if (rc)
		RETURN(rc);

	body = req_capsule_server_get(&req->rq_pill, &RMF_MDT_BODY);
	if (body && (body->mbo_valid & OBD_MD_FLSIZE))
		*mdt_size = body->mbo_size;
	if (body && (body->mbo_valid & OBD_MD_FLSIZE) &&
	    body->mbo_size > i_size_read(inode)) {
		ll_inode_size_lock(inode);
		i_size_write(inode, body->mbo_size);
		ll_inode_size_unlock(inode);
		CDEBUG(D_INODE, "update file size to %llu\n", body->mbo_size);
	}
	ptlrpc_req_put(req);

	RETURN(rc);
}

#ifdef HAVE_LIST_CMP_FUNC_T
static int vvp_ec_page_cmp(void *priv, const struct list_head *a,
			   const struct list_head *b)
#else /* !HAVE_LIST_CMP_FUNC_T */
static int vvp_ec_page_cmp(void *priv, struct list_head *a,
			   struct list_head *b)
#endif /* HAVE_LIST_CMP_FUNC_T */
{
	const struct cl_page *pa = list_entry(a, struct cl_page, cp_batch);
	const struct cl_page *pb = list_entry(b, struct cl_page, cp_batch);

	return pa->cp_page_index < pb->cp_page_index ? -1 :
	       pa->cp_page_index > pb->cp_page_index;
}

/**
 * vvp_io_ec_rd_dio_end() - copy an O_DIRECT EC read to the user buffer
 * @env: execution environment
 * @ios: VVP slice of the CIT_EC_RD IO
 *
 * lov_io_ec_rd_start() read and rebuilt the data of this read cycle in
 * transient pages on ec_page_list.  Copy them to the user buffer in file
 * order, as far as they are contiguous, then free them.  The page cache is
 * not used, so O_CIPHERTEXT data is returned as stored, up to the end of the
 * last encryption unit as for a normal O_DIRECT read.
 */
static void vvp_io_ec_rd_dio_end(const struct lu_env *env,
				 const struct cl_io_slice *ios)
{
	struct vvp_io *vio = cl2vvp_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct inode *inode = vvp_object_inode(io->ci_obj);
	struct cl_page_list *plist = &io->u.ci_ec.ec_page_list;
	loff_t pos = io->u.ci_ec.ec_outer.crw_pos;
	loff_t size = io->u.ci_ec.ec_inode_size;
	struct cl_page *cl_page, *temp;
	struct iov_iter iter;
	loff_t end;
	int rc = 0;

	if (io->u.ci_ec.ec_recovery_failed)
		goto out;

	file_accessed(vio->vui_fd->fd_file);
	if (io->u.ci_ec.ec_ciphertext)
		size = round_up(size, LUSTRE_ENCRYPTION_UNIT_SIZE);
	/* ec_inner was advanced to the end of this read cycle */
	end = min3(pos + (loff_t)io->u.ci_ec.ec_outer.crw_bytes,
		   io->u.ci_ec.ec_inner.crw_pos, size);
	if (end <= pos)
		goto out;

	if (end > i_size_read(inode) &&
	    io->u.ci_ec.ec_inode_size > i_size_read(inode)) {
		ll_inode_size_lock(inode);
		if (io->u.ci_ec.ec_inode_size > i_size_read(inode))
			i_size_write(inode, io->u.ci_ec.ec_inode_size);
		ll_inode_size_unlock(inode);
	}

	list_sort(NULL, &plist->pl_pages, vvp_ec_page_cmp);
	iter = *vio->vui_iter;
	cl_page_list_for_each(cl_page, plist) {
		loff_t pg_start = (loff_t)cl_page->cp_page_index << PAGE_SHIFT;
		size_t bytes;
		size_t copied;

		if (pg_start + PAGE_SIZE <= pos)
			continue;
		if (pos >= end)
			break;
		/* every byte of the read must have been read or rebuilt */
		if (pg_start > pos)
			GOTO(out, rc = -EIO);

		bytes = min_t(loff_t, end, pg_start + PAGE_SIZE) - pos;
		copied = copy_page_to_iter(cl_page_folio_page(cl_page),
					   pos - pg_start, bytes, &iter);
		io->ci_bytes += copied;
		pos += copied;
		if (copied < bytes)
			GOTO(out, rc = -EFAULT);
	}
	if (pos < end)
		rc = -EIO;
out:
	if (rc) {
		/* return the data copied so far, as a short read */
		if (pos == io->u.ci_ec.ec_outer.crw_pos)
			io->ci_result = rc;
		io->ci_continue = 0;
	}
	cl_page_list_for_each_safe(cl_page, temp, plist) {
		struct folio *folio = cl_page->cp_folio;

		cl_page_list_del(env, plist, cl_page, true);
		folio_unlock(folio);
		folio_put(folio);
	}
}

static int vvp_io_ec_rd_start(const struct lu_env *env,
			      const struct cl_io_slice *ios)
{
	struct vvp_io *vio = cl2vvp_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct cl_object *obj = io->ci_obj;
	struct inode *inode = vvp_object_inode(obj);
	struct ll_cl_context *lcc = &ll_env_info(env)->lti_io_ctx;
	struct ll_inode_info	*lli = ll_i2info(inode);
	loff_t end;
	int rc = 0;

	ENTRY;
	cl_page_list_init(&io->u.ci_ec.ec_page_list);
	io->u.ci_ec.ec_recovery_failed = false;

	vvp_io_read_trunc_sem(vio, lli);
	/* Cap lcc_end_index at i_size to prevent readahead from fetching
	 * pages beyond EOF.  ec_inner is expanded to full raid-group
	 * boundaries by lov_io_set_range(), which can far exceed the file
	 * data.  Pages beyond i_size on deactivated stripes have no DLM lock.
	 */
	end = io->u.ci_ec.ec_inner.crw_pos +
	      io->u.ci_ec.ec_inner.crw_bytes;
	end = min_t(loff_t, end, io->u.ci_ec.ec_inode_size);
	lcc->lcc_start_index = io->u.ci_ec.ec_inner.crw_pos >> PAGE_SHIFT;
	lcc->lcc_end_index = DIV_ROUND_UP(end, PAGE_SIZE);

	RETURN(rc);
}

/* end of the user's read, or of the file as this EC read found it */
static loff_t vvp_io_ec_rd_end_pos(const struct cl_io *io)
{
	return min_t(loff_t, io->u.ci_ec.ec_outer.crw_pos +
			     io->u.ci_ec.ec_outer.crw_bytes,
		     io->u.ci_ec.ec_inode_size);
}

/**
 * vvp_io_ec_rd_short() - restart an EC read that i_size cut short
 * @io: the CIT_EC_RD IO, after its copy-out
 * @vio: VVP slice of @io
 * @inode: the file
 *
 * While the stripe at end of file is unavailable, the file's KMS is short,
 * and vvp_prep_size() of any concurrent read writes it to i_size.  If that
 * happened before or during the copy-out, the read stopped before the size
 * this IO got from the MDT.  Restart for the rest rather than return a short
 * read, which the caller would take for end of file.
 */
static void vvp_io_ec_rd_short(struct cl_io *io, struct vvp_io *vio,
			       struct inode *inode)
{
	loff_t end = vvp_io_ec_rd_end_pos(io);

	if (vio->vui_iocb->ki_pos >= end || i_size_read(inode) >= end)
		return;

	CDEBUG(D_VFSTRACE,
	       DFID": i_size %lld cut EC read short at %lld of %lld, restart\n",
	       PFID(ll_inode2fid(inode)), i_size_read(inode),
	       vio->vui_iocb->ki_pos, end);
	io->ci_need_restart = 1;
	io->ci_switch_ec_io = 1;
	io->ci_continue = 0;
}

static void vvp_io_ec_rd_end(const struct lu_env *env,
			    const struct cl_io_slice *ios)
{
	struct vvp_io *vio = cl2vvp_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct cl_object *obj = io->ci_obj;
	struct inode *inode = vvp_object_inode(obj);
	struct ll_inode_info *lli = ll_i2info(inode);
	struct cl_page *cl_page, *temp;
	struct iov_iter iter;
	ssize_t result;

	ENTRY;
	if (io->u.ci_ec.ec_dio) {
		vvp_io_ec_rd_dio_end(env, ios);
		trunc_sem_up_read(&lli->lli_trunc_sem);
		RETURN_EXIT;
	}

	/* Recovery failed (too many dead stripes): skip the cache read so
	 * we don't serve zero-filled or stale pages.  The pages stay owned
	 * for the teardown below, and the error from cio_start propagates
	 * out through cl_io_loop.
	 */
	if (io->u.ci_ec.ec_recovery_failed)
		goto out;

	/* disown the recovered pages, i.e. unlock vmpage, for
	 * generic_file_read_iter() would wait for the page locks.  When
	 * ec_page_list is empty, no recovery was needed but we must still
	 * call generic_file_read_iter() below to deliver data from the
	 * page cache to userspace.
	 */
	cl_page_list_for_each(cl_page, &io->u.ci_ec.ec_page_list)
		cl_page_disown(env, io, cl_page);

	/* raise i_size to cover the read; vvp_io_ec_rd_short() checks that
	 * no concurrent read cut it back to the KMS before the copy
	 */
	if (vvp_io_ec_rd_end_pos(io) > i_size_read(inode)) {
		ll_inode_size_lock(inode);
		if (io->u.ci_ec.ec_inode_size > i_size_read(inode))
			i_size_write(inode, io->u.ci_ec.ec_inode_size);
		ll_inode_size_unlock(inode);
	}
	CFS_FAIL_TIMEOUT(OBD_FAIL_LLITE_EC_RD_COPY_PAUSE, cfs_fail_val);

	/* If ki_pos is at or beyond EOF, skip the page cache read.
	 * In some kernels generic_file_read_iter() still tries to read
	 * pages at EOF rather than returning 0.  For CIT_EC_RD this
	 * triggers ll_readpage() which returns -EIO for pages beyond
	 * lcc_end_index (no DLM lock coverage), and that -EIO is
	 * propagated to userspace instead of the expected 0 (EOF).
	 */
	if (vio->vui_iocb->ki_pos >= i_size_read(inode)) {
		vvp_io_ec_rd_short(io, vio, inode);
		goto out;
	}

	iter = *vio->vui_iter;
	result = generic_file_read_iter(vio->vui_iocb, &iter);
	/* outer io read result */
	if (result >= 0) {
		CDEBUG(D_VFSTRACE, "ec read result %zd\n", result);
		io->ci_bytes += result;
		vvp_io_ec_rd_short(io, vio, inode);
	} else if (result == -EAGAIN && io->ci_ndelay && !io->ci_iocb_nowait) {
		/* an NDELAY read RPC failed, retry it as cl_io_loop() does */
		if (io->ci_tried_all_mirrors) {
			io->ci_result = -EIO;
		} else {
			io->ci_result = 0;
			io->ci_need_restart = 1;
		}
		io->ci_continue = 0;
	} else {
		/* Record the read error so cl_io_loop() reports it back
		 * through io->ci_result, and stop iterating rather than
		 * silently swallowing the error.
		 */
		io->ci_result = result;
		io->ci_continue = 0;
	}
out:
	/* Unlink each reconstructed page and clear cp_ec_recovery under the
	 * folio lock, so the next reader to lock the page sees a consistent
	 * state.  Unless the recovery succeeded and every stripe holds a
	 * granted or EC placeholder lock, delete the cl_page and remove the
	 * folio from the page cache, as cl_page_discard() does.  A cl_page
	 * kept on the folio would still point at the stripe of the mirror
	 * this EC read used, and a later read of the folio from another
	 * mirror would submit it to the wrong sub-IO.  A folio left in the
	 * mapping without a cl_page is invisible to osc_page_gang_lookup()
	 * and to the client LRU until kernel reclaim or the next layout
	 * change drops it.  A lock cancel may already have
	 * discarded a page that was not owned during the copy to userspace.
	 */
	cl_page_list_for_each_safe(cl_page, temp,
				   &io->u.ci_ec.ec_page_list) {
		struct folio *folio = cl_page->cp_folio;
		bool owned = io->u.ci_ec.ec_recovery_failed;

		if (!owned)
			folio_lock(folio);
		cl_page_list_del(env, &io->u.ci_ec.ec_page_list, cl_page,
				 false);
		if ((io->u.ci_ec.ec_unprotected_recovery || owned) &&
		    cl_page->cp_state != CPS_FREEING) {
			cl_page_delete(env, cl_page);
			generic_error_remove_folio(folio->mapping, folio);
		}
		cl_page->cp_ec_recovery = 0;
		/* pairs with wait_var_event() in vvp_io_ec_rd_iter_fini() */
		smp_mb();
		wake_up_var(cl_page);
		/* No transfer filled this page, so none will make it
		 * reclaimable.  Left busy, rebuilt pages fill the client's
		 * page cache until a read waits for space forever.  A page
		 * already deleted has given back its LRU slot.
		 */
		if (cl_page->cp_state != CPS_FREEING)
			cl_page_lru_add(env, cl_page);
		if (owned)
			cl_page_disown(env, io, cl_page);
		else
			folio_unlock(folio);
		cl_page_put(env, cl_page);
	}

	trunc_sem_up_read(&lli->lli_trunc_sem);

	EXIT;
}

static int vvp_io_kernel_fault(struct vvp_fault_io *cfio)
{
	struct vm_fault *vmf = cfio->ft_vmf;

	cfio->ft_flags = ll_filemap_fault(cfio->ft_vma, vmf);
	cfio->ft_flags_valid = 1;

	if (vmf->page) {
		cfio->ft_folio = page_folio(vmf->page);
		/* on success, ensure faulting page is locked */
		LL_CDEBUG_FOLIO(D_PAGE, cfio->ft_folio,
				"got addr %p type NOPAGE\n",
				(void *)vmf->address);
		if (unlikely(!(cfio->ft_flags & VM_FAULT_LOCKED))) {
			folio_lock(cfio->ft_folio);
			cfio->ft_flags |= VM_FAULT_LOCKED;
		}

		return 0;
	}

	if (cfio->ft_flags & VM_FAULT_SIGBUS) {
		CDEBUG(D_PAGE, "got addr %p - SIGBUS\n", (void *)vmf->address);
		return -EFAULT;
	}

	if (cfio->ft_flags & VM_FAULT_OOM) {
		CDEBUG(D_PAGE, "got addr %p - OOM\n", (void *)vmf->address);
		return -ENOMEM;
	}

	if (cfio->ft_flags & VM_FAULT_RETRY)
		return -EAGAIN;

	CERROR("unknown error in page fault %d\n", cfio->ft_flags);

	return -EINVAL;
}

static void mkwrite_commit_callback(const struct lu_env *env, struct cl_io *io,
				    struct cl_page_batch *fbatch)
{
	vvp_set_batch_dirty(fbatch);
}

static int vvp_io_fault_start(const struct lu_env *env,
			      const struct cl_io_slice *ios)
{
	struct vvp_io *vio = cl2vvp_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct cl_object *obj = io->ci_obj;
	struct inode *inode = vvp_object_inode(obj);
	struct ll_inode_info *lli = ll_i2info(inode);
	struct cl_fault_io *fio = &io->u.ci_fault;
	struct vvp_fault_io *cfio = &vio->u.fault;
	loff_t offset;
	int result = 0;
	struct folio *folio = NULL;
	struct cl_page *cl_page;
	loff_t size; /* mmap() is restricted to the inode size */
	loff_t ft_pos;
	int ft_bytes;
	pgoff_t last_index;

	ENTRY;

	trunc_sem_down_read_nowait(&lli->lli_trunc_sem);

	/* offset of the last byte on the page */
	offset = ((fio->ft_index + 1) << PAGE_SHIFT) - 1;
	LASSERT((offset >> PAGE_SHIFT) == fio->ft_index);
	result = vvp_prep_size(env, obj, io, 0, offset + 1, NULL);
	if (result != 0)
		RETURN(result);

	CFS_FAIL_TIMEOUT(OBD_FAIL_LLITE_FAULT_PAUSE, cfs_fail_val);

	/* must return locked page */
	if (fio->ft_mkwrite) {
		LASSERT(cfio->ft_folio != NULL);
		folio = cfio->ft_folio;
		folio_lock(folio);
		/**
		 * page was turncated and lock was cancelled, return ENODATA
		 * so that VM_FAULT_NOPAGE will be returned to handle_mm_fault()
		 * XXX: cannot return VM_FAULT_RETRY to vfs since we cannot
		 * release mmap_lock and VM_FAULT_RETRY implies that the
		 * mmap_lock is released.
		 */
		if (!folio_test_uptodate(folio))
			GOTO(out, result = -ENODATA);
	} else {
		result = vvp_io_kernel_fault(cfio);
		if (result != 0)
			RETURN(result);
	}

	folio = cfio->ft_folio;
	LASSERT(folio_test_locked(folio));

	if (CFS_FAIL_CHECK(OBD_FAIL_LLITE_FAULT_TRUNC_RACE))
		generic_error_remove_folio(folio->mapping, folio);

	size = i_size_read(inode);
	/* Though we have already held a cl_lock upon this page, but
	 * it still can be truncated locally.
	 */
	if (unlikely((folio->mapping != inode->i_mapping) ||
		     (folio_pos(folio) > size))) {
		CDEBUG(D_PAGE, "llite: fault and truncate race happened!\n");

		/* return +1 to stop cl_io_loop() and ll_fault() will catch
		 * and retry.
		 */
		GOTO(out, result = + 1);
	}

	last_index = (size - 1) >> PAGE_SHIFT;
	if (fio->ft_mkwrite) {
		/*
		 * Capture the size while holding the lli_trunc_sem from above
		 * we want to make sure that we complete the mkwrite action
		 * while holding this lock. We need to make sure that we are
		 * not past the end of the file.
		 */
		if (last_index < fio->ft_index) {
			CDEBUG(D_PAGE,
				"llite: mkwrite and truncate race happened: %p: 0x%lx 0x%lx\n",
				folio->mapping, fio->ft_index, last_index);
			/*
			 * We need to return if we are
			 * passed the end of the file. This will propagate
			 * up the call stack to ll_page_mkwrite where
			 * we will return VM_FAULT_NOPAGE. Any non-negative
			 * value returned here will be silently
			 * converted to 0. If the vmpage->mapping is null
			 * the error code would be converted back to ENODATA
			 * in ll_page_mkwrite0. Thus we return -ENODATA
			 * to handle both cases
			 */
			GOTO(out, result = -ENODATA);
		}
	}

	cl_page = cl_page_find(env, obj, folio->index, folio, 0,
			       CPT_CACHEABLE);
	if (IS_ERR(cl_page))
		GOTO(out, result = PTR_ERR(cl_page));

	ft_pos = folio->index << PAGE_SHIFT;
	ft_bytes = folio_size(folio);
	if ((folio->index + folio_nr_pages(folio)) > last_index)
		ft_bytes = size - ft_pos;

	/* if page will be written, then add this page into cache earlier. */
	if (fio->ft_mkwrite) {
		folio_wait_writeback(folio);
		if (!folio_test_dirty(folio)) {
			struct cl_page_list *plist = &vio->u.fault.ft_queue;

			/* vvp_page_assume() calls wait_on_page_writeback(). */
			cl_page_assume(env, io, cl_page);
			cl_page->cp_off = 0;
			cl_page->cp_len = ft_bytes;

			cl_page_list_init(plist);
			cl_page_list_add(plist, cl_page, true);

			/* Do not set Dirty bit here so that in case IO is
			 * started before the page is really made dirty, we
			 * still have chance to detect it.
			 */
			result = cl_io_commit_async(env, io, plist, 0, ft_bytes,
						    mkwrite_commit_callback,
						    IO_PRIO_NORMAL);
			/* Have overquota flag, trying sync write to check
			 * whether indeed out of quota
			 */
			if (result == -EDQUOT) {
				cl_page_get(cl_page);
				result = vvp_io_commit_sync(env, io,
							    plist, 0, ft_bytes);
				if (result >= 0) {
					io->ci_noquota = 1;
					cl_page_own(env, io, cl_page);
					cl_page_list_add(plist, cl_page, true);
					result = cl_io_commit_async(env, io,
								    plist, 0,
								    ft_bytes,
								    mkwrite_commit_callback,
								    IO_PRIO_NORMAL);
					io->ci_noquota = 0;
				} else {
					cl_page_put(env, cl_page);
				}
			}

			/* hold the active extent for a truncate to race */
			CFS_FAIL_TIMEOUT(OBD_FAIL_LLITE_MKWRITE_PAUSE,
					 cfs_fail_val);
			LASSERT(cl_page_is_owned(cl_page, io));
			cl_page_list_fini(env, plist);

			folio = NULL;
			if (result < 0) {
				cl_page_discard(env, io, cl_page);
				cl_page_disown(env, io, cl_page);

				cl_page_put(env, cl_page);

				/* we're in big trouble, what can we do now? */
				if (result == -EDQUOT)
					result = -ENOSPC;
				/* the folio no longer fits one RPC, refault */
				else if (result == -ERANGE)
					result = -ENODATA;
				GOTO(out, result);
			} else {
				CDEBUG(D_DENTRY,
				       "inode %p need_sync_to_oss "DFID"\n",
				       inode, PFID(&ll_i2info(inode)->lli_fid));
				ll_i2info(inode)->lli_need_sync_to_oss = true;
				cl_page_disown(env, io, cl_page);
			}
		}
	}

	/*
	 * The ft_index is only used in the case of  mkwrite action. We need to
	 * check our assertions are correct, since we should have caught this
	 * above
	 */
	LASSERT(!fio->ft_mkwrite || fio->ft_index <= last_index);
	/* bytes from the faulting page, as KMS is set from ft_index */
	fio->ft_bytes = ft_pos + ft_bytes - (fio->ft_index << PAGE_SHIFT);
	fio->ft_page = cl_page;
	EXIT;

out:
	/* return unlocked vmpage to avoid deadlocking */
	if (folio != NULL)
		folio_unlock(folio);

	cfio->ft_flags &= ~VM_FAULT_LOCKED;

	return result;
}

static void vvp_io_fault_end(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct inode		*inode = vvp_object_inode(ios->cis_obj);
	struct ll_inode_info	*lli   = ll_i2info(inode);

	CLOBINVRNT(env, ios->cis_io->ci_obj,
		   vvp_object_invariant(ios->cis_io->ci_obj));
	trunc_sem_up_read(&lli->lli_trunc_sem);
}

static int vvp_io_fsync_start(const struct lu_env *env,
			      const struct cl_io_slice *ios)
{
	/* mark TOWRITE bit to each dirty page in radix tree to verify pages
	 * have been written, but this is difficult because of race.
	 */
	return 0;
}

static void vvp_io_fsync_end(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct inode *inode = vvp_object_inode(ios->cis_obj);
	struct cl_io *io = ios->cis_io;

	/* Update blocks for LSOM (best effort) */
	if (!io->ci_ignore_layout)
		ll_merge_blocks_try(env, inode);
}

static int vvp_io_read_ahead_prep(const struct lu_env *env,
				  const struct cl_io_slice *ios,
				  pgoff_t start, struct cl_read_ahead *ra)
{
	int result = 0;

	ENTRY;

	if (ios->cis_io->ci_type == CIT_READ ||
	    ios->cis_io->ci_type == CIT_FAULT) {
		struct vvp_io *vio = cl2vvp_io(env, ios);

		if (unlikely(vio->vui_fd->lfd_file_flags &
			     LL_FILE_GROUP_LOCKED)) {
			ra->cra_end_idx = CL_PAGE_EOF;
			result = 1; /* no need to call down */
		}
	}

	RETURN(result);
}

static int vvp_io_lseek_lock(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct cl_io *io = ios->cis_io;
	__u64 lock_start = io->u.ci_lseek.ls_start;
	__u64 lock_end = OBD_OBJECT_EOF;
	__u32 enqflags = CEF_MUST; /* always take client lock */

	return vvp_io_one_lock(env, io, enqflags, CLM_READ,
			       lock_start, lock_end);
}

/* EOF for an lseek: the parity EOF, the strict SOM size from the MDS if an
 * EC stripe could not be locked, see ll_lseek(), or i_size
 */
static loff_t vvp_io_lseek_eof(struct cl_io *io, struct inode *inode)
{
	if (io->ci_parity_io)
		return io->ci_parity_eof;
	if (io->u.ci_lseek.ls_som_eof) {
		loff_t size = READ_ONCE(ll_i2info(inode)->lli_som_size);

		/* as ll_merge_attr() rounds i_size up without the key */
		if (IS_ENCRYPTED(inode) && !ll_has_encryption_key(inode))
			size = round_up(size, LUSTRE_ENCRYPTION_UNIT_SIZE);
		return size;
	}
	return i_size_read(inode);
}

static int vvp_io_lseek_start(const struct lu_env *env,
			      const struct cl_io_slice *ios)
{
	struct cl_io *io = ios->cis_io;
	struct inode *inode = vvp_object_inode(io->ci_obj);
	struct cl_lseek_io *lsio = &io->u.ci_lseek;
	loff_t eof;

	inode_lock(inode);
	inode_dio_wait(inode);

	/*
	 * Merge attrs under DLM locks. Data lseek uses i_size (refreshed
	 * from stripe LVBs). Designated parity lseek uses ci_parity_eof
	 * from lov_io_mirror_init() after glimpse of data size.  A stripe
	 * that could not be locked has no LVB, so then use the strict SOM
	 * size from the MDS, which a read within KMS can shrink i_size below.
	 */
	if (!io->ci_ec_unavail) {
		ll_merge_attr(env, inode);
	} else if (READ_ONCE(ll_i2info(inode)->lli_attr_valid) &
		   OBD_MD_FLSIZE) {
		/* pairs with smp_wmb() in ll_update_inode() */
		smp_rmb();
		lsio->ls_som_eof = true;
	}
	/* the same EOF for vvp_io_lseek_end() */
	eof = vvp_io_lseek_eof(io, inode);
	lsio->ls_eof = eof;
	if (lsio->ls_start >= eof) {
		lsio->ls_result = -ENXIO;
		return -ENXIO;
	}
	return 0;
}

static void vvp_io_lseek_end(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct cl_io *io = ios->cis_io;
	struct inode *inode = vvp_object_inode(io->ci_obj);
	loff_t eof;

	eof = io->u.ci_lseek.ls_eof;
	/* An unavailable EC stripe reports data up to its end, and no hole
	 * there, so SEEK_DATA may find data at or past EOF, and SEEK_HOLE
	 * nothing before it.  ls_start < EOF, so there is a hole at EOF.
	 */
	if (io->u.ci_lseek.ls_whence == SEEK_HOLE) {
		if (io->u.ci_lseek.ls_result > eof ||
		    io->u.ci_lseek.ls_result == -ENXIO)
			io->u.ci_lseek.ls_result = eof;
	} else if (io->u.ci_lseek.ls_result >= eof) {
		io->u.ci_lseek.ls_result = -ENXIO;
	}

	inode_unlock(inode);
}

static int vvp_io_ec_rd_iter_init(const struct lu_env *env,
				  const struct cl_io_slice *ios)
{
	struct cl_io *io = ios->cis_io;
	struct cl_object *obj = io->ci_obj;
	struct inode *inode = vvp_object_inode(obj);
	loff_t size = 0;
	int rc = 0;

	ENTRY;
	io->u.ci_ec.ec_wait_page = NULL;
	io->u.ci_ec.ec_unprotected_recovery = false;
	/* i_size_read() might not return the real file size when the
	 * OST holding the last block of data is down. So we'd refresh
	 * the file size here if the expanded read range overlaps EOF, and
	 * lov_ec_read_stripe_pages() will skip read beyond EOF
	 * (ec_inode_size), just assign zero filled buffer.
	 */
	if (io->u.ci_ec.ec_inner.crw_pos + io->u.ci_ec.ec_inner.crw_bytes >=
	    i_size_read(inode)) {
		rc = vvp_update_inode_size(inode, &size);
		if (rc < 0)
			RETURN(rc);
	}
	/* Use the MDT's size if it is larger than i_size: while the stripe
	 * at end of file is unavailable its KMS is unknown, so the file's
	 * KMS is short, and vvp_prep_size() of any concurrent read may
	 * write it to i_size meanwhile.  This read would then stop at that
	 * KMS and return no data (LU-12669).
	 */
	CFS_FAIL_TIMEOUT(OBD_FAIL_LLITE_EC_RD_SIZE_PAUSE, cfs_fail_val);
	size = max_t(loff_t, size, i_size_read(inode));
	if (io->u.ci_ec.ec_inode_size < size)
		io->u.ci_ec.ec_inode_size = size;

	if (io->u.ci_ec.ec_ciphertext &&
	    !ll_dio_ciphertext_aligned(io->u.ci_ec.ec_outer.crw_pos,
				       io->u.ci_ec.ec_outer.crw_bytes,
				       io->u.ci_ec.ec_inode_size, false))
		RETURN(-EINVAL);

	RETURN(rc);
}

/**
 * vvp_io_ec_rd_iter_fini() - wait for another reader's EC page recovery
 * @env: execution environment
 * @ios: VVP slice of the CIT_EC_RD IO
 *
 * Another reader was recovering a page this IO needs, and the IO is about to
 * restart.  Wait for the recovery to finish now that no page or DLM locks
 * are held.  If the wait is killed, do not restart the IO.
 *
 * The EC rebuild of a faulting page, a read into a discard iterator, does
 * not wait for a page that is Uptodate already: its reader is copying it
 * out, and that copy may fault on a page the read() of this thread is
 * recovering.  The fault is retried and takes its page from the page
 * cache, or waits for the OST.
 *
 * Context: may sleep (killable)
 */
static void vvp_io_ec_rd_iter_fini(const struct lu_env *env,
				   const struct cl_io_slice *ios)
{
	struct vvp_io *vio = cl2vvp_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct cl_page *page = io->u.ci_ec.ec_wait_page;

	if (!page)
		return;

	io->u.ci_ec.ec_wait_page = NULL;
	if (iov_iter_is_discard(vio->vui_iter) &&
	    folio_test_uptodate(page->cp_folio))
		io->ci_need_restart = 0;
	else if (wait_var_event_killable(page, !page->cp_ec_recovery))
		io->ci_need_restart = 0;
	cl_page_put(env, page);
}

static int vvp_io_ec_rd_lock(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct cl_io *io = ios->cis_io;
	struct vvp_io *vio = cl2vvp_io(env, ios);

	ENTRY;
	vvp_io_update_iov(env, vio, io);
	/* Protect the user buffer from concurrent truncation of the file
	 * backing its VMAs, just as vvp_io_rw_lock() does for CIT_READ.
	 * The file-extent lock on the EC object is handled by lov_io_lock()
	 * with CEF_MUST | CEF_HEED_ERROR, so only the mmap-buffer locks are
	 * needed here.
	 */
	RETURN(vvp_mmap_locks(env, vio, io));
}

static const struct cl_io_operations vvp_io_ops = {
	.op = {
		[CIT_READ] = {
			.cio_fini	= vvp_io_fini,
			.cio_iter_init	= vvp_io_read_iter_init,
			.cio_lock	= vvp_io_read_lock,
			.cio_start	= vvp_io_read_start,
			.cio_end	= vvp_io_rw_end,
			.cio_advance	= vvp_io_advance,
		},
		[CIT_WRITE] = {
			.cio_fini      = vvp_io_fini,
			.cio_iter_init = vvp_io_write_iter_init,
			.cio_iter_fini = vvp_io_write_iter_fini,
			.cio_lock      = vvp_io_write_lock,
			.cio_start     = vvp_io_write_start,
			.cio_end       = vvp_io_write_end,
			.cio_advance   = vvp_io_advance,
		},
		[CIT_EC_RD] = {
			.cio_fini	= vvp_io_fini,
			.cio_iter_init	= vvp_io_ec_rd_iter_init,
			.cio_iter_fini	= vvp_io_ec_rd_iter_fini,
			.cio_lock	= vvp_io_ec_rd_lock,
			.cio_start	= vvp_io_ec_rd_start,
			.cio_end	= vvp_io_ec_rd_end,
			.cio_advance	= vvp_io_advance,
		},
		[CIT_SETATTR] = {
			.cio_fini       = vvp_io_setattr_fini,
			.cio_iter_init  = vvp_io_setattr_iter_init,
			.cio_lock       = vvp_io_setattr_lock,
			.cio_start      = vvp_io_setattr_start,
			.cio_end        = vvp_io_setattr_end
		},
		[CIT_FAULT] = {
			.cio_fini      = vvp_io_fault_fini,
			.cio_iter_init = vvp_io_fault_iter_init,
			.cio_lock      = vvp_io_fault_lock,
			.cio_start     = vvp_io_fault_start,
			.cio_end       = vvp_io_fault_end,
		},
		[CIT_FSYNC] = {
			.cio_start	= vvp_io_fsync_start,
			.cio_fini	= vvp_io_fini,
			.cio_end	= vvp_io_fsync_end,
		},
		[CIT_GLIMPSE] = {
			.cio_fini	= vvp_io_fini
		},
		[CIT_MISC] = {
			.cio_fini	= vvp_io_fini
		},
		[CIT_LADVISE] = {
			.cio_fini	= vvp_io_fini
		},
		[CIT_DATA_VERSION] = {
			.cio_fini	= vvp_io_fini
		},
		[CIT_LSEEK] = {
			.cio_fini      = vvp_io_fini,
			.cio_lock      = vvp_io_lseek_lock,
			.cio_start     = vvp_io_lseek_start,
			.cio_end       = vvp_io_lseek_end,
		},
	},
	.cio_read_ahead_prep	= vvp_io_read_ahead_prep,
};

int vvp_io_init(const struct lu_env *env, struct cl_object *obj,
		struct cl_io *io)
{
	struct vvp_io      *vio   = vvp_env_io(env);
	struct inode       *inode = vvp_object_inode(obj);
	int                 result;

	CLOBINVRNT(env, obj, vvp_object_invariant(obj));
	ENTRY;

	CDEBUG(D_VFSTRACE, DFID" ignore/verify layout %d/%d, layout version %d restore needed %d\n",
	       PFID(lu_object_fid(&obj->co_lu)),
	       io->ci_ignore_layout, io->ci_verify_layout,
	       vio->vui_layout_gen, io->ci_restore_needed);

	CL_IO_SLICE_CLEAN(vio, vui_cl);
	cl_io_slice_add(io, &vio->vui_cl, obj, &vvp_io_ops);
	vio->vui_ra_valid = false;
	result = 0;
	if (io->ci_type == CIT_READ || io->ci_type == CIT_WRITE ||
	    io->ci_type == CIT_EC_RD) {
		size_t bytes;
		struct ll_inode_info *lli = ll_i2info(inode);
		struct job_info ji;

		bytes = io->u.ci_rw.crw_bytes;
		io->ci_folio_order = ll_large_folios_allowed(inode) ?
			mapping_max_folio_order(inode->i_mapping) : 0;
		/* "If nbyte is 0, read() will return 0 and have no other
		 *  results."  -- Single Unix Spec
		 */
		if (bytes == 0)
			result = 1;
		else
			vio->vui_tot_bytes = bytes;

		/* this might sleep */
		lustre_get_jobid(ji.ji_jobid, sizeof(ji.ji_jobid));
		ji.ji_uid = from_kuid(&init_user_ns, current_uid());
		ji.ji_gid = from_kgid(&init_user_ns, current_gid());

		/* for read/write, we store the process jobid/gid/uid in the
		 * inode, and it'll be fetched by osc when building RPC.
		 *
		 * it's not accurate if the file is shared by different
		 * jobs/user/group.
		 */
		write_seqlock(&lli->lli_jobinfo_seqlock);
		memcpy(&lli->lli_jobinfo, &ji, sizeof(ji));
		write_sequnlock(&lli->lli_jobinfo_seqlock);
	} else if (io->ci_type == CIT_SETATTR) {
		if (!cl_io_is_trunc(io))
			io->ci_lockreq = CILR_MANDATORY;
	}

	/* Enqueue layout lock and get layout version. We need to do this
	 * even for operations requiring to open file, such as read and write,
	 * because it might not grant layout lock in IT_OPEN.
	 *
	 * However, fsync operations should NOT acquire layout locks because:
	 * 1. fsync only flushes already-mapped pages to disk
	 * 2. The mapping from file offsets to OST objects already occurred
	 *    during the original write operations that populated the page cache
	 * 3. Layout changes should only affect NEW writes, not existing cache
	 * 4. Acquiring layout locks during fsync can cause deadlocks when
	 *    fsync is called from within write operations (EX-12989)
	 */
	if (result == 0 && !io->ci_ignore_layout && io->ci_type != CIT_FSYNC) {
		result = ll_layout_refresh(inode, &vio->vui_layout_gen);
		if (result == -ENOENT)
			/* If the inode on MDS has been removed, but the objects
			 * on OSTs haven't been destroyed (async unlink), layout
			 * fetch will return -ENOENT, we'd ingore this error
			 * and continue with dirty flush. LU-3230.
			 */
			result = 0;
		if (result < 0)
			CERROR("%s: refresh file layout " DFID " error %d.\n",
			       ll_i2sbi(inode)->ll_fsname,
			       PFID(lu_object_fid(&obj->co_lu)), result);
	}

	io->ci_result = result < 0 ? result : 0;
	RETURN(result);
}

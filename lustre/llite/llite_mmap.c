// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (c) 2004, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2011, 2016, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 */

#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/kernel.h>
#include <linux/rwsem.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>

#define DEBUG_SUBSYSTEM S_LLITE

#include "llite_internal.h"

static const struct vm_operations_struct ll_file_vm_ops;

void policy_from_vma(union ldlm_policy_data *policy, struct vm_area_struct *vma,
		     unsigned long addr, size_t bytes)
{
	policy->l_extent.start = ((addr - vma->vm_start) & PAGE_MASK) +
				 (vma->vm_pgoff << PAGE_SHIFT);
	policy->l_extent.end = (policy->l_extent.start + bytes - 1) |
			       ~PAGE_MASK;
}

/*
 * Linux commit v6.0-rc3-225-gf39af05949a4
 * mm: add VMA iterator
 */
#ifndef VMA_ITERATOR
#define vma_iterator vm_area_struct *
#define vma_iter_init(vmip, mm, addr) *(vmip) = find_vma(mm, addr)
#define for_each_vma(vmi, vma) \
	for (vma = vmi; vma != NULL; vma = vma->vm_next)
#endif

struct vm_area_struct *our_vma(struct mm_struct *mm, unsigned long addr,
			       size_t bytes)
{
	struct vm_area_struct *vma, *ret = NULL;
	struct vma_iterator vmi;

	ENTRY;

	/* mmap_lock must have been held by caller. */
	mmap_assert_locked(mm);

	vma_iter_init(&vmi, mm, addr);
	for_each_vma(vmi, vma) {
		if (vma->vm_start >= addr + bytes)
			break;
		if (vma->vm_ops && vma->vm_ops == &ll_file_vm_ops &&
		    vma->vm_flags & VM_SHARED) {
			ret = vma;
			break;
		}
	}
	RETURN(ret);
}

/**
 * ll_fault_io_init() - API independent part for page fault initialization.
 * @env: corespondent lu_env to processing
 * @vma: virtual memory area addressed to page fault
 * @index: page index corespondent to fault.
 * @mkwrite: whether it is mmap write.
 * @ndelay_tried: no-delay attempts made so far (cl_io::ci_ndelay_tried)
 * @ndelay: whether a read fault fails over without waiting for an OST
 * @switch_ec: set if the page is to be rebuilt from parity instead
 *
 * Return:
 * * pointer to a struct cl_io on success error otherwise
 */
static struct cl_io *
ll_fault_io_init(struct lu_env *env, struct vm_area_struct *vma,
		 pgoff_t index, bool mkwrite, unsigned int ndelay_tried,
		 bool ndelay, bool *switch_ec)
{
	struct file *file = vma->vm_file;
	struct inode *inode = file_inode(file);
	struct cl_fault_io *fio;
	struct cl_io *io;
	int rc;

	ENTRY;

	if (ll_file_nolock(file))
		RETURN(ERR_PTR(-EOPNOTSUPP));

restart:
	io = vvp_env_new_io(env);
	io->ci_obj = ll_i2info(inode)->lli_clob;
	LASSERT(io->ci_obj != NULL);

	fio = &io->u.ci_fault;
	fio->ft_index = index;
	fio->ft_executable = vma->vm_flags & VM_EXEC;

	if (mkwrite) {
		fio->ft_mkwrite = 1;
		fio->ft_writable = 1;
	}

	/* fail over a read fault to another mirror or to parity like a read,
	 * rather than wait for an unavailable OST
	 */
	if (!mkwrite && ndelay) {
		io->ci_ndelay = 1;
		io->ci_ndelay_tried = ndelay_tried;
	}

	if (vma->vm_flags & VM_SEQ_READ)
		io->ci_seq_read = 1;
	else if (vma->vm_flags & VM_RAND_READ)
		io->ci_rand_read = 1;

	/* No ll_io_scope_init(): page fault always uses the FILE scope */
	rc = cl_io_init(env, io, CIT_FAULT, io->ci_obj);
	if (rc == 0) {
		struct vvp_io *vio = vvp_env_io(env);
		struct ll_file_data *lfd = file->private_data;

		LASSERT(vio->vui_cl.cis_io == io);

		/* mmap lock must be MANDATORY it has to cache pages. */
		io->ci_lockreq = CILR_MANDATORY;
		vio->vui_fd = lfd;
	} else {
		bool ec = io->ci_switch_ec_io;

		cl_io_fini(env, io);
		/* the caller rebuilds the page from parity with CIT_EC_RD */
		if (ec && switch_ec) {
			*switch_ec = true;
			RETURN(ERR_PTR(rc));
		}
		if (io->ci_need_restart)
			goto restart;

		io = ERR_PTR(rc);
	}

	RETURN(io);
}

/* read a range of an EC file into the page cache only */
static ssize_t ll_fault_ec_read_range(struct file *file, loff_t pos,
				      size_t count)
{
	struct iov_iter iter;
	struct kiocb kiocb;

	init_sync_kiocb(&kiocb, file);
	kiocb.ki_pos = pos;
	kiocb.ki_flags &= ~IOCB_DIRECT;
	iov_iter_discard(&iter, READ, count);

	return file->f_op->read_iter(&kiocb, &iter);
}

/**
 * ll_fault_ec_read() - rebuild a faulting EC page from parity
 * @vma: VMA of the fault
 * @vmf: the fault
 *
 * Read the page with a CIT_EC_RD read into the page cache only, and then,
 * unless the mapping is read randomly, the rest of the aligned 1MiB around
 * it.  A failure of that second read, e.g. on the stale parity of another
 * component, leaves those pages to their own faults.  An EC placeholder
 * lock keeps the rebuilt pages Uptodate, so the fault finds the page in
 * the page cache when it is retried.  The read takes lli_trunc_sem, so it
 * is done only with the mmap lock dropped, as filemap_fault() does for IO,
 * and not under another IO of this thread on the file.  A fault in the
 * user copy of a read() or write() of another file may hold lli_trunc_sem
 * of that file, so the read, into a discard iterator, takes lli_trunc_sem
 * without waiting behind a truncate, as the fault does (LU-12460).
 *
 * Return: %true if the mmap lock was dropped and the fault must return
 * VM_FAULT_RETRY, also if the page could not be rebuilt, which the retried
 * fault then waits for the OST to read, %false if nothing was read
 */
static bool ll_fault_ec_read(struct vm_area_struct *vma, struct vm_fault *vmf)
{
	loff_t pos = (loff_t)vmf->pgoff << PAGE_SHIFT;
	bool around = !(vma->vm_flags & VM_RAND_READ);
	struct file *file = vma->vm_file;
	struct ll_file_data *lfd = file->private_data;
	ssize_t rc;

	/* the read uses the I/O scope of the fd, but a fault uses the file */
	if (!fault_flag_allow_retry_first(vmf->flags) ||
	    vmf->flags & FAULT_FLAG_RETRY_NOWAIT ||
	    READ_ONCE(lfd->fd_io_scope.ios_scope) != LL_IO_SCOPE_FILE ||
	    ll_cl_find(file_inode(file)))
		return false;

	get_file(file);
	release_fault_lock(vmf);

	rc = ll_fault_ec_read_range(file, pos, PAGE_SIZE);
	CDEBUG(D_MMAP, "%s: EC read of page %lu for fault: rc = %zd\n",
	       current->comm, vmf->pgoff, rc);
	if (rc > 0 && around)
		ll_fault_ec_read_range(file, round_down(pos, SZ_1M), SZ_1M);
	fput(file);

	return true;
}

/**
 * ll_fault_cached() - fault in a page found in the page cache
 * @vma: VMA of the fault
 * @vmf: the fault
 * @env: lu_env of the fault
 * @nowait: do not wait for, or drop the mmap lock for, the folio lock
 *
 * Use filemap_fault() without a DLM lock, as Uptodate pages are covered by
 * a lock: an extent lock, or the EC placeholder lock for rebuilt pages.
 *
 * Return: the filemap_fault() result
 */
static vm_fault_t ll_fault_cached(struct vm_area_struct *vma,
				  struct vm_fault *vmf, struct lu_env *env,
				  bool nowait)
{
	bool allow_retry = vmf->flags & FAULT_FLAG_ALLOW_RETRY;
	bool has_retry = vmf->flags & FAULT_FLAG_RETRY_NOWAIT;
	struct inode *inode = file_inode(vma->vm_file);
	vm_fault_t fault_ret;

	/* To avoid loops, instruct downstream to not drop mmap_lock.
	 * Only need FAULT_FLAG_ALLOW_RETRY prior to Linux 5.1
	 * (6b4c9f4469819), where FAULT_FLAG_RETRY_NOWAIT is enough
	 * to not drop mmap_lock when failed to lock the page.
	 */
	if (nowait)
		vmf->flags |= FAULT_FLAG_ALLOW_RETRY | FAULT_FLAG_RETRY_NOWAIT;
	ll_cl_add(inode, env, NULL, LCC_MMAP);
	fault_ret = ll_filemap_fault(vma, vmf);
	ll_cl_remove(inode, env);
	if (!has_retry)
		vmf->flags &= ~FAULT_FLAG_RETRY_NOWAIT;
	if (!allow_retry)
		vmf->flags &= ~FAULT_FLAG_ALLOW_RETRY;

	return fault_ret;
}

/* whether the page of a fault is in the page cache and Uptodate */
static bool ll_fault_page_uptodate(struct inode *inode, pgoff_t index)
{
	struct folio *folio;
	bool uptodate;

	folio = get_folio_cache(inode->i_mapping, index, 0, 0);
	if (IS_ERR_OR_NULL(folio))
		return false;
	uptodate = folio_test_uptodate(folio);
	folio_put(folio);

	return uptodate;
}

static int __ll_page_mkwrite(struct vm_area_struct *vma, struct folio *folio,
			    pgoff_t index, bool *retry)
{
	struct lu_env *env;
	struct cl_io *io;
	struct vvp_io *vio;
	int result;
	u16 refcheck;
	sigset_t old, new;
	struct inode *inode = NULL;
	struct ll_inode_info *lli;

	ENTRY;

	LASSERT(folio);
	env = cl_env_get(&refcheck);
	if (IS_ERR(env))
		RETURN(PTR_ERR(env));

	io = ll_fault_io_init(env, vma, index, true, 0, false, NULL);
	if (IS_ERR(io))
		GOTO(out, result = PTR_ERR(io));

	result = io->ci_result;
	if (result < 0)
		GOTO(out_io, result);

	vio = vvp_env_io(env);
	vio->u.fault.ft_vma = vma;
	vio->u.fault.ft_folio = folio;

	siginitsetinv(&new, sigmask(SIGKILL) | sigmask(SIGTERM));
	sigprocmask(SIG_BLOCK, &new, &old);

	inode = vvp_object_inode(io->ci_obj);
	lli = ll_i2info(inode);

	result = cl_io_loop(env, io);

	sigprocmask(SIG_SETMASK, &old, NULL);

	if (result == 0) {
		folio_lock(folio);
		if (folio->mapping == NULL) {
			folio_unlock(folio);

			/* page was truncated and lock was cancelled, return
			 * ENODATA so that VM_FAULT_NOPAGE will be returned
			 * to handle_mm_fault().
			 */
			result = -ENODATA;
		} else if (!folio_test_dirty(folio)) {
			/* race, the page has been cleaned by ptlrpcd after
			 * it was unlocked, it has to be added into dirty
			 * cache again otherwise this soon-to-dirty page won't
			 * consume any grants, even worse if this page is being
			 * transferred because it will break RPC checksum.
			 */
			folio_unlock(folio);

			CDEBUG(D_MMAP, "Race on page_mkwrite %p/%lu, page has been written out, retry.\n",
			       folio, index);

			*retry = true;
			result = -EAGAIN;
		}

		if (result == 0)
			set_bit(LLIF_DATA_MODIFIED, &lli->lli_flags);
	}
	EXIT;

out_io:
	cl_io_fini(env, io);
out:
	cl_env_put(env, &refcheck);
	CDEBUG(D_MMAP, "%s mkwrite with %d\n", current->comm, result);
	LASSERT(ergo(result == 0, folio_test_locked(folio)));

	/* if page has been unmapped, presumably due to lock reclaim for
	 * concurrent usage, add some delay before retrying to prevent
	 * entering live-lock situation with competitors
	 */
	if (result == -ENODATA && inode != NULL) {
		CDEBUG(D_MMAP, "delaying new page-fault for inode %p to prevent live-lock\n",
			       inode);
		msleep(10);
	}

	return result;
}

static inline int to_fault_error(int result)
{
	switch (result) {
	case 0:
		result = VM_FAULT_LOCKED;
		break;
	case -ENOMEM:
		result = VM_FAULT_OOM;
		break;
	default:
		result = VM_FAULT_SIGBUS;
		break;
	}
	return result;
}

int ll_filemap_fault(struct vm_area_struct *vma, struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vma->vm_file);
	int ret;
	unsigned int seq;

	/* this seqlock lets us notice if a page has been deleted on this inode
	 * during the fault process, allowing us to catch an erroneous SIGBUS
	 * See LU-16160
	 */
	do {
		seq = read_seqbegin(&ll_i2info(inode)->lli_page_inv_lock);
		ret = filemap_fault(vmf);
	} while (read_seqretry(&ll_i2info(inode)->lli_page_inv_lock, seq) &&
		 (ret & VM_FAULT_SIGBUS));

	return ret;
}

/**
 * __ll_fault() - Lustre implementation of a vm_operations_struct::fault()
 * method, called by VM to server page fault (both in kernel and user space).
 * @vma: is virtiual area struct related to page fault
 * @vmf: structure which describe type and address where hit fault
 *
 * Return:
 * * allocated and filled _locked_ page for address
 * * VM_FAULT_ERROR on general error
 * * NOPAGE_OOM not have memory for allocate new page
 */
static vm_fault_t __ll_fault(struct vm_area_struct *vma, struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vma->vm_file);
	unsigned int ndelay_tried = 0;
	struct vvp_io *vio = NULL;
	bool switch_ec = false;
	bool ec_read = false;
	bool ndelay = true;
	struct folio *folio;
	struct lu_env *env;
	struct cl_io *io;
	int fault_ret = 0;
	int result = 0;
	u16 refcheck;

	ENTRY;

	env = cl_env_get(&refcheck);
	if (IS_ERR(env))
		RETURN(VM_FAULT_OOM);

	/* without the layout lock, cached pages may be stale EC pages */
	if (ll_sbi_has_fast_read(ll_i2sbi(inode)) &&
	    ll_layout_version_get(ll_i2info(inode)) != CL_LAYOUT_GEN_NONE) {
		/* do fast fault */
		fault_ret = ll_fault_cached(vma, vmf, env, true);

		/* - If there is no error, then the page was found in cache and
		 *   uptodate;
		 * - If VM_FAULT_RETRY is set, the page existed but failed to
		 *   lock. We will try slow path to avoid loops.
		 * - Otherwise, it should try normal fault under DLM lock.
		 */
		if (!(fault_ret & VM_FAULT_RETRY) &&
		    !(fault_ret & VM_FAULT_ERROR))
			GOTO(out, result = 0);

		fault_ret = 0;
	}

restart:
	io = ll_fault_io_init(env, vma, vmf->pgoff, false, ndelay_tried,
			      ndelay, &switch_ec);
	if (IS_ERR(io) && switch_ec) {
		switch_ec = false;
		/* An unavailable stripe: the page may be rebuilt already, by
		 * this fault before it was retried or by a read, so take it
		 * from the page cache, or rebuild it from parity once.  The
		 * fast fault above may have missed the page, with fast_read
		 * off, without the layout lock, or on a busy folio lock.
		 */
		if (ll_fault_page_uptodate(inode, vmf->pgoff)) {
			fault_ret = ll_fault_cached(vma, vmf, env, false);
			if (fault_ret & VM_FAULT_RETRY ||
			    !(fault_ret & VM_FAULT_ERROR))
				GOTO(out, result = 0);
			fault_ret = 0;
		}
		ec_read = true;
		GOTO(out, result = 0);
	}
	if (IS_ERR(io))
		GOTO(out, result = PTR_ERR(io));

	result = io->ci_result;
	if (result == 0) {
		vio = vvp_env_io(env);
		vio->u.fault.ft_vma = vma;
		vio->u.fault.ft_folio = NULL;
		vio->u.fault.ft_vmf = vmf;
		vio->u.fault.ft_flags = 0;
		vio->u.fault.ft_flags_valid = 0;

		/* May call ll_readpage() */
		ll_cl_add(inode, env, io, LCC_MMAP);

		result = cl_io_loop(env, io);

		ll_cl_remove(inode, env);

		/* ft_flags are only valid if we reached ll_filemap_fault() */
		if (vio->u.fault.ft_flags_valid)
			fault_ret = vio->u.fault.ft_flags;

		folio = vio->u.fault.ft_folio;
		if (result && folio) {
			folio_put(folio);
			vmf->page = NULL;
		}

		/* A no-delay iter_init or lock enqueue failed before the page
		 * lookup, which may drop the mmap lock: try the next mirror.
		 * LOV fails over to EC, or waits for the OST once
		 * ci_tried_all_mirrors is set.
		 */
		if (!folio && !vio->u.fault.ft_flags_valid && io->ci_ndelay &&
		    io->ci_need_restart) {
			ndelay_tried = io->ci_ndelay_tried;
			cl_io_fini(env, io);
			result = 0;
			goto restart;
		}
	}
	cl_io_fini(env, io);

out:
	if (ec_read) {
		ec_read = false;
		cl_env_put(env, &refcheck);
		if (ll_fault_ec_read(vma, vmf))
			RETURN(VM_FAULT_RETRY);
		/* the page cannot be rebuilt here: wait for the OST */
		env = cl_env_get(&refcheck);
		if (IS_ERR(env))
			RETURN(VM_FAULT_OOM);
		ndelay = false;
		goto restart;
	}
	cl_env_put(env, &refcheck);
	/* A signal in the mirror rounds: a fault from user mode faults again
	 * once the signal is handled.  One in the user copy of a syscall
	 * would retry the copy at once with the signal still pending, so it
	 * fails instead.
	 */
	if (result == -EINTR && vmf->flags & FAULT_FLAG_USER &&
	    !(fault_ret & VM_FAULT_RETRY))
		fault_ret |= VM_FAULT_NOPAGE;
	else if (result != 0 && !(fault_ret & VM_FAULT_RETRY))
		fault_ret |= to_fault_error(result);

	CDEBUG(D_MMAP, "%s fault %d/%d\n", current->comm, fault_ret, result);
	RETURN(fault_ret);
}

static vm_fault_t ll_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct lu_fid fid;
	int count = 0;
	bool printed = false;
	bool cached;
	vm_fault_t result;
	ktime_t kstart = ktime_get();
	sigset_t old, new;

	result = pcc_fault(vma, vmf, &cached);
	if (cached)
		return result;

	fid = ll_i2info(file_inode(vma->vm_file))->lli_fid;
	CDEBUG(D_MMAP|D_IOTRACE,
	       "START file %s:"DFID", vma=%p start=%#lx end=%#lx vm_flags=%#lx idx=%lu vmf_flags=%#x\n",
	       file_dentry(vma->vm_file)->d_name.name,
	       PFID(&fid),
	       vma, vma->vm_start, vma->vm_end, vma->vm_flags, vmf->pgoff,
	       vmf->flags);

	/* Only SIGKILL and SIGTERM is allowed for fault/nopage/mkwrite
	 * so that it can be killed by admin but not cause segfault by
	 * other signals.
	 */
	siginitsetinv(&new, sigmask(SIGKILL) | sigmask(SIGTERM));
	sigprocmask(SIG_BLOCK, &new, &old);

	/* make sure offset is not a negative number */
	if (vmf->pgoff > (MAX_LFS_FILESIZE >> PAGE_SHIFT))
		return VM_FAULT_SIGBUS;

restart:
	result = __ll_fault(vma, vmf);
	if (vmf->page &&
	    !(result & (VM_FAULT_RETRY | VM_FAULT_ERROR | VM_FAULT_LOCKED))) {
		struct folio *folio = page_folio(vmf->page);

		/* lock the page, then check if this page has been truncated
		 * or deleted from Lustre and retry if so
		 */
		folio_lock(folio);
		if (unlikely(!folio->mapping) || !folio->private) {
			folio_unlock(folio);
			folio_put(folio);
			vmf->page = NULL;

			if (!printed && ++count > 16) {
				struct inode *inode = file_inode(vma->vm_file);

				CWARN("%s: FID "DFID" under heavy mmap contention by '%s', consider revising IO pattern\n",
				      ll_i2sbi(inode)->ll_fsname,
				      PFID(&ll_i2info(inode)->lli_fid),
				      current->comm);
				printed = true;
			}

			goto restart;
		}
		if (folio_test_writeback(folio))
			/* used by sanity-sec test_66e */
			CFS_FAIL_TIMEOUT_MS(
				CFS_FAIL_NAMED(OSC_ENCRYPT_PAUSE),
				cfs_fail_val);

		result |= VM_FAULT_LOCKED;
	}
	sigprocmask(SIG_SETMASK, &old, NULL);

	if (vmf->page && result == VM_FAULT_LOCKED) {
		ll_rw_stats_tally(ll_i2sbi(file_inode(vma->vm_file)),
				  current->pid, vma->vm_file->private_data,
				  vmf->pgoff << PAGE_SHIFT, PAGE_SIZE,
				  READ);
		ll_stats_ops_tally(ll_i2sbi(file_inode(vma->vm_file)),
				   LPROC_LL_FAULT,
				   ktime_us_delta(ktime_get(), kstart));
	}

	/* the VMA may be gone once the mmap lock was dropped for a retry */
	CDEBUG(D_IOTRACE,
	       "COMPLETED: "DFID": vma=%p idx=%lu vmf_flags=%#x: rc=%d\n",
	       PFID(&fid), vma, vmf->pgoff, vmf->flags, result);

	return result;
}

static vm_fault_t ll_page_mkwrite(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct inode *inode = file_inode(vma->vm_file);
	struct folio *folio = page_folio(vmf->page);
	int count = 0;
	bool printed = false;
	bool retry;
	bool cached;
	ktime_t kstart = ktime_get();
	vm_fault_t result;

	CDEBUG(D_MMAP|D_IOTRACE,
	       "START file %s:"DFID", vma=%p start=%#lx end=%#lx vm_flags=%#lx idx=%lu\n",
	       file_dentry(vma->vm_file)->d_name.name,
	       PFID(&ll_i2info(inode)->lli_fid), vma, vma->vm_start,
	       vma->vm_end, vma->vm_flags, vmf->pgoff);

	result = pcc_page_mkwrite(vma, vmf, &cached);
	if (cached)
		return result;

	sb_start_pagefault(inode->i_sb);
	file_update_time(vma->vm_file);
	do {
		retry = false;
		result = __ll_page_mkwrite(vma, folio, vmf->pgoff, &retry);
		if (!printed && ++count > 16) {
			const struct dentry *de = file_dentry(vma->vm_file);

			CWARN("app(%s): the page %lu of file "DFID" is under heavy contention\n",
			      current->comm, vmf->pgoff,
			      PFID(ll_inode2fid(de->d_inode)));
			printed = true;
		}
	} while (retry);

	switch (result) {
	case 0:
		LASSERT(folio_test_locked(folio));
		result = VM_FAULT_LOCKED;
		break;
	case -ENODATA:
	case -EFAULT:
		result = VM_FAULT_NOPAGE;
		break;
	case -ENOMEM:
		result = VM_FAULT_OOM;
		break;
	case -EAGAIN:
		result = VM_FAULT_RETRY;
		break;
	default:
		result = VM_FAULT_SIGBUS;
		break;
	}

	if (result == VM_FAULT_LOCKED) {
		ll_rw_stats_tally(ll_i2sbi(inode), current->pid,
				  vma->vm_file->private_data,
				  vmf->pgoff << PAGE_SHIFT, PAGE_SIZE, WRITE);
		ll_stats_ops_tally(ll_i2sbi(inode), LPROC_LL_MKWRITE,
				   ktime_us_delta(ktime_get(), kstart));
	}

	sb_end_pagefault(inode->i_sb);
	CDEBUG(D_IOTRACE,
	       "COMPLETED: "DFID": vma=%p start=%#lx end=%#lx vm_flags=%#lx idx=%lu, rc %d\n",
	       PFID(&ll_i2info(inode)->lli_fid), vma, vma->vm_start,
	       vma->vm_end, vma->vm_flags, vmf->pgoff, result);
	return result;
}

/**
 * ll_vm_open() - Called when VMA is being opened
 * @vma: virtual memory area (VMA) structure that is being opened
 *
 * To avoid cancel the locks covering mmapped region for lock cache pressure,
 * we track the mapped vma count in vvp_object::vob_mmap_cnt.
 */
static void ll_vm_open(struct vm_area_struct *vma)
{
	ENTRY;

	if (vma->vm_private_data == NULL) {
		struct inode *inode = file_inode(vma->vm_file);
		struct vvp_object *vob = cl_inode2vvp(inode);

		LASSERT(atomic_read(&vob->vob_mmap_cnt) >= 0);
		atomic_inc(&vob->vob_mmap_cnt);
	} else {
		pcc_vm_open(vma);
	}

	EXIT;
}

/**
 * ll_vm_close() - Called when VMA is being closed(Dual to ll_vm_open())
 * @vma: virtual memory area (VMA) structure that is being closed
 */
static void ll_vm_close(struct vm_area_struct *vma)
{
	ENTRY;

	if (vma->vm_private_data == NULL) {
		struct inode *inode = file_inode(vma->vm_file);
		struct vvp_object *vob = cl_inode2vvp(inode);

		atomic_dec(&vob->vob_mmap_cnt);
		LASSERT(atomic_read(&vob->vob_mmap_cnt) >= 0);
	} else {
		pcc_vm_close(vma);
	}

	EXIT;
}

static const struct vm_operations_struct ll_file_vm_ops = {
	.fault			= ll_fault,
	.page_mkwrite		= ll_page_mkwrite,
	.open			= ll_vm_open,
	.close			= ll_vm_close,
};

int ll_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct inode *inode = file_inode(file);
	struct ll_ioc_io_scope ios;
	ktime_t kstart = ktime_get();
	bool cached;
	int rc;

	ENTRY;
	CDEBUG(D_VFSTRACE | D_MMAP,
	       "VFS_Op: fid="DFID" vma=%p start=%#lx end=%#lx vm_flags=%#lx\n",
	       PFID(&ll_i2info(inode)->lli_fid),
	       vma, vma->vm_start, vma->vm_end, vma->vm_flags);

	if (ll_file_nolock(file))
		RETURN(-EOPNOTSUPP);

	/* page faults always use the whole file */
	ll_io_scope_snapshot(file, &ios);
	if (ios.ios_scope != LL_IO_SCOPE_FILE)
		RETURN(-EINVAL);

	rc = pcc_file_mmap(file, vma, &cached);
	if (cached && rc != 0)
		RETURN(rc);

	rc = generic_file_mmap(file, vma);
	if (rc == 0) {
		vma->vm_ops = &ll_file_vm_ops;
		vma->vm_ops->open(vma);
		/* update the inode's size and mtime */
		if (!cached)
			rc = ll_glimpse_size(inode);
	}

	if (!rc)
		ll_stats_ops_tally(ll_i2sbi(inode), LPROC_LL_MMAP,
				   ktime_us_delta(ktime_get(), kstart));

	RETURN(rc);
}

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
 * Implementation of cl_lock for LOV layer.
 *
 * Author: Nikita Danilov <nikita.danilov@sun.com>
 */

#define DEBUG_SUBSYSTEM S_LOV

#include "lov_cl_internal.h"

/* LOV lock operations. */

static struct lov_sublock_env *lov_sublock_env_get(const struct lu_env *env,
						   const struct cl_lock *parent,
						   struct lov_lock_sub *lls)
{
	struct lov_sublock_env *subenv;
	struct lov_io          *lio    = lov_env_io(env);
	struct cl_io           *io     = lio->lis_cl.cis_io;
	struct lov_io_sub      *sub;

	subenv = &lov_env_session(env)->ls_subenv;

	/*
	 * FIXME: We tend to use the subio's env & io to call the sublock
	 * lock operations because osc lock sometimes stores some control
	 * variables in thread's IO infomation(Now only lockless information).
	 * However, if the lock's host(object) is different from the object
	 * for current IO, we have no way to get the subenv and subio because
	 * they are not initialized at all. As a temp fix, in this case,
	 * we still borrow the parent's env to call sublock operations.
	 */
	if (!io || !cl_object_same(io->ci_obj, parent->cll_descr.cld_obj)) {
		subenv->lse_env = env;
		subenv->lse_io = io;
	} else {
		sub = lov_sub_get(env, lio, lls->sub_index);
		if (!IS_ERR(sub)) {
			subenv->lse_env = sub->sub_env;
			subenv->lse_io  = &sub->sub_io;
		} else {
			subenv = (void *)sub;
		}
	}
	return subenv;
}

/* EC read holds no server lock on the stripe of @lls, so must not read it */
static void lov_lock_sub_ec_err(struct lov_io *lio, struct lov_lock_sub *lls)
{
	struct lov_io_sub *sub = lov_sub_lookup(lio, lls->sub_index);

	if (sub)
		sub->sub_ec_err = true;
}

static int lov_sublock_init(const struct lu_env *env,
			    const struct cl_lock *parent,
			    struct lov_lock_sub *lls)
{
	struct lov_sublock_env *subenv;
	int result;

	ENTRY;

	subenv = lov_sublock_env_get(env, parent, lls);
	if (!IS_ERR(subenv)) {
		result = cl_lock_init(subenv->lse_env, &lls->sub_lock,
				      subenv->lse_io);
	} else {
		/* error occurs. */
		result = PTR_ERR(subenv);
	}
	RETURN(result);
}

/*
 * Convert a sub-lock into an EC placeholder lock.  If the layout lock was
 * lost meanwhile, lov_conf_invalidate_ec() may have missed the placeholder,
 * so have it cancelled after this IO as that would.
 */
static int lov_sublock_to_placeholder(const struct lu_env *env,
				      struct lov_object *lov,
				      const struct cl_lock *parent,
				      struct lov_lock_sub *lls)
{
	static const struct cl_object_conf conf = {
		.coc_opc = OBJECT_CONF_INVALIDATE,
	};
	struct lov_sublock_env *subenv;
	int rc;

	subenv = lov_sublock_env_get(env, parent, lls);
	if (IS_ERR(subenv))
		return PTR_ERR(subenv);

	rc = cl_lock_to_placeholder(subenv->lse_env, &lls->sub_lock);
	if (rc)
		return rc;

	/* pairs with smp_mb__after_atomic() in lov_conf_set() */
	smp_mb();
	if (test_bit(LO_LAYOUT_INVALID, &lov->lo_obj_flags))
		cl_conf_set(subenv->lse_env, lls->sub_lock.cll_descr.cld_obj,
			    &conf);
	return 0;
}

/**
 * lov_lock_sub_init() - Creates sub-locks for given lov_lock for the first time
 * @env: lustre execution environment
 * @io: High level IO request
 * @obj: Pointer to cl_object (lov_object)
 * @lock: Pointer to struct cl_lock (top level lock)
 *
 * Goes through all sub-objects of top-object, and creates sub-locks on every
 * sub-object intersecting with top-lock extent. This is complicated by the
 * fact that top-lock (that is being created) can be accessed concurrently
 * through already created sub-locks (possibly shared with other top-locks).
 *
 * Returns pointer to lov_lock on success else %negative errno on failure
 */
static struct lov_lock *lov_lock_sub_init(const struct lu_env *env,
					  const struct cl_io *io,
					  const struct cl_object *obj,
					  struct cl_lock *lock)
{
	struct lov_object *lov = cl2lov(obj);
	struct lov_io *lio = lov_env_io(env);
	bool is_trunc = cl_io_is_trunc(io);
	struct lov_lock *lovlck;
	struct lu_extent io_ext;
	struct lu_extent ext;
	loff_t start;
	loff_t end;
	int result = 0;
	int i;
	int index;
	int nr;

	ENTRY;

	LASSERT(ergo(is_trunc, lio->lis_trunc_stripe_index != NULL));
	LASSERTF(cl_object_same(lock->cll_descr.cld_obj,
				(struct cl_object *)obj),
		"lock obj %p, parent obj %p\n", lock->cll_descr.cld_obj, obj);

	/* If the lock's host(object) is different from the object for current
	 * IO, we'd restart the IO.
	 */
	if (!cl_object_same(io->ci_obj, (struct cl_object *)obj))
		RETURN(ERR_PTR(-EAGAIN));

	ext.e_start = lock->cll_descr.cld_start << PAGE_SHIFT;
	if (lock->cll_descr.cld_end == CL_PAGE_EOF)
		ext.e_end = OBD_OBJECT_EOF;
	else
		ext.e_end  = (lock->cll_descr.cld_end + 1) << PAGE_SHIFT;

	nr = 0;
	lov_foreach_io_layout(index, lio, &ext) {
		struct lov_layout_raid0 *r0 = lov_r0(lov, index);
		struct lov_stripe_md_entry *lsme;

		/* the other mirrors only get a best-effort setattr */
		if (lov_io_other_mirror(lio, index))
			continue;

		lsme = lov->lo_lsm->lsm_entries[index];
		/* A glimpse spans every component for the size. The
		 * designated stripe only binds the components the I/O
		 * itself covers, which lov_io_iter_init() has checked.
		 */
		if (!(lock->cll_descr.cld_enq_flags & CEF_GLIMPSE) &&
		    !lov_io_designated_stripe_valid(io, lsme))
			RETURN(ERR_PTR(-EINVAL));
		lov_foreach_io_stripe(io, lsme, i, r0->lo_nr) {
			if (unlikely(!r0->lo_sub[i]))
				continue;

			/* sparse layout */
			if (lov_stripe_intersects(lov->lo_lsm, index, i, &ext,
						  &start, &end) ||
			    (is_trunc &&
			     lov_io_is_trunc_prev_stripe(lio, lsme, index, i)))
				nr++;
		}
	}
	/**
	 * Aggressive lock request (from cl_setattr_ost) which asks for
	 * [eof, -1) lock, could come across uninstantiated layout extent,
	 * hence a 0 nr is possible.
	 */

	OBD_ALLOC_LARGE(lovlck, offsetof(struct lov_lock, lls_sub[nr]));
	if (!lovlck)
		RETURN(ERR_PTR(-ENOMEM));

	lovlck->lls_nr = nr;
	nr = 0;
	io_ext.e_start = lio->lis_pos;
	io_ext.e_end = lio->lis_endpos;
	lov_foreach_io_layout(index, lov_env_io(env), &ext) {
		struct lov_layout_raid0 *r0 = lov_r0(lov, index);
		struct lov_stripe_md_entry *lsme;

		if (lov_io_other_mirror(lio, index))
			continue;

		lsme = lov->lo_lsm->lsm_entries[index];
		lov_foreach_io_stripe(io, lsme, i, r0->lo_nr) {
			struct lov_lock_sub *lls;
			struct cl_lock_descr *descr;
			bool skipped;

			if (unlikely(!r0->lo_sub[i]))
				continue;

			if (lov_stripe_intersects(lov->lo_lsm, index, i, &ext,
						  &start, &end) ||
			    (is_trunc &&
			     lov_io_is_trunc_prev_stripe(lio, lsme, index, i)))
				goto init_sublock;

			continue;
init_sublock:
			LASSERT(nr < lovlck->lls_nr);
			lls = &lovlck->lls_sub[nr];
			descr = &lls->sub_lock.cll_descr;
			LASSERT(descr->cld_obj == NULL);
			descr->cld_obj   = lovsub2cl(r0->lo_sub[i]);
			descr->cld_start = start >> PAGE_SHIFT;
			descr->cld_end   = end >> PAGE_SHIFT;
			descr->cld_mode  = lock->cll_descr.cld_mode;
			descr->cld_gid   = lock->cll_descr.cld_gid;
			descr->cld_enq_flags = lock->cll_descr.cld_enq_flags;

			lls->sub_index = lov_comp_index(index, i);

			/* a stripe in an EC read's range it added no sub IO
			 * for, as it routes around the OST or the stripe holds
			 * no data before EOF, gets a placeholder; the lock of
			 * an mmapped read buffer elsewhere in the file is
			 * still taken
			 */
			skipped = io->ci_type == CIT_EC_RD &&
				  descr->cld_enq_flags & CEF_HEED_ERROR &&
				  !lov_sub_lookup(lio, lls->sub_index) &&
				  lov_stripe_intersects(lov->lo_lsm, index, i,
							&io_ext, NULL, NULL);

			/* initialize sub lock */
			result = lov_sublock_init(env, lock, lls);
			if (result < 0)
				break;

			nr++;

			/* Keep pages reconstructed for an inactive OST cached
			 * under a placeholder lock.  Otherwise retry the OST,
			 * and lov_lock_enqueue() converts the lock if it fails.
			 */
			if (skipped ||
			    (io->ci_type == CIT_EC_RD &&
			     descr->cld_enq_flags & CEF_HEED_ERROR &&
			     r0->lo_sub[i]->lso_status == LSS_READ_ERR)) {
				struct lov_oinfo *oinfo;
				struct lu_tgt_desc *tgt;

				oinfo = lov_lse(lov, index)->lsme_oinfo[i];
				tgt = lov_tgt(lov_object_dev(lov)->ld_lov,
					      oinfo->loi_ost_idx);
				if (!skipped && tgt && tgt->ltd_active) {
					r0->lo_sub[i]->lso_status = LSS_OK;
					continue;
				}

				lov_lock_sub_ec_err(lio, lls);
				if (!lov_sublock_to_placeholder(env, lov, lock,
								lls))
					lls->sub_is_enqueued = 1;
			}
		}
		if (result < 0)
			break;
	}
	LASSERT(ergo(result == 0, nr == lovlck->lls_nr));

	if (result != 0) {
		for (i = 0; i < nr; ++i) {
			struct lov_lock_sub *lls = &lovlck->lls_sub[i];

			/* detach a placeholder ldlm_lock before fini */
			cl_lock_cancel(env, &lls->sub_lock);
			cl_lock_fini(env, &lls->sub_lock);
		}

		OBD_FREE_LARGE(lovlck, offsetof(struct lov_lock,
						 lls_sub[lovlck->lls_nr]));
		lovlck = ERR_PTR(result);
	}

	RETURN(lovlck);
}

static void lov_lock_fini(const struct lu_env *env,
			  struct cl_lock_slice *slice)
{
	struct lov_lock *lovlck;
	int i;

	ENTRY;
	lovlck = cl2lov_lock(slice);
	for (i = 0; i < lovlck->lls_nr; ++i) {
		LASSERT(!lovlck->lls_sub[i].sub_is_enqueued);
		cl_lock_fini(env, &lovlck->lls_sub[i].sub_lock);
	}
	OBD_FREE_LARGE(lovlck,
		       offsetof(struct lov_lock, lls_sub[lovlck->lls_nr]));
	EXIT;
}

/**
 * lov_lock_enqueue() - enqueue LOV (top-level) lock
 * @env: lustre execution environment
 * @slice: Sub part of cl_lock (lock associated only with LOV)
 * @io: Client IO descriptor
 * @anchor: This is used for to wait for the resources before getting lock.
 *
 * Implementation of cl_lock_operations::clo_enqueue() for LOV layer. This
 * function is rather subtle, as it enqueues top-lock (i.e., advances top-lock
 * state machine from CLS_QUEUING to CLS_ENQUEUED states) by juggling sub-lock
 * state machines in the face of sub-locks sharing (by multiple top-locks),
 * and concurrent sub-lock cancellations.
 *
 * Returns:
 * * %0 on success
 * * %negative on failure
 */
static int lov_lock_enqueue(const struct lu_env *env,
			    const struct cl_lock_slice *slice,
			    struct cl_io *io, struct cl_sync_io *anchor)
{
	struct cl_lock *lock = slice->cls_lock;
	struct lov_object *lov = cl2lov(slice->cls_obj);
	struct lov_lock *lovlck = cl2lov_lock(slice);
	int i;
	int rc = 0;

	ENTRY;

	for (i = 0; i < lovlck->lls_nr; ++i) {
		struct lov_lock_sub *lls = &lovlck->lls_sub[i];
		struct lov_stripe_md_entry *lse;
		struct lov_sublock_env *subenv;

		subenv = lov_sublock_env_get(env, lock, lls);
		if (IS_ERR(subenv)) {
			rc = PTR_ERR(subenv);
			break;
		}

		rc = cl_lock_enqueue(subenv->lse_env, subenv->lse_io,
				     &lls->sub_lock, anchor);
		if (rc != 0) {
			/* Only tolerate lock failures for CIT_EC_RD on the EC
			 * object itself (io->ci_obj), not on unrelated objects
			 * like mmap buffer files. Checking cl_object_same()
			 * prevents incorrectly marking an mmap buffer file's
			 * stripes as LSS_READ_ERR when the buffer happens to
			 * have an unavailable OST.
			 */
			if (io->ci_type == CIT_EC_RD &&
			    cl_object_same(io->ci_obj,
					   lock->cll_descr.cld_obj)) {
				CDEBUG(D_INODE,
				       DFID " ec lock fail sub %x: rc=%d\n",
				       PFID(lu_object_fid(lov2lu(lov))),
				       lls->sub_index, rc);

				/* Mark stripe unavailable so recovery code
				 * in lov_io_ec_rd_start() can handle it via
				 * parity reconstruction.  Continue to enqueue
				 * remaining sub-locks rather than aborting -
				 * EC recovery tolerates missing stripes.
				 */
				cl2lovsub(lls->sub_lock.cll_descr.cld_obj)->
					lso_status = LSS_READ_ERR;
				lov_lock_sub_ec_err(lov_env_io(env), lls);

				/* keep the reconstructed pages cached under a
				 * placeholder, or drop them after the read
				 */
				rc = lov_sublock_to_placeholder(env, lov, lock,
								lls);
				if (!rc)
					lls->sub_is_enqueued = 1;
				else
					io->u.ci_ec.ec_unprotected_recovery =
						true;
				rc = 0;
				continue;
			}
			/* The data of an EC stripe on an unavailable OST can be
			 * rebuilt from parity, so lseek reports it as data
			 * rather than fail or wait for the OST (LU-20958).
			 * Not for a designated mirror, e.g. lfs mirror verify,
			 * which must see the lock error of that mirror only.
			 */
			lse = lov_lse(lov, lov_comp_entry(lls->sub_index));
			if (io->ci_type == CIT_LSEEK &&
			    !io->ci_designated_mirror &&
			    lse->lsme_dstripe_count && !lsme_is_parity(lse) &&
			    rc != -EINTR && rc != -ERESTARTSYS &&
			    cl_object_same(io->ci_obj,
					   lock->cll_descr.cld_obj)) {
				CDEBUG(D_INODE,
				       DFID " lseek lock fail sub %x: rc=%d\n",
				       PFID(lu_object_fid(lov2lu(lov))),
				       lls->sub_index, rc);
				lov_lock_sub_ec_err(lov_env_io(env), lls);
				io->ci_ec_unavail = 1;
				rc = 0;
				continue;
			}
			break;
		}

		lls->sub_is_enqueued = 1;
	}

	RETURN(rc);
}

static void lov_lock_cancel(const struct lu_env *env,
			    const struct cl_lock_slice *slice)
{
	struct cl_lock *lock = slice->cls_lock;
	struct lov_lock *lovlck = cl2lov_lock(slice);
	int i;

	ENTRY;

	for (i = 0; i < lovlck->lls_nr; ++i) {
		struct lov_lock_sub *lls = &lovlck->lls_sub[i];
		struct cl_lock *sublock = &lls->sub_lock;
		struct lov_sublock_env *subenv;

		if (!lls->sub_is_enqueued)
			continue;

		lls->sub_is_enqueued = 0;
		subenv = lov_sublock_env_get(env, lock, lls);
		if (!IS_ERR(subenv)) {
			cl_lock_cancel(subenv->lse_env, sublock);
		} else {
			/* cancel anyway, or the ldlm_lock reference leaks
			 * and osc_lock_fini() asserts on ols_dlmlock
			 */
			cl_lock_cancel(env, sublock);
		}
	}
}

static int lov_lock_print(const struct lu_env *env, void *cookie,
			  lu_printer_t p, const struct cl_lock_slice *slice)
{
	struct lov_lock *lck = cl2lov_lock(slice);
	int i;

	(*p)(env, cookie, "%d\n", lck->lls_nr);
	for (i = 0; i < lck->lls_nr; ++i) {
		struct lov_lock_sub *sub;

		sub = &lck->lls_sub[i];
		(*p)(env, cookie, "    %d %x: ", i, sub->sub_is_enqueued);
		cl_lock_print(env, cookie, p, &sub->sub_lock);
	}
	return 0;
}

static const struct cl_lock_operations lov_lock_ops = {
	.clo_fini      = lov_lock_fini,
	.clo_enqueue   = lov_lock_enqueue,
	.clo_cancel    = lov_lock_cancel,
	.clo_print     = lov_lock_print
};

int lov_lock_init_composite(const struct lu_env *env, struct cl_object *obj,
			    struct cl_lock *lock, const struct cl_io *io)
{
	struct lov_lock *lck;
	int result = 0;

	ENTRY;
	lck = lov_lock_sub_init(env, io, obj, lock);
	if (!IS_ERR(lck))
		cl_lock_slice_add(lock, &lck->lls_cl, obj, &lov_lock_ops);
	else
		result = PTR_ERR(lck);
	RETURN(result);
}

static void lov_empty_lock_fini(const struct lu_env *env,
				struct cl_lock_slice *slice)
{
	struct lov_lock *lck = cl2lov_lock(slice);

	OBD_SLAB_FREE_PTR(lck, lov_lock_kmem);
}

static int lov_empty_lock_print(const struct lu_env *env, void *cookie,
			lu_printer_t p, const struct cl_lock_slice *slice)
{
	(*p)(env, cookie, "empty\n");
	return 0;
}

/* XXX: more methods will be added later. */
static const struct cl_lock_operations lov_empty_lock_ops = {
	.clo_fini  = lov_empty_lock_fini,
	.clo_print = lov_empty_lock_print
};

int lov_lock_init_empty(const struct lu_env *env, struct cl_object *obj,
			struct cl_lock *lock, const struct cl_io *io)
{
	struct lov_lock *lck;
	int result = -ENOMEM;

	ENTRY;
	OBD_SLAB_ALLOC_PTR_GFP(lck, lov_lock_kmem, GFP_NOFS);
	if (lck) {
		cl_lock_slice_add(lock, &lck->lls_cl, obj, &lov_empty_lock_ops);
		result = 0;
	}
	RETURN(result);
}

// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright  2009 Sun Microsystems, Inc. All rights reserved
 * Use is subject to license terms.
 *
 * Copyright (c) 2012, 2017, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * Implementation of different allocation algorithm used
 * to distribute objects and data among OSTs.
 */

#define DEBUG_SUBSYSTEM S_LOV

#include <asm/div64.h>

#include <uapi/linux/lustre/lustre_idl.h>
#include <lustre_swab.h>
#include <obd_class.h>
#include <lu_tgt_alloc.h>
#include <md_object.h>

#include "lod_internal.h"

/* check whether a target is available for new object allocation */
static inline int lod_statfs_check(struct lu_tgt_descs *ltd,
				   struct lu_tgt_desc *tgt)
{
	struct obd_statfs *sfs = &tgt->ltd_statfs;

	if (sfs->os_state & OS_STATFS_ENOSPC ||
	    (sfs->os_state & OS_STATFS_ENOINO &&
	     /* OST allocation allowed while precreated objects available */
	     (ltd->ltd_is_mdt || sfs->os_fprecreated == 0)))
		return -ENOSPC;

	/* If the OST is readonly then we can't allocate objects there */
	if (sfs->os_state & OS_STATFS_READONLY)
		return -EROFS;

	/* object creation is skipped on the OST with max_create_count=0 */
	if (!ltd->ltd_is_mdt && sfs->os_state & OS_STATFS_NOCREATE)
		return -ENOBUFS;

	return 0;
}

/**
 * lod_statfs_and_check() - Check whether target is available for new objects.
 * @env: execution environment for this thread
 * @d: LOD device
 * @ltd: target table
 * @tgt: target
 * @reserve: space to reserve on target device
 *
 * Request statfs data from the given target and verify it's active and not
 * read-only. If so, then it can be used to place new objects. This
 * function also maintains the number of active/inactive targets and sets
 * dirty flags if those numbers change so others can run re-balance procedures.
 * No external locking is required.
 *
 * Return:
 * * %0 if the target is good
 * * %-EAGAIN if the target is reconnecting, but still usable if the other
 *   targets can't provide enough objects
 * * %negative negated errno on error
 */
static int lod_statfs_and_check(const struct lu_env *env, struct lod_device *d,
				struct lu_tgt_descs *ltd,
				struct lu_tgt_desc *tgt, __u64 reserve)
{
	struct obd_statfs_info info = { 0 };
	struct lov_desc *desc = &ltd->ltd_lov_desc;
	bool connecting = false;
	int rc;
	ENTRY;

	LASSERT(d);
	LASSERT(tgt);

	info.os_enable_pre = 1;
	rc = dt_statfs_info(env, tgt->ltd_tgt, &tgt->ltd_statfs, &info);
	if (rc && rc != -ENOTCONN && rc != -EAGAIN)
		CERROR("%s: statfs error: rc = %d\n", lod2obd(d)->obd_name, rc);
	/* check the cached data of a reconnecting OST */
	if (rc == -EAGAIN) {
		connecting = true;
		rc = 0;
	}
	if (!rc) {
		/* the round-robin arrays are ordered by failure domain */
		if (tgt->ltd_qos.ltq_failure_domain !=
		    tgt->ltd_statfs.os_failure_domain) {
			tgt->ltd_qos.ltq_failure_domain =
				tgt->ltd_statfs.os_failure_domain;
			/* pairs with smp_rmb() in lod_qos_calc_rr() */
			smp_mb__before_atomic();
			atomic_inc(&ltd->ltd_qos.lq_rr_gen);
		}
		rc = lod_statfs_check(ltd, tgt);
	}

	/* reserving space shouldn't be enough to mark an OST inactive */
	if (reserve &&
	    (reserve + (info.os_reserved_mb_low << 20) >
	     tgt->ltd_statfs.os_bavail * tgt->ltd_statfs.os_bsize))
		return -ENOSPC;

	/* a reconnecting OST stays active, but is only used when needed */
	if (connecting && !rc)
		RETURN(-EAGAIN);

	/* check whether device has changed state (active, inactive) */
	if (rc && tgt->ltd_active) {
		/* turned inactive? */
		spin_lock(&d->lod_lock);
		if (tgt->ltd_active) {
			tgt->ltd_active = 0;
			if (rc == -ENOTCONN)
				tgt->ltd_discon = 1;

			LASSERT(desc->ld_active_tgt_count > 0);
			desc->ld_active_tgt_count--;
			set_bit(LQ_DIRTY, &ltd->ltd_qos.lq_flags);
			/* rebuild the RR arrays, see lod_qos_calc_rr() */
			smp_mb__before_atomic();
			atomic_inc(&ltd->ltd_qos.lq_rr_gen);
			CDEBUG(D_CONFIG, "%s: turns inactive\n",
			       tgt->ltd_exp->exp_obd->obd_name);
		}
		spin_unlock(&d->lod_lock);
	} else if (rc && tgt->ltd_discon != (rc == -ENOTCONN)) {
		/* already inactive (e.g. ENOSPC), connection state changed */
		spin_lock(&d->lod_lock);
		if (!tgt->ltd_active)
			tgt->ltd_discon = rc == -ENOTCONN;
		spin_unlock(&d->lod_lock);
	} else if (rc == 0 && !tgt->ltd_active) {
		/* turned active? */
		spin_lock(&d->lod_lock);
		if (!tgt->ltd_active) {
			LASSERTF(desc->ld_active_tgt_count < desc->ld_tgt_count,
				 "active tgt count %d, tgt nr %d\n",
				 desc->ld_active_tgt_count, desc->ld_tgt_count);
			tgt->ltd_active = 1;
			tgt->ltd_discon = 0;
			desc->ld_active_tgt_count++;
			set_bit(LQ_DIRTY, &ltd->ltd_qos.lq_flags);
			/* rebuild the RR arrays, see lod_qos_calc_rr() */
			smp_mb__before_atomic();
			atomic_inc(&ltd->ltd_qos.lq_active_gen);
			/* seen with lq_rr_gen, see lod_qos_calc_rr() */
			smp_mb__after_atomic();
			atomic_inc(&ltd->ltd_qos.lq_rr_gen);
			CDEBUG(D_CONFIG, "%s: turns active\n",
			       tgt->ltd_exp->exp_obd->obd_name);
		}
		spin_unlock(&d->lod_lock);
	}
	if (rc == -ENOTCONN) {
		/* In case that the ENOTCONN for inactive OST state is
		 * mistreated as MDT disconnection state by the client,
		 * this error should be changed to someone else.
		 */
		rc = -EREMOTEIO;
	}

	RETURN(rc);
}

static void lod_qos_statfs_read(const struct lu_env *env,
				struct lod_device *lod,
				struct lu_tgt_descs *ltd)
{
	struct lu_tgt_desc *tgt;
	u64 avail;
	int rc;

	lod_getref(ltd);
	ltd_foreach_tgt(ltd, tgt) {
		avail = tgt->ltd_statfs.os_bavail;
		rc = lod_statfs_and_check(env, lod, ltd, tgt, 0);
		/* a reconnecting target still has its cached data */
		if (rc && rc != -EAGAIN)
			continue;

		if (tgt->ltd_statfs.os_bavail != avail)
			/* recalculate weigths */
			set_bit(LQ_DIRTY, &ltd->ltd_qos.lq_flags);
	}
	lod_putref(lod, ltd);
	lod2obd(lod)->obd_osfs_age = ktime_get_seconds();
}

/**
 * lod_qos_statfs_update() - Maintain per-target statfs data.
 * @env: execution environment for this thread
 * @lod: LOD device
 * @ltd: tgt table
 *
 * The function refreshes statfs data for all the targets every N seconds.
 * The actual N is controlled via procfs and set to LOV_DESC_QOS_MAXAGE_DEFAULT
 * initially.
 */
void lod_qos_statfs_update(const struct lu_env *env, struct lod_device *lod,
			   struct lu_tgt_descs *ltd)
{
	struct obd_device *obd = lod2obd(lod);
	time64_t max_age;
	ENTRY;

	max_age = ktime_get_seconds() - 2 * ltd->ltd_lov_desc.ld_qos_maxage;

	if (obd->obd_osfs_age > max_age)
		/* statfs data are quite recent, don't need to refresh it */
		RETURN_EXIT;

	if (test_and_set_bit(LQ_SF_PROGRESS, &ltd->ltd_qos.lq_flags))
		RETURN_EXIT;

	if (obd->obd_osfs_age > max_age) {
		/* statfs data are quite recent, don't need to refresh it */
		clear_bit(LQ_SF_PROGRESS, &ltd->ltd_qos.lq_flags);
		RETURN_EXIT;
	}
	lod_qos_statfs_read(env, lod, ltd);

	clear_bit(LQ_SF_PROGRESS, &ltd->ltd_qos.lq_flags);
	EXIT;
}

/* number of active targets in @pool */
static unsigned int lod_rr_active_count(struct lu_tgt_descs *ltd,
					const struct lu_tgt_pool *pool)
{
	unsigned int active = 0;
	unsigned int i;

	for (i = 0; i < pool->op_count; i++)
		if (test_bit(pool->op_array[i], ltd->ltd_tgt_bitmap) &&
		    LTD_TGT(ltd, pool->op_array[i])->ltd_active)
			active++;

	return active;
}

/* Return true with lq_rw_sem held for write, false to keep the old array. */
static bool lod_qos_rr_write_lock(struct lu_tgt_descs *ltd,
				 struct lu_qos_rr *lqr)
{
	int rr_gen, active_gen;
	int rc;

	/*
	 * If only lq_rr_gen changed, as when a target is deactivated, fills
	 * up or comes back, don't wait behind allocators that may sleep in
	 * precreate holding lq_rw_sem (LU-15393), since waiting for it for
	 * write also stops new readers.  The old array is still
	 * usable, the allocators skip inactive targets.  Only if it stays
	 * stale for 10 * qos_maxage, or an omitted target became active,
	 * does a thread wait at most 2s for it.
	 */
	if (!test_bit(LQ_DIRTY, &lqr->lqr_flags) && lqr->lqr_pool.op_size) {
		time64_t maxage = ltd->ltd_lov_desc.ld_qos_maxage;

		if (!down_write_trylock(&ltd->ltd_qos.lq_rw_sem)) {
			bool wait;

			spin_lock(&lqr->lqr_alloc);
			rr_gen = atomic_read(&ltd->ltd_qos.lq_rr_gen);
			/* lq_active_gen at least as new as lq_rr_gen */
			smp_rmb();
			active_gen = atomic_read(&ltd->ltd_qos.lq_active_gen);
			wait = lu_rr_should_wait(lqr, rr_gen, active_gen,
						 ktime_get_seconds(), maxage);
			spin_unlock(&lqr->lqr_alloc);

			if (!wait ||
			    test_and_set_bit(LQ_REBUILD, &lqr->lqr_flags))
				return false;
			rc = lu_down_write_timeout(&ltd->ltd_qos.lq_rw_sem, 2);
			if (rc) {
				spin_lock(&lqr->lqr_alloc);
				lu_rr_wait_failed(lqr, active_gen,
						  ktime_get_seconds(), maxage);
				spin_unlock(&lqr->lqr_alloc);
				clear_bit(LQ_REBUILD, &lqr->lqr_flags);
				return false;
			}
		}
	} else {
		down_write(&ltd->ltd_qos.lq_rw_sem);
	}
	/* other stale-array threads don't start a timed wait meanwhile */
	set_bit(LQ_REBUILD, &lqr->lqr_flags);

	return true;
}

/**
 * lod_qos_statfs_refresh() - Read statfs data from all targets now
 * @env: execution environment for this thread
 * @lod: LOD device
 *
 * Unlike lod_qos_statfs_update() this does not wait for qos_maxage to pass.
 */
void lod_qos_statfs_refresh(const struct lu_env *env, struct lod_device *lod)
{
	lod_qos_statfs_read(env, lod, &lod->lod_ost_descs);
	lod_qos_statfs_read(env, lod, &lod->lod_mdt_descs);
}

/**
 * lod_qos_calc_rr() - Calculate optimal round-robin order of targets
 * @lod: LOD device
 * @ltd: tgt table
 * @src_pool: tgt pool
 * @lqr: round-robin list
 *
 * Place all the OSTs from pool @src_pool in a special array to be used for
 * round-robin (RR) stripe allocation.  The placement algorithm interleaves
 * OSTs from different failure domains and OSSs so that RR allocation can
 * balance them evenly (see lu_rr_fill()).  Inactive targets are left out,
 * unless all of them are inactive, so that allocations don't skip them
 * and pile up on the targets after them.  Resorts the targets when the
 * targets in the pool, their failure domains, or whether they are active
 * change.
 *
 * Return:
 * * %0 on success
 * * %-ENOSPC if @src_pool is empty
 * * %-ENOMEM fails to allocate the array
 */
static int lod_qos_calc_rr(struct lod_device *lod, struct lu_tgt_descs *ltd,
			   const struct lu_tgt_pool *src_pool,
			   struct lu_qos_rr *lqr)
{
	int rr_gen = atomic_read(&ltd->ltd_qos.lq_rr_gen);
	unsigned int placed, real_count, active, inactive;
	struct lu_rr_fdoms *fdoms = NULL;
	struct lu_rr_tgt *tgts;
	size_t fdoms_size = 0;
	struct lu_tgt_desc *tgt;
	unsigned int i;
	int active_gen;
	int rc;
	ENTRY;

	if (!READ_ONCE(src_pool->op_count))
		RETURN(-ENOSPC);

	if (!test_bit(LQ_DIRTY, &lqr->lqr_flags) && lqr->lqr_rr_gen == rr_gen) {
		LASSERT(lqr->lqr_pool.op_size);
		RETURN(0);
	}

	if (!lod_qos_rr_write_lock(ltd, lqr))
		RETURN(0);

	/*
	 * Check again. While we were sleeping on @lq_rw_sem something could
	 * change.
	 */
	rr_gen = atomic_read(&ltd->ltd_qos.lq_rr_gen);
	/* lq_active_gen, ltd_active, ltq_failure_domain as new as lq_rr_gen */
	smp_rmb();
	active_gen = atomic_read(&ltd->ltd_qos.lq_active_gen);
	/* ltd_active as new as lq_active_gen, see lod_statfs_and_check() */
	smp_rmb();
	if (!test_bit(LQ_DIRTY, &lqr->lqr_flags) && lqr->lqr_rr_gen == rr_gen) {
		LASSERT(lqr->lqr_pool.op_size);
		GOTO(out_unlock, rc = 0);
	}

	real_count = READ_ONCE(src_pool->op_count);
	if (!real_count)
		GOTO(out_unlock, rc = -ENOSPC);

	OBD_ALLOC_PTR_ARRAY_LARGE(tgts, real_count);
	if (!tgts)
		GOTO(out_unlock, rc = -ENOMEM);

	/* Zero the pool array */
	/* alloc_rr is holding a read lock on the pool, so nobody is adding/
	   deleting from the pool. The lq_rw_sem insures that nobody else
	   is reading. */
	lqr->lqr_pool.op_count = real_count;
	rc = lu_tgt_pool_extend(&lqr->lqr_pool, real_count);
	if (rc) {
		OBD_FREE_PTR_ARRAY_LARGE(tgts, real_count);
		GOTO(out_unlock, rc);
	}
	for (i = 0; i < lqr->lqr_pool.op_count; i++)
		lqr->lqr_pool.op_array[i] = LU_RR_EMPTY;

	active = lod_rr_active_count(ltd, src_pool);

place:
	for (placed = 0, inactive = 0, i = 0; i < real_count; i++) {
		if (!test_bit(src_pool->op_array[i], ltd->ltd_tgt_bitmap))
			continue;

		tgt = LTD_TGT(ltd, src_pool->op_array[i]);
		LASSERT(tgt && tgt->ltd_tgt);
		if (active && !tgt->ltd_active) {
			inactive++;
			continue;
		}
		tgts[placed].lrrt_idx = src_pool->op_array[i];
		tgts[placed].lrrt_svr = tgt->ltd_qos.ltq_svr->lsq_id;
		tgts[placed].lrrt_fdom = tgt->ltd_qos.ltq_failure_domain;
		if (tgts[placed].lrrt_fdom && !fdoms_size)
			fdoms_size = lu_rr_fdoms_size(real_count);
		placed++;
	}
	/* the last active targets became inactive since they were counted */
	if (!placed && inactive) {
		active = 0;
		fdoms_size = 0;
		goto place;
	}
	/* without it, failure domains are only balanced for equal sizes */
	if (fdoms_size)
		OBD_ALLOC_LARGE(fdoms, fdoms_size);
	/* spread the failover groups of targets without a domain */
	if (placed > 1)
		ltd_rr_failover_order(ltd, tgts, placed);
	lu_rr_fill(&lqr->lqr_pool, fdoms, tgts, placed);
	lqr->lqr_pool.op_count = placed;

	OBD_FREE_LARGE(lqr->lqr_fdoms, lqr->lqr_fdoms_size);
	lqr->lqr_fdoms = fdoms;
	lqr->lqr_fdoms_size = fdoms ? fdoms_size : 0;
	spin_lock(&lqr->lqr_alloc);
	lqr->lqr_rebuild_gen = rr_gen;
	lqr->lqr_omitted = active && inactive;
	lqr->lqr_active_gen = active_gen;
	lqr->lqr_rebuild_active = active_gen;
	lqr->lqr_rr_gen = rr_gen;
	spin_unlock(&lqr->lqr_alloc);
	clear_bit(LQ_DIRTY, &lqr->lqr_flags);
	/* try to allocate the failure domain state again next time */
	if (fdoms_size && !fdoms)
		set_bit(LQ_DIRTY, &lqr->lqr_flags);
	clear_bit(LQ_REBUILD, &lqr->lqr_flags);
	up_write(&ltd->ltd_qos.lq_rw_sem);
	OBD_FREE_PTR_ARRAY_LARGE(tgts, real_count);

	if (placed + inactive != real_count) {
		/* This should never happen */
		LCONSOLE_ERROR("Failed to place all tgts in the round-robin list (%d of %d).\n",
			       placed + inactive, real_count);
		for (i = 0; i < lqr->lqr_pool.op_count; i++) {
			LCONSOLE(D_WARNING, "rr #%d tgt idx=%d\n", i,
				 lqr->lqr_pool.op_array[i]);
		}
		set_bit(LQ_DIRTY, &lqr->lqr_flags);
		RETURN(-EAGAIN);
	}

	RETURN(0);

out_unlock:
	clear_bit(LQ_REBUILD, &lqr->lqr_flags);
	up_write(&ltd->ltd_qos.lq_rw_sem);

	RETURN(rc);
}

/**
 * lod_qos_declare_object_on() - Instantiate & declare creation of a new object.
 * @env: execution environment for this thread
 * @d: LOD device
 * @ost_idx: OST target index where the object is being created
 * @can_block: operation blockable or not
 * @th: transaction handle
 *
 * The function instantiates LU representation for a new object on the
 * specified device. Also it declares an intention to create that
 * object on the storage target.
 *
 * Note lu_object_anon() is used which is a trick with regard to LU/OSD
 * infrastructure - in the existing precreation framework we can't assign FID
 * at this moment, we do this later once a transaction is started. So the
 * special method instantiates FID-less object in the cache and later it
 * will get a FID and proper placement in LU cache.
 *
 * Return object ptr on success, ERR_PTR() otherwise
 */
static struct dt_object *lod_qos_declare_object_on(const struct lu_env *env,
						   struct lod_device *d,
						   __u32 ost_idx,
						   bool can_block,
						   struct thandle *th)
{
	struct dt_allocation_hint *ah = &lod_env_info(env)->lti_ah;
	struct lod_tgt_desc *ost;
	struct lu_object *o, *n;
	struct lu_device *nd;
	struct dt_object *dt;
	int               rc;
	ENTRY;

	LASSERT(d);
	LASSERT(ost_idx < d->lod_ost_descs.ltd_tgts_size);
	ost = OST_TGT(d,ost_idx);
	LASSERT(ost);
	LASSERT(ost->ltd_tgt);

	nd = &ost->ltd_tgt->dd_lu_dev;

	/*
	 * allocate anonymous object with zero fid, real fid
	 * will be assigned by OSP within transaction
	 * XXX: to be fixed with fully-functional OST fids
	 */
	o = lu_object_anon(env, nd, NULL);
	if (IS_ERR(o))
		GOTO(out, dt = ERR_CAST(o));

	n = lu_object_locate(o->lo_header, nd->ld_type);
	if (unlikely(n == NULL)) {
		CERROR("can't find slice\n");
		lu_object_put(env, o);
		GOTO(out, dt = ERR_PTR(-EINVAL));
	}

	dt = container_of(n, struct dt_object, do_lu);

	ah->dah_can_block = can_block;
	rc = lod_sub_declare_create(env, dt, NULL, ah, NULL, th);
	if (rc < 0) {
		CDEBUG(D_OTHER, "can't declare creation on #%u: %d\n",
		       ost_idx, rc);
		lu_object_put(env, o);
		dt = ERR_PTR(rc);
	}

out:
	RETURN(dt);
}

/**
 * lod_stripe_count_min() - Calculate a minimum acceptable stripe count.
 * @lod_comp: the component we are allocating
 * @flags: 0 or LOD_USES_DEFAULT_STRIPE (plain components only)
 * @sc: raid-set split; meaningful for EC components
 * @include_cstripe: if true, add llc_cstripe_count into data-component mins
 *		     (QoS does; RR does not)
 *
 * Parity components (LCME_FL_PARITY):
 * - single raid set: llc_cstripe_count unique OSTs
 * - multiple raid sets: 0 (parity can use the data and parity OSTs of
 *   other sets, and OSTs no component uses)
 *
 * EC-protected data components (llc_dstripe_count != 0):
 * - single raid set: stripe_count, plus cstripe when @include_cstripe
 * - multi-set with overstriping: esc_k0, plus cstripe when @include_cstripe
 * - multi-set without overstriping: 3/4 of the stripes, stripe_count less
 *   stripe_count/4 so that values under 4 do not collapse to 0 the way
 *   (x * 3 / 4) would, as the RR shrink, and at least esc_k0 plus cstripe
 *   when @include_cstripe, as the parity can use the OSTs of other sets.
 *
 * Plain (non-EC) components:
 * - LOD_USES_DEFAULT_STRIPE: stripe_count - stripe_count/4
 * - otherwise: stripe_count
 *
 * Return: minimum number of unique OSTs the allocator must place before
 *	   EC fallbacks (reuse/shrink) or plain partial allocation may run
 */
static int lod_stripe_count_min(struct lod_layout_component *lod_comp,
				enum lod_uses_hint flags,
				struct ec_split_comp *sc, bool include_cstripe)
{
	__u32 stripe_count = lod_comp->llc_stripe_count;
	int maybe_cstripe;
	int min_stripes;

	/* This is an EC components */
	if (lod_comp->llc_flags & LCME_FL_PARITY) {
		if (ec_raidset_count(sc) == 1)
			return lod_comp->llc_cstripe_count;
		return 0;
	}

	maybe_cstripe = include_cstripe ? lod_comp->llc_cstripe_count : 0;
	/* This is a data component with a matching ec */
	if (lod_comp->llc_dstripe_count) {
		if (ec_raidset_count(sc) == 1)
			return stripe_count + maybe_cstripe;

		if (lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING)
			return sc->esc_k0 + maybe_cstripe;

		/*
		 * Multi-raidset without overstriping: allowing a reduced
		 * minimum means create can still succeed (and shrink via
		 * lod_ec_shrink_data_geometry) when some OSTs are offline,
		 * e.g. --ec 6+2 on 16 OSTs with two down, but keep at least
		 * 3/4 of the data stripes, as the RR shrink does.  The parity
		 * can use the OSTs of the other raid sets, so only the largest
		 * raid set needs separate OSTs for its parity.
		 */
		min_stripes = max(stripe_count - stripe_count / 4, 1U);

		return max_t(int, min_stripes, sc->esc_k0 + maybe_cstripe);
	}

	return (flags & LOD_USES_DEFAULT_STRIPE ?
		stripe_count - (stripe_count / 4) : stripe_count);
}

/**
 * lod_qos_tgt_in_use_clear() - Initialize temporary tgt-in-use array.
 * @env: execution environment for this thread
 * @stripes: number of items needed in the array
 *
 * Allocate or extend the array used to mark targets already assigned to a new
 * striping so they are not used more than once.
 *
 * Return:
 * * %0 on success
 * * %-ENOMEM on error
 */
static inline int lod_qos_tgt_in_use_clear(const struct lu_env *env,
					   __u32 stripes)
{
	struct lod_thread_info *info = lod_env_info(env);

	if (info->lti_ea_buf.lb_len < sizeof(int) * stripes)
		lod_ea_store_resize(info, stripes * sizeof(int));
	if (info->lti_ea_buf.lb_len < sizeof(int) * stripes) {
		CERROR("can't allocate memory for tgt-in-use array\n");
		return -ENOMEM;
	}
	memset(info->lti_ea_store, -1, sizeof(int) * stripes);
	return 0;
}

/**
 * lod_qos_tgt_in_use() - Remember a target in the array of used targets.
 * @env: execution environment for this thread
 * @idx: index in the array
 * @tgt_idx: target index to mark as used
 *
 * Mark the given target as used for a new striping being created. The status
 * of an tgt in a striping can be checked with lod_qos_is_tgt_used().
 */
static inline void lod_qos_tgt_in_use(const struct lu_env *env,
				      int idx, int tgt_idx)
{
	struct lod_thread_info *info = lod_env_info(env);
	int *tgts = info->lti_ea_buf.lb_buf;

	LASSERT(info->lti_ea_buf.lb_len >= idx * sizeof(int));
	tgts[idx] = tgt_idx;
}

/**
 * lod_qos_is_tgt_used() - Check is tgt used in a striping.
 * @env: execution environment for this thread
 * @tgt_idx: target index to check
 * @stripes: the number of items used in the array already
 *
 * Checks whether tgt with the given index is marked as used in the temporary
 * array (see lod_qos_tgt_in_use()).
 *
 * Return:
 * * %0 not used
 * * %1 used
 */
static int lod_qos_is_tgt_used(const struct lu_env *env, int tgt_idx,
			       __u32 stripes)
{
	struct lod_thread_info *info = lod_env_info(env);
	int *tgts = info->lti_ea_buf.lb_buf;
	__u32 j;

	for (j = 0; j < stripes; j++) {
		if (tgts[j] == tgt_idx)
			return 1;
	}
	return 0;
}

static inline bool
lod_obj_is_ost_use_skip_cb(const struct lu_env *env, struct lod_object *lo,
			   int comp_idx, struct lod_obj_stripe_cb_data *data)
{
	struct lod_layout_component *comp = &lo->ldo_comp_entries[comp_idx];

	return comp->llc_ost_indices == NULL;
}

static inline int
lod_obj_is_ost_use_cb(const struct lu_env *env, struct lod_object *lo,
		      int comp_idx, struct lod_obj_stripe_cb_data *data)
{
	struct lod_layout_component *comp = &lo->ldo_comp_entries[comp_idx];
	int i;

	for (i = 0; i < comp->llc_stripe_count; i++) {
		if (comp->llc_ost_indices[i] == data->locd_ost_index) {
			data->locd_ost_index = -1;
			return -EEXIST;
		}
	}

	return 0;
}

/**
 * lod_comp_is_ost_used() - Check is OST used in a composite layout
 * @env: execution environment
 * @lo: lod object
 * @ost: OST target index to check
 *
 * Return:
 * * %false not used
 * * %true used
 */
static inline bool lod_comp_is_ost_used(const struct lu_env *env,
				       struct lod_object *lo, int ost)
{
	struct lod_obj_stripe_cb_data data = { { 0 } };

	data.locd_ost_index = ost;
	data.locd_comp_skip_cb = lod_obj_is_ost_use_skip_cb;
	data.locd_comp_cb = lod_obj_is_ost_use_cb;

	(void)lod_obj_for_each_stripe(env, lo, NULL, &data);

	return data.locd_ost_index == -1;
}

static inline void lod_avoid_update(struct lod_object *lo,
				    struct lod_avoid_guide *lag)
{
	if (!lod_is_flr(lo))
		return;

	lag->lag_ost_avail--;
}

/*
 * whether the other mirrors of a layout use some of the servers, but not
 * all of them, so that the ones they don't use can be preferred
 */
static bool lod_oss_avoid_some(const struct lu_env *env,
			       struct lu_tgt_descs *ltd)
{
	struct lod_avoid_guide *lag = &lod_env_info(env)->lti_avoid;
	struct lu_svr_qos *lsq;
	int count = 0;

	if (!lag->lag_oaa_count)
		return false;
	list_for_each_entry(lsq, &ltd->ltd_qos.lq_svr_list, lsq_svr_list)
		if (++count > lag->lag_oaa_count)
			return true;
	return false;
}

/* whether the other mirrors of the layout already use the OSS of @ost */
static bool lod_oss_avoided(const struct lu_env *env,
			    struct lod_tgt_desc *ost)
{
	struct lod_avoid_guide *lag = &lod_env_info(env)->lti_avoid;
	int i;

	for (i = 0; i < lag->lag_oaa_count; i++)
		if (lag->lag_oss_avoid_array[i] == ost->ltd_qos.ltq_svr->lsq_id)
			return true;
	return false;
}

/* whether to try the next OST of a failure domain for this stripe */
static bool lod_fdom_tgt_skip(const struct lu_env *env, struct lod_device *m,
			      __u32 ost_idx, int stripe_idx, bool oss_avoid)
{
	return lod_qos_is_tgt_used(env, ost_idx, stripe_idx) ||
	       (oss_avoid && test_bit(ost_idx, m->lod_ost_bitmap) &&
		lod_oss_avoided(env, OST_TGT(m, ost_idx)));
}

static inline bool lod_should_avoid_ost(struct lod_object *lo,
					struct lod_avoid_guide *lag,
					__u32 index)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_tgt_desc *ost = OST_TGT(lod, index);
	struct lu_svr_qos *lsq = ost->ltd_qos.ltq_svr;
	bool used = false;
	int i;

	if (!test_bit(index, lod->lod_ost_bitmap)) {
		CDEBUG(D_OTHER, "OST%d: been used in conflicting mirror component\n",
		       index);
		return true;
	}

	/**
	 * we've tried our best, all available OSTs have been used in
	 * overlapped components in the other mirror
	 */
	if (lag->lag_ost_avail == 0)
		return false;

	/* check OSS use */
	for (i = 0; i < lag->lag_oaa_count; i++) {
		if (lag->lag_oss_avoid_array[i] == lsq->lsq_id) {
			used = true;
			break;
		}
	}
	/**
	 * if the OSS which OST[index] resides has not been used, we'd like to
	 * use it
	 */
	if (!used)
		return false;

	/* if the OSS has been used, check whether the OST has been used */
	if (!test_bit(index, lag->lag_ost_avoid_bitmap))
		used = false;
	else
		CDEBUG(D_OTHER, "OST%d: been used in conflicting mirror component\n",
		       index);
	return used;
}

/**
 * lod_tgt_pool_discon() - Check if a target of a pool is disconnected
 * @ltd: target descriptors
 * @pool: pool of targets
 *
 * An inactive target whose OSP is disconnected or deactivated is left
 * out of the round-robin array, so the allocators don't see it, though
 * it may come back.
 *
 * Return: true if a target of @pool is disconnected
 */
static bool lod_tgt_pool_discon(struct lu_tgt_descs *ltd,
				const struct lu_tgt_pool *pool)
{
	unsigned int i;

	for (i = 0; i < pool->op_count; i++)
		if (test_bit(pool->op_array[i], ltd->ltd_tgt_bitmap) &&
		    LTD_TGT(ltd, pool->op_array[i])->ltd_discon)
			return true;

	return false;
}

static int lod_check_and_reserve_ost(const struct lu_env *env,
				     struct lod_object *lo,
				     struct lod_layout_component *lod_comp,
				     __u32 ost_idx, __u32 speed, __u32 *s_idx,
				     struct dt_object **stripe,
				     __u32 *ost_indices,
				     struct thandle *th,
				     bool *overstriped,
				     __u64 reserve)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_avoid_guide *lag = &lod_env_info(env)->lti_avoid;
	struct lu_tgt_desc *ost = OST_TGT(lod, ost_idx);
	struct dt_object   *o;
	__u32 stripe_idx = *s_idx;
	int rc;

	ENTRY;

	rc = lod_statfs_and_check(env, lod, &lod->lod_ost_descs, ost, reserve);
	/* the last, blocking pass may wait for a reconnecting OST */
	if (rc == -EAGAIN && speed == 2)
		rc = 0;
	if (rc)
		RETURN(rc);

	/*
	 * We expect number of precreated objects in f_ffree at
	 * the first iteration, skip OSPs with no objects ready
	 */
	if (ost->ltd_statfs.os_fprecreated == 0 && speed == 0) {
		CDEBUG(D_OTHER, "#%d: precreation is empty\n", ost_idx);
		RETURN(rc);
	}

	/*
	 * try to use another OSP if this one is degraded
	 */
	if (ost->ltd_statfs.os_state & OS_STATFS_DEGRADED && speed < 2) {
		CDEBUG(D_OTHER, "#%d: degraded\n", ost_idx);
		RETURN(rc);
	}

	/*
	 * Keeping a parity away from unrelated mirrors is only a preference:
	 * those are independent copies, so an OST shared with them costs this
	 * parity nothing.  Relax it on later passes rather than fail to
	 * allocate.  The caller has already kept it off its own data OSTs.
	 * An EC data component keeps the unique-OST rule on every pass: short
	 * of OSTs it shrinks its geometry rather than share.
	 */
	if (lod_comp->llc_cstripe_count &&
	    (speed == 0 || !(lod_comp->llc_flags & LCME_FL_PARITY)) &&
	    (lag->lag_ost_avail <= 0 ||
	     lod_should_avoid_ost(lo, lag, ost_idx))) {
		CDEBUG(D_OTHER,
		       "Skip conflicting OST%d because we want unique OSTs\n",
		       ost_idx);
		RETURN(rc);
	}

	/*
	 * try not allocate on OST which has been used by other
	 * component
	 */
	if (speed == 0 && lod_comp_is_ost_used(env, lo, ost_idx)) {
		CDEBUG(D_OTHER, "iter %d: OST%d used by other component\n",
		       speed, ost_idx);
		RETURN(rc);
	}

	/**
	 * try not allocate OSTs used by conflicting component of other mirrors
	 * for the first and second time.
	 */
	if (speed < 2 && lod_should_avoid_ost(lo, lag, ost_idx)) {
		CDEBUG(D_OTHER, "iter %d: OST%d used by conflicting mirror component\n",
			  speed, ost_idx);
		RETURN(rc);
	}

	/*
	 * do not put >1 objects on a single OST, except for overstriping.
	 * EC components reuse OSTs only in lod_ec_add_data() and
	 * lod_ec_add_parities(), which keep each raid set on distinct OSTs
	 * as long as the stripes placed here are.
	 */
	if (lod_qos_is_tgt_used(env, ost_idx, stripe_idx)) {
		if (lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING &&
		    !lod_comp->llc_cstripe_count)
			*overstriped = true;
		else
			RETURN(rc);
	}

	o = lod_qos_declare_object_on(env, lod, ost_idx, (speed > 1), th);
	if (IS_ERR(o)) {
		CDEBUG(D_OTHER, "can't declare new object on #%u: %d\n",
		       ost_idx, (int) PTR_ERR(o));
		rc = PTR_ERR(o);
		RETURN(rc);
	}

	/*
	 * We've successfully declared (reserved) an object
	 */
	lod_avoid_update(lo, lag);
	lod_qos_tgt_in_use(env, stripe_idx, ost_idx);
	stripe[stripe_idx] = o;
	ost_indices[stripe_idx] = ost_idx;
	CFS_FAIL_TIMEOUT(OBD_FAIL_MDS_LOV_CREATE_RACE, 2);
	stripe_idx++;
	*s_idx = stripe_idx;

	RETURN(rc);
}

/**
 * lod_ec_data_range_for_parity() - Map a parity index to its data range.
 * @sc: split information
 * @parity_comp: the current parity comp.
 * @idx: current number of found/selected OSTs in parity_comp
 * @start: index into the *data* component's llc_ost_indices[] where the
 *	   raid set covering @idx starts
 * @num: number of OSTs in that raid set of the data component
 *
 * @idx indexes into @parity_comp, but the returned @start/@num describe
 * the range of the *linked data component* occupied by the same raid
 * set, not a range within @parity_comp itself.
 *
 * Return: index of the raidset that @idx falls into.
 */
static int lod_ec_data_range_for_parity(struct ec_split_comp *sc,
					struct lod_layout_component *parity_comp,
					int idx, int *start, int *num)
{
	unsigned int k;
	int cur_rs;

	cur_rs = idx / parity_comp->llc_cstripe_count;
	*start = ec_raidset_first(sc, cur_rs, &k);
	*num = k;

	return cur_rs;
}

/**
 * lod_ec_ost_conflicts() - Check an OST against the stripes of a raid set
 * @lod: LOD device
 * @ost_idx: index of the OST candidate
 * @indices: OST indices of the stripes to check against
 * @count: number of entries in @indices
 * @fdom: also check the failure domain of @ost_idx
 *
 * Return: true if @ost_idx, or with @fdom its non-zero failure domain, is
 *	   already used by one of the stripes in @indices
 */
static bool lod_ec_ost_conflicts(struct lod_device *lod, __u32 ost_idx,
				 const __u32 *indices, int count, bool fdom)
{
	__u32 domain = OST_TGT(lod, ost_idx)->ltd_qos.ltq_failure_domain;
	int i;

	for (i = 0; i < count; i++) {
		if (indices[i] == ost_idx)
			return true;
		/* data read from disk may be on an OST that is gone */
		if (fdom && domain &&
		    indices[i] < lod->lod_ost_descs.ltd_tgts_size &&
		    test_bit(indices[i], lod->lod_ost_bitmap) &&
		    OST_TGT(lod, indices[i])->ltd_qos.ltq_failure_domain ==
		    domain)
			return true;
	}

	return false;
}

/**
 * lod_ec_parity_ost_usable() - Check an OST as RR and QoS would for parity
 * @env: execution environment for this thread
 * @lo: LOD object
 * @ost_idx: index of the OST candidate
 * @reserve: space to reserve on the OST
 * @slow: allow what the slowest RR pass allows
 *
 * Return: true if the allocators would use @ost_idx, false if
 *	   lod_statfs_and_check() rejects it, unless @slow and it is only
 *	   reconnecting, or, unless @slow, it is short of precreated objects
 *	   or degraded
 */
static bool lod_ec_parity_ost_usable(const struct lu_env *env,
				     struct lod_object *lo, __u32 ost_idx,
				     __u64 reserve, bool slow)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_tgt_desc *ost = OST_TGT(lod, ost_idx);
	int rc;

	if (CFS_FAIL_CHECK(OBD_FAIL_MDS_OSC_PRECREATE) && ost_idx == 0)
		return false;
	rc = lod_statfs_and_check(env, lod, &lod->lod_ost_descs, ost, reserve);
	/* the slowest RR pass also uses a reconnecting OST */
	if (rc && !(slow && rc == -EAGAIN))
		return false;
	if (slow)
		return true;

	return ost->ltd_statfs.os_fprecreated &&
	       !(ost->ltd_statfs.os_state & OS_STATFS_DEGRADED);
}

static bool lod_fdom_check_flr_allowed(struct lod_object *lo,
				       struct lod_tgt_desc *ost,
				       __u32 nfound, __u32 *ost_indices,
				       struct lod_layout_component *lod_comp,
				       struct lod_layout_component *linked);

/* whether a component other than @data and @parity has a stripe on the OST */
static bool lod_ec_ost_used_elsewhere(struct lod_object *lo, __u32 ost_idx,
				      struct lod_layout_component *data,
				      struct lod_layout_component *parity)
{
	struct lod_layout_component *comp;
	int i, j;

	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		comp = &lo->ldo_comp_entries[i];
		if (comp == data || comp == parity || !comp->llc_ost_indices)
			continue;
		for (j = 0; j < comp->llc_stripe_count; j++)
			if (comp->llc_ost_indices[j] == ost_idx)
				return true;
	}

	return false;
}

/**
 * lod_ec_add_parities() - Add additional parity OSTs to parity_comp.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @th: transaction handle
 * @nfound: current number of found/selected OSTs in parity_comp
 * @sc: split information
 * @data_comp: the data component which has already been allocated OSTs
 * @parity_comp: the current parity comp.
 * @pool_osts: OSTs of the pool of @parity_comp, locked by the caller, or
 *	       NULL for all OSTs
 * @reserve: space to reserve on each OST
 * @stripe: striping created
 * @ost_indices: ost indices of striping created
 * @overstriped: set if the complete @parity_comp has two stripes on one OST
 * @can_block: also wait for objects to be precreated
 *
 * Fill the remaining parity stripes of a multi-raid-set EC layout when the
 * allocator is short of unique targets.  The allocator tries each OST only
 * for the raid set it is placing parity for at the time, and with -c never
 * an OST with data, so an OST that is in a domain of one raid set is not
 * tried again for the next one.  Try every OST for each raid set: first
 * those no component of the file uses and mirror avoidance allows, then
 * those with the data, then the parity, of other raid sets, and last those
 * used by other components or mirrors, so that losing one OST costs the
 * stripes of only one mirror where possible, each only if it has
 * precreated objects and is not degraded.  Last, with @can_block, like the
 * slowest RR pass, also try the OSTs that are reconnecting, degraded or
 * short of precreated objects, waiting for objects to be precreated.  An
 * OST whose object can not be declared is not tried again in this call, or
 * only once more when waiting is allowed.
 *
 * A raid set may not use an OST, or a non-zero failure domain, of its own
 * data or parity stripes, see failure-domain.txt 3.1, nor a domain of an
 * overlapping component of another mirror, see 3.2.  Other raid sets may
 * share them, so as long as the failure domains (or OSTs, without domains)
 * that other mirrors leave free fit the largest raid set, see
 * lod_ec_fit_fdoms(), every raid set can get its parity stripes.
 *
 * Return: number of stripes found for @parity_comp
 */
static __u32 lod_ec_add_parities(const struct lu_env *env,
				 struct lod_object *lo, struct thandle *th,
				 __u32 nfound, struct ec_split_comp *sc,
				 struct lod_layout_component *data_comp,
				 struct lod_layout_component *parity_comp,
				 struct lu_tgt_pool *pool_osts, __u64 reserve,
				 struct dt_object **stripe, __u32 *ost_indices,
				 bool *overstriped, bool can_block)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_avoid_guide *lag = &lod_env_info(env)->lti_avoid;
	__u32 *data = data_comp->llc_ost_indices;
	unsigned long *failed = NULL, *failed_wait = NULL;
	unsigned long *in_data = NULL, *in_parity = NULL;
	int pass, npass, start, num, cur_rs, first;
	unsigned int words;
	bool reused = false;
	bool on_parity = false;
	bool on_data;
	struct dt_object *o;
	__u32 i, n, ost_idx;

	if (IS_ERR_OR_NULL(lod))
		return nfound;

	if (!data_comp->llc_stripes_allocated ||
	    !parity_comp->llc_cstripe_count)
		return nfound;

	/* the caller's lod_getref() keeps ltd_tgts_size from changing */
	n = pool_osts ? pool_osts->op_count : lod->lod_ost_descs.ltd_tgts_size;
	if (!n)
		return nfound;
	/*
	 * declares that failed without, and with waiting for objects, and
	 * the OSTs with data, and with parity, so wide layouts need no scans
	 */
	words = BITS_TO_LONGS(lod->lod_ost_descs.ltd_tgts_size);
	OBD_ALLOC_PTR_ARRAY(failed, 4 * words);
	if (failed) {
		failed_wait = failed + words;
		in_data = failed + 2 * words;
		in_parity = failed + 3 * words;
		/* data read from disk may be on an OST that is gone */
		for (i = 0; i < data_comp->llc_stripe_count; i++)
			if (data[i] < lod->lod_ost_descs.ltd_tgts_size)
				set_bit(data[i], in_data);
		for (i = 0; i < nfound; i++)
			if (ost_indices[i] < lod->lod_ost_descs.ltd_tgts_size)
				set_bit(ost_indices[i], in_parity);
	}
	/* without the bitmaps a failing OST would block once per stripe */
	npass = can_block && failed ? 5 : 4;

	while (nfound < parity_comp->llc_stripe_count) {
		cur_rs = lod_ec_data_range_for_parity(sc, parity_comp,
						      nfound, &start, &num);
		first = cur_rs * parity_comp->llc_cstripe_count;
		o = NULL;
		for (pass = 0; pass < npass && !o; pass++) {
			for (i = 0; i < n; i++) {
				/* spread the stripes over the OSTs */
				ost_idx = (i + nfound) % n;
				if (pool_osts)
					ost_idx = pool_osts->op_array[ost_idx];
				if (!test_bit(ost_idx, lod->lod_ost_bitmap) ||
				    !OST_TGT(lod, ost_idx)->ltd_active)
					continue;
				if (failed && test_bit(ost_idx, pass < 4 ?
						       failed : failed_wait))
					continue;
				/* the stripes of this raid set */
				if (lod_ec_ost_conflicts(lod, ost_idx,
							 data + start, num,
							 true) ||
				    lod_ec_ost_conflicts(lod, ost_idx,
							 ost_indices + first,
							 nfound - first, true))
					continue;
				/* OSTs with parity of other raid sets */
				on_parity = in_parity ?
					test_bit(ost_idx, in_parity) :
					lod_ec_ost_conflicts(lod, ost_idx,
							     ost_indices,
							     nfound, false);
				if (pass < 2 && on_parity)
					continue;
				/* OSTs with data of the other raid sets */
				on_data = in_data ? test_bit(ost_idx, in_data) :
					  lod_ec_ost_conflicts(lod, ost_idx,
						data, data_comp->llc_stripe_count,
						false);
				if (pass < 1 && on_data)
					continue;
				/*
				 * OSTs used by other components or mirrors, but
				 * not the data this parity protects, which mirror
				 * avoidance counts as another mirror
				 */
				if (pass < 3 &&
				    (lod_ec_ost_used_elsewhere(lo, ost_idx,
							       data_comp,
							       parity_comp) ||
				     (!on_data &&
				      lod_should_avoid_ost(lo, lag, ost_idx))))
					continue;
				if (lo->ldo_mirror_count > 1 &&
				    !lod_fdom_check_flr_allowed(lo,
						OST_TGT(lod, ost_idx), nfound,
						ost_indices, parity_comp,
						data_comp))
					continue;
				if (!lod_ec_parity_ost_usable(env, lo, ost_idx,
							      reserve,
							      pass == 4))
					continue;

				o = lod_qos_declare_object_on(env, lod,
							      ost_idx,
							      pass == 4, th);
				if (!IS_ERR(o))
					break;
				CDEBUG(D_OTHER,
				       "can't declare object on #%u: %d\n",
				       ost_idx, (int)PTR_ERR(o));
				if (failed)
					set_bit(ost_idx, pass < 4 ?
						failed : failed_wait);
				o = NULL;
			}
		}
		if (!o)
			break;

		/* another raid set has parity on this OST */
		if (on_parity)
			reused = true;
		if (in_parity)
			set_bit(ost_idx, in_parity);
		stripe[nfound] = o;
		ost_indices[nfound] = ost_idx;
		nfound++;
	}

	/* only an allocation that is kept may have stripes on one OST */
	if (reused && nfound == parity_comp->llc_stripe_count) {
		parity_comp->llc_pattern |= LOV_PATTERN_OVERSTRIPING;
		*overstriped = true;
	}
	if (failed)
		OBD_FREE_PTR_ARRAY(failed, 4 * words);

	return nfound;
}

/**
 * lod_ec_check_data_usable() - Checks if a OST conflicts with data comp
 * @lo: LOD object
 * @idx: index of OST candidate
 * @nfound: current number of found/selected OSTs in lod_comp
 * @sc: split information
 * @data_comp: the data component which has already been allocated OSTs
 * @parity_comp: the current parity comp.
 *
 * This function is used when trying to add stripes to a parity component.
 * It verifies that the current candidate idx is not already used in the
 * corresponding data stripe set / raid set. Failure domain collisions
 * between @idx and the data component are already checked by
 * lod_fdom_check_ec_allowed(), which is called before this function at
 * both call sites, so that check is not duplicated here.
 */
static bool lod_ec_check_data_usable(struct lod_object *lo,
				     __u32 idx, __u32 nfound,
				     struct ec_split_comp *sc,
				     struct lod_layout_component *data_comp,
				     struct lod_layout_component *parity_comp)
{
	int start, num;
	int i;

	if (!data_comp->llc_stripes_allocated ||
	    !parity_comp->llc_cstripe_count)
		return true;

	if (parity_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING) {
		/*
		 * Find the current raid set for nfound and the indices
		 * spanned by it.
		 */
		lod_ec_data_range_for_parity(sc, parity_comp,
					     nfound, &start, &num);
	} else {
		/* Can not reuse any OST from data comp */
		start = 0;
		num = data_comp->llc_stripe_count;
	}

	for (i = start; i < start + num; i++) {
		if (data_comp->llc_ost_indices[i] == idx)
			return false;
	}
	return true;
}

/**
 * lod_ec_comp_raidset_range() - Find raid-set bounds for stripe @nfound
 * @lod_comp: component.
 * @sc: split information
 * @nfound: index of the stripe to find the raidset for.
 * @start: index where the raidset starts
 * @num: number of stripes in the raidset
 *
 * Unlike lod_ec_data_range_for_parity(), @nfound and the returned
 * @start/@num both refer to @lod_comp itself (data or parity, whichever
 * is passed in) - not to a different, linked component.
 *
 * For a data component the split may mix esc_k0 and esc_k1 sized sets,
 * see ec_stripe_to_raidset().
 *
 * Parity components have one fixed-size block of llc_cstripe_count stripes
 * per raid set, so a simple division is enough.
 *
 * Return: index of the raidset that @nfound belongs to.
 */
static int lod_ec_comp_raidset_range(struct lod_layout_component *lod_comp,
				    struct ec_split_comp *sc, __u32 nfound,
				    int *start, int *num)
{
	unsigned int first;
	unsigned int k;
	int cur_rs;

	if (!(lod_comp->llc_flags & LCME_FL_PARITY)) {
		/*
		 * Data: --ec 3+2 -C 7 -> n0=1 k0=3, n1=2 k1=2 so sets are
		 * [0-2] [3-4] [5-6]; nfound=5 is set 2, not set 1.
		 */
		cur_rs = ec_stripe_to_raidset(sc, nfound, &first, &k);
		*start = first;
		*num = k;
	} else {
		/* Parity: every raid set has llc_cstripe_count stripes */
		cur_rs = nfound / lod_comp->llc_cstripe_count;
		*start = cur_rs * lod_comp->llc_cstripe_count;
		*num = lod_comp->llc_cstripe_count;
	}

	return cur_rs;
}

/**
 * lod_fdom_check_ec_allowed() - Checks if an OST is allowed
 * @lo: LOD object
 * @ost: OST candidate to check if allowed
 * @nfound: current number of found/selected OSTs in lod_comp
 * @ost_indices: array of already selected OSTs to check against
 * @sc: split information
 * @data_comp: linked data component already allocated (NULL when
 *             allocating a data component; set when allocating parity)
 * @lod_comp: component currently being allocated (data or parity)
 *
 * Called while selecting stripes for an EC data or parity component.
 * It verifies that the failure domain of the candidate is not used by
 * another stripe of the same raid set, in @lod_comp and (when @data_comp
 * is non-NULL) in the linked data component.  Different raid sets may
 * share a domain, since each raid set is protected on its own.
 *
 * Without overstriping, a data component that is short of OSTs is split
 * into raid sets again after its stripes are placed, see
 * lod_ec_shrink_data_geometry().  The data stripes are then kept in
 * different domains within a sliding window of consecutive stripes as
 * long as the largest raid set ec_split_stripes() can make, which is 3
 * stripes when K is 2, or a single raid set of up to EC_MIN_SPLIT_SIZE - 1
 * stripes for a small component unless K is 1, so that every raid set of
 * the new split is in different domains too.
 *
 * Return: true if the failure domain of @ost may be used, false if it
 *	   would collide with an existing stripe.
 */
static bool lod_fdom_check_ec_allowed(struct lod_object *lo,
				      struct lod_tgt_desc *ost,
				      __u32 nfound, __u32 *ost_indices,
				      struct ec_split_comp *sc,
				      struct lod_layout_component *data_comp,
				      struct lod_layout_component *lod_comp)
{
	int start, num;
	int i;
	struct lod_tgt_desc *tmp_ost;
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);

	if (IS_ERR_OR_NULL(lod))
		return true;

	/* if no failure domain specified then allow it */
	if (!ost->ltd_qos.ltq_failure_domain)
		return true;

	if (!data_comp && lod_comp->llc_dstripe_count &&
	    !(lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING)) {
		if (lod_comp->llc_dstripe_count == 1)
			num = 1;
		else
			num = max_t(int, lod_comp->llc_dstripe_count,
				    min_t(int, lod_comp->llc_stripe_count,
					  EC_MIN_SPLIT_SIZE - 1));
		start = max_t(int, nfound - num + 1, 0);
		num = nfound - start;
	} else {
		lod_ec_comp_raidset_range(lod_comp, sc, nfound, &start, &num);
	}
	for (i = start; i < start + num && i < nfound; i++) {
		tmp_ost = OST_TGT(lod, ost_indices[i]);
		if (ost->ltd_qos.ltq_failure_domain ==
		    tmp_ost->ltd_qos.ltq_failure_domain)
			return false;
	}

	/*
	 * Use llc_stripe_count (stripes actually placed), not
	 * llc_stripes_allocated (array capacity). The unused tail of
	 * llc_ost_indices[] is zeroed and would otherwise look like OST 0.
	 */
	if (data_comp) {
		lod_ec_data_range_for_parity(sc, lod_comp, nfound, &start,
					     &num);
		for (i = start; i < start + num &&
		     i < data_comp->llc_stripe_count; i++) {
			tmp_ost = OST_TGT(lod, data_comp->llc_ost_indices[i]);
			if (ost->ltd_qos.ltq_failure_domain ==
			    tmp_ost->ltd_qos.ltq_failure_domain)
				return false;
		}
	}
	return true;
}

/**
 * lod_comp_find_linked() - Find the data/parity component linked to @comp.
 * @lo: LOD object
 * @comp: an EC data or parity component
 *
 * A data component and its parity component are paired via their
 * "mirror_link_id". It is either a link id (both comps share the same id) or
 * a mirror id (each comp's "mirror_link_id" points to the other's mirror id);
 * the llapi initially assigns the link id and lod_bind_data_parity() later
 * resolves it to the permanent mirror id. Linked comps cover the same extent.
 *
 * Return: the linked component of the opposite kind, or NULL if none found.
 */
struct lod_layout_component *
lod_comp_find_linked(struct lod_object *lo, struct lod_layout_component *comp)
{
	bool is_link_id = comp->llc_flags & LCME_FL_IS_LINK_ID;
	bool is_parity = comp->llc_flags & LCME_FL_PARITY;
	int j;

	/* a plain (non-EC) component has no linked component */
	if ((!is_parity && !comp->llc_dstripe_count) ||
	    !comp->llc_mirror_link_id)
		return NULL;

	for (j = 0; j < lo->ldo_comp_cnt; j++) {
		struct lod_layout_component *tmp = &lo->ldo_comp_entries[j];
		bool tmp_is_parity = tmp->llc_flags & LCME_FL_PARITY;
		__u16 link_id;

		/* the linked comp is of the opposite kind (data/parity) */
		if (is_parity == tmp_is_parity)
			continue;

		/* resolve the candidate's link id for the comparison */
		if (is_link_id) {
			if (!(tmp->llc_flags & LCME_FL_IS_LINK_ID))
				continue;
			link_id = tmp->llc_mirror_link_id;
		} else {
			link_id = mirror_id_of(tmp->llc_id);
		}

		/* linked comps share a link id and cover the same extent */
		if (link_id == comp->llc_mirror_link_id &&
		    lu_extent_is_equal(&tmp->llc_extent, &comp->llc_extent))
			return tmp;
	}

	return NULL;
}

/**
 * lod_ec_shrink_count() - Count of data stripes an EC layout shrinks to
 * @nfound: data stripes placed
 * @orig: data stripes of the layout
 * @k: K of the layout, may be reduced
 * @kmax: most data stripes a raid set may have
 * @sc: returns the raid sets of the new count
 *
 * Deliberately conservative: keep raid sets to the largest one that was
 * fitted, since the parity of a larger raid set needs more OSTs or domains
 * than lod_ec_fit_fdoms() checked.  Use that as K if a single raid set of
 * @k would be larger, and leave out stripes until the raid sets are no
 * larger, e.g. one more if K is 2 and the count is odd.
 *
 * Return: the new count, or 0 if it is less than 3/4 of @orig
 */
static __u32 lod_ec_shrink_count(__u32 nfound, __u32 orig, __u32 *k,
				 int kmax, struct ec_split_comp *sc)
{
	__u32 count = nfound;

	ec_split_stripes(count, *k, sc);
	if (sc->esc_k0 > kmax && *k > kmax) {
		*k = kmax;
		ec_split_stripes(count, *k, sc);
	}
	while (sc->esc_k0 > kmax && count > 1) {
		count--;
		ec_split_stripes(count, *k, sc);
	}

	/* keep 3/4 of the stripes, as the allocators require to shrink */
	return count < orig - orig / 4 ? 0 : count;
}

/**
 * lod_ec_shrink_data_geometry() - Shrink EC data layout to @nfound OSTs.
 * @env: execution environment
 * @lo: LOD object
 * @nfound: number of unique OSTs already allocated
 * @data_comp: EC-protected data component being allocated
 * @sc: raid-set split describing the current layout (updated in place)
 * @stripe: OST objects allocated for @data_comp
 *
 * When not enough unique OSTs are available for the requested data stripe
 * count, resplit the layout for @nfound stripes with ec_split_stripes(), the
 * same split that clients compute from the layout.  This avoids failing create
 * when some OSTs are offline for a multi-raidset EC layout without
 * overstriping.
 *
 * lod_ec_fit_fdoms() checked that the raid sets of @sc fit into the failure
 * domains, so no raid set may get more data stripes than the largest one in
 * @sc, see lod_ec_shrink_count().  If that leaves fewer than 3/4 of the
 * stripes, the layout is not shrunk.  The objects of stripes left out are
 * released.  A parity component that is already placed keeps its raid sets,
 * so the data component is not shrunk then.
 *
 * Objects already placed in stripe[0..nfound) form a dense prefix of the
 * layout, so no objects need to move after reducing the total stripe count.
 *
 * Return: new stripe count (<= @nfound) if the layout can be shrunk to fit,
 *         otherwise the original stripe count (caller should still fail).
 */
static __u32 lod_ec_shrink_data_geometry(const struct lu_env *env,
					 struct lod_object *lo, __u32 nfound,
					 struct lod_layout_component *data_comp,
					 struct ec_split_comp *sc,
					 struct dt_object **stripe)
{
	struct lod_layout_component *parity;
	__u32 stripe_count = data_comp->llc_stripe_count;
	__u32 suggested = data_comp->llc_dstripe_count;
	struct ec_split_comp orig_sc = *sc;
	int kmax = sc->esc_k0;
	__u32 orig = stripe_count;
	__u32 i;

	/* without raid sets in @sc there is no K to keep the new split to */
	if (nfound == 0 || nfound >= stripe_count || suggested == 0 ||
	    kmax < 1)
		return stripe_count;

	/* a placed parity has its raid sets, but llapi places it after data */
	parity = lod_comp_find_linked(lo, data_comp);
	if (parity && parity->llc_stripe)
		return stripe_count;

	stripe_count = lod_ec_shrink_count(nfound, orig, &suggested, kmax, sc);
	if (!stripe_count) {
		*sc = orig_sc;
		return orig;
	}

	if (suggested != data_comp->llc_dstripe_count) {
		data_comp->llc_dstripe_count = suggested;
		if (parity)
			parity->llc_dstripe_count = suggested;
	}

	for (i = stripe_count; i < nfound; i++) {
		dt_object_put(env, stripe[i]);
		stripe[i] = NULL;
	}

	CDEBUG(D_OTHER,
	       "EC data geometry shrunk %u -> %u stripes (n0=%d k0=%d n1=%d k1=%d) to fit %u OSTs\n",
	       orig, stripe_count, sc->esc_n0, sc->esc_k0,
	       sc->esc_n1, sc->esc_k1, nfound);

	data_comp->llc_stripe_count = stripe_count;
	return stripe_count;
}

/**
 * lod_fdom_check_flr_allowed() - Checks if an OST is allowed
 * @lo: LOD object
 * @ost: OST candidate to check if allowed
 * @nfound: current number of found/selected OSTs in lod_comp
 * @ost_indices: array of already selected OSTs to check against
 * @lod_comp: the component currently being allocated (data or parity)
 * @linked_comp: the data/parity component linked to @lod_comp, as
 *		 returned by lod_comp_find_linked(lo, lod_comp). This is
 *		 loop-invariant for the whole allocation, so callers that
 *		 invoke this once per OST candidate should resolve it once
 *		 up front rather than recomputing it on every call.
 *
 * This function is used when trying to add stripes to an FLR
 * data/parity component (including multi-mirror EC).
 *
 * Return: true if the failure domain of @ost may be used, false if it
 *	   would collide with another stripe of @lod_comp or an
 *	   overlapping component in another mirror.
 */
static bool lod_fdom_check_flr_allowed(struct lod_object *lo,
				       struct lod_tgt_desc *ost,
				       __u32 nfound, __u32 *ost_indices,
				       struct lod_layout_component *lod_comp,
				       struct lod_layout_component *linked_comp)
{
	int i, j;
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_tgt_desc *tmp_ost;

	if (IS_ERR_OR_NULL(lod))
		return true;

	if (!ost->ltd_qos.ltq_failure_domain)
		return true;

	/*
	 * When overstriping is allowed we allow the same failure domain
	 * to be re-used within the same component but we do not allow
	 * re-use across different components/mirrors.  An EC component
	 * needs different domains only per raid set, which
	 * lod_fdom_check_ec_allowed() checks.
	 */
	if (!(lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING) &&
	    !lod_comp->llc_cstripe_count)
		for (i = 0; i < nfound; i++) {
			tmp_ost = OST_TGT(lod, ost_indices[i]);
			if (tmp_ost->ltd_qos.ltq_failure_domain &&
			    ost->ltd_qos.ltq_failure_domain ==
			    tmp_ost->ltd_qos.ltq_failure_domain)
				return false;
		}

	/*
	 * Check overlapping components in all the other mirrors.
	 * Mirror id is not known yet, so every other placed component
	 * whose extent overlaps is a candidate.
	 */
	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		struct lod_layout_component *tmp_comp;

		tmp_comp = &lo->ldo_comp_entries[i];
		if (lod_comp == tmp_comp || tmp_comp == linked_comp)
			continue;
		if (!lu_extent_is_overlapped(&tmp_comp->llc_extent,
					     &lod_comp->llc_extent) ||
		    !tmp_comp->llc_stripe)
			continue;
		if (!tmp_comp->llc_stripe_count)
			continue;
		/* Include EC (data/parity) components: llc_cstripe_count != 0.
		 * Skipping them left multi-mirror EC free to reuse domains.
		 * Use llc_stripe_count, not llc_stripes_allocated: unused
		 * llc_ost_indices[] slots are zero and would look like OST 0.
		 */
		for (j = 0; j < tmp_comp->llc_stripe_count; j++) {
			tmp_ost = OST_TGT(lod, tmp_comp->llc_ost_indices[j]);
			if (tmp_ost->ltd_qos.ltq_failure_domain &&
			    (tmp_ost->ltd_qos.ltq_failure_domain ==
			     ost->ltd_qos.ltq_failure_domain))
				return false;
		}
	}

	return true;
}

/**
 * lod_verify_ec_parity_comp() - Cross-check one instantiated EC parity comp
 * @lo: LOD object with parsed components
 * @comp: instantiated parity component of @lo
 *
 * A parity that still has linked data needs a bidirectional link via
 * lod_comp_find_linked(), inited data with matching k/p and stripe size,
 * and stripe count ec_raidset_count() * p. A released parity or data is
 * not checked at all.
 *
 * Return:
 * * %0 if @comp matches its data peer, has none, or is released
 * * %-EINVAL otherwise
 */
static int lod_verify_ec_parity_comp(struct lod_object *lo,
				     struct lod_layout_component *comp)
{
	struct lod_layout_component *data;
	struct ec_split_comp sc;
	unsigned int full;

	/* splitting or deleting its data mirror orphans a parity,
	 * which then has no data to check against
	 */
	data = comp->llc_mirror_link_id ? lod_comp_find_linked(lo, comp) : NULL;
	if (!data) {
		CDEBUG(D_LAYOUT, "EC parity %#x has no linked data\n",
		       comp->llc_id);
		return 0;
	}

	/* HSM release and swap keep INIT, but the objects are gone */
	if (data->llc_magic != LOV_MAGIC_FOREIGN &&
	    ((data->llc_pattern | comp->llc_pattern) &
	     LOV_PATTERN_F_RELEASED))
		return 0;

	if (lod_comp_find_linked(lo, data) != comp ||
	    !lod_comp_inited(data) ||
	    data->llc_magic == LOV_MAGIC_FOREIGN) {
		CDEBUG(D_LAYOUT,
		       "EC parity %#x has no usable linked data\n",
		       comp->llc_id);
		return -EINVAL;
	}

	if (data->llc_dstripe_count != comp->llc_dstripe_count ||
	    data->llc_cstripe_count != comp->llc_cstripe_count ||
	    (lov_pattern(data->llc_pattern) & LOV_PATTERN_MDT) ||
	    data->llc_stripe_size != comp->llc_stripe_size) {
		CDEBUG(D_LAYOUT,
		       "EC parity %#x k+p %u+%u stripe %u != data %#x k+p %u+%u stripe %u pattern %#x\n",
		       comp->llc_id, comp->llc_dstripe_count,
		       comp->llc_cstripe_count, comp->llc_stripe_size,
		       data->llc_id, data->llc_dstripe_count,
		       data->llc_cstripe_count, data->llc_stripe_size,
		       data->llc_pattern);
		return -EINVAL;
	}

	/* avoid % 0 in ec_split_stripes() */
	if (!comp->llc_dstripe_count || !comp->llc_cstripe_count) {
		CDEBUG(D_LAYOUT,
		       "EC parity %#x has zero k+p %u+%u\n",
		       comp->llc_id, comp->llc_dstripe_count,
		       comp->llc_cstripe_count);
		return -EINVAL;
	}

	if (!data->llc_stripe_count) {
		CDEBUG(D_LAYOUT, "EC data %#x has no stripes\n",
		       data->llc_id);
		return -EINVAL;
	}

	ec_split_stripes(data->llc_stripe_count,
			 comp->llc_dstripe_count, &sc);
	full = ec_raidset_count(&sc) * comp->llc_cstripe_count;
	if (comp->llc_stripe_count != full) {
		CDEBUG(D_LAYOUT,
		       "EC parity %#x count %u != %u for data count %u\n",
		       comp->llc_id, comp->llc_stripe_count, full,
		       data->llc_stripe_count);
		return -EINVAL;
	}

	return 0;
}

/**
 * lod_verify_ec_parity_comps() - Cross-check instantiated EC parity comps
 * @lo: LOD object with parsed components
 * @strict: fail on a mismatched parity, else only log it
 *
 * Check each instantiated parity with lod_verify_ec_parity_comp(). Run
 * strict on a LOV_MAGIC_DEFINED layout from replay, HSM release or swap
 * layouts (lod_use_defined_striping()), and lenient on one loaded from
 * disk (lod_parse_striping()), so a file with a bad parity can still be
 * opened, repaired or unlinked.
 *
 * Return:
 * * %0 if every instantiated parity matches its data peer, or !@strict
 * * %-EINVAL otherwise
 */
int lod_verify_ec_parity_comps(struct lod_object *lo, bool strict)
{
	int i;

	if (!lo->ldo_is_composite || !lo->ldo_comp_entries)
		return 0;

	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		struct lod_layout_component *comp = &lo->ldo_comp_entries[i];
		int rc;

		if (!(comp->llc_flags & LCME_FL_PARITY) ||
		    !lod_comp_inited(comp))
			continue;

		rc = lod_verify_ec_parity_comp(lo, comp);
		if (rc && strict)
			return rc;
	}

	return 0;
}

/**
 * lod_ec_add_data() - Add additional data OSTs to data_comp.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @th: transaction handle
 * @nfound: current number of found/selected OSTs in data_comp
 * @sc: split information
 * @data_comp: the current data comp.
 * @stripe: striping created
 * @ost_indices: ost indices of striping created
 * @overstriped: set (never cleared) if an OST was reused for @data_comp
 *
 * This function is used to fill the remaining OSTs for an ec protected
 * data component, data_comp, by reusing OSTs already selected earlier in
 * the layout (this is only called for overstriping, -C, where reusing an
 * OST is expected).
 *
 * Failure domains (non-zero) still may not repeat within the raid set
 * being filled - only across raid sets does -C allow a domain to repeat,
 * same as the checks in lod_fdom_check_ec_allowed() and
 * lod_ec_add_parities(). A reused OST whose failure domain collides with
 * one already placed in the target raid set is skipped.
 */
static __u32 lod_ec_add_data(const struct lu_env *env, struct lod_object *lo,
			     struct thandle *th,
			     __u32 nfound, struct ec_split_comp *sc,
			     struct lod_layout_component *data_comp,
			     struct dt_object **stripe,
			     __u32 *ost_indices, bool *overstriped)
{
	int pos, tries;
	int start, num, i;
	const __u32 nfound0 = nfound;
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct dt_object *o;
	struct lod_tgt_desc *ost1, *ost2;

	if (IS_ERR_OR_NULL(lod))
		return nfound;

	if (nfound == 0)
		return nfound;

	for (pos = 0, tries = 0;
	     nfound < data_comp->llc_stripe_count && tries < nfound0;
	     pos = (pos + 1) % nfound0, tries++) {
		ost1 = OST_TGT(lod, ost_indices[pos]);

		if (ost1->ltd_qos.ltq_failure_domain) {
			bool already_used = false;

			lod_ec_comp_raidset_range(data_comp, sc, nfound,
						  &start, &num);
			for (i = start; i < start + num && i < nfound; i++) {
				ost2 = OST_TGT(lod, ost_indices[i]);
				if (ost1->ltd_qos.ltq_failure_domain ==
				    ost2->ltd_qos.ltq_failure_domain) {
					already_used = true;
					break;
				}
			}
			if (already_used)
				continue;
		}

		o = lod_qos_declare_object_on(env, lod, ost_indices[pos],
					      true, th);
		if (IS_ERR(o)) {
			CDEBUG(D_OTHER, "can't declare object on #%u: %d\n",
			       ost_indices[pos], (int) PTR_ERR(o));
			return nfound;
		}
		stripe[nfound] = o;
		ost_indices[nfound] = ost_indices[pos];
		nfound++;
		tries = 0;
		*overstriped = true;
	}
	return nfound;
}

/**
 * lod_rr_key() - Key for the round-robin start index of a component
 * @env: execution environment for this thread
 * @lo: LOD object
 * @lod_comp: layout component to allocate
 * @lqr: round-robin state to allocate from
 * @cont: set if the previous allocation was for @lo with the same key
 *
 * Each stripe count and component extent has its own start index, see
 * lu_rr_start().  The mirrors and EC parity of the same extent share
 * the one of the first component with that extent, and when they are
 * allocated one after the other they continue from each other in the
 * round-robin array, which puts them on different OSSs.
 *
 * Return: key for lu_rr_start()
 */
static __u64 lod_rr_key(const struct lu_env *env, struct lod_object *lo,
			struct lod_layout_component *lod_comp,
			struct lu_qos_rr *lqr, bool *cont)
{
	const struct lu_fid *fid = lu_object_fid(&lo->ldo_obj.do_lu);
	struct lod_thread_info *info = lod_env_info(env);
	__u64 key = lod_comp->llc_extent.e_start;
	struct lod_layout_component *comp = lod_comp;

	if (lo->ldo_mirror_count > 1 || lod_comp->llc_cstripe_count ||
	    lod_comp->llc_flags & LCME_FL_PARITY) {
		/* not a DoM component, which has no OST stripes */
		for (comp = lo->ldo_comp_entries; comp < lod_comp; comp++)
			if (comp->llc_extent.e_start == key &&
			    !(lov_pattern(comp->llc_pattern) & LOV_PATTERN_MDT))
				break;
	}
	key += comp->llc_stripe_count;

	*cont = lu_fid_eq(&info->lti_rr_fid, fid) &&
		info->lti_rr_lqr == lqr && info->lti_rr_key == key;
	info->lti_rr_fid = *fid;
	info->lti_rr_lqr = lqr;
	info->lti_rr_key = key;

	return key;
}

/*
 * An EC -c data component with too few OSTs for the stripes placed to be
 * shrunk, see lod_ec_shrink_count(), so RR tries slower OSTs first, such as
 * those with no precreated objects yet.
 */
static bool lod_ec_rr_short(struct lod_layout_component *lod_comp,
			    struct ec_split_comp *sc, __u32 nfound,
			    bool overstriping)
{
	__u32 k = lod_comp->llc_dstripe_count;
	struct ec_split_comp tmp;

	if (!lod_comp->llc_cstripe_count || overstriping || !k ||
	    (lod_comp->llc_flags & LCME_FL_PARITY) || sc->esc_k0 < 1 ||
	    !nfound || nfound >= lod_comp->llc_stripe_count)
		return false;

	return !lod_ec_shrink_count(nfound, lod_comp->llc_stripe_count, &k,
				    sc->esc_k0, &tmp);
}

/**
 * lod_ost_alloc_rr() - Allocate a striping using round-robin algorithm.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @stripe: striping created [out]
 * @ost_indices: ost indices of striping created [out]
 * @flags: allocation flags (0 or LOD_USES_DEFAULT_STRIPE)
 * @th: transaction handle
 * @comp_idx: index of ldo_comp_entries
 * @reserve: space to reserve on the target device
 * @sc: split_stripes
 * @data_comp: data component if this is a parity. NULL otherwise
 *
 * Allocates a new striping using round-robin algorithm. The function refreshes
 * all the internal structures (statfs cache, array of available OSTs sorted
 * with regard to OSS, etc). The number of stripes required is taken from the
 * object (must be prepared by the caller), but can change if the flag
 * LOD_USES_DEFAULT_STRIPE is supplied. The caller should ensure nobody else
 * is trying to create a striping on the object in parallel. All the internal
 * structures (like pools, etc) are protected and no additional locking is
 * required. The function succeeds even if a single stripe is allocated. To save
 * time we give priority to targets which already have objects precreated.
 * Full OSTs are skipped (see lod_qos_dev_is_full() for the details).
 *
 * Return:
 * * %0 on success
 * * %-ENOSPC if not enough OSTs are found
 * * %negative negated errno for other failures
 */
static int lod_ost_alloc_rr(const struct lu_env *env, struct lod_object *lo,
			    struct dt_object **stripe, __u32 *ost_indices,
			    enum lod_uses_hint flags, struct thandle *th,
			    int comp_idx, __u64 reserve,
			    struct ec_split_comp *sc,
			    struct lod_layout_component *data_comp)
{
	struct lod_layout_component *lod_comp;
	struct lod_device *m = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_pool_desc  *pool = NULL;
	struct lod_tgt_desc *ost;
	struct lu_tgt_pool *osts;
	struct lu_qos_rr_stream *lqrs;
	struct lu_qos_rr *lqr;
	unsigned int i, array_idx, count, fdom_base = 0;
	__u32 stripe_idx = 0;
	__u64 key;
	bool cont;
	__u32 stripe_count, stripe_count_min, ost_idx;
	int rc, speed = 0, ost_connecting = 0;
	int idx, stripes_per_ost = 1;
	bool overstriped = false;
	bool want_overstriping;
	struct lod_layout_component *linked_comp = NULL;
	bool fdom_rr = false;
	bool fdom_slots = false;
	bool oss_avoid = false;
	bool rr_missing;
	ENTRY;

	LASSERT(lo->ldo_comp_cnt > comp_idx && lo->ldo_comp_entries != NULL);
	lod_comp = &lo->ldo_comp_entries[comp_idx];
	stripe_count = lod_comp->llc_stripe_count;
	stripe_count_min = lod_stripe_count_min(lod_comp, flags, sc, false);
	want_overstriping = lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING;
	if (lo->ldo_mirror_count > 1)
		linked_comp = lod_comp_find_linked(lo, lod_comp);

	if (lod_comp->llc_pool != NULL)
		pool = lod_find_pool(m, lod_comp->llc_pool);

	if (pool != NULL) {
		down_read(&pool_tgt_rw_sem(pool));
		osts = &(pool->pool_obds);
		lqr = &(pool->pool_rr);
	} else {
		osts = &m->lod_ost_descs.ltd_tgt_pool;
		lqr = &(m->lod_ost_descs.ltd_qos.lq_rr);
	}

	rc = lod_qos_calc_rr(m, &m->lod_ost_descs, osts, lqr);
	if (rc)
		GOTO(out_pool, rc);

	rc = lod_qos_tgt_in_use_clear(env, stripe_count);
	if (rc)
		GOTO(out_pool, rc);

	down_read(&m->lod_ost_descs.ltd_qos.lq_rw_sem);
	key = lod_rr_key(env, lo, lod_comp, lqr, &cont);
	/* inactive OSTs are not in the RR array */
	count = lqr->lqr_pool.op_count;
	lqrs = lu_rr_start(lqr, count, stripe_count, key, cont);
	/* stripes in different failure domains, see lu_rr_fdom_tgt() */
	if (lqr->lqr_fdoms &&
	    (lod_comp->llc_cstripe_count || lo->ldo_mirror_count > 1)) {
		fdom_rr = true;
		fdom_base = lu_rr_reserve(lqrs, stripe_count);
		/* FLR mirrors on different OSSs, EC has its domains */
		oss_avoid = !lod_comp->llc_cstripe_count &&
			    lod_oss_avoid_some(env, &m->lod_ost_descs);
	}
	if (lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING)
		stripes_per_ost =
			(lod_comp->llc_stripe_count - 1) / max(count, 1U) + 1;

repeat_find:
	CDEBUG(D_OTHER, "pool '%s' want %d start_idx %d start_count %d offset %d active %d count %d\n",
	       lod_comp->llc_pool ? lod_comp->llc_pool : "",
	       stripe_count, atomic_read(&lqrs->lqrs_start_idx),
	       lqr->lqr_start_count, lqrs->lqrs_offset_idx, count,
	       osts->op_count);

	for (i = 0, idx = 0; i < count * stripes_per_ost &&
		    stripe_idx < stripe_count; i++) {
		if (fdom_rr) {
			idx = fdom_base + i + 1;
		} else if (likely(speed < 2) || i == 0) {
			idx = lu_rr_next(lqrs);
		} else {
			/*
			 * For last speed, use OSTs one by one
			 */
			idx++;
		}
		array_idx = idx % count;
		ost_idx = lqr->lqr_pool.op_array[array_idx];

		CDEBUG(D_OTHER, "#%d strt %d act %d strp %d ary %d idx %d\n",
		       i, idx, /* XXX: active*/ 0,
		       stripe_idx, array_idx, ost_idx);

		if ((ost_idx == LU_RR_EMPTY) ||
		    !test_bit(ost_idx, m->lod_ost_bitmap))
			continue;

		/* Check failure domain for collisions if this is an
		 * FLR or EC data comp.
		 */
		ost = OST_TGT(m, ost_idx);
		if (ost->ltd_qos.ltq_failure_domain) {
			if (lod_comp->llc_cstripe_count &&
			    !lod_fdom_check_ec_allowed(lo, ost, stripe_idx,
					ost_indices, sc,
					data_comp, lod_comp))
				continue;
			if (lo->ldo_mirror_count > 1 &&
			    !lod_fdom_check_flr_allowed(lo, ost, stripe_idx,
					ost_indices, lod_comp,
					linked_comp))
				continue;
		}

		/*
		 * The next OST of the slot's domain, see lu_rr_fdom_tgt().
		 * Concurrent creates advance the same counter, so a retry
		 * uses the OST of each slot to try every OST once.
		 */
		if (fdom_rr && !speed && !fdom_slots) {
			__u32 slot_fdom = ost->ltd_qos.ltq_failure_domain;
			unsigned int tries = lu_rr_fdom_count(lqr->lqr_fdoms,
							    array_idx);
			/* parity doesn't take the first stripes of the data */
			bool first = !stripe_idx &&
				     !(lod_comp->llc_flags & LCME_FL_PARITY);

			/* prefer an OST that this layout doesn't use yet,
			 * on an OSS that its other mirrors don't use
			 */
			do {
				ost_idx = lu_rr_fdom_tgt(lqr->lqr_fdoms,
					array_idx, lqrs - lqr->lqr_streams,
					first);
			} while (--tries &&
				 lod_fdom_tgt_skip(env, m, ost_idx, stripe_idx,
						   oss_avoid));
			/* if none would do, move the rotation on by one */
			if (!tries && lod_fdom_tgt_skip(env, m, ost_idx,
						       stripe_idx, oss_avoid))
				ost_idx = lu_rr_fdom_tgt(lqr->lqr_fdoms,
					array_idx, lqrs - lqr->lqr_streams,
					first);
			CDEBUG(D_OTHER, "#%d ary %d domain gives idx %d\n", i,
			       array_idx, ost_idx);
			if (!test_bit(ost_idx, m->lod_ost_bitmap))
				continue;
			ost = OST_TGT(m, ost_idx);
			/* changed since lod_qos_calc_rr() built the array */
			if (ost->ltd_qos.ltq_failure_domain != slot_fdom)
				continue;
		}

		if ((lod_comp->llc_flags & LCME_FL_PARITY) && data_comp &&
		    !lod_ec_check_data_usable(lo, ost_idx, stripe_idx,
					     sc, data_comp, lod_comp))
			continue;

		/* Fail Check before osc_precreate() is called
		   so we can only 'fail' single OSC. */
		if (CFS_FAIL_CHECK(OBD_FAIL_MDS_OSC_PRECREATE) && ost_idx == 0)
			continue;

		if (CFS_FAIL_PRECHECK(OBD_FAIL_MDS_LOD_CREATE_PAUSE)) {
			clear_bit(LQ_SAME_SPACE,
				  &m->lod_ost_descs.ltd_qos.lq_flags);
			CFS_FAIL_TIMEOUT(OBD_FAIL_MDS_LOD_CREATE_PAUSE,
					 cfs_fail_val);
		}
		rc = lod_check_and_reserve_ost(env, lo, lod_comp, ost_idx,
					       speed, &stripe_idx, stripe,
					       ost_indices, th, &overstriped,
					       reserve);
		if (rc != 0 && ost->ltd_discon)
			ost_connecting = 1;
	}
	/* a domain offers only one OST per slot, so try the slot OSTs too */
	if (fdom_rr && !speed && !fdom_slots && stripe_idx < stripe_count) {
		fdom_slots = true;
		ost_connecting = 0;
		goto repeat_find;
	}
	if ((speed < 2) && (stripe_idx < stripe_count_min ||
			    lod_ec_rr_short(lod_comp, sc, stripe_idx,
					    want_overstriping))) {
		/* Try again, allowing slower OSCs */
		speed++;

		ost_connecting = 0;
		goto repeat_find;
	}
	rr_missing = lqr->lqr_omitted && lqr->lqr_active_gen !=
		atomic_read(&m->lod_ost_descs.ltd_qos.lq_active_gen);
	up_read(&m->lod_ost_descs.ltd_qos.lq_rw_sem);

	/* the only shrink of a -c EC layout, keeping 3/4 of the stripes */
	if (lod_comp->llc_cstripe_count &&
	    !(lod_comp->llc_flags & LCME_FL_PARITY) &&
	    !want_overstriping &&
	    stripe_idx > 0 && stripe_idx < stripe_count &&
	    stripe_idx >= stripe_count - stripe_count / 4) {
		__u32 placed = stripe_idx;

		stripe_count = lod_ec_shrink_data_geometry(env, lo, stripe_idx,
							   lod_comp, sc,
							   stripe);
		stripe_idx = min(stripe_idx, stripe_count);
		CDEBUG(D_OTHER, "EC RR: %u data stripes placed, now %u\n",
		       placed, stripe_count);
		/* fail if the shrink was refused */
		stripe_count_min = stripe_count;
	}

	if (stripe_idx) {
		/* We do not reduce the number of stripes when using EC */
		if (!lod_comp->llc_cstripe_count)
			lod_comp->llc_stripe_count = stripe_idx;
		/* at least one stripe is allocated */
		rc = 0;
	} else {
		/* nobody provided us with a single object, or the stale RR
		 * array left out the OSTs that became active since
		 */
		if (ost_connecting ||
		    lod_tgt_pool_discon(&m->lod_ost_descs, osts) ||
		    rr_missing)
			rc = -EINPROGRESS;
		else
			rc = -ENOSPC;
	}

	/* EC protected data/parity pairs need special handling if we could
	 * not get enough unique OSTs.  Unlike plain components, the block
	 * above left llc_stripe_count at the original request so EC
	 * fallback below still sees the full target geometry.
	 */
	if (lod_comp->llc_cstripe_count &&
	    stripe_idx < stripe_count) {
		/* Only with more than one raid set can parity reuse the
		 * OSTs of the other raid sets.
		 */
		if ((lod_comp->llc_flags & LCME_FL_PARITY) &&
		    (ec_raidset_count(sc) > 1))
			stripe_idx = lod_ec_add_parities(env, lo, th,
							 stripe_idx, sc,
							 data_comp, lod_comp,
							 pool ? osts : NULL,
							 reserve, stripe,
							 ost_indices,
							 &overstriped, true);
		/*
		 * EC-protected data component is short of unique OSTs.
		 * With overstriping (-C) reuse OSTs from earlier raid
		 * sets.  Without it (-c) the shrink above already left
		 * out the data stripes that could not be placed.
		 */
		if (!(lod_comp->llc_flags & LCME_FL_PARITY) &&
		    (ec_raidset_count(sc) > 1) &&
		    stripe_idx >= stripe_count_min && want_overstriping)
			stripe_idx = lod_ec_add_data(env, lo, th, stripe_idx,
						     sc, lod_comp, stripe,
						     ost_indices,
						     &overstriped);

		if (stripe_idx == stripe_count) {
			lod_comp->llc_stripe_count = stripe_idx;
			rc = 0;
		} else {
			/* Still short; remember how many we got */
			lod_comp->llc_stripe_count = stripe_idx;
		}
	}

	/* every raid set needs all of its parity stripes, as for QoS */
	if (lod_comp->llc_cstripe_count &&
	    (stripe_idx < stripe_count_min ||
	     (lod_comp->llc_flags & LCME_FL_PARITY &&
	      stripe_idx < stripe_count)))
		rc = -ENOSPC;

	/* If there are enough OSTs, a component with overstriping requested
	 * will not actually end up overstriped.  The comp should reflect this.
	 * A failed allocation keeps the flag for the retry, as for QoS.
	 */
	if (rc == 0 && !overstriped)
		lod_comp->llc_pattern &= ~LOV_PATTERN_OVERSTRIPING;

out_pool:
	if (pool != NULL) {
		up_read(&pool_tgt_rw_sem(pool));
		/* put back ref got by lod_find_pool() */
		lod_pool_putref(pool);
	}

	RETURN(rc);
}

static int
lod_qos_mdt_in_use_init(const struct lu_env *env,
			const struct lu_tgt_descs *ltd,
			u32 stripe_idx, u32 stripe_count,
			const struct lu_tgt_pool *pool,
			struct dt_object **stripes)
{
	u32 mdt_idx;
	struct lu_tgt_desc *mdt;
	int i, j;
	int rc;

	rc = lod_qos_tgt_in_use_clear(env, stripe_count);
	if (rc)
		return rc;

	/* if stripe_idx > 1, we are splitting directory, mark existing stripes
	 * in_use. Because for either split or creation, stripe 0 is local,
	 * don't mark it in use.
	 */
	for (i = 1; i < stripe_idx; i++) {
		LASSERT(stripes[i]);
		for (j = 0; j < pool->op_count; j++) {
			mdt_idx = pool->op_array[j];

			if (!test_bit(mdt_idx, ltd->ltd_tgt_bitmap))
				continue;

			mdt = LTD_TGT(ltd, mdt_idx);
			if (&mdt->ltd_tgt->dd_lu_dev ==
			    stripes[i]->do_lu.lo_dev)
				lod_qos_tgt_in_use(env, i, mdt_idx);
		}
	}

	return 0;
}

/**
 * lod_mdt_alloc_rr() - Allocate a striping using round-robin algorithm.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @stripes: striping created
 * @stripe_idx: starting index of stripe allocation
 * @stripe_count: Number of stripe objects needed
 *
 * Allocates a new striping using round-robin algorithm. The function refreshes
 * all the internal structures (statfs cache, array of available remote MDTs
 * sorted with regard to MDS, etc). The number of stripes required is taken from
 * the object (must be prepared by the caller). The caller should ensure nobody
 * else is trying to create a striping on the object in parallel. All the
 * internal structures (like pools, etc) are protected and no additional locking
 * is required. The function succeeds even if a single stripe is allocated.
 *
 * Return:
 * * %positive stripe objects allocated, including first stripe allocated
 * outside the function
 * * %-ENOSPC if not enough MDTs are found
 * * %negative negated errno for other failures
 */
int lod_mdt_alloc_rr(const struct lu_env *env, struct lod_object *lo,
		     struct dt_object **stripes, u32 stripe_idx,
		     u32 stripe_count)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lu_tgt_descs *ltd = &lod->lod_mdt_descs;
	struct lu_tgt_pool *pool;
	struct lu_qos_rr_stream *lqrs;
	struct lu_qos_rr *lqr;
	struct lu_object_conf conf = { .loc_flags = LOC_F_NEW };
	struct lu_fid fid = { 0 };
	struct dt_object *dto;
	unsigned int pool_idx, count;
	unsigned int i;
	u32 saved_idx = stripe_idx;
	int stripes_per_mdt = 1;
	u32 mdt_idx;
	bool use_degraded = false;
	bool rr_missing;
	bool overstriped = false;
	int tgt_connecting = 0;
	int rc;

	ENTRY;

	pool = &ltd->ltd_tgt_pool;
	lqr = &ltd->ltd_qos.lq_rr;
	rc = lod_qos_calc_rr(lod, ltd, pool, lqr);
	if (rc)
		RETURN(rc);

	overstriped = lo->ldo_dir_hash_type & LMV_HASH_FLAG_OVERSTRIPED;

	if (stripe_count > lod->lod_remote_mdt_count + 1 && !overstriped)
		RETURN(-E2BIG);

	rc = lod_qos_mdt_in_use_init(env, ltd, stripe_idx, stripe_count, pool,
				     stripes);
	if (rc)
		RETURN(rc);

	down_read(&ltd->ltd_qos.lq_rw_sem);
	/* inactive MDTs are not in the RR array */
	count = lqr->lqr_pool.op_count;
	if (overstriped) {
		/* also limits the retry with slower MDTs below */
		stripe_count = min_t(u32, stripe_count, (count + 1) *
				     lod->lod_max_stripes_per_mdt);
		stripes_per_mdt = stripe_count / (count + 1);
	}
	lqrs = lu_rr_start(lqr, count, stripe_count - 1,
			   stripe_count - 1, false);

repeat_find:
	CDEBUG(D_OTHER,
	       "want=%d start_idx=%d start_count=%d offset=%d active=%d count=%d\n",
	       stripe_count - 1, atomic_read(&lqrs->lqrs_start_idx),
	       lqr->lqr_start_count, lqrs->lqrs_offset_idx,
	       /* if we're overstriped, the local MDT is available and is
		* included in the count
		*/
	       count + overstriped, pool->op_count + overstriped);

	for (i = 0; i < (count + overstriped) * stripes_per_mdt &&
	     stripe_idx < stripe_count; i++) {
		struct lu_tgt_desc *mdt = NULL;
		struct dt_device *mdt_tgt;
		bool local_alloc = false;
		int idx;

		idx = lu_rr_next(lqrs);
		pool_idx = idx % (count + overstriped);
		/* in the overstriped case, we must be able to allocate a stripe
		 * to the local MDT, ie, the one doing the allocation
		 */
		if (pool_idx == count) {
			LASSERT(overstriped);
			/* because there is already a stripe on the local MDT,
			 * do not allocate from the local MDT until we've
			 * allocated at least as many stripes as we have MDTs
			 */
			if (stripe_idx < (count + 1)) {
				CDEBUG(D_OTHER,
				       "Skipping local alloc, not enough stripes yet\n");
				continue;
			}
			CDEBUG(D_OTHER, "Attempting to allocate locally\n");
			local_alloc = true;
			mdt_tgt = lod->lod_child;
			rc = lodname2mdt_index(lod2obd(lod)->obd_name,
					       &mdt_idx);
			/* this parsing can't fail here because we're working
			 * with a known-good MDT
			 */
			LASSERT(!rc);
		} else {
			mdt_idx = lqr->lqr_pool.op_array[pool_idx];
			mdt = LTD_TGT(ltd, mdt_idx);
			mdt_tgt = mdt->ltd_tgt;
		}

		CDEBUG(D_OTHER, "#%d strt %d act %d strp %d ary %d idx %d\n",
		       i, idx, /* XXX: active*/ 0,
		       stripe_idx, pool_idx, mdt_idx);

		if (!local_alloc &&  (mdt_idx == LU_RR_EMPTY ||
		    !test_bit(mdt_idx, ltd->ltd_tgt_bitmap))) {
			CDEBUG(D_OTHER, "mdt_idx not found %d\n", mdt_idx);
			continue;
		}

		/* do not put >1 objects on one MDT, except for overstriping */
		if (!local_alloc) {
			if (lo->ldo_dir_hash_type & LMV_HASH_FLAG_OVERSTRIPED) {
				CDEBUG(D_OTHER, "overstriped\n");
			} else if (lod_qos_is_tgt_used(env, mdt_idx,
						       stripe_idx)) {
				CDEBUG(D_OTHER, "#%d: already used\n", mdt_idx);
				continue;
			}
		}

		/* we know the local MDT is usable */
		if (!local_alloc) {
			if (mdt->ltd_discon) {
				tgt_connecting = 1;
				CDEBUG(D_OTHER, "#%d: unusable\n", mdt_idx);
				continue;
			}
			/* if all are inactive, or the array is not rebuilt */
			if (!mdt->ltd_active)
				continue;
			if (lod_statfs_check(ltd, mdt))
				continue;
			if (mdt->ltd_statfs.os_state & OS_STATFS_NOCREATE)
				continue;
		}

		/* try to use another OSP if this one is degraded */
		if (!local_alloc && !use_degraded &&
		    mdt->ltd_statfs.os_state & OS_STATFS_DEGRADED) {
			CDEBUG(D_OTHER, "#%d: degraded\n", mdt_idx);
			continue;
		}

		rc = dt_fid_alloc(env, mdt_tgt, &fid, NULL, NULL);
		if (rc < 0) {
			CDEBUG(D_OTHER, "#%d: alloc FID failed: %dl\n", mdt_idx, rc);
			continue;
		}

		dto = dt_locate_at(env, mdt_tgt, &fid,
				lo->ldo_obj.do_lu.lo_dev->ld_site->ls_top_dev,
				&conf);

		if (IS_ERR(dto)) {
			CDEBUG(D_OTHER, "can't alloc stripe on #%u: %d\n",
			       mdt_idx, (int) PTR_ERR(dto));

			if (!local_alloc && mdt->ltd_discon)
				tgt_connecting = 1;
			continue;
		}

		lod_qos_tgt_in_use(env, stripe_idx, mdt_idx);
		stripes[stripe_idx++] = dto;
	}

	if (!use_degraded && stripe_idx < stripe_count) {
		/* Try again, allowing slower MDTs */
		use_degraded = true;

		tgt_connecting = 0;
		goto repeat_find;
	}
	rr_missing = lqr->lqr_omitted && lqr->lqr_active_gen !=
		atomic_read(&ltd->ltd_qos.lq_active_gen);
	up_read(&ltd->ltd_qos.lq_rw_sem);

	if (stripe_idx > saved_idx) {
		/* If there are enough MDTs, we will not actually do
		 * overstriping, and the hash flags should reflect this.
		 */
		if (!overstriped)
			lo->ldo_dir_hash_type &= ~LMV_HASH_FLAG_OVERSTRIPED;
		/* at least one stripe is allocated */
		RETURN(stripe_idx);
	}

	/* nobody provided us with a single object, or the stale RR array
	 * left out the MDTs that became active since
	 */
	if (tgt_connecting || lod_tgt_pool_discon(ltd, pool) ||
	    rr_missing)
		RETURN(-EINPROGRESS);

	RETURN(-ENOSPC);
}

/**
 * lod_alloc_ost_list() - Allocate a specific striping layout on a user defined
 * set of OSTs.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @stripe: striping created [out]
 * @ost_indices: ost indices of striping created [out]
 * @th: transaction handle
 * @comp_idx: index of ldo_comp_entries
 * @reserve: space to reserve on the target device
 *
 * Allocates new striping using the OST index range provided by the data from
 * the lmm_objects contained in the lov_user_md passed to this method. Full
 * OSTs are not considered. The exact order of OSTs requested by the user
 * is respected as much as possible depending on OST status. The number of
 * stripes needed and stripe offset are taken from the object. If that number
 * can not be met, then the function returns a failure and then it's the
 * caller's responsibility to release the stripes allocated. All the internal
 * structures are protected, but no concurrent allocation is allowed on the
 * same objects.
 *
 * Return:
 * * %0 on success
 * * %-ENODEV OST index does not exist on file system
 * * %-EINVAL requested OST index is invalid
 * * %negative negated errno on error
 */
static int lod_alloc_ost_list(const struct lu_env *env, struct lod_object *lo,
			      struct dt_object **stripe, __u32 *ost_indices,
			      struct thandle *th, int comp_idx, __u64 reserve)
{
	struct lod_layout_component *lod_comp;
	struct lod_device	*m = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct dt_object	*o;
	unsigned int		array_idx = 0;
	int			stripe_count = 0;
	int			i;
	int			rc = -EINVAL;
	ENTRY;

	/* for specific OSTs layout */
	LASSERT(lo->ldo_comp_cnt > comp_idx && lo->ldo_comp_entries != NULL);
	lod_comp = &lo->ldo_comp_entries[comp_idx];
	LASSERT(lod_comp->llc_ostlist.op_array);
	LASSERT(lod_comp->llc_ostlist.op_count);

	rc = lod_qos_tgt_in_use_clear(env, lod_comp->llc_stripe_count);
	if (rc < 0)
		RETURN(rc);

	if (lod_comp->llc_stripe_offset == LOV_OFFSET_DEFAULT)
		lod_comp->llc_stripe_offset =
				lod_comp->llc_ostlist.op_array[0];

	for (i = 0; i < lod_comp->llc_stripe_count; i++) {
		if (lod_comp->llc_ostlist.op_array[i] ==
		    lod_comp->llc_stripe_offset) {
			array_idx = i;
			break;
		}
	}
	if (i == lod_comp->llc_stripe_count) {
		CDEBUG(D_OTHER,
		       "%s: start index %d not in the specified list of OSTs\n",
		       lod2obd(m)->obd_name, lod_comp->llc_stripe_offset);
		RETURN(-EINVAL);
	}

	for (i = 0; i < lod_comp->llc_stripe_count;
	     i++, array_idx = (array_idx + 1) % lod_comp->llc_stripe_count) {
		__u32 ost_idx = lod_comp->llc_ostlist.op_array[array_idx];

		if (ost_idx >= m->lod_ost_descs.ltd_tgts_size ||
		    !test_bit(ost_idx, m->lod_ost_bitmap)) {
			rc = -EINVAL;
			break;
		}

		/* do not put >1 objects on a single OST, except for
		 * overstriping
		 */
		if (lod_qos_is_tgt_used(env, ost_idx, stripe_count) &&
		    !(lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING)) {
			rc = -EINVAL;
			break;
		}

		rc = lod_statfs_and_check(env, m, &m->lod_ost_descs,
					  LTD_TGT(&m->lod_ost_descs, ost_idx),
					  reserve);
		/* wait for a listed OST that is only reconnecting */
		if (rc == -EAGAIN)
			rc = 0;
		if (rc < 0) /* this OSP doesn't feel well */
			break;

		o = lod_qos_declare_object_on(env, m, ost_idx, true, th);
		if (IS_ERR(o)) {
			rc = PTR_ERR(o);
			CDEBUG(D_OTHER,
			       "%s: can't declare new object on #%u: %d\n",
			       lod2obd(m)->obd_name, ost_idx, rc);
			break;
		}

		/*
		 * We've successfully declared (reserved) an object
		 */
		lod_qos_tgt_in_use(env, stripe_count, ost_idx);
		stripe[stripe_count] = o;
		ost_indices[stripe_count] = ost_idx;
		stripe_count++;
	}

	RETURN(rc);
}

/**
 * lod_ost_alloc_specific() - Allocate a striping on a predefined set of OSTs.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @stripe: striping created [out]
 * @ost_indices: ost indices of striping created [out]
 * @flags: not used
 * @th: transaction handle
 * @comp_idx: index of ldo_comp_entries
 * @reserve: space to reserve on the target device
 *
 * Allocates new layout starting from OST index in lo->ldo_stripe_offset.
 * Full OSTs are not considered. The exact order of OSTs is not important and
 * varies depending on OST status. The allocation procedure prefers the targets
 * with precreated objects ready. The number of stripes needed and stripe
 * offset are taken from the object. If that number cannot be met, then the
 * function returns an error and then it's the caller's responsibility to
 * release the stripes allocated. All the internal structures are protected,
 * but no concurrent allocation is allowed on the same objects.
 *
 * Return:
 * * %0 on success
 * * %-ENOSPC if no OST objects are available at all
 * * %-EFBIG if not enough OST objects are found
 * * %-EINVAL requested offset is invalid
 * * %negative errno on failure
 */
static int lod_ost_alloc_specific(const struct lu_env *env,
				  struct lod_object *lo,
				  struct dt_object **stripe, __u32 *ost_indices,
				  enum lod_uses_hint flags, struct thandle *th,
				  int comp_idx, __u64 reserve)
{
	struct lod_layout_component *lod_comp;
	struct lod_device *m = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct dt_object *o;
	struct lu_tgt_desc *tgt;
	__u32 ost_idx;
	unsigned int i, array_idx, ost_count;
	int rc, stripe_num = 0;
	int speed = 0;
	struct lod_pool_desc *pool = NULL;
	struct lu_tgt_pool *osts;
	int stripes_per_ost = 1;
	bool overstriped = false;
	bool connecting = false;
	bool timedout = false;
	ENTRY;

	LASSERT(lo->ldo_comp_cnt > comp_idx && lo->ldo_comp_entries != NULL);
	lod_comp = &lo->ldo_comp_entries[comp_idx];

	rc = lod_qos_tgt_in_use_clear(env, lod_comp->llc_stripe_count);
	if (rc)
		GOTO(out, rc);

	if (lod_comp->llc_pool != NULL)
		pool = lod_find_pool(m, lod_comp->llc_pool);

	if (pool != NULL) {
		down_read(&pool_tgt_rw_sem(pool));
		osts = &(pool->pool_obds);
	} else {
		osts = &m->lod_ost_descs.ltd_tgt_pool;
	}

	ost_count = osts->op_count;

repeat_find:
	/* search loi_ost_idx in ost array */
	array_idx = 0;
	for (i = 0; i < ost_count; i++) {
		if (osts->op_array[i] == lod_comp->llc_stripe_offset) {
			array_idx = i;
			break;
		}
	}
	if (i == ost_count) {
		/*
		 * For uninitialized PFL components, the stripe offset may be
		 * invalid (e.g., pointing to a deactivated OST). In this case,
		 * fall back to QoS allocation instead of failing. This can
		 * happen during migration when old layouts have deprecated
		 * stripe offsets stored in lmm_layout_gen.
		 */
		if (!lod_comp_inited(lod_comp)) {
			CDEBUG(D_LAYOUT,
			       "Uninitialized component %d has invalid start index %d, using QoS allocation\n",
			       comp_idx, lod_comp->llc_stripe_offset);
			lod_comp->llc_stripe_offset = LOV_OFFSET_DEFAULT;
			GOTO(out, rc = -EAGAIN);
		}
		CERROR("Start index %d not found in pool '%s'\n",
		       lod_comp->llc_stripe_offset,
		       lod_comp->llc_pool ? lod_comp->llc_pool : "");
		GOTO(out, rc = -EINVAL);
	}

	if (lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING)
		stripes_per_ost =
			(lod_comp->llc_stripe_count - 1)/ost_count + 1;

	/* user specifies bigger stripe count than available ost count */
	if (lod_comp->llc_stripe_count > ost_count * stripes_per_ost)
		lod_comp->llc_stripe_count = ost_count * stripes_per_ost;

	for (i = 0; i < ost_count * stripes_per_ost;
			i++, array_idx = (array_idx + 1) % ost_count) {
		ost_idx = osts->op_array[array_idx];

		if (!test_bit(ost_idx, m->lod_ost_bitmap))
			continue;

		/* Fail Check before osc_precreate() is called
		   so we can only 'fail' single OSC. */
		if (CFS_FAIL_CHECK(OBD_FAIL_MDS_OSC_PRECREATE) && ost_idx == 0)
			continue;

		/*
		 * do not put >1 objects on a single OST, except for
		 * overstriping, where it is intended
		 */
		if (lod_qos_is_tgt_used(env, ost_idx, stripe_num)) {
			if (lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING)
				overstriped = true;
			else
				continue;
		}

		/*
		 * try not allocate on the OST used by other component
		 */
		if (speed == 0 && i != 0 &&
		    lod_comp_is_ost_used(env, lo, ost_idx))
			continue;

		tgt = LTD_TGT(&m->lod_ost_descs, ost_idx);

		/* Drop slow OSCs if we can, but not for requested start idx.
		 *
		 * This means "if OSC is slow and it is not the requested
		 * start OST, then it can be skipped, otherwise skip it only
		 * if it is inactive/recovering/out-of-space." */

		rc = lod_statfs_and_check(env, m, &m->lod_ost_descs,
					  tgt, reserve);
		/* wait once for the requested OST, or in the last pass,
		 * for a reconnecting OST
		 */
		connecting = rc == -EAGAIN;
		if (connecting && !timedout &&
		    ((i == 0 && speed == 0) || speed == 2))
			rc = 0;
		if (rc) {
			/* this OSP doesn't feel well */
			continue;
		}

		/*
		 * We expect number of precreated objects at the first
		 * iteration.  Skip OSPs with no objects ready.  Don't apply
		 * this logic to OST specified with stripe_offset.
		 */
		if (i && !tgt->ltd_statfs.os_fprecreated && !speed)
			continue;

		o = lod_qos_declare_object_on(env, m, ost_idx, true, th);
		if (IS_ERR(o)) {
			CDEBUG(D_OTHER, "can't declare new object on #%u: %d\n",
			       ost_idx, (int) PTR_ERR(o));
			if (connecting && PTR_ERR(o) == -ETIMEDOUT)
				timedout = true;
			continue;
		}

		/*
		 * We've successfully declared (reserved) an object
		 */
		lod_qos_tgt_in_use(env, stripe_num, ost_idx);
		stripe[stripe_num] = o;
		ost_indices[stripe_num] = ost_idx;
		stripe_num++;

		/* We have enough stripes */
		if (stripe_num == lod_comp->llc_stripe_count)
			GOTO(out, rc = 0);
	}
	if (speed < 2) {
		/* Try again, allowing slower OSCs */
		speed++;
		goto repeat_find;
	}

	/* If we were passed specific striping params, then a failure to
	 * meet those requirements is an error, since we can't reallocate
	 * that memory (it might be part of a larger array or something).
	 */
	CERROR("can't lstripe objid "DFID": have %d want %u\n",
	       PFID(lu_object_fid(lod2lu_obj(lo))), stripe_num,
	       lod_comp->llc_stripe_count);
	rc = stripe_num == 0 ? -ENOSPC : -EFBIG;

	/* If there are enough OSTs, a component with overstriping requessted
	 * will not actually end up overstriped.  The comp should reflect this.
	 */
	if (rc == 0 && !overstriped)
		lod_comp->llc_pattern &= ~LOV_PATTERN_OVERSTRIPING;

out:
	if (pool != NULL) {
		up_read(&pool_tgt_rw_sem(pool));
		/* put back ref got by lod_find_pool() */
		lod_pool_putref(pool);
	}

	RETURN(rc);
}

/* Whether QoS data in pool is up-to-date and balanced. */
static bool pool_qos_is_usable(struct lod_pool_desc *pool)
{
	time64_t now;

	now = ktime_get_real_seconds();
	if (pool->pool_same_space && now < pool->pool_same_space_expire)
		return false;

	return true;
}

/**
 * lod_pool_qos_penalties_calc() - Calculate penalties per-ost in a pool
 * @lod: lod_device
 * @pool: pool_desc
 *
 * The algorithm is similar to ltd_qos_penalties_calc(), but much simpler,
 * just considering the space of each OST in this pool.
 *
 * Return:
 * * %0 on success
 * * %-EAGAIN the number of OSTs isn't enough or all tgt spaces are almost the
 * same
 */
static int lod_pool_qos_penalties_calc(struct lod_device *lod,
				       struct lod_pool_desc *pool)
{
	struct lu_tgt_descs *ltd = &lod->lod_ost_descs;
	struct lu_qos *qos = &ltd->ltd_qos;
	struct lov_desc *desc = &ltd->ltd_lov_desc;
	struct lu_tgt_pool *osts = &pool->pool_obds;
	struct lod_tgt_desc *ost;
	__u64 ba_max, ba_min, ba;
	__u32 num_active;
	int prio_wide;
	time64_t now, age;
	int i, rc;

	ENTRY;

	num_active = osts->op_count - 1;
	if (num_active < 1)
		GOTO(out, rc = -EAGAIN);

	prio_wide = 256 - qos->lq_prio_free;

	ba_min = (__u64)(-1);
	ba_max = 0;
	now = ktime_get_real_seconds();

	/* Calculate penalty per OST */
	for (i = 0; i < osts->op_count; i++) {
		if (!test_bit(osts->op_array[i], lod->lod_ost_bitmap))
			continue;

		ost = OST_TGT(lod, osts->op_array[i]);
		if (!ost->ltd_active)
			continue;

		ba = tgt_statfs_bavail(ost) >> 8;
		if (!ba)
			continue;

		ba_min = min(ba, ba_min);
		ba_max = max(ba, ba_max);
		ost->ltd_qos.ltq_svr->lsq_bavail += ba;

		/*
		 * per-ost penalty is
		 * prio * bavail / (num_tgt - 1) / prio_max / 2
		 */
		ost->ltd_qos.ltq_penalty_per_obj = prio_wide * ba >> 9;
		do_div(ost->ltd_qos.ltq_penalty_per_obj, num_active);

		age = (now - ost->ltd_qos.ltq_used) >> 3;
		if (age > 32 * desc->ld_qos_maxage)
			ost->ltd_qos.ltq_penalty = 0;
		else if (age > desc->ld_qos_maxage)
			/* Decay ost penalty. */
			ost->ltd_qos.ltq_penalty >>= age / desc->ld_qos_maxage;
	}

	/*
	 * If each ost has almost same free space, do rr allocation for better
	 * creation performance
	 */
	if ((ba_max * (256 - qos->lq_threshold_rr)) >> 8 < ba_min) {
		pool->pool_same_space = true;
		pool->pool_same_space_expire = now + desc->ld_qos_maxage;
	} else {
		pool->pool_same_space = false;
	}
	rc = 0;

out:
	if (!rc && pool->pool_same_space)
		rc = -EAGAIN;

	RETURN(rc);
}

/**
 * lod_ost_alloc_qos() - Allocate a striping using an algorithm with weights.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @stripe: striping created
 * @ost_indices: ost indices of striping created
 * @flags: 0 or LOD_USES_DEFAULT_STRIPE
 * @th: transaction handle
 * @comp_idx: index of ldo_comp_entries
 * @reserve: space to reserve on the target device
 * @sc: split_stripes
 * @data_comp: data component if this is a parity. NULL otherwise/
 *
 * The function allocates OST objects to create a striping. The algorithm
 * used is based on weights (currently only using the free space), and it's
 * trying to ensure the space is used evenly by OSTs and OSSs. The striping
 * configuration (# of stripes, offset, pool) is taken from the object and
 * is prepared by the caller.
 *
 * If LOD_USES_DEFAULT_STRIPE is not passed and prepared configuration can't
 * be met due to too few OSTs, then allocation fails. If the flag is passed
 * fewer than 3/4 of the requested number of stripes can be allocated, then
 * allocation fails.
 *
 * No concurrent allocation is allowed on the object and this must be ensured
 * by the caller. All the internal structures are protected by the function.
 *
 * The algorithm has two steps: find available OSTs and calculate their
 * weights, then select the OSTs with their weights used as the probability.
 * An OST with a higher weight is proportionately more likely to be selected
 * than one with a lower weight.
 *
 * Return:
 * * %0 on success
 * * %-EAGAIN not enough OSTs are found for specified stripe count
 * * %-EINVAL requested OST index is invalid
 * * %negative errno on failure
 */
static int lod_ost_alloc_qos(const struct lu_env *env, struct lod_object *lo,
			     struct dt_object **stripe, __u32 *ost_indices,
			     enum lod_uses_hint flags, struct thandle *th,
			     int comp_idx, __u64 reserve,
			     struct ec_split_comp *sc,
			     struct lod_layout_component *data_comp)
{
	struct lod_layout_component *lod_comp;
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_avoid_guide *lag = &lod_env_info(env)->lti_avoid;
	struct lod_tgt_desc *ost;
	struct dt_object *o;
	__u64 total_weight = 0;
	struct lod_pool_desc *pool = NULL;
	struct lu_tgt_pool *osts;
	unsigned int i;
	__u32 nfound, good_osts, stripe_count, stripe_count_min;
	bool overstriped = false;
	bool reuse;
	int stripes_per_ost = 1;
	__u32 orig_count, orig_dstripe, orig_pdstripe = 0;
	struct ec_split_comp orig_sc = *sc;
	__u32 ost_avail;
	bool slow = false;
	int rc = 0;
	struct lod_layout_component *linked_comp = NULL;
	ENTRY;

	/* Totally skip qos part when qos_threshold_rr=100% */
	if (lod->lod_ost_descs.ltd_qos.lq_threshold_rr == QOS_THRESHOLD_MAX)
		return -EAGAIN;

	LASSERT(lo->ldo_comp_cnt > comp_idx && lo->ldo_comp_entries != NULL);
	lod_comp = &lo->ldo_comp_entries[comp_idx];
	stripe_count_min = lod_stripe_count_min(lod_comp, flags, sc, true);
	stripe_count = lod_comp->llc_stripe_count;
	orig_count = stripe_count;
	orig_dstripe = lod_comp->llc_dstripe_count;
	if (lo->ldo_mirror_count > 1)
		linked_comp = lod_comp_find_linked(lo, lod_comp);
	if (linked_comp)
		orig_pdstripe = linked_comp->llc_dstripe_count;
	ost_avail = lag->lag_ost_avail;

	/* Orphaned parity component? */
	if ((lod_comp->llc_flags & LCME_FL_PARITY) && data_comp == NULL)
		RETURN(-EINVAL);

	/* For parities we allow stripe_count_min==0 as we will reuse OSTs */
	if (stripe_count_min < 1 && (!(lod_comp->llc_flags & LCME_FL_PARITY)))
		RETURN(-EINVAL);

	if (lod_comp->llc_pool != NULL)
		pool = lod_find_pool(lod, lod_comp->llc_pool);

	/* Detect -EAGAIN early, before expensive qos write lock is taken. */
	if (pool) {
		down_read(&pool_tgt_rw_sem(pool));
		if (!pool_qos_is_usable(pool))
			GOTO(out_nolock, rc = -EAGAIN);
		osts = &(pool->pool_obds);
	} else {
		if (!ltd_qos_is_usable(&lod->lod_ost_descs))
			GOTO(out_nolock, rc = -EAGAIN);
		osts = &lod->lod_ost_descs.ltd_tgt_pool;
	}

	if (lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING)
		stripes_per_ost =
			(lod_comp->llc_stripe_count - 1)/osts->op_count + 1;

	rc = lu_down_write_timeout(&lod->lod_ost_descs.ltd_qos.lq_rw_sem, 2);
	if (rc) {
		CDEBUG(D_OTHER, "%s: wakeup semaphore on timeout rc = %d\n",
		       lod2obd(lod)->obd_name, rc);
		GOTO(out_nolock, rc);
	}

	/*
	 * Check again, while we were sleeping on @lq_rw_sem things could
	 * change.
	 */
	if (pool) {
		if (!pool_qos_is_usable(pool))
			GOTO(out, rc = -EAGAIN);
		rc = lod_pool_qos_penalties_calc(lod, pool);
	} else {
		if (!ltd_qos_is_usable(&lod->lod_ost_descs))
			GOTO(out, rc = -EAGAIN);
		rc = ltd_qos_penalties_calc(&lod->lod_ost_descs);
	}
	if (rc)
		GOTO(out, rc);

	rc = lod_qos_tgt_in_use_clear(env, lod_comp->llc_stripe_count);
	if (rc)
		GOTO(out, rc);

	good_osts = 0;
	/* Find all the OSTs that are valid stripe candidates */
	for (i = 0; i < osts->op_count; i++) {
		if (!test_bit(osts->op_array[i], lod->lod_ost_bitmap))
			continue;

		ost = OST_TGT(lod, osts->op_array[i]);
		ost->ltd_qos.ltq_usable = 0;

		rc = lod_statfs_and_check(env, lod, &lod->lod_ost_descs,
					  ost, reserve);
		if (rc) {
			/* this OSP doesn't feel well */
			continue;
		}

		if (ost->ltd_statfs.os_state & OS_STATFS_DEGRADED)
			continue;

		/* Fail Check before osc_precreate() is called
		 * so we can only 'fail' single OSC.
		 */
		if (CFS_FAIL_CHECK(OBD_FAIL_MDS_OSC_PRECREATE) &&
				   osts->op_array[i] == 0)
			continue;

		if (lod_comp->llc_cstripe_count &&
		    lod_should_avoid_ost(lo, lag, osts->op_array[i]))
			continue;

		ost->ltd_qos.ltq_usable = 1;
		lu_tgt_qos_weight_calc(ost, false);
		total_weight += ost->ltd_qos.ltq_weight;

		good_osts++;
	}
	/* For EC, if we do not have enough OSTs for the full requested
	 * number of stripes we can still permit the allocation as
	 * long as we can allocate at least 75% of the requested number
	 * of data stripes and one single stripe per parity.
	 * I.e.
	 * good >= 0.75 * stripe_count + cstripe_count
	 * =>
	 * 4 x good >= 3 * stripe_count + 4 * cstripe_count
	 * Only a single raid set needs separate OSTs for its parity, with
	 * several the parity can use the data OSTs of the other raid sets.
	 */
	if (lod_comp->llc_cstripe_count &&
	    !(lod_comp->llc_flags & LCME_FL_PARITY) &&
	    !(lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING) &&
	    ec_raidset_count(sc) == 1 &&
	    good_osts < (lod_comp->llc_stripe_count +
			 lod_comp->llc_cstripe_count) &&
	    4 * good_osts >= (3 * lod_comp->llc_stripe_count +
			      4 * lod_comp->llc_cstripe_count)) {
		stripe_count = good_osts - lod_comp->llc_cstripe_count;
		stripe_count_min = stripe_count;
		lod_comp->llc_stripe_count = stripe_count;
		/* stripe count changed so we must re-compute the splits */
		ec_split_stripes(lod_comp->llc_stripe_count,
				 lod_comp->llc_dstripe_count,
				 sc);
	}

	CDEBUG(D_OTHER, "found %d good osts\n", good_osts);

	if (good_osts < stripe_count_min)
		GOTO(out, rc = -EAGAIN);

	/* If we do not have enough OSTs for the requested stripe count, do not
	 * put more stripes per OST than requested.
	 * For ec protected data stripes we ALWAYS allocate the full stripeset.
	 */
	if (!lod_comp->llc_cstripe_count &&
	    stripe_count / stripes_per_ost > good_osts)
		stripe_count = good_osts * stripes_per_ost;

	/* Find enough OSTs with weighted random allocation. */
	nfound = 0;
	while (nfound < stripe_count) {
		u64 rand, cur_weight;

		cur_weight = 0;
		rc = -ENOSPC;

		rand = lu_prandom_u64_max(total_weight);

		/* On average, this will hit larger-weighted OSTs more often.
		 * 0-weight OSTs will always get used last (only when rand=0)
		 */
		for (i = 0; i < osts->op_count; i++) {
			__u32 idx = osts->op_array[i];
			struct lod_tgt_desc *ost;

			if (lod_should_avoid_ost(lo, lag, idx))
				continue;

			ost = OST_TGT(lod, idx);

			if (!ost->ltd_qos.ltq_usable)
				continue;

			cur_weight += ost->ltd_qos.ltq_weight;
			CDEBUG(D_OTHER,
			       "stripe_count=%d nfound=%d cur_weight=%llu rand=%llu total_weight=%llu\n",
			       stripe_count, nfound, cur_weight, rand,
			       total_weight);

			/* TODO: this check is wrong and can cause the qos
			 * allocator to fail.the problem is that we do not
			 * compute total_weight and cur_weight the same way
			 * when OSTs are offline.
			 * Very annoying since if OSTs are offline this will
			 * fail, and fallback to rr quite often, making
			 * testing painful.
			 */
			if (cur_weight < rand)
				continue;

			CDEBUG(D_OTHER, "stripe=%d to idx=%d\n", nfound, idx);
			/*
			 * In case of QOS it makes sense to check components
			 * only for FLR and if current component doesn't
			 * support overstriping.
			 */
			if (lo->ldo_mirror_count > 1 &&
			    !(lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING)
			    && lod_comp_is_ost_used(env, lo, idx))
				continue;

			reuse = lod_qos_is_tgt_used(env, idx, nfound);
			if (reuse) {
				__u32 p = lod_comp->llc_cstripe_count;

				if (!(lod_comp->llc_pattern &
				      LOV_PATTERN_OVERSTRIPING))
					continue;
				/* parity overstripes only over raid sets */
				if ((lod_comp->llc_flags & LCME_FL_PARITY) &&
				    p && lod_ec_ost_conflicts(lod, idx,
						ost_indices + nfound / p * p,
						nfound % p, false))
					continue;
			}

			/* Check failure domain for collisions if this is an
			 * FLR or EC comp.
			 */
			if (ost->ltd_qos.ltq_failure_domain) {
				if (lod_comp->llc_cstripe_count &&
				    !lod_fdom_check_ec_allowed(lo, ost, nfound,
						ost_indices, sc,
						data_comp, lod_comp))
					continue;
				if (lo->ldo_mirror_count > 1 &&
				    !lod_fdom_check_flr_allowed(lo, ost, nfound,
						ost_indices, lod_comp,
						linked_comp))
					continue;
			}

			if ((lod_comp->llc_flags & LCME_FL_PARITY) &&
			    data_comp &&
			    !lod_ec_check_data_usable(lo, idx, nfound,
						     sc, data_comp,
						     lod_comp))
				continue;

			o = lod_qos_declare_object_on(env, lod, idx, slow, th);
			if (IS_ERR(o)) {
				CDEBUG(D_OTHER,
				       "can't declare object on #%u:%d\n",
				       idx, (int) PTR_ERR(o));
				continue;
			}

			if (reuse)
				overstriped = true;
			lod_avoid_update(lo, lag);
			lod_qos_tgt_in_use(env, nfound, idx);
			stripe[nfound] = o;
			ost_indices[nfound] = idx;
			ltd_qos_update(&lod->lod_ost_descs, ost, &total_weight);
			nfound++;
			rc = 0;
			break;
		}

		if (rc && !slow && nfound < stripe_count) {
			/* couldn't allocate using precreated objects
			 * so try to wait for new precreations */
			slow = true;
			rc = 0;
		}

		if (rc) {
			/* no OST found on this iteration, give up */
			break;
		}
	}
	/* EC protected data/parity pairs need special handling if we could not
	 * get enough unique OSTs.
	 */
	if (lod_comp->llc_cstripe_count && nfound < stripe_count &&
	    nfound >= stripe_count_min) {
		if (lod_comp->llc_flags & LCME_FL_PARITY) {
			/* If this was a parity allocation we have already
			 * allocated as many unique OSTs as we could. If there
			 * are still missing, try to re-use OSTs of the other
			 * raid sets.  A single raid set falls back to RR.
			 */
			if (ec_raidset_count(sc) > 1)
				nfound = lod_ec_add_parities(env, lo, th,
						nfound, sc, data_comp,
						lod_comp, pool ? osts : NULL,
						reserve, stripe, ost_indices,
						&overstriped, false);
		} else if (lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING) {
			/* Overstriping (-C): reuse OSTs from earlier raid
			 * sets until the requested stripe count is met.
			 */
			nfound = lod_ec_add_data(env, lo, th, nfound, sc,
						 lod_comp, stripe, ost_indices,
						 &overstriped);
		} else {
			/*
			 * No overstriping (-c): shrink the EC geometry to
			 * the unique OSTs already allocated. Prefer
			 * a smaller layout over failing create when OSTs
			 * are offline.
			 */
			stripe_count =
				lod_ec_shrink_data_geometry(env, lo, nfound,
							    lod_comp, sc,
							    stripe);
			nfound = min(nfound, stripe_count);
		}
		if (nfound == lod_comp->llc_stripe_count)
			rc = 0;
	}
	/* For EC components we require the full stripe_count to avoid
	 * incomplete raid sets. For plain components we allow partial
	 * allocations down to stripe_count_min (e.g., 3/4 of the request
	 * for LOD_USES_DEFAULT_STRIPE) to preserve QoS placement on
	 * imbalanced filesystems.
	 */
	if (unlikely(nfound < (lod_comp->llc_cstripe_count ?
			       stripe_count : stripe_count_min))) {
		/*
		 * when the decision to use weighted algorithm was made
		 * we had enough appropriate OSPs, but this state can
		 * change anytime (no space on OST, broken connection, etc)
		 * so it's possible OSP won't be able to provide us with
		 * an object due to just changed state
		 */
		CDEBUG(D_OTHER, "%s: wanted %d objects, found only %d\n",
		       lod2obd(lod)->obd_name, stripe_count, nfound);
		for (i = 0; i < nfound; i++) {
			LASSERT(stripe[i] != NULL);
			dt_object_put(env, stripe[i]);
			stripe[i] = NULL;
		}
		/* the RR fallback may use the OSTs these stripes were on */
		lag->lag_ost_avail = ost_avail;

		/* makes sense to rebalance next time */
		set_bit(LQ_DIRTY, &lod->lod_ost_descs.ltd_qos.lq_flags);
		clear_bit(LQ_SAME_SPACE, &lod->lod_ost_descs.ltd_qos.lq_flags);
		rc = -EAGAIN;
	} else if (nfound < lod_comp->llc_stripe_count) {
		lod_comp->llc_stripe_count = nfound;
		rc = 0;
	}

	/* If there are enough OSTs, a component with overstriping requessted
	 * will not actually end up overstriped.  The comp should reflect this.
	 */
	if (rc == 0 && !overstriped)
		lod_comp->llc_pattern &= ~LOV_PATTERN_OVERSTRIPING;

out:
	/* RR starts again from the EC layout that QoS may have shrunk */
	if (rc == -EAGAIN && lod_comp->llc_cstripe_count &&
	    !(lod_comp->llc_flags & LCME_FL_PARITY)) {
		lod_comp->llc_stripe_count = orig_count;
		lod_comp->llc_dstripe_count = orig_dstripe;
		if (linked_comp && (linked_comp->llc_flags & LCME_FL_PARITY))
			linked_comp->llc_dstripe_count = orig_pdstripe;
		*sc = orig_sc;
	}
	up_write(&lod->lod_ost_descs.ltd_qos.lq_rw_sem);

out_nolock:
	if (pool != NULL) {
		up_read(&pool_tgt_rw_sem(pool));
		/* put back ref got by lod_find_pool() */
		lod_pool_putref(pool);
	}

	RETURN(rc);
}

/**
 * lod_mdt_alloc_qos() - Allocate a striping using an algorithm with weights.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @stripe_idx: starting stripe index to allocate, if it's not 0,
 * we are restriping directory
 * @stripe_count: total stripe count
 * @stripes: striping created
 *
 * The function allocates remote MDT objects to create a striping, the first
 * object was already allocated on current MDT to ensure master object and
 * the first object are on the same MDT. The algorithm used is based on weights
 * (both free space and inodes), and it's trying to ensure the space/inodes are
 * used evenly by MDTs and MDSs. The striping configuration (# of stripes,
 * offset, pool) is taken from the object and is prepared by the caller.
 *
 * If prepared configuration can't be met due to too few MDTs, then allocation
 * fails.
 *
 * No concurrent allocation is allowed on the object and this must be ensured
 * by the caller. All the internal structures are protected by the function.
 *
 * The algorithm has two steps: find available MDTs and calculate their
 * weights, then select the MDTs with their weights used as the probability.
 * An MDT with a higher weight is proportionately more likely to be selected
 * than one with a lower weight.
 *
 * Return:
 * * %positive stripes allocated, and it should be equal to
 * lo->ldo_dir_stripe_count
 * * %-EAGAIN not enough tgts are found for specified stripe count
 * * %-EINVAL requested MDT index is invalid
 * * %negative errno on failure
 */
int lod_mdt_alloc_qos(const struct lu_env *env, struct lod_object *lo,
		      struct dt_object **stripes, u32 stripe_idx,
		      u32 stripe_count)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lu_tgt_descs *ltd = &lod->lod_mdt_descs;
	struct lu_object_conf conf = { .loc_flags = LOC_F_NEW };
	struct lu_fid fid = { 0 };
	const struct lu_tgt_pool *pool;
	struct lu_tgt_desc *mdt;
	struct dt_object *dto;
	u64 total_weight = 0;
	u32 saved_idx = stripe_idx;
	u32 mdt_idx;
	unsigned int good_mdts;
	unsigned int i;
	int rc = 0;

	ENTRY;

	/* Totally skip qos part when qos_threshold_rr=100% */
	if (ltd->ltd_qos.lq_threshold_rr == QOS_THRESHOLD_MAX)
		return -EAGAIN;

	LASSERT(stripe_idx <= stripe_count);
	if (stripe_idx == stripe_count)
		RETURN(stripe_count);

	/* we do not use qos for overstriping, since it will always use all the
	 * MDTs.  So we check if it's truly needed, falling back to rr if it is,
	 * and otherwise we remove the flag and continue
	 */
	if (lo->ldo_dir_hash_type & LMV_HASH_FLAG_OVERSTRIPED) {
		if (stripe_count > lod->lod_remote_mdt_count + 1)
			RETURN(-EAGAIN);
		lo->ldo_dir_hash_type &= ~LMV_HASH_FLAG_OVERSTRIPED;
	}

	/* use MDT pool in @ltd, once MDT pool is supported in the future, it
	 * can be passed in as argument like OST object allocation.
	 */
	pool = &ltd->ltd_tgt_pool;

	/* Detect -EAGAIN early, before expensive lock is taken. */
	if (!ltd_qos_is_usable(ltd))
		RETURN(-EAGAIN);

	rc = lod_qos_mdt_in_use_init(env, ltd, stripe_idx, stripe_count, pool,
				     stripes);
	if (rc)
		RETURN(rc);

	/* Do actual allocation, use write lock here. */
	down_write(&ltd->ltd_qos.lq_rw_sem);

	/*
	 * Check again, while we were sleeping on @lq_rw_sem things could
	 * change.
	 */
	if (!ltd_qos_is_usable(ltd))
		GOTO(unlock, rc = -EAGAIN);

	rc = ltd_qos_penalties_calc(ltd);
	if (rc)
		GOTO(unlock, rc);

	good_mdts = 0;
	/* Find all the MDTs that are valid stripe candidates */
	for (i = 0; i < pool->op_count; i++) {
		if (!test_bit(pool->op_array[i], ltd->ltd_tgt_bitmap))
			continue;

		mdt = LTD_TGT(ltd, pool->op_array[i]);
		mdt->ltd_qos.ltq_usable = 0;

		if (mdt->ltd_discon || !mdt->ltd_active ||
		    lod_statfs_check(ltd, mdt))
			continue;

		if (mdt->ltd_statfs.os_state &
		    (OS_STATFS_DEGRADED | OS_STATFS_NOCREATE))
			continue;

		mdt->ltd_qos.ltq_usable = 1;
		lu_tgt_qos_weight_calc(mdt, true);
		total_weight += mdt->ltd_qos.ltq_weight;

		good_mdts++;
	}

	CDEBUG(D_OTHER, "found %d good MDTs\n", good_mdts);

	if (good_mdts < stripe_count - stripe_idx)
		GOTO(unlock, rc = -EAGAIN);

	/* Find enough MDTs with weighted random allocation. */
	while (stripe_idx < stripe_count) {
		u64 rand, cur_weight;

		cur_weight = 0;
		rc = -ENOSPC;

		rand = lu_prandom_u64_max(total_weight);

		/* On average, this will hit larger-weighted MDTs more often.
		 * 0-weight MDT will always get used last (only when rand=0) */
		for (i = 0; i < pool->op_count; i++) {
			int rc2;

			mdt_idx = pool->op_array[i];
			mdt = LTD_TGT(ltd, mdt_idx);

			if (!mdt->ltd_qos.ltq_usable)
				continue;

			cur_weight += mdt->ltd_qos.ltq_weight;

			CDEBUG(D_OTHER, "stripe_count=%d stripe_index=%d cur_weight=%llu rand=%llu total_weight=%llu\n",
				  stripe_count, stripe_idx, cur_weight, rand,
				  total_weight);

			if (cur_weight < rand)
				continue;

			CDEBUG(D_OTHER, "stripe=%d to idx=%d\n",
			       stripe_idx, mdt_idx);

			if (lod_qos_is_tgt_used(env, mdt_idx, stripe_idx))
				continue;

			rc2 = dt_fid_alloc(env, mdt->ltd_tgt, &fid, NULL, NULL);
			if (rc2 < 0) {
				CDEBUG(D_OTHER, "can't alloc FID on #%u: %d\n",
				       mdt_idx, rc2);
				continue;
			}

			conf.loc_flags = LOC_F_NEW;
			dto = dt_locate_at(env, mdt->ltd_tgt, &fid,
				lo->ldo_obj.do_lu.lo_dev->ld_site->ls_top_dev,
				&conf);
			if (IS_ERR(dto)) {
				CDEBUG(D_OTHER, "can't alloc stripe on #%u: %d\n",
				       mdt_idx, (int) PTR_ERR(dto));
				continue;
			}

			lod_qos_tgt_in_use(env, stripe_idx, mdt_idx);
			stripes[stripe_idx] = dto;
			ltd_qos_update(ltd, mdt, &total_weight);
			stripe_idx++;
			rc = 0;
			break;
		}

		/* no MDT found on this iteration, give up */
		if (rc)
			break;
	}

	if (unlikely(stripe_idx != stripe_count)) {
		/*
		 * when the decision to use weighted algorithm was made
		 * we had enough appropriate OSPs, but this state can
		 * change anytime (no space on MDT, broken connection, etc)
		 * so it's possible OSP won't be able to provide us with
		 * an object due to just changed state
		 */
		CDEBUG(D_OTHER, "%s: wanted %d objects, found only %d\n",
		       lod2obd(lod)->obd_name, stripe_count, stripe_idx);
		for (i = saved_idx; i < stripe_idx; i++) {
			LASSERT(stripes[i] != NULL);
			dt_object_put(env, stripes[i]);
			stripes[i] = NULL;
		}

		/* makes sense to rebalance next time */
		set_bit(LQ_DIRTY, &ltd->ltd_qos.lq_flags);
		clear_bit(LQ_SAME_SPACE, &ltd->ltd_qos.lq_flags);

		rc = -EAGAIN;
	} else {
		rc = stripe_idx;
	}

unlock:
	up_write(&ltd->ltd_qos.lq_rw_sem);

	RETURN(rc);
}

/**
 * lod_get_stripe_count_plain() - Check stripe count the caller can use.
 * @lod: LOD device
 * @lo: The lod_object
 * @stripe_count: count the caller would like to use
 * @overstriping: if overstriping is allowed (overstriping is allowing more
 * stripes than available target)
 * @flags: Indicates if user specifed stripe count is to be used for default
 *
 * For new layouts (no initialized components), check the total size of the
 * layout against the maximum EA size from the backing file system.  This
 * stops us from creating a layout which will be too large once initialized.
 *
 * For existing layouts (with initialized components):
 * Find the maximal possible stripe count not greater than \a stripe_count.
 * If the provided stripe count is 0, then the filesystem's default is used.
 *
 * Returns the maximum usable stripe count
 */
__u16 lod_get_stripe_count_plain(struct lod_device *lod, struct lod_object *lo,
				 __u16 stripe_count, bool overstriping,
				 enum lod_uses_hint *flags)
{
	struct lov_desc *lov_desc = &lod->lod_ost_descs.ltd_lov_desc;

	if (!stripe_count)
		stripe_count = lov_desc->ld_default_stripe_count;

	/* Overstriping allows more stripes than targets */
	if (stripe_count > lov_desc->ld_active_tgt_count) {
		if (!overstriping) {
			*flags |= LOD_USES_DEFAULT_STRIPE;
			if (stripe_count == LOV_ALL_STRIPES &&
			    lod->lod_max_stripecount)
				stripe_count = lod->lod_max_stripecount;
			else
				stripe_count = lov_desc->ld_active_tgt_count;
		} else if (stripe_count <= LOV_ALL_STRIPES &&
			   stripe_count >= LOV_ALL_STRIPES_WIDE) {
			stripe_count = lov_desc->ld_active_tgt_count *
				(LOV_ALL_STRIPES - stripe_count + 1);
		}
	}
	if (!stripe_count)
		stripe_count = 1;

	if (stripe_count > LOV_MAX_STRIPE_COUNT)
		stripe_count = LOV_MAX_STRIPE_COUNT;

	return stripe_count;
}

__u16 lod_get_stripe_count(struct lod_device *lod, struct lod_object *lo,
			   int comp_idx, __u16 stripe_count, bool overstriping,
			   enum lod_uses_hint *flags)
{
	__u32 max_stripes = LOV_MAX_STRIPE_COUNT_OLD;
	/* max stripe count is based on OSD ea size */
	unsigned int easize = lod->lod_osd_max_easize;
	int i;

	ENTRY;

	stripe_count = lod_get_stripe_count_plain(lod, lo, stripe_count,
						  overstriping, flags);

	if (lo->ldo_is_composite) {
		struct lod_layout_component *lod_comp;
		unsigned int header_sz = sizeof(struct lov_comp_md_v1);
		unsigned int init_comp_sz = 0;
		unsigned int total_comp_sz = 0;
		unsigned int comp_sz;

		header_sz += sizeof(struct lov_comp_md_entry_v1) *
				lo->ldo_comp_cnt;

		for (i = 0; i < lo->ldo_comp_cnt; i++) {
			unsigned int stripes;

			if (i == comp_idx)
				continue;

			lod_comp = &lo->ldo_comp_entries[i];
			/* Extension comp is never inited - 0 stripes on disk */
			stripes = lod_comp->llc_flags & LCME_FL_EXTENSION ? 0 :
				lod_comp->llc_stripe_count;

			comp_sz = lov_mds_md_size(stripes, LOV_MAGIC_V3);
			total_comp_sz += comp_sz;
			if (lod_comp->llc_flags & LCME_FL_INIT)
				init_comp_sz += comp_sz;
		}

		if (init_comp_sz > 0)
			total_comp_sz = init_comp_sz;

		header_sz += total_comp_sz;

		if (easize > header_sz)
			easize -= header_sz;
		else
			easize = 0;
	}

	max_stripes = lov_mds_md_max_stripe_count(easize, LOV_MAGIC_V3);
	max_stripes = (max_stripes == 0) ? 0 : max_stripes - 1;

	stripe_count = min_t(__u16, stripe_count, max_stripes);
	RETURN(stripe_count);
}

/**
 * lod_use_defined_striping() - Create in-core respresentation for a
 * fully-defined striping
 * @env: execution environment for this thread
 * @mo: LOD object
 * @buf: buffer containing the striping
 *
 * When the caller passes a fully-defined striping (i.e. everything including
 * OST object FIDs are defined), then we still need to instantiate LU-cache
 * with the objects representing the stripes defined. This function completes
 * that task.
 *
 * Return:
 * * %0 on success
 * * %negative negated errno on error
 */
int lod_use_defined_striping(const struct lu_env *env,
			     struct lod_object *mo,
			     const struct lu_buf *buf)
{
	struct lod_layout_component *lod_comp;
	struct lov_mds_md_v1   *v1 = buf->lb_buf;
	struct lov_mds_md_v3   *v3 = buf->lb_buf;
	struct lov_comp_md_v1  *comp_v1 = NULL;
	struct lov_ost_data_v1 *objs;
	__u32	magic;
	__u16	comp_cnt;
	__u16	mirror_cnt;
	int	rc = 0, i;
	ENTRY;

	mutex_lock(&mo->ldo_layout_mutex);
	lod_striping_free_nolock(env, mo);

	magic = le32_to_cpu(v1->lmm_magic) & ~LOV_MAGIC_DEFINED;

	if (magic != LOV_MAGIC_V1 && magic != LOV_MAGIC_V3 &&
	    magic != LOV_MAGIC_COMP_V1 && magic != LOV_MAGIC_FOREIGN)
		GOTO(unlock, rc = -EINVAL);

	/* layout generation must be preserved, otherwise client won't
	 * be able to refresh it having a more recent generation */
	if (magic == LOV_MAGIC_V1 || magic == LOV_MAGIC_V3) {
		mo->ldo_is_composite = 0;
		mo->ldo_flr_state = LCM_FL_NONE;
		comp_cnt = 1;
		mirror_cnt = 0;
		mo->ldo_layout_gen = le16_to_cpu(v1->lmm_layout_gen);
	} else if (magic == LOV_MAGIC_COMP_V1) {
		comp_v1 = buf->lb_buf;
		comp_cnt = le16_to_cpu(comp_v1->lcm_entry_count);
		if (comp_cnt == 0)
			GOTO(unlock, rc = -EINVAL);
		mirror_cnt = le16_to_cpu(comp_v1->lcm_mirror_count) + 1;
		mo->ldo_flr_state = le16_to_cpu(comp_v1->lcm_flags) &
					LCM_FL_FLR_MASK;
		mo->ldo_is_composite = 1;
		mo->ldo_layout_gen = le32_to_cpu(comp_v1->lcm_layout_gen);
	} else if (magic == LOV_MAGIC_FOREIGN) {
		struct lov_foreign_md *foreign;
		size_t length;

		mo->ldo_flr_state = LCM_FL_NONE;

		if (buf->lb_len < offsetof(typeof(*foreign), lfm_value)) {
			CDEBUG(D_LAYOUT,
			       "buf len %zu < min lov_foreign_md size (%zu)\n",
			       buf->lb_len,
			       offsetof(typeof(*foreign), lfm_value));
			GOTO(out, rc = -EINVAL);
		}
		foreign = (struct lov_foreign_md *)buf->lb_buf;
		length = lov_foreign_size_le(foreign);
		if (buf->lb_len < length) {
			CDEBUG(D_LAYOUT,
			       "buf len %zu < this lov_foreign_md size (%zu)\n",
			       buf->lb_len, length);
			GOTO(out, rc = -EINVAL);
		}

		/* just cache foreign LOV EA raw */
		rc = lod_alloc_foreign_lov(mo, length);
		if (rc)
			GOTO(out, rc);
		memcpy(mo->ldo_foreign_lov, buf->lb_buf, length);
		GOTO(out, rc);
	} else {
		GOTO(out, rc = -EINVAL);
	}

	rc = lod_alloc_comp_entries(mo, mirror_cnt, comp_cnt);
	if (rc)
		GOTO(unlock, rc);

	for (i = 0; i < comp_cnt; i++) {
		struct lu_extent *ext;
		char	*pool_name;
		__u32	offs;

		lod_comp = &mo->ldo_comp_entries[i];

		if (mo->ldo_is_composite) {
			struct lov_comp_md_entry_v1 *ent =
						&comp_v1->lcm_entries[i];

			offs = le32_to_cpu(ent->lcme_offset);
			v1 = (struct lov_mds_md_v1 *)((char *)comp_v1 + offs);
			v3 = (struct lov_mds_md_v3 *)v1;
			magic = le32_to_cpu(v1->lmm_magic);

			ext = &ent->lcme_extent;
			lod_comp->llc_extent.e_start =
				le64_to_cpu(ext->e_start);
			lod_comp->llc_extent.e_end = le64_to_cpu(ext->e_end);
			lod_comp->llc_flags = le32_to_cpu(ent->lcme_flags);
			lod_comp->llc_timestamp = lcme_timestamp_time_unpack(
				le64_to_cpu(ent->lcme_time_and_id));
			lod_comp->llc_mirror_link_id = lcme_timestamp_id_unpack(
				le64_to_cpu(ent->lcme_time_and_id));
			lod_comp->llc_dstripe_count =
				comp_v1->lcm_entries[i].lcme_dstripe_count;
			lod_comp->llc_cstripe_count =
				comp_v1->lcm_entries[i].lcme_cstripe_count;
			lod_comp->llc_ec_version =
				comp_v1->lcm_entries[i].lcme_ec_version;
			lod_comp->llc_id = le32_to_cpu(ent->lcme_id);
			if (lod_comp->llc_id == LCME_ID_INVAL)
				GOTO(out, rc = -EINVAL);

			lod_comp->llc_magic = magic;
			if (magic == LOV_MAGIC_FOREIGN) {
				rc = lod_init_comp_foreign(lod_comp, v1);
				if (rc)
					GOTO(out, rc);
				continue;
			}
		} else {
			lod_comp->llc_magic = magic;
		}

		pool_name = NULL;
		if (magic == LOV_MAGIC_V1) {
			objs = &v1->lmm_objects[0];
		} else if (magic == LOV_MAGIC_V3) {
			objs = &v3->lmm_objects[0];
			if (v3->lmm_pool_name[0] != '\0')
				pool_name = v3->lmm_pool_name;
		} else {
			CDEBUG(D_LAYOUT, "Invalid magic %x\n", magic);
			GOTO(out, rc = -EINVAL);
		}

		lod_comp->llc_pattern = le32_to_cpu(v1->lmm_pattern);
		lod_comp->llc_stripe_size = le32_to_cpu(v1->lmm_stripe_size);
		lod_comp->llc_stripe_count = le16_to_cpu(v1->lmm_stripe_count);

		/* set parity component pattern */
		if (lod_comp->llc_flags & LCME_FL_PARITY)
			lod_comp_set_ec_pattern(&lod_comp->llc_pattern);
		if (mo->ldo_is_composite)
			lod_comp_shrink_to_extent(lod_comp);
		lod_comp->llc_layout_gen = le16_to_cpu(v1->lmm_layout_gen);
		/**
		 * The stripe_offset of an uninit-ed component is stored in
		 * the lmm_layout_gen
		 */
		if (mo->ldo_is_composite && !lod_comp_inited(lod_comp))
			lod_comp->llc_stripe_offset = lod_comp->llc_layout_gen;
		lod_obj_set_pool(mo, i, pool_name);

		if ((!mo->ldo_is_composite || lod_comp_inited(lod_comp)) &&
		    !(lod_comp->llc_pattern & LOV_PATTERN_F_RELEASED) &&
		    !(lod_comp->llc_pattern & LOV_PATTERN_MDT)) {
			/* no stripes, from the layout or an empty extent */
			if (lod_comp->llc_stripe_count == 0)
				GOTO(out, rc = -EINVAL);
			rc = lod_initialize_objects(env, mo, objs, i);
			if (rc)
				GOTO(out, rc);
		}
	}

	if (mo->ldo_is_composite)
		lod_layout_scrub(mo->ldo_comp_entries, mo->ldo_comp_cnt);

	rc = lod_fill_mirrors(mo);
	if (!rc)
		rc = lod_verify_ec_parity_comps(mo, true);
	GOTO(out, rc);
out:
	if (rc)
		lod_striping_free_nolock(env, mo);
unlock:
	mutex_unlock(&mo->ldo_layout_mutex);

	RETURN(rc);
}

void lod_qos_set_pool(struct lod_object *lo, int pos, const char *pool_name)
{
	struct lod_device *d = lu2lod_dev(lod2lu_obj(lo)->lo_dev);
	struct lod_layout_component *lod_comp;
	struct lod_pool_desc *pool = NULL;
	__u32 idx;
	int j, rc = 0;

	/* In the function below, .hs_keycmp resolves to
	 * pool_hashkey_keycmp() */
	if (pool_name)
		pool = lod_find_pool(d, pool_name);

	if (!pool) {
		lod_obj_set_pool(lo, pos, pool_name);
		return;
	}

	lod_comp = &lo->ldo_comp_entries[pos];
	if (lod_comp->llc_stripe_offset != LOV_OFFSET_DEFAULT) {
		if (lod_comp->llc_ostlist.op_count) {
			for (j = 0; j < lod_comp->llc_ostlist.op_count; j++) {
				idx = lod_comp->llc_ostlist.op_array[j];
				rc = lod_check_index_in_pool(idx, pool);
				if (rc)
					break;
			}
		} else {
			idx = lod_comp->llc_stripe_offset;
			rc = lod_check_index_in_pool(idx, pool);
		}

		if (rc) {
			CDEBUG(D_LAYOUT, "%s: index %u is not in the pool %s, "
			       "dropping the pool\n", lod2obd(d)->obd_name,
			       idx, pool_name);
			pool_name = NULL;
		}
	}

	if (pool_name &&
	    lod_comp->llc_stripe_count > pool_tgt_count(pool) &&
	    !(lod_comp->llc_pattern & LOV_PATTERN_OVERSTRIPING))
		lod_comp->llc_stripe_count = pool_tgt_count(pool);

	lod_pool_putref(pool);
	lod_obj_set_pool(lo, pos, pool_name);
}

/**
 * lod_qos_ec_geom() - Get the EC geometry listed in a layout set by a client
 * @buf: layout that a client sets
 * @kp: array for the k and p of each data component
 * @max: size of @kp
 *
 * A copy of the layout that mdt_lmm_filter() sent to a client that cannot
 * see the parity has an HS_SOM mirror listing the k+p of each data component,
 * see LOV_HSM_EC_PREFIX.  It must be read before lod_verify_striping() drops
 * that mirror.
 *
 * Return: number of data components listed, or 0 if none or not valid
 */
static int lod_qos_ec_geom(const struct lu_buf *buf, struct lod_ec_kp *kp,
			   int max)
{
	const struct lov_comp_md_v1 *lcm = buf->lb_buf;
	const struct lov_comp_md_entry_v1 *ent;
	const struct lov_hsm_md *lhm = NULL;
	char geom[UUID_MAX + 1];
	unsigned int k, p;
	char *s, *tok, c;
	__u32 offset;
	int count, i, n = 0;

	if (buf->lb_len < sizeof(*lcm) ||
	    le32_to_cpu(lcm->lcm_magic) != LOV_USER_MAGIC_COMP_V1)
		return 0;

	count = le16_to_cpu(lcm->lcm_entry_count);
	if (buf->lb_len < sizeof(*lcm) + count * sizeof(*ent))
		return 0;

	for (i = 0; i < count && !lhm; i++) {
		ent = &lcm->lcm_entries[i];
		offset = le32_to_cpu(ent->lcme_offset);
		if (le32_to_cpu(ent->lcme_size) < sizeof(*lhm) ||
		    offset > buf->lb_len - sizeof(*lhm))
			continue;

		lhm = buf->lb_buf + offset;
		if (le32_to_cpu(lhm->lhm_magic) != LOV_MAGIC_FOREIGN ||
		    le32_to_cpu(lhm->lhm_type) != LU_FOREIGN_TYPE_POSIX ||
		    !(le32_to_cpu(lhm->lhm_flags) & HS_SOM))
			lhm = NULL;
	}
	if (!lhm)
		return 0;

	memcpy(geom, lhm->lhm_archive_uuid, UUID_MAX);
	geom[UUID_MAX] = '\0';
	if (strncmp(geom, LOV_HSM_EC_PREFIX, strlen(LOV_HSM_EC_PREFIX)) != 0)
		return 0;

	s = geom + strlen(LOV_HSM_EC_PREFIX);
	while ((tok = strsep(&s, ",")) != NULL) {
		if (n == max || sscanf(tok, "%u+%u%c", &k, &p, &c) != 2 ||
		    k == 0 || k > LOV_EC_MAX_DATA_STRIPES ||
		    p == 0 || p > LOV_EC_MAX_CODING_STRIPES ||
		    k + p > LOV_EC_MAX_TOTAL_STRIPES)
			return 0;

		kp[n].lek_k = k;
		kp[n].lek_p = p;
		n++;
	}

	return n;
}

/**
 * lod_qos_add_parity() - Add the parity listed in a copied layout
 * @lo: LOD object, with the components parsed from the layout
 * @kp: k and p of each data component, from lod_qos_ec_geom()
 * @count: number of entries in @kp
 *
 * Protect the data mirror again with parity components, as a client that
 * could see the parity would have created them, unless the layout no longer
 * matches the listed geometry, then the file is not erasure coded.
 *
 * Return: 0 on success, or negative errno
 */
static int lod_qos_add_parity(struct lod_object *lo, const struct lod_ec_kp *kp,
			      int count)
{
	struct lod_device *d = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	int i, rc;

	if (!lo->ldo_is_composite || lo->ldo_mirror_count != 1 ||
	    lo->ldo_comp_cnt != count)
		goto plain;

	for (i = 0; i < count; i++)
		if (!lod_comp_can_add_parity(&lo->ldo_comp_entries[i]))
			goto plain;

	rc = lod_layout_add_parity(lo, 0, count - 1, kp, false);
	if (rc)
		return rc;

	lo->ldo_flr_state = LCM_FL_RDONLY;

	return 0;

plain:
	CDEBUG(D_LAYOUT, "%s: "DFID": layout does not match its EC geometry\n",
	       lod2obd(d)->obd_name, PFID(lod_object_fid(lo)));

	return 0;
}

/**
 * lod_qos_parse_config() - Parse suggested striping configuration.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @buf: buffer containing the striping
 *
 * The caller gets a suggested striping configuration from a number of sources
 * including per-directory default and applications. Then it needs to verify
 * the suggested striping is valid, apply missing bits and store the resulting
 * configuration in the object to be used by the allocator later. Must not be
 * called concurrently against the same object. It's OK to provide a
 * fully-defined striping.
 *
 * Return:
 * * %0 on success
 * * %negative negated errno on error
 */
int lod_qos_parse_config(const struct lu_env *env, struct lod_object *lo,
			 const struct lu_buf *buf)
{
	struct lod_layout_component *lod_comp;
	struct lod_device *d = lu2lod_dev(lod2lu_obj(lo)->lo_dev);
	struct lov_desc *desc = &d->lod_ost_descs.ltd_lov_desc;
	struct lov_user_md_v1 *v1 = NULL;
	struct lov_user_md_v3 *v3 = NULL;
	struct lov_comp_md_v1 *comp_v1 = NULL;
	struct lov_foreign_md *lfm = NULL;
	char def_pool[LOV_MAXPOOLNAME + 1];
	struct lod_ec_kp kp[UUID_MAX / 4];
	int kp_cnt;
	__u32 magic;
	__u16 comp_cnt;
	__u16 mirror_cnt;
	int i, rc;
	ENTRY;

	if (buf == NULL || buf->lb_buf == NULL || buf->lb_len == 0)
		RETURN(0);

	memset(def_pool, 0, sizeof(def_pool));
	if (lo->ldo_comp_entries != NULL)
		lod_layout_get_pool(lo->ldo_comp_entries, lo->ldo_comp_cnt,
				    def_pool, sizeof(def_pool));

	/* free default striping info */
	if (lo->ldo_is_foreign)
		lod_free_foreign_lov(lo);
	else
		lod_free_comp_entries(lo);

	kp_cnt = lod_qos_ec_geom(buf, kp, ARRAY_SIZE(kp));
	rc = lod_verify_striping(env, d, lo, buf, false);
	if (rc)
		RETURN(-EINVAL);

	v3 = buf->lb_buf;
	v1 = buf->lb_buf;
	comp_v1 = buf->lb_buf;
	/* {lmm,lfm}_magic position/length work for all LOV formats */
	magic = v1->lmm_magic;

	if (unlikely(le32_to_cpu(magic) & LOV_MAGIC_DEFINED)) {
		/* try to use as fully defined striping */
		rc = lod_use_defined_striping(env, lo, buf);
		RETURN(rc);
	}

	switch (magic) {
	case __swab32(LOV_USER_MAGIC_V1):
		lustre_swab_lov_user_md_v1(v1);
		magic = v1->lmm_magic;
		fallthrough;
	case LOV_USER_MAGIC_V1:
		break;
	case __swab32(LOV_USER_MAGIC_V3):
		lustre_swab_lov_user_md_v3(v3);
		magic = v3->lmm_magic;
		fallthrough;
	case LOV_USER_MAGIC_V3:
		break;
	case __swab32(LOV_USER_MAGIC_SPECIFIC):
		lustre_swab_lov_user_md_v3(v3);
		lustre_swab_lov_user_md_objects(v3->lmm_objects,
						v3->lmm_stripe_count);
		magic = v3->lmm_magic;
		fallthrough;
	case LOV_USER_MAGIC_SPECIFIC:
		break;
	case __swab32(LOV_USER_MAGIC_COMP_V1):
		lustre_swab_lov_comp_md_v1(comp_v1);
		magic = comp_v1->lcm_magic;
		fallthrough;
	case LOV_USER_MAGIC_COMP_V1:
		break;
	case __swab32(LOV_USER_MAGIC_FOREIGN):
		lfm = buf->lb_buf;
		__swab32s(&lfm->lfm_magic);
		__swab32s(&lfm->lfm_length);
		__swab32s(&lfm->lfm_type);
		__swab32s(&lfm->lfm_flags);
		magic = lfm->lfm_magic;
		fallthrough;
	case LOV_USER_MAGIC_FOREIGN:
		if (!lfm)
			lfm = buf->lb_buf;
		rc = lod_alloc_foreign_lov(lo, lov_foreign_size(lfm));
		if (rc)
			RETURN(rc);
		memcpy(lo->ldo_foreign_lov, buf->lb_buf,
		       lov_foreign_size(lfm));
		RETURN(0);
	default:
		CERROR("%s: unrecognized magic %X\n",
		       lod2obd(d)->obd_name, magic);
		RETURN(-EINVAL);
	}

	lustre_print_user_md(D_OTHER, v1, "parse config");

	if (magic == LOV_USER_MAGIC_COMP_V1) {
		comp_cnt = comp_v1->lcm_entry_count;
		if (comp_cnt == 0)
			RETURN(-EINVAL);
		mirror_cnt =  comp_v1->lcm_mirror_count + 1;
		if (mirror_cnt > 1)
			lo->ldo_flr_state = LCM_FL_RDONLY;
		lo->ldo_is_composite = 1;
	} else {
		comp_cnt = 1;
		mirror_cnt = 0;
		lo->ldo_is_composite = 0;
	}

	rc = lod_alloc_comp_entries(lo, mirror_cnt, comp_cnt);
	if (rc)
		RETURN(rc);

	LASSERT(lo->ldo_comp_entries);

	for (i = 0; i < comp_cnt; i++) {
		struct lu_extent *ext;
		char *pool_name;
		struct lov_comp_md_entry_v1 *lcme = NULL;

		lod_comp = &lo->ldo_comp_entries[i];

		if (lo->ldo_is_composite) {
			lcme = &comp_v1->lcm_entries[i];
			v1 = (struct lov_user_md *)((char *)comp_v1 +
						    lcme->lcme_offset);
			ext = &lcme->lcme_extent;
			lod_comp->llc_extent = *ext;
			lod_comp->llc_flags = lcme->lcme_flags &
					      LCME_CL_COMP_FLAGS;
			lod_comp->llc_mirror_link_id =
				lcme_timestamp_id_unpack(lcme->lcme_time_and_id);

			lod_comp->llc_dstripe_count = lcme->lcme_dstripe_count;
			lod_comp->llc_cstripe_count = lcme->lcme_cstripe_count;
			lod_comp->llc_ec_version = lcme->lcme_ec_version;
		}

		pool_name = NULL;
		if (def_pool[0] != '\0')
			pool_name = def_pool;

		if (v1->lmm_magic == LOV_USER_MAGIC_V3 ||
		    v1->lmm_magic == LOV_USER_MAGIC_SPECIFIC) {
			v3 = (struct lov_user_md_v3 *)v1;

			if (lov_pool_is_ignored(v3->lmm_pool_name))
				pool_name = NULL;
			else if (v3->lmm_pool_name[0] != '\0' &&
				 !lov_pool_is_inherited(v3->lmm_pool_name))
				pool_name = v3->lmm_pool_name;

			if (v3->lmm_magic == LOV_USER_MAGIC_SPECIFIC) {
				rc = lod_comp_copy_ost_lists(lod_comp, v3);
				if (rc)
					GOTO(free_comp, rc);
			}
		}

		if (v1->lmm_pattern == 0)
			v1->lmm_pattern = LOV_PATTERN_RAID0;
		if (!lov_pattern_available(v1->lmm_pattern)) {
			CDEBUG(D_LAYOUT, "%s: invalid pattern: %x\n",
			       lod2obd(d)->obd_name, v1->lmm_pattern);
			GOTO(free_comp, rc = -EINVAL);
		}

		lod_comp->llc_pattern = v1->lmm_pattern;
		lod_comp->llc_stripe_size = v1->lmm_stripe_size;
		lod_adjust_stripe_size(lod_comp, desc->ld_default_stripe_size);

		lod_comp->llc_stripe_count = desc->ld_default_stripe_count;
		if (v1->lmm_stripe_count ||
		    (lov_pattern(v1->lmm_pattern) & LOV_PATTERN_MDT))
			lod_comp->llc_stripe_count = v1->lmm_stripe_count;

		if ((lov_pattern(lod_comp->llc_pattern) & LOV_PATTERN_MDT) &&
		    lod_comp->llc_stripe_count != 0) {
			CDEBUG(D_LAYOUT, "%s: invalid stripe count: %u\n",
			       lod2obd(d)->obd_name,
			       lod_comp->llc_stripe_count);
			GOTO(free_comp, rc = -EINVAL);
		}
		/* set parity component pattern */
		if (lod_comp->llc_flags & LCME_FL_PARITY)
			lod_comp_set_ec_pattern(&lod_comp->llc_pattern);
		if (lo->ldo_is_composite)
			lod_comp_shrink_to_extent(lod_comp);

		if ((lov_pattern(lod_comp->llc_pattern) & LOV_PATTERN_COMPRESS) &&
		    lcme) {
			lod_comp->llc_compr_type = lcme->lcme_compr_type;
			lod_comp->llc_compr_lvl = lcme->lcme_compr_lvl;
			lod_comp->llc_compr_chunk_lum_bits =
					lcme->lcme_compr_chunk_lum_bits;
		}

		lod_comp->llc_stripe_offset = v1->lmm_stripe_offset;
		lod_qos_set_pool(lo, i, pool_name);
	}

	if (lo->ldo_is_composite) {
		lod_layout_unbind_ec_links(lo->ldo_comp_entries,
					   lo->ldo_comp_cnt,
					   comp_v1->lcm_entries);
		lod_layout_scrub(lo->ldo_comp_entries, lo->ldo_comp_cnt);
	}

	if (kp_cnt) {
		rc = lod_qos_add_parity(lo, kp, kp_cnt);
		if (rc)
			GOTO(free_comp, rc);
	}

	RETURN(0);

free_comp:
	lod_free_comp_entries(lo);
	RETURN(rc);
}

/*
 * prepare enough OST avoidance bitmap space
 */
static int lod_prepare_avoidance(const struct lu_env *env,
				 struct lod_object *lo)
{
	struct lod_device *d = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_avoid_guide *lag = &lod_env_info(env)->lti_avoid;
	unsigned long *bitmap = NULL;
	__u32 new_ost_size = d->lod_ost_size;
	__u32 *new_oss = NULL;
	__u32 new_oss_size;

	/*
	 * usually there are multiple OSTs in one OSS, but we don't
	 * know the exact OSS number, so we choose a safe option,
	 * using OST count to allocate the array to store the OSS
	 * id.
	 */
	new_oss_size = d->lod_ost_count;

	/* reset OSS avoid guide array */
	lag->lag_oaa_count = 0;
	if (lag->lag_oss_avoid_array && lag->lag_oaa_size < d->lod_ost_count) {
		OBD_FREE_PTR_ARRAY(lag->lag_oss_avoid_array, lag->lag_oaa_size);
		lag->lag_oss_avoid_array = NULL;
		lag->lag_oaa_size = 0;
	}

	/* init OST avoid guide bitmap */
	lag->lag_ost_avail = d->lod_ost_count;
	if (lag->lag_ost_avoid_bitmap) {
		if (new_ost_size <= lag->lag_ost_avoid_size) {
			bitmap_zero(lag->lag_ost_avoid_bitmap,
				    lag->lag_ost_avoid_size);
		} else {
			bitmap_free(lag->lag_ost_avoid_bitmap);
			lag->lag_ost_avoid_bitmap = NULL;
		}
	}

	if (!lag->lag_ost_avoid_bitmap) {
		bitmap = bitmap_zalloc(new_ost_size, GFP_KERNEL);
		if (!bitmap)
			return -ENOMEM;
	}

	if (!lag->lag_oss_avoid_array) {
		OBD_ALLOC_PTR_ARRAY(new_oss, new_oss_size);
		if (!new_oss) {
			bitmap_free(bitmap);
			return -ENOMEM;
		}
	}

	if (new_oss) {
		lag->lag_oss_avoid_array = new_oss;
		lag->lag_oaa_size = new_oss_size;
	}
	if (bitmap) {
		lag->lag_ost_avoid_bitmap = bitmap;
		lag->lag_ost_avoid_size = new_ost_size;
	}

	return 0;
}

/**
 * lod_ec_check_parity_fits() - Check that a parity fits its extent
 * @lo: LOD object
 * @parity: parity component
 * @data_stripe_count: stripe count of the data component @parity protects
 *
 * See ec_parity_fits(). llapi checks this when the layout is set, but a
 * data component that shrank its EC geometry for lack of OSTs, or a
 * layout from another client, may still not fit.
 *
 * Return: 0 if the parity fits, -EINVAL otherwise.
 */
static int lod_ec_check_parity_fits(struct lod_object *lo,
				    struct lod_layout_component *parity,
				    __u16 data_stripe_count)
{
	struct ec_parity_geom g;

	ec_parity_geom_init(&g, data_stripe_count, parity->llc_dstripe_count,
			    parity->llc_stripe_size,
			    parity->llc_extent.e_start);
	if (ec_parity_fits(&g, parity->llc_extent.e_end))
		return 0;

	CDEBUG(D_LAYOUT,
	       DFID": EC parity of "DEXT" does not fit, data stripe count %u, stripe size %u: rc = %d\n",
	       PFID(lu_object_fid(lod2lu_obj(lo))), PEXT(&parity->llc_extent),
	       data_stripe_count, parity->llc_stripe_size, -EINVAL);
	return -EINVAL;
}

/*
 * Collect information of used OSTs and OSSs in the overlapped components
 * of other mirrors
 */
static void lod_collect_avoidance(struct lod_object *lo,
				  struct lod_avoid_guide *lag,
				  int comp_idx)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_layout_component *lod_comp = &lo->ldo_comp_entries[comp_idx];
	unsigned long *bitmap = lag->lag_ost_avoid_bitmap;
	int i, j;

	/* iterate components */
	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		struct lod_layout_component *comp;

		/**
		 * skip mirror containing component[comp_idx], we only
		 * collect OSTs info of conflicting component in other mirrors,
		 * so that during read, if OSTs of a mirror's component are
		 * not available, we still have other mirror with different
		 * OSTs to read the data.
		 */
		comp = &lo->ldo_comp_entries[i];
		if (comp->llc_id != LCME_ID_INVAL &&
		    mirror_id_of(comp->llc_id) ==
						mirror_id_of(lod_comp->llc_id))
			continue;

		/**
		 * skip non-overlapped or un-instantiated components,
		 * NOTE: don't use lod_comp_inited(comp) to judge
		 * whether @comp has been inited, since during
		 * declare phase, comp->llc_stripe has been allocated
		 * while it's init flag not been set until the exec
		 * phase.
		 */
		if (!lu_extent_is_overlapped(&comp->llc_extent,
					     &lod_comp->llc_extent) ||
		    !comp->llc_stripe)
			continue;

		/**
		 * collect used OSTs index and OSS info from a
		 * component
		 */
		for (j = 0; j < comp->llc_stripe_count; j++) {
			struct lod_tgt_desc *ost;
			struct lu_svr_qos *lsq;
			int k;

			ost = OST_TGT(lod, comp->llc_ost_indices[j]);
			lsq = ost->ltd_qos.ltq_svr;

			if (test_bit(ost->ltd_index, bitmap))
				continue;

			CDEBUG(D_OTHER, "OST%d used in conflicting mirror component\n", ost->ltd_index);
			set_bit(ost->ltd_index, bitmap);
			lag->lag_ost_avail--;

			for (k = 0; k < lag->lag_oaa_count; k++) {
				if (lag->lag_oss_avoid_array[k] ==
				    lsq->lsq_id)
					break;
			}
			if (k == lag->lag_oaa_count) {
				lag->lag_oss_avoid_array[k] =
							lsq->lsq_id;
				lag->lag_oaa_count++;
			}
		}
	}
}

/**
 * lod_ec_fdom_count() - Count the failure domains available to a layout
 * @lod: LOD device
 * @pool_name: pool of the layout component, or NULL for all OSTs
 * @limit: stop counting at this many domains
 * @avoid: OSTs used by other mirrors, or NULL
 * @nost: returns the number of active OSTs in the pool that the data may use
 *
 * Count the different failure domains of the active OSTs in the pool, up
 * to @limit.  An OST without a failure domain counts as a domain of its
 * own.  EC data never uses an OST in @avoid, so it is not counted in @nost,
 * and neither data nor parity use a failure domain of such an OST, so no
 * OST of that domain is counted.  An OST in @avoid without a domain is
 * still counted as a domain, as parity may use it.
 *
 * Context: the caller holds lod_getref() on the OSTs, which @avoid is
 * sized for.
 *
 * Return: number of domains, at most @limit, or 0 if none is active or
 * on allocation failure
 */
static unsigned int lod_ec_fdom_count(struct lod_device *lod,
				      const char *pool_name,
				      unsigned int limit,
				      const unsigned long *avoid,
				      unsigned int *nost)
{
	struct lod_pool_desc *pool = NULL;
	unsigned int count = 0, navoid = 0, nalloc = 0, i, j;
	struct lu_tgt_pool *osts;
	__u32 *fdoms, *avoided = NULL;

	*nost = 0;
	OBD_ALLOC_PTR_ARRAY(fdoms, limit);
	if (!fdoms)
		return 0;

	if (pool_name)
		pool = lod_find_pool(lod, pool_name);
	osts = pool ? &pool->pool_obds : &lod->lod_ost_descs.ltd_tgt_pool;
	down_read(&osts->op_rw_sem);
	if (avoid && lod->lod_ost_count) {
		nalloc = lod->lod_ost_count;
		OBD_ALLOC_PTR_ARRAY(avoided, nalloc);
	}
	/* the domains of OSTs that other mirrors use, in any pool */
	for_each_set_bit(i, avoid, avoided ? lod->lod_ost_size : 0) {
		__u32 fdom;

		if (!test_bit(i, lod->lod_ost_bitmap) || navoid == nalloc)
			continue;
		fdom = OST_TGT(lod, i)->ltd_qos.ltq_failure_domain;
		for (j = 0; fdom && j < navoid && avoided[j] != fdom; j++)
			;
		if (fdom && j == navoid)
			avoided[navoid++] = fdom;
	}
	for (i = 0; i < osts->op_count; i++) {
		struct lod_tgt_desc *ost;
		__u32 fdom;

		if (!test_bit(osts->op_array[i], lod->lod_ost_bitmap))
			continue;
		ost = OST_TGT(lod, osts->op_array[i]);
		if (!ost->ltd_active)
			continue;
		fdom = ost->ltd_qos.ltq_failure_domain;
		for (j = 0; fdom && j < navoid && avoided[j] != fdom; j++)
			;
		if (fdom && j < navoid)
			continue;
		if (!avoid || !test_bit(osts->op_array[i], avoid))
			(*nost)++;
		if (count == limit)
			continue;
		if (!fdom) {
			fdoms[count++] = 0;
			continue;
		}
		for (j = 0; j < count && fdoms[j] != fdom; j++)
			;
		if (j == count)
			fdoms[count++] = fdom;
	}
	up_read(&osts->op_rw_sem);
	if (pool)
		lod_pool_putref(pool);
	if (avoided)
		OBD_FREE_PTR_ARRAY(avoided, nalloc);
	OBD_FREE_PTR_ARRAY(fdoms, limit);

	return count;
}

/**
 * lod_ec_fit_fdoms() - Fit the raid sets of an EC layout into its domains
 * @lod: LOD device
 * @data: EC-protected data component
 * @parity: parity component of @data
 * @avoid: OSTs used by overlapping components of other mirrors, or NULL
 *
 * Each raid set needs its data and M parity stripes in different failure
 * domains.  Without failure domains each active OST is one, so RR and QoS
 * fit the same K.  A -c component first gets at most one data stripe per
 * active OST.  If the largest raid set of the data stripes does not fit
 * into the domains with its parity, or a -c holds data on all OSTs in raid
 * sets smaller than K, use raid sets as large as the domains allow, at most
 * K and at least K - K/4 (or 3/4 of the stripes if fewer than K), as many
 * as there are data stripes for at K - K/4 each, and leave out the other
 * data stripes, see ec_split_stripes().  If raid sets that large do not
 * fit either, keep M and all (or all but one) of the data stripes in raid
 * sets as large as fit, since M may be larger than K.  Otherwise keep the
 * raid sets of K if they fit.  This only depends on the stripe count that
 * fits the OSTs, not on a larger one requested.
 *
 * Return:
 * * %0 if the raid sets fit, possibly with fewer data stripes each
 * * %-ENOSPC if there are no more OSTs or failure domains than M
 */
static int lod_ec_fit_fdoms(struct lod_device *lod,
			    struct lod_layout_component *data,
			    struct lod_layout_component *parity,
			    const unsigned long *avoid)
{
	unsigned int count = data->llc_stripe_count;
	unsigned int orig = count;
	unsigned int kreq = parity->llc_dstripe_count;
	unsigned int p = parity->llc_cstripe_count;
	struct ec_split_comp sc = { 0 };
	unsigned int nfdom, nost, k, kmin, k2;
	bool fitted = false;
	bool fits;

	/* a placed parity has its raid sets, but llapi places it after data */
	if (parity->llc_stripe)
		return 0;

	/* the largest raid set is at most K, or a small single raid set */
	nfdom = lod_ec_fdom_count(lod, data->llc_pool,
				  max_t(unsigned int, kreq,
					min_t(unsigned int, count,
					      EC_MIN_SPLIT_SIZE - 1)) + p,
				  avoid, &nost);
	if (!nfdom || !nost)
		return 0;
	/* -c places at most one data stripe per OST, see the RR shrink */
	if (!(data->llc_pattern & LOV_PATTERN_OVERSTRIPING))
		count = min(count, nost);
	/* the largest raid set, which can differ from the requested K */
	ec_split_stripes(count, kreq, &sc);
	k = sc.esc_k0;
	fits = k + p <= nfdom;
	if (!fits || (!(data->llc_pattern & LOV_PATTERN_OVERSTRIPING) &&
		      count >= nost && k < kreq)) {
		/*
		 * the raid sets do not fit, or a -c holds data on all OSTs in
		 * raid sets smaller than K: use raid sets as large as the
		 * OSTs or domains allow with the parity, down to 3/4 of K, as
		 * many as there are stripes for, and leave out the other data
		 * stripes, or keep the raid sets of K if they fit
		 */
		kmin = max(min(kreq, count) - min(kreq, count) / 4, 1U);
		k2 = min(kreq, nfdom > p ? nfdom - p : 0);
		if (k2 >= kmin) {
			count = min(count, max(count / kmin, 1U) * k2);
			/* at most LOV_MAX_STRIPE_COUNT parity stripes */
			count = min(count, LOV_MAX_STRIPE_COUNT / p * k2);
			ec_split_stripes(count, k2, &sc);
			/* an odd count with k2 == 2 puts 3 in a raid set */
			while (sc.esc_k0 > k2) {
				count--;
				ec_split_stripes(count, k2, &sc);
			}
			fitted = true;
		} else if (!fits && k2) {
			/*
			 * raid sets of 3/4 of K do not fit either, so keep M
			 * and the data stripes in the raid sets of k2 that do,
			 * with at most LOV_MAX_STRIPE_COUNT parity stripes
			 */
			count = min(count, LOV_MAX_STRIPE_COUNT / p * k2);
			ec_split_stripes(count, k2, &sc);
			while (sc.esc_k0 > k2) {
				count--;
				ec_split_stripes(count, k2, &sc);
			}
			fitted = true;
		} else if (!fits) {
			CDEBUG(D_LAYOUT, "%s: EC %u+%u needs more than %u OSTs or domains\n",
			       lod2obd(lod)->obd_name, kreq, p, nfdom);
			return -ENOSPC;
		}
	}
	if (!fitted) {
		/*
		 * the data stripes of a -c layout need different domains in
		 * runs of K, and a later re-split can make raid sets of K
		 * again, so use the smaller raid sets of the same split
		 */
		k2 = kreq;
		if (k < kreq && nfdom < kreq + p && ec_raidset_count(&sc) > 1)
			k2 = k;
	}

	if (k2 != kreq || count != orig)
		CDEBUG(D_LAYOUT,
		       "%s: EC %u stripes %u+%u reduced to %u stripes %u+%u for %u OSTs or domains\n",
		       lod2obd(lod)->obd_name, orig, kreq, p, count, k2, p,
		       nfdom);
	data->llc_stripe_count = count;
	parity->llc_dstripe_count = k2;
	data->llc_dstripe_count = k2;

	return 0;
}

/**
 * lod_comp_prep_create() - Create a striping for an object.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @attr: attributes OST objects will be declared with
 * @th: transaction handle
 * @comp_idx: index of ldo_comp_entries
 * @reserve: space to reserve on target device
 *
 * The function creates a new striping for the object. The function tries QoS
 * algorithm first unless free space is distributed evenly among OSTs, but
 * by default RR algorithm is preferred due to internal concurrency (QoS is
 * serialized). The caller must ensure no concurrent calls to the function
 * are made against the same object.
 *
 * Return:
 * * %0 on success
 * * %negative negated errno on error
 */
int lod_comp_prep_create(const struct lu_env *env, struct lod_object *lo,
			 struct lu_attr *attr, struct thandle *th,
			 int comp_idx, __u64 reserve)
{
	struct lod_layout_component *lod_comp, *data_comp = NULL;
	struct lod_device *d = lu2lod_dev(lod2lu_obj(lo)->lo_dev);
	struct lod_avoid_guide *lag = &lod_env_info(env)->lti_avoid;
	struct dt_object **stripe = NULL;
	__u32 *ost_indices = NULL;
	enum lod_uses_hint flags = LOD_USES_ASSIGNED_STRIPE;
	int stripe_len;
	int i, rc = 0;
	bool is_parity;
	bool is_ec;
	struct ec_split_comp sc = {0};
	ENTRY;

	LASSERT(lo);
	if (IS_ERR_OR_NULL(d))
		RETURN(d ? PTR_ERR(d) : -EINVAL);
	LASSERT(lo->ldo_comp_cnt > comp_idx && lo->ldo_comp_entries != NULL);
	lod_comp = &lo->ldo_comp_entries[comp_idx];
	if (lod_comp->llc_flags & LCME_FL_EXTENSION)
		RETURN(-EINVAL);

	/* A foreign/HSM component is being created */
	if (lod_comp->llc_magic == LOV_MAGIC_FOREIGN)
		RETURN(0);

	/* A released component is being created */
	if (lod_comp->llc_pattern & LOV_PATTERN_F_RELEASED)
		RETURN(0);

	/* A Data-on-MDT component is being created */
	if (lov_pattern(lod_comp->llc_pattern) & LOV_PATTERN_MDT)
		RETURN(0);

	if (lod_comp->llc_pool)
		lod_check_and_spill_pool(env, d, &lod_comp->llc_pool);

	/*
	 * A parity or EC-protected data component is paired with its linked
	 * component (see lod_comp_find_linked()). For a parity we size it (one
	 * OST per parity per raid set) and remember the data component for the
	 * raidset-aware allocator; for both we compute the raid-set split (sc)
	 * the allocators need.
	 */
	is_parity = lod_comp->llc_flags & LCME_FL_PARITY;
	/*
	 * The objects of a parity of a later EC version, e.g. given by a
	 * layout swap or open replay, were laid out as that MDS does it,
	 * so only declare them below.
	 */
	if (is_parity && lod_comp->llc_stripe &&
	    lod_comp->llc_ec_version > LCME_EC_VERSION_MAX)
		is_ec = false;
	else
		is_ec = is_parity || lod_comp->llc_dstripe_count;
	if (is_ec) {
		struct lod_layout_component *linked, *data, *parity;
		__u16 data_stripe_count = lod_comp->llc_stripe_count;

		/* a parity holds cstripe_count stripes per raid set */
		if (is_parity)
			lod_comp->llc_stripe_count =
				lod_comp->llc_cstripe_count;

		if (lod_comp->llc_mirror_link_id == 0)
			GOTO(out, rc = -EINVAL);

		/*
		 * lod_verify_striping() rejects zero k or p, but a layout
		 * loaded from disk does not pass through it again.
		 */
		if (lod_comp->llc_dstripe_count == 0 ||
		    (is_parity && lod_comp->llc_cstripe_count == 0))
			GOTO(out, rc = -EINVAL);

		/* new parity stripes use the version the user or template
		 * asked for, or the latest one this MDS knows if none or
		 * later, also for a layout copied from another file
		 */
		if (is_parity && !lod_comp->llc_stripe &&
		    (lod_comp->llc_ec_version == LCME_EC_NONE ||
		     lod_comp->llc_ec_version > LCME_EC_VERSION_MAX))
			lod_comp->llc_ec_version = LCME_EC_VERSION_MAX;

		linked = lod_comp_find_linked(lo, lod_comp);
		if (linked) {
			data = is_parity ? linked : lod_comp;
			parity = is_parity ? lod_comp : linked;
			/* a layout from disk is not checked for this */
			if (!parity->llc_dstripe_count ||
			    !parity->llc_cstripe_count)
				GOTO(out, rc = -EINVAL);

			/* before RR or QoS place new data stripes */
			if (!is_parity && !lod_comp->llc_stripe &&
			    !lod_comp->llc_ostlist.op_count &&
			    lod_comp->llc_stripe_offset == LOV_OFFSET_DEFAULT) {
				/* with the current failure domains */
				lod_qos_statfs_update(env, d,
						      &d->lod_ost_descs);
				/* and the OSTs other mirrors leave free */
				lod_getref(&d->lod_ost_descs);
				rc = lod_prepare_avoidance(env, lo);
				if (!rc) {
					lod_collect_avoidance(lo, lag,
							      comp_idx);
					rc = lod_ec_fit_fdoms(d, data, parity,
						lag->lag_ost_avoid_bitmap);
				}
				lod_putref(d, &d->lod_ost_descs);
				if (rc)
					GOTO(out, rc);
			}

			/*
			 * Raid-set split from the data stripe count and the
			 * parity's data width; the allocators use it to lay
			 * out both components.
			 */
			ec_split_stripes(data->llc_stripe_count,
					 parity->llc_dstripe_count, &sc);
			if (is_parity) {
				rc = lod_ec_check_parity_fits(lo, parity,
							data->llc_stripe_count);
				if (rc)
					GOTO(out, rc);

				/* one OST per raid set and parity */
				data_comp = data;
				lod_comp->llc_stripe_count =
					ec_raidset_count(&sc) *
					lod_comp->llc_cstripe_count;
			} else if (data->llc_pattern &
				   LOV_PATTERN_OVERSTRIPING) {
				/* TODO: should be set from userspace */
				parity->llc_pattern |= LOV_PATTERN_OVERSTRIPING;
			}
		} else if (is_parity) {
			/*
			 * The data component is normally in the same layout,
			 * but not when 'lfs mirror extend --ec' creates a
			 * parity component in a volatile file to merge into
			 * the file holding the data mirror it protects. The
			 * client sends the stripe count of that data component
			 * so the raid-set split can still be derived. A
			 * transient link id (LCME_FL_IS_LINK_ID) can only name
			 * a component within one layout, so in that case a
			 * missing counterpart remains an error.
			 */
			if ((lod_comp->llc_flags & LCME_FL_IS_LINK_ID) ||
			    data_stripe_count == 0)
				GOTO(out, rc = -EINVAL);

			rc = lod_ec_check_parity_fits(lo, lod_comp,
						      data_stripe_count);
			if (rc)
				GOTO(out, rc);

			/*
			 * The data component lives in the file this parity is
			 * merged into, not in this volatile file, so the
			 * allocator cannot yet keep the parity off its OSTs.
			 * Size the component and leave it uninstantiated: the
			 * resync that follows the merge allocates it against
			 * the full layout.
			 */
			lod_comp->llc_stripe_count =
				ec_parity_stripe_count(data_stripe_count,
						lod_comp->llc_dstripe_count,
						lod_comp->llc_cstripe_count);
			GOTO(out, rc = 0);
		} else {
			/*
			 * A data component without a parity component, which
			 * llapi does not make, has no parity to fit.  Split it
			 * by its own K, so a shrink keeps to its raid sets.
			 */
			ec_split_stripes(lod_comp->llc_stripe_count,
					 lod_comp->llc_dstripe_count, &sc);
		}
	}

	if (likely(!lod_comp->llc_stripe)) {
		/*
		 * no striping has been created so far
		 */
		if (lod_comp->llc_stripe_count == 0)
			GOTO(out, rc = -EINVAL);
		/*
		 * statfs and check OST targets now, since ld_active_tgt_count
		 * could be changed if some OSTs are [de]activated manually.
		 */
		lod_qos_statfs_update(env, d, &d->lod_ost_descs);
		/*
		 * An EC stripe count was already fitted to the OSTs by
		 * lod_ec_fit_fdoms(), unless OSTs were given with -i or -o,
		 * and RR/QoS may still shrink the geometry.  Only reject
		 * here when the LOV EA cannot hold that many stripes.
		 * lod_get_stripe_count() normally also clamps to
		 * ld_active_tgt_count when overstriping is false; pass
		 * overstriping=true so max_stripes is the EA capacity, not
		 * the OST count.
		 * Use a local flags so LOD_USES_DEFAULT_STRIPE is not set
		 * on the caller's flags as a side effect.
		 */
		if (lod_comp->llc_cstripe_count) {
			__u16 max_stripes;
			enum lod_uses_hint ea_flags =
				LOD_USES_ASSIGNED_STRIPE;

			max_stripes = lod_get_stripe_count(d, lo,
					comp_idx, LOV_MAX_STRIPE_COUNT,
					true, &ea_flags);
			if (lod_comp->llc_stripe_count > max_stripes) {
				CDEBUG(D_OTHER,
				       "EC stripe count %u exceeds LOV EA capacity %u\n",
				       lod_comp->llc_stripe_count,
				       max_stripes);
				GOTO(out, rc = -E2BIG);
			}
			stripe_len = lod_comp->llc_stripe_count;
		} else {
			stripe_len = lod_get_stripe_count(d, lo, comp_idx,
						  lod_comp->llc_stripe_count,
						  lod_comp->llc_pattern &
						  LOV_PATTERN_OVERSTRIPING,
						  &flags);
		}

		if (stripe_len == 0)
			GOTO(out, rc = -ERANGE);
		lod_comp->llc_stripe_count = stripe_len;
		OBD_ALLOC_PTR_ARRAY(stripe, stripe_len);
		if (stripe == NULL)
			GOTO(out, rc = -ENOMEM);
		OBD_ALLOC_PTR_ARRAY(ost_indices, stripe_len);
		if (!ost_indices)
			GOTO(out, rc = -ENOMEM);

repeat:
		lod_getref(&d->lod_ost_descs);
		/* XXX: support for non-0 files w/o objects */
		CDEBUG(D_OTHER, "tgt_count %d stripe_count %d\n",
		       d->lod_ost_count, stripe_len);

		if (lod_comp->llc_ostlist.op_array &&
		    lod_comp->llc_ostlist.op_count) {
			rc = lod_alloc_ost_list(env, lo, stripe, ost_indices,
						th, comp_idx, reserve);
		} else if (lod_comp->llc_stripe_offset == LOV_OFFSET_DEFAULT) {
			/**
			 * collect OSTs and OSSs used in other mirrors whose
			 * components cross the ldo_comp_entries[comp_idx]
			 */
			rc = lod_prepare_avoidance(env, lo);
			if (rc)
				GOTO(put_ldts, rc);

			CDEBUG(D_OTHER, "collecting conflict osts for comp[%d]\n",
			       comp_idx);
			lod_collect_avoidance(lo, lag, comp_idx);

			rc = lod_ost_alloc_qos(env, lo, stripe, ost_indices,
					       flags, th, comp_idx, reserve,
					       &sc, data_comp);

			if (rc == -EAGAIN)
				rc = lod_ost_alloc_rr(env, lo, stripe,
						      ost_indices, flags, th,
						      comp_idx, reserve, &sc,
						      data_comp);
		} else {
			rc = lod_ost_alloc_specific(env, lo, stripe,
						    ost_indices, flags, th,
						    comp_idx, reserve);
			/*
			 * For uninitialized components with invalid stripe
			 * offset, fall back to QoS allocation
			 */
			if (rc == -EAGAIN) {
				rc = lod_ost_alloc_qos(env, lo, stripe,
						       ost_indices, flags, th,
						       comp_idx, reserve,
						       &sc, data_comp);
				if (rc == -EAGAIN)
					rc = lod_ost_alloc_rr(env, lo, stripe,
							      ost_indices,
							      flags, th,
							      comp_idx,
							      reserve, &sc,
							      data_comp);
			}
		}
put_ldts:
		lod_putref(d, &d->lod_ost_descs);
		if (rc < 0) {
			for (i = 0; i < stripe_len; i++)
				if (stripe[i] != NULL)
					dt_object_put(env, stripe[i]);

			/* In case there is no space on any OST, let's ignore
			 * the @reserve space to avoid an error at the init
			 * time, probably the actual IO will be less than the
			 * given @reserve space (aka extension_size). */
			if (reserve) {
				reserve = 0;
				goto repeat;
			}
			lod_comp->llc_stripe_count = 0;
		} else {
			lod_comp->llc_layout_gen = 0;
			lod_comp->llc_stripe = stripe;
			lod_comp->llc_ost_indices = ost_indices;
			lod_comp->llc_stripes_allocated = stripe_len;
		}
	} else {
		/*
		 * lod_qos_parse_config() found supplied buf as a predefined
		 * striping (not a hint), so it allocated all the object
		 * now we need to create them
		 */
		for (i = 0; i < lod_comp->llc_stripe_count; i++) {
			struct dt_object  *o;

			o = lod_comp->llc_stripe[i];
			if (!o)
				GOTO(out, rc = -EINVAL);

			rc = lod_sub_declare_create(env, o, attr, NULL,
						    NULL, th);
			if (rc < 0) {
				CERROR("can't declare create: %d\n", rc);
				break;
			}
		}
		/**
		 * Clear LCME_FL_INIT for the component so that
		 * lod_striping_create() can create the striping objects
		 * in replay.
		 */
		lod_comp_unset_init(lod_comp);
	}

out:
	if (rc < 0) {
		if (stripe)
			OBD_FREE_PTR_ARRAY(stripe, stripe_len);
		if (ost_indices)
			OBD_FREE_PTR_ARRAY(ost_indices, stripe_len);
	}
	RETURN(rc);
}

int lod_prepare_create(const struct lu_env *env, struct lod_object *lo,
		       struct lu_attr *attr, const struct lu_buf *buf,
		       struct thandle *th)

{
	struct lod_device *d = lu2lod_dev(lod2lu_obj(lo)->lo_dev);
	uint64_t size = 0;
	int i;
	int rc;
	ENTRY;

	LASSERT(lo);

	/* no OST available */
	/* XXX: should we be waiting a bit to prevent failures during
	 * cluster initialization? */
	if (!d->lod_ost_count)
		RETURN(-EIO);

	/*
	 * by this time, the object's ldo_stripe_count and ldo_stripe_size
	 * contain default value for striping: taken from the parent
	 * or from filesystem defaults
	 *
	 * in case the caller is passing lovea with new striping config,
	 * we may need to parse lovea and apply new configuration
	 */
	rc = lod_qos_parse_config(env, lo, buf);
	if (rc)
		RETURN(rc);

	if (attr->la_valid & LA_SIZE)
		size = attr->la_size;

	/**
	 * prepare OST object creation for the component covering file's
	 * size, the 1st component (including plain layout file) is always
	 * instantiated.
	 */
	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		struct lod_layout_component *lod_comp;
		struct lu_extent *extent;

		lod_comp = &lo->ldo_comp_entries[i];
		extent = &lod_comp->llc_extent;
		CDEBUG(D_OTHER, "comp[%d] %lld "DEXT"\n", i, size, PEXT(extent));

		if (!lo->ldo_is_composite || size >= extent->e_start) {
			rc = lod_comp_prep_create(env, lo, attr, th, i, 0);
			if (rc)
				break;
		}
	}

	RETURN(rc);
}

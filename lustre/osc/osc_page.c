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
 * Implementation of cl_page for OSC layer.
 *
 * Author: Nikita Danilov <nikita.danilov@sun.com>
 * Author: Jinshan Xiong <jinshan.xiong@intel.com>
 */

#define DEBUG_SUBSYSTEM S_OSC
#include <lustre_osc.h>

#include "osc_internal.h"

static void osc_lru_del(struct osc_page *opg);
static void osc_lru_use(struct osc_page *opg);
static int osc_lru_alloc(const struct lu_env *env, struct client_obd *cli,
			 struct osc_page *opg);
static void osc_lru_add(struct client_obd *cli, struct osc_page *opg);

/** \addtogroup osc
 *  @{
 */

/*
 * Page operations.
 */
static void osc_page_transfer_get(struct osc_page *opg, const char *label)
{
	struct cl_page *page = opg->ops_cl.cpl_page;

	LASSERT(!opg->ops_transfer_pinned);
	cl_page_get(page);
	opg->ops_transfer_pinned = 1;
}

static void osc_page_transfer_put(const struct lu_env *env,
				  struct osc_page *opg)
{
	struct cl_page *page = opg->ops_cl.cpl_page;

	if (opg->ops_transfer_pinned) {
		opg->ops_transfer_pinned = 0;
		cl_page_put(env, page);
	}
}

int osc_page_cache_add(const struct lu_env *env, struct osc_object *osc,
		       struct osc_page *opg, struct cl_io *io,
		       cl_commit_cbt cb, struct cl_page_batch *cl_batch)
{
	int result;

	ENTRY;

	osc_page_transfer_get(opg, "transfer\0cache");
	result = osc_queue_async_io(env, io, osc, opg, cb, cl_batch);
	if (result != 0)
		osc_page_transfer_put(env, opg);
	else
		osc_lru_use(opg);

	RETURN(result);
}

void osc_index2policy(union ldlm_policy_data *policy,
		      const struct cl_object *obj, pgoff_t start, pgoff_t end)
{
	memset(policy, 0, sizeof(*policy));
	policy->l_extent.start = start << PAGE_SHIFT;
	policy->l_extent.end = ((end + 1) << PAGE_SHIFT) - 1;
}

static int osc_page_print(const struct lu_env *env,
			  const struct cl_page_slice *slice,
			  void *cookie, lu_printer_t printer)
{
	struct osc_page *opg = cl2osc_page(slice);
	struct osc_async_page *oap = &opg->ops_oap;
	struct osc_object *obj = osc_page_object(opg);
	struct client_obd *cli = &osc_export(obj)->exp_obd->u.cli;

	return (*printer)(env, cookie,
			  "%s-page@%p %lu: 1< %d %c %c > 2< %lld %u %u %#x %#x | %p %p > 3< %d %d > 4< %d %d %d %lu %c | %c %c %c %c > 5< %c %c %c %c | %d %c | %d %c %c>\n",
			  LUSTRE_OSC_NAME, opg, osc_index(opg),
			  /* 1 */
			  oap->oap_cmd,
			  list_empty_marker(&oap->oap_pending_item),
			  list_empty_marker(&oap->oap_rpc_item),
			  /* 2 */
			  oap->oap_obj_off, oap->oap_page_off,
			  oap->oap_brw.bp_count, oap->oap_async_flags,
			  oap->oap_brw.bp_flag, cli, obj,
			  /* 3 */
			  opg->ops_transfer_pinned,
			  opg->ops_srvlock,
			  /* 4 */
			  cli->cl_r_in_flight, cli->cl_w_in_flight,
			  cli->cl_max_rpcs_in_flight,
			  cli->cl_avail_grant,
			  waitqueue_active(&cli->cl_cache_waiters) ? '+' : '-',
			  list_empty_marker(&cli->cl_loi_ready_list),
			  list_empty_marker(&cli->cl_loi_hp_ready_list),
			  list_empty_marker(&cli->cl_loi_write_list),
			  list_empty_marker(&cli->cl_loi_read_list),
			  /* 5 */
			  list_empty_marker(&obj->oo_ready_item),
			  list_empty_marker(&obj->oo_hp_ready_item),
			  list_empty_marker(&obj->oo_write_item),
			  list_empty_marker(&obj->oo_read_item),
			  atomic_read(&obj->oo_nr_reads),
			  list_empty_marker(&obj->oo_reading_exts),
			  atomic_read(&obj->oo_nr_writes),
			  list_empty_marker(&obj->oo_hp_exts),
			  list_empty_marker(&obj->oo_urgent_exts));
}

static void osc_page_delete(const struct lu_env *env,
			    const struct cl_page_slice *slice)
{
	struct osc_page   *opg = cl2osc_page(slice);
	struct osc_object *obj = osc_page_object(opg);
	void *value = NULL;
	int rc;

	ENTRY;
	CDEBUG(D_TRACE, "%p\n", opg);

	osc_page_transfer_put(env, opg);

	rc = osc_teardown_async_page(env, obj, opg);
	if (rc) {
		CL_PAGE_DEBUG(D_ERROR, env, slice->cpl_page,
			      "Trying to teardown failed: %d\n", rc);
		LASSERT(0);
	}

	osc_lru_del(opg);

	if (opg->ops_intree) {
		spin_lock(&obj->oo_tree_lock);
		value = radix_tree_delete(&obj->oo_tree, osc_index(opg));
		if (value != NULL) {
			--obj->oo_npages;
			opg->ops_intree = 0;
		} else {
			struct obd_device *obd =
					obj->oo_cl.co_lu.lo_dev->ld_obd;

			CERROR("%s: radix tree delete failed on page %p (index=%lu)\n",
			       obd->obd_name, opg, osc_index(opg));
		}
		spin_unlock(&obj->oo_tree_lock);
	}

	LASSERT(ergo(value != NULL, value == opg));

	EXIT;
}

static void osc_page_clip(const struct lu_env *env,
			  const struct cl_page_slice *slice,
			  int from, int to)
{
	struct osc_page *opg = cl2osc_page(slice);
	struct osc_async_page *oap = &opg->ops_oap;

	CDEBUG(D_CACHE, "from %d, to %d\n", from, to);

	opg->ops_from = from;
	/* argument @to is exclusive, but @ops_to is inclusive */
	opg->ops_to = to - 1;
	oap->oap_async_flags |= ASYNC_COUNT_STABLE;
}

static void osc_page_touch(const struct lu_env *env,
			  const struct cl_page_slice *slice, size_t to)
{
	struct osc_page *opg = cl2osc_page(slice);
	struct cl_object *obj = osc2cl(osc_page_object(opg));

	osc_page_touch_at(env, obj, osc_index(opg), to);
}

static void osc_page_lru_add(const struct lu_env *env,
			     const struct cl_page_slice *slice)
{
	struct osc_page *opg = cl2osc_page(slice);

	/* A transfer queued on the page since it was rebuilt puts it in the
	 * LRU list when it completes; new ones wait for the page lock.
	 */
	if (opg->ops_transfer_pinned)
		return;

	osc_lru_add(osc_cli(osc_page_object(opg)), opg);
}

static const struct cl_page_operations osc_transient_page_ops = {
	.cpo_print         = osc_page_print,
	.cpo_clip           = osc_page_clip,
};

static const struct cl_page_operations osc_page_ops = {
	.cpo_print         = osc_page_print,
	.cpo_delete        = osc_page_delete,
	.cpo_clip           = osc_page_clip,
	.cpo_page_touch	   = osc_page_touch,
	.cpo_lru_add	   = osc_page_lru_add,
};

int osc_dio_pages_init(const struct lu_env *env, struct cl_object *obj,
		       struct cl_dio_pages *cdp, pgoff_t index)
{
	cdp->cdp_osc_off = index << PAGE_SHIFT;

	return 0;
}
EXPORT_SYMBOL(osc_dio_pages_init);

int osc_page_init(const struct lu_env *env, struct cl_object *obj,
		  struct cl_page *cl_page, pgoff_t index)
{
	struct osc_object *osc = cl2osc(obj);
	struct osc_page *opg = cl_object_page_slice(obj, cl_page);
	struct osc_io *oio = osc_env_io(env);
	int result;

	if (cl_page->cp_type == CPT_CACHEABLE &&
	    !osc_folio_fits(osc_cli(osc), index, cl_page->cp_npgs))
		return -ERANGE;

	opg->ops_from = 0;
	opg->ops_to = cl_page_size(cl_page) - 1;

	INIT_LIST_HEAD(&opg->ops_lru);

	result = osc_prep_async_page(osc, opg, cl_page, index << PAGE_SHIFT);
	if (result != 0)
		return result;

	opg->ops_srvlock = osc_io_srvlock(oio);

	if (cl_page->cp_type == CPT_TRANSIENT) {
		cl_page_slice_add(cl_page, &opg->ops_cl, obj,
				  &osc_transient_page_ops);
	} else if (cl_page->cp_type == CPT_CACHEABLE) {
		cl_page_slice_add(cl_page, &opg->ops_cl, obj, &osc_page_ops);
		/* reserve an LRU space for this page */
		result = osc_lru_alloc(env, osc_cli(osc), opg);
		if (result == 0) {
			result = radix_tree_preload(GFP_NOFS);
			if (result == 0) {
				struct obd_device *obd =
					osc->oo_cl.co_lu.lo_dev->ld_obd;

				spin_lock(&osc->oo_tree_lock);
				result = radix_tree_insert(&osc->oo_tree,
							   index, opg);
				if (result == 0) {
					++osc->oo_npages;
					opg->ops_intree = 1;
				} else if (result == -EEXIST) {
					struct osc_page *old;
					void __rcu **slot;

					slot = radix_tree_lookup_slot(
							&osc->oo_tree, index);
					if (slot) {
						old = radix_tree_deref_slot(
									slot);
						CERROR("%s: radix tree insert encountered EXISTING page %p (index=%lu)\n",
						       obd->obd_name, old,
						       osc_index(old));
					}
				} else {
					CERROR("%s: radix tree insert failed on page %p (index=%lu): rc = %d\n",
					       obd->obd_name, opg, index,
					       result);
				}
				spin_unlock(&osc->oo_tree_lock);

				radix_tree_preload_end();
			}
		}
	}

	return result;
}
EXPORT_SYMBOL(osc_page_init);

/**
 * Helper function called by osc_io_submit() for every page in an immediate
 * transfer (i.e., transferred synchronously).
 */
void osc_page_submit(const struct lu_env *env, struct osc_page *opg,
		     enum cl_req_type crt, int brw_flags)
{
	struct cl_page *cl_page = opg->ops_cl.cpl_page;
	struct osc_async_page *oap = &opg->ops_oap;
	struct osc_io *oio = osc_env_io(env);

	LASSERT(oap->oap_async_flags & ASYNC_READY);
	LASSERT(oap->oap_async_flags & ASYNC_COUNT_STABLE);

	oap->oap_cmd = crt == CRT_WRITE ? OBD_BRW_WRITE : OBD_BRW_READ;
	oap->oap_page_off = opg->ops_from;
	oap->oap_brw.bp_count = opg->ops_to - opg->ops_from + 1;
	oap->oap_brw.bp_flag = OBD_BRW_SYNC | brw_flags;
	oap->oap_brw.bp_folio = cl_page->cp_folio;
	if (cl_page->cp_type == CPT_TRANSIENT) {
		oap->oap_brw.bp_pgno = cl_page->cp_pgno;
	} else if (crt == CRT_WRITE) {
		/* bp_pgoff selects the first page and oap_page_off is the
		 * offset in it; bp_count is measured from the folio start
		 */
		oap->oap_page_off = cl_page->cp_off & ~PAGE_MASK;
		oap->oap_brw.bp_count = cl_page->cp_off + cl_page->cp_len -
					oap->oap_page_off;
		oap->oap_brw.bp_flag |= OBD_BRW_SYS_CACHE;
		oap->oap_brw.bp_pgoff = cl_page->cp_off >> PAGE_SHIFT;
		oap->oap_brw.bp_npgs = cl_page_npgs_used(cl_page);
		oap->oap_brw.bp_order = folio_order(cl_page->cp_folio);
		oap->oap_brw.bp_dirty = oap->oap_brw.bp_npgs;
	} else {
		int count = oap->oap_brw.bp_count;

		oap->oap_brw.bp_flag |= OBD_BRW_SYS_CACHE;
		oap->oap_brw.bp_npgs = cl_page_npgs_used(cl_page);
		oap->oap_brw.bp_order = folio_order(cl_page->cp_folio);
		/*
		 * ops_to is based on folio_size so bp_pgoff is needed
		 * to adjust bp_count to get the actual count
		 */
		oap->oap_brw.bp_pgoff = cl_page->cp_off >> PAGE_SHIFT;
		oap->oap_brw.bp_dirty = oap->oap_brw.bp_npgs;
		if (oap->oap_brw.bp_pgoff && cl_page->cp_off >= count) {
			count += oap->oap_brw.bp_pgoff << PAGE_SHIFT;
			oap->oap_brw.bp_count = count;
		}
	}
	if (oio->oi_cap_sys_resource)
		oap->oap_brw.bp_flag |= OBD_BRW_SYS_RESOURCE;

	if (cl_page->cp_type != CPT_TRANSIENT) {
		osc_page_transfer_get(opg, "transfer\0imm");
		osc_lru_use(opg);
	}
}

/* --------------- LRU page management ------------------ */

/* OSC is a natural place to manage LRU pages as applications are specialized
 * to write OSC by OSC. Ideally, if one OSC is used more frequently it should
 * occupy more LRU slots. On the other hand, we should avoid using up all LRU
 * slots (client_obd::cl_lru_left) otherwise process has to be put into sleep
 * for free LRU slots - this will be very bad so the algorithm requires each
 * OSC to free slots voluntarily to maintain a reasonable number of free slots
 * at any time.
 */

/*
 * osc_lru_waitq is woken when LRU pages are freed.
 *
 * All access must go through osc_lru_unreserve() and the
 * l_wait_event_abortable() calls below.  Do not call wake_up()
 * on this waitqueue directly.
 *
 * osc_lru_unreserve() uses waitqueue_active() to skip the
 * wake_up spinlock when no threads are waiting.  This is safe
 * because cl_lru_left is atomic_long_t and the atomic_long_add
 * inside osc_lru_unreserve() (store barrier) always precedes
 * the waitqueue_active() check.  If cl_lru_left is ever
 * changed to a non-atomic type, an smp_mb() must be added
 * between the update and the waitqueue_active() call.
 */
static DECLARE_WAIT_QUEUE_HEAD(osc_lru_waitq);

/* LRU slots are counted in base pages, so a folio takes one per page */
static inline long osc_lru_npgs(const struct osc_page *opg)
{
	return opg->ops_cl.cpl_page->cp_npgs;
}

/**
 * Record that @npages LRU slots have been freed, schedule
 * reclaim if the OSC cache is still over-full, and wake any
 * threads waiting for LRU space.
 */
void osc_lru_unreserve(struct client_obd *cli, unsigned long npages)
{
	/* waitqueue_active() relies on the implicit barrier from
	 * atomic_long_add().  If cl_lru_left ever stops being
	 * atomic, add an smp_mb() before the waitqueue_active().
	 */
	BUILD_BUG_ON(!__same_type(*cli->cl_lru_left, atomic_long_t));
	atomic_long_add(npages, cli->cl_lru_left);

	/* safe without lock: atomic_long_add above is the barrier */
	if (waitqueue_active(&osc_lru_waitq))
		wake_up(&osc_lru_waitq);
}

/**
 * LRU pages are freed in batch mode. OSC should at least free this
 * number of pages to avoid running out of LRU slots.
 */
static inline int lru_shrink_min(struct client_obd *cli)
{
	return cli->cl_max_pages_per_rpc_write * 2;
}

/**
 * free this number at most otherwise it will take too long time to finsih.
 */
static inline int lru_shrink_max(struct client_obd *cli)
{
	return cli->cl_max_rpcs_in_flight * cli->cl_max_pages_per_rpc_write;
}

/**
 * Check if we can free LRU slots from this OSC. If there exists LRU waiters,
 * we should free slots aggressively. In this way, slots are freed in a steady
 * step to maintain fairness among OSCs.
 *
 * Return how many LRU pages should be freed.
 */
static int osc_cache_too_much(struct client_obd *cli)
{
	struct cl_client_cache *cache = cli->cl_cache;
	long pages = atomic_long_read(&cli->cl_lru_in_list);
	unsigned long budget;

	LASSERT(cache != NULL);
	budget = cache->ccc_lru_max / (refcount_read(&cache->ccc_users) - 2);

	/* if it's going to run out LRU slots, we should free some, but not
	 * too much to maintain faireness among OSCs. */
	if (atomic_long_read(cli->cl_lru_left) < cache->ccc_lru_max >> 2) {
		if (pages >= budget)
			return lru_shrink_max(cli);
		else if (pages >= budget / 2)
			return lru_shrink_min(cli);
	} else {
		time64_t duration = ktime_get_real_seconds();
		long timediff;

		/* knock out pages by duration of no IO activity */
		duration -= cli->cl_lru_last_used;
		/*
		 * The difference shouldn't be more than 70 years
		 * so we can safely case to a long. Round to
		 * approximately 1 minute.
		 */
		timediff = (long)(duration >> 6);
		if (timediff > 0 && pages >= budget / timediff)
			return lru_shrink_min(cli);
	}
	return 0;
}

void lru_queue_work(struct work_struct *work)
{
	struct client_obd *cli = container_of(work, struct client_obd,
					      cl_lru_work);
	int count;
	struct lu_env *env;
	__u16 refcheck;
	bool queue = false;

	osc_cache_work_start(&cli->cl_lru_queued);
	env = cl_env_get(&refcheck);
	if (IS_ERR(env)) {
		queue = true;
		goto exit;
	}

	CDEBUG(D_CACHE, "%s: run LRU work for client obd\n", cli_name(cli));
	count = osc_cache_too_much(cli);
	if (count > 0) {
		int rc = osc_lru_shrink(env, cli, count, false, NULL);

		CDEBUG(D_CACHE, "%s: shrank %d/%d pages from client obd\n",
		       cli_name(cli), rc, count);
		if (rc >= count)
			queue = true;
	}
	cl_env_put(env, &refcheck);
exit:
	if (queue)
		atomic_inc(&cli->cl_lru_queued);
	osc_cache_work_done(cli, work, &cli->cl_lru_queued);
}

void osc_lru_add_batch(struct client_obd *cli, struct list_head *plist)
{
	LIST_HEAD(lru);
	struct osc_async_page *oap;
	long npages = 0;

	list_for_each_entry(oap, plist, oap_pending_item) {
		struct osc_page *opg = oap2osc_page(oap);
		struct client_obd *pcli;

		if (!opg->ops_in_lru)
			continue;

		LASSERT(list_empty(&opg->ops_lru));

		/* osc_lru_del() takes the page off its own OSC's LRU */
		pcli = osc_cli(osc_page_object(opg));
		if (likely(pcli == cli)) {
			npages += osc_lru_npgs(opg);
			list_add(&opg->ops_lru, &lru);
			continue;
		}

		spin_lock(&pcli->cl_lru_list_lock);
		list_add_tail(&opg->ops_lru, &pcli->cl_lru_list);
		atomic_long_sub(osc_lru_npgs(opg), &pcli->cl_lru_busy);
		atomic_long_add(osc_lru_npgs(opg), &pcli->cl_lru_in_list);
		pcli->cl_lru_last_used = ktime_get_real_seconds();
		spin_unlock(&pcli->cl_lru_list_lock);

		CWARN("%s: LRU page %pK index %lu of "DOSTID" is homed on %s, not on the finishing extent's OSC\n",
		      cli_name(cli), opg, osc_index(opg),
		      POSTID(&osc_page_object(opg)->oo_oinfo->loi_oi),
		      cli_name(pcli));

		/* the batched wake-up below only ever covers @cli */
		if (waitqueue_active(&osc_lru_waitq))
			osc_cache_work_queue(pcli, &pcli->cl_lru_work,
					     &pcli->cl_lru_queued);
	}

	if (npages > 0) {
		spin_lock(&cli->cl_lru_list_lock);
		list_splice_tail(&lru, &cli->cl_lru_list);
		atomic_long_sub(npages, &cli->cl_lru_busy);
		atomic_long_add(npages, &cli->cl_lru_in_list);
		cli->cl_lru_last_used = ktime_get_real_seconds();
		spin_unlock(&cli->cl_lru_list_lock);

		if (waitqueue_active(&osc_lru_waitq)) {
			osc_cache_work_queue(cli, &cli->cl_lru_work,
					     &cli->cl_lru_queued);
			CDEBUG(D_CACHE,
			       "%s: cli %pK add LRU: i%ld/b%ld/u%ld/l%ld/m%ld %ld\n",
			       cli_name(cli), cli,
			       atomic_long_read(&cli->cl_lru_in_list),
			       atomic_long_read(&cli->cl_lru_busy),
			       atomic_long_read(&cli->cl_unevict_lru_in_list),
			       atomic_long_read(cli->cl_lru_left),
			       cli->cl_cache->ccc_lru_max, npages);
		}

	}
}

/**
 * osc_lru_add() - Put a busy page that no transfer filled in the LRU list
 * @cli: client of the page's OSC
 * @opg: the page
 *
 * As osc_lru_add_batch() does when a transfer completes: until then the page
 * holds an LRU slot as busy, which neither the LRU shrinker nor
 * osc_lru_reclaim() can free.
 */
static void osc_lru_add(struct client_obd *cli, struct osc_page *opg)
{
	if (!opg->ops_in_lru)
		return;

	spin_lock(&cli->cl_lru_list_lock);
	if (!list_empty(&opg->ops_lru)) {
		spin_unlock(&cli->cl_lru_list_lock);
		return;
	}
	list_add_tail(&opg->ops_lru, &cli->cl_lru_list);
	atomic_long_dec(&cli->cl_lru_busy);
	atomic_long_inc(&cli->cl_lru_in_list);
	cli->cl_lru_last_used = ktime_get_real_seconds();
	spin_unlock(&cli->cl_lru_list_lock);

	/* a reader may wait in osc_lru_alloc() for this page's slot */
	if (waitqueue_active(&osc_lru_waitq))
		osc_cache_work_queue(cli, &cli->cl_lru_work,
				     &cli->cl_lru_queued);
}

static void __osc_lru_del(struct client_obd *cli, struct osc_page *opg)
{
	long npgs = osc_lru_npgs(opg);

	LASSERT(atomic_long_read(&cli->cl_lru_in_list) >= 0);

	list_del_init(&opg->ops_lru);
	if (opg->ops_vm_locked) {
		atomic_long_sub(npgs, &cli->cl_unevict_lru_in_list);
		atomic_long_sub(npgs, &cli->cl_cache->ccc_unevict_lru_used);
		opg->ops_vm_locked = 0;
	} else {
		atomic_long_sub(npgs, &cli->cl_lru_in_list);
	}
}

/**
 * Page is being destroyed. The page may be not in LRU list, if the transfer
 * has never finished(error occurred).
 */
static void osc_lru_del(struct osc_page *opg)
{
	if (opg->ops_in_lru) {
		struct client_obd *cli = osc_cli(osc_page_object(opg));
		long npgs = osc_lru_npgs(opg);
		bool mlocked = false;

		spin_lock(&cli->cl_lru_list_lock);
		if (!list_empty(&opg->ops_lru)) {
			mlocked = opg->ops_vm_locked;
			__osc_lru_del(cli, opg);
		} else {
			long busy = atomic_long_sub_return(npgs,
							   &cli->cl_lru_busy);

			LASSERT(busy >= 0);
		}
		spin_unlock(&cli->cl_lru_list_lock);

		if (!mlocked) {
			osc_lru_unreserve(cli, npgs);
			if (osc_cache_too_much(cli))
				osc_cache_work_queue(cli, &cli->cl_lru_work,
						     &cli->cl_lru_queued);
		}
	} else {
		LASSERT(list_empty(&opg->ops_lru));
	}
}

/**
 * Delete page from LRU list for redirty.
 */
static void osc_lru_use(struct osc_page *opg)
{
	/* If page is being transferred for the first time,
	 * ops_lru should be empty */
	if (opg->ops_in_lru) {
		struct client_obd *cli;

		if (list_empty(&opg->ops_lru))
			return;

		cli = osc_cli(osc_page_object(opg));
		spin_lock(&cli->cl_lru_list_lock);
		if (!list_empty(&opg->ops_lru)) {
			__osc_lru_del(cli, opg);
			atomic_long_add(osc_lru_npgs(opg), &cli->cl_lru_busy);
		}
		spin_unlock(&cli->cl_lru_list_lock);
	}
}

static void discard_cl_pages(const struct lu_env *env, struct cl_io *io,
			     struct cl_page **pvec, int max_index)
{
	struct folio_batch fbatch;
	int i;

	ll_folio_batch_init(&fbatch);
	for (i = 0; i < max_index; i++) {
		struct cl_page *cl_page = pvec[i];

		LASSERT(cl_page->cp_type != CPT_TRANSIENT);
		LASSERT(cl_page_is_owned(cl_page, io));
		cl_page_discard(env, io, cl_page);
		cl_page_disown(env, io, cl_page);
		cl_batch_put(env, cl_page, &fbatch);

		pvec[i] = NULL;
	}
	folio_batch_release(&fbatch);
}

/**
 * Check if a cl_page can be released, i.e, it's not being used.
 *
 * If unstable account is turned on, bulk transfer may hold one refcount
 * for recovery so we need to check folio refcount as well; otherwise,
 * even we can destroy cl_page but the corresponding folio can't be reused.
 */
static inline bool lru_page_busy(struct client_obd *cli,
				 struct cl_page *cl_page)
{
	if (cl_page_in_use_noref(cl_page))
		return true;

	if (cli->cl_cache->ccc_unstable_check) {
		struct folio *folio = cl_page->cp_folio;
		int refs = folio_ref_count(folio);

		/* folio has two known users: cl_page and system cache */
		refs -= folio_mapcount(folio);
		if (refs > folio_nr_pages(folio) + 1)
			return true;
	}
	return false;
}

/**
 * Check whether a page is mlocked and unevictable.
 */
static inline bool lru_page_unevictable(struct cl_page *clpage)
{
	return folio_test_mlocked(clpage->cp_folio);
}

enum shrink_action {
	SK_ACTION_WILL_FREE	= 0,
	SK_ACTION_OWN_FAIL	= 1,
	SK_ACTION_UNEVICT_ADD	= 2,
	SK_ACTION_UNEVICT_DEL	= 3,
	SK_ACTION_BUSY_SKIP	= 4,
	SK_ACTION_INVAL		= 6,
	SK_ACTION_MAX,
};

static inline bool
cache_unevict_check_enabled(struct client_obd *cli)
{
	return cli->cl_cache->ccc_mlock_pages_enable;
}

static inline enum shrink_action
osc_normal_lru_check(const struct lu_env *env, struct client_obd *cli,
		     struct cl_io *io, struct osc_page *opg)
{
	struct cl_page *clpage = opg->ops_cl.cpl_page;
	enum shrink_action action = SK_ACTION_OWN_FAIL;

	if (cl_page_own_try(env, io, clpage) == 0) {
		if (cache_unevict_check_enabled(cli) &&
		    lru_page_unevictable(clpage)) {
			opg->ops_vm_locked = 1;
			cl_page_disown(env, io, clpage);
			list_move_tail(&opg->ops_lru,
				       &cli->cl_unevict_lru_list);
			return SK_ACTION_UNEVICT_ADD;
		}
		if (!lru_page_busy(cli, clpage)) {
			/*
			 * remove it from lru list earlier to avoid
			 * lock contention.
			 */
			__osc_lru_del(cli, opg);
			opg->ops_in_lru = 0; /* will be discarded */

			cl_page_get(clpage);
			return SK_ACTION_WILL_FREE;
		}

		cl_page_disown(env, io, clpage);
		action = SK_ACTION_BUSY_SKIP;
	}

	list_move_tail(&opg->ops_lru, &cli->cl_lru_list);

	return action;
}

static inline enum shrink_action
osc_unevict_lru_check(const struct lu_env *env, struct client_obd *cli,
		      struct cl_io *io, struct osc_page *opg)
{
	struct cl_page *clpage = opg->ops_cl.cpl_page;
	enum shrink_action action = SK_ACTION_OWN_FAIL;

	if (cl_page_own_try(env, io, clpage) == 0) {
		if (!lru_page_busy(cli, clpage) &&
		    !lru_page_unevictable(clpage)) {
			LASSERT(opg->ops_vm_locked == 1);
			__osc_lru_del(cli, opg);
			opg->ops_in_lru = 0; /* will be discarded */

			cl_page_get(clpage);
			return SK_ACTION_UNEVICT_DEL;
		}

		cl_page_disown(env, io, clpage);
		action = SK_ACTION_BUSY_SKIP;
	}

	list_move_tail(&opg->ops_lru, &cli->cl_unevict_lru_list);

	return action;
}

/*
 * Where some shrinker work was initiated.
 */
enum sk_reason {
	SK_REASON_NORMAL_LRU,
	SK_REASON_UNEVICT_LRU,
};

static inline enum shrink_action
osc_lru_page_check(const struct lu_env *env, struct client_obd *cli,
		   enum sk_reason reason, struct cl_io *io,
		   struct osc_page *opg)
{
	switch (reason) {
	case SK_REASON_NORMAL_LRU:
		return osc_normal_lru_check(env, cli, io, opg);
	case SK_REASON_UNEVICT_LRU:
		return osc_unevict_lru_check(env, cli, io, opg);
	default:
		CERROR("%s: unsupport shrink type: %d\n",
		       cli_name(cli), reason);
		LBUG();
		return SK_ACTION_INVAL;
	}
}

static inline int osc_lru_maxscan(enum sk_reason reason, long *target,
				  bool force, atomic_long_t *lru_in_list)
{
	int maxscan;

	if (force && reason == SK_REASON_UNEVICT_LRU) {
		maxscan = atomic_long_read(lru_in_list);
		if (*target == 0)
			*target = maxscan;
	} else {
		maxscan = min((*target) << 1, atomic_long_read(lru_in_list));
	}

	return maxscan;
}

static long osc_lru_list_shrink(const struct lu_env *env,
				struct client_obd *cli,
				enum sk_reason reason,
				struct list_head *lru_list,
				atomic_long_t *lru_in_list,
				long target, bool force,
				long *unevict_delta, long *scanned)
{
	struct cl_object *clobj = NULL;
	struct cl_page **pvec;
	struct osc_page *opg;
	struct cl_io *io;
	long count = 0;
	int index = 0;
	int max_pages_to_scan;
	int pages_scanned = 0;
	int obj_switches = 0;
	int rc = 0;
	enum shrink_action action;
	int actnum[SK_ACTION_MAX] = { 0 };

	ENTRY;

	if (scanned)
		*scanned = 0;

	LASSERT(atomic_long_read(lru_in_list) >= 0);
	if (atomic_long_read(lru_in_list) == 0 || target < 0)
		RETURN(0);

	pvec = (struct cl_page **)osc_env_info(env)->oti_pvec;
	io = osc_env_new_io(env);

	spin_lock(&cli->cl_lru_list_lock);
	if (force && reason == SK_REASON_NORMAL_LRU)
		cli->cl_lru_reclaim++;
	max_pages_to_scan = osc_lru_maxscan(reason, &target, force,
					    lru_in_list);
	while (!list_empty(lru_list)) {
		struct cl_page *page;
		long npgs;

		if (!force && atomic_read(&cli->cl_lru_shrinkers) > 1)
			break;

		if (pages_scanned >= max_pages_to_scan)
			break;

		opg = list_first_entry(lru_list, struct osc_page, ops_lru);
		page = opg->ops_cl.cpl_page;
		npgs = osc_lru_npgs(opg);
		pages_scanned += npgs;
		if (lru_page_busy(cli, page) &&
		    !(reason == SK_REASON_NORMAL_LRU &&
		      lru_page_unevictable(page))) {
			list_move_tail(&opg->ops_lru, lru_list);
			actnum[SK_ACTION_BUSY_SKIP]++;
			continue;
		}

		LASSERT(page->cp_obj != NULL);
		if (clobj != page->cp_obj) {
			struct cl_object *tmp = page->cp_obj;

			obj_switches++;

			cl_object_get(tmp);
			spin_unlock(&cli->cl_lru_list_lock);

			if (clobj != NULL) {
				discard_cl_pages(env, io, pvec, index);
				index = 0;

				cl_io_fini(env, io);
				cl_object_put(env, clobj);
				clobj = NULL;
				cond_resched();
			}

			clobj = tmp;
			io->ci_obj = clobj;
			io->ci_ignore_layout = 1;
			rc = cl_io_init(env, io, CIT_MISC, clobj);

			spin_lock(&cli->cl_lru_list_lock);

			if (rc != 0)
				break;

			/*
			 * We didn't actually process a page, so adjust the
			 * count
			 */
			pages_scanned -= npgs;
			continue;
		}

		action = osc_lru_page_check(env, cli, reason, io, opg);
		actnum[action]++;
		if (action == SK_ACTION_UNEVICT_ADD) {
			if (unevict_delta)
				*unevict_delta += npgs;
			/*
			 * The page is moved from the normal LRU list into
			 * the unevict list.
			 */
			count += npgs;
			if (count >= target)
				break;
			continue;
		}
		if (action != SK_ACTION_WILL_FREE &&
		    action != SK_ACTION_UNEVICT_DEL)
			continue;

		/* Don't discard and free the page with cl_lru_list held */
		pvec[index++] = page;
		if (unlikely(index == OTI_PVEC_SIZE)) {
			spin_unlock(&cli->cl_lru_list_lock);
			discard_cl_pages(env, io, pvec, index);
			index = 0;

			cond_resched();
			spin_lock(&cli->cl_lru_list_lock);
		}

		count += npgs;
		if (count >= target)
			break;
	}

	CDEBUG(D_CACHE, "%s: LRU %s empty %d scanned %d obj_sw %d i%ld/u%ld/b%ld/l%ld actcnt %d/%d/%d/%d/%d count %ld\n",
	       cli_name(cli),
	       reason == SK_REASON_NORMAL_LRU ? "normal" : "unevict",
	       list_empty(lru_list), pages_scanned, obj_switches,
	       atomic_long_read(&cli->cl_lru_in_list),
	       atomic_long_read(&cli->cl_unevict_lru_in_list),
	       atomic_long_read(&cli->cl_lru_busy),
	       atomic_long_read(cli->cl_lru_left),
	       actnum[SK_ACTION_WILL_FREE],
	       actnum[SK_ACTION_OWN_FAIL],
	       actnum[SK_ACTION_UNEVICT_ADD],
	       actnum[SK_ACTION_UNEVICT_DEL],
	       actnum[SK_ACTION_BUSY_SKIP], count);
	spin_unlock(&cli->cl_lru_list_lock);

	if (clobj != NULL) {
		discard_cl_pages(env, io, pvec, index);

		cl_io_fini(env, io);
		cl_object_put(env, clobj);
		cond_resched();
	}

	if (scanned)
		*scanned = pages_scanned;

	RETURN(count > 0 ? count : rc);
}

/**
 * Drop @target of pages from LRU at most.
 */
long osc_lru_shrink(const struct lu_env *env, struct client_obd *cli,
		   long target, bool force, long *scanned)
{
	struct cl_client_cache *cache = cli->cl_cache;
	long unevict_delta = 0;
	long shrank = 0;
	long count = 0;
	long local_scanned = 0;

	ENTRY;

	if (scanned)
		*scanned = 0;

	LASSERT(atomic_long_read(&cli->cl_lru_in_list) >= 0);
	if (atomic_long_read(&cli->cl_lru_in_list) == 0 || target <= 0)
		RETURN(0);

	CDEBUG(D_CACHE,
	       "%s: shrinkers: %d force: %d target: %ld LRU: i%ld/u%ld/b%ld/l%ld\n",
	       cli_name(cli), atomic_read(&cli->cl_lru_shrinkers), force,
	       target, atomic_long_read(&cli->cl_lru_in_list),
	       atomic_long_read(&cli->cl_unevict_lru_in_list),
	       atomic_long_read(&cli->cl_lru_busy),
	       atomic_long_read(cli->cl_lru_left));
	if (!force) {
		if (atomic_read(&cli->cl_lru_shrinkers) > 0)
			RETURN(-EBUSY);

		if (atomic_inc_return(&cli->cl_lru_shrinkers) > 1) {
			atomic_dec(&cli->cl_lru_shrinkers);
			RETURN(-EBUSY);
		}
	} else {
		atomic_inc(&cli->cl_lru_shrinkers);
	}

	count = osc_lru_list_shrink(env, cli, SK_REASON_NORMAL_LRU,
				    &cli->cl_lru_list, &cli->cl_lru_in_list,
				    target, force, &unevict_delta,
				    &local_scanned);
	if (count < 0)
		GOTO(out, count);

	shrank = count;
	if (force)
		GOTO(out, count);

	/*
	 * TODO: In non force mode, should we also scan unevictable list and try
	 * to free some pages that are no longer marked as PG_mlocked here?
	 */
out:
	atomic_dec(&cli->cl_lru_shrinkers);
	if (unevict_delta > 0) {
		atomic_long_sub(unevict_delta, &cli->cl_lru_in_list);
		atomic_long_add(unevict_delta, &cli->cl_unevict_lru_in_list);
		atomic_long_add(unevict_delta, &cache->ccc_unevict_lru_used);
	}
	if (shrank > 0) {
		osc_lru_unreserve(cli, shrank);
		CDEBUG(D_CACHE,
		       "%s: LRU shrink %ld i%ld/u%ld/b%ld/l%ld\n",
		       cli_name(cli), shrank,
		       atomic_long_read(&cli->cl_lru_in_list),
		       atomic_long_read(&cli->cl_unevict_lru_in_list),
		       atomic_long_read(&cli->cl_lru_busy),
		       atomic_long_read(cli->cl_lru_left));
	}
	if (scanned)
		*scanned = local_scanned;
	RETURN(shrank > 0 ? shrank : count);
}
EXPORT_SYMBOL(osc_lru_shrink);

/**
 * Reclaim LRU pages by an IO thread. The caller wants to reclaim at least
 * \@npages of LRU slots. For performance consideration, it's better to drop
 * LRU pages in batch. Therefore, the actual number is adjusted at least
 * max_pages_per_rpc.
 */
static long osc_lru_reclaim(struct client_obd *cli, unsigned long npages)
{
	struct lu_env *env;
	struct cl_client_cache *cache = cli->cl_cache;
	struct client_obd *scan;
	int max_scans;
	__u16 refcheck;
	long shrank = 0;
	long rc = 0;

	ENTRY;

	LASSERT(cache != NULL);

	env = cl_env_get(&refcheck);
	if (IS_ERR(env))
		RETURN(rc);

	npages = max_t(int, npages, cli->cl_max_pages_per_rpc_write);
	CDEBUG(D_CACHE, "%s: start to reclaim %ld pages from LRU\n",
	       cli_name(cli), npages);
	rc = osc_lru_shrink(env, cli, npages, true, NULL);
	if (rc >= npages) {
		CDEBUG(D_CACHE, "%s: reclaimed %ld/%ld pages from LRU\n",
		       cli_name(cli), rc, npages);
		if (osc_cache_too_much(cli) > 0)
			osc_cache_work_queue(cli, &cli->cl_lru_work,
					     &cli->cl_lru_queued);
		shrank = rc;
		GOTO(out, rc);
	} else if (rc > 0) {
		shrank = rc;
		npages -= rc;
	}

	CDEBUG(D_CACHE,
	       "%s: cli %p no free slots, pages: i%ld/u%ld/b%ld/l%ld/m%ld, want: %ld\n",
	       cli_name(cli), cli, atomic_long_read(&cli->cl_lru_in_list),
	       atomic_long_read(&cli->cl_unevict_lru_in_list),
	       atomic_long_read(&cli->cl_lru_busy),
	       atomic_long_read(cli->cl_lru_left),
	       cli->cl_cache->ccc_lru_max, npages);

	/* Reclaim LRU slots from other client_obd as it can't free enough
	 * from its own. This should rarely happen. */
	spin_lock(&cache->ccc_lru_lock);
	LASSERT(!list_empty(&cache->ccc_lru));

	cache->ccc_lru_shrinkers++;
	list_move_tail(&cli->cl_lru_osc, &cache->ccc_lru);

	max_scans = refcount_read(&cache->ccc_users) - 2;
	while (--max_scans > 0 &&
	       (scan = list_first_entry_or_null(&cache->ccc_lru,
						  struct client_obd,
						  cl_lru_osc)) != NULL) {
		CDEBUG(D_CACHE,
		       "%s: cli %p LRU pages: %ld, busy: %ld, unevict: %ld.\n",
		       cli_name(scan), scan,
		       atomic_long_read(&scan->cl_lru_in_list),
		       atomic_long_read(&scan->cl_lru_busy),
		       atomic_long_read(&scan->cl_unevict_lru_in_list));

		list_move_tail(&scan->cl_lru_osc, &cache->ccc_lru);
		if (osc_cache_too_much(scan) > 0) {
			spin_unlock(&cache->ccc_lru_lock);

			rc = osc_lru_shrink(env, scan, npages, true, NULL);
			spin_lock(&cache->ccc_lru_lock);
			if (rc >= npages) {
				shrank += rc;
				break;
			}
			if (rc > 0) {
				shrank += rc;
				npages -= rc;
			}
		}
	}
	spin_unlock(&cache->ccc_lru_lock);

	if (shrank > 0)
		GOTO(out, rc);
out:
	cl_env_put(env, &refcheck);
	CDEBUG(D_CACHE, "%s: cli %p freed %ld/%ld pages.\n",
	       cli_name(cli), cli, rc, shrank);
	return shrank > 0 ? shrank : rc;
}

static bool osc_lru_take(struct client_obd *cli, long npgs)
{
	long c = atomic_long_read(cli->cl_lru_left);

	while (c >= npgs) {
		long old = atomic_long_cmpxchg(cli->cl_lru_left, c, c - npgs);

		if (old == c)
			return true;
		c = old;
	}
	return false;
}

/**
 * osc_lru_alloc() is called to allocate an LRU slot for a cl_page.
 *
 * Usually the LRU slots are reserved in osc_io_iter_rw_init().
 * Only in the case that the LRU slots are in extreme shortage, it should
 * have reserved enough slots for an IO.
 */
static int osc_lru_alloc(const struct lu_env *env, struct client_obd *cli,
			 struct osc_page *opg)
{
	struct osc_io *oio = osc_env_io(env);
	long npgs = osc_lru_npgs(opg);
	long need;
	int rc = 0;

	ENTRY;

	if (cli->cl_cache == NULL) /* shall not be in LRU */
		RETURN(0);

	if (oio->oi_lru_reserved >= npgs) {
		oio->oi_lru_reserved -= npgs;
		goto out;
	}

	need = npgs - oio->oi_lru_reserved;
	if (oio->oi_lru_reserved > 0) {
		if (osc_lru_take(cli, need)) {
			oio->oi_lru_reserved = 0;
			goto out;
		}
		/* do not wait for LRU slots while holding a reservation */
		osc_lru_unreserve(cli, oio->oi_lru_reserved);
		oio->oi_lru_reserved = 0;
		need = npgs;
	}

	LASSERT(atomic_long_read(cli->cl_lru_left) >= 0);
	while (!osc_lru_take(cli, need)) {
		/* run out of LRU spaces, try to drop some by itself */
		rc = osc_lru_reclaim(cli, need);
		if (rc < 0)
			break;
		if (rc > 0)
			continue;
		/* IO issued by readahead, don't try hard */
		if (oio->oi_is_readahead) {
			if (atomic_long_read(cli->cl_lru_left) >= need)
				continue;
			rc = -EBUSY;
			break;
		}

		cond_resched();
		rc = l_wait_event_abortable(
			osc_lru_waitq,
			atomic_long_read(cli->cl_lru_left) >= need);
		if (rc < 0) {
			rc = -EINTR;
			break;
		}
	}

out:
	if (rc >= 0) {
		atomic_long_add(npgs, &cli->cl_lru_busy);
		opg->ops_in_lru = 1;
		rc = 0;
	}

	RETURN(rc);
}

/**
 * osc_lru_reserve() is called to reserve enough LRU slots for I/O.
 *
 * The benefit of doing this is to reduce contention against atomic counter
 * cl_lru_left by changing it from per-page access to per-IO access.
 */
unsigned long osc_lru_reserve(struct client_obd *cli, unsigned long npages)
{
	unsigned long reserved = 0;
	unsigned long max_pages;
	unsigned long c;

again:
	c = atomic_long_read(cli->cl_lru_left);
	if (c < npages && osc_lru_reclaim(cli, npages) > 0)
		c = atomic_long_read(cli->cl_lru_left);

	if (c < npages) {
		/*
		 * Trigger writeback in the hope some LRU slot could
		 * be freed.
		 */
		osc_cache_work_queue(cli, &cli->cl_writeback_work,
				     &cli->cl_writeback_queued);
	}

	while (c >= npages) {
		if (c == atomic_long_cmpxchg(cli->cl_lru_left, c, c - npages)) {
			reserved = npages;
			break;
		}
		c = atomic_long_read(cli->cl_lru_left);
	}

	if (reserved != npages) {
		int rc;

		cond_resched();
		rc = l_wait_event_abortable(
			osc_lru_waitq,
			atomic_long_read(cli->cl_lru_left) > 0);
		if (rc < 0)
			return 0; /* reserve nothing */

		goto again;
	}

	max_pages = cli->cl_max_pages_per_rpc_write *
		    cli->cl_max_rpcs_in_flight;
	if (atomic_long_read(cli->cl_lru_left) < max_pages) {
		/* If there aren't enough pages in the per-OSC LRU then
		 * wake up the LRU thread to try and clear out space, so
		 * we don't block if pages are being dirtied quickly. */
		CDEBUG(D_CACHE, "%s: queue LRU, left: %lu/%ld.\n",
		       cli_name(cli), atomic_long_read(cli->cl_lru_left),
		       max_pages);
		osc_cache_work_queue(cli, &cli->cl_lru_work,
				     &cli->cl_lru_queued);
	}

	return reserved;
}

long osc_unevict_cache_shrink(const struct lu_env *env, struct client_obd *cli)
{
	long rc;

	ENTRY;

	rc = osc_lru_list_shrink(env, cli, SK_REASON_UNEVICT_LRU,
				 &cli->cl_unevict_lru_list,
				 &cli->cl_unevict_lru_in_list,
				 0, true, NULL, NULL);

	RETURN(rc);
}

#if defined(HAVE_NR_UNSTABLE_NFS) && !defined(HAVE_NODE_NR_WRITEBACK)

/* NR_UNSTABLE_NFS is still in enum zone_stat_item  */
/**
 * Atomic operations are expensive. We accumulate the accounting for the
 * same page zone to get better performance.
 * In practice this can work pretty good because the pages in the same RPC
 * are likely from the same page zone.
 */
static inline void unstable_page_accounting(struct ptlrpc_bulk_desc *desc,
					    int factor)
{
	void *zone = NULL;
	int count = 0;
	int i;

	ENTRY;

	CDEBUG(D_PAGE, "%s %d unstable pages\n",
	       factor == 1 ? "adding" : "removing", desc->bd_iov_count);

	for (i = 0; i < desc->bd_iov_count; i++) {
		void *pz = page_zone(desc->bd_vec[i].bv_page);

		if (likely(pz == zone)) {
			++count;
			continue;
		}

		if (count > 0) {
			mod_zone_page_state(zone, NR_UNSTABLE_NFS,
					    factor * count);
			count = 0;
		}
		zone = pz;
		++count;
	}
	if (count > 0)
		mod_zone_page_state(zone, NR_UNSTABLE_NFS,
				    factor * count);
	EXIT;
}

#else

#if defined(HAVE_NR_UNSTABLE_NFS) && !defined(HAVE_NR_UNSTABLE_NFS_DEPRECATED)
/* NR_UNSTABLE_NFS is moved into enum node_stat_item and not deprecated. */
#define __NR_WRITEBACK	NR_UNSTABLE_NFS
#else
/*
 * NR_UNSTABLE_NFS was removed or defined but deprecated (i.e. SLES15), use
 * NR_WRITEBACK instead.
 */
#define __NR_WRITEBACK	NR_WRITEBACK
#endif

/* TODO: add WB_WRITEBACK accounting. */
static inline void unstable_page_accounting(struct ptlrpc_bulk_desc *desc,
					    int factor)
{
	void *node = NULL;
	int count = 0;
	int i;

	ENTRY;

	CDEBUG(D_PAGE, "%s %d unstable pages\n",
	       factor == 1 ? "adding" : "removing", desc->bd_iov_count);

	for (i = 0; i < desc->bd_iov_count; i++) {
		void *pn = page_pgdat(desc->bd_vec[i].bv_page);

		if (likely(pn == node)) {
			++count;
			continue;
		}

		if (count > 0) {
			mod_node_page_state(node, __NR_WRITEBACK,
					    factor * count);
			count = 0;
		}

		node = pn;
		++count;
	}

	if (count > 0)
		mod_node_page_state(node, __NR_WRITEBACK, factor * count);

	EXIT;
}
#endif

static inline void add_unstable_pages(struct ptlrpc_bulk_desc *desc)
{
	unstable_page_accounting(desc, 1);
}

static inline void dec_unstable_pages(struct ptlrpc_bulk_desc *desc)
{
	unstable_page_accounting(desc, -1);
}

/**
 * Performs "unstable" page accounting. This function balances the
 * increment operations performed in osc_inc_unstable_pages. It is
 * registered as the RPC request callback, and is executed when the
 * bulk RPC is committed on the server. Thus at this point, the pages
 * involved in the bulk transfer are no longer considered unstable.
 *
 * If this function is called, the request should have been committed
 * or req:rq_unstable must have been set; it implies that the unstable
 * statistic have been added.
 */
void osc_dec_unstable_pages(struct ptlrpc_request *req)
{
	struct ptlrpc_bulk_desc *desc       = req->rq_bulk;
	struct client_obd       *cli        = &req->rq_import->imp_obd->u.cli;
	int			 page_count;
	long			 unstable_count;

	/* no desc means short io, which doesn't have separate unstable pages,
	 * it's just using space inside the RPC itself
	 */
	if (!desc)
		return;

	page_count = desc->bd_iov_count;

	LASSERT(page_count >= 0);

	dec_unstable_pages(desc);

	unstable_count = atomic_long_sub_return(page_count,
						&cli->cl_unstable_count);
	LASSERT(unstable_count >= 0);

	unstable_count = atomic_long_sub_return(page_count,
					   &cli->cl_cache->ccc_unstable_nr);
	LASSERT(unstable_count >= 0);

	if (waitqueue_active(&osc_lru_waitq))
		osc_cache_work_queue(cli, &cli->cl_lru_work,
				     &cli->cl_lru_queued);
}

/**
 * "unstable" page accounting. See: osc_dec_unstable_pages.
 */
void osc_inc_unstable_pages(struct ptlrpc_request *req)
{
	struct ptlrpc_bulk_desc *desc = req->rq_bulk;
	struct client_obd       *cli  = &req->rq_import->imp_obd->u.cli;
	long			 page_count;

	/* No unstable page tracking */
	if (cli->cl_cache == NULL || !cli->cl_cache->ccc_unstable_check)
		return;

	/* no desc means short io, which doesn't have separate unstable pages,
	 * it's just using space inside the RPC itself
	 */
	if (!desc)
		return;

	page_count = desc->bd_iov_count;

	add_unstable_pages(desc);
	atomic_long_add(page_count, &cli->cl_unstable_count);
	atomic_long_add(page_count, &cli->cl_cache->ccc_unstable_nr);

	/* If the request has already been committed (i.e. brw_commit
	 * called via rq_commit_cb), we need to undo the unstable page
	 * increments we just performed because rq_commit_cb wont be
	 * called again. */
	spin_lock(&req->rq_lock);
	if (unlikely(req->rq_committed)) {
		spin_unlock(&req->rq_lock);

		osc_dec_unstable_pages(req);
	} else {
		req->rq_unstable = 1;
		spin_unlock(&req->rq_lock);
	}
}

/**
 * Check if it piggybacks SOFT_SYNC flag to OST from this OSC.
 * This function will be called by every BRW RPC so it's critical
 * to make this function fast.
 */
bool osc_over_unstable_soft_limit(struct client_obd *cli)
{
	long unstable_nr, osc_unstable_count;

	/* Can't check cli->cl_unstable_count, therefore, no soft limit */
	if (cli->cl_cache == NULL || !cli->cl_cache->ccc_unstable_check)
		return false;

	osc_unstable_count = atomic_long_read(&cli->cl_unstable_count);
	unstable_nr = atomic_long_read(&cli->cl_cache->ccc_unstable_nr);

	CDEBUG(D_CACHE,
	       "%s: cli: %p unstable pages: %lu, osc unstable pages: %lu\n",
	       cli_name(cli), cli, unstable_nr, osc_unstable_count);

	/* If the LRU slots are in shortage - 25% remaining AND this OSC
	 * has one full RPC window of unstable pages, it's a good chance
	 * to piggyback a SOFT_SYNC flag.
	 * Please notice that the OST won't take immediate response for the
	 * SOFT_SYNC request so active OSCs will have more chance to carry
	 * the flag, this is reasonable. */
	return unstable_nr > cli->cl_cache->ccc_lru_max >> 2 &&
	       osc_unstable_count > cli->cl_max_pages_per_rpc_write *
				    cli->cl_max_rpcs_in_flight;
}

/**
 * Return how many LRU pages in the cache of all OSC devices
 *
 * \retval	return # of cached LRU pages times reclaimation tendency
 * \retval	SHRINK_STOP if it cannot do any scanning in this time
 */
unsigned long osc_cache_shrink_count(struct shrinker *sk,
				     struct shrink_control *sc)
{
	struct client_obd *cli;
	unsigned long cached = 0;

	if (!osc_page_cache_shrink_enabled)
		return 0;

	spin_lock(&osc_shrink_lock);
	list_for_each_entry(cli, &osc_shrink_list, cl_shrink_list)
		cached += atomic_long_read(&cli->cl_lru_in_list);
	spin_unlock(&osc_shrink_lock);
	CDEBUG(D_CACHE, "LRU shrink count %ld, sysctl_vfs_cache_pressure %ld\n",
	       cached, vfs_pressure_ratio(100));

	return vfs_pressure_ratio(cached);
}

/**
 * Scan and try to reclaim sc->nr_to_scan cached LRU pages
 *
 * \retval	number of cached LRU pages reclaimed
 * \retval	SHRINK_STOP if it cannot do any scanning in this time
 *
 * Linux kernel will loop calling this shrinker scan routine with
 * sc->nr_to_scan = SHRINK_BATCH(128 for now) until kernel got enough memory.
 *
 * If sc->nr_to_scan is 0, the VM is querying the cache size, we don't need
 * to scan and try to reclaim LRU pages, just return 0 and
 * osc_cache_shrink_count() will report the LRU page number.
 */
unsigned long osc_cache_shrink_scan(struct shrinker *sk,
				    struct shrink_control *sc)
{
	struct client_obd *cli;
	struct client_obd *stop_anchor = NULL;
	struct lu_env *env;
	long shrank = 0;
	long total_scanned = 0;
	long local_scanned = 0;
	long target_for_this_osc;
	int oscs_processed = 0;
	bool full_round = false;
	int rc;
	__u16 refcheck;
	const char *stop_reason = "processed_all_oscs";

	CDEBUG(D_CACHE, "gfp_mask: %x nr_to_scan: %ld\n",
	       sc->gfp_mask, sc->nr_to_scan);
	if (sc->nr_to_scan == 0)
		return 0;

	if (!(sc->gfp_mask & __GFP_FS))
		return SHRINK_STOP;

	env = cl_env_get(&refcheck);
	if (IS_ERR(env))
		return SHRINK_STOP;

	spin_lock(&osc_shrink_lock);
	while ((cli = list_first_entry_or_null(&osc_shrink_list,
					       struct client_obd,
					       cl_shrink_list)) != NULL) {
		if (stop_anchor == NULL)
			stop_anchor = cli;
		else if (cli == stop_anchor) {
			stop_reason = "completed_full_round";
			full_round = true;
			break;
		}

		list_move_tail(&cli->cl_shrink_list, &osc_shrink_list);
		spin_unlock(&osc_shrink_lock);

		oscs_processed++;


		if (total_scanned >= sc->nr_to_scan) {
			stop_reason = "target_reached";
			goto out;
		}

		/* shrink no more than max_pages_per_rpc_write for an OSC;
		 * bound by remaining scan budget
		 */
		target_for_this_osc = (sc->nr_to_scan - total_scanned) >
				      cli->cl_max_pages_per_rpc_write ?
				      cli->cl_max_pages_per_rpc_write :
				      sc->nr_to_scan - total_scanned;
		rc = osc_lru_shrink(env, cli, target_for_this_osc, true,
				    /* It's essential we set nr_scanned or the
				     * kernel will call us in a loop if we're
				     * not able to free memory but not reporting
				     * nr_scanned (see do_shrink_slab())
				     */
				    &local_scanned);

		CDEBUG(D_CACHE, "%s: target %ld shrank %d scanned %ld\n",
		       cli_name(cli), target_for_this_osc, rc,
		       local_scanned);

		if (local_scanned > 0)
			total_scanned += local_scanned;

		if (rc > 0)
			shrank += rc;

		spin_lock(&osc_shrink_lock);
	}
	spin_unlock(&osc_shrink_lock);

out:
	cl_env_put(env, &refcheck);
	sc->nr_scanned = total_scanned;

	CDEBUG(D_CACHE, "total: %d OSCs, shrank %ld/%ld, scanned %ld (efficiency: %ld%%), stopped: %s\n",
	       oscs_processed, shrank, sc->nr_to_scan, sc->nr_scanned,
	       sc->nr_scanned ? (shrank * 100 / sc->nr_scanned) : 0,
	       stop_reason);

	/*
	 * If we visited every OSC without freeing a single page,
	 * tell the kernel to stop calling us.
	 *
	 * do_shrink_slab() calls count_objects once, then loops
	 * calling scan_objects with total_scan = 2 * freeable.
	 * When drop_caches runs, invalidate_mapping_pages() may
	 * empty our LRUs between the count and the scan.  With
	 * empty LRUs we report nr_scanned=0, so the kernel's
	 * total_scan -= nr_scanned makes no progress and the
	 * loop runs indefinitely.
	 */
	if (shrank == 0 && full_round) {
		CDEBUG(D_CACHE, "SHRINK_STOP: %d OSCs visited, scanned %ld, nothing freed\n",
		       oscs_processed, total_scanned);
		return SHRINK_STOP;
	}

	return shrank;
}

/** @} osc */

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

#ifndef OSC_INTERNAL_H
#define OSC_INTERNAL_H

#define OAP_MAGIC 8675309

#include <lustre_osc.h>

extern atomic_t osc_pool_req_count;
extern unsigned int osc_reqpool_maxreqcount;
extern struct ptlrpc_request_pool *osc_rq_pool;
extern struct workqueue_struct **osc_cache_wq;

/* queue on the submitter's CPT, where ptlrpcd used to run this work */
static inline struct workqueue_struct *osc_cache_wq_local(void)
{
	return osc_cache_wq[ptlrpcd_cpt_current()];
}

/* Only the first request queues @work, so it is never on two CPTs'
 * workqueues at once; requests made while it runs make it run once
 * more, as ptlrpcd_queue_work() did.
 */
static inline void osc_cache_work_queue(struct work_struct *work,
					atomic_t *queued)
{
	if (atomic_inc_return(queued) == 1)
		queue_work(osc_cache_wq_local(), work);
}

/* start of @work: this run covers the requests made so far */
static inline void osc_cache_work_start(atomic_t *queued)
{
	atomic_xchg(queued, 1);
}

/* end of @work: run it again on this CPT if requested meanwhile */
static inline void osc_cache_work_done(struct work_struct *work,
				       atomic_t *queued)
{
	if (atomic_dec_return(queued) > 0)
		queue_work(osc_cache_wq_local(), work);
}

int osc_shrink_grant_to_target(struct client_obd *cli, __u64 target_bytes);
void osc_update_next_shrink(struct client_obd *cli);
void lru_queue_work(struct work_struct *work);
int osc_extent_finish(const struct lu_env *env, struct osc_extent *ext,
		      int sent, int rc);
void osc_extent_release(const struct lu_env *env, struct osc_extent *ext,
			enum cl_io_priority prio);
int osc_lock_discard_pages(const struct lu_env *env, struct osc_object *osc,
			   pgoff_t start, pgoff_t end, bool discard);
int osc_ldlm_hp_handle(const struct lu_env *env, struct osc_object *obj,
		       pgoff_t start, pgoff_t end, bool need_rpc_check);

void osc_lock_lvb_update(const struct lu_env *env,
			 struct osc_object *osc,
			 struct ldlm_lock *dlmlock,
			 struct ost_lvb *lvb);

int osc_enqueue_base(struct obd_export *exp, struct ldlm_res_id *res_id,
		     __u64 *flags, union ldlm_policy_data *policy,
		     struct ost_lvb *lvb, osc_enqueue_upcall_f upcall,
		     void *cookie, struct ldlm_enqueue_info *einfo,
		     struct ptlrpc_request_set *rqset, int async,
		     bool speculative, __u32 projid);

int osc_match_base(const struct lu_env *env, struct obd_export *exp,
		   struct ldlm_res_id *res_id, enum ldlm_type type,
		   union ldlm_policy_data *policy, enum ldlm_mode mode,
		   __u64 *flags, struct osc_object *obj,
		   struct lustre_handle *lockh, enum ldlm_match_flags match_flags);

int osc_setattr_async(struct obd_export *exp, struct obdo *oa,
		      obd_enqueue_update_f upcall, void *cookie,
		      struct ptlrpc_request_set *rqset, bool ndelay);
int osc_fallocate_base(struct obd_export *exp, struct obdo *oa,
		       obd_enqueue_update_f upcall, void *cookie,
		       int mode);
void osc_reclaim_sync_failed(struct client_obd *cli, __u64 transno);
int osc_sync_base(struct osc_object *obj, struct obdo *oa,
		  obd_enqueue_update_f upcall, void *cookie,
		  struct ptlrpc_request_set *rqset, __u64 transno);
int osc_ladvise_base(struct obd_export *exp, struct obdo *oa,
		     struct ladvise_hdr *ladvise_hdr,
		     obd_enqueue_update_f upcall, void *cookie,
		     struct ptlrpc_request_set *rqset);
int osc_process_config_base(struct obd_device *obd, struct lustre_cfg *cfg);
int osc_build_rpc(const struct lu_env *env, struct client_obd *cli,
		  struct list_head *ext_list, int cmd);
void osc_send_empty_rpc(struct osc_object *osc, pgoff_t start);
unsigned long osc_lru_reserve(struct client_obd *cli, unsigned long npages);
void osc_lru_unreserve(struct client_obd *cli, unsigned long npages);

extern struct lu_kmem_descr osc_caches[];

unsigned long osc_ldlm_weigh_ast(struct ldlm_lock *dlmlock);

int osc_setup(struct obd_device *obd, struct lustre_cfg *lcfg);

int osc_tunables_init(struct obd_device *obd);

extern struct lu_device_type osc_device_type;

static inline struct cl_io *osc_env_new_io(const struct lu_env *env)
{
	struct cl_io *io = &osc_env_info(env)->oti_io;

	memset(io, 0, sizeof(*io));
	return io;
}

int osc_lock_init(const struct lu_env *env, struct cl_object *obj,
		  struct cl_lock *lock, const struct cl_io *io);
int osc_io_init(const struct lu_env *env, struct cl_object *obj,
		struct cl_io *io);
struct lu_object *osc_object_alloc(const struct lu_env *env,
				   const struct lu_object_header *hdr,
				   struct lu_device *dev);

static inline int osc_recoverable_error(int rc)
{
	return (rc == -EIO || rc == -EROFS || rc == -ENOMEM ||
		rc == -EAGAIN || rc == -EINPROGRESS);
}

static inline unsigned long rpcs_in_flight(struct client_obd *cli)
{
	return cli->cl_r_in_flight + cli->cl_w_in_flight;
}

static inline char list_empty_marker(struct list_head *list)
{
	return list_empty(list) ? '-' : '+';
}

struct osc_async_args {
	struct obd_info	*aa_oi;
};

int osc_quota_setup(struct obd_device *obd);
void osc_quota_cleanup(struct obd_device *obd);
int osc_quota_setdq(struct client_obd *cli, __u64 xid, const unsigned int qid[],
		    u64 valid, u32 flags);
int osc_quota_chkdq(struct client_obd *cli, const unsigned int qid[]);
int osc_quotactl(struct obd_device *unused, struct obd_export *exp,
		 struct obd_quotactl *oqctl);
void osc_inc_unstable_pages(struct ptlrpc_request *req);
void osc_dec_unstable_pages(struct ptlrpc_request *req);
bool osc_over_unstable_soft_limit(struct client_obd *cli);
void osc_page_touch_at(const struct lu_env *env, struct cl_object *obj,
		       pgoff_t idx, size_t to);
void osc_io_commit_batch(const struct lu_env *env, struct cl_io *io,
			 struct osc_object *osc, struct cl_page_batch *batch,
			 size_t to, cl_commit_cbt cb);

struct ldlm_lock *osc_obj_dlmlock_at_pgoff(const struct lu_env *env,
					   struct osc_object *obj,
					   pgoff_t index,
					   enum osc_dap_flags flags);

int osc_object_invalidate(const struct lu_env *env, struct osc_object *osc);

/** osc shrink list to link all osc client obd */
extern struct list_head osc_shrink_list;
/** spin lock to protect osc_shrink_list */
extern spinlock_t osc_shrink_lock;
/** Whether enable page cache shrinker */
extern bool osc_page_cache_shrink_enabled;

extern unsigned long osc_cache_shrink_count(struct shrinker *sk,
					    struct shrink_control *sc);
extern unsigned long osc_cache_shrink_scan(struct shrinker *sk,
					   struct shrink_control *sc);
extern long osc_unevict_cache_shrink(const struct lu_env *env,
				     struct client_obd *cli);
static inline unsigned int osc_max_write_chunks(const struct client_obd *cli)
{
	/*
	 * LU-8135:
	 *
	 * The maximum size of a single transaction is about 64MB in ZFS.
	 * #define DMU_MAX_ACCESS (64 * 1024 * 1024)
	 *
	 * Since ZFS is a copy-on-write file system, a single dirty page in
	 * a chunk will result in the rewrite of the whole chunk, therefore
	 * an RPC shouldn't be allowed to contain too many chunks otherwise
	 * it will make transaction size much bigger than 64MB, especially
	 * with big block size for ZFS.
	 *
	 * This piece of code is to make sure that OSC won't send write RPCs
	 * with too many chunks. The maximum chunk size that an RPC can cover
	 * is set to PTLRPC_MAX_BRW_SIZE, which is defined to 16MB. Ideally
	 * OST should tell the client what the biggest transaction size is,
	 * but it's good enough for now.
	 *
	 * This limitation doesn't apply to ldiskfs, which allows as many
	 * chunks in one RPC as we want. However, it won't have any benefits
	 * to have too many discontiguous pages in one RPC.
	 *
	 * An osc_extent won't cover over a RPC size, so the chunks in an
	 * osc_extent won't bigger than PTLRPC_MAX_BRW_SIZE >> chunkbits.
	 */
	return PTLRPC_MAX_BRW_SIZE >> cli->cl_chunkbits;
}

static inline int osc_max_brw_imp(struct client_obd *cli)
{
	return cli->cl_import->imp_connect_data.ocd_brw_size >> LNET_MTU_BITS;
}

/* a cached folio is written whole, so it must fit in one RPC, and one that
 * spans grant chunks must own them, as grant is reserved per chunk it covers
 */
static inline bool osc_folio_fits(struct client_obd *cli, pgoff_t index,
				  unsigned int npgs)
{
	unsigned int mppr = cli->cl_max_pages_per_rpc_write;
	unsigned int ppc = 1 << (cli->cl_chunkbits - PAGE_SHIFT);
	unsigned int off = index & (ppc - 1);

	return index % mppr + npgs <= mppr && (off == 0 || off + npgs <= ppc);
}

static inline void osc_set_io_portal(struct ptlrpc_request *req)
{
	struct obd_import *imp = req->rq_import;

	/* Distinguish OSC from MDC here to use OST or MDS portal */
	if (OCD_HAS_FLAG(&imp->imp_connect_data, IBITS))
		req->rq_request_portal = MDS_IO_PORTAL;
	else
		req->rq_request_portal = OST_IO_PORTAL;
}

/* seconds a no-delay request may wait for an IDLE import to reconnect */
#define OSC_NDELAY_LIMIT	5

/**
 * osc_req_set_ndelay() - do not wait for an unavailable OST
 * @req: request that is not sent yet
 *
 * Fail @req at once if its import is not connected, and do not resend it
 * after a timeout.  An IDLE import still reconnects for @req, so limit that
 * wait too.  The limit is checked only when the delayed request is looked
 * at again, e.g. when the import changes state.
 */
static inline void osc_req_set_ndelay(struct ptlrpc_request *req)
{
	req->rq_no_delay = req->rq_no_resend = 1;
	req->rq_delay_limit_ns = ktime_set(OSC_NDELAY_LIMIT, 0);
}

/**
 * osc_ndelay_rc() - result of a no-delay request
 * @req: request set up by osc_req_set_ndelay()
 * @rc: result of @req
 *
 * Return: -EAGAIN if @req failed because its OST could not be reached in
 * time, either with no reply at all or with a reply saying that the
 * target is not set up, otherwise @rc
 */
static inline int osc_ndelay_rc(struct ptlrpc_request *req, int rc)
{
	if (rc < 0 && req->rq_no_delay &&
	    (!req->rq_replied || rc == -ENOTCONN || rc == -ENODEV ||
	     rc == -ESHUTDOWN))
		return -EAGAIN;
	return rc;
}

#endif /* OSC_INTERNAL_H */

/* SPDX-License-Identifier: GPL-2.0 */

/*
 * Copyright (c) 2007, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2012, 2017, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * Author: Alex Zhuravlev <alexey.zhuravlev@intel.com>
 */

#ifndef _OSP_INTERNAL_H
#define _OSP_INTERNAL_H

#include <obd.h>
#include <obd_class.h>
#include <dt_object.h>
#include <md_object.h>
#include <lustre_fid.h>
#include <lustre_update.h>
#include <lu_target.h>

/*
 * Infrastructure to support tracking of last committed llog record
 */
struct osp_id_tracker {
	spinlock_t		 otr_lock;
	__u64			 otr_next_id;
	__u64			 otr_committed_id;
	/* callback is register once per diskfs -- that's the whole point */
	struct dt_txn_callback	 otr_tx_cb;
	/* single node can run many clusters */
	struct list_head	 otr_wakeup_list;
	struct list_head	 otr_list;
	/* underlying shared device */
	struct dt_device	*otr_dev;
	/* how many users of this tracker */
	atomic_t		 otr_refcount;
};

#define OSP_PRECREATE_HIST_LEN 16

/* one precreation stop/resume event, see osp.*.precreate_state */
struct osp_precreate_hist {
	time64_t			 oph_time;
	u64				 oph_avail_mb;
	u64				 oph_ffree;
	u32				 oph_reserved_mb_low;
	u32				 oph_reserved_mb_high;
	u32				 oph_reserved_ino_low;
	u32				 oph_reserved_ino_high;
	u32				 oph_os_state;
	bool				 oph_stop;
};

struct osp_precreate {
	/*
	 * Precreation pool
	 */

	/* last fid to assign in creation */
	struct lu_fid			 osp_pre_used_fid;
	/* last created id OST reported, next-created - available id's */
	struct lu_fid			 osp_pre_last_created_fid;
	/* how many ids are reserved in declare, we shouldn't block in create */
	__u64				 osp_pre_reserved;
	__u64				 osp_pre_seq_width;
	/* consumers (who needs new ids) wait here */
	wait_queue_head_t		 osp_pre_user_waitq;
	/* current precreation status: working, failed, stopping? */
	int				 osp_pre_status;
	/* how many objects to precreate next time */
	int				 osp_pre_create_count;
	int				 osp_pre_min_create_count;
	int				 osp_pre_max_create_count;
	/* whether to increase precreation window next time or not */
	unsigned int			 osp_pre_create_slow:1,
	/* cleaning up orphans or recreating missing objects */
					 osp_pre_recovering:1,
	/* force new seq rollover */
					 osp_pre_force_new_seq:1;
	/* stop/resume events, protected by opd_pre_lock */
	struct osp_precreate_hist	 osp_pre_hist[OSP_PRECREATE_HIST_LEN];
	unsigned int			 osp_pre_hist_idx;
	unsigned int			 osp_pre_stops;
	unsigned int			 osp_pre_resumes;
};

struct osp_update_request_sub {
	struct object_update_request	*ours_req; /* may be vmalloc'd */
	size_t				ours_req_size;
	/* Linked to osp_update_request->our_req_list */
	struct list_head		ours_list;
};

struct osp_update_request {
	int				our_flags;
	/* update request result */
	int				our_rc;

	/* List of osp_update_request_sub */
	struct list_head		our_req_list;
	int				our_req_nr;
	int				our_update_nr;

	struct list_head		our_cb_items;
	struct list_head		our_invalidate_cb_list;

	/* points to thandle if this update request belongs to one */
	struct osp_thandle		*our_th;

	__u64				our_version;
	__u64				our_generation;
	__u64				our_evict_generation;
	/* protect our_list and flag */
	spinlock_t			our_list_lock;
	/* linked to the list(ou_list) in osp_updates */
	struct list_head		our_list;
	__u32				our_batchid;
	__u32				our_req_ready:1;

};

struct osp_updates {
	struct list_head	ou_list;
	spinlock_t		ou_lock;
	wait_queue_head_t	ou_waitq;

	/* The next rpc version which supposed to be sent in
	 * osp_send_update_thread().*/
	__u64			ou_rpc_version;

	/* The rpc version assigned to the osp thandle during (osp_md_write()),
	 * which will be sent by this order. Note: the osp_thandle has be sent
	 * by this order to make sure the remote update log will follow the
	 * llog format rule. XXX: these probably should be removed once we
	 * invent new llog format */
	__u64			ou_version;

	/* The generation of current osp update RPC, which is used to make sure
	 * those stale RPC(with older generation) will not be sent, otherwise it
	 * will cause update lllog corruption */
	__u64			ou_generation;

	/* Increased only when the import is invalidated (eviction or
	 * deactivation).  A request with no version (no llog write) is stale
	 * only after that, see osp_send_update_req().
	 */
	__u64			ou_evict_generation;

	/* dedicate update thread */
	struct task_struct	*ou_update_task;
	struct lu_env		ou_env;
};

struct osp_device {
	struct dt_device		 opd_dt_dev;
	/* corresponded OST index */
	int				 opd_index;

	/* corrsponded MDT index, which will be used when connecting to OST
	 * for validating the connection (see ofd_parse_connect_data) */
	int				 opd_group;
	/* device used to store persistent state (llogs, last ids) */
	struct obd_export		*opd_storage_exp;
	struct dt_device		*opd_storage;
	struct dt_object		*opd_last_used_oid_file;
	struct dt_object		*opd_last_used_seq_file;

	/* stored persistently in LE format, updated directly to/from disk
	 * and required le64_to_cpu() conversion before use.
	 * Protected by opd_pre_lock */
	struct lu_fid			opd_last_used_fid;
	/* on disk copy last_used_fid.f_oid or idif */
	u64				opd_last_id;
	struct lu_fid			opd_gap_start_fid;
	int				 opd_gap_count;
	struct obd_device		*opd_obd;
	struct obd_export		*opd_exp;
	struct obd_connect_data		*opd_connect_data;
	struct completion		opd_disconnect_cmplt;
	int				opd_disconnect_res;

	/* connection status. */
	unsigned int			 opd_new_connection:1,
					 opd_got_disconnected:1,
					 opd_imp_active:1,
					 opd_imp_seen_connected:1,
					 opd_connect_mdt:1,
					 opd_disconnecting:1;
	/* not in the bitfield, osp_import_event() writes it without a lock */
	bool				 opd_imp_connected;
	/* points to lod_ost_offline_count of the LOD using this OSP, set
	 * with KEY_OFFLINE_COUNT.  The OSP adds 1 to it while the OST cannot
	 * modify objects (disconnected, deactivated or read-only), and
	 * opd_offline_counted records whether it has done so
	 */
	atomic_t			*opd_offline_count;
	bool				 opd_offline_counted;
	spinlock_t			 opd_offline_lock;

	/* whether local recovery is completed:
	 * reported via ->ldo_recovery_complete() */
	int				 opd_recovery_completed;

	/* precreate structure for OSP */
	struct osp_precreate		*opd_pre;
	/* dedicate precreate thread */
	struct task_struct		*opd_pre_task;
	spinlock_t			 opd_pre_lock;
	/* thread waits for signals about pool going empty */
	wait_queue_head_t		 opd_pre_waitq;

	/* send update thread */
	struct osp_updates		*opd_update;

	/*
	 * OST synchronization thread
	 */
	spinlock_t			 opd_sync_lock;
	/* unique generation, to recognize start of new records in the llog */
	struct llog_gen			 opd_sync_generation;
	/* number of changes to sync, used to wake up sync thread */
	atomic_t			 opd_sync_changes;
	/* limit of changes to sync */
	int				 opd_sync_max_changes;
	/* processing of changes from previous mount is done? */
	int				 opd_sync_prev_done;
	/* found records */
	struct task_struct		*opd_sync_task;
	wait_queue_head_t		 opd_sync_waitq;
	/* list of in flight rpcs */
	struct list_head		 opd_sync_in_flight_list;
	/* list of remotely committed rpc */
	struct list_head		 opd_sync_committed_there;
	/* list for failed rpcs */
	struct list_head		 opd_sync_error_list;
	atomic_t			 opd_sync_error_count;

	/* number of RPCs in flight - flow control */
	atomic_t			 opd_sync_rpcs_in_flight;
	int				 opd_sync_max_rpcs_in_flight;
	/* number of RPC in processing (including non-committed by OST) */
	atomic_t			 opd_sync_rpcs_in_progress;
	int				 opd_sync_max_rpcs_in_progress;
	/* osd api's commit cb control structure */
	struct dt_txn_callback		 opd_sync_txn_cb;
	/* last used change number -- semantically similar to transno */
	unsigned long			 opd_sync_last_used_id;
	/* last committed change number -- semantically similar to
	 * last_committed */
	__u64				 opd_sync_last_committed_id;
	/* last processed catalog index */
	int                              opd_sync_last_catalog_idx;
	/* number of processed records */
	atomic64_t			 opd_sync_processed_recs;
	/* stop processing new requests until barrier=0 */
	atomic_t			 opd_sync_barrier;
	wait_queue_head_t		 opd_sync_barrier_waitq;
	/* last generated id */
	ktime_t				 opd_sync_next_commit_cb;
	atomic_t			 opd_commits_registered;
	time64_t			 opd_sync_llog_checked_at;
	int				 opd_sync_llog_plains;
	int				 opd_sync_llog_positive_nr;
	int				 opd_sync_llog_total_diff;
	struct mutex			 opd_sync_health_mutex;

	/*
	 * statfs related fields: OSP maintains it on its own
	 */
	struct obd_statfs		 opd_statfs;
	ktime_t				 opd_statfs_fresh_till;
	struct timer_list		 opd_statfs_timer;
	int				 opd_statfs_update_in_progress;
	/* counts finished statfs RPCs, for waiters on opd_statfs_waitq */
	atomic_t			 opd_statfs_done;
	int				 opd_statfs_rc;
	wait_queue_head_t		 opd_statfs_waitq;
	/* how often to update statfs data */
	time64_t			 opd_statfs_maxage;

	struct dentry			*opd_debugfs;

	/* If the caller wants to do some idempotent async operations on
	 * remote server, it can append the async remote requests on the
	 * osp_device::opd_async_requests via declare() functions, these
	 * requests can be packed together and sent to the remote server
	 * via single OUT RPC later. */
	struct osp_update_request	*opd_async_requests;
	/* Protect current operations on opd_async_requests. */
	struct mutex			 opd_async_requests_mutex;
	struct list_head		 opd_async_updates;
	struct rw_semaphore		 opd_async_updates_rwsem;
	atomic_t			 opd_async_updates_count;

	/*
	 * Limit the object allocation using ENOSPC for opd_pre_status
	 */
	unsigned int			opd_reserved_mb_high;
	unsigned int			opd_reserved_mb_low;
	unsigned int			opd_reserved_ino_high;
	unsigned int			opd_reserved_ino_low;

	wait_queue_head_t		 opd_out_waitq;
	bool				opd_cleanup_orphans_done;
	bool				opd_force_creation;
};

#define opd_pre_used_fid		opd_pre->osp_pre_used_fid
#define opd_pre_last_created_fid	opd_pre->osp_pre_last_created_fid
#define opd_pre_reserved		opd_pre->osp_pre_reserved
#define opd_pre_seq_width		opd_pre->osp_pre_seq_width
#define opd_pre_user_waitq		opd_pre->osp_pre_user_waitq
#define opd_pre_status			opd_pre->osp_pre_status
#define opd_pre_create_count		opd_pre->osp_pre_create_count
#define opd_pre_min_create_count	opd_pre->osp_pre_min_create_count
#define opd_pre_max_create_count	opd_pre->osp_pre_max_create_count
#define opd_pre_create_slow		opd_pre->osp_pre_create_slow
#define opd_pre_recovering		opd_pre->osp_pre_recovering
#define opd_pre_force_new_seq		opd_pre->osp_pre_force_new_seq
#define opd_pre_hist			opd_pre->osp_pre_hist
#define opd_pre_hist_idx		opd_pre->osp_pre_hist_idx
#define opd_pre_stops			opd_pre->osp_pre_stops
#define opd_pre_resumes			opd_pre->osp_pre_resumes

extern struct kmem_cache *osp_object_kmem;

/* The first part of oxe_buf is xattr name, and is '\0' terminated.
 * The left part is for value, binary mode. */
struct osp_xattr_entry {
	struct list_head	 oxe_list;
	void			*oxe_value;
	atomic_t		 oxe_ref;
	unsigned int		 oxe_buflen;
	unsigned int		 oxe_vallen;
	unsigned short		 oxe_namelen;
	unsigned short		 oxe_exist:1,
				 oxe_ready:1,
				 oxe_largebuf:1;
	char			 oxe_name[];
};

/* this is a top object */
struct osp_object {
	struct lu_object_header	opo_header;
	struct dt_object	opo_obj;
	unsigned int		opo_reserved:1,
				opo_non_exist:1,
				opo_stale:1,
				opo_destroyed:1,
				opo_creating:1; /* create in progress */

	/* read/write lock for md osp object */
	struct rw_semaphore	opo_sem;
	const struct lu_env	*opo_owner;
	struct lu_attr		opo_attr;
	struct list_head	opo_xattr_list;
	struct list_head	opo_invalidate_cb_list;
	/* Protect opo_ooa. */
	spinlock_t		opo_lock;
	/* to implement in-flight invalidation */
	atomic_t		opo_invalidate_seq;
	struct rw_semaphore	opo_invalidate_sem;
	atomic_t		opo_writes_in_flight;
};

extern const struct lu_object_operations osp_lu_obj_ops;
extern const struct dt_object_operations osp_md_obj_ops;
extern const struct dt_body_operations osp_md_body_ops;
extern atomic_t osp_llog_create_race;

struct osp_thread_info {
	struct lu_buf		 osi_lb;
	struct lu_buf		 osi_lb2;
	struct lu_fid		 osi_fid;
	struct lu_attr		 osi_attr;
	struct ost_id		 osi_oi;
	struct ost_id		 osi_oi2;
	loff_t			 osi_off;
	union {
		struct llog_rec_hdr		osi_hdr;
		struct llog_unlink64_rec	osi_unlink;
		struct llog_setattr64_rec_v2	osi_setattr;
		struct llog_gen_rec		osi_gen;
	};
	struct llog_cookie	 osi_cookie;
	struct llog_catid	 osi_cid;
	struct lu_seq_range	 osi_seq;
	struct ldlm_res_id	 osi_resid;
	struct obdo		 osi_obdo;
};

/* Iterator for OSP */
struct osp_it {
	__u32			  ooi_pos_page;
	__u32			  ooi_pos_lu_page;
	__u32			  ooi_attr;
	__u32			  ooi_rec_size;
	int			  ooi_pos_ent;
	int			  ooi_total_npages;
	__u32			  ooi_valid_npages;
	__u32			  ooi_valid_nlupgs;
	unsigned int		  ooi_swab:1;
	__u64			  ooi_next;
	struct dt_object	 *ooi_obj;
	void			 *ooi_ent;
	void			 *ooi_cur_kaddr;
	struct lu_idxpage	 *ooi_cur_idxpage;
	struct folio		 **ooi_folios;
};

#define OSP_THANDLE_MAGIC	0x20141214
struct osp_thandle {
	struct thandle		 ot_super;

	/* OSP will use this thandle to update last oid*/
	struct thandle		*ot_storage_th;
	__u32			 ot_magic;
	struct list_head	 ot_commit_dcb_list;
	struct list_head	 ot_stop_dcb_list;
	struct osp_update_request *ot_our;
	atomic_t		 ot_refcount;
};

struct osp_job_args {
	struct list_head		ja_error_link;
	struct llog_cookie		ja_lcookie;
	struct ost_body			ja_body;
	enum ost_cmd			ja_op;
	ktime_t				ja_time;
};

static inline struct osp_thandle *
thandle_to_osp_thandle(struct thandle *th)
{
	return container_of(th, struct osp_thandle, ot_super);
}

static inline struct osp_update_request *
thandle_to_osp_update_request(struct thandle *th)
{
	struct osp_thandle *oth;

	oth = thandle_to_osp_thandle(th);
	return oth->ot_our;
}

/* The transaction only include the updates on the remote node, and
 * no local updates at all */
static inline bool is_only_remote_trans(struct thandle *th)
{
	return th->th_top == NULL;
}

static inline void osp_objid_buf_prep(struct lu_buf *buf, loff_t *off,
				      __u64 *id, int index)
{
	/* Note: through id is only 32 bits, it will also write 64 bits
	 * for oid to keep compatibility with the previous version. */
	buf->lb_buf = (void *)id;
	buf->lb_len = sizeof(u64);
	*off = sizeof(u64) * index;
}

static inline void osp_objseq_buf_prep(struct lu_buf *buf, loff_t *off,
				       __u64 *seq, int index)
{
	buf->lb_buf = (void *)seq;
	buf->lb_len = sizeof(u64);
	*off = sizeof(u64) * index;
}

extern struct lu_context_key osp_thread_key;

static inline struct osp_thread_info *osp_env_info(const struct lu_env *env)
{
	return lu_env_info(env, &osp_thread_key);
}

extern const struct lu_device_operations osp_lu_ops;

static inline int lu_device_is_osp(struct lu_device *d)
{
	return ergo(d != NULL && d->ld_ops != NULL, d->ld_ops == &osp_lu_ops);
}

static inline struct osp_device *lu2osp_dev(struct lu_device *d)
{
	LASSERT(lu_device_is_osp(d));
	return container_of_safe(d, struct osp_device, opd_dt_dev.dd_lu_dev);
}

static inline struct lu_device *osp2lu_dev(struct osp_device *d)
{
	return &d->opd_dt_dev.dd_lu_dev;
}

static inline struct osp_device *dt2osp_dev(struct dt_device *d)
{
	LASSERT(lu_device_is_osp(&d->dd_lu_dev));
	return container_of_safe(d, struct osp_device, opd_dt_dev);
}

static inline struct osp_object *lu2osp_obj(struct lu_object *o)
{
	LASSERT(ergo(o != NULL, lu_device_is_osp(o->lo_dev)));
	return container_of_safe(o, struct osp_object, opo_obj.do_lu);
}

static inline struct lu_object *osp2lu_obj(struct osp_object *obj)
{
	return &obj->opo_obj.do_lu;
}

static inline struct osp_object *osp_obj(const struct lu_object *o)
{
	LASSERT(lu_device_is_osp(o->lo_dev));
	return container_of_safe(o, struct osp_object, opo_obj.do_lu);
}

static inline struct osp_object *dt2osp_obj(const struct dt_object *d)
{
	return osp_obj(&d->do_lu);
}

static inline int osp_fid_diff(const struct lu_fid *fid1,
			       const struct lu_fid *fid2)
{
	/* In 2.6+ ost_idx is packed into IDIF FID, while in 2.4 and 2.5 IDIF
	 * is always FID_SEQ_IDIF(0x100000000ULL), which does not include OST
	 * index in the seq. So we can not compare IDIF FID seq here */
	if (fid_is_idif(fid1) && fid_is_idif(fid2)) {
		__u32 ost_idx1 = fid_idif_ost_idx(fid1);
		__u32 ost_idx2 = fid_idif_ost_idx(fid2);

		LASSERTF(ost_idx1 == 0 || ost_idx2 == 0 || ost_idx1 == ost_idx2,
			 "fid1: "DFID", fid2: "DFID"\n", PFID(fid1),
			 PFID(fid2));

		return fid_idif_id(fid1->f_seq, fid1->f_oid, 0) -
		       fid_idif_id(fid2->f_seq, fid2->f_oid, 0);
	}

	LASSERTF(fid_seq(fid1) == fid_seq(fid2), "fid1:"DFID", fid2:"DFID"\n",
		 PFID(fid1), PFID(fid2));

	return fid_oid(fid1) - fid_oid(fid2);
}

static inline void osp_fid_to_obdid(struct lu_fid *last_fid, u64 *osi_id)
{
	if (fid_is_idif((last_fid)))
		*osi_id = fid_idif_id(fid_seq(last_fid), fid_oid(last_fid),
				      fid_ver(last_fid));
	else
		*osi_id = fid_oid(last_fid);
}

static inline void osp_update_last_fid(struct osp_device *d, struct lu_fid *fid,
				       bool replay)
{
	struct lu_fid *gap_start = &d->opd_gap_start_fid;
	int diff;

	/*
	 * replay could cross seq rollover, in this case we don't update
	 * the last used fid
	 */
	if (replay && fid_seq(fid) != fid_seq(&d->opd_last_used_fid))
		diff = 0;
	else
		diff = osp_fid_diff(fid, &d->opd_last_used_fid);

	/*
	 * we might have lost precreated objects due to VBR and precreate
	 * orphans, the gap in objid can be calculated properly only here
	 */
	if (diff > 0) {
		if (diff > 1) {
			d->opd_gap_start_fid = d->opd_last_used_fid;
			if (fid_is_idif(gap_start) &&
			    unlikely(fid_oid(gap_start) == OBIF_MAX_OID)) {
				struct ost_id oi;
				__u32 idx = fid_idif_ost_idx(gap_start);

				fid_to_ostid(gap_start, &oi);
				oi.oi.oi_id++;
				ostid_to_fid(gap_start, &oi, idx);
			} else {
				gap_start->f_oid++;
			}
			d->opd_gap_count = diff - 1;
			CDEBUG(D_HA, "Gap in objids: start="DFID", count =%d\n",
			       PFID(&d->opd_gap_start_fid), d->opd_gap_count);
		}
		d->opd_last_used_fid = *fid;
		osp_fid_to_obdid(fid, &d->opd_last_id);
	}
}

static bool osp_fid_end_seq(struct lu_fid *fid, struct osp_device *osp)
{
	__u64 seq_width = osp->opd_pre_seq_width;

	/* Skip IDIF sequence for MDT0000 */
	if (fid_is_idif(fid))
		return true;
	if (osp->opd_pre_force_new_seq)
		return true;
	return fid_oid(fid) >= min(OBIF_MAX_OID, seq_width);
}

static inline bool osp_precreate_end_seq_nolock(struct osp_device *osp)
{
	struct lu_fid *fid = &osp->opd_pre_last_created_fid;

	return osp_fid_end_seq(fid, osp);
}

static inline bool osp_precreate_end_seq(struct osp_device *osp)
{
	bool rc;

	spin_lock(&osp->opd_pre_lock);
	rc = osp_precreate_end_seq_nolock(osp);
	spin_unlock(&osp->opd_pre_lock);
	return rc;
}

static inline int osp_objs_precreated_nolock(struct osp_device *osp)
{
	return osp_fid_diff(&osp->opd_pre_last_created_fid,
			    &osp->opd_pre_used_fid);
}

static inline int osp_objs_precreated(struct osp_device *osp)
{
	int diff;

	spin_lock(&osp->opd_pre_lock);
	diff = osp_objs_precreated_nolock(osp);
	spin_unlock(&osp->opd_pre_lock);
	return diff;
}

static inline int osp_is_fid_client(struct osp_device *osp)
{
	struct obd_import *imp = osp->opd_obd->u.cli.cl_import;

	return imp->imp_connect_data.ocd_connect_flags & OBD_CONNECT_FID;
}

struct object_update *
update_buffer_get_update(struct object_update_request *request,
			 unsigned int index);

int osp_extend_update_buffer(const struct lu_env *env,
			     struct osp_update_request *our);

struct osp_update_request_sub *
osp_current_object_update_request(struct osp_update_request *our);

int osp_object_update_request_create(struct osp_update_request *our,
				     size_t size);

#define OSP_UPDATE_RPC_PACK(env, out_something_pack, our, ...)		\
({									\
	struct object_update *object_update;				\
	size_t max_update_length;					\
	struct osp_update_request_sub *ours;				\
	int ret;							\
									\
	while (1) {							\
		ours = osp_current_object_update_request(our);		\
		LASSERT(ours != NULL);					\
		max_update_length = ours->ours_req_size -		\
			    object_update_request_size(ours->ours_req);	\
									\
		object_update = update_buffer_get_update(ours->ours_req,\
					 ours->ours_req->ourq_count);	\
		ret = out_something_pack(env, object_update,		\
					 &max_update_length,		\
					 __VA_ARGS__);			\
		if (ret == -E2BIG) {					\
			int rc1;					\
			/* Create new object update request */		\
			rc1 = osp_object_update_request_create(our,	\
				max_update_length  +			\
				offsetof(struct object_update_request,	\
					 ourq_updates[0]) + 1);		\
			if (rc1 != 0) {					\
				ret = rc1;				\
				break;					\
			}						\
			continue;					\
		} else {						\
			if (ret == 0) {					\
				ours->ours_req->ourq_count++;		\
				(our)->our_update_nr++;			\
				object_update->ou_batchid =		\
						     (our)->our_batchid;\
				object_update->ou_flags |=		\
						     (our)->our_flags;	\
			}						\
			break;						\
		}							\
	}								\
	ret;								\
})

typedef int (*osp_update_interpreter_t)(const struct lu_env *env,
					struct object_update_reply *rep,
					struct ptlrpc_request *req,
					struct osp_object *obj,
					void *data, int index, int rc);

/* osp_dev.c */
void osp_update_last_id(struct osp_device *d, u64 objid);

/* osp_trans.c */
int osp_insert_async_request(const struct lu_env *env, enum update_type op,
			     struct osp_object *obj, int count, __u16 *lens,
			     const void **bufs, void *data, __u32 repsize,
			     osp_update_interpreter_t interpreter);

int osp_unplug_async_request(const struct lu_env *env,
			     struct osp_device *osp,
			     struct osp_update_request *update);
int osp_trans_update_request_create(struct thandle *th);
struct thandle *osp_trans_create(const struct lu_env *env,
				 struct dt_device *d);
int osp_trans_start(const struct lu_env *env, struct dt_device *dt,
		    struct thandle *th);
int osp_insert_update_callback(const struct lu_env *env,
			       struct osp_update_request *update,
			       struct osp_object *obj, void *data,
			       osp_update_interpreter_t interpreter);

struct osp_update_request *osp_update_request_create(struct dt_device *dt);
void osp_update_request_destroy(const struct lu_env *env,
				struct osp_update_request *update);

int osp_send_update_thread(void *arg);
int osp_check_and_set_rpc_version(struct osp_thandle *oth,
				  struct osp_object *obj);

void osp_thandle_destroy(const struct lu_env *env, struct osp_thandle *oth);
static inline void osp_thandle_get(struct osp_thandle *oth)
{
	atomic_inc(&oth->ot_refcount);
}

static inline void osp_thandle_put(const struct lu_env *env,
				   struct osp_thandle *oth)
{
	if (atomic_dec_and_test(&oth->ot_refcount))
		osp_thandle_destroy(env, oth);
}

int osp_prep_update_req(const struct lu_env *env, struct obd_import *imp,
			struct osp_update_request *our,
			struct ptlrpc_request **reqp);
int osp_remote_sync(const struct lu_env *env, struct osp_device *osp,
		    struct osp_update_request *update,
		    struct ptlrpc_request **reqp);
struct object_update_reply *osp_update_reply_get(struct ptlrpc_request *req);

struct thandle *osp_get_storage_thandle(const struct lu_env *env,
					struct thandle *th,
					struct osp_device *osp);
void osp_trans_callback(const struct lu_env *env,
			struct osp_thandle *oth, int rc);
void osp_invalidate_request(struct osp_device *osp, bool evicted);
/* osp_object.c */
int osp_attr_get(const struct lu_env *env, struct dt_object *dt,
		 struct lu_attr *attr);
int osp_xattr_get(const struct lu_env *env, struct dt_object *dt,
		  struct lu_buf *buf, const char *name);
int osp_declare_xattr_set(const struct lu_env *env, struct dt_object *dt,
			  const struct lu_attr *attr,
			  const struct lu_buf *buf, const char *name,
			  int flag, struct thandle *th);
int osp_xattr_set(const struct lu_env *env, struct dt_object *dt,
		  const struct lu_buf *buf, const char *name, int fl,
		  struct thandle *th);
int osp_declare_xattr_del(const struct lu_env *env, struct dt_object *dt,
			  const char *name, struct thandle *th);
int osp_xattr_del(const struct lu_env *env, struct dt_object *dt,
		  const char *name, struct thandle *th);
int osp_invalidate(const struct lu_env *env, struct dt_object *dt);
bool osp_check_stale(struct dt_object *dt);
void __osp_obj_invalidate_cache(struct osp_object *obj,
				struct list_head *xattrs);
void osp_obj_free_xattrs(struct list_head *xattrs);
void osp_obj_invalidate_cache(struct osp_object *obj);

int osp_trans_stop(const struct lu_env *env, struct dt_device *dt,
		   struct thandle *th);
int osp_trans_cb_add(struct thandle *th, struct dt_txn_commit_cb *dcb);

struct dt_it *osp_it_init(const struct lu_env *env, struct dt_object *dt,
			  __u32 attr);
void osp_it_fini(const struct lu_env *env, struct dt_it *di);
int osp_it_get(const struct lu_env *env, struct dt_it *di,
	       const struct dt_key *key);
void osp_it_put(const struct lu_env *env, struct dt_it *di);
__u64 osp_it_store(const struct lu_env *env, const struct dt_it *di);
int osp_it_next_page(const struct lu_env *env, struct dt_it *di);
/* osp_md_object.c */
int osp_md_declare_create(const struct lu_env *env, struct dt_object *dt,
			  struct lu_attr *attr, struct dt_allocation_hint *hint,
			  struct dt_object_format *dof, struct thandle *th);
int osp_md_create(const struct lu_env *env, struct dt_object *dt,
		  struct lu_attr *attr, struct dt_allocation_hint *hint,
		  struct dt_object_format *dof, struct thandle *th);
int osp_md_declare_attr_set(const struct lu_env *env, struct dt_object *dt,
			    const struct lu_attr *attr, struct thandle *th);
int osp_md_attr_set(const struct lu_env *env, struct dt_object *dt,
		    const struct lu_attr *attr, struct thandle *th);
extern const struct dt_index_operations osp_md_index_ops;

/* osp_precreate.c */
int osp_init_precreate(struct osp_device *d);
int osp_precreate_reserve(const struct lu_env *env,
			  struct osp_device *d, bool can_block);
__u64 osp_precreate_get_id(struct osp_device *d);
int osp_precreate_get_fid(const struct lu_env *env, struct osp_device *d,
			  struct lu_fid *fid);
void osp_precreate_fini(struct osp_device *d);
int osp_object_truncate(const struct lu_env *env, struct dt_object *dt, __u64);
void osp_pre_update_status(struct osp_device *d, int rc);
void osp_offline_count_refresh(struct osp_device *d);
void osp_statfs_need_now(struct osp_device *d);
int osp_statfs_refresh(struct osp_device *d);
int osp_reset_last_used(const struct lu_env *env, struct osp_device *osp);
int osp_write_last_oid_seq_files(struct lu_env *env, struct osp_device *osp,
				 struct lu_fid *fid, int sync);
int osp_init_statfs(struct osp_device *osp);
void osp_fini_statfs(struct osp_device *osp);
void osp_statfs_fini(struct osp_device *d);

/* lproc_osp.c */
void osp_tunables_init(struct osp_device *osp);
void osp_tunables_fini(struct osp_device *osp);

/*
 * debugfs file_operations for import stats common to OSP and LWP
 * (both linked into the osp module); defined in lproc_osp.c and reused
 * by lwp_dev.c.
 */
LDEBUGFS_SEQ_FOPS_TYPE_DECLARE(osp, connect_flags);
LDEBUGFS_SEQ_FOPS_TYPE_DECLARE(osp, server_uuid);
LDEBUGFS_SEQ_FOPS_TYPE_DECLARE(osp, timeouts);
LDEBUGFS_SEQ_FOPS_TYPE_DECLARE(osp, import);
LDEBUGFS_SEQ_FOPS_TYPE_DECLARE(osp, state);

/* osp_sync.c */
int osp_sync_declare_add(const struct lu_env *env, struct osp_object *o,
			 enum llog_op_type type, struct thandle *th);
int osp_sync_add(const struct lu_env *env, struct osp_object *o,
		 enum llog_op_type type, struct thandle *th,
		 const struct lu_attr *attr);
int osp_sync_init(const struct lu_env *env, struct osp_device *d);
int osp_sync_fini(struct osp_device *d);
void osp_sync_check_for_work(struct osp_device *osp);
void osp_sync_force(const struct lu_env *env, struct osp_device *d);
int osp_sync_add_commit_cb_1s(const struct lu_env *env, struct osp_device *d,
			      struct thandle *th);

/* lwp_dev.c */
extern const struct obd_ops lwp_obd_device_ops;
extern struct lu_device_type lwp_device_type;

static inline struct lu_device *osp2top(const struct osp_device *osp)
{
	return osp->opd_dt_dev.dd_lu_dev.ld_site->ls_top_dev;
}

static inline void osp_set_req_replay(const struct osp_device *osp,
				      struct ptlrpc_request *req)
{
	struct obd_device *obd = osp2top(osp)->ld_obd;

	/* The RPC must be recovery related for the cases:
	 *
	 * 1. sent during recovery, or
	 * 2. sent before the recovery thread target_recovery_thread() start,
	 *    such as triggered by lod_sub_recovery_thread(). */
	if (test_bit(OBDF_RECOVERING, obd->obd_flags) ||
	    (test_bit(OBDF_REPLAYABLE, obd->obd_flags) &&
	     test_bit(OBDF_NO_CONN, obd->obd_flags)))
		req->rq_allow_replay = 1;
}

#endif

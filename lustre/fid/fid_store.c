// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (c) 2007, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2011, 2017, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * Lustre Sequence Manager
 *
 * Author: Yury Umanets <umka@clusterfs.com>
 */

#define DEBUG_SUBSYSTEM S_FID

#include <dt_object.h>
#include <obd_support.h>
#include <lustre_fid.h>
#include <lustre_fld.h>
#include "fid_internal.h"

static struct lu_buf *seq_store_buf(struct seq_thread_info *info)
{
	struct lu_buf *buf;

	buf = &info->sti_buf;
	buf->lb_buf = &info->sti_space;
	buf->lb_len = sizeof(info->sti_space);
	return buf;
}

struct seq_update_callback {
	struct dt_txn_commit_cb suc_cb;
	struct lu_server_seq   *suc_seq;
};

static void seq_update_cb(struct lu_env *env, struct thandle *th,
			  struct dt_txn_commit_cb *cb, int err)
{
	struct seq_update_callback *ccb;

	ccb = container_of(cb, struct seq_update_callback, suc_cb);

	LASSERT(ccb->suc_seq != NULL);

	/*
	 * If the update did not commit, the hiwater set it covers is not
	 * durable.  Keep lss_need_sync so the next set switch is a sync
	 * update, and fails if the device can no longer commit (LU-21301).
	 */
	if (!err)
		ccb->suc_seq->lss_need_sync = 0;
	OBD_FREE_PTR(ccb);
}

static int seq_update_cb_add(struct thandle *th, struct lu_server_seq *seq)
{
	struct seq_update_callback *ccb;
	struct dt_txn_commit_cb *dcb;
	int rc;

	OBD_ALLOC_PTR(ccb);
	if (!ccb)
		return -ENOMEM;

	ccb->suc_seq = seq;
	seq->lss_need_sync = 1;

	dcb = &ccb->suc_cb;
	dcb->dcb_func  = seq_update_cb;
	INIT_LIST_HEAD(&dcb->dcb_linkage);
	strscpy(dcb->dcb_name, "seq_update_cb", sizeof(dcb->dcb_name));

	rc = dt_trans_cb_add(th, dcb);
	if (rc)
		OBD_FREE_PTR(ccb);
	return rc;
}

/**
 * seq_store_update() - write the sequence space of @seq to its store
 * @env: execution environment
 * @seq: server sequence manager, serialized by the caller
 * @out: if not NULL, the super-sequence to add to the FLDB
 * @sync: if non-zero, wait for the update to commit
 *
 * Callers must not hand out sequences that depend on this update unless
 * it returns 0.  A sync update returns 0 only once it is committed.
 *
 * Return:
 * * %0: the update is written (and committed, if @sync), or the device
 *   is read-only
 * * %negative: the update failed or did not commit
 */
int seq_store_update(const struct lu_env *env, struct lu_server_seq *seq,
		     struct lu_seq_range *out, int sync)
{
	struct dt_device *dt_dev = lu2dt_dev(seq->lss_obj->do_lu.lo_dev);
	struct seq_thread_info *info;
	struct thandle *th;
	loff_t pos = 0;
	int rc2;
	int rc;

	ENTRY;

	if (dt_dev->dd_rdonly)
		RETURN(0);

	/* simulate a failed store, e.g. an aborted journal (LU-21301) */
	if (CFS_FAIL_CHECK(OBD_FAIL_SEQ_STORE))
		RETURN(-EIO);

	info = lu_context_key_get(&env->le_ctx, &seq_thread_key);
	LASSERT(info != NULL);

	th = dt_trans_create(env, dt_dev);
	if (IS_ERR(th)) {
		rc = PTR_ERR(th);
		CERROR("%s: cannot create sequence update: rc = %d\n",
		       seq->lss_name, rc);
		RETURN(rc);
	}

	/* Store ranges in le format. */
	range_cpu_to_le(&info->sti_space, &seq->lss_space);

	rc = dt_declare_record_write(env, seq->lss_obj,
				     seq_store_buf(info), 0, th);
	if (rc) {
		CERROR("%s: cannot declare sequence update: rc = %d\n",
		       seq->lss_name, rc);
		GOTO(exit, rc);
	}

	if (out) {
		rc = fld_declare_server_create(env,
					       seq->lss_site->ss_server_fld,
					       out, th);
		if (rc) {
			CERROR("%s: cannot declare FLDB insert "DRANGE": rc = %d\n",
			       seq->lss_name, PRANGE(out), rc);
			GOTO(exit, rc);
		}
	}

	rc = dt_trans_start_local(env, dt_dev, th);
	if (rc) {
		CERROR("%s: cannot start sequence update: rc = %d\n",
		       seq->lss_name, rc);
		GOTO(exit, rc);
	}

	rc = dt_record_write(env, seq->lss_obj, seq_store_buf(info), &pos, th);
	if (rc) {
		CERROR("%s: cannot write sequence space: rc = %d\n",
		       seq->lss_name, rc);
		GOTO(exit, rc);
	} else if (out) {
		rc = fld_server_create(env, seq->lss_site->ss_server_fld, out,
				       th);
		if (rc) {
			CERROR("%s: cannot insert FLDB "DRANGE": rc = %d\n",
			       seq->lss_name, PRANGE(out), rc);
			GOTO(exit, rc);
		}
	}
	/*
	 * next sequence update will need sync until this update is committed
	 * in case of sync operation this is not needed obviously
	 */
	if (!sync)
		/* if callback can't be added then sync always */
		sync = !!seq_update_cb_add(th, seq);

	th->th_sync |= sync;
exit:
	/* for a sync update this also reports a failed commit */
	rc2 = dt_trans_stop(env, dt_dev, th);
	if (rc2 && !rc) {
		CERROR("%s: cannot %s sequence update: rc = %d\n",
		       seq->lss_name, sync ? "commit" : "stop", rc2);
		rc = rc2;
	}
	RETURN(rc);
}

/*
 * This function implies that caller takes care about locking or locking is not
 * needed (init time).
 */
int seq_store_read(struct lu_server_seq *seq,
		   const struct lu_env *env)
{
	struct seq_thread_info *info;
	loff_t pos = 0;
	int rc;

	ENTRY;

	info = lu_context_key_get(&env->le_ctx, &seq_thread_key);
	LASSERT(info != NULL);

	rc = dt_read(env, seq->lss_obj, seq_store_buf(info), &pos);

	if (rc == sizeof(info->sti_space)) {
		range_le_to_cpu(&seq->lss_space, &info->sti_space);
		CDEBUG(D_INFO, "%s: Space - "DRANGE"\n",
		       seq->lss_name, PRANGE(&seq->lss_space));
		rc = 0;
	} else if (rc == 0) {
		rc = -ENODATA;
	} else if (rc > 0) {
		CERROR("%s: Read only %d bytes of %d\n", seq->lss_name,
		       rc, (int)sizeof(info->sti_space));
		rc = -EIO;
	}

	RETURN(rc);
}

int seq_store_init(struct lu_server_seq *seq,
		   const struct lu_env *env,
		   struct dt_device *dt)
{
	struct dt_object *dt_obj;
	struct lu_fid fid;
	struct lu_attr attr;
	struct dt_object_format dof;
	const char *name;
	int rc;

	ENTRY;

	name = seq->lss_type == LUSTRE_SEQ_SERVER ?
		LUSTRE_SEQ_SRV_NAME : LUSTRE_SEQ_CTL_NAME;

	if (seq->lss_type == LUSTRE_SEQ_SERVER)
		lu_local_obj_fid(&fid, FID_SEQ_SRV_OID);
	else
		lu_local_obj_fid(&fid, FID_SEQ_CTL_OID);

	memset(&attr, 0, sizeof(attr));
	attr.la_valid = LA_MODE;
	attr.la_mode = S_IFREG | 0666;
	dof.dof_type = DFT_REGULAR;

	dt_obj = dt_find_or_create(env, dt, &fid, &dof, &attr);
	if (!IS_ERR(dt_obj)) {
		seq->lss_obj = dt_obj;
		seq->lss_dev = dt;
		rc = 0;
	} else {
		CERROR("%s: Can't find \"%s\" obj %d\n",
		       seq->lss_name, name, (int)PTR_ERR(dt_obj));
		rc = PTR_ERR(dt_obj);
	}

	RETURN(rc);
}

void seq_store_fini(struct lu_server_seq *seq, const struct lu_env *env)
{
	ENTRY;

	if (seq->lss_obj) {
		if (!IS_ERR(seq->lss_obj))
			dt_object_put(env, seq->lss_obj);
		seq->lss_obj = NULL;
	}

	EXIT;
}

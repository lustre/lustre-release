// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (c) 2003, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2011, 2015, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * remote api for llog - server side
 *
 * Author: Andreas Dilger <adilger@clusterfs.com>
 */

#define DEBUG_SUBSYSTEM S_LOG

#include <obd_class.h>
#include <lu_target.h>
#include <lustre_log.h>
#include <lustre_net.h>

static int llog_origin_close(const struct lu_env *env, struct llog_handle *lgh)
{
	if (lgh->lgh_hdr && lgh->lgh_hdr->llh_flags & LLOG_F_IS_CAT)
		return llog_cat_close(env, lgh);
	else
		return llog_close(env, lgh);
}

/**
 * llog_origin_check_body() - Check the llogd_body of an llog request
 * @req: llog request
 * @body: llogd_body of the request
 * @logid: log ID of the request, NULL if the request has none
 *
 * Return:
 * * %0		valid
 * * %-EPROTO	bad context index or log ID
 */
static int llog_origin_check_body(struct ptlrpc_request *req,
				  struct llogd_body *body,
				  struct llog_logid *logid)
{
	const char *obd_name = req->rq_export->exp_obd->obd_name;

	if (body->lgd_ctxt_idx >= LLOG_MAX_CTXTS) {
		CDEBUG_LIMIT(D_WARNING, "%s: bad ctxt ID: idx=%u\n",
			     obd_name, body->lgd_ctxt_idx);
		return -EPROTO;
	}

	if (logid && !llog_logid_is_valid(logid)) {
		struct lu_fid fid;

		logid_to_fid(logid, &fid);
		CDEBUG_LIMIT(D_WARNING, "%s: bad log ID: " DFID "\n",
			     obd_name, PFID(&fid));
		return -EPROTO;
	}

	return 0;
}

/* Only open is supported, no new llog can be created remotely */
int llog_origin_handle_open(struct ptlrpc_request *req)
{
	struct obd_export *exp = req->rq_export;
	struct obd_device *obd = exp->exp_obd;
	struct llog_handle *loghandle;
	struct llogd_body *body;
	struct llog_logid *logid = NULL;
	struct llog_ctxt *ctxt;
	char *name = NULL;
	int rc;

	ENTRY;

	body = req_capsule_client_get(&req->rq_pill, &RMF_LLOGD_BODY);
	if (!body)
		RETURN(err_serious(-EFAULT));

	rc = req_capsule_server_pack(&req->rq_pill);
	if (rc)
		RETURN(err_serious(-ENOMEM));

	if (ostid_id(&body->lgd_logid.lgl_oi) > 0)
		logid = &body->lgd_logid;

	if (req_capsule_field_present(&req->rq_pill, &RMF_NAME, RCL_CLIENT)) {
		name = req_capsule_client_get(&req->rq_pill, &RMF_NAME);
		if (!name)
			RETURN(-EFAULT);
		CDEBUG(D_INFO, "%s: opening log %s\n", obd->obd_name, name);
	}

	/* an open names the log by its ID or by its name */
	if (!logid && (!name || name[0] == '\0')) {
		CDEBUG_LIMIT(D_WARNING, "%s: no log ID or name\n",
			     obd->obd_name);
		RETURN(-EPROTO);
	}

	rc = llog_origin_check_body(req, body, logid);
	if (rc)
		RETURN(rc);

	ctxt = llog_get_context(obd, body->lgd_ctxt_idx);
	if (!ctxt) {
		CDEBUG_LIMIT(D_WARNING,
			     "%s: no ctxt. group=%p idx=%u name=%s\n",
			     obd->obd_name, &obd->obd_olg,
			     body->lgd_ctxt_idx, name);
		RETURN(-ENODEV);
	}

	rc = llog_open(req->rq_svc_thread->t_env, ctxt, &loghandle, logid,
		       name, LLOG_OPEN_EXISTS);
	if (rc)
		GOTO(out_ctxt, rc);

	body = req_capsule_server_get(&req->rq_pill, &RMF_LLOGD_BODY);
	body->lgd_logid = loghandle->lgh_id;

	llog_origin_close(req->rq_svc_thread->t_env, loghandle);
	EXIT;
out_ctxt:
	llog_ctxt_put(ctxt);
	return rc;
}

int llog_origin_handle_next_block(struct ptlrpc_request *req)
{
	struct llog_handle *loghandle;
	struct llogd_body *body;
	struct llogd_body *repbody;
	struct llog_ctxt *ctxt;
	__u32 flags;
	void *ptr;
	int rc;

	ENTRY;

	body = req_capsule_client_get(&req->rq_pill, &RMF_LLOGD_BODY);
	if (!body)
		RETURN(err_serious(-EFAULT));

	req_capsule_set_size(&req->rq_pill, &RMF_EADATA, RCL_SERVER,
			     LLOG_MIN_CHUNK_SIZE);
	rc = req_capsule_server_pack(&req->rq_pill);
	if (rc)
		RETURN(err_serious(-ENOMEM));

	rc = llog_origin_check_body(req, body, &body->lgd_logid);
	if (rc)
		RETURN(rc);

	ctxt = llog_get_context(req->rq_export->exp_obd, body->lgd_ctxt_idx);
	if (!ctxt)
		RETURN(-ENODEV);
	if (CFS_FAIL_PRECHECK(OBD_FAIL_MDS_LLOG_UMOUNT_RACE))
		cfs_fail_val = 1;

	rc = llog_open(req->rq_svc_thread->t_env, ctxt, &loghandle,
		       &body->lgd_logid, NULL, LLOG_OPEN_EXISTS);
	if (rc)
		GOTO(out_ctxt, rc);

	flags = body->lgd_llh_flags;
	rc = llog_init_handle(req->rq_svc_thread->t_env, loghandle, flags,
			      NULL);
	if (rc)
		GOTO(out_close, rc);

	repbody = req_capsule_server_get(&req->rq_pill, &RMF_LLOGD_BODY);
	*repbody = *body;

	ptr = req_capsule_server_get(&req->rq_pill, &RMF_EADATA);
	rc = llog_next_block(req->rq_svc_thread->t_env, loghandle,
			     &repbody->lgd_saved_index, repbody->lgd_index,
			     &repbody->lgd_cur_offset, ptr,
			     LLOG_MIN_CHUNK_SIZE);
	if (rc)
		GOTO(out_close, rc);
	EXIT;
out_close:
	llog_origin_close(req->rq_svc_thread->t_env, loghandle);
out_ctxt:
	llog_ctxt_put(ctxt);
	return rc;
}

int llog_origin_handle_prev_block(struct ptlrpc_request *req)
{
	struct llog_handle *loghandle;
	struct llogd_body *body;
	struct llogd_body *repbody;
	struct llog_ctxt *ctxt;
	__u32 flags;
	void *ptr;
	int rc;

	ENTRY;

	body = req_capsule_client_get(&req->rq_pill, &RMF_LLOGD_BODY);
	if (!body)
		RETURN(err_serious(-EFAULT));

	req_capsule_set_size(&req->rq_pill, &RMF_EADATA, RCL_SERVER,
			     LLOG_MIN_CHUNK_SIZE);
	rc = req_capsule_server_pack(&req->rq_pill);
	if (rc)
		RETURN(err_serious(-ENOMEM));

	rc = llog_origin_check_body(req, body, &body->lgd_logid);
	if (rc)
		RETURN(rc);

	ctxt = llog_get_context(req->rq_export->exp_obd, body->lgd_ctxt_idx);
	if (!ctxt)
		RETURN(-ENODEV);

	rc = llog_open(req->rq_svc_thread->t_env, ctxt, &loghandle,
		       &body->lgd_logid, NULL, LLOG_OPEN_EXISTS);
	if (rc)
		GOTO(out_ctxt, rc);

	flags = body->lgd_llh_flags;
	rc = llog_init_handle(req->rq_svc_thread->t_env, loghandle, flags,
			      NULL);
	if (rc)
		GOTO(out_close, rc);

	repbody = req_capsule_server_get(&req->rq_pill, &RMF_LLOGD_BODY);
	*repbody = *body;

	ptr = req_capsule_server_get(&req->rq_pill, &RMF_EADATA);
	rc = llog_prev_block(req->rq_svc_thread->t_env, loghandle,
			     body->lgd_index, ptr, LLOG_MIN_CHUNK_SIZE);
	if (rc)
		GOTO(out_close, rc);

	EXIT;
out_close:
	llog_origin_close(req->rq_svc_thread->t_env, loghandle);
out_ctxt:
	llog_ctxt_put(ctxt);
	return rc;
}

int llog_origin_handle_read_header(struct ptlrpc_request *req)
{
	struct llog_handle *loghandle;
	struct llogd_body *body;
	struct llog_log_hdr *hdr;
	struct llog_ctxt *ctxt;
	__u32 flags;
	int rc;

	ENTRY;

	body = req_capsule_client_get(&req->rq_pill, &RMF_LLOGD_BODY);
	if (!body)
		RETURN(err_serious(-EFAULT));

	rc = req_capsule_server_pack(&req->rq_pill);
	if (rc)
		RETURN(err_serious(-ENOMEM));

	rc = llog_origin_check_body(req, body, &body->lgd_logid);
	if (rc)
		RETURN(rc);

	ctxt = llog_get_context(req->rq_export->exp_obd, body->lgd_ctxt_idx);
	if (!ctxt)
		RETURN(-ENODEV);

	rc = llog_open(req->rq_svc_thread->t_env, ctxt, &loghandle,
		       &body->lgd_logid, NULL, LLOG_OPEN_EXISTS);
	if (rc)
		GOTO(out_ctxt, rc);

	/*
	 * llog_init_handle() reads the llog header
	 */
	flags = body->lgd_llh_flags;
	rc = llog_init_handle(req->rq_svc_thread->t_env, loghandle, flags,
			      NULL);
	if (rc)
		GOTO(out_close, rc);
	flags = loghandle->lgh_hdr->llh_flags;

	hdr = req_capsule_server_get(&req->rq_pill, &RMF_LLOG_LOG_HDR);
	*hdr = *loghandle->lgh_hdr;
	CDEBUG(D_OTHER,
	       "%s: read llog header " DFID " count %d lgh_last_idx %d llh_cat_idx %d\n",
	       ctxt->loc_obd->obd_name, PLOGID(&loghandle->lgh_id),
	       hdr->llh_count, LLOG_HDR_TAIL(hdr)->lrt_index, hdr->llh_cat_idx);
	EXIT;
out_close:
	llog_origin_close(req->rq_svc_thread->t_env, loghandle);
out_ctxt:
	llog_ctxt_put(ctxt);
	return rc;
}

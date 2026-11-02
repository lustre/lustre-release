// SPDX-License-Identifier: GPL-2.0

/* Copyright (c) 2003, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2012, 2017, Intel Corporation.
 */

/* This file is part of Lustre, http://www.lustre.org/
 *
 * Data movement routines
 */

#define DEBUG_SUBSYSTEM S_LNET

#include <linux/pagemap.h>
#include <linux/nsproxy.h>
#include <linux/mm.h>

#include <linux/libcfs/libcfs.h>
#include <linux/libcfs/libcfs_fail.h>
#include <linux/lnet/lib-lnet.h>
#include <linux/lnet/lnet_rdma.h>
#include <net/net_namespace.h>

static int local_nid_dist_zero = 1;
module_param(local_nid_dist_zero, int, 0444);
MODULE_PARM_DESC(local_nid_dist_zero, "Reserved");

struct lnet_send_data {
	struct lnet_ni *sd_best_ni;
	struct lnet_peer_ni *sd_best_lpni;
	struct lnet_peer_ni *sd_final_dst_lpni;
	struct lnet_peer *sd_peer;
	struct lnet_peer *sd_gw_peer;
	struct lnet_peer_ni *sd_gw_lpni;
	struct lnet_peer_net *sd_peer_net;
	struct lnet_msg *sd_msg;
	struct lnet_nid sd_dst_nid;
	struct lnet_nid sd_src_nid;
	struct lnet_nid sd_rtr_nid;
	int sd_cpt;
	int sd_md_cpt;
	__u32 sd_send_case;
};

static inline bool
lnet_msg_is_response(struct lnet_msg *msg)
{
	return msg->msg_type == LNET_MSG_ACK || msg->msg_type == LNET_MSG_REPLY;
}

static inline bool
lnet_response_tracking_enabled(__u32 msg_type, unsigned int md_options)
{
	if (md_options & LNET_MD_NO_TRACK_RESPONSE)
		/* Explicitly disabled in MD options */
		return false;

	if (md_options & LNET_MD_TRACK_RESPONSE)
		/* Explicity enabled in MD options */
		return true;

	if (lnet_response_tracking == 3)
		/* Enabled for all message types */
		return true;

	if (msg_type == LNET_MSG_PUT)
		return lnet_response_tracking == 2;

	if (msg_type == LNET_MSG_GET)
		return lnet_response_tracking == 1;

	return false;
}

static inline struct lnet_comm_count *
get_stats_counts(struct lnet_element_stats *stats,
		 enum lnet_stats_type stats_type)
{
	switch (stats_type) {
	case LNET_STATS_TYPE_SEND:
		return &stats->el_send_stats;
	case LNET_STATS_TYPE_RECV:
		return &stats->el_recv_stats;
	case LNET_STATS_TYPE_DROP:
		return &stats->el_drop_stats;
	default:
		CERROR("Unknown stats type\n");
	}

	return NULL;
}

void lnet_incr_stats(struct lnet_element_stats *stats,
		     enum lnet_msg_type msg_type,
		     enum lnet_stats_type stats_type)
{
	struct lnet_comm_count *counts = get_stats_counts(stats, stats_type);

	if (!counts)
		return;

	switch (msg_type) {
	case LNET_MSG_ACK:
		atomic_inc(&counts->co_ack_count);
		break;
	case LNET_MSG_PUT:
		atomic_inc(&counts->co_put_count);
		break;
	case LNET_MSG_GET:
		atomic_inc(&counts->co_get_count);
		break;
	case LNET_MSG_REPLY:
		atomic_inc(&counts->co_reply_count);
		break;
	case LNET_MSG_HELLO:
		atomic_inc(&counts->co_hello_count);
		break;
	default:
		CERROR("There is a BUG in the code. Unknown message type\n");
		break;
	}
}

__u32 lnet_sum_stats(struct lnet_element_stats *stats,
		     enum lnet_stats_type stats_type)
{
	struct lnet_comm_count *counts = get_stats_counts(stats, stats_type);

	if (!counts)
		return 0;

	return (atomic_read(&counts->co_ack_count) +
		atomic_read(&counts->co_put_count) +
		atomic_read(&counts->co_get_count) +
		atomic_read(&counts->co_reply_count) +
		atomic_read(&counts->co_hello_count));
}

static void lnet_comm_count_reset(struct lnet_comm_count *counts)
{
	atomic_set(&counts->co_get_count, 0);
	atomic_set(&counts->co_put_count, 0);
	atomic_set(&counts->co_reply_count, 0);
	atomic_set(&counts->co_ack_count, 0);
	atomic_set(&counts->co_hello_count, 0);
}

/**
 * lnet_reset_element_stats() - Zero the send, receive and drop counts.
 * @stats: Element statistics to clear.
 */
void lnet_reset_element_stats(struct lnet_element_stats *stats)
{
	lnet_comm_count_reset(&stats->el_send_stats);
	lnet_comm_count_reset(&stats->el_recv_stats);
	lnet_comm_count_reset(&stats->el_drop_stats);
}

/**
 * lnet_record_latency() - Accumulate one operation-latency sample.
 * @stats: Latency accumulator to update.
 * @ns: Measured latency in nanoseconds; ignored unless positive.
 *
 * The min and max updates are not serialized against concurrent callers. A
 * lost extreme under a race is acceptable for telemetry and saves a lock on
 * the completion path.
 *
 * Context: Any context; takes no locks.
 */
void lnet_record_latency(struct lnet_latency_stats *stats, s64 ns)
{
	s64 cur;

	if (ns <= 0)
		return;

	atomic64_add(ns, &stats->lls_sum_ns);
	if (atomic_inc_return(&stats->lls_samples) == 1) {
		atomic64_set(&stats->lls_min_ns, ns);
		atomic64_set(&stats->lls_max_ns, ns);
		return;
	}

	cur = atomic64_read(&stats->lls_min_ns);
	if (ns < cur)
		atomic64_set(&stats->lls_min_ns, ns);

	cur = atomic64_read(&stats->lls_max_ns);
	if (ns > cur)
		atomic64_set(&stats->lls_max_ns, ns);
}

/**
 * lnet_latency_stats_summary() - Reduce a latency accumulator to a snapshot.
 * @stats: Latency accumulator to read.
 * @out: Filled with the sample count and the min, max and mean in nanoseconds.
 *
 * With no samples recorded the extremes and mean read back as zero rather
 * than the unseeded accumulator contents.
 *
 * Context: Any context; takes no locks.
 */
void lnet_latency_stats_summary(struct lnet_latency_stats *stats,
				struct lnet_latency_summary *out)
{
	u32 samples = atomic_read(&stats->lls_samples);
	u64 sum_ns = atomic64_read(&stats->lls_sum_ns);

	out->lat_samples = samples;
	out->lat_min_ns = samples ? atomic64_read(&stats->lls_min_ns) : 0;
	out->lat_max_ns = samples ? atomic64_read(&stats->lls_max_ns) : 0;
	out->lat_avg_ns = samples ? sum_ns / samples : 0;
}

/**
 * lnet_latency_stats_reset() - Clear a latency accumulator.
 * @stats: Latency accumulator to zero.
 *
 * Returns the accumulator to its initial state, so the next sample seeds
 * the extremes afresh.
 */
void lnet_latency_stats_reset(struct lnet_latency_stats *stats)
{
	atomic_set(&stats->lls_samples, 0);
	atomic64_set(&stats->lls_sum_ns, 0);
	atomic64_set(&stats->lls_min_ns, 0);
	atomic64_set(&stats->lls_max_ns, 0);
}

static inline void assign_stats(struct lnet_ioctl_comm_count *msg_stats,
				struct lnet_comm_count *counts)
{
	msg_stats->ico_get_count = atomic_read(&counts->co_get_count);
	msg_stats->ico_put_count = atomic_read(&counts->co_put_count);
	msg_stats->ico_reply_count = atomic_read(&counts->co_reply_count);
	msg_stats->ico_ack_count = atomic_read(&counts->co_ack_count);
	msg_stats->ico_hello_count = atomic_read(&counts->co_hello_count);
}

void lnet_usr_translate_stats(struct lnet_ioctl_element_msg_stats *msg_stats,
			      struct lnet_element_stats *stats)
{
	struct lnet_comm_count *counts;

	LASSERT(msg_stats);
	LASSERT(stats);

	counts = get_stats_counts(stats, LNET_STATS_TYPE_SEND);
	if (!counts)
		return;
	assign_stats(&msg_stats->im_send_stats, counts);

	counts = get_stats_counts(stats, LNET_STATS_TYPE_RECV);
	if (!counts)
		return;
	assign_stats(&msg_stats->im_recv_stats, counts);

	counts = get_stats_counts(stats, LNET_STATS_TYPE_DROP);
	if (!counts)
		return;
	assign_stats(&msg_stats->im_drop_stats, counts);
}

int
lnet_fail_nid(struct lnet_nid *nid, unsigned int threshold)
{
	struct lnet_test_peer *tp;
	struct list_head *el;
	struct list_head *next;
	LIST_HEAD(cull);

	/* NB: use lnet_net_lock(0) to serialize operations on test peers */
	if (threshold != 0) {
		/* Adding a new entry */
		LIBCFS_ALLOC(tp, sizeof(*tp));
		if (tp == NULL)
			return -ENOMEM;

		tp->tp_nid = *nid;
		tp->tp_threshold = threshold;

		lnet_net_lock(0);
		list_add_tail(&tp->tp_list, &the_lnet.ln_test_peers);
		lnet_net_unlock(0);
		return 0;
	}

	lnet_net_lock(0);

	list_for_each_safe(el, next, &the_lnet.ln_test_peers) {
		tp = list_entry(el, struct lnet_test_peer, tp_list);

		if (tp->tp_threshold == 0 ||	/* needs culling anyway */
		    LNET_NID_IS_ANY(nid) ||	/* removing all entries */
		    nid_same(&tp->tp_nid, nid)) {	/* matched this one */
			list_move(&tp->tp_list, &cull);
		}
	}

	lnet_net_unlock(0);

	while ((tp = list_first_entry_or_null(&cull,
					      struct lnet_test_peer,
					      tp_list)) != NULL) {
		list_del(&tp->tp_list);
		LIBCFS_FREE(tp, sizeof(*tp));
	}
	return 0;
}

static int
fail_peer(struct lnet_nid *nid, int outgoing)
{
	struct lnet_test_peer *tp;
	struct list_head *el;
	struct list_head *next;
	LIST_HEAD(cull);
	int fail = 0;

	/* NB: use lnet_net_lock(0) to serialize operations on test peers */
	lnet_net_lock(0);

	list_for_each_safe(el, next, &the_lnet.ln_test_peers) {
		tp = list_entry(el, struct lnet_test_peer, tp_list);

		if (tp->tp_threshold == 0) {
			/* zombie entry */
			if (outgoing) {
				/* only cull zombies on outgoing tests,
				 * since we may be at interrupt priority on
				 * incoming messages. */
				list_move(&tp->tp_list, &cull);
			}
			continue;
		}

		if (LNET_NID_IS_ANY(&tp->tp_nid) ||	/* fail every peer */
		    nid_same(nid, &tp->tp_nid)) {	/* fail this peer */
			fail = 1;

			if (tp->tp_threshold != LNET_MD_THRESH_INF) {
				tp->tp_threshold--;
				if (outgoing &&
				    tp->tp_threshold == 0) {
					/* see above */
					list_move(&tp->tp_list, &cull);
				}
			}
			break;
		}
	}

	lnet_net_unlock(0);

	while ((tp = list_first_entry_or_null(&cull,
					      struct lnet_test_peer,
					      tp_list)) != NULL) {
		list_del(&tp->tp_list);
		LIBCFS_FREE(tp, sizeof(*tp));
	}

	return fail;
}

unsigned int
lnet_iov_nob(unsigned int niov, struct kvec *iov)
{
	unsigned int nob = 0;

	LASSERT(niov == 0 || iov != NULL);
	while (niov-- > 0)
		nob += (iov++)->iov_len;

	return (nob);
}
EXPORT_SYMBOL(lnet_iov_nob);

void
lnet_copy_kiov2iter(struct iov_iter *to,
		    unsigned int nsiov, const struct bio_vec *siov,
		    unsigned int soffset, unsigned int nob)
{
	if (!nob)
		return;

	LASSERT(!in_interrupt());

	LASSERT(nsiov > 0);
	while (soffset >= siov->bv_len) {
		soffset -= siov->bv_len;
		siov++;
		nsiov--;
		LASSERT(nsiov > 0);
	}

	do {
		size_t copy = siov->bv_len - soffset, n;

		LASSERT(nsiov > 0);

		if (copy > nob)
			copy = nob;
		n = copy_page_to_iter(siov->bv_page,
				      siov->bv_offset + soffset,
				      copy, to);
		if (n != copy)
			return;
		nob -= n;
		siov++;
		nsiov--;
		soffset = 0;
	} while (nob > 0);
}
EXPORT_SYMBOL(lnet_copy_kiov2iter);

unsigned int
lnet_kiov_nob(unsigned int niov, struct bio_vec *kiov)
{
	unsigned int nob = 0;

	LASSERT(niov == 0 || kiov != NULL);
	while (niov-- > 0)
		nob += (kiov++)->bv_len;

	return nob;
}
EXPORT_SYMBOL(lnet_kiov_nob);

int
lnet_extract_kiov(int dst_niov, struct bio_vec *dst,
		  int src_niov, const struct bio_vec *src,
		  unsigned int offset, unsigned int len)
{
	/* Initialise 'dst' to the subset of 'src' starting at 'offset',
	 * for exactly 'len' bytes, and return the number of entries.
	 * NB not destructive to 'src'
	 */
	unsigned int frag_len;
	unsigned int niov;

	if (!len)			/* no data => */
		return 0;		/* no frags */

	LASSERT(src_niov > 0);
	while (offset >= src->bv_len) {	/* skip initial frags */
		offset -= src->bv_len;
		src_niov--;
		src++;
		LASSERT(src_niov > 0);
	}

	niov = 1;
	for (;;) {
		LASSERT(src_niov > 0);
		LASSERT((int)niov <= dst_niov);

		frag_len = src->bv_len - offset;
		dst->bv_page = src->bv_page;
		dst->bv_offset = src->bv_offset + offset;

		if (len <= frag_len) {
			dst->bv_len = len;
			LASSERT(dst->bv_offset + dst->bv_len <= PAGE_SIZE);
			return niov;
		}

		dst->bv_len = frag_len;
		LASSERT(dst->bv_offset + dst->bv_len <= PAGE_SIZE);

		len -= frag_len;
		dst++;
		src++;
		niov++;
		src_niov--;
		offset = 0;
	}
}
EXPORT_SYMBOL(lnet_extract_kiov);

void
lnet_ni_recv(struct lnet_ni *ni, void *private, struct lnet_msg *msg,
	     int delayed, unsigned int offset, unsigned int mlen,
	     unsigned int rlen)
{
	unsigned int niov = 0;
	struct bio_vec *kiov = NULL;
	struct iov_iter to;
	int rc;

	LASSERT(!in_interrupt());
	LASSERT(!mlen || msg);

	if (msg) {
		LASSERT(msg->msg_receiving);
		LASSERT(!msg->msg_sending);
		LASSERT(rlen == msg->msg_len);
		LASSERT(mlen <= msg->msg_len);
		LASSERT(msg->msg_offset == offset);
		LASSERT(msg->msg_wanted == mlen);

		msg->msg_receiving = 0;

		if (mlen) {
			niov = msg->msg_niov;
			kiov = msg->msg_kiov;

			LASSERT(niov > 0);
			LASSERT(kiov);
		}
	}

	iov_iter_bvec(&to, READ, kiov, niov, mlen + offset);
	iov_iter_advance(&to, offset);

	rc = ni->ni_net->net_lnd->lnd_recv(ni, private, msg, delayed, &to,
					   rlen);
	if (rc < 0)
		lnet_finalize(msg, rc);
}

static void
lnet_setpayloadbuffer(struct lnet_msg *msg)
{
	struct lnet_libmd *md = msg->msg_md;

	LASSERT(msg->msg_len > 0);
	LASSERT(!msg->msg_routing);
	LASSERT(md != NULL);
	LASSERT(msg->msg_niov == 0);
	LASSERT(msg->msg_kiov == NULL);

	msg->msg_niov = md->md_niov;
	msg->msg_kiov = md->md_kiov;
}

void
lnet_prep_send(struct lnet_msg *msg, int type, struct lnet_processid *target,
	       unsigned int offset, unsigned int len)
{
	msg->msg_type = type;
	msg->msg_target = *target;
	msg->msg_len = len;
	msg->msg_offset = offset;

	if (len != 0)
		lnet_setpayloadbuffer(msg);

	memset(&msg->msg_hdr, 0, sizeof(msg->msg_hdr));
	msg->msg_hdr.type           = type;
	/* dest_nid will be overwritten by lnet_select_pathway() */
	msg->msg_hdr.dest_nid = target->nid;
	msg->msg_hdr.dest_pid = target->pid;
	/* src_nid will be set later */
	msg->msg_hdr.src_pid        = the_lnet.ln_pid;
	msg->msg_hdr.payload_length = len;
}

void
lnet_ni_send(struct lnet_ni *ni, struct lnet_msg *msg)
{
	void *priv = msg->msg_private;
	int rc;

	LASSERT(!in_interrupt());
	LASSERT(nid_is_lo0(&ni->ni_nid) || msg->msg_urgent ||
		(msg->msg_txcredit && msg->msg_peertxcredit));

	rc = (ni->ni_net->net_lnd->lnd_send)(ni, priv, msg);
	if (rc < 0) {
		msg->msg_no_resend = true;
		lnet_finalize(msg, rc);
	}
}

static int
lnet_ni_eager_recv(struct lnet_ni *ni, struct lnet_msg *msg)
{
	int	rc;

	LASSERT(!msg->msg_sending);
	LASSERT(msg->msg_receiving);
	LASSERT(!msg->msg_rx_ready_delay);
	LASSERT(ni->ni_net->net_lnd->lnd_eager_recv != NULL);

	msg->msg_rx_ready_delay = 1;
	rc = (ni->ni_net->net_lnd->lnd_eager_recv)(ni, msg->msg_private, msg,
						  &msg->msg_private);
	if (rc != 0) {
		CERROR("recv from %s / send to %s aborted: eager_recv failed %d\n",
		       libcfs_nidstr(&msg->msg_rxpeer->lpni_nid),
		       libcfs_idstr(&msg->msg_target), rc);
		LASSERT(rc < 0); /* required by my callers */
	}

	return rc;
}

/* Returns:
 *  -ETIMEDOUT if the message deadline has been exceeded
 *  -EHOSTUNREACH if the peer is down
 *  0 if this message should not be dropped
 */
static int
lnet_check_message_drop(struct lnet_ni *ni, struct lnet_peer_ni *lpni,
			struct lnet_msg *msg)
{
	/* Drop message if we've exceeded the message deadline. Routers always
	 * attempt delivery because they're ignorant of upper layer timeouts
	 * (e.g. Lustre/DVS RPC) that may be large enough to account for extra
	 * time on router.
	 */
	if (!msg->msg_routing && ktime_after(ktime_get(), msg->msg_deadline))
		return -ETIMEDOUT;

	if (msg->msg_target.pid & LNET_PID_USERFLAG)
		return 0;

	if (!lnet_peer_aliveness_enabled(lpni))
		return 0;

	/* always send non-routed messages */
	if (!msg->msg_routing)
		return 0;

	if (lnet_is_peer_ni_alive(lpni))
		return 0;

	return -EHOSTUNREACH;
}

/**
 * lnet_post_send_locked() - prepares and sends a message
 * @msg: The message to be sent.
 * @do_send: %True if lnet_ni_send() should be called in this function.
 *           lnet_send() is going to lnet_net_unlock immediately after this, so
 *           it sets do_send FALSE and I don't do the unlock/send/lock bit.
 *
 * Return:
 * * %LNET_CREDIT_OK If @msg sent or OK to send.
 * * %LNET_CREDIT_WAIT If @msg blocked for credit.
 * * %-EHOSTUNREACH If the next hop of the message appears dead.
 * * %-ECANCELED If the MD of the message has been unlinked.
 */
static int
lnet_post_send_locked(struct lnet_msg *msg, int do_send)
{
	struct lnet_peer_ni	*lp = msg->msg_txpeer;
	struct lnet_ni		*ni = msg->msg_txni;
	int			cpt = msg->msg_tx_cpt;
	struct lnet_tx_queue	*tq = ni->ni_tx_queues[cpt];
	int rc;

	/* non-lnet_send() callers have checked before */
	LASSERT(!do_send || msg->msg_tx_delayed);
	LASSERT(!msg->msg_receiving);
	LASSERT(msg->msg_tx_committed);

	/* can't get here if we're sending to the loopback interface */
	if (the_lnet.ln_loni)
		LASSERT(!nid_same(&lp->lpni_nid, &the_lnet.ln_loni->ni_nid));

	/* NB 'lp' is always the next hop */
	rc = lnet_check_message_drop(ni, lp, msg);
	if (rc) {
		the_lnet.ln_counters[cpt]->lct_common.lcc_drop_count++;
		the_lnet.ln_counters[cpt]->lct_common.lcc_drop_length +=
			msg->msg_len;
		lnet_net_unlock(cpt);
		if (msg->msg_txpeer)
			lnet_incr_stats(&msg->msg_txpeer->lpni_stats,
					msg->msg_type,
					LNET_STATS_TYPE_DROP);

		lnet_incr_stats(&msg->msg_txni->ni_stats,
				msg->msg_type,
				LNET_STATS_TYPE_DROP);

		if (rc == -EHOSTUNREACH) {
			CNETERR("Dropping message for %s: peer not alive\n",
				libcfs_idstr(&msg->msg_target));
			msg->msg_health_status = LNET_MSG_STATUS_REMOTE_DROPPED;
		} else {
			CNETERR("Dropping message for %s: exceeded message deadline\n",
				libcfs_idstr(&msg->msg_target));
			msg->msg_health_status =
				LNET_MSG_STATUS_NETWORK_TIMEOUT;
		}

		if (do_send)
			lnet_finalize(msg, rc);

		lnet_net_lock(cpt);
		return rc;
	}

	if (msg->msg_md != NULL &&
	    (msg->msg_md->md_flags & LNET_MD_FLAG_ABORTED) != 0) {
		lnet_net_unlock(cpt);

		CNETERR("Aborting message for %s: LNetM[DE]Unlink() already called on the MD/ME.\n",
			libcfs_idstr(&msg->msg_target));
		if (do_send) {
			msg->msg_no_resend = true;
			CDEBUG(D_NET, "msg %p to %s canceled and will not be resent\n",
			       msg, libcfs_idstr(&msg->msg_target));
			lnet_finalize(msg, -ECANCELED);
		}

		lnet_net_lock(cpt);
		return -ECANCELED;
	}

	if (!msg->msg_peertxcredit && !msg->msg_urgent) {
		spin_lock(&lp->lpni_lock);
		LASSERT((lp->lpni_txcredits < 0) ==
			!list_empty(&lp->lpni_txq));

		msg->msg_peertxcredit = 1;
		lp->lpni_txqnob += msg->msg_len + sizeof(struct lnet_hdr_nid4);
		lp->lpni_txcredits--;

		if (lp->lpni_txcredits < lp->lpni_mintxcredits)
			lp->lpni_mintxcredits = lp->lpni_txcredits;

		if (lp->lpni_txcredits < 0) {
			msg->msg_tx_delayed = 1;
			list_add_tail(&msg->msg_list, &lp->lpni_txq);
			spin_unlock(&lp->lpni_lock);
			return LNET_CREDIT_WAIT;
		}
		spin_unlock(&lp->lpni_lock);
	}

	if (!msg->msg_txcredit && !msg->msg_urgent) {
		LASSERT((tq->tq_credits < 0) ==
			!list_empty(&tq->tq_delayed));

		msg->msg_txcredit = 1;
		tq->tq_credits--;
		atomic_dec(&ni->ni_tx_credits);

		if (tq->tq_credits < tq->tq_credits_min)
			tq->tq_credits_min = tq->tq_credits;

		if (tq->tq_credits < 0) {
			msg->msg_tx_delayed = 1;
			list_add_tail(&msg->msg_list, &tq->tq_delayed);
			return LNET_CREDIT_WAIT;
		}
	}

	if (unlikely(!list_empty(&the_lnet.ln_delay_rules)) &&
	    lnet_delay_rule_match_locked(&msg->msg_hdr, msg)) {
		msg->msg_tx_delayed = 1;
		return LNET_CREDIT_WAIT;
	}

	/* unset the tx_delay flag as we're going to send it now */
	msg->msg_tx_delayed = 0;

	if (do_send) {
		lnet_net_unlock(cpt);
		lnet_ni_send(ni, msg);
		lnet_net_lock(cpt);
	}
	return LNET_CREDIT_OK;
}


static struct lnet_rtrbufpool *
lnet_msg2bufpool(struct lnet_msg *msg)
{
	struct lnet_rtrbufpool	*rbp;
	int			cpt;

	LASSERT(msg->msg_rx_committed);

	cpt = msg->msg_rx_cpt;
	rbp = &the_lnet.ln_rtrpools[cpt][0];

	LASSERT(msg->msg_len <= LNET_MTU);
	while (msg->msg_len > (unsigned int)rbp->rbp_npages * PAGE_SIZE) {
		rbp++;
		LASSERT(rbp < &the_lnet.ln_rtrpools[cpt][LNET_NRBPOOLS]);
	}

	return rbp;
}

static int
lnet_post_routed_recv_locked(struct lnet_msg *msg, int do_recv)
{
	/* lnet_parse is going to lnet_net_unlock immediately after this, so it
	 * sets do_recv FALSE and I don't do the unlock/send/lock bit.
	 * I return LNET_CREDIT_WAIT if msg blocked and LNET_CREDIT_OK if
	 * received or OK to receive */
	struct lnet_peer_ni *lpni = msg->msg_rxpeer;
	struct lnet_peer *lp;
	struct lnet_rtrbufpool *rbp;
	struct lnet_rtrbuf *rb;

	LASSERT(msg->msg_kiov == NULL);
	LASSERT(msg->msg_niov == 0);
	LASSERT(msg->msg_routing);
	LASSERT(msg->msg_receiving);
	LASSERT(!msg->msg_sending);
	LASSERT(lpni->lpni_peer_net);
	LASSERT(lpni->lpni_peer_net->lpn_peer);

	lp = lpni->lpni_peer_net->lpn_peer;

	/* non-lnet_parse callers only receive delayed messages */
	LASSERT(!do_recv || msg->msg_rx_delayed);

	rbp = lnet_msg2bufpool(msg);

	if (!do_recv) {
		spin_lock(&lpni->lpni_lock);
		if (lpni->lpni_rtrcredits <= 0 || rbp->rbp_credits <= 0) {
			struct lnet_ni *ni = msg->msg_rxni;

			if (ni->ni_net->net_lnd->lnd_eager_recv == NULL) {
				msg->msg_rx_ready_delay = 1;
			} else {
				int rc;

				spin_unlock(&lpni->lpni_lock);
				lnet_net_unlock(msg->msg_rx_cpt);
				rc = lnet_ni_eager_recv(ni, msg);
				lnet_net_lock(msg->msg_rx_cpt);
				if (rc)
					return rc;
				spin_lock(&lpni->lpni_lock);
			}
		}
	}

	if (!msg->msg_peerrtrcredit) {
		/* lpni_lock protects the credit manipulation */
		if (do_recv)
			spin_lock(&lpni->lpni_lock);

		msg->msg_peerrtrcredit = 1;
		lpni->lpni_rtrcredits--;
		if (lpni->lpni_rtrcredits < lpni->lpni_minrtrcredits)
			lpni->lpni_minrtrcredits = lpni->lpni_rtrcredits;

		if (lpni->lpni_rtrcredits < 0) {
			spin_unlock(&lpni->lpni_lock);

			/* must have checked eager_recv before here */
			LASSERT(msg->msg_rx_ready_delay);
			msg->msg_rx_delayed = 1;
			/* lp_lock protects the lp_rtrq */
			spin_lock(&lp->lp_lock);
			list_add_tail(&msg->msg_list, &lp->lp_rtrq);
			spin_unlock(&lp->lp_lock);
			return LNET_CREDIT_WAIT;
		}
		spin_unlock(&lpni->lpni_lock);
	} else if (!do_recv) {
		spin_unlock(&lpni->lpni_lock);
	}

	if (!msg->msg_rtrcredit) {
		msg->msg_rtrcredit = 1;
		rbp->rbp_credits--;
		if (rbp->rbp_credits < rbp->rbp_mincredits)
			rbp->rbp_mincredits = rbp->rbp_credits;

		if (rbp->rbp_credits < 0) {
			/* must have checked eager_recv before here */
			LASSERT(msg->msg_rx_ready_delay);
			msg->msg_rx_delayed = 1;
			list_add_tail(&msg->msg_list, &rbp->rbp_msgs);
			return LNET_CREDIT_WAIT;
		}
	}

	LASSERT(!list_empty(&rbp->rbp_bufs));
	rb = list_first_entry(&rbp->rbp_bufs, struct lnet_rtrbuf, rb_list);
	list_del(&rb->rb_list);

	msg->msg_niov = rbp->rbp_npages;
	msg->msg_kiov = &rb->rb_kiov[0];

	/* unset the msg-rx_delayed flag since we're receiving the message */
	msg->msg_rx_delayed = 0;

	if (do_recv) {
		int cpt = msg->msg_rx_cpt;

		lnet_net_unlock(cpt);
		lnet_ni_recv(msg->msg_rxni, msg->msg_private, msg, 1,
			     0, msg->msg_len, msg->msg_len);
		lnet_net_lock(cpt);
	}
	return LNET_CREDIT_OK;
}

void
lnet_return_tx_credits_locked(struct lnet_msg *msg)
{
	struct lnet_peer_ni *txpeer = msg->msg_txpeer;
	struct lnet_ni *txni = msg->msg_txni;
	struct lnet_msg *msg2;

	if (msg->msg_txcredit) {
		struct lnet_ni *ni = msg->msg_txni;
		struct lnet_tx_queue *tq = ni->ni_tx_queues[msg->msg_tx_cpt];

		/* give back NI txcredits */
		msg->msg_txcredit = 0;

		LASSERT((tq->tq_credits < 0) ==
			!list_empty(&tq->tq_delayed));

		tq->tq_credits++;
		atomic_inc(&ni->ni_tx_credits);
		if (tq->tq_credits <= 0) {
			msg2 = list_first_entry(&tq->tq_delayed,
						struct lnet_msg, msg_list);
			list_del(&msg2->msg_list);

			LASSERT(msg2->msg_txni == ni);
			LASSERT(msg2->msg_tx_delayed);
			LASSERT(msg2->msg_tx_cpt == msg->msg_tx_cpt);

			(void) lnet_post_send_locked(msg2, 1);
		}
	}

	if (msg->msg_peertxcredit) {
		/* give back peer txcredits */
		msg->msg_peertxcredit = 0;

		spin_lock(&txpeer->lpni_lock);
		LASSERT((txpeer->lpni_txcredits < 0) ==
			!list_empty(&txpeer->lpni_txq));

		txpeer->lpni_txqnob -= msg->msg_len +
					sizeof(struct lnet_hdr_nid4);
		LASSERT(txpeer->lpni_txqnob >= 0);

		txpeer->lpni_txcredits++;
		if (txpeer->lpni_txcredits <= 0) {
			int msg2_cpt;

			msg2 = list_first_entry(&txpeer->lpni_txq,
						struct lnet_msg, msg_list);
			list_del(&msg2->msg_list);
			spin_unlock(&txpeer->lpni_lock);

			LASSERT(msg2->msg_txpeer == txpeer);
			LASSERT(msg2->msg_tx_delayed);

			msg2_cpt = msg2->msg_tx_cpt;

			/*
			 * The msg_cpt can be different from the msg2_cpt
			 * so we need to make sure we lock the correct cpt
			 * for msg2.
			 * Once we call lnet_post_send_locked() it is no
			 * longer safe to access msg2, since it could've
			 * been freed by lnet_finalize(), but we still
			 * need to relock the correct cpt, so we cache the
			 * msg2_cpt for the purpose of the check that
			 * follows the call to lnet_pose_send_locked().
			 */
			if (msg2_cpt != msg->msg_tx_cpt) {
				lnet_net_unlock(msg->msg_tx_cpt);
				lnet_net_lock(msg2_cpt);
			}
			(void)lnet_post_send_locked(msg2, 1);
			if (msg2_cpt != msg->msg_tx_cpt) {
				lnet_net_unlock(msg2_cpt);
				lnet_net_lock(msg->msg_tx_cpt);
			}
		} else {
			spin_unlock(&txpeer->lpni_lock);
		}
	}

	if (txni != NULL) {
		msg->msg_txni = NULL;
		lnet_ni_decref_locked(txni, msg->msg_tx_cpt);
	}

	if (txpeer != NULL) {
		msg->msg_txpeer = NULL;
		lnet_peer_ni_decref_locked(txpeer);
	}
}

void
lnet_schedule_blocked_locked(struct lnet_rtrbufpool *rbp)
{
	struct lnet_msg	*msg;

	if (list_empty(&rbp->rbp_msgs))
		return;
	msg = list_first_entry(&rbp->rbp_msgs,
			       struct lnet_msg, msg_list);
	list_del(&msg->msg_list);

	(void)lnet_post_routed_recv_locked(msg, 1);
}

void
lnet_drop_routed_msgs_locked(struct list_head *list, int cpt)
{
	struct lnet_msg *msg;
	struct lnet_msg *tmp;

	lnet_net_unlock(cpt);

	list_for_each_entry_safe(msg, tmp, list, msg_list) {
		lnet_ni_recv(msg->msg_rxni, msg->msg_private, NULL,
			     0, 0, 0, msg->msg_hdr.payload_length);
		list_del_init(&msg->msg_list);
		msg->msg_no_resend = true;
		msg->msg_health_status = LNET_MSG_STATUS_REMOTE_ERROR;
		lnet_finalize(msg, -ECANCELED);
	}

	lnet_net_lock(cpt);
}

void
lnet_return_rx_credits_locked(struct lnet_msg *msg)
{
	struct lnet_peer_ni *rxpeerni = msg->msg_rxpeer;
	struct lnet_peer *lp;
	struct lnet_ni *rxni = msg->msg_rxni;
	struct lnet_msg	*msg2;

	if (msg->msg_rtrcredit) {
		/* give back global router credits */
		struct lnet_rtrbuf *rb;
		struct lnet_rtrbufpool *rbp;

		/* NB If a msg ever blocks for a buffer in rbp_msgs, it stays
		 * there until it gets one allocated, or aborts the wait
		 * itself */
		LASSERT(msg->msg_kiov != NULL);

		rb = list_entry(msg->msg_kiov, struct lnet_rtrbuf, rb_kiov[0]);
		rbp = rb->rb_pool;

		msg->msg_kiov = NULL;
		msg->msg_rtrcredit = 0;

		LASSERT(rbp == lnet_msg2bufpool(msg));

		LASSERT((rbp->rbp_credits > 0) ==
			!list_empty(&rbp->rbp_bufs));

		/* If routing is now turned off, we just drop this buffer and
		 * don't bother trying to return credits.  */
		if (lnet_routing_disabled()) {
			lnet_destroy_rtrbuf(rb, rbp->rbp_npages);
			goto routing_off;
		}

		/* It is possible that a user has lowered the desired number of
		 * buffers in this pool.  Make sure we never put back
		 * more buffers than the stated number. */
		if (unlikely(rbp->rbp_credits >= rbp->rbp_req_nbuffers)) {
			/* Discard this buffer so we don't have too
			 * many. */
			lnet_destroy_rtrbuf(rb, rbp->rbp_npages);
			rbp->rbp_nbuffers--;
		} else {
			list_add(&rb->rb_list, &rbp->rbp_bufs);
			rbp->rbp_credits++;
			if (rbp->rbp_credits <= 0)
				lnet_schedule_blocked_locked(rbp);
		}
	}

routing_off:
	if (msg->msg_peerrtrcredit) {
		LASSERT(rxpeerni);
		LASSERT(rxpeerni->lpni_peer_net);
		LASSERT(rxpeerni->lpni_peer_net->lpn_peer);

		spin_lock(&rxpeerni->lpni_lock);
		/* give back peer router credits */
		msg->msg_peerrtrcredit = 0;
		rxpeerni->lpni_rtrcredits++;
		spin_unlock(&rxpeerni->lpni_lock);

		lp = rxpeerni->lpni_peer_net->lpn_peer;
		spin_lock(&lp->lp_lock);

		/* drop all messages which are queued to be routed on that
		 * peer. */
		if (lnet_routing_disabled()) {
			LIST_HEAD(drop);

			list_splice_init(&lp->lp_rtrq, &drop);
			spin_unlock(&lp->lp_lock);
			lnet_drop_routed_msgs_locked(&drop, msg->msg_rx_cpt);
		} else if (!list_empty(&lp->lp_rtrq)) {
			int msg2_cpt;

			msg2 = list_first_entry(&lp->lp_rtrq,
						struct lnet_msg, msg_list);
			list_del(&msg2->msg_list);
			msg2_cpt = msg2->msg_rx_cpt;
			spin_unlock(&lp->lp_lock);
			/*
			 * messages on the lp_rtrq can be from any NID in
			 * the peer, which means they might have different
			 * cpts. We need to make sure we lock the right
			 * one.
			 */
			if (msg2_cpt != msg->msg_rx_cpt) {
				lnet_net_unlock(msg->msg_rx_cpt);
				lnet_net_lock(msg2_cpt);
			}
			(void) lnet_post_routed_recv_locked(msg2, 1);
			if (msg2_cpt != msg->msg_rx_cpt) {
				lnet_net_unlock(msg2_cpt);
				lnet_net_lock(msg->msg_rx_cpt);
			}
		} else {
			spin_unlock(&lp->lp_lock);
		}
	}
	if (rxni != NULL) {
		msg->msg_rxni = NULL;
		lnet_ni_decref_locked(rxni, msg->msg_rx_cpt);
	}
	if (rxpeerni != NULL) {
		msg->msg_rxpeer = NULL;
		lnet_peer_ni_decref_locked(rxpeerni);
	}
}

static struct lnet_peer_ni *
lnet_select_peer_ni(struct lnet_ni *best_ni, struct lnet_nid *dst_nid,
		    struct lnet_peer *peer,
		    struct lnet_peer_ni *best_lpni,
		    struct lnet_peer_net *peer_net)
{
	/*
	 * Look at the peer NIs for the destination peer that connect
	 * to the chosen net. If a peer_ni is preferred when using the
	 * best_ni to communicate, we use that one. If there is no
	 * preferred peer_ni, or there are multiple preferred peer_ni,
	 * the available transmit credits are used. If the transmit
	 * credits are equal, we round-robin over the peer_ni.
	 */
	struct lnet_peer_ni *lpni = NULL;
	int best_lpni_credits = (best_lpni) ? best_lpni->lpni_txcredits :
		INT_MIN;
	int best_lpni_healthv = (best_lpni) ?
		atomic_read(&best_lpni->lpni_healthv) : 0;
	bool best_lpni_is_preferred = false;
	bool lpni_is_preferred;
	int lpni_healthv;
	__u32 lpni_sel_prio;
	__u32 best_sel_prio = LNET_MAX_SELECTION_PRIORITY;

	while ((lpni = lnet_get_next_peer_ni_locked(peer, peer_net, lpni))) {
		/*
		 * if the best_ni we've chosen aleady has this lpni
		 * preferred, then let's use it
		 */
		if (best_ni) {
			lpni_is_preferred = lnet_peer_is_pref_nid_locked(
				lpni, &best_ni->ni_nid);
			CDEBUG(D_NET, "%s lpni_is_preferred = %d\n",
			       libcfs_nidstr(&best_ni->ni_nid),
			       lpni_is_preferred);
		} else {
			lpni_is_preferred = false;
		}

		lpni_healthv = atomic_read(&lpni->lpni_healthv);
		lpni_sel_prio = lpni->lpni_sel_priority;

		if (best_lpni)
			CDEBUG(D_NET, "n:[%s, %s] h:[%d, %d] p:[%d, %d] c:[%d, %d] s:[%llu, %llu]\n",
				libcfs_nidstr(&lpni->lpni_nid),
				libcfs_nidstr(&best_lpni->lpni_nid),
				lpni_healthv, best_lpni_healthv,
				lpni_sel_prio, best_sel_prio,
				lpni->lpni_txcredits, best_lpni_credits,
				lpni->lpni_seq, best_lpni->lpni_seq);
		else
			goto select_lpni;

		/* pick the healthiest peer ni */
		if (lpni_healthv < best_lpni_healthv)
			continue;
		else if (lpni_healthv > best_lpni_healthv)
			goto select_lpni;

		if (lpni_sel_prio > best_sel_prio)
			continue;
		else if (lpni_sel_prio < best_sel_prio)
			goto select_lpni;

		/* If this is a preferred peer - use it. Otherwise, ignore it */
		if (!best_lpni_is_preferred && lpni_is_preferred)
			goto select_lpni;
		else if (best_lpni_is_preferred && !lpni_is_preferred)
			continue;

		if (lpni->lpni_txcredits < best_lpni_credits)
			/* We already have a peer that has more credits
			 * available than this one. No need to consider
			 * this peer further.
			 */
			continue;
		else if (lpni->lpni_txcredits > best_lpni_credits)
			goto select_lpni;

		/* The best peer found so far and the current peer
		 * have the same number of available credits let's
		 * make sure to select between them using Round Robin
		 */
		if (best_lpni && (best_lpni->lpni_seq <= lpni->lpni_seq))
			continue;
select_lpni:
		best_lpni_is_preferred = lpni_is_preferred;
		best_lpni_healthv = lpni_healthv;
		best_sel_prio = lpni_sel_prio;
		best_lpni = lpni;
		best_lpni_credits = lpni->lpni_txcredits;
	}

	/* if we still can't find a peer ni then we can't reach it */
	if (!best_lpni) {
		u32 net_id = (peer_net) ? peer_net->lpn_net_id :
			     LNET_NID_NET(dst_nid);
		CDEBUG(D_NET, "no peer_ni found on peer net %s\n",
				libcfs_net2str(net_id));
		return NULL;
	}

	CDEBUG(D_NET, "sd_best_lpni = %s\n",
	       libcfs_nidstr(&best_lpni->lpni_nid));

	return best_lpni;
}

/*
 * Prerequisite: the best_ni should already be set in the sd
 * Find the best lpni.
 * If the net id is provided then restrict lpni selection on
 * that particular net.
 * Otherwise find any reachable lpni. When dealing with an MR
 * gateway and it has multiple lpnis which we can use
 * we want to select the best one from the list of reachable
 * ones.
 */
static inline struct lnet_peer_ni *
lnet_find_best_lpni(struct lnet_ni *lni, struct lnet_nid *dst_nid,
		    struct lnet_peer *peer, u32 net_id)
{
	struct lnet_peer_net *peer_net;

	/* find the best_lpni on any local network */
	if (net_id == LNET_NET_ANY) {
		struct lnet_peer_ni *best_lpni = NULL;
		struct lnet_peer_net *lpn;

		list_for_each_entry(lpn, &peer->lp_peer_nets, lpn_peer_nets) {
			/* no net specified find any reachable peer ni */
			if (!lnet_islocalnet_locked(lpn->lpn_net_id))
				continue;
			best_lpni = lnet_select_peer_ni(lni, dst_nid, peer,
							best_lpni, lpn);
		}

		return best_lpni;
	}
	/* restrict on the specified net */
	peer_net = lnet_peer_get_net_locked(peer, net_id);
	if (peer_net)
		return lnet_select_peer_ni(lni, dst_nid, peer, NULL, peer_net);

	return NULL;
}

/* Compare router peer NIs health, outstanding traffic, and available credits.
 * Neither argument may be NULL.
 * \retval 1	If \lpni1 is the better peer NI
 * \retval -1	If \lpni2 is the better peer NI
 * \retval 0	If \lpni1 and lpni2 are equally good peer NIs
 */
static int
lnet_compare_gw_lpnis(struct lnet_peer_ni *lpni1, struct lnet_peer_ni *lpni2)
{
	int lpni1_healthv;
	int lpni2_healthv;

	lpni1_healthv = atomic_read(&lpni1->lpni_healthv);
	lpni2_healthv = atomic_read(&lpni2->lpni_healthv);

	CDEBUG(D_NET, "n:[%s, %s] h:[%d, %d] q:[%ld, %ld] c:[%d, %d]\n",
	       libcfs_nidstr(&lpni1->lpni_nid),
	       libcfs_nidstr(&lpni2->lpni_nid),
	       lpni1_healthv, lpni2_healthv,
	       lpni1->lpni_txqnob, lpni2->lpni_txqnob,
	       lpni1->lpni_txcredits, lpni2->lpni_txcredits);

	if (lpni1_healthv > lpni2_healthv)
		return 1;

	if (lpni1_healthv < lpni2_healthv)
		return -1;

	if (lpni1->lpni_txqnob < lpni2->lpni_txqnob)
		return 1;

	if (lpni1->lpni_txqnob > lpni2->lpni_txqnob)
		return -1;

	if (lpni1->lpni_txcredits > lpni2->lpni_txcredits)
		return 1;

	if (lpni1->lpni_txcredits < lpni2->lpni_txcredits)
		return -1;

	return 0;
}

/* Compare route UDSP, priorities, and hop counts.
 * Only \r2, the incumbent best, may be NULL.
 * \retval 1	If \r1 is the better route
 * \retval -1	If \r2 is the better route
 * \retval 0	If \r1 and \r2 are equally good routes
 */
static int
lnet_compare_routes(struct lnet_route *r1, struct lnet_route *r2,
		    bool r1_preferred, bool r2_preferred)
{
	int r1_hops;
	int r2_hops;

	if (!r2)
		return 1;

	CDEBUG(D_NET, "n:[%s, %s] u:[%s, %s] p:[%u, %u] h:[%u, %u]\n",
	       libcfs_nidstr(&r1->lr_gateway->lp_primary_nid),
	       libcfs_nidstr(&r2->lr_gateway->lp_primary_nid),
	       r1_preferred ? "Y" : "N", r2_preferred ? "Y" : "N",
	       r1->lr_priority, r2->lr_priority,
	       r1->lr_hops, r2->lr_hops);

	if (r1_preferred && !r2_preferred)
		return 1;

	if (!r1_preferred && r2_preferred)
		return -1;

	if (r1->lr_priority < r2->lr_priority)
		return 1;

	if (r1->lr_priority > r2->lr_priority)
		return -1;

	r1_hops = (r1->lr_hops == LNET_UNDEFINED_HOPS) ? 1 : r1->lr_hops;
	r2_hops = (r2->lr_hops == LNET_UNDEFINED_HOPS) ? 1 : r2->lr_hops;

	if (r1_hops < r2_hops)
		return 1;

	if (r1_hops > r2_hops)
		return -1;

	return 0;
}

static struct lnet_route *
lnet_find_route_locked(struct lnet_remotenet *rnet, __u32 src_net,
		       struct lnet_peer_ni *remote_lpni,
		       struct lnet_route **prev_route,
		       struct lnet_peer_ni **gwni)
{
	struct lnet_peer_ni *lpni, *best_gw_ni = NULL;
	struct lnet_route *best_route = NULL;
	struct lnet_route *last_route = NULL;
	struct lnet_route *route;
	int rc;
	bool best_rte_is_preferred = false;
	bool rte_is_preferred = false;
	struct lnet_nid *gw_pnid;

	CDEBUG(D_NET, "Looking up a route to %s, from %s\n",
	       libcfs_net2str(rnet->lrn_net), libcfs_net2str(src_net));

	best_route = last_route = NULL;
	list_for_each_entry(route, &rnet->lrn_routes, lr_list) {
		if (!lnet_is_route_alive(route))
			continue;

		gw_pnid = &route->lr_gateway->lp_primary_nid;

		/* Track which route has the highest sequence number. i.e. the
		 * last route that was used. This information is used by our
		 * caller to increment the sequence number of the route we'll
		 * select.
		 * no protection on below fields, but it's harmless
		 */
		if (last_route && (last_route->lr_seq < route->lr_seq))
			last_route = route;

		/* Check whether this router is on the destination peer NI's
		 * preferred list
		 */
		rte_is_preferred = lnet_peer_is_pref_rtr_locked(remote_lpni,
								gw_pnid);

		rc = lnet_compare_routes(route, best_route, rte_is_preferred,
					 best_rte_is_preferred);
		if (rc == -1)
			continue;

		lpni = lnet_find_best_lpni(NULL, NULL,
					   route->lr_gateway, src_net);
		if (!lpni) {
			CDEBUG(D_NET,
			       "Gateway %s does not have a peer NI on net %s\n",
			       libcfs_nidstr(gw_pnid),
			       libcfs_net2str(src_net));
			continue;
		}

		/* Only need to compare the peer NIs if lnet_compare_routes()
		 * returned zero.
		 */
		if (rc == 0) {
			rc = lnet_compare_gw_lpnis(lpni, best_gw_ni);
			if (rc == -1 ||
			    (rc == 0 && route->lr_seq > best_route->lr_seq))
				continue;
		}

		best_route = route;
		best_gw_ni = lpni;
		best_rte_is_preferred = rte_is_preferred;
		if (!last_route)
			last_route = route;
	}

	*prev_route = last_route;
	*gwni = best_gw_ni;

	if (best_gw_ni)
		CDEBUG(D_NET,
		       "Selected next-hop %s(%p) on src net %s\n",
		       libcfs_nidstr(&best_gw_ni->lpni_nid), best_gw_ni,
		       libcfs_net2str(src_net));

	return best_route;
}

static inline unsigned int
lnet_dev_prio_of_md(struct lnet_ni *ni, struct lnet_device_id *dev_id)
{
	if (!dev_id || dev_id->ldi_type == LNET_DEV_TYPE_NONE)
		return UINT_MAX;

	if (!ni || !ni->ni_net || !ni->ni_net->net_lnd ||
	    !ni->ni_net->net_lnd->lnd_get_dev_prio)
		return UINT_MAX;

	return ni->ni_net->net_lnd->lnd_get_dev_prio(ni, dev_id);
}

/*
 * GPU memory needs an LND with GDS support, and kernel P2PDMA memory
 * also needs a device that can map it. Any other NI would send garbage.
 */
static inline bool
lnet_ni_can_send_p2p(struct lnet_ni *ni, struct lnet_device_id *dev_id)
{
	if (!ni->ni_net || !ni->ni_net->net_lnd ||
	    !ni->ni_net->net_lnd->lnd_get_dev_prio)
		return false;

	return dev_id->ldi_type != LNET_DEV_TYPE_P2P || ni->ni_p2pdma;
}

static struct lnet_ni *
lnet_get_best_ni(struct lnet_net *local_net, struct lnet_ni *best_ni,
		 struct lnet_peer *peer, struct lnet_peer_net *peer_net,
		 struct lnet_msg *msg, int md_cpt)
{
	struct lnet_libmd *md = msg->msg_md;
	unsigned int offset = msg->msg_offset;
	unsigned int shortest_distance;
	struct lnet_ni *ni = NULL;
	int best_credits;
	int best_healthv;
	__u32 best_sel_prio;
	unsigned int best_dev_prio;
	int best_ni_fatal;
	struct lnet_device_id dev_id = { .ldi_type = LNET_DEV_TYPE_NONE };
	struct page *page = lnet_get_first_page(&md, offset);
	bool is_p2p = lnet_md_is_p2p(md);

	if (is_p2p) {
		lnet_get_device_id(page, &dev_id);
		/* the first page need not be P2P in a mixed bulk */
		if (md->md_p2pdev) {
			dev_id.ldi_type = LNET_DEV_TYPE_P2P;
			dev_id.ldi_p2pdev = md->md_p2pdev;
		}
	}

	/*
	 * If there is no peer_ni that we can send to on this network,
	 * then there is no point in looking for a new best_ni here.
	 */
	if (!lnet_get_next_peer_ni_locked(peer, peer_net, NULL))
		return best_ni;

	if (!best_ni) {
		best_sel_prio = LNET_MAX_SELECTION_PRIORITY;
		shortest_distance = UINT_MAX;
		best_dev_prio = UINT_MAX;
		best_credits = INT_MIN;
		best_healthv = 0;
		best_ni_fatal = true;
	} else {
		best_dev_prio = lnet_dev_prio_of_md(best_ni, &dev_id);
		shortest_distance = cfs_cpt_distance(lnet_cpt_table(), md_cpt,
						     best_ni->ni_dev_cpt);
		best_credits = atomic_read(&best_ni->ni_tx_credits);
		best_healthv = atomic_read(&best_ni->ni_healthv);
		best_sel_prio = best_ni->ni_sel_priority;
		best_ni_fatal = atomic_read(&best_ni->ni_fatal_error_on);
	}

	while ((ni = lnet_get_next_ni_locked(local_net, ni))) {
		unsigned int distance;
		int ni_credits;
		int ni_healthv;
		int ni_fatal;
		__u32 ni_sel_prio;
		unsigned int ni_dev_prio;

		if (is_p2p && !lnet_ni_can_send_p2p(ni, &dev_id))
			continue;

		ni_credits = atomic_read(&ni->ni_tx_credits);
		ni_healthv = atomic_read(&ni->ni_healthv);
		ni_fatal = atomic_read(&ni->ni_fatal_error_on);
		ni_sel_prio = ni->ni_sel_priority;

		/*
		 * calculate the distance from the CPT on which
		 * the message memory is allocated to the CPT of
		 * the NI's physical device
		 */
		distance = cfs_cpt_distance(lnet_cpt_table(),
					    md_cpt,
					    ni->ni_dev_cpt);

		ni_dev_prio = lnet_dev_prio_of_md(ni, &dev_id);

		/*
		 * All distances smaller than the NUMA range
		 * are treated equally.
		 */
		if (distance < lnet_numa_range)
			distance = lnet_numa_range;

		/*
		 * Select on health, selection policy, direct dma prio,
		 * shorter distance, available credits, then round-robin.
		 */
		if (best_ni)
			CDEBUG(D_NET, "compare ni %s [f:%s, c:%d, d:%d, s:%llu, p:%u, g:%u, h:%d] with best_ni %s [f:%s, c:%d, d:%d, s:%llu, p:%u, g:%u, h:%d]\n",
			       libcfs_nidstr(&ni->ni_nid),
			       ni_fatal ? "y" : "n", ni_credits, distance,
			       ni->ni_seq, ni_sel_prio, ni_dev_prio, ni_healthv,
			       (best_ni) ? libcfs_nidstr(&best_ni->ni_nid)
			       : "not selected",
			       best_ni_fatal ? "y" : "n", best_credits,
			       shortest_distance,
			       (best_ni) ? best_ni->ni_seq : 0,
			       best_sel_prio, best_dev_prio, best_healthv);
		else
			goto select_ni;

		if (ni_fatal && !best_ni_fatal)
			continue;
		else if (!ni_fatal && best_ni_fatal)
			goto select_ni;

		if (ni_healthv < best_healthv)
			continue;
		else if (ni_healthv > best_healthv)
			goto select_ni;

		if (ni_sel_prio > best_sel_prio)
			continue;
		else if (ni_sel_prio < best_sel_prio)
			goto select_ni;

		if (ni_dev_prio > best_dev_prio)
			continue;
		else if (ni_dev_prio < best_dev_prio)
			goto select_ni;

		if (distance > shortest_distance)
			continue;
		else if (distance < shortest_distance)
			goto select_ni;

		if (ni_credits < best_credits)
			continue;
		else if (ni_credits > best_credits)
			goto select_ni;

		if (best_ni && best_ni->ni_seq <= ni->ni_seq)
			continue;

select_ni:
		best_sel_prio = ni_sel_prio;
		best_dev_prio = ni_dev_prio;
		shortest_distance = distance;
		best_healthv = ni_healthv;
		best_ni = ni;
		best_credits = ni_credits;
		best_ni_fatal = ni_fatal;
	}

	CDEBUG(D_NET, "selected best_ni %s\n",
	       (best_ni) ? libcfs_nidstr(&best_ni->ni_nid) : "no selection");

	return best_ni;
}

static bool
lnet_reserved_msg(struct lnet_msg *msg)
{
	if (msg->msg_type == LNET_MSG_PUT) {
		if (msg->msg_hdr.msg.put.ptl_index == LNET_RESERVED_PORTAL)
			return true;
	} else if (msg->msg_type == LNET_MSG_GET) {
		if (msg->msg_hdr.msg.get.ptl_index == LNET_RESERVED_PORTAL)
			return true;
	}
	return false;
}

/* Can the specified message trigger peer discovery?
 *
 * Traffic to the LNET_RESERVED_PORTAL may not trigger peer discovery,
 * because such traffic is required to perform discovery. We therefore
 * exclude all GET and PUT on that portal. We also exclude all ACK and
 * REPLY traffic, but that is because the portal is not tracked in the
 * message structure for these message types. We could restrict this
 * further by also checking for LNET_PROTO_PING_MATCHBITS.
 */
static bool
lnet_msg_discovery(struct lnet_msg *msg)
{
	return !(lnet_reserved_msg(msg) || lnet_msg_is_response(msg));
}

/* Is the specified message an LNet ping?
 */
static bool
lnet_msg_is_ping(struct lnet_msg *msg)
{
	if (msg->msg_type == LNET_MSG_GET &&
	    msg->msg_hdr.msg.get.ptl_index == LNET_RESERVED_PORTAL)
		return true;

	return false;
}

#define SRC_SPEC	0x0001
#define SRC_ANY		0x0002
#define LOCAL_DST	0x0004
#define REMOTE_DST	0x0008
#define MR_DST		0x0010
#define NMR_DST		0x0020
#define SND_RESP	0x0040

/* The following to defines are used for return codes */
#define REPEAT_SEND	0x1000
#define PASS_THROUGH	0x2000

/* The different cases lnet_select pathway needs to handle */
#define SRC_SPEC_LOCAL_MR_DST	(SRC_SPEC | LOCAL_DST | MR_DST)
#define SRC_SPEC_ROUTER_MR_DST	(SRC_SPEC | REMOTE_DST | MR_DST)
#define SRC_SPEC_LOCAL_NMR_DST	(SRC_SPEC | LOCAL_DST | NMR_DST)
#define SRC_SPEC_ROUTER_NMR_DST	(SRC_SPEC | REMOTE_DST | NMR_DST)
#define SRC_ANY_LOCAL_MR_DST	(SRC_ANY | LOCAL_DST | MR_DST)
#define SRC_ANY_ROUTER_MR_DST	(SRC_ANY | REMOTE_DST | MR_DST)
#define SRC_ANY_LOCAL_NMR_DST	(SRC_ANY | LOCAL_DST | NMR_DST)
#define SRC_ANY_ROUTER_NMR_DST	(SRC_ANY | REMOTE_DST | NMR_DST)

static int
lnet_handle_lo_send(struct lnet_send_data *sd)
{
	struct lnet_msg *msg = sd->sd_msg;
	int cpt = sd->sd_cpt;

	if (the_lnet.ln_state != LNET_STATE_RUNNING)
		return -ESHUTDOWN;

	/* No send credit hassles with LOLND */
	lnet_ni_addref_locked(the_lnet.ln_loni, cpt);
	msg->msg_hdr.dest_nid = the_lnet.ln_loni->ni_nid;
	if (!msg->msg_routing)
		msg->msg_hdr.src_nid = the_lnet.ln_loni->ni_nid;
	msg->msg_target.nid = the_lnet.ln_loni->ni_nid;
	lnet_msg_commit(msg, cpt);
	msg->msg_txni = the_lnet.ln_loni;

	return LNET_CREDIT_OK;
}

static int
lnet_handle_send(struct lnet_send_data *sd)
{
	struct lnet_ni *best_ni = sd->sd_best_ni;
	struct lnet_peer_ni *best_lpni = sd->sd_best_lpni;
	struct lnet_peer_ni *final_dst_lpni = sd->sd_final_dst_lpni;
	struct lnet_msg *msg = sd->sd_msg;
	__u32 send_case = sd->sd_send_case;
	__u32 routing = send_case & REMOTE_DST;
	struct lnet_rsp_tracker *rspt;
	int cpt2, rc;

	/* Increment sequence number of the selected peer, peer net,
	 * local ni and local net so that we pick the next ones
	 * in Round Robin.
	 */
	best_lpni->lpni_peer_net->lpn_peer->lp_send_seq++;
	best_lpni->lpni_peer_net->lpn_seq =
		best_lpni->lpni_peer_net->lpn_peer->lp_send_seq;
	best_lpni->lpni_seq = best_lpni->lpni_peer_net->lpn_seq;
	the_lnet.ln_net_seq++;
	best_ni->ni_net->net_seq = the_lnet.ln_net_seq;
	best_ni->ni_seq = best_ni->ni_net->net_seq;

	CDEBUG(D_NET, "%s NI seq info: [%llu:%llu:%d:%u] %s LPNI seq info [%llu:%llu:%d:%u]\n",
	       libcfs_nidstr(&best_ni->ni_nid),
	       best_ni->ni_seq, best_ni->ni_net->net_seq,
	       atomic_read(&best_ni->ni_tx_credits),
	       best_ni->ni_sel_priority,
	       libcfs_nidstr(&best_lpni->lpni_nid),
	       best_lpni->lpni_seq, best_lpni->lpni_peer_net->lpn_seq,
	       best_lpni->lpni_txcredits,
	       best_lpni->lpni_sel_priority);

	/* grab a reference on the peer_ni so it sticks around even if
	 * we need to drop and relock the lnet_net_lock below.
	 */
	kref_get(&best_lpni->lpni_kref);

	/* Use lnet_cpt_of_nid() to determine the CPT used to commit the
	 * message. This ensures that we get a CPT that is correct for
	 * the NI when the NI has been restricted to a subset of all CPTs.
	 * If the selected CPT differs from the one currently locked, we
	 * must unlock and relock the lnet_net_lock(), and then check whether
	 * the configuration has changed. We don't have a hold on the best_ni
	 * yet, and it may have vanished.
	 */
	cpt2 = lnet_cpt_of_nid_locked(&best_lpni->lpni_nid, best_ni);
	if (sd->sd_cpt != cpt2) {
		__u32 seq = lnet_get_dlc_seq_locked();

		lnet_net_unlock(sd->sd_cpt);
		sd->sd_cpt = cpt2;
		lnet_net_lock(sd->sd_cpt);
		if (seq != lnet_get_dlc_seq_locked()) {
			lnet_peer_ni_decref_locked(best_lpni);
			return REPEAT_SEND;
		}
	}

	/*
	 * store the best_lpni in the message right away to avoid having
	 * to do the same operation under different conditions
	 */
	msg->msg_txpeer = best_lpni;
	msg->msg_txni = best_ni;

	/*
	 * grab a reference for the best_ni since now it's in use in this
	 * send. The reference will be dropped in lnet_finalize()
	 */
	lnet_ni_addref_locked(msg->msg_txni, sd->sd_cpt);

	/*
	 * Always set the target.nid to the best peer picked. Either the
	 * NID will be one of the peer NIDs selected, or the same NID as
	 * what was originally set in the target or it will be the NID of
	 * a router if this message should be routed
	 */
	msg->msg_target.nid = msg->msg_txpeer->lpni_nid;

	/*
	 * lnet_msg_commit assigns the correct cpt to the message, which
	 * is used to decrement the correct refcount on the ni when it's
	 * time to return the credits
	 */
	lnet_msg_commit(msg, sd->sd_cpt);

	/*
	 * If we are routing the message then we keep the src_nid that was
	 * set by the originator. If we are not routing then we are the
	 * originator and set it here.
	 */
	if (!msg->msg_routing)
		msg->msg_hdr.src_nid = msg->msg_txni->ni_nid;

	if (routing) {
		msg->msg_target_is_router = 1;
		msg->msg_target.pid = LNET_PID_LUSTRE;
		/*
		 * since we're routing we want to ensure that the
		 * msg_hdr.dest_nid is set to the final destination. When
		 * the router receives this message it knows how to route
		 * it.
		 *
		 * final_dst_lpni is set at the beginning of the
		 * lnet_select_pathway() function and is never changed.
		 * It's safe to use it here.
		 */
		final_dst_lpni->lpni_peer_net->lpn_peer->lp_send_seq++;
		final_dst_lpni->lpni_peer_net->lpn_seq =
			final_dst_lpni->lpni_peer_net->lpn_peer->lp_send_seq;
		final_dst_lpni->lpni_seq =
			final_dst_lpni->lpni_peer_net->lpn_seq;
		msg->msg_hdr.dest_nid = final_dst_lpni->lpni_nid;
	} else {
		/*
		 * if we're not routing set the dest_nid to the best peer
		 * ni NID that we picked earlier in the algorithm.
		 */
		msg->msg_hdr.dest_nid = msg->msg_txpeer->lpni_nid;
	}

	/*
	 * if we have response tracker block update it with the next hop
	 * nid
	 */
	if (msg->msg_md) {
		rspt = msg->msg_md->md_rspt_ptr;
		if (rspt) {
			spin_lock(&rspt->rspt_lock);
			rspt->rspt_next_hop_nid = msg->msg_txpeer->lpni_nid;
			spin_unlock(&rspt->rspt_lock);
			CDEBUG(D_NET, "rspt_next_hop_nid = %s\n",
			       libcfs_nidstr(&msg->msg_txpeer->lpni_nid));
		}
	}

	rc = lnet_post_send_locked(msg, 0);

	if (!rc)
		CDEBUG(D_NET, "TRACE: %s(%s:%s) -> %s(%s:%s) %s : %s try# %d\n",
		       libcfs_nidstr(&msg->msg_hdr.src_nid),
		       libcfs_nidstr(&msg->msg_txni->ni_nid),
		       libcfs_nidstr(&sd->sd_src_nid),
		       libcfs_nidstr(&msg->msg_hdr.dest_nid),
		       libcfs_nidstr(&sd->sd_dst_nid),
		       libcfs_nidstr(&msg->msg_txpeer->lpni_nid),
		       libcfs_nidstr(&sd->sd_rtr_nid),
		       lnet_msgtyp2str(msg->msg_type), msg->msg_retry_count);

	return rc;
}

static inline void
lnet_set_non_mr_pref_nid(struct lnet_peer_ni *lpni, struct lnet_ni *lni,
			 struct lnet_msg *msg)
{
	if (!lnet_peer_is_multi_rail(lpni->lpni_peer_net->lpn_peer) &&
	    !lnet_msg_is_response(msg) && lpni->lpni_pref_nnids == 0) {
		CDEBUG(D_NET, "Setting preferred local NID %s on NMR peer %s\n",
		       libcfs_nidstr(&lni->ni_nid),
		       libcfs_nidstr(&lpni->lpni_nid));
		lnet_peer_ni_set_non_mr_pref_nid(lpni, &lni->ni_nid);
	}
}

/*
 * Source Specified
 * Local Destination
 * non-mr peer
 *
 * use the source and destination NIDs as the pathway
 */
static int
lnet_handle_spec_local_nmr_dst(struct lnet_send_data *sd)
{
	/* the destination lpni is set before we get here. */

	/* find local NI */
	sd->sd_best_ni = lnet_nid_to_ni_locked(&sd->sd_src_nid, sd->sd_cpt);
	if (!sd->sd_best_ni) {
		CERROR("Can't send to %s: src %s is not a local nid\n",
		       libcfs_nidstr(&sd->sd_dst_nid),
		       libcfs_nidstr(&sd->sd_src_nid));
		return -EINVAL;
	}

	lnet_set_non_mr_pref_nid(sd->sd_best_lpni, sd->sd_best_ni, sd->sd_msg);

	return lnet_handle_send(sd);
}

/*
 * Source Specified
 * Local Destination
 * MR Peer
 *
 * Don't run the selection algorithm on the peer NIs. By specifying the
 * local NID, we're also saying that we should always use the destination NID
 * provided. This handles the case where we should be using the same
 * destination NID for the all the messages which belong to the same RPC
 * request.
 */
static int
lnet_handle_spec_local_mr_dst(struct lnet_send_data *sd)
{
	sd->sd_best_ni = lnet_nid_to_ni_locked(&sd->sd_src_nid, sd->sd_cpt);
	if (!sd->sd_best_ni) {
		CERROR("Can't send to %s: src %s is not a local nid\n",
		       libcfs_nidstr(&sd->sd_dst_nid),
		       libcfs_nidstr(&sd->sd_src_nid));
		return -EINVAL;
	}

	if (sd->sd_best_lpni &&
	    nid_same(&sd->sd_best_lpni->lpni_nid,
		      &the_lnet.ln_loni->ni_nid))
		return lnet_handle_lo_send(sd);
	else if (sd->sd_best_lpni)
		return lnet_handle_send(sd);

	CERROR("can't send to %s. no NI on %s\n",
	       libcfs_nidstr(&sd->sd_dst_nid),
	       libcfs_net2str(sd->sd_best_ni->ni_net->net_id));

	return -EHOSTUNREACH;
}

static struct lnet_ni *
lnet_find_best_ni_on_spec_net(struct lnet_ni *cur_best_ni,
			      struct lnet_peer *peer,
			      struct lnet_peer_net *peer_net,
			      struct lnet_msg *msg,
			      int cpt)
{
	struct lnet_net *local_net;
	struct lnet_ni *best_ni;

	local_net = lnet_get_net_locked(peer_net->lpn_net_id);
	if (!local_net)
		return NULL;

	/*
	 * Iterate through the NIs in this local Net and select
	 * the NI to send from. The selection is determined by
	 * these 3 criterion in the following priority:
	 *	1. NUMA
	 *	2. NI available credits
	 *	3. Round Robin
	 */
	best_ni = lnet_get_best_ni(local_net, cur_best_ni,
				   peer, peer_net, msg, cpt);

	return best_ni;
}

static int
lnet_initiate_peer_discovery(struct lnet_peer_ni *lpni, struct lnet_msg *msg,
			     int cpt)
{
	struct lnet_peer_ni *new_lpni;
	struct lnet_peer *peer;
	int rc;

	kref_get(&lpni->lpni_kref);

	peer = lpni->lpni_peer_net->lpn_peer;

	if (lnet_peer_gw_discovery(peer)) {
		lnet_peer_ni_decref_locked(lpni);
		return 0;
	}

	if (!lnet_msg_discovery(msg) || lnet_peer_is_uptodate(peer)) {
		lnet_peer_ni_decref_locked(lpni);
		return 0;
	}

	rc = lnet_discover_peer_locked(lpni, cpt, false);
	if (rc) {
		lnet_peer_ni_decref_locked(lpni);
		return rc;
	}

	new_lpni = lnet_peer_ni_find_locked(&lpni->lpni_nid);
	if (!new_lpni) {
		lnet_peer_ni_decref_locked(lpni);
		return -ENOENT;
	}

	peer = new_lpni->lpni_peer_net->lpn_peer;
	spin_lock(&peer->lp_lock);
	if (lpni == new_lpni && lnet_peer_is_uptodate_locked(peer)) {
		/* The peer NI did not change and the peer is up to date.
		 * Nothing more to do.
		 */
		spin_unlock(&peer->lp_lock);
		lnet_peer_ni_decref_locked(lpni);
		lnet_peer_ni_decref_locked(new_lpni);
		return 0;
	}
	spin_unlock(&peer->lp_lock);

	/* Either the peer NI changed during discovery, or the peer isn't up
	 * to date. In both cases we want to queue the message on the
	 * (possibly new) peer's pending queue and queue the peer for discovery
	 */
	msg->msg_sending = 0;
	msg->msg_txpeer = NULL;
	lnet_net_unlock(cpt);
	rc = lnet_peer_queue_message(peer, msg);
	lnet_net_lock(cpt);

	lnet_peer_ni_decref_locked(lpni);
	lnet_peer_ni_decref_locked(new_lpni);

	if (rc) {
		msg->msg_sending = 1;
		return rc;
	}

	CDEBUG(D_NET, "msg %p delayed. %s pending discovery\n",
	       msg, libcfs_nidstr(&peer->lp_primary_nid));

	return LNET_DC_WAIT;
}

static int
lnet_handle_find_routed_path(struct lnet_send_data *sd,
			     struct lnet_nid *dst_nid,
			     struct lnet_peer_ni **gw_lpni,
			     struct lnet_peer **gw_peer)
{
	int rc = 0;
	struct lnet_peer *gw;
	struct lnet_peer *lp;
	struct lnet_peer_net *lpn;
	struct lnet_peer_net *best_lpn = NULL;
	struct lnet_remotenet *rnet, *best_rnet = NULL;
	struct lnet_route *best_route = NULL;
	struct lnet_route *last_route = NULL;
	struct lnet_peer_ni *lpni = NULL;
	struct lnet_peer_ni *gwni = NULL;
	bool route_found = false;
	bool gwni_decref = false;
	struct lnet_nid *src_nid =
		!LNET_NID_IS_ANY(&sd->sd_src_nid) || !sd->sd_best_ni
		? &sd->sd_src_nid
		: &sd->sd_best_ni->ni_nid;
	int best_lpn_healthv = 0;
	__u32 best_lpn_sel_prio = LNET_MAX_SELECTION_PRIORITY;

	CDEBUG(D_NET, "%s route (%s) from local NI %s to destination %s\n",
	       LNET_NID_IS_ANY(&sd->sd_rtr_nid) ? "Lookup" : "Specified",
	       libcfs_nidstr(&sd->sd_rtr_nid), libcfs_nidstr(src_nid),
	       libcfs_nidstr(&sd->sd_dst_nid));

	/* If a router nid was specified then we are replying to a GET or
	 * sending an ACK. In this case we use the gateway associated with the
	 * specified router nid.
	 */
	if (!LNET_NID_IS_ANY(&sd->sd_rtr_nid)) {
		gwni = lnet_peer_ni_find_locked(&sd->sd_rtr_nid);
		if (gwni) {
			gw = gwni->lpni_peer_net->lpn_peer;
			if (gw->lp_rtr_refcount) {
				gwni_decref = true;
				route_found = true;
			} else {
				lnet_peer_ni_decref_locked(gwni);
				gwni = NULL;
				gw = NULL;
			}
		}
		if (!gwni)
			CWARN("No peer NI for gateway %s. Attempting to find an alternative route.\n",
			      libcfs_nidstr(&sd->sd_rtr_nid));
	}

	if (!route_found) {
		if (sd->sd_msg->msg_routing || !LNET_NID_IS_ANY(src_nid)) {
			/* If I'm routing this message then I need to find the
			 * next hop based on the destination NID
			 *
			 * We also find next hop based on the destination NID
			 * if the source NI was specified
			 */
			best_rnet = lnet_find_rnet_locked(LNET_NID_NET(&sd->sd_dst_nid));
			if (!best_rnet) {
				CERROR("Unable to send message from %s to %s - Route table may be misconfigured\n",
				       (src_nid && LNET_NID_IS_ANY(src_nid)) ?
						"any local NI" :
						libcfs_nidstr(src_nid),
				       libcfs_nidstr(&sd->sd_dst_nid));
				rc = -EHOSTUNREACH;
				goto out;
			}
			CDEBUG(D_NET, "best_rnet %s\n",
			       libcfs_net2str(best_rnet->lrn_net));
		} else {
			/* we've already looked up the initial lpni using
			 * dst_nid
			 */
			lpni = sd->sd_best_lpni;
			/* the peer tree must be in existence */
			LASSERT(lpni && lpni->lpni_peer_net &&
				lpni->lpni_peer_net->lpn_peer);
			lp = lpni->lpni_peer_net->lpn_peer;

			list_for_each_entry(lpn, &lp->lp_peer_nets, lpn_peer_nets) {
				/* is this remote network reachable?  */
				rnet = lnet_find_rnet_locked(lpn->lpn_net_id);
				if (!rnet)
					continue;

				if (!best_lpn)
					goto use_lpn;
				else
					CDEBUG(D_NET, "n[%s, %s] h[%d, %d], p[%u, %u], s[%llu, %llu]\n",
					       libcfs_net2str(lpn->lpn_net_id),
					       libcfs_net2str(best_lpn->lpn_net_id),
					       lpn->lpn_healthv,
					       best_lpn->lpn_healthv,
					       lpn->lpn_sel_priority,
					       best_lpn->lpn_sel_priority,
					       lpn->lpn_seq,
					       best_lpn->lpn_seq);

				/* select the preferred peer net */
				if (best_lpn_healthv > lpn->lpn_healthv)
					continue;
				else if (best_lpn_healthv < lpn->lpn_healthv)
					goto use_lpn;

				if (best_lpn_sel_prio < lpn->lpn_sel_priority)
					continue;
				else if (best_lpn_sel_prio > lpn->lpn_sel_priority)
					goto use_lpn;

				if (best_lpn->lpn_seq <= lpn->lpn_seq)
					continue;
use_lpn:
				best_lpn_healthv = lpn->lpn_healthv;
				best_lpn_sel_prio = lpn->lpn_sel_priority;
				best_lpn = lpn;
				best_rnet = rnet;
			}

			if (!best_lpn) {
				CERROR("peer %s has no available nets\n",
				       libcfs_nidstr(&sd->sd_dst_nid));
				rc =  -EHOSTUNREACH;
				goto out;
			}

			CDEBUG(D_NET, "selected best_lpn %s\n",
			       libcfs_net2str(best_lpn->lpn_net_id));

			sd->sd_best_lpni = lnet_find_best_lpni(sd->sd_best_ni,
							       &sd->sd_dst_nid,
							       lp,
							       best_lpn->lpn_net_id);
			if (!sd->sd_best_lpni) {
				CERROR("peer %s is unreachable\n",
				       libcfs_nidstr(&sd->sd_dst_nid));
				rc = -EHOSTUNREACH;
				goto out;
			}

			/* We're attempting to round robin over the remote peer
			 * NI's so update the final destination we selected
			 */
			sd->sd_final_dst_lpni = sd->sd_best_lpni;
		}

		/*
		 * find the best route. Restrict the selection on the net of the
		 * local NI if we've already picked the local NI to send from.
		 * Otherwise, let's pick any route we can find and then find
		 * a local NI we can reach the route's gateway on. Any route we
		 * select will be reachable by virtue of the restriction we have
		 * when adding a route.
		 */
		best_route = lnet_find_route_locked(best_rnet,
						    LNET_NID_NET(src_nid),
						    sd->sd_best_lpni,
						    &last_route, &gwni);

		if (!best_route) {
			CERROR("no route to %s from %s\n",
			       libcfs_nidstr(dst_nid),
			       libcfs_nidstr(src_nid));
			rc = -EHOSTUNREACH;
			goto out;
		}

		if (!gwni) {
			CERROR("Internal Error. Route expected to %s from %s\n",
			       libcfs_nidstr(dst_nid),
			       libcfs_nidstr(src_nid));
			rc = -EFAULT;
			goto out;
		}

		gw = best_route->lr_gateway;
		LASSERT(gw == gwni->lpni_peer_net->lpn_peer);
	}

	/*
	 * If the router checker is not active then discover the gateway here.
	 * This ensures we are able to take advantage of multi-rail routing, but
	 * if the router checker is active then we do not unecessarily delay
	 * messages while the gateway is being checked by the dedicated monitor
	 * thread.
	 *
	 * NB: We're only checking the alive_router_check_interval here, rather
	 * than calling lnet_router_checker_active(), because the other
	 * conditions that are checked by that function are either
	 * irrelevant (the_lnet.ln_routing) or must be true (list of routers
	 * is not empty)
	 */
	if (alive_router_check_interval <= 0) {
		rc = lnet_initiate_peer_discovery(gwni, sd->sd_msg, sd->sd_cpt);
		if (rc)
			goto out;
	}

	if (!sd->sd_best_ni) {
		lpn = gwni->lpni_peer_net;
		sd->sd_best_ni = lnet_find_best_ni_on_spec_net(NULL, gw, lpn,
							       sd->sd_msg,
							       sd->sd_md_cpt);
		if (!sd->sd_best_ni) {
			CERROR("Internal Error. Expected local ni on %s but non found: %s\n",
			       libcfs_net2str(lpn->lpn_net_id),
			       libcfs_nidstr(&sd->sd_src_nid));
			rc = -EFAULT;
			goto out;
		}
	}

	*gw_lpni = gwni;
	*gw_peer = gw;

	/*
	 * increment the sequence number since now we're sure we're
	 * going to use this route
	 */
	if (LNET_NID_IS_ANY(&sd->sd_rtr_nid)) {
		LASSERT(best_route && last_route);
		best_route->lr_seq = last_route->lr_seq + 1;
	}

out:
	if (gwni_decref && gwni)
		lnet_peer_ni_decref_locked(gwni);

	return rc;
}

/*
 * Handle two cases:
 *
 * Case 1:
 *  Source specified
 *  Remote destination
 *  Non-MR destination
 *
 * Case 2:
 *  Source specified
 *  Remote destination
 *  MR destination
 *
 * The handling of these two cases is similar. Even though the destination
 * can be MR or non-MR, we'll deal directly with the router.
 */
static int
lnet_handle_spec_router_dst(struct lnet_send_data *sd)
{
	int rc;
	struct lnet_peer_ni *gw_lpni = NULL;
	struct lnet_peer *gw_peer = NULL;

	/* find local NI */
	sd->sd_best_ni = lnet_nid_to_ni_locked(&sd->sd_src_nid, sd->sd_cpt);
	if (!sd->sd_best_ni) {
		CERROR("Can't send to %s: src %s is not a local nid\n",
		       libcfs_nidstr(&sd->sd_dst_nid),
		       libcfs_nidstr(&sd->sd_src_nid));
		return -EINVAL;
	}

	rc = lnet_handle_find_routed_path(sd, &sd->sd_dst_nid,
					  &gw_lpni, &gw_peer);
	if (rc)
		return rc;

	if (sd->sd_send_case & NMR_DST)
		/*
		 * since the final destination is non-MR let's set its preferred
		 * NID before we send
		 */
		lnet_set_non_mr_pref_nid(sd->sd_best_lpni, sd->sd_best_ni,
					 sd->sd_msg);

	/*
	 * We're going to send to the gw found so let's set its
	 * info
	 */
	sd->sd_peer = gw_peer;
	sd->sd_best_lpni = gw_lpni;

	return lnet_handle_send(sd);
}

static struct lnet_ni *
lnet_find_best_ni_on_local_net(struct lnet_peer *peer, int md_cpt,
			       struct lnet_msg *msg, bool discovery)
{
	struct lnet_peer_net *lpn = NULL;
	struct lnet_peer_net *best_lpn = NULL;
	struct lnet_net *net = NULL;
	struct lnet_net *best_net = NULL;
	struct lnet_ni *best_ni = NULL;
	int best_lpn_healthv = 0;
	int best_net_healthv = 0;
	int net_healthv;
	__u32 best_lpn_sel_prio = LNET_MAX_SELECTION_PRIORITY;
	__u32 lpn_sel_prio;
	__u32 best_net_sel_prio = LNET_MAX_SELECTION_PRIORITY;
	__u32 net_sel_prio;

	/* If lp_disc_net_id is set, this peer is a router undergoing
	 * discovery, and this message is an LNet ping, then this may be a
	 * discovery message and we need to select an NI on the peer net
	 * specified by lp_disc_net_id
	 */
	spin_lock(&peer->lp_lock);
	if (peer->lp_disc_net_id &&
	    (peer->lp_state & LNET_PEER_RTR_DISCOVERY) &&
	    lnet_msg_is_ping(msg)) {
		best_lpn = lnet_peer_get_net_locked(peer, peer->lp_disc_net_id);
		if (best_lpn && lnet_get_net_locked(best_lpn->lpn_net_id)) {
			spin_unlock(&peer->lp_lock);
			goto select_best_ni;
		}
	}
	spin_unlock(&peer->lp_lock);

	/*
	 * The peer can have multiple interfaces, some of them can be on
	 * the local network and others on a routed network. We should
	 * prefer the local network. However if the local network is not
	 * available then we need to try the routed network
	 */

	/* go through all the peer nets and find the best_ni */
	list_for_each_entry(lpn, &peer->lp_peer_nets, lpn_peer_nets) {
		/*
		 * The peer's list of nets can contain non-local nets. We
		 * want to only examine the local ones.
		 */
		net = lnet_get_net_locked(lpn->lpn_net_id);
		if (!net)
			continue;

		lpn_sel_prio = lpn->lpn_sel_priority;
		net_healthv = lnet_get_net_healthv_locked(net);
		net_sel_prio = net->net_sel_priority;

		if (!best_lpn || !best_net)
			goto select_lpn;
		else
			CDEBUG(D_NET,
			       "n[%s, %s] ph[%d, %d], pp[%u, %u], nh[%d, %d], np[%u, %u], ps[%llu, %llu], ns[%llu, %llu]\n",
			       libcfs_net2str(lpn->lpn_net_id),
			       libcfs_net2str(best_lpn->lpn_net_id),
			       lpn->lpn_healthv,
			       best_lpn_healthv,
			       lpn_sel_prio,
			       best_lpn_sel_prio,
			       net_healthv,
			       best_net_healthv,
			       net_sel_prio,
			       best_net_sel_prio,
			       lpn->lpn_seq,
			       best_lpn->lpn_seq,
			       net->net_seq,
			       best_net->net_seq);

		/* always select the lpn with the best health */
		if (best_lpn_healthv > lpn->lpn_healthv)
			continue;
		else if (best_lpn_healthv < lpn->lpn_healthv)
			goto select_lpn;

		/* select the preferred peer and local nets */
		if (best_lpn_sel_prio < lpn_sel_prio)
			continue;
		else if (best_lpn_sel_prio > lpn_sel_prio)
			goto select_lpn;

		if (best_net_healthv > net_healthv)
			continue;
		else if (best_net_healthv < net_healthv)
			goto select_lpn;

		if (best_net_sel_prio < net_sel_prio)
			continue;
		else if (best_net_sel_prio > net_sel_prio)
			goto select_lpn;

		if (best_lpn->lpn_seq < lpn->lpn_seq)
			continue;
		else if (best_lpn->lpn_seq > lpn->lpn_seq)
			goto select_lpn;

		/* round robin over the local networks */
		if (best_net->net_seq <= net->net_seq)
			continue;

select_lpn:
		best_net_healthv = net_healthv;
		best_net_sel_prio = net_sel_prio;
		best_lpn_healthv = lpn->lpn_healthv;
		best_lpn_sel_prio = lpn_sel_prio;
		best_lpn = lpn;
		best_net = net;
	}

	if (best_lpn) {
		/* Select the best NI on the same net as best_lpn chosen
		 * above
		 */
select_best_ni:
		CDEBUG(D_NET, "selected best_lpn %s\n",
		       libcfs_net2str(best_lpn->lpn_net_id));
		best_ni = lnet_find_best_ni_on_spec_net(NULL, peer, best_lpn,
							msg, md_cpt);
	}

	return best_ni;
}

static struct lnet_ni *
lnet_find_existing_preferred_best_ni(struct lnet_peer_ni *lpni, int cpt)
{
	struct lnet_ni *best_ni = NULL;
	struct lnet_peer_net *peer_net = lpni->lpni_peer_net;
	struct lnet_peer_ni *lpni_entry;

	/*
	 * We must use a consistent source address when sending to a
	 * non-MR peer. However, a non-MR peer can have multiple NIDs
	 * on multiple networks, and we may even need to talk to this
	 * peer on multiple networks -- certain types of
	 * load-balancing configuration do this.
	 *
	 * So we need to pick the NI the peer prefers for this
	 * particular network.
	 */
	LASSERT(peer_net);
	list_for_each_entry(lpni_entry, &peer_net->lpn_peer_nis,
			    lpni_peer_nis) {
		if (lpni_entry->lpni_pref_nnids == 0)
			continue;
		LASSERT(lpni_entry->lpni_pref_nnids == 1);
		best_ni = lnet_nid_to_ni_locked(&lpni_entry->lpni_pref.nid,
						cpt);
		break;
	}

	return best_ni;
}

/* Prerequisite: sd->sd_peer and sd->sd_best_lpni should be set */
static int
lnet_select_preferred_best_ni(struct lnet_send_data *sd)
{
	struct lnet_ni *best_ni = NULL;

	/*
	 * We must use a consistent source address when sending to a
	 * non-MR peer. However, a non-MR peer can have multiple NIDs
	 * on multiple networks, and we may even need to talk to this
	 * peer on multiple networks -- certain types of
	 * load-balancing configuration do this.
	 *
	 * So we need to pick the NI the peer prefers for this
	 * particular network.
	 *
	 * An exception is traffic on LNET_RESERVED_PORTAL. Internal LNet
	 * traffic doesn't care which source NI is used, and we don't actually
	 * want to restrict local recovery pings to a single source NI.
	 */
	if (!lnet_reserved_msg(sd->sd_msg))
		best_ni = lnet_find_existing_preferred_best_ni(sd->sd_best_lpni,
							       sd->sd_cpt);

	if (!best_ni)
		best_ni = lnet_find_best_ni_on_spec_net(NULL, sd->sd_peer,
						sd->sd_best_lpni->lpni_peer_net,
						sd->sd_msg,
						sd->sd_md_cpt);

	/* If there is no best_ni we don't have a route */
	if (!best_ni) {
		CERROR("no path to %s from net %s\n",
			libcfs_nidstr(&sd->sd_best_lpni->lpni_nid),
			libcfs_net2str(sd->sd_best_lpni->lpni_net->net_id));
		return -EHOSTUNREACH;
	}

	sd->sd_best_ni = best_ni;

	/* Set preferred NI if necessary. */
	lnet_set_non_mr_pref_nid(sd->sd_best_lpni, sd->sd_best_ni, sd->sd_msg);

	return 0;
}


/*
 * Source not specified
 * Local destination
 * Non-MR Peer
 *
 * always use the same source NID for NMR peers
 * If we've talked to that peer before then we already have a preferred
 * source NI associated with it. Otherwise, we select a preferred local NI
 * and store it in the peer
 */
static int
lnet_handle_any_local_nmr_dst(struct lnet_send_data *sd)
{
	int rc = 0;

	/* sd->sd_best_lpni is already set to the final destination */

	/*
	 * At this point we should've created the peer ni and peer. If we
	 * can't find it, then something went wrong. Instead of assert
	 * output a relevant message and fail the send
	 */
	if (!sd->sd_best_lpni) {
		CERROR("Internal fault. Unable to send msg %s to %s. NID not known\n",
		       lnet_msgtyp2str(sd->sd_msg->msg_type),
		       libcfs_nidstr(&sd->sd_dst_nid));
		return -EFAULT;
	}

	if (sd->sd_msg->msg_routing) {
		/* If I'm forwarding this message then I can choose any NI
		 * on the destination peer net
		 */
		sd->sd_best_ni = lnet_find_best_ni_on_spec_net(NULL,
							       sd->sd_peer,
							       sd->sd_best_lpni->lpni_peer_net,
							       sd->sd_msg,
							       sd->sd_md_cpt);
		if (!sd->sd_best_ni) {
			CERROR("Unable to forward message to %s. No local NI available\n",
			       libcfs_nidstr(&sd->sd_dst_nid));
			rc = -EHOSTUNREACH;
		}
	} else
		rc = lnet_select_preferred_best_ni(sd);

	if (!rc)
		rc = lnet_handle_send(sd);

	return rc;
}

static int
lnet_handle_any_mr_dsta(struct lnet_send_data *sd)
{
	/*
	 * NOTE we've already handled the remote peer case. So we only
	 * need to worry about the local case here.
	 *
	 * if we're sending a response, ACK or reply, we need to send it
	 * to the destination NID given to us. At this point we already
	 * have the peer_ni we're suppose to send to, so just find the
	 * best_ni on the peer net and use that. Since we're sending to an
	 * MR peer then we can just run the selection algorithm on our
	 * local NIs and pick the best one.
	 */
	if (sd->sd_send_case & SND_RESP) {
		sd->sd_best_ni =
		  lnet_find_best_ni_on_spec_net(NULL, sd->sd_peer,
						sd->sd_best_lpni->lpni_peer_net,
						sd->sd_msg,
						sd->sd_md_cpt);

		if (!sd->sd_best_ni) {
			/*
			 * We're not going to deal with not able to send
			 * a response to the provided final destination
			 */
			CERROR("Can't send response to %s. No local NI available\n",
				libcfs_nidstr(&sd->sd_dst_nid));
			return -EHOSTUNREACH;
		}

		return lnet_handle_send(sd);
	}

	/*
	 * If we get here that means we're sending a fresh request, PUT or
	 * GET, so we need to run our standard selection algorithm.
	 * First find the best local interface that's on any of the peer's
	 * networks.
	 */
	sd->sd_best_ni = lnet_find_best_ni_on_local_net(sd->sd_peer,
					sd->sd_md_cpt,
					sd->sd_msg,
					lnet_msg_discovery(sd->sd_msg));
	if (sd->sd_best_ni) {
		sd->sd_best_lpni =
		  lnet_find_best_lpni(sd->sd_best_ni, &sd->sd_dst_nid,
				      sd->sd_peer,
				      sd->sd_best_ni->ni_net->net_id);

		/*
		 * if we're successful in selecting a peer_ni on the local
		 * network, then send to it. Otherwise fall through and
		 * try and see if we can reach it over another routed
		 * network
		 */
		if (sd->sd_best_lpni &&
		    nid_same(&sd->sd_best_lpni->lpni_nid,
			     &the_lnet.ln_loni->ni_nid)) {
			/*
			 * in case we initially started with a routed
			 * destination, let's reset to local
			 */
			sd->sd_send_case &= ~REMOTE_DST;
			sd->sd_send_case |= LOCAL_DST;
			return lnet_handle_lo_send(sd);
		} else if (sd->sd_best_lpni) {
			/*
			 * in case we initially started with a routed
			 * destination, let's reset to local
			 */
			sd->sd_send_case &= ~REMOTE_DST;
			sd->sd_send_case |= LOCAL_DST;
			return lnet_handle_send(sd);
		}

		CERROR("Internal Error. Expected to have a best_lpni: %s -> %s\n",
		       libcfs_nidstr(&sd->sd_src_nid),
		       libcfs_nidstr(&sd->sd_dst_nid));

		return -EFAULT;
	}

	/*
	 * Peer doesn't have a local network. Let's see if there is
	 * a remote network we can reach it on.
	 */
	return PASS_THROUGH;
}

/*
 * Case 1:
 *	Source NID not specified
 *	Local destination
 *	MR peer
 *
 * Case 2:
 *	Source NID not speified
 *	Remote destination
 *	MR peer
 *
 * In both of these cases if we're sending a response, ACK or REPLY, then
 * we need to send to the destination NID provided.
 *
 * In the remote case let's deal with MR routers.
 *
 */

static int
lnet_handle_any_mr_dst(struct lnet_send_data *sd)
{
	int rc = 0;
	struct lnet_peer *gw_peer = NULL;
	struct lnet_peer_ni *gw_lpni = NULL;

	/*
	 * handle sending a response to a remote peer here so we don't
	 * have to worry about it if we hit lnet_handle_any_mr_dsta()
	 */
	if (sd->sd_send_case & REMOTE_DST &&
	    sd->sd_send_case & SND_RESP) {
		struct lnet_peer_ni *gw;
		struct lnet_peer *gw_peer;

		rc = lnet_handle_find_routed_path(
			sd, &sd->sd_dst_nid, &gw, &gw_peer);
		if (rc < 0) {
			CERROR("Can't send response to %s. No route available\n",
			       libcfs_nidstr(&sd->sd_dst_nid));
			return -EHOSTUNREACH;
		} else if (rc > 0) {
			return rc;
		}

		sd->sd_best_lpni = gw;
		sd->sd_peer = gw_peer;

		return lnet_handle_send(sd);
	}

	/*
	 * Even though the NID for the peer might not be on a local network,
	 * since the peer is MR there could be other interfaces on the
	 * local network. In that case we'd still like to prefer the local
	 * network over the routed network. If we're unable to do that
	 * then we select the best router among the different routed networks,
	 * and if the router is MR then we can deal with it as such.
	 */
	rc = lnet_handle_any_mr_dsta(sd);
	if (rc != PASS_THROUGH)
		return rc;

	/*
	 * Now that we must route to the destination, we must consider the
	 * MR case, where the destination has multiple interfaces, some of
	 * which we can route to and others we do not. For this reason we
	 * need to select the destination which we can route to and if
	 * there are multiple, we need to round robin.
	 */
	rc = lnet_handle_find_routed_path(sd, &sd->sd_dst_nid,
					  &gw_lpni, &gw_peer);
	if (rc)
		return rc;

	sd->sd_send_case &= ~LOCAL_DST;
	sd->sd_send_case |= REMOTE_DST;

	sd->sd_peer = gw_peer;
	sd->sd_best_lpni = gw_lpni;

	return lnet_handle_send(sd);
}

/*
 * Source not specified
 * Remote destination
 * Non-MR peer
 *
 * Must send to the specified peer NID using the same source NID that
 * we've used before. If it's the first time to talk to that peer then
 * find the source NI and assign it as preferred to that peer
 */
static int
lnet_handle_any_router_nmr_dst(struct lnet_send_data *sd)
{
	int rc;
	struct lnet_peer_ni *gw_lpni = NULL;
	struct lnet_peer *gw_peer = NULL;

	/*
	 * Let's see if we have a preferred NI to talk to this NMR peer
	 */
	sd->sd_best_ni = lnet_find_existing_preferred_best_ni(sd->sd_best_lpni,
							      sd->sd_cpt);

	/*
	 * find the router and that'll find the best NI if we didn't find
	 * it already.
	 */
	rc = lnet_handle_find_routed_path(sd, &sd->sd_dst_nid, &gw_lpni,
					  &gw_peer);
	if (rc)
		return rc;

	/*
	 * set the best_ni we've chosen as the preferred one for
	 * this peer
	 */
	lnet_set_non_mr_pref_nid(sd->sd_best_lpni, sd->sd_best_ni, sd->sd_msg);

	/* we'll be sending to the gw */
	sd->sd_best_lpni = gw_lpni;
	sd->sd_peer = gw_peer;

	return lnet_handle_send(sd);
}

static int
lnet_handle_send_case_locked(struct lnet_send_data *sd)
{
	/*
	 * turn off the SND_RESP bit.
	 * It will be checked in the case handling
	 */
	__u32 send_case = sd->sd_send_case &= ~SND_RESP;

	CDEBUG(D_NET, "Source %s%s to %s %s %s destination\n",
		(send_case & SRC_SPEC) ? "Specified: " : "ANY",
		(send_case & SRC_SPEC) ? libcfs_nidstr(&sd->sd_src_nid) : "",
		(send_case & MR_DST) ? "MR: " : "NMR: ",
		libcfs_nidstr(&sd->sd_dst_nid),
		(send_case & LOCAL_DST) ? "local" : "routed");

	switch (send_case) {
	/*
	 * For all cases where the source is specified, we should always
	 * use the destination NID, whether it's an MR destination or not,
	 * since we're continuing a series of related messages for the
	 * same RPC
	 */
	case SRC_SPEC_LOCAL_NMR_DST:
		return lnet_handle_spec_local_nmr_dst(sd);
	case SRC_SPEC_LOCAL_MR_DST:
		return lnet_handle_spec_local_mr_dst(sd);
	case SRC_SPEC_ROUTER_NMR_DST:
	case SRC_SPEC_ROUTER_MR_DST:
		return lnet_handle_spec_router_dst(sd);
	case SRC_ANY_LOCAL_NMR_DST:
		return lnet_handle_any_local_nmr_dst(sd);
	case SRC_ANY_LOCAL_MR_DST:
	case SRC_ANY_ROUTER_MR_DST:
		return lnet_handle_any_mr_dst(sd);
	case SRC_ANY_ROUTER_NMR_DST:
		return lnet_handle_any_router_nmr_dst(sd);
	default:
		CERROR("Unknown send case\n");
		return -1;
	}
}

/* Determine whether to allow MR forwarding for this message.
 * NB: MR forwarding is allowed if the message originator and the
 * destination are both MR capable, and the destination lpni that was
 * originally chosen by the originator is unhealthy or down.
 * The MR status of the destination lpni is checked later during path selection.
 */
static bool
lnet_mr_forwarding_allowed(struct lnet_peer_ni *dst_lpni,
			   struct lnet_nid *src_nid, int cpt)
{
	struct lnet_peer_ni *src_lpni;
	bool mr_forwarding_allowed;

	src_lpni = lnet_peerni_by_nid_locked(src_nid, NULL, cpt);
	if (IS_ERR(src_lpni))
		return false;

	if (!lnet_peer_is_multi_rail(src_lpni->lpni_peer_net->lpn_peer))
		mr_forwarding_allowed = false;
	else if (!lnet_is_peer_ni_alive(dst_lpni))
		mr_forwarding_allowed = true;
	else if (atomic_read(&dst_lpni->lpni_healthv) < LNET_MAX_HEALTH_VALUE)
		mr_forwarding_allowed = true;
	else
		mr_forwarding_allowed = false;

	/* Drop ref taken by lnet_peerni_by_nid_locked() */
	lnet_peer_ni_decref_locked(src_lpni);

	return mr_forwarding_allowed;
}

static int
lnet_select_pathway(struct lnet_nid *src_nid,
		    struct lnet_nid *dst_nid,
		    struct lnet_msg *msg,
		    struct lnet_nid *rtr_nid)
{
	struct lnet_peer_ni *lpni;
	struct lnet_peer *peer;
	struct lnet_send_data send_data;
	int cpt, rc;
	int md_cpt;
	__u32 send_case = 0;
	bool final_hop;
	bool mr_forwarding_allowed;

	memset(&send_data, 0, sizeof(send_data));

	/*
	 * get an initial CPT to use for locking. The idea here is not to
	 * serialize the calls to select_pathway, so that as many
	 * operations can run concurrently as possible. To do that we use
	 * the CPT where this call is being executed. Later on when we
	 * determine the CPT to use in lnet_message_commit, we switch the
	 * lock and check if there was any configuration change.  If none,
	 * then we proceed, if there is, then we restart the operation.
	 */
	cpt = lnet_net_lock_current();

	md_cpt = lnet_cpt_of_md(msg->msg_md, msg->msg_offset);
	if (md_cpt == CFS_CPT_ANY)
		md_cpt = cpt;

again:

	/*
	 * If we're being asked to send to the loopback interface, there
	 * is no need to go through any selection. We can just shortcut
	 * the entire process and send over lolnd
	 */
	send_data.sd_msg = msg;
	send_data.sd_cpt = cpt;
	if (nid_is_lo0(dst_nid)) {
		rc = lnet_handle_lo_send(&send_data);
		lnet_net_unlock(cpt);
		return rc;
	}

	/*
	 * find an existing peer_ni, or create one and mark it as having been
	 * created due to network traffic. This call will create the
	 * peer->peer_net->peer_ni tree.
	 */
	lpni = lnet_peerni_by_nid_locked(dst_nid, NULL, cpt);
	if (IS_ERR(lpni)) {
		lnet_net_unlock(cpt);
		return PTR_ERR(lpni);
	}

	/*
	 * Cache the original src_nid and rtr_nid. If we need to resend the
	 * message then we'll need to know whether the src_nid was originally
	 * specified for this message. If it was originally specified,
	 * then we need to keep using the same src_nid since it's
	 * continuing the same sequence of messages. Similarly, rtr_nid will
	 * affect our choice of next hop.
	 */
	if (src_nid)
		msg->msg_src_nid_param = *src_nid;
	else
		msg->msg_src_nid_param = LNET_ANY_NID;
	if (rtr_nid)
		msg->msg_rtr_nid_param = *rtr_nid;
	else
		msg->msg_rtr_nid_param = LNET_ANY_NID;

	/*
	 * If necessary, perform discovery on the peer that owns this peer_ni.
	 * Note, this can result in the ownership of this peer_ni changing
	 * to another peer object.
	 */
	rc = lnet_initiate_peer_discovery(lpni, msg, cpt);
	if (rc) {
		lnet_peer_ni_decref_locked(lpni);
		lnet_net_unlock(cpt);
		return rc;
	}

	peer = lpni->lpni_peer_net->lpn_peer;

	/*
	 * Identify the different send cases
	 */
	if (!src_nid || LNET_NID_IS_ANY(src_nid)) {
		send_case |= SRC_ANY;
		if (lnet_get_net_locked(LNET_NID_NET(dst_nid)))
			send_case |= LOCAL_DST;
		else
			send_case |= REMOTE_DST;
	} else {
		send_case |= SRC_SPEC;
		if (LNET_NID_NET(src_nid) == LNET_NID_NET(dst_nid))
			send_case |= LOCAL_DST;
		else
			send_case |= REMOTE_DST;
	}

	final_hop = false;
	if (msg->msg_routing && (send_case & LOCAL_DST))
		final_hop = true;

	mr_forwarding_allowed = false;
	if (final_hop) {
		if (lnet_mr_forwarding_allowed(lpni, &msg->msg_hdr.src_nid,
					       cpt))
			mr_forwarding_allowed = true;

		CDEBUG(D_NET, "msg %p MR forwarding %s\n", msg,
		       mr_forwarding_allowed ? "allowed" : "not allowed");
	}

	/*
	 * Deal with the peer as NMR in the following cases:
	 * 1. the peer is NMR
	 * 2. We're trying to recover a specific peer NI
	 * 3. I'm a router sending to the final destination and MR forwarding is
	 *    not allowed for this message (as determined above).
	 *    In this case the source of the message would've
	 *    already selected the final destination so my job
	 *    is to honor the selection.
	 */
	if (!lnet_peer_is_multi_rail(peer) || msg->msg_recovery ||
	    (final_hop && !mr_forwarding_allowed))
		send_case |= NMR_DST;
	else
		send_case |= MR_DST;

	if (lnet_msg_is_response(msg))
		send_case |= SND_RESP;

	/* assign parameters to the send_data */
	if (rtr_nid)
		send_data.sd_rtr_nid = *rtr_nid;
	else
		send_data.sd_rtr_nid = LNET_ANY_NID;
	if (src_nid)
		send_data.sd_src_nid = *src_nid;
	else
		send_data.sd_src_nid = LNET_ANY_NID;
	send_data.sd_dst_nid = *dst_nid;
	send_data.sd_best_lpni = lpni;
	/*
	 * keep a pointer to the final destination in case we're going to
	 * route, so we'll need to access it later
	 */
	send_data.sd_final_dst_lpni = lpni;
	send_data.sd_peer = peer;
	send_data.sd_md_cpt = md_cpt;
	send_data.sd_send_case = send_case;

	rc = lnet_handle_send_case_locked(&send_data);

	/*
	 * Update the local cpt since send_data.sd_cpt might've been
	 * updated as a result of calling lnet_handle_send_case_locked().
	 */
	cpt = send_data.sd_cpt;
	lnet_peer_ni_decref_locked(lpni);

	if (rc == REPEAT_SEND)
		goto again;

	lnet_net_unlock(cpt);

	return rc;
}

int
lnet_send(struct lnet_nid *src_nid, struct lnet_msg *msg,
	  struct lnet_nid *rtr_nid)
{
	struct lnet_nid	*dst_nid = &msg->msg_target.nid;
	int rc;

	/* NB: ni != NULL == interface pre-determined (ACK/REPLY) */
	LASSERT(msg->msg_txpeer == NULL);
	LASSERT(msg->msg_txni == NULL);
	LASSERT(!msg->msg_sending);
	LASSERT(!msg->msg_target_is_router);
	LASSERT(!msg->msg_receiving);

	msg->msg_sending = 1;

	LASSERT(!msg->msg_tx_committed);

	rc = lnet_select_pathway(src_nid, dst_nid, msg, rtr_nid);
	if (rc < 0) {
		if (msg->msg_health_status == LNET_MSG_STATUS_OK) {
			if (rc == -EHOSTUNREACH)
				msg->msg_health_status =
					LNET_MSG_STATUS_REMOTE_ERROR;
			else
				msg->msg_health_status =
					LNET_MSG_STATUS_LOCAL_ERROR;
		}
		return rc;
	}

	if (rc == LNET_CREDIT_OK)
		lnet_ni_send(msg->msg_txni, msg);

	/* rc == LNET_CREDIT_OK or LNET_CREDIT_WAIT or LNET_DC_WAIT */
	return 0;
}

enum lnet_mt_event_type {
	MT_TYPE_LOCAL_NI = 0,
	MT_TYPE_PEER_NI
};

struct lnet_mt_event_info {
	enum lnet_mt_event_type mt_type;
	struct lnet_nid mt_nid;
};

/* Remember the head's deadline for the next pass. Monitor thread only,
 * under the resource lock of @cpt.
 */
static void
lnet_rstq_deadline_save(int cpt)
{
	struct lnet_rsp_tracker *head;

	head = list_first_entry_or_null(the_lnet.ln_mt_rstq[cpt],
					struct lnet_rsp_tracker, rspt_on_list);
	*the_lnet.ln_mt_rstq_deadline[cpt] = head ? head->rspt_deadline : 0;
}

/* Called with res_lock held. Unlinks the response tracker and returns it;
 * the caller frees it after dropping the lock.
 */
struct lnet_rsp_tracker *
lnet_detach_rsp_tracker(struct lnet_libmd *md, int cpt)
{
	struct lnet_rsp_tracker *rspt;

	/*
	 * msg has a refcount on the MD so the MD is not going away.
	 * The rspt queue for the cpt is protected by the lnet_res_lock(cpt),
	 * held by the caller. cpt is the cpt of the MD cookie.
	 */
	if (!md->md_rspt_ptr)
		return NULL;

	rspt = md->md_rspt_ptr;

	/* debug code */
	LASSERT(rspt->rspt_cpt == cpt);

	md->md_rspt_ptr = NULL;

	/* Unlink now: left queued, it would make the monitor thread walk
	 * every completed request. An invalid handle means it sits on the
	 * zombie queue instead; both are unlinked the same way.
	 */
	list_del(&rspt->rspt_on_list);

	return rspt;
}

void
lnet_clean_zombie_rstqs(void)
{
	struct lnet_rsp_tracker *rspt, *tmp;
	int i;

	cfs_cpt_for_each(i, lnet_cpt_table()) {
		list_for_each_entry_safe(rspt, tmp,
					 the_lnet.ln_mt_zombie_rstqs[i],
					 rspt_on_list) {
			list_del(&rspt->rspt_on_list);
			lnet_rspt_free(rspt, i);
		}
	}

	cfs_percpt_free(the_lnet.ln_mt_zombie_rstqs);
}

/* Time out a response whose MD is still held by a message, and copy its
 * next hop to @nid. Called with lnet_res_lock() held.
 */
static void
lnet_rsp_timeout_busy_locked(struct lnet_libmd *md,
			     struct lnet_rsp_tracker *rspt,
			     struct lnet_nid *nid)
{
	/* as LNetMDUnlink() does for a busy MD */
	md->md_flags |= LNET_MD_FLAG_ABORTED;
	lnet_md_unlink(md);
	LNetInvalidateMDHandle(&rspt->rspt_mdh);
	list_del_init(&rspt->rspt_on_list);

	/* a sender may still be setting the next hop */
	spin_lock(&rspt->rspt_lock);
	*nid = rspt->rspt_next_hop_nid;
	spin_unlock(&rspt->rspt_lock);

	if (the_lnet.ln_mt_state != LNET_MT_STATE_SHUTDOWN)
		CDEBUG(D_NET, "Response timeout: md = %p: nid = %s\n",
		       md, libcfs_nidstr(nid));
}

/* Count a response timeout and lower the health of its next hop. Called
 * without the resource lock.
 */
static void
lnet_rsp_timeout_health(struct lnet_nid *nid, int cpt)
{
	struct lnet_peer_ni *lpni;

	if (the_lnet.ln_mt_state == LNET_MT_STATE_SHUTDOWN)
		return;

	lnet_net_lock(cpt);
	the_lnet.ln_counters[cpt]->lct_health.lch_response_timeout_count++;
	lnet_net_unlock(cpt);

	lnet_net_lock(0);
	lpni = lnet_peer_ni_find_locked(nid);
	if (lpni) {
		lnet_handle_remote_failure_locked(lpni);
		lnet_peer_ni_decref_locked(lpni);
	}
	lnet_net_unlock(0);
}

/* Returns true if it stopped early to yield the CPU and expired entries may
 * remain queued.
 */
static bool
lnet_finalize_expired_responses(void)
{
	struct lnet_libmd *md;
	struct lnet_rsp_tracker *rspt;
	struct lnet_handle_md mdh;
	struct lnet_nid nid;
	bool more = false;
	ktime_t now;
	int i;

	if (the_lnet.ln_mt_rstq == NULL || the_lnet.ln_mt_rstq_deadline == NULL)
		return false;

	cfs_cpt_for_each(i, lnet_cpt_table()) {
		LIST_HEAD(expired);
		int handled = 0;

		if (!the_lnet.ln_mt_rstq[i])
			continue;

		now = ktime_get();

		/* Skip a CPT with nothing due without taking its lock. The head
		 * is never freed, so the unlocked test is safe, and a head
		 * replaced behind our back carries a later deadline: the hint
		 * can only be early, never late.
		 */
		if (the_lnet.ln_mt_state != LNET_MT_STATE_SHUTDOWN) {
			ktime_t deadline = *the_lnet.ln_mt_rstq_deadline[i];

			if (list_empty(the_lnet.ln_mt_rstq[i]))
				continue;
			if (deadline && ktime_compare(now, deadline) < 0)
				continue;
		}

		lnet_res_lock(i);

		/* Only requests still waiting are queued, in deadline order, so
		 * the walk stops at the first unexpired entry. Only the detach
		 * is done under the lock; the MD unlink and the health update
		 * run on the private list below, or with the lock dropped for
		 * a busy MD.
		 */
		while (!list_empty(the_lnet.ln_mt_rstq[i])) {
			rspt = list_first_entry(the_lnet.ln_mt_rstq[i],
						struct lnet_rsp_tracker,
						rspt_on_list);

			if (ktime_compare(now, rspt->rspt_deadline) < 0 &&
			    the_lnet.ln_mt_state != LNET_MT_STATE_SHUTDOWN)
				break;

			/* Yield, counting zombie and busy MDs too. The caller
			 * comes back in 1s for the rest.
			 */
			if (handled && need_resched()) {
				more = true;
				break;
			}
			handled++;

			md = lnet_handle2md(&rspt->rspt_mdh);
			if (!md) {
				/* MD has been queued for unlink, but rspt
				 * hasn't been detached. Since we cannot look
				 * the MD up we're unable to detach the rspt
				 * ourselves, so move it to the zombie list
				 * where it waits for either:
				 *   1. The remaining operations on the MD to
				 *   complete, the last of which reaches
				 *   lnet_msg_detach_md()->
				 *   lnet_detach_rsp_tracker() and frees it.
				 *   2. LNet shutdown, after which all LND nets
				 *   are down and the zombie list is freed.
				 */
				LNetInvalidateMDHandle(&rspt->rspt_mdh);
				list_move(&rspt->rspt_on_list,
					  the_lnet.ln_mt_zombie_rstqs[i]);
				continue;
			}

			LASSERT(md->md_rspt_ptr == rspt);

			if (md->md_refcount > 0) {
				/* A sender may still use the tracker: leave it
				 * for the last lnet_msg_detach_md() to free.
				 */
				lnet_rsp_timeout_busy_locked(md, rspt, &nid);
				lnet_res_unlock(i);
				lnet_rsp_timeout_health(&nid, i);
				lnet_res_lock(i);
				continue;
			}
			md->md_rspt_ptr = NULL;

			if (the_lnet.ln_mt_state != LNET_MT_STATE_SHUTDOWN)
				CDEBUG(D_NET,
				       "Response timeout: md = %p: nid = %s\n",
				       md, libcfs_nidstr(&rspt->rspt_next_hop_nid));

			/* off the queue and off the MD: unreachable now */
			list_move_tail(&rspt->rspt_on_list, &expired);
		}
		lnet_rstq_deadline_save(i);
		lnet_res_unlock(i);

		while ((rspt = list_first_entry_or_null(&expired,
							struct lnet_rsp_tracker,
							rspt_on_list)) != NULL) {
			list_del(&rspt->rspt_on_list);
			mdh = rspt->rspt_mdh;
			nid = rspt->rspt_next_hop_nid;
			lnet_rspt_free(rspt, i);

			LNetMDUnlink(mdh);

			lnet_rsp_timeout_health(&nid, i);
		}
	}

	return more;
}

static void
lnet_resend_pending_msgs_locked(struct list_head *resendq, int cpt)
{
	struct lnet_msg *msg;

	while (!list_empty(resendq)) {
		struct lnet_peer_ni *lpni;

		msg = list_first_entry(resendq, struct lnet_msg,
				       msg_list);

		list_del_init(&msg->msg_list);

		lpni = lnet_peer_ni_find_locked(&msg->msg_hdr.dest_nid);
		if (!lpni) {
			lnet_net_unlock(cpt);
			CERROR("Expected that a peer is already created for %s\n",
			       libcfs_nidstr(&msg->msg_hdr.dest_nid));
			msg->msg_no_resend = true;
			lnet_finalize(msg, -EFAULT);
			lnet_net_lock(cpt);
		} else {
			int rc;

			lnet_peer_ni_decref_locked(lpni);

			lnet_net_unlock(cpt);
			CDEBUG(D_NET, "resending %s->%s: %s recovery %d try# %d\n",
			       libcfs_nidstr(&msg->msg_src_nid_param),
			       libcfs_idstr(&msg->msg_target),
			       lnet_msgtyp2str(msg->msg_type),
			       msg->msg_recovery,
			       msg->msg_retry_count);
			rc = lnet_send(&msg->msg_src_nid_param, msg,
				       &msg->msg_rtr_nid_param);
			if (rc) {
				CERROR("Error sending %s to %s: %d\n",
				       lnet_msgtyp2str(msg->msg_type),
				       libcfs_idstr(&msg->msg_target), rc);
				msg->msg_no_resend = true;
				lnet_finalize(msg, rc);
			}
			lnet_net_lock(cpt);
			if (!rc)
				the_lnet.ln_counters[cpt]->lct_health.lch_resend_count++;
		}
	}
}

static void
lnet_resend_pending_msgs(void)
{
	int i;

	cfs_cpt_for_each(i, lnet_cpt_table()) {
		lnet_net_lock(i);
		lnet_resend_pending_msgs_locked(the_lnet.ln_mt_resendqs[i], i);
		lnet_net_unlock(i);
	}
}

/* called with cpt and ni_lock held */
static void
lnet_unlink_ni_recovery_mdh_locked(struct lnet_ni *ni, int cpt, bool force)
{
	struct lnet_handle_md recovery_mdh;

	LNetInvalidateMDHandle(&recovery_mdh);

	if (ni->ni_recovery_state & LNET_NI_RECOVERY_PENDING ||
	    force) {
		recovery_mdh = ni->ni_ping_mdh;
		LNetInvalidateMDHandle(&ni->ni_ping_mdh);
	}
	lnet_ni_unlock(ni);
	lnet_net_unlock(cpt);
	if (!LNetMDHandleIsInvalid(recovery_mdh))
		LNetMDUnlink(recovery_mdh);
	lnet_net_lock(cpt);
	lnet_ni_lock(ni);
}

/* Returns the total number of local NIs in recovery.
 * Records up to @arrsz of the associated NIDs in the @nidarr array
 */
static int
lnet_recover_local_nis(struct lnet_nid *nidarr, unsigned int arrsz)
{
	struct lnet_mt_event_info *ev_info;
	LIST_HEAD(processed_list);
	LIST_HEAD(local_queue);
	struct lnet_handle_md mdh;
	struct lnet_ni *tmp;
	struct lnet_ni *ni;
	struct lnet_nid nid;
	int healthv;
	int rc;
	time64_t now;
	unsigned int nnis = 0;

	/*
	 * splice the recovery queue on a local queue. We will iterate
	 * through the local queue and update it as needed. Once we're
	 * done with the traversal, we'll splice the local queue back on
	 * the head of the ln_mt_localNIRecovq. Any newly added local NIs
	 * will be traversed in the next iteration.
	 */
	lnet_net_lock(0);
	list_splice_init(&the_lnet.ln_mt_localNIRecovq,
			 &local_queue);
	lnet_net_unlock(0);

	now = ktime_get_seconds();

	list_for_each_entry_safe(ni, tmp, &local_queue, ni_recovery) {
		/*
		 * if an NI is being deleted or it is now healthy, there
		 * is no need to keep it around in the recovery queue.
		 * The monitor thread is the only thread responsible for
		 * removing the NI from the recovery queue.
		 * Multiple threads can be adding NIs to the recovery
		 * queue.
		 */
		healthv = atomic_read(&ni->ni_healthv);

		lnet_net_lock(0);
		lnet_ni_lock(ni);
		if (ni->ni_state != LNET_NI_STATE_ACTIVE ||
		    healthv == LNET_MAX_HEALTH_VALUE) {
			list_del_init(&ni->ni_recovery);
			lnet_unlink_ni_recovery_mdh_locked(ni, 0, false);
			lnet_ni_unlock(ni);
			lnet_ni_decref_locked(ni, 0);
			lnet_net_unlock(0);
			continue;
		}

		if (nnis < arrsz)
			nidarr[nnis] = ni->ni_nid;
		nnis++;

		/*
		 * if the local NI failed recovery we must unlink the md.
		 * But we want to keep the local_ni on the recovery queue
		 * so we can continue the attempts to recover it.
		 */
		if (ni->ni_recovery_state & LNET_NI_RECOVERY_FAILED) {
			lnet_unlink_ni_recovery_mdh_locked(ni, 0, true);
			ni->ni_recovery_state &= ~LNET_NI_RECOVERY_FAILED;
		}


		lnet_ni_unlock(ni);

		if (now < ni->ni_next_ping) {
			lnet_net_unlock(0);
			continue;
		}

		lnet_net_unlock(0);

		CDEBUG(D_NET, "attempting to recover local ni: %s\n",
		       libcfs_nidstr(&ni->ni_nid));

		lnet_ni_lock(ni);
		if (!(ni->ni_recovery_state & LNET_NI_RECOVERY_PENDING)) {
			ni->ni_recovery_state |= LNET_NI_RECOVERY_PENDING;
			lnet_ni_unlock(ni);

			LIBCFS_ALLOC(ev_info, sizeof(*ev_info));
			if (!ev_info) {
				CERROR("out of memory. Can't recover %s\n",
				       libcfs_nidstr(&ni->ni_nid));
				lnet_ni_lock(ni);
				ni->ni_recovery_state &=
				  ~LNET_NI_RECOVERY_PENDING;
				lnet_ni_unlock(ni);
				continue;
			}

			mdh = ni->ni_ping_mdh;
			/*
			 * Invalidate the ni mdh in case it's deleted.
			 * We'll unlink the mdh in this case below.
			 */
			LNetInvalidateMDHandle(&ni->ni_ping_mdh);
			nid = ni->ni_nid;

			/*
			 * remove the NI from the local queue and drop the
			 * reference count to it while we're recovering
			 * it. The reason for that, is that the NI could
			 * be deleted, and the way the code is structured
			 * is if we don't drop the NI, then the deletion
			 * code will enter a loop waiting for the
			 * reference count to be removed while holding the
			 * ln_mutex_lock(). When we look up the peer to
			 * send to in lnet_select_pathway() we will try to
			 * lock the ln_mutex_lock() as well, leading to
			 * a deadlock. By dropping the refcount and
			 * removing it from the list, we allow for the NI
			 * to be removed, then we use the cached NID to
			 * look it up again. If it's gone, then we just
			 * continue examining the rest of the queue.
			 */
			lnet_net_lock(0);
			list_del_init(&ni->ni_recovery);
			lnet_ni_decref_locked(ni, 0);
			lnet_net_unlock(0);

			ev_info->mt_type = MT_TYPE_LOCAL_NI;
			ev_info->mt_nid = nid;
			rc = lnet_send_ping(&nid, &mdh, LNET_PING_INFO_MIN_SIZE,
					    ev_info, the_lnet.ln_mt_handler,
					    true);
			/* lookup the nid again */
			lnet_net_lock(0);
			ni = lnet_nid_to_ni_locked(&nid, 0);
			if (!ni) {
				/*
				 * the NI has been deleted when we dropped
				 * the ref count
				 */
				lnet_net_unlock(0);
				LNetMDUnlink(mdh);
				continue;
			}
			ni->ni_ping_count++;

			ni->ni_ping_mdh = mdh;
			lnet_ni_add_to_recoveryq_locked(ni, &processed_list,
							now);

			if (rc) {
				lnet_ni_lock(ni);
				ni->ni_recovery_state &= ~LNET_NI_RECOVERY_PENDING;
				lnet_ni_unlock(ni);
			}
			lnet_net_unlock(0);
		} else
			lnet_ni_unlock(ni);
	}

	/*
	 * put back the remaining NIs on the ln_mt_localNIRecovq to be
	 * reexamined in the next iteration.
	 */
	list_splice_init(&processed_list, &local_queue);
	lnet_net_lock(0);
	list_splice(&local_queue, &the_lnet.ln_mt_localNIRecovq);
	lnet_net_unlock(0);

	return nnis;
}

static int
lnet_resendqs_create(void)
{
	struct list_head **resendqs;

	resendqs = lnet_create_array_of_queues();

	if (!resendqs)
		return -ENOMEM;

	lnet_net_lock(LNET_LOCK_EX);
	the_lnet.ln_mt_resendqs = resendqs;
	lnet_net_unlock(LNET_LOCK_EX);

	return 0;
}

static void
lnet_clean_local_ni_recoveryq(void)
{
	struct lnet_ni *ni;

	/* This is only called when the monitor thread has stopped */
	lnet_net_lock(0);

	while ((ni = list_first_entry_or_null(&the_lnet.ln_mt_localNIRecovq,
					      struct lnet_ni,
					      ni_recovery)) != NULL) {
		list_del_init(&ni->ni_recovery);
		lnet_ni_lock(ni);
		lnet_unlink_ni_recovery_mdh_locked(ni, 0, true);
		lnet_ni_unlock(ni);
		lnet_ni_decref_locked(ni, 0);
	}

	lnet_net_unlock(0);
}

static void
lnet_unlink_lpni_recovery_mdh_locked(struct lnet_peer_ni *lpni, int cpt,
				     bool force)
{
	struct lnet_handle_md recovery_mdh;

	LNetInvalidateMDHandle(&recovery_mdh);

	if (lpni->lpni_state & LNET_PEER_NI_RECOVERY_PENDING || force) {
		recovery_mdh = lpni->lpni_recovery_ping_mdh;
		LNetInvalidateMDHandle(&lpni->lpni_recovery_ping_mdh);
	}
	spin_unlock(&lpni->lpni_lock);
	lnet_net_unlock(cpt);
	if (!LNetMDHandleIsInvalid(recovery_mdh))
		LNetMDUnlink(recovery_mdh);
	lnet_net_lock(cpt);
	spin_lock(&lpni->lpni_lock);
}

static void
lnet_clean_peer_ni_recoveryq(void)
{
	struct lnet_peer_ni *lpni, *tmp;

	lnet_net_lock(LNET_LOCK_EX);

	list_for_each_entry_safe(lpni, tmp, &the_lnet.ln_mt_peerNIRecovq,
				 lpni_recovery) {
		list_del_init(&lpni->lpni_recovery);
		spin_lock(&lpni->lpni_lock);
		lnet_unlink_lpni_recovery_mdh_locked(lpni, LNET_LOCK_EX, true);
		spin_unlock(&lpni->lpni_lock);
		lnet_peer_ni_decref_locked(lpni);
	}

	lnet_net_unlock(LNET_LOCK_EX);
}

static void
lnet_clean_resendqs(void)
{
	struct lnet_msg *msg, *tmp;
	LIST_HEAD(msgs);
	int i;

	cfs_cpt_for_each(i, lnet_cpt_table()) {
		lnet_net_lock(i);
		list_splice_init(the_lnet.ln_mt_resendqs[i], &msgs);
		lnet_net_unlock(i);
		list_for_each_entry_safe(msg, tmp, &msgs, msg_list) {
			list_del_init(&msg->msg_list);
			msg->msg_no_resend = true;
			lnet_finalize(msg, -ESHUTDOWN);
		}
	}

	cfs_percpt_free(the_lnet.ln_mt_resendqs);
}

/* Returns the total number of peer NIs in recovery.
 * Records up to @arrsz of the associated NIDs in the @nidarr array
 */
static unsigned int
lnet_recover_peer_nis(struct lnet_nid *nidarr, unsigned int arrsz)
{
	struct lnet_mt_event_info *ev_info;
	LIST_HEAD(processed_list);
	LIST_HEAD(local_queue);
	struct lnet_handle_md mdh;
	struct lnet_peer_ni *lpni;
	struct lnet_peer_ni *tmp;
	struct lnet_nid nid;
	int healthv;
	int rc;
	time64_t now;
	unsigned int nlpnis = 0;

	/*
	 * Always use cpt 0 for locking across all interactions with
	 * ln_mt_peerNIRecovq
	 */
	lnet_net_lock(0);
	list_splice_init(&the_lnet.ln_mt_peerNIRecovq,
			 &local_queue);
	lnet_net_unlock(0);

	now = ktime_get_seconds();

	list_for_each_entry_safe(lpni, tmp, &local_queue,
				 lpni_recovery) {
		/*
		 * The same protection strategy is used here as is in the
		 * local recovery case.
		 */
		lnet_net_lock(0);
		healthv = atomic_read(&lpni->lpni_healthv);
		spin_lock(&lpni->lpni_lock);
		if (lpni->lpni_state & LNET_PEER_NI_DELETING ||
		    healthv == LNET_MAX_HEALTH_VALUE) {
			list_del_init(&lpni->lpni_recovery);
			lnet_unlink_lpni_recovery_mdh_locked(lpni, 0, false);
			spin_unlock(&lpni->lpni_lock);
			lnet_peer_ni_decref_locked(lpni);
			lnet_net_unlock(0);
			continue;
		}

		if (nlpnis < arrsz)
			nidarr[nlpnis] = lpni->lpni_nid;
		nlpnis++;

		/*
		 * If the peer NI has failed recovery we must unlink the
		 * md. But we want to keep the peer ni on the recovery
		 * queue so we can try to continue recovering it
		 */
		if (lpni->lpni_state & LNET_PEER_NI_RECOVERY_FAILED) {
			lnet_unlink_lpni_recovery_mdh_locked(lpni, 0, true);
			lpni->lpni_state &= ~LNET_PEER_NI_RECOVERY_FAILED;
		}

		spin_unlock(&lpni->lpni_lock);

		if (now < lpni->lpni_next_ping) {
			lnet_net_unlock(0);
			continue;
		}

		lnet_net_unlock(0);

		/*
		 * NOTE: we're racing with peer deletion from user space.
		 * It's possible that a peer is deleted after we check its
		 * state. In this case the recovery can create a new peer
		 */
		spin_lock(&lpni->lpni_lock);
		if (!(lpni->lpni_state & LNET_PEER_NI_RECOVERY_PENDING) &&
		    !(lpni->lpni_state & LNET_PEER_NI_DELETING)) {
			lpni->lpni_state |= LNET_PEER_NI_RECOVERY_PENDING;
			spin_unlock(&lpni->lpni_lock);

			LIBCFS_ALLOC(ev_info, sizeof(*ev_info));
			if (!ev_info) {
				CERROR("out of memory. Can't recover %s\n",
				       libcfs_nidstr(&lpni->lpni_nid));
				spin_lock(&lpni->lpni_lock);
				lpni->lpni_state &= ~LNET_PEER_NI_RECOVERY_PENDING;
				spin_unlock(&lpni->lpni_lock);
				continue;
			}

			/* look at the comments in lnet_recover_local_nis() */
			mdh = lpni->lpni_recovery_ping_mdh;
			nid = lpni->lpni_nid;
			LNetInvalidateMDHandle(&lpni->lpni_recovery_ping_mdh);
			lnet_net_lock(0);
			list_del_init(&lpni->lpni_recovery);
			lnet_peer_ni_decref_locked(lpni);
			lnet_net_unlock(0);

			ev_info->mt_type = MT_TYPE_PEER_NI;
			ev_info->mt_nid = nid;
			rc = lnet_send_ping(&nid, &mdh, LNET_PING_INFO_MIN_SIZE,
					    ev_info, the_lnet.ln_mt_handler,
					    true);
			lnet_net_lock(0);
			/*
			 * lnet_peer_ni_find_locked() grabs a refcount for
			 * us. No need to take it explicitly.
			 */
			lpni = lnet_peer_ni_find_locked(&nid);
			if (!lpni) {
				lnet_net_unlock(0);
				LNetMDUnlink(mdh);
				continue;
			}

			lpni->lpni_ping_count++;

			lpni->lpni_recovery_ping_mdh = mdh;

			lnet_peer_ni_add_to_recoveryq_locked(lpni,
							     &processed_list,
							     now);
			if (rc) {
				spin_lock(&lpni->lpni_lock);
				lpni->lpni_state &= ~LNET_PEER_NI_RECOVERY_PENDING;
				spin_unlock(&lpni->lpni_lock);
			}

			/* Drop the ref taken by lnet_peer_ni_find_locked() */
			lnet_peer_ni_decref_locked(lpni);
			lnet_net_unlock(0);
		} else {
			spin_unlock(&lpni->lpni_lock);
		}
	}

	list_splice_init(&processed_list, &local_queue);
	lnet_net_lock(0);
	list_splice(&local_queue, &the_lnet.ln_mt_peerNIRecovq);
	lnet_net_unlock(0);

	return nlpnis;
}

#define LNET_MAX_NNIDS 20
/* @nids is array of nids that are in recovery. It has max size of
 * LNET_MAX_NNIDS.
 * @nnids is the total number of nids that are in recovery. It can be
 * larger than LNET_MAX_NNIDS.
 * @local tells us whether these are local or peer NIs in recovery.
 */
static void
lnet_print_recovery_list(struct lnet_nid *nids, unsigned int nnids,
			 bool local)
{
	static bool printed;
	char *buf = NULL;
	char *tmp;
	int i;
	unsigned int arrsz;
	unsigned int bufsz;

	if (!nnids)
		return;

	arrsz = nnids < LNET_MAX_NNIDS ? nnids : LNET_MAX_NNIDS;

	/* Printing arrsz NIDs, each has max size LNET_NIDSTR_SIZE, a comma
	 * and space for each nid after the first (2 * (arrsz - 1)),
	 * + 1 for terminating null byte
	 */
	bufsz = (arrsz * LNET_NIDSTR_SIZE) + (2 * (arrsz - 1)) + 1;
	LIBCFS_ALLOC(buf, bufsz);
	if (!buf) {
		LCONSOLE(D_INFO, "%u %s NIs in recovery\n",
			 nnids, local ? "local" : "peer");
		return;
	}

	tmp = buf;
	tmp += sprintf(tmp, "%s", libcfs_nidstr(&nids[0]));
	for (i = 1; i < arrsz; i++)
		tmp += sprintf(tmp, ", %s", libcfs_nidstr(&nids[i]));

	/* LCONSOLE() used to avoid rate limiting when we have both local
	 * and peer NIs in recovery
	 */
	LCONSOLE(D_INFO, "%u %s NIs in recovery (showing %u): %s\n",
		 nnids, local ? "local" : "peer", arrsz, buf);

	LIBCFS_FREE(buf, bufsz);

	if (!printed && nnids > LNET_MAX_NNIDS) {
		LCONSOLE(D_INFO, "See full list with 'lnetctl debug recovery -(p|l)'\n");
		printed = true;
	}
}

static void
lnet_health_update_console(struct lnet_nid *lnids, unsigned int nnis,
			   struct lnet_nid *rnids, unsigned int nlpnis,
			   time64_t now)
{
	static time64_t next_ni_update;
	static time64_t next_lpni_update;
	static time64_t next_msg_update;
	static unsigned int num_ni_updates;
	static unsigned int num_lpni_updates;
	static unsigned int num_msg_updates = 1;
	int late_count;

	if (now >= next_ni_update) {
		if (nnis) {
			lnet_print_recovery_list(lnids, nnis, true);
			if (num_ni_updates < 5)
				num_ni_updates++;
			next_ni_update = now + (60 * num_ni_updates);
		} else {
			next_ni_update = 0;
			num_ni_updates = 0;
		}
	}


	if (now >= next_lpni_update) {
		if (nlpnis) {
			lnet_print_recovery_list(rnids, nlpnis, false);
			if (num_lpni_updates < 5)
				num_lpni_updates++;
			next_lpni_update = now + (60 * num_lpni_updates);
		} else {
			next_lpni_update = 0;
			num_lpni_updates = 0;
		}
	}

	/* Let late_count accumulate for 60 seconds */
	if (unlikely(!next_msg_update))
		next_msg_update = now + 60;

	if (now >= next_msg_update) {
		late_count = atomic_read(&the_lnet.ln_late_msg_count);

		if (late_count) {
			s64 avg = atomic64_xchg(&the_lnet.ln_late_msg_nsecs, 0) /
				  atomic_xchg(&the_lnet.ln_late_msg_count, 0);

			if (avg > NSEC_PER_SEC) {
				unsigned int avg_msec;

				avg_msec = do_div(avg, NSEC_PER_SEC) /
						NSEC_PER_MSEC;
				LCONSOLE_INFO("%u messages in past %us over their deadline by avg %lld.%03us\n",
					      late_count,
					      (60 * num_msg_updates), avg,
					      avg_msec);

				if (num_msg_updates < 5)
					num_msg_updates++;
				next_msg_update = now + (60 * num_msg_updates);
			}
		} else {
			next_msg_update = now + 60;
			num_msg_updates = 1;
		}
	}
}

static int
lnet_monitor_thread(void *arg)
{
	time64_t now;
	unsigned int nnis;
	unsigned int nlpnis;
	struct lnet_nid local_nids[LNET_MAX_NNIDS];
	struct lnet_nid peer_nids[LNET_MAX_NNIDS];
	bool more;

	wait_for_completion(&the_lnet.ln_started);

	/*
	 * The monitor thread takes care of the following:
	 *  1. Checks the aliveness of routers
	 *  2. Checks if there are messages on the resend queue to resend
	 *     them.
	 *  3. Checks if there are any NIs on the local recovery queue and
	 *     pings them
	 *  4. Checks if there are any NIs on the remote recovery queue
	 *     and pings them.
	 *  5. Updates the ping buffer if requested by LNDs upon interface
	 *     state change
	 */
	while (the_lnet.ln_mt_state == LNET_MT_STATE_RUNNING) {
		now = ktime_get_real_seconds();

		if (lnet_router_checker_active())
			lnet_check_routers();

		lnet_resend_pending_msgs();

		/* Once per wakeup: a pass costs nothing when no response has
		 * expired. A pass that yields the CPU leaves the rest for a
		 * wakeup in 1s.
		 */
		more = lnet_finalize_expired_responses();

		nnis = lnet_recover_local_nis(local_nids, LNET_MAX_NNIDS);
		nlpnis = lnet_recover_peer_nis(peer_nids, LNET_MAX_NNIDS);
		lnet_health_update_console(local_nids, nnis, peer_nids, nlpnis,
					   now);

		lnet_queue_ping_buffer_update();

		/*
		 * TODO do we need to check if we should sleep without
		 * timeout?  Technically, an active system will always
		 * have messages in flight so this check will always
		 * evaluate to false. And on an idle system do we care
		 * if we wake up every 1 second? Although, we've seen
		 * cases where we get a complaint that an idle thread
		 * is waking up unnecessarily.
		 */
		wait_for_completion_interruptible_timeout(
			&the_lnet.ln_mt_wait_complete,
			cfs_time_seconds(more ? 1 :
					 READ_ONCE(lnet_monitor_interval)));
		/* Must re-init the completion before testing anything,
		 * including ln_mt_state.
		 */
		reinit_completion(&the_lnet.ln_mt_wait_complete);
	}

	/* Shutting down */
	lnet_net_lock(LNET_LOCK_EX);
	the_lnet.ln_mt_state = LNET_MT_STATE_SHUTDOWN;
	lnet_net_unlock(LNET_LOCK_EX);

	/* signal that the monitor thread is exiting */
	up(&the_lnet.ln_mt_signal);

	return 0;
}

/*
 * lnet_send_ping
 * Sends a ping.
 * Returns == 0 if success
 * Returns > 0 if LNetMDBind or prior fails
 * Returns < 0 if LNetGet fails
 */
int
lnet_send_ping(struct lnet_nid *dest_nid,
	       struct lnet_handle_md *mdh, int bytes,
	       void *user_data, lnet_handler_t handler, bool recovery)
{
	struct lnet_md md = { NULL };
	struct lnet_processid id;
	struct lnet_ping_buffer *pbuf;
	int rc;

	if (LNET_NID_IS_ANY(dest_nid)) {
		rc = -EHOSTUNREACH;
		goto fail_error;
	}

	pbuf = lnet_ping_buffer_alloc(bytes, GFP_NOFS);
	if (!pbuf) {
		rc = ENOMEM;
		goto fail_error;
	}

	/* initialize md content */
	md.umd_start = &pbuf->pb_info;
	md.umd_length = bytes;
	md.umd_threshold = 2; /* GET/REPLY */
	md.umd_max_size = 0;
	md.umd_options = LNET_MD_TRUNCATE | LNET_MD_TRACK_RESPONSE;
	md.umd_user_ptr = user_data;
	md.umd_handler = handler;

	rc = LNetMDBind(&md, LNET_UNLINK, mdh);
	if (rc) {
		kref_put(&pbuf->pb_refcnt, lnet_ping_buffer_free);
		CERROR("Can't bind MD: %d\n", rc);
		rc = -rc; /* change the rc to positive */
		goto fail_error;
	}
	id.pid = LNET_PID_LUSTRE;
	id.nid = *dest_nid;

	rc = LNetGet(NULL, *mdh, &id,
		     LNET_RESERVED_PORTAL,
		     LNET_PROTO_PING_MATCHBITS, 0,
		     recovery ? LNET_SEND_RECOVERY : 0);

	if (rc)
		goto fail_unlink_md;

	return 0;

fail_unlink_md:
	LNetMDUnlink(*mdh);
	LNetInvalidateMDHandle(mdh);
fail_error:
	return rc;
}

static void
lnet_handle_recovery_reply(struct lnet_mt_event_info *ev_info,
			   int status, bool send, bool unlink_event)
{
	struct lnet_nid *nid = &ev_info->mt_nid;

	if (ev_info->mt_type == MT_TYPE_LOCAL_NI) {
		struct lnet_ni *ni;

		lnet_net_lock(0);
		ni = lnet_nid_to_ni_locked(nid, 0);
		if (!ni) {
			lnet_net_unlock(0);
			return;
		}
		lnet_ni_lock(ni);
		if (!send || (send && status != 0))
			ni->ni_recovery_state &= ~LNET_NI_RECOVERY_PENDING;
		if (status)
			ni->ni_recovery_state |= LNET_NI_RECOVERY_FAILED;
		lnet_ni_unlock(ni);
		lnet_net_unlock(0);

		if (status != 0) {
			CDEBUG(D_NET, "local NI (%s) recovery failed with %d\n",
			       libcfs_nidstr(nid), status);
			return;
		}
		/*
		 * need to increment healthv for the ni here, because in
		 * the lnet_finalize() path we don't have access to this
		 * NI. And in order to get access to it, we'll need to
		 * carry forward too much information.
		 * In the peer case, it'll naturally be incremented
		 */
		if (!unlink_event)
			lnet_inc_ni_healthv(ni);
	} else {
		struct lnet_peer_ni *lpni;
		int cpt;

		cpt = lnet_net_lock_current();
		lpni = lnet_peer_ni_find_locked(nid);
		if (!lpni) {
			lnet_net_unlock(cpt);
			return;
		}
		spin_lock(&lpni->lpni_lock);
		if (!send || (send && status != 0))
			lpni->lpni_state &= ~LNET_PEER_NI_RECOVERY_PENDING;
		if (status)
			lpni->lpni_state |= LNET_PEER_NI_RECOVERY_FAILED;
		spin_unlock(&lpni->lpni_lock);
		lnet_peer_ni_decref_locked(lpni);
		lnet_net_unlock(cpt);

		if (status != 0)
			CDEBUG(D_NET, "peer NI (%s) recovery failed with %d\n",
			       libcfs_nidstr(nid), status);
	}
}

void
lnet_mt_event_handler(struct lnet_event *event)
{
	struct lnet_mt_event_info *ev_info = event->md_user_ptr;
	struct lnet_ping_buffer *pbuf;

	/* TODO: remove assert */
	LASSERT(event->type == LNET_EVENT_REPLY ||
		event->type == LNET_EVENT_SEND ||
		event->type == LNET_EVENT_UNLINK);

	CDEBUG(D_NET, "Received event: %d status: %d\n", event->type,
	       event->status);

	switch (event->type) {
	case LNET_EVENT_UNLINK:
		CDEBUG(D_NET, "%s recovery ping unlinked\n",
		       libcfs_nidstr(&ev_info->mt_nid));
		fallthrough;
	case LNET_EVENT_REPLY:
		lnet_handle_recovery_reply(ev_info, event->status, false,
					   event->type == LNET_EVENT_UNLINK);
		break;
	case LNET_EVENT_SEND:
		CDEBUG(D_NET, "%s recovery message sent %s:%d\n",
			       libcfs_nidstr(&ev_info->mt_nid),
			       (event->status) ? "unsuccessfully" :
			       "successfully", event->status);
		lnet_handle_recovery_reply(ev_info, event->status, true, false);
		break;
	default:
		CERROR("Unexpected event: %d\n", event->type);
		break;
	}
	if (event->unlinked) {
		LIBCFS_FREE(ev_info, sizeof(*ev_info));
		pbuf = LNET_PING_INFO_TO_BUFFER(event->md_start);
		kref_put(&pbuf->pb_refcnt, lnet_ping_buffer_free);
	}
}

static int
lnet_rsp_tracker_create(void)
{
	struct list_head **rstqs;
	ktime_t **deadlines;
	ktime_t *deadline;
	int i;

	rstqs = lnet_create_array_of_queues();

	if (!rstqs)
		return -ENOMEM;

	deadlines = cfs_percpt_alloc(lnet_cpt_table(), sizeof(ktime_t));
	if (!deadlines) {
		cfs_percpt_free(rstqs);
		return -ENOMEM;
	}

	cfs_percpt_for_each(deadline, i, deadlines)
		*deadline = 0;

	the_lnet.ln_mt_rstq = rstqs;
	the_lnet.ln_mt_rstq_deadline = deadlines;

	return 0;
}

static void
lnet_rsp_tracker_clean(void)
{
	while (lnet_finalize_expired_responses())
		schedule_timeout_uninterruptible(cfs_time_seconds(1));

	cfs_percpt_free(the_lnet.ln_mt_rstq);
	the_lnet.ln_mt_rstq = NULL;
	cfs_percpt_free(the_lnet.ln_mt_rstq_deadline);
	the_lnet.ln_mt_rstq_deadline = NULL;
}

int lnet_monitor_thr_start(void)
{
	int rc = 0;
	struct task_struct *task;

	if (the_lnet.ln_mt_state != LNET_MT_STATE_SHUTDOWN)
		return -EALREADY;

	rc = lnet_resendqs_create();
	if (rc)
		return rc;

	rc = lnet_rsp_tracker_create();
	if (rc)
		goto clean_queues;

	the_lnet.ln_pb_update_wq = alloc_workqueue("lnetpb_wq",
						   WQ_UNBOUND,
						   1);
	if (!the_lnet.ln_pb_update_wq) {
		rc = -ENOMEM;
		CERROR("Failed to allocate LNet ping buffer workqueue\n");
		goto clean_queues;
	}
	atomic_set(&the_lnet.ln_pb_update_ready, 1);

	sema_init(&the_lnet.ln_mt_signal, 0);

	lnet_net_lock(LNET_LOCK_EX);
	the_lnet.ln_mt_state = LNET_MT_STATE_RUNNING;
	lnet_net_unlock(LNET_LOCK_EX);
	task = kthread_run(lnet_monitor_thread, NULL, "monitor_thread");
	if (IS_ERR(task)) {
		rc = PTR_ERR(task);
		CERROR("Can't start monitor thread: %d\n", rc);
		goto clean_thread;
	}

	return 0;

clean_thread:
	lnet_net_lock(LNET_LOCK_EX);
	the_lnet.ln_mt_state = LNET_MT_STATE_STOPPING;
	lnet_net_unlock(LNET_LOCK_EX);
	/* block until event callback signals exit */
	down(&the_lnet.ln_mt_signal);
	/* clean up */
	lnet_net_lock(LNET_LOCK_EX);
	the_lnet.ln_mt_state = LNET_MT_STATE_SHUTDOWN;
	lnet_net_unlock(LNET_LOCK_EX);
	lnet_rsp_tracker_clean();
	lnet_clean_local_ni_recoveryq();
	lnet_clean_peer_ni_recoveryq();
	lnet_clean_resendqs();
	the_lnet.ln_mt_handler = NULL;
	return rc;
clean_queues:
	lnet_rsp_tracker_clean();
	lnet_clean_local_ni_recoveryq();
	lnet_clean_peer_ni_recoveryq();
	lnet_clean_resendqs();
	return rc;
}

void lnet_monitor_thr_stop(void)
__must_hold(&the_lnet.ln_api_mutex)
{
	if (the_lnet.ln_mt_state == LNET_MT_STATE_SHUTDOWN)
		return;

	LASSERT(the_lnet.ln_mt_state == LNET_MT_STATE_RUNNING);

	/* clean up the ping buffer update workqueue before telling
	 * the monitor thread to shut down to avoid getting stuck
	 * on pending messages
	 */
	mutex_unlock(&the_lnet.ln_api_mutex);
	flush_workqueue(the_lnet.ln_pb_update_wq);
	destroy_workqueue(the_lnet.ln_pb_update_wq);
	atomic_set(&the_lnet.ln_pb_update_ready, 0);
	the_lnet.ln_pb_update_wq = NULL;
	mutex_lock(&the_lnet.ln_api_mutex);

	lnet_net_lock(LNET_LOCK_EX);
	the_lnet.ln_mt_state = LNET_MT_STATE_STOPPING;
	lnet_net_unlock(LNET_LOCK_EX);

	/* tell the monitor thread that we're shutting down */
	complete(&the_lnet.ln_mt_wait_complete);

	/* block until monitor thread signals that it's done */
	mutex_unlock(&the_lnet.ln_api_mutex);
	down(&the_lnet.ln_mt_signal);
	mutex_lock(&the_lnet.ln_api_mutex);
	LASSERT(the_lnet.ln_mt_state == LNET_MT_STATE_SHUTDOWN);

	/* perform cleanup tasks */
	lnet_rsp_tracker_clean();
	lnet_clean_local_ni_recoveryq();
	lnet_clean_peer_ni_recoveryq();
	lnet_clean_resendqs();
}

void
lnet_drop_message(struct lnet_ni *ni, int cpt, void *private, unsigned int nob,
		  __u32 msg_type)
{
	lnet_net_lock(cpt);
	lnet_incr_stats(&ni->ni_stats, msg_type, LNET_STATS_TYPE_DROP);
	the_lnet.ln_counters[cpt]->lct_common.lcc_drop_count++;
	the_lnet.ln_counters[cpt]->lct_common.lcc_drop_length += nob;
	lnet_net_unlock(cpt);

	lnet_ni_recv(ni, private, NULL, 0, 0, 0, nob);
}

static void
lnet_recv_put(struct lnet_ni *ni, struct lnet_msg *msg)
{
	struct lnet_hdr	*hdr = &msg->msg_hdr;

	if (msg->msg_wanted != 0)
		lnet_setpayloadbuffer(msg);

	lnet_build_msg_event(msg, LNET_EVENT_PUT);

	/* Must I ACK?	If so I'll grab the ack_wmd out of the header and put
	 * it back into the ACK during lnet_finalize() */
	msg->msg_ack = (!lnet_is_wire_handle_none(&hdr->msg.put.ack_wmd) &&
			(msg->msg_md->md_options & LNET_MD_ACK_DISABLE) == 0);

	lnet_ni_recv(ni, msg->msg_private, msg, msg->msg_rx_delayed,
		     msg->msg_offset, msg->msg_wanted, hdr->payload_length);
}

static int
lnet_parse_put(struct lnet_ni *ni, struct lnet_msg *msg)
{
	struct lnet_hdr		*hdr = &msg->msg_hdr;
	struct lnet_match_info	info;
	int			rc;
	bool			ready_delay;

	/* Convert put fields to host byte order */
	hdr->msg.put.match_bits	= le64_to_cpu(hdr->msg.put.match_bits);
	hdr->msg.put.ptl_index	= le32_to_cpu(hdr->msg.put.ptl_index);
	hdr->msg.put.offset	= le32_to_cpu(hdr->msg.put.offset);

	/* Primary peer NID. */
	info.mi_id.nid = msg->msg_initiator;
	info.mi_id.pid	= hdr->src_pid;
	info.mi_opc	= LNET_MD_OP_PUT;
	info.mi_portal	= hdr->msg.put.ptl_index;
	info.mi_rlength	= hdr->payload_length;
	info.mi_roffset	= hdr->msg.put.offset;
	info.mi_mbits	= hdr->msg.put.match_bits;
	info.mi_cpt	= lnet_nid2cpt(&msg->msg_initiator, ni);

	msg->msg_rx_ready_delay = ni->ni_net->net_lnd->lnd_eager_recv == NULL;
	ready_delay = msg->msg_rx_ready_delay;

 again:
	rc = lnet_ptl_match_md(&info, msg);
	switch (rc) {
	case LNET_MATCHMD_OK:
		lnet_recv_put(ni, msg);
		return 0;

	case LNET_MATCHMD_NONE:
		if (ready_delay)
			/* no eager_recv or has already called it, should
			 * have been attached on delayed list */
			return 0;

		rc = lnet_ni_eager_recv(ni, msg);
		if (rc == 0) {
			ready_delay = true;
			goto again;
		}
		fallthrough;

	case LNET_MATCHMD_DROP:
		CNETERR("Dropping PUT from %s portal %d match %llu offset %d length %d: %d\n",
			libcfs_idstr(&info.mi_id), info.mi_portal,
			info.mi_mbits, info.mi_roffset, info.mi_rlength, rc);

		return -ENOENT;	/* -ve: OK but no match */

	default:
		LBUG();
		return -ENOENT;
	}
}

static int
lnet_parse_get(struct lnet_ni *ni, struct lnet_msg *msg, int rdma_get)
{
	struct lnet_match_info info;
	struct lnet_hdr *hdr = &msg->msg_hdr;
	struct lnet_processid source_id;
	struct lnet_handle_wire	reply_wmd;
	int rc;

	/* Convert get fields to host byte order */
	hdr->msg.get.match_bits	  = le64_to_cpu(hdr->msg.get.match_bits);
	hdr->msg.get.ptl_index	  = le32_to_cpu(hdr->msg.get.ptl_index);
	hdr->msg.get.sink_length  = le32_to_cpu(hdr->msg.get.sink_length);
	hdr->msg.get.src_offset	  = le32_to_cpu(hdr->msg.get.src_offset);

	source_id.nid = hdr->src_nid;
	source_id.pid = hdr->src_pid;
	/* Primary peer NID */
	info.mi_id.nid  = msg->msg_initiator;
	info.mi_id.pid	= hdr->src_pid;
	info.mi_opc	= LNET_MD_OP_GET;
	info.mi_portal	= hdr->msg.get.ptl_index;
	info.mi_rlength	= hdr->msg.get.sink_length;
	info.mi_roffset	= hdr->msg.get.src_offset;
	info.mi_mbits	= hdr->msg.get.match_bits;
	info.mi_cpt	= lnet_nid2cpt(&msg->msg_initiator, ni);

	rc = lnet_ptl_match_md(&info, msg);
	if (rc == LNET_MATCHMD_DROP) {
		CNETERR("Dropping GET from %s portal %d match %llu offset %d length %d\n",
			libcfs_idstr(&info.mi_id), info.mi_portal,
			info.mi_mbits, info.mi_roffset, info.mi_rlength);
		return -ENOENT;	/* -ve: OK but no match */
	}

	LASSERT(rc == LNET_MATCHMD_OK);

	lnet_build_msg_event(msg, LNET_EVENT_GET);

	reply_wmd = hdr->msg.get.return_wmd;

	lnet_prep_send(msg, LNET_MSG_REPLY, &source_id,
		       msg->msg_offset, msg->msg_wanted);

	msg->msg_hdr.msg.reply.dst_wmd = reply_wmd;

	if (rdma_get) {
		/* The LND completes the REPLY from her recv procedure */
		lnet_ni_recv(ni, msg->msg_private, msg, 0,
			     msg->msg_offset, msg->msg_len, msg->msg_len);
		return 0;
	}

	lnet_ni_recv(ni, msg->msg_private, NULL, 0, 0, 0, 0);
	msg->msg_receiving = 0;

	rc = lnet_send(&ni->ni_nid, msg, &msg->msg_from);
	if (rc < 0) {
		/* didn't get as far as lnet_ni_send() */
		CERROR("%s: Unable to send REPLY for GET from %s: %d\n",
		       libcfs_nidstr(&ni->ni_nid),
		       libcfs_idstr(&info.mi_id), rc);

		lnet_finalize(msg, rc);
	}

	return 0;
}

static int
lnet_parse_reply(struct lnet_ni *ni, struct lnet_msg *msg)
{
	void *private = msg->msg_private;
	struct lnet_hdr *hdr = &msg->msg_hdr;
	struct lnet_processid src = {};
	struct lnet_libmd *md;
	unsigned int rlength;
	unsigned int mlength;
	int cpt;

	cpt = lnet_cpt_of_cookie(hdr->msg.reply.dst_wmd.wh_object_cookie);
	lnet_res_lock(cpt);

	src.nid = hdr->src_nid;
	src.pid = hdr->src_pid;

	/* NB handles only looked up by creator (no flips) */
	md = lnet_wire_handle2md(&hdr->msg.reply.dst_wmd);
	if (md == NULL || md->md_threshold == 0 || md->md_me != NULL ||
	    !(md->md_flags & LNET_MD_FLAG_GET_SENT)) {
		CNETERR("%s: Dropping REPLY from %s for %s MD %#llx.%#llx\n",
			libcfs_nidstr(&ni->ni_nid), libcfs_idstr(&src),
			(md == NULL) ? "invalid" : "inactive",
			hdr->msg.reply.dst_wmd.wh_interface_cookie,
			hdr->msg.reply.dst_wmd.wh_object_cookie);
		if (md != NULL && md->md_me != NULL)
			CERROR("REPLY MD also attached to portal %d\n",
			       md->md_me->me_portal);

		lnet_res_unlock(cpt);
		return -ENOENT;	/* -ve: OK but no match */
	}

	LASSERT(md->md_offset == 0);

	rlength = hdr->payload_length;
	mlength = min(rlength, md->md_length);

	if (mlength < rlength &&
	    (md->md_options & LNET_MD_TRUNCATE) == 0) {
		CNETERR("%s: Dropping REPLY from %s length %d for MD %#llx would overflow (%d)\n",
			libcfs_nidstr(&ni->ni_nid), libcfs_idstr(&src),
			rlength, hdr->msg.reply.dst_wmd.wh_object_cookie,
			mlength);
		lnet_res_unlock(cpt);
		return -ENOENT;	/* -ve: OK but no match */
	}

	CDEBUG(D_NET, "%s: Reply from %s of length %d/%d into md %#llx\n",
	       libcfs_nidstr(&ni->ni_nid), libcfs_idstr(&src),
	       mlength, rlength, hdr->msg.reply.dst_wmd.wh_object_cookie);

	lnet_msg_attach_md(msg, md, 0, mlength);

	if (mlength != 0)
		lnet_setpayloadbuffer(msg);

	lnet_res_unlock(cpt);

	lnet_build_msg_event(msg, LNET_EVENT_REPLY);

	lnet_ni_recv(ni, private, msg, 0, 0, mlength, rlength);
	return 0;
}

static int
lnet_parse_ack(struct lnet_ni *ni, struct lnet_msg *msg)
{
	struct lnet_hdr *hdr = &msg->msg_hdr;
	struct lnet_processid src = {};
	struct lnet_libmd *md;
	int cpt;

	src.nid = hdr->src_nid;
	src.pid = hdr->src_pid;

	/* Convert ack fields to host byte order */
	hdr->msg.ack.match_bits = le64_to_cpu(hdr->msg.ack.match_bits);
	hdr->msg.ack.mlength = le32_to_cpu(hdr->msg.ack.mlength);

	cpt = lnet_cpt_of_cookie(hdr->msg.ack.dst_wmd.wh_object_cookie);
	lnet_res_lock(cpt);

	/* NB handles only looked up by creator (no flips) */
	md = lnet_wire_handle2md(&hdr->msg.ack.dst_wmd);
	if (md == NULL || md->md_threshold == 0 || md->md_me != NULL ||
	    !(md->md_flags & LNET_MD_FLAG_ACK_REQ)) {
		/* Don't moan; this is expected */
		CDEBUG(D_NET,
		       "%s: Dropping ACK from %s to %s MD %#llx.%#llx\n",
		       libcfs_nidstr(&ni->ni_nid), libcfs_idstr(&src),
		       (md == NULL) ? "invalid" : "inactive",
		       hdr->msg.ack.dst_wmd.wh_interface_cookie,
		       hdr->msg.ack.dst_wmd.wh_object_cookie);
		if (md != NULL && md->md_me != NULL)
			CERROR("Source MD also attached to portal %d\n",
			       md->md_me->me_portal);

		lnet_res_unlock(cpt);
		return -ENOENT;			 /* -ve! */
	}

	CDEBUG(D_NET, "%s: ACK from %s into md %#llx\n",
	       libcfs_nidstr(&ni->ni_nid), libcfs_idstr(&src),
	       hdr->msg.ack.dst_wmd.wh_object_cookie);

	lnet_msg_attach_md(msg, md, 0, 0);

	lnet_res_unlock(cpt);

	lnet_build_msg_event(msg, LNET_EVENT_ACK);

	lnet_ni_recv(ni, msg->msg_private, msg, 0, 0, 0, msg->msg_len);
	return 0;
}

/**
 * lnet_parse_forward_locked() - Parses & forwards incoming LNet messages when
 *                               the network interface (NI) is in a
 *                               forwarding/router mode
 * @ni: network interface structure
 * @msg: network message in transit
 *
 * Return:
 * * %LNET_CREDIT_OK If @msg is forwarded
 * * %LNET_CREDIT_WAITIf @msg is blocked because w/o buffer
 * * %negagtive	error code
 */
int
lnet_parse_forward_locked(struct lnet_ni *ni, struct lnet_msg *msg)
{
	if (lnet_routing_disabled())
		return -ECANCELED;

	return lnet_post_routed_recv_locked(msg, 0);
}

int
lnet_parse_local(struct lnet_ni *ni, struct lnet_msg *msg)
{
	int	rc;

	switch (msg->msg_type) {
	case LNET_MSG_ACK:
		rc = lnet_parse_ack(ni, msg);
		break;
	case LNET_MSG_PUT:
		rc = lnet_parse_put(ni, msg);
		break;
	case LNET_MSG_GET:
		rc = lnet_parse_get(ni, msg, msg->msg_rdma_get);
		break;
	case LNET_MSG_REPLY:
		rc = lnet_parse_reply(ni, msg);
		break;
	default: /* prevent an unused label if !kernel */
		LASSERT(0);
		return -EPROTO;
	}

	LASSERT(rc == 0 || rc == -ENOENT);
	return rc;
}

char *
lnet_msgtyp2str(int type)
{
	switch (type) {
	case LNET_MSG_ACK:
		return ("ACK");
	case LNET_MSG_PUT:
		return ("PUT");
	case LNET_MSG_GET:
		return ("GET");
	case LNET_MSG_REPLY:
		return ("REPLY");
	case LNET_MSG_HELLO:
		return ("HELLO");
	default:
		return ("<UNKNOWN>");
	}
}
EXPORT_SYMBOL(lnet_msgtyp2str);

int
lnet_parse(struct lnet_ni *ni, struct lnet_hdr *hdr,
	   struct lnet_nid *from_nid, void *private, int rdma_req)
{
	struct lnet_peer_ni *lpni;
	struct lnet_msg *msg;
	__u32 payload_length;
	lnet_pid_t dest_pid;
	struct lnet_nid dest_nid;
	struct lnet_nid src_nid;
	bool push = false;
	int for_me;
	__u32 type;
	int rc = 0;
	int cpt;
	time64_t now = ktime_get_seconds();

	LASSERT(!in_interrupt());

	type = hdr->type;
	src_nid = hdr->src_nid;
	dest_nid = hdr->dest_nid;
	dest_pid = hdr->dest_pid;
	payload_length = hdr->payload_length;

	for_me = nid_same(&ni->ni_nid, &dest_nid);
	cpt = lnet_nid2cpt(from_nid, ni);

	CDEBUG(D_NET, "TRACE: %s(%s) <- %s : %s - %s\n",
		libcfs_nidstr(&dest_nid),
		libcfs_nidstr(&ni->ni_nid),
		libcfs_nidstr(&src_nid),
		lnet_msgtyp2str(type),
		(for_me) ? "for me" : "routed");

	switch (type) {
	case LNET_MSG_ACK:
	case LNET_MSG_GET:
		if (payload_length > 0) {
			CERROR("%s, src %s: bad %s payload %d (0 expected)\n",
			       libcfs_nidstr(from_nid),
			       libcfs_nidstr(&src_nid),
			       lnet_msgtyp2str(type), payload_length);
			return -EPROTO;
		}
		break;

	case LNET_MSG_PUT:
	case LNET_MSG_REPLY:
		if (payload_length >
		    (__u32)(for_me ? LNET_MAX_PAYLOAD : LNET_MTU)) {
			CERROR("%s, src %s: bad %s payload %d (%d max expected)\n",
			       libcfs_nidstr(from_nid),
			       libcfs_nidstr(&src_nid),
			       lnet_msgtyp2str(type),
			       payload_length,
			       for_me ? LNET_MAX_PAYLOAD : LNET_MTU);
			return -EPROTO;
		}
		break;

	default:
		CERROR("%s, src %s: Bad message type 0x%x\n",
		       libcfs_nidstr(from_nid),
		       libcfs_nidstr(&src_nid), type);
		return -EPROTO;
	}

	if (!lnet_nid_is_lo(&ni->ni_nid)) {
		if (lnet_nid_is_lo(from_nid) || lnet_nid_is_lo(&dest_nid)) {
			CERROR("%s, src %s: loopback NID in %s header for %s\n",
			       libcfs_nidstr(from_nid), libcfs_nidstr(&src_nid),
			       lnet_msgtyp2str(type), libcfs_nidstr(&dest_nid));
			return -EPROTO;
		}
		if (lnet_nid_is_lo(&src_nid)) {
			/* The sender is the router, not the originator, so
			 * drop the message without faulting the sender.
			 */
			CERROR("%s, src %s: dropping %s with loopback source NID\n",
			       libcfs_nidstr(from_nid), libcfs_nidstr(&src_nid),
			       lnet_msgtyp2str(type));
			goto drop;
		}
	}

	/* Only update net_last_alive for incoming GETs on the reserved portal
	 * (i.e. incoming lnet/discovery pings).
	 * This avoids situations where the router's own traffic results in NI
	 * status changes
	 */
	if (lnet_routing_enabled() && type == LNET_MSG_GET &&
	    hdr->msg.get.ptl_index == LNET_RESERVED_PORTAL &&
	    !lnet_islocalnid(&src_nid) &&
	    ni->ni_net->net_last_alive != now) {
		lnet_ni_lock(ni);
		spin_lock(&ni->ni_net->net_lock);
		ni->ni_net->net_last_alive = now;
		spin_unlock(&ni->ni_net->net_lock);
		push = lnet_ni_set_status_locked(ni, LNET_NI_STATUS_UP);
		lnet_ni_unlock(ni);
	}

	if (push)
		lnet_push_update_to_peers(1);

	/* Regard a bad destination NID as a protocol error.  Senders should
	 * know what they're doing; if they don't they're misconfigured, buggy
	 * or malicious so we chop them off at the knees :) */

	if (!for_me) {
		if (LNET_NID_NET(&dest_nid) == LNET_NID_NET(&ni->ni_nid)) {
			/* should have gone direct */
			CERROR("%s, src %s: Bad dest nid %s (should have been sent direct)\n",
				libcfs_nidstr(from_nid),
				libcfs_nidstr(&src_nid),
				libcfs_nidstr(&dest_nid));
			return -EPROTO;
		}

		if (lnet_islocalnid(&dest_nid)) {
			/* dest is another local NI; sender should have used
			 * this node's NID on its own network */
			CERROR("%s, src %s: Bad dest nid %s (it's my nid but on a different network)\n",
				libcfs_nidstr(from_nid),
				libcfs_nidstr(&src_nid),
				libcfs_nidstr(&dest_nid));
			return -EPROTO;
		}

		if (rdma_req && type == LNET_MSG_GET) {
			CERROR("%s, src %s: Bad optimized GET for %s (final destination must be me)\n",
				libcfs_nidstr(from_nid),
				libcfs_nidstr(&src_nid),
				libcfs_nidstr(&dest_nid));
			return -EPROTO;
		}

		if (lnet_routing_disabled()) {
			CERROR("%s, src %s: Dropping message for %s (routing not enabled)\n",
				libcfs_nidstr(from_nid),
				libcfs_nidstr(&src_nid),
				libcfs_nidstr(&dest_nid));
			goto drop;
		}
	}

	/* Message looks OK; we're not going to return an error, so we MUST
	 * call back lnd_recv() come what may... */

	if (!list_empty(&the_lnet.ln_test_peers) &&	/* normally we don't */
	    fail_peer(&src_nid, 0)) {			/* shall we now? */
		CERROR("%s, src %s: Dropping %s to simulate failure\n",
		       libcfs_nidstr(from_nid), libcfs_nidstr(&src_nid),
		       lnet_msgtyp2str(type));
		goto drop;
	}

	if (!list_empty(&the_lnet.ln_drop_rules) &&
	    lnet_drop_rule_match(hdr, &ni->ni_nid, NULL)) {
		CDEBUG(D_NET,
		       "%s, src %s, dst %s: Dropping %s to simulate silent message loss\n",
		       libcfs_nidstr(from_nid), libcfs_nidstr(&src_nid),
		       libcfs_nidstr(&dest_nid), lnet_msgtyp2str(type));
		goto drop;
	}

	msg = lnet_msg_alloc();
	if (msg == NULL) {
		CERROR("%s, src %s: Dropping %s (out of memory)\n",
		       libcfs_nidstr(from_nid), libcfs_nidstr(&src_nid),
		       lnet_msgtyp2str(type));
		goto drop;
	}

	/* msg zeroed in lnet_msg_alloc; i.e. flags all clear,
	 * pointers NULL etc */

	msg->msg_type = type;
	msg->msg_private = private;
	msg->msg_receiving = 1;
	msg->msg_rdma_get = rdma_req;
	msg->msg_len = msg->msg_wanted = payload_length;
	msg->msg_offset = 0;
	msg->msg_hdr = *hdr;
	/* for building message event */
	msg->msg_from = *from_nid;
	if (!for_me) {
		msg->msg_target.pid = dest_pid;
		msg->msg_target.nid = dest_nid;
		msg->msg_routing = 1;
	}

	lnet_net_lock(cpt);
	lpni = lnet_peerni_by_nid_locked(from_nid, &ni->ni_nid, cpt);
	if (IS_ERR(lpni)) {
		lnet_net_unlock(cpt);
		rc = PTR_ERR(lpni);
		CERROR("%s, src %s: Dropping %s (error %d looking up sender)\n",
		       libcfs_nidstr(from_nid), libcfs_nidstr(&src_nid),
		       lnet_msgtyp2str(type), rc);
		lnet_msg_free(msg);
		if (rc == -ESHUTDOWN)
			/* We are shutting down.  Don't do anything more */
			return rc;
		goto drop;
	}

	/* If this message was forwarded to us from a router then we may need
	 * to update router aliveness or check for an asymmetrical route
	 * (or both)
	 */
	if (((lnet_drop_asym_route && for_me) ||
	     !lpni->lpni_peer_net->lpn_peer->lp_alive) &&
	    LNET_NID_NET(&src_nid) != LNET_NID_NET(from_nid)) {
		__u32 src_net_id = LNET_NID_NET(&src_nid);
		struct lnet_peer *gw = lpni->lpni_peer_net->lpn_peer;
		struct lnet_route *route;
		bool found = false;

		list_for_each_entry(route, &gw->lp_routes, lr_gwlist) {
			if (route->lr_net == src_net_id) {
				found = true;
				/* If we're transitioning the gateway from
				 * dead -> alive, and discovery is disabled
				 * locally or on the gateway, then we need to
				 * update the cached route aliveness for each
				 * route to the src_nid's net.
				 *
				 * Otherwise, we're only checking for
				 * symmetrical route, and we can break the
				 * loop
				 */
				if (!gw->lp_alive &&
				    lnet_is_discovery_disabled(gw))
					lnet_set_route_aliveness(route, true);
				else
					break;
			}
		}
		if (lnet_drop_asym_route && for_me && !found) {
			/* Drop ref taken by lnet_nid2peerni_locked() */
			lnet_peer_ni_decref_locked(lpni);
			lnet_net_unlock(cpt);
			/* we would not use from_nid to route a message to
			 * src_nid
			 * => asymmetric routing detected but forbidden
			 */
			CERROR("%s, src %s: Dropping asymmetrical route %s\n",
			       libcfs_nidstr(from_nid),
			       libcfs_nidstr(&src_nid), lnet_msgtyp2str(type));
			lnet_msg_free(msg);
			goto drop;
		}
		if (!gw->lp_alive) {
			struct lnet_peer_net *lpn;
			struct lnet_peer_ni *lpni2;

			gw->lp_alive = true;
			/* Mark all remote NIs on src_nid's net UP */
			lpn = lnet_peer_get_net_locked(gw, src_net_id);
			if (lpn)
				list_for_each_entry(lpni2, &lpn->lpn_peer_nis,
						    lpni_peer_nis)
					lpni2->lpni_ns_status = LNET_NI_STATUS_UP;
		}
	}

	lpni->lpni_last_alive = now;

	msg->msg_rxpeer = lpni;
	msg->msg_rxni = ni;
	lnet_ni_addref_locked(ni, cpt);
	/* Multi-Rail: Primary NID of source. */
	lnet_peer_primary_nid_locked(&src_nid, &msg->msg_initiator);

	/*
	 * mark the status of this lpni as UP since we received a message
	 * from it. The ping response reports back the ns_status which is
	 * marked on the remote as up or down and we cache it here.
	 */
	if (unlikely(msg->msg_rxpeer->lpni_ns_status != LNET_NI_STATUS_UP)) {
		spin_lock(&msg->msg_rxpeer->lpni_lock);
		msg->msg_rxpeer->lpni_ns_status = LNET_NI_STATUS_UP;
		spin_unlock(&msg->msg_rxpeer->lpni_lock);
	}

	lnet_msg_commit(msg, cpt);

	/* message delay simulation */
	if (unlikely(!list_empty(&the_lnet.ln_delay_rules) &&
		     !CFS_FAIL_CHECK(CFS_FAIL_DELAY_MSG_FORWARD) &&
		     lnet_delay_rule_match_locked(hdr, msg))) {
		lnet_net_unlock(cpt);
		return 0;
	}

	if (!for_me) {
		rc = lnet_parse_forward_locked(ni, msg);
		lnet_net_unlock(cpt);

		if (rc < 0)
			goto free_drop;

		if (rc == LNET_CREDIT_OK) {
			lnet_ni_recv(ni, msg->msg_private, msg, 0,
				     0, payload_length, payload_length);
		}
		return 0;
	}

	lnet_net_unlock(cpt);

	rc = lnet_parse_local(ni, msg);
	if (rc != 0)
		goto free_drop;
	return 0;

 free_drop:
	LASSERT(msg->msg_md == NULL);
	lnet_finalize(msg, rc);

 drop:
	lnet_drop_message(ni, cpt, private, payload_length, type);
	return 0;
}
EXPORT_SYMBOL(lnet_parse);

void
lnet_drop_delayed_msg_list(struct list_head *head, char *reason)
{
	struct lnet_msg	*msg;

	while ((msg = list_first_entry_or_null(head, struct lnet_msg,
					       msg_list)) != NULL) {
		struct lnet_processid id = {};

		list_del(&msg->msg_list);

		id.nid = msg->msg_hdr.src_nid;
		id.pid = msg->msg_hdr.src_pid;

		LASSERT(msg->msg_md == NULL);
		LASSERT(msg->msg_rx_delayed);
		LASSERT(msg->msg_rxpeer != NULL);
		LASSERT(msg->msg_hdr.type == LNET_MSG_PUT);

		CWARN("Dropping delayed PUT from %s portal %d match %llu offset %d length %d: %s\n",
		      libcfs_idstr(&id),
		      msg->msg_hdr.msg.put.ptl_index,
		      msg->msg_hdr.msg.put.match_bits,
		      msg->msg_hdr.msg.put.offset,
		      msg->msg_hdr.payload_length, reason);

		/* NB I can't drop msg's ref on msg_rxpeer until after I've
		 * called lnet_drop_message(), so I just hang onto msg as well
		 * until that's done */

		lnet_drop_message(msg->msg_rxni, msg->msg_rx_cpt,
				  msg->msg_private, msg->msg_len,
				  msg->msg_type);

		msg->msg_no_resend = true;
		/*
		 * NB: message will not generate event because w/o attached MD,
		 * but we still should give error code so lnet_msg_decommit()
		 * can skip counters operations and other checks.
		 */
		lnet_finalize(msg, -ENOENT);
	}
}

void
lnet_recv_delayed_msg_list(struct list_head *head)
{
	struct lnet_msg	*msg;

	while ((msg = list_first_entry_or_null(head, struct lnet_msg,
					       msg_list)) != NULL) {
		struct lnet_processid id;

		list_del(&msg->msg_list);

		/* md won't disappear under me, since each msg
		 * holds a ref on it */

		id.nid = msg->msg_hdr.src_nid;
		id.pid = msg->msg_hdr.src_pid;

		LASSERT(msg->msg_rx_delayed);
		LASSERT(msg->msg_md != NULL);
		LASSERT(msg->msg_rxpeer != NULL);
		LASSERT(msg->msg_rxni != NULL);
		LASSERT(msg->msg_hdr.type == LNET_MSG_PUT);

		CDEBUG(D_NET, "Resuming delayed PUT from %s portal %d match %llu offset %d length %d.\n",
			libcfs_idstr(&id), msg->msg_hdr.msg.put.ptl_index,
			msg->msg_hdr.msg.put.match_bits,
			msg->msg_hdr.msg.put.offset,
			msg->msg_hdr.payload_length);

		lnet_recv_put(msg->msg_rxni, msg);
	}
}

static void
lnet_attach_rsp_tracker(struct lnet_rsp_tracker *rspt, int cpt,
			struct lnet_libmd *md, struct lnet_handle_md mdh)
{
	s64 timeout_ns;
	struct lnet_rsp_tracker *local_rspt;
	ktime_t now;

	/*
	 * MD has a refcount taken by message so it's not going away.
	 * The MD however can be looked up. We need to secure the access
	 * to the md_rspt_ptr by taking the res_lock.
	 * The rspt can be accessed without protection up to when it gets
	 * added to the list.
	 */

	now = ktime_get();
	lnet_res_lock(cpt);
	local_rspt = md->md_rspt_ptr;
	timeout_ns = lnet_transaction_timeout * NSEC_PER_SEC;
	if (local_rspt != NULL) {
		/*
		 * we already have an rspt attached to the md, so we'll
		 * update the deadline on that one.
		 */
		lnet_rspt_free(rspt, cpt);
	} else {
		/* new md */
		rspt->rspt_mdh = mdh;
		rspt->rspt_cpt = cpt;
		/* store the rspt so we can access it when we get the REPLY */
		md->md_rspt_ptr = rspt;
		rspt->rspt_start = now;
		local_rspt = rspt;
	}
	local_rspt->rspt_deadline = ktime_add_ns(now, timeout_ns);

	/*
	 * add to the list of tracked responses. It's added to tail of the
	 * list in order to expire all the older entries first.
	 * The queue is protected by the resource lock, already held here.
	 */
	list_move_tail(&local_rspt->rspt_on_list, the_lnet.ln_mt_rstq[cpt]);
	lnet_res_unlock(cpt);
}

/**
 * LNetPut() - Initiate an asynchronous PUT operation.
 * @self: Indicates the NID of a local interface through which to send
 *        the PUT request. Use LNET_NID_ANY to let LNet choose one by itself.
 * @mdh: A handle for the MD that describes the memory to be sent. The MD
 *       must be "free floating" (See LNetMDBind()).
 * @ack: Controls whether an acknowledgment is requested.
 *       Acknowledgments are only sent when they are requested by the initiating
 *       process and the target MD enables them.
 * @target: A process identifier for the target process.
 * @portal: The index in the @target's portal table.
 * @match_bits: The match bits to use for MD selection at the target process.
 * @offset: The offset into the target MD (only used when the target
 *          MD has the LNET_MD_MANAGE_REMOTE option set).
 * @hdr_data: 64 bits of user data that can be included in the message
 *            header. This data is written to an event queue entry at the
 *            target if an EQ is present on the matching MD.
 * @flags: %LNET_SEND_URGENT to send without taking or waiting for LNet tx
 *         credits on this node, see enum lnet_send_flags.
 *
 * There are several events associated with a PUT: completion of the send on
 * the initiator node (LNET_EVENT_SEND), and when the send completes
 * successfully, the receipt of an acknowledgment (LNET_EVENT_ACK) indicating
 * that the operation was accepted by the target. The event LNET_EVENT_PUT is
 * used at the target node to indicate the completion of incoming data
 * delivery.
 *
 * The local events will be logged in the EQ associated with the MD pointed to
 * by @mdh handle. Using a MD without an associated EQ results in these
 * events being discarded. In this case, the caller must have another
 * mechanism (e.g., a higher level protocol) for determining when it is safe
 * to modify the memory region associated with the MD.
 *
 * Note that LNet does not guarantee the order of LNET_EVENT_SEND and
 * LNET_EVENT_ACK, though intuitively ACK should happen after SEND.
 *
 * see struct lnet_event::hdr_data and lnet_event_kind_t.
 *
 * Return:
 * * %0 Success, and only in this case events will be generated and logged to
 *      EQ (if it exists).
 * * %-EIO    Simulated failure.
 * * %-ENOMEM Memory allocation failure.
 * * %-ENOENT Invalid MD object.
 */
int
LNetPut(struct lnet_nid *self, struct lnet_handle_md mdh,
	enum lnet_ack_req ack, struct lnet_processid *target,
	unsigned int portal, __u64 match_bits, unsigned int offset,
	__u64 hdr_data, unsigned int flags)
{
	struct lnet_msg *msg;
	struct lnet_libmd *md;
	int cpt;
	int rc;
	struct lnet_rsp_tracker *rspt = NULL;

	LASSERT(the_lnet.ln_refcount > 0);

	if (!list_empty(&the_lnet.ln_test_peers) &&	/* normally we don't */
	    fail_peer(&target->nid, 1)) {		/* shall we now? */
		CERROR("Dropping PUT to %s: simulated failure\n",
		       libcfs_idstr(target));
		return -EIO;
	}

	msg = lnet_msg_alloc();
	if (msg == NULL) {
		CERROR("Dropping PUT to %s: ENOMEM on struct lnet_msg\n",
		       libcfs_idstr(target));
		return -ENOMEM;
	}
	msg->msg_vmflush = !!(current->flags & PF_MEMALLOC);
	msg->msg_recovery = !!(flags & LNET_SEND_RECOVERY);
	msg->msg_urgent = !!(flags & LNET_SEND_URGENT);

	cpt = lnet_cpt_of_cookie(mdh.cookie);

	if (ack == LNET_ACK_REQ) {
		rspt = lnet_rspt_alloc(cpt);
		if (!rspt) {
			CERROR("Dropping PUT to %s: ENOMEM on response tracker\n",
				libcfs_idstr(target));
			lnet_msg_free(msg);
			return -ENOMEM;
		}
		INIT_LIST_HEAD(&rspt->rspt_on_list);
	}

	lnet_res_lock(cpt);

	md = lnet_handle2md(&mdh);
	if (md == NULL || md->md_threshold == 0 || md->md_me != NULL) {
		CERROR("Dropping PUT (%llu:%d:%s): MD (%d) invalid\n",
		       match_bits, portal, libcfs_idstr(target),
		       md == NULL ? -1 : md->md_threshold);
		if (md != NULL && md->md_me != NULL)
			CERROR("Source MD also attached to portal %d\n",
			       md->md_me->me_portal);
		lnet_res_unlock(cpt);

		if (rspt)
			lnet_rspt_free(rspt, cpt);

		lnet_msg_free(msg);
		return -ENOENT;
	}

	CDEBUG(D_NET, "%s -> %s\n", __func__, libcfs_idstr(target));

	lnet_msg_attach_md(msg, md, 0, 0);

	lnet_prep_send(msg, LNET_MSG_PUT, target, 0, md->md_length);

	msg->msg_hdr.msg.put.match_bits = cpu_to_le64(match_bits);
	msg->msg_hdr.msg.put.ptl_index = cpu_to_le32(portal);
	msg->msg_hdr.msg.put.offset = cpu_to_le32(offset);
	msg->msg_hdr.msg.put.hdr_data = hdr_data;

	/* NB handles only looked up by creator (no flips) */
	if (ack == LNET_ACK_REQ) {
		msg->msg_hdr.msg.put.ack_wmd.wh_interface_cookie =
			the_lnet.ln_interface_cookie;
		msg->msg_hdr.msg.put.ack_wmd.wh_object_cookie =
			md->md_lh.lh_cookie;
		md->md_flags |= LNET_MD_FLAG_ACK_REQ;
	} else {
		msg->msg_hdr.msg.put.ack_wmd.wh_interface_cookie =
			LNET_WIRE_HANDLE_COOKIE_NONE;
		msg->msg_hdr.msg.put.ack_wmd.wh_object_cookie =
			LNET_WIRE_HANDLE_COOKIE_NONE;
	}

	lnet_res_unlock(cpt);

	lnet_build_msg_event(msg, LNET_EVENT_SEND);

	if (rspt && lnet_response_tracking_enabled(LNET_MSG_PUT,
						   md->md_options))
		lnet_attach_rsp_tracker(rspt, cpt, md, mdh);
	else if (rspt)
		lnet_rspt_free(rspt, cpt);

	if (CFS_FAIL_CHECK_ORSET(CFS_FAIL_PTLRPC_OST_BULK_CB2,
				 CFS_FAIL_ONCE))
		rc = -EIO;
	else
		rc = lnet_send(self, msg, NULL);

	if (rc != 0) {
		CNETERR("Error sending PUT to %s: %d\n",
			libcfs_idstr(target), rc);
		msg->msg_no_resend = true;
		lnet_finalize(msg, rc);
	}

	/* completion will be signalled by an event */
	return 0;
}
EXPORT_SYMBOL(LNetPut);

/*
 * The LND can DMA direct to the GET md (i.e. no REPLY msg).  This
 * returns a msg for the LND to pass to lnet_finalize() when the sink
 * data has been received.
 *
 * CAVEAT EMPTOR: 'getmsg' is the original GET, which is freed when
 * lnet_finalize() is called on it, so the LND must call this first
 */
struct lnet_msg *
lnet_create_reply_msg(struct lnet_ni *ni, struct lnet_msg *getmsg)
{
	struct lnet_msg	*msg = lnet_msg_alloc();
	struct lnet_libmd *getmd = getmsg->msg_md;
	struct lnet_processid *peer_id = &getmsg->msg_target;
	int cpt;

	LASSERT(!getmsg->msg_target_is_router);
	LASSERT(!getmsg->msg_routing);

	if (msg == NULL) {
		CERROR("%s: Dropping REPLY from %s: can't allocate msg\n",
		       libcfs_nidstr(&ni->ni_nid), libcfs_idstr(peer_id));
		goto drop;
	}

	cpt = lnet_cpt_of_cookie(getmd->md_lh.lh_cookie);
	lnet_res_lock(cpt);

	LASSERT(getmd->md_refcount > 0);

	if (getmd->md_threshold == 0) {
		CERROR("%s: Dropping REPLY from %s for inactive MD %p\n",
			libcfs_nidstr(&ni->ni_nid), libcfs_idstr(peer_id),
			getmd);
		lnet_res_unlock(cpt);
		goto drop;
	}

	LASSERT(getmd->md_offset == 0);

	CDEBUG(D_NET, "%s: Reply from %s md %p\n",
	       libcfs_nidstr(&ni->ni_nid), libcfs_idstr(peer_id), getmd);

	/* setup information for lnet_build_msg_event */
	msg->msg_initiator =
		getmsg->msg_txpeer->lpni_peer_net->lpn_peer->lp_primary_nid;
	msg->msg_from = peer_id->nid;
	msg->msg_type = LNET_MSG_GET; /* flag this msg as an "optimized" GET */
	msg->msg_hdr.src_nid = peer_id->nid;
	msg->msg_hdr.payload_length = getmd->md_length;
	msg->msg_receiving = 1; /* required by lnet_msg_attach_md */

	lnet_msg_attach_md(msg, getmd, getmd->md_offset, getmd->md_length);
	lnet_res_unlock(cpt);

	cpt = lnet_nid2cpt(&peer_id->nid, ni);

	lnet_net_lock(cpt);
	lnet_msg_commit(msg, cpt);
	lnet_net_unlock(cpt);

	lnet_build_msg_event(msg, LNET_EVENT_REPLY);

	return msg;

 drop:
	cpt = lnet_nid2cpt(&peer_id->nid, ni);

	lnet_net_lock(cpt);
	lnet_incr_stats(&ni->ni_stats, LNET_MSG_GET, LNET_STATS_TYPE_DROP);
	the_lnet.ln_counters[cpt]->lct_common.lcc_drop_count++;
	the_lnet.ln_counters[cpt]->lct_common.lcc_drop_length +=
		getmd->md_length;
	lnet_net_unlock(cpt);

	if (msg != NULL)
		lnet_msg_free(msg);

	return NULL;
}
EXPORT_SYMBOL(lnet_create_reply_msg);

void
lnet_set_reply_msg_len(struct lnet_ni *ni, struct lnet_msg *reply,
		       unsigned int len)
{
	/* Set the REPLY length, now the RDMA that elides the REPLY message has
	 * completed and I know it. */
	LASSERT(reply != NULL);
	LASSERT(reply->msg_type == LNET_MSG_GET);
	LASSERT(reply->msg_ev.type == LNET_EVENT_REPLY);

	/* NB I trusted my peer to RDMA.  If she tells me she's written beyond
	 * the end of my buffer, I might as well be dead. */
	LASSERT(len <= reply->msg_ev.mlength);

	reply->msg_ev.mlength = len;
}
EXPORT_SYMBOL(lnet_set_reply_msg_len);

/**
 * LNetGet() - Initiate an asynchronous GET operation.
 * @self: Indicates the NID of a local interface through which to send
 *        the PUT request. Use LNET_NID_ANY to let LNet choose one by itself.
 * @mdh: A handle for the MD that describes the memory to be sent. The MD
 *       must be "free floating" (See LNetMDBind()).
 * @target: A process identifier for the target process.
 * @portal: The index in the @target's portal table.
 * @match_bits: The match bits to use for MD selection at the target process.
 * @offset: The offset into the target MD (only used when the target
 *          MD has the LNET_MD_MANAGE_REMOTE option set).
 * @flags: %LNET_SEND_RECOVERY for a health recovery ping,
 *         %LNET_SEND_URGENT to send without taking or waiting for LNet tx
 *         credits on this node, see enum lnet_send_flags.
 *
 * On the initiator node, an LNET_EVENT_SEND is logged when the GET request
 * is sent, and an LNET_EVENT_REPLY is logged when the data returned from
 * the target node in the REPLY has been written to local MD.
 *
 * On the target node, an LNET_EVENT_GET is logged when the GET request
 * arrives and is accepted into a MD.
 *
 * Return:
 * * %0 Success, and only in this case events will be generated and logged to EQ
 *      (if it exists) of the MD.
 * * %-EIO Simulated failure.
 * * %-ENOMEM Memory allocation failure.
 * * %-ENOENT Invalid MD object.
 */
int
LNetGet(struct lnet_nid *self, struct lnet_handle_md mdh,
	struct lnet_processid *target, unsigned int portal,
	__u64 match_bits, unsigned int offset, unsigned int flags)
{
	struct lnet_msg *msg;
	struct lnet_libmd *md;
	struct lnet_rsp_tracker *rspt;
	int cpt;
	int rc;

	LASSERT(the_lnet.ln_refcount > 0);

	if (!list_empty(&the_lnet.ln_test_peers) &&	/* normally we don't */
	    fail_peer(&target->nid, 1))		/* shall we now? */
	{
		CERROR("Dropping GET to %s: simulated failure\n",
		       libcfs_idstr(target));
		return -EIO;
	}

	msg = lnet_msg_alloc();
	if (!msg) {
		CERROR("Dropping GET to %s: ENOMEM on struct lnet_msg\n",
		       libcfs_idstr(target));
		return -ENOMEM;
	}

	cpt = lnet_cpt_of_cookie(mdh.cookie);

	rspt = lnet_rspt_alloc(cpt);
	if (!rspt) {
		CERROR("Dropping GET to %s: ENOMEM on response tracker\n",
		       libcfs_idstr(target));
		lnet_msg_free(msg);
		return -ENOMEM;
	}
	INIT_LIST_HEAD(&rspt->rspt_on_list);

	msg->msg_recovery = !!(flags & LNET_SEND_RECOVERY);
	msg->msg_urgent = !!(flags & LNET_SEND_URGENT);

	lnet_res_lock(cpt);

	md = lnet_handle2md(&mdh);
	if (md == NULL || md->md_threshold == 0 || md->md_me != NULL) {
		CERROR("Dropping GET (%llu:%d:%s): MD (%d) invalid\n",
		       match_bits, portal, libcfs_idstr(target),
		       md == NULL ? -1 : md->md_threshold);
		if (md != NULL && md->md_me != NULL)
			CERROR("REPLY MD also attached to portal %d\n",
			       md->md_me->me_portal);

		lnet_res_unlock(cpt);

		lnet_msg_free(msg);
		lnet_rspt_free(rspt, cpt);
		return -ENOENT;
	}

	CDEBUG(D_NET, "%s -> %s\n", __func__, libcfs_idstr(target));

	lnet_msg_attach_md(msg, md, 0, 0);

	lnet_prep_send(msg, LNET_MSG_GET, target, 0, 0);

	msg->msg_hdr.msg.get.match_bits = cpu_to_le64(match_bits);
	msg->msg_hdr.msg.get.ptl_index = cpu_to_le32(portal);
	msg->msg_hdr.msg.get.src_offset = cpu_to_le32(offset);
	msg->msg_hdr.msg.get.sink_length = cpu_to_le32(md->md_length);

	/* NB handles only looked up by creator (no flips) */
	msg->msg_hdr.msg.get.return_wmd.wh_interface_cookie =
		the_lnet.ln_interface_cookie;
	msg->msg_hdr.msg.get.return_wmd.wh_object_cookie =
		md->md_lh.lh_cookie;
	md->md_flags |= LNET_MD_FLAG_GET_SENT;

	lnet_res_unlock(cpt);

	lnet_build_msg_event(msg, LNET_EVENT_SEND);

	if (lnet_response_tracking_enabled(LNET_MSG_GET, md->md_options))
		lnet_attach_rsp_tracker(rspt, cpt, md, mdh);
	else
		lnet_rspt_free(rspt, cpt);

	rc = lnet_send(self, msg, NULL);
	if (rc < 0) {
		CNETERR("Error sending GET to %s: %d\n",
			libcfs_idstr(target), rc);
		msg->msg_no_resend = true;
		lnet_finalize(msg, rc);
	}

	/* completion will be signalled by an event */
	return 0;
}
EXPORT_SYMBOL(LNetGet);

/**
 * LNetDist() - Calculate distance to node at @dstnid.
 * @dstnid: Target NID.
 * @srcnid: If not NULL, NID of local interface to reach @dstnid is saved here.
 * @orderp: If not NULL, order of route to reach @dstnid is saved here.
 *
 * Return:
 * * %0 If @dstnid belongs to a local interface, and reserved option
 *      local_nid_dist_zero is set, which is the default.
 * * %positives Distance to target NID, i.e. number of hops plus one.
 * * %-EHOSTUNREACH If @dstnid is not reachable.
 */
int
LNetDist(struct lnet_nid *dstnid, struct lnet_nid *srcnid, __u32 *orderp)
{
	struct lnet_ni *ni = NULL;
	struct lnet_remotenet *rnet;
	__u32 dstnet = LNET_NID_NET(dstnid);
	int hops;
	int cpt;
	__u32 order = 2;
	struct list_head *rn_list;
	struct lnet_ni *matched_dstnet = NULL;

	/* if !local_nid_dist_zero, I don't return a distance of 0 ever
	 * (when lustre sees a distance of 0, it substitutes 0@lo), so I
	 * keep order 0 free for 0@lo and order 1 free for a local NID
	 * match
	 * WARNING: dstnid and srcnid might point to same place.
	 * Don't set *srcnid until late.
	 */

	LASSERT(the_lnet.ln_refcount > 0);

	cpt = lnet_net_lock_current();

	while ((ni = lnet_get_next_ni_locked(NULL, ni))) {
		if (nid_same(&ni->ni_nid, dstnid)) {
			if (orderp != NULL) {
				if (nid_is_lo0(dstnid))
					*orderp = 0;
				else
					*orderp = 1;
			}
			if (srcnid)
				*srcnid = *dstnid;
			lnet_net_unlock(cpt);

			return local_nid_dist_zero ? 0 : 1;
		}

		if (!matched_dstnet && LNET_NID_NET(&ni->ni_nid) == dstnet) {
			matched_dstnet = ni;
			/* We matched the destination net, but we may have
			 * additional local NIs to inspect.
			 *
			 * We record the order as appropriate, but
			 * they may be overwritten if we match local NI above.
			 */

			if (orderp) {
				/* Check if ni was originally created in
				 * current net namespace.
				 * If not, assign order above 0xffff0000,
				 * to make this ni not a priority.
				 */
				if (current->nsproxy &&
				    !net_eq(ni->ni_net_ns,
					    current->nsproxy->net_ns))
					*orderp = order + 0xffff0000;
				else
					*orderp = order;
			}
		}

		order++;
	}

	if (matched_dstnet) {
		if (srcnid)
			*srcnid = matched_dstnet->ni_nid;
		lnet_net_unlock(cpt);
		return 1;
	}

	rn_list = lnet_net2rnethash(dstnet);
	list_for_each_entry(rnet, rn_list, lrn_list) {
		if (rnet->lrn_net == dstnet) {
			struct lnet_route *route;
			struct lnet_route *shortest = NULL;
			__u32 shortest_hops = LNET_UNDEFINED_HOPS;
			__u32 route_hops;

			LASSERT(!list_empty(&rnet->lrn_routes));

			list_for_each_entry(route, &rnet->lrn_routes,
					    lr_list) {
				route_hops = route->lr_hops;
				if (route_hops == LNET_UNDEFINED_HOPS)
					route_hops = 1;
				if (shortest == NULL ||
				    route_hops < shortest_hops) {
					shortest = route;
					shortest_hops = route_hops;
				}
			}

			LASSERT(shortest != NULL);
			hops = shortest_hops;
			if (srcnid) {
				struct lnet_net *net;

				net = lnet_get_net_locked(shortest->lr_lnet);
				LASSERT(net);
				ni = lnet_get_next_ni_locked(net, NULL);
				*srcnid = ni->ni_nid;
			}
			if (orderp != NULL)
				*orderp = order;
			lnet_net_unlock(cpt);
			return hops + 1;
		}
		order++;
	}

	lnet_net_unlock(cpt);
	return -EHOSTUNREACH;
}
EXPORT_SYMBOL(LNetDist);

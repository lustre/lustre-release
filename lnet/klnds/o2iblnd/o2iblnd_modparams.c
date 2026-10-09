// SPDX-License-Identifier: GPL-2.0

/* Copyright (c) 2007, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2012, 2017, Intel Corporation.
 */

/* This file is part of Lustre, http://www.lustre.org/
 *
 * Author: Eric Barton <eric@bartonsoftware.com>
 */

#include "o2iblnd.h"

#define CURRENT_LND_VERSION 1

static int service = 987;
module_param(service, int, 0444);
MODULE_PARM_DESC(service, "service number (within RDMA_PS_TCP)");

static int cksum;
module_param(cksum, int, 0644);
MODULE_PARM_DESC(cksum, "set non-zero to enable message (not RDMA) checksums");

static int timeout = IBLND_TIMEOUT_DEFAULT;
module_param(timeout, int, 0644);
MODULE_PARM_DESC(timeout, "timeout (seconds)");

/* Number of threads in each scheduler pool which is percpt,
 * we will estimate reasonable value based on CPUs if it's set to zero. */
static int nscheds;
module_param(nscheds, int, 0444);
MODULE_PARM_DESC(nscheds, "number of threads in each scheduler pool");

static unsigned int conns_per_peer = 1;
module_param(conns_per_peer, uint, 0444);
MODULE_PARM_DESC(conns_per_peer, "number of connections per peer");

/* NB: this value is shared by all CPTs, it can grow at runtime */
static int ntx = 512;
module_param(ntx, int, 0444);
MODULE_PARM_DESC(ntx, "# of message descriptors allocated for each pool");

/* NB: this value is shared by all CPTs */
static int credits = DEFAULT_CREDITS;
module_param(credits, int, 0444);
MODULE_PARM_DESC(credits, "# concurrent sends");

static int peer_credits = DEFAULT_PEER_CREDITS;
module_param(peer_credits, int, 0444);
MODULE_PARM_DESC(peer_credits, "# concurrent sends to 1 peer");

static int peer_credits_hiw;
module_param(peer_credits_hiw, int, 0444);
MODULE_PARM_DESC(peer_credits_hiw, "when eagerly to return credits");

static int peer_buffer_credits;
module_param(peer_buffer_credits, int, 0444);
MODULE_PARM_DESC(peer_buffer_credits, "# per-peer router buffer credits");

static int peer_timeout = DEFAULT_PEER_TIMEOUT;
module_param(peer_timeout, int, 0444);
MODULE_PARM_DESC(peer_timeout, "Seconds without aliveness news to declare peer dead (<=0 to disable)");

static char *ipif_name = "ib0";
module_param(ipif_name, charp, 0444);
MODULE_PARM_DESC(ipif_name, "IPoIB interface name");

static int retry_count = 5;
module_param(retry_count, int, 0644);
MODULE_PARM_DESC(retry_count, "Number of times to retry connection operations");

static int rnr_retry_count = 6;
module_param(rnr_retry_count, int, 0644);
MODULE_PARM_DESC(rnr_retry_count, "RNR retransmissions");

static int keepalive = 100;
module_param(keepalive, int, 0644);
MODULE_PARM_DESC(keepalive, "Idle time in seconds before sending a keepalive");

static int ib_mtu;
module_param(ib_mtu, int, 0444);
MODULE_PARM_DESC(ib_mtu, "IB MTU 256/512/1024/2048/4096");

static int concurrent_sends;
module_param(concurrent_sends, int, 0444);
MODULE_PARM_DESC(concurrent_sends, "send work-queue sizing");

static int use_fastreg_gaps;
module_param(use_fastreg_gaps, int, 0444);
MODULE_PARM_DESC(use_fastreg_gaps, "Enable discontiguous fastreg fragment support. Expect performance drop");

/* NIC-local bounce pool: stage an inbound bulk read whose sink is NUMA-remote
 * from the HCA through HCA-local pages, paying a CPU copy for the last hop.
 */
static int bounce_enable;

/* Writable so an operator can disable bouncing on a running client. Enabling
 * takes effect at the next device bringup (a module load or a dev_failover
 * sweep), since the per-HCA pool is allocated there.
 *
 * Validate before the store, not after, so a concurrent reader never observes
 * a value outside the tri-state.
 *
 * Return: -EINVAL on a value outside the tri-state, with the tunable
 * unchanged, so every read site sees a valid tri-state and a typo is visible
 * to whoever wrote it.
 */
static int
kiblnd_bounce_enable_set(const char *val, const struct kernel_param *kp)
{
	int v;
	int rc;

	rc = kstrtoint(val, 0, &v);
	if (rc != 0)
		return rc;
	if (v < KIBLND_BOUNCE_OFF || v > KIBLND_BOUNCE_FORCE) {
		CWARN("o2iblnd: bounce_enable=%d is not one of 0=off, 1=auto, 2=force: rc = %d\n",
		      v, -EINVAL);
		return -EINVAL;
	}
	*(int *)kp->arg = v;
	return 0;
}

static const struct kernel_param_ops kiblnd_bounce_enable_ops = {
	.set = kiblnd_bounce_enable_set,
	.get = param_get_int,
};
module_param_cb(bounce_enable, &kiblnd_bounce_enable_ops, &bounce_enable, 0644);
MODULE_PARM_DESC(bounce_enable,
		 "NIC-local bounce pool: 0=off (default), 1=auto (on when the sink is a NUMA hop from the HCA and the HCA cannot write with PCIe relaxed ordering), 2=force (always on, allocate even on single-socket). A write to 0 disables bouncing at once. Enabling, or raising auto to force, takes effect at the next device bringup: a module load, or a dev_failover sweep.");

static int bounce_pool_mb = 64;
module_param(bounce_pool_mb, int, 0444);
MODULE_PARM_DESC(bounce_pool_mb,
		 "bounce pool size per o2ib interface, MiB (a card with two configured interfaces gets one pool each)");

static int bounce_min_nob = 65536;
module_param(bounce_min_nob, int, 0644);
MODULE_PARM_DESC(bounce_min_nob,
		 "min transfer size to consider bouncing, bytes (below this a copy + FastReg costs more than the cross-socket DMA it replaces)");

static int bounce_scrub = 1;
module_param(bounce_scrub, int, 0644);
MODULE_PARM_DESC(bounce_scrub,
		 "zero bounce slots between transfers so a short-writing peer can't read residual (default on; disable only on a trusted fabric). A slot parked while it was off keeps its contents; turning it back on scrubs each such slot before the pool hands it out again.");

/* max_active of the per-HCA-CPT copy-out workqueue. One cross-socket memcpy
 * per core saturates the slot at a low concurrency, so the default is small;
 * the workqueues are built at NI bringup, so a change takes effect on reload.
 */
static int bounce_copyout_max_active = 2;
module_param(bounce_copyout_max_active, int, 0444);
MODULE_PARM_DESC(bounce_copyout_max_active,
		 "concurrent copy-out workers per HCA CPT (default 2; 1 serializes)");

/* For modern kernels we default map_on_demand to 1 and not allow
 * it to be set to 0, since there is no longer support for global memory
 * regions. Behavior:
 *  1. Default the number of fragments to IBLND_MAX_RDMA_FRAGS
 *  2. Create FMR/FastReg pools
 *  3. Negotiate the supported number of fragments per connection
 *  4. Look at the comments in kiblnd_fmr_map_tx() for an explanation of
 *     the behavior when transmit with GAPS verses contiguous.
 */
static int map_on_demand = true;
module_param(map_on_demand, int, 0444);
MODULE_PARM_DESC(map_on_demand, "map on demand (obsolete)");

/* NB: this value is shared by all CPTs, it can grow at runtime */
static int fmr_pool_size = 512;
module_param(fmr_pool_size, int, 0444);
MODULE_PARM_DESC(fmr_pool_size, "size of fmr pool on each CPT (>= ntx / 4)");

/* NB: this value is shared by all CPTs, it can grow at runtime */
static int fmr_flush_trigger = 384;
module_param(fmr_flush_trigger, int, 0444);
MODULE_PARM_DESC(fmr_flush_trigger, "# dirty FMRs that triggers pool flush");

static int fmr_cache = 1;
module_param(fmr_cache, int, 0444);
MODULE_PARM_DESC(fmr_cache, "non-zero to enable FMR caching");

/*
 * 0: disable failover
 * 1: enable failover if necessary
 * 2: force to failover (for debug)
 */
static int dev_failover;
module_param(dev_failover, int, 0444);
MODULE_PARM_DESC(dev_failover, "HCA failover for bonding (0 off, 1 on, other values reserved). LNet always rebuilds a removed HCA");

static int require_privileged_port;
module_param(require_privileged_port, int, 0644);
MODULE_PARM_DESC(require_privileged_port, "require privileged port when accepting connection");

static int use_privileged_port = 1;
module_param(use_privileged_port, int, 0644);
MODULE_PARM_DESC(use_privileged_port, "use privileged port when initiating connection");

static unsigned int wrq_sge = 2;
module_param(wrq_sge, uint, 0444);
MODULE_PARM_DESC(wrq_sge, "# scatter/gather element per work request");

static int tos = -1;
static int param_set_tos(const char *val, const struct kernel_param *kp);
static const struct kernel_param_ops param_ops_tos = {
	.set = param_set_tos,
	.get = param_get_int,
};

#define param_check_tos(name, p) \
	__param_check(name, p, int)
module_param(tos, tos, 0444);
MODULE_PARM_DESC(tos, "Set the type of service (=-1 to disable)");

struct kib_tunables kiblnd_tunables = {
	.kib_dev_failover	= &dev_failover,
	.kib_service		= &service,
	.kib_cksum		= &cksum,
	.kib_timeout		= &timeout,
	.kib_keepalive		= &keepalive,
	.kib_default_ipif	= &ipif_name,
	.kib_retry_count	= &retry_count,
	.kib_rnr_retry_count	= &rnr_retry_count,
	.kib_ib_mtu		= &ib_mtu,
	.kib_require_priv_port	= &require_privileged_port,
	.kib_use_priv_port	= &use_privileged_port,
	.kib_nscheds		= &nscheds,
	.kib_wrq_sge		= &wrq_sge,
	.kib_use_fastreg_gaps	= &use_fastreg_gaps,
	.kib_bounce_enable	= &bounce_enable,
	.kib_bounce_pool_mb	= &bounce_pool_mb,
	.kib_bounce_min_nob	= &bounce_min_nob,
	.kib_bounce_scrub	= &bounce_scrub,
	.kib_bounce_copyout_max_active = &bounce_copyout_max_active,
};

struct lnet_ioctl_config_o2iblnd_tunables kib_default_tunables;

static int param_set_tos(const char *val, const struct kernel_param *kp)
{
	int rc, t;

	if (!val)
		return -EINVAL;

	rc = kstrtoint(val, 0, &t);
	if (rc)
		return rc;

	if (t < -1 || t > 0xff)
		return -ERANGE;

	*((int *)kp->arg) = t;

	return 0;
}

/* # messages/RDMAs in-flight */
int
kiblnd_msg_queue_size(int version, struct lnet_ni *ni)
{
	if (version == IBLND_MSG_VERSION_1)
		return IBLND_MSG_QUEUE_SIZE_V1;
	else if (ni)
		return ni->ni_net->net_tunables.lct_peer_tx_credits;
	else
		return peer_credits;
}

int
kiblnd_tunables_setup(struct lnet_lnd_tunables *lnd_tunables,
		      struct lnet_ioctl_config_lnd_cmn_tunables *net_tunables)
{
	struct lnet_ioctl_config_o2iblnd_tunables *tunables;

	tunables = &lnd_tunables->lnd_tun_u.lnd_o2ib;
	/* Current API version */
	tunables->lnd_version = CURRENT_LND_VERSION;

	if (*kiblnd_tunables.kib_ib_mtu &&
	    ib_mtu_enum_to_int(ib_mtu_int_to_enum(*kiblnd_tunables.kib_ib_mtu)) !=
	    *kiblnd_tunables.kib_ib_mtu) {
		CERROR("Invalid ib_mtu %d, expected 256/512/1024/2048/4096\n",
		       *kiblnd_tunables.kib_ib_mtu);
		return -EINVAL;
	}

	if (net_tunables->lct_peer_timeout == -1)
		net_tunables->lct_peer_timeout = peer_timeout;

	if (net_tunables->lct_max_tx_credits == -1)
		net_tunables->lct_max_tx_credits = credits;

	if (net_tunables->lct_peer_tx_credits == -1)
		net_tunables->lct_peer_tx_credits = peer_credits;

	if (net_tunables->lct_peer_rtr_credits == -1)
		net_tunables->lct_peer_rtr_credits = peer_buffer_credits;

	if (net_tunables->lct_peer_tx_credits < IBLND_CREDITS_DEFAULT)
		net_tunables->lct_peer_tx_credits = IBLND_CREDITS_DEFAULT;

	if (net_tunables->lct_peer_tx_credits > IBLND_CREDITS_MAX)
		net_tunables->lct_peer_tx_credits = IBLND_CREDITS_MAX;

	if (net_tunables->lct_peer_tx_credits >
	    net_tunables->lct_max_tx_credits)
		net_tunables->lct_peer_tx_credits =
			net_tunables->lct_max_tx_credits;

	if (tunables->lnd_map_on_demand == UINT_MAX)
		tunables->lnd_map_on_demand = map_on_demand;

	/* This parameter was meant to allow selecting global memory regions.
	 * Kernels newer than 4.9+ do not support global memory regions.
	 * Always enable map_on_demand for these newer kernels.
	 */
	if (tunables->lnd_map_on_demand == 0)
		tunables->lnd_map_on_demand = 1;

	if (!tunables->lnd_peercredits_hiw)
		tunables->lnd_peercredits_hiw = peer_credits_hiw;

	if (tunables->lnd_peercredits_hiw < net_tunables->lct_peer_tx_credits / 2)
		tunables->lnd_peercredits_hiw = net_tunables->lct_peer_tx_credits / 2;

	if (tunables->lnd_peercredits_hiw >= net_tunables->lct_peer_tx_credits)
		tunables->lnd_peercredits_hiw = net_tunables->lct_peer_tx_credits - 1;

	if (tunables->lnd_concurrent_sends == 0)
		tunables->lnd_concurrent_sends = net_tunables->lct_peer_tx_credits;

	if (tunables->lnd_concurrent_sends > net_tunables->lct_peer_tx_credits * 2)
		tunables->lnd_concurrent_sends = net_tunables->lct_peer_tx_credits * 2;

	if (tunables->lnd_concurrent_sends < net_tunables->lct_peer_tx_credits / 2)
		tunables->lnd_concurrent_sends = net_tunables->lct_peer_tx_credits / 2;

	if (tunables->lnd_concurrent_sends < net_tunables->lct_peer_tx_credits) {
		CWARN("Concurrent sends %d is lower than message queue size: %d, performance may drop slightly.\n",
		      tunables->lnd_concurrent_sends,
		      net_tunables->lct_peer_tx_credits);
	}

	if (!tunables->lnd_fmr_pool_size)
		tunables->lnd_fmr_pool_size = fmr_pool_size;
	if (!tunables->lnd_fmr_flush_trigger)
		tunables->lnd_fmr_flush_trigger = fmr_flush_trigger;
	if (!tunables->lnd_fmr_cache)
		tunables->lnd_fmr_cache = fmr_cache;
	if (!tunables->lnd_ntx)
		tunables->lnd_ntx = ntx;
	if (!tunables->lnd_conns_per_peer)
		tunables->lnd_conns_per_peer = (conns_per_peer) ?
			conns_per_peer : 1;
	if (tunables->lnd_tos < 0)
		tunables->lnd_tos = tos;

	tunables->lnd_timeout = kiblnd_timeout();

	return 0;
}

int
kiblnd_tunables_init(void)
{
	kib_default_tunables.lnd_version = CURRENT_LND_VERSION;
	kib_default_tunables.lnd_peercredits_hiw = peer_credits_hiw;
	kib_default_tunables.lnd_map_on_demand = map_on_demand;
	kib_default_tunables.lnd_concurrent_sends = concurrent_sends;
	kib_default_tunables.lnd_fmr_pool_size = fmr_pool_size;
	kib_default_tunables.lnd_fmr_flush_trigger = fmr_flush_trigger;
	kib_default_tunables.lnd_fmr_cache = fmr_cache;
	kib_default_tunables.lnd_ntx = ntx;
	kib_default_tunables.lnd_conns_per_peer = conns_per_peer;
	kib_default_tunables.lnd_tos = tos;
	return 0;
}

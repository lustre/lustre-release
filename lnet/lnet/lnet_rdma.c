// SPDX-License-Identifier: GPL-2.0

/* This file is part of Lustre, http://www.lustre.org/ */

#include <linux/lnet/lnet_rdma.h>
#include <linux/libcfs/libcfs.h>
#include <lustre_compat.h>

/* MAX / MIN conflict */
#include <linux/lnet/lib-lnet.h>

#ifdef HAVE_IS_PCI_P2PDMA_PAGE
#include <linux/pci.h>
#include <linux/memremap.h>
#include <linux/pci-p2pdma.h>
#endif

#define NVFS_HOLD_TIME_MS 1000

#define ERROR_PRINT_DEADLINE 3600

static atomic_t nvfs_shutdown = ATOMIC_INIT(1);
static struct nvfs_dma_rw_ops *nvfs_ops;
static struct percpu_counter nvfs_n_ops;

static inline long nvfs_count_ops(void)
{
	return percpu_counter_sum(&nvfs_n_ops);
}

static struct nvfs_dma_rw_ops *nvfs_get_ops(void)
{
	if (!nvfs_ops || atomic_read(&nvfs_shutdown))
		return NULL;

	percpu_counter_inc(&nvfs_n_ops);

	return nvfs_ops;
}

static inline void nvfs_put_ops(void)
{
	percpu_counter_dec(&nvfs_n_ops);
}

static inline bool nvfs_check_feature_set(struct nvfs_dma_rw_ops *ops)
{
	bool supported = true;
	static time64_t last_printed;

	if (unlikely(!NVIDIA_FS_CHECK_FT_SGLIST_PREP(ops))) {
		if ((ktime_get_seconds() - last_printed) > ERROR_PRINT_DEADLINE)
			CDEBUG(D_CONSOLE,
			       "NVFS sg list preparation callback missing\n");
		supported = false;
	}
	if (unlikely(!NVIDIA_FS_CHECK_FT_SGLIST_DMA(ops))) {
		if ((ktime_get_seconds() - last_printed) > ERROR_PRINT_DEADLINE)
			CDEBUG(D_CONSOLE,
			       "NVFS DMA mapping callbacks missing\n");
		supported = false;
	}
	if (unlikely(!NVIDIA_FS_CHECK_FT_GPU_PAGE(ops))) {
		if ((ktime_get_seconds() - last_printed) > ERROR_PRINT_DEADLINE)
			CDEBUG(D_CONSOLE,
			       "NVFS page identification callback missing\n");
		supported = false;
	}
	if (unlikely(!NVIDIA_FS_CHECK_FT_DEVICE_PRIORITY(ops))) {
		if ((ktime_get_seconds() - last_printed) > ERROR_PRINT_DEADLINE)
			CDEBUG(D_CONSOLE,
			       "NVFS device priority callback not missing\n");
		supported = false;
	}

	if (unlikely(!supported &&
		     ((ktime_get_seconds() - last_printed) > ERROR_PRINT_DEADLINE)))
		last_printed = ktime_get_seconds();
	else if (supported)
		last_printed = 0;

	return supported;
}

int REGISTER_FUNC(struct nvfs_dma_rw_ops *ops)
{
	if (!ops || !nvfs_check_feature_set(ops))
		return -EINVAL;

	nvfs_ops = ops;
	(void)percpu_counter_init(&nvfs_n_ops, 0, GFP_KERNEL);
	atomic_set(&nvfs_shutdown, 0);
	CDEBUG(D_NET, "registering nvfs %p\n", ops);
	return 0;
}
EXPORT_SYMBOL_GPL(REGISTER_FUNC);

void UNREGISTER_FUNC(void)
{
	(void)atomic_cmpxchg(&nvfs_shutdown, 0, 1);
	do {
		CDEBUG(D_NET, "Attempting to de-register nvfs: %ld\n",
		       nvfs_count_ops());
		msleep(NVFS_HOLD_TIME_MS);
	} while (nvfs_count_ops());
	nvfs_ops = NULL;
	percpu_counter_destroy(&nvfs_n_ops);
}
EXPORT_SYMBOL_GPL(UNREGISTER_FUNC);

unsigned int
lnet_get_dev_prio(struct device *dev, struct lnet_device_id *dev_id)
{
	unsigned int dev_prio = UINT_MAX;
	struct nvfs_dma_rw_ops *nvfs_ops;

	if (!dev || !dev_id || dev_id->ldi_type == LNET_DEV_TYPE_NONE)
		return dev_prio;

#ifdef HAVE_IS_PCI_P2PDMA_PAGE
	if (dev_id->ldi_type == LNET_DEV_TYPE_P2P) {
		int p2p_dist;

		if (!dev_id->ldi_p2pdev)
			return UINT_MAX;
		p2p_dist = pci_p2pdma_distance(to_pci_dev(dev_id->ldi_p2pdev),
					       dev, false);
		if (p2p_dist < 0)
			return UINT_MAX;
		return p2p_dist;
	}
#endif

	if (dev_id->ldi_type == LNET_DEV_TYPE_GPU) {
		nvfs_ops = nvfs_get_ops();
		if (!nvfs_ops)
			return dev_prio;

		dev_prio = nvfs_ops->nvfs_device_priority(dev,
							  dev_id->ldi_gpu_idx);
		nvfs_put_ops();
	}

	return dev_prio;
}
EXPORT_SYMBOL(lnet_get_dev_prio);

#ifdef HAVE_IS_PCI_P2PDMA_PAGE
/*
 * PCI devices found providing P2P DMA memory, each held until LNet is
 * unloaded so that a pointer handed out stays valid.
 * struct pci_p2pdma_pagemap is private to the kernel and RHEL backports
 * change its layout without changing the version, so the provider is
 * found from the page's address instead.
 */
struct lnet_p2p_provider {
	struct list_head	 lpp_list;
	struct pci_dev		*lpp_pdev;
};

static LIST_HEAD(lnet_p2p_providers);
static DEFINE_SPINLOCK(lnet_p2p_lock);

static bool lnet_p2p_dev_has(struct pci_dev *pdev, phys_addr_t phys)
{
	int bar;

#ifdef CONFIG_PCI_P2PDMA
	if (!READ_ONCE(pdev->p2pdma))
		return false;
#else
	return false;
#endif

	for (bar = 0; bar <= PCI_STD_RESOURCE_END; bar++) {
		struct resource *res = &pdev->resource[bar];

		if ((resource_type(res) & IORESOURCE_MEM) &&
		    phys >= res->start && phys <= res->end)
			return true;
	}

	return false;
}

static struct pci_dev *lnet_p2p_cached(phys_addr_t phys)
{
	struct lnet_p2p_provider *lpp;
	struct pci_dev *pdev = NULL;

	spin_lock(&lnet_p2p_lock);
	list_for_each_entry(lpp, &lnet_p2p_providers, lpp_list) {
		if (lnet_p2p_dev_has(lpp->lpp_pdev, phys)) {
			pdev = lpp->lpp_pdev;
			break;
		}
	}
	spin_unlock(&lnet_p2p_lock);

	return pdev;
}

/**
 * lnet_p2p_provider() - PCI device that provides a P2P DMA page
 * @page: a page for which is_pci_p2pdma_page() is true
 *
 * May sleep on the first lookup of a device.
 *
 * Return: the provider's device, valid until LNet is unloaded, or NULL
 */
struct device *lnet_p2p_provider(struct page *page)
{
	phys_addr_t phys = page_to_phys(page);
	struct lnet_p2p_provider *lpp, *tmp;
	struct pci_dev *pdev;
	bool dup = false;

	pdev = lnet_p2p_cached(phys);
	if (pdev)
		return &pdev->dev;

	might_sleep();
	pdev = NULL;
	for_each_pci_dev(pdev) {
		if (lnet_p2p_dev_has(pdev, phys))
			break;
	}
	if (!pdev)
		return NULL;

	LIBCFS_ALLOC(lpp, sizeof(*lpp));
	if (!lpp) {
		pci_dev_put(pdev);
		return NULL;
	}
	lpp->lpp_pdev = pdev;

	/* another thread may have added it since the lookup above */
	spin_lock(&lnet_p2p_lock);
	list_for_each_entry(tmp, &lnet_p2p_providers, lpp_list) {
		if (tmp->lpp_pdev == pdev) {
			dup = true;
			break;
		}
	}
	if (!dup)
		list_add(&lpp->lpp_list, &lnet_p2p_providers);
	spin_unlock(&lnet_p2p_lock);

	if (dup) {
		pci_dev_put(pdev);
		LIBCFS_FREE(lpp, sizeof(*lpp));
	}

	return &pdev->dev;
}
EXPORT_SYMBOL(lnet_p2p_provider);

void lnet_p2p_providers_fini(void)
{
	struct lnet_p2p_provider *lpp, *tmp;

	list_for_each_entry_safe(lpp, tmp, &lnet_p2p_providers, lpp_list) {
		list_del(&lpp->lpp_list);
		pci_dev_put(lpp->lpp_pdev);
		LIBCFS_FREE(lpp, sizeof(*lpp));
	}
}

/* provider of the first P2P DMA page in @kiov */
struct device *lnet_p2p_provider_kiov(struct bio_vec *kiov, unsigned int niov)
{
	unsigned int i;

	for (i = 0; i < niov; i++)
		if (kiov[i].bv_page && is_pci_p2pdma_page(kiov[i].bv_page))
			return lnet_p2p_provider(kiov[i].bv_page);

	return NULL;
}
#else
struct device *lnet_p2p_provider(struct page *page)
{
	return NULL;
}
EXPORT_SYMBOL(lnet_p2p_provider);

struct device *lnet_p2p_provider_kiov(struct bio_vec *kiov, unsigned int niov)
{
	return NULL;
}

void lnet_p2p_providers_fini(void)
{
}
#endif /* HAVE_IS_PCI_P2PDMA_PAGE */

void lnet_get_device_id(struct page *page, struct lnet_device_id *id)
{
	struct nvfs_dma_rw_ops *nvfs_ops;
	unsigned int idx;

	id->ldi_type = LNET_DEV_TYPE_NONE;

	if (!page)
		return;

#ifdef HAVE_IS_PCI_P2PDMA_PAGE
	if (is_pci_p2pdma_page(page)) {
		/* the caller fills in the provider, see lnet_md_build() */
		id->ldi_type = LNET_DEV_TYPE_P2P;
		id->ldi_p2pdev = NULL;
		return;
	}
#endif

	nvfs_ops = nvfs_get_ops();
	if (!nvfs_ops)
		return;

	idx = nvfs_ops->nvfs_gpu_index(page);

	if (idx != UINT_MAX) {
		id->ldi_type = LNET_DEV_TYPE_GPU;
		id->ldi_gpu_idx = idx;
	}

	nvfs_put_ops();
}

int lnet_rdma_map_sg_attrs(struct device *dev, struct scatterlist *sg,
			   int nents, enum dma_data_direction direction)
{
	struct nvfs_dma_rw_ops *nvfs_ops = nvfs_get_ops();

	if (nvfs_ops) {
		int count;

		count = nvfs_ops->nvfs_dma_map_sg_attrs(dev,
				sg, nents, direction,
				DMA_ATTR_NO_WARN);

		if (unlikely((count == NVFS_IO_ERR))) {
			nvfs_put_ops();
			return -EIO;
		}

		if (unlikely(count == NVFS_CPU_REQ))
			nvfs_put_ops();
		else
			return count;
	}

	return 0;
}
EXPORT_SYMBOL(lnet_rdma_map_sg_attrs);

int lnet_rdma_unmap_sg(struct device *dev,
		       struct scatterlist *sg, int nents,
		       enum dma_data_direction direction)
{
	struct nvfs_dma_rw_ops *nvfs_ops = nvfs_get_ops();

	if (nvfs_ops) {
		int count;

		count = nvfs_ops->nvfs_dma_unmap_sg(dev, sg,
						    nents, direction);

		/* drop the count we got by calling nvfs_get_ops() */
		nvfs_put_ops();

		if (count) {
			nvfs_put_ops();
			return count;
		}
	}

	return 0;
}
EXPORT_SYMBOL(lnet_rdma_unmap_sg);

bool
lnet_is_rdma_only_page(struct page *page)
{
	bool is_gpu_page = false;
	struct nvfs_dma_rw_ops *nvfs_ops;

	LASSERT(page != NULL);

	if (lustre_is_p2prdma_page(page))
		return true;

	nvfs_ops = nvfs_get_ops();
	if (nvfs_ops != NULL) {
		is_gpu_page = nvfs_ops->nvfs_is_gpu_page(page);
		nvfs_put_ops();
	}
	return is_gpu_page;
}
EXPORT_SYMBOL(lnet_is_rdma_only_page);

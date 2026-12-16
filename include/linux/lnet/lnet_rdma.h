// SPDX-License-Identifier: GPL-2.0

/* This file is part of Lustre, http://www.lustre.org/ */

#ifndef LNET_RDMA_H
#define LNET_RDMA_H

#include <linux/types.h>
#include <linux/delay.h>
#include <linux/blkdev.h>
#include <linux/cpumask.h>
#include <linux/scatterlist.h>
#include <linux/percpu-defs.h>
#include <linux/dma-direction.h>
#include <linux/dma-mapping.h>

#ifdef WITH_EXTERNAL_GDS_HEADER
#include "nvfs-dma.h"
#else

struct nvfs_dma_rw_ops {
	unsigned long long ft_bmap; /* feature bitmap */

	int (*nvfs_blk_rq_map_sg)(struct request_queue *q,
				  struct request *req,
				  struct scatterlist *sglist);

	int (*nvfs_dma_map_sg_attrs)(struct device *device,
				     struct scatterlist *sglist,
				     int nents,
				     enum dma_data_direction dma_dir,
				     unsigned long attrs);

	int (*nvfs_dma_unmap_sg)(struct device *device,
				 struct scatterlist *sglist,
				 int nents,
				 enum dma_data_direction dma_dir);
	bool (*nvfs_is_gpu_page)(struct page *page);
	unsigned int (*nvfs_gpu_index)(struct page *page);
	unsigned int (*nvfs_device_priority)(struct device *dev,
					     unsigned int dev_index);
};

/* feature list for dma_ops, values indicate bit pos */
enum ft_bits {
	nvfs_ft_prep_sglist         = 1ULL << 0,
	nvfs_ft_map_sglist          = 1ULL << 1,
	nvfs_ft_is_gpu_page         = 1ULL << 2,
	nvfs_ft_device_priority     = 1ULL << 3,
};

/* check features for use in registration with vendor drivers */
#define NVIDIA_FS_CHECK_FT_SGLIST_PREP(ops) \
	((ops)->ft_bmap & nvfs_ft_prep_sglist)
#define NVIDIA_FS_CHECK_FT_SGLIST_DMA(ops) \
	((ops)->ft_bmap & nvfs_ft_map_sglist)
#define NVIDIA_FS_CHECK_FT_GPU_PAGE(ops) \
	((ops)->ft_bmap & nvfs_ft_is_gpu_page)
#define NVIDIA_FS_CHECK_FT_DEVICE_PRIORITY(ops) \
	((ops)->ft_bmap & nvfs_ft_device_priority)

#define NVFS_IO_ERR			-1
#define NVFS_CPU_REQ			-2

#endif /* WITH_EXTERNEL_GDS_HEADER */

#define REGSTR2(x) x##_register_nvfs_dma_ops
#define REGSTR(x)  REGSTR2(x)

#define UNREGSTR2(x) x##_unregister_nvfs_dma_ops
#define UNREGSTR(x)  UNREGSTR2(x)

#define MODULE_PREFIX lustre_v1

#define REGISTER_FUNC REGSTR(MODULE_PREFIX)
#define UNREGISTER_FUNC UNREGSTR(MODULE_PREFIX)

int REGISTER_FUNC(struct nvfs_dma_rw_ops *ops);
void UNREGISTER_FUNC(void);

enum lnet_device_type {
	LNET_DEV_TYPE_NONE = 0,
	LNET_DEV_TYPE_GPU,
	LNET_DEV_TYPE_P2P
};

struct lnet_device_id {
	enum lnet_device_type ldi_type;
	union {
		unsigned int ldi_gpu_idx;
		struct device *ldi_p2pdev;
	};
};

unsigned int lnet_get_dev_prio(struct device *dev,
			       struct lnet_device_id *dev_id);
int lnet_rdma_map_sg_attrs(struct device *dev, struct scatterlist *sg,
			   int nents, enum dma_data_direction direction);
int lnet_rdma_unmap_sg(struct device *dev,
		       struct scatterlist *sg, int nents,
		       enum dma_data_direction direction);
bool lnet_is_rdma_only_page(struct page *page);
void lnet_get_device_id(struct page *page, struct lnet_device_id *id);
struct device *lnet_p2p_provider(struct page *page);
struct device *lnet_p2p_provider_kiov(struct bio_vec *kiov,
				      unsigned int niov);
void lnet_p2p_providers_fini(void);

/* DMA_ATTR_NO_WARN was added to kernel v4.8-11962-ga9a62c9 */
#ifndef DMA_ATTR_NO_WARN
#define DMA_ATTR_NO_WARN 0
#endif

#endif /* LNET_RDMA_H */

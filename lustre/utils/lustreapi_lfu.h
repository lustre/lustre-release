/* SPDX-License-Identifier: LGPL-2.1+ */

/*
 * Copyright (c) 2026, The Lustre Collective.
 */

/*
 * The LFU Object Stream writer, liblustreapi_lfu.c.  Internal: what a
 * producer in this library uses to lay chunks out in a caller's buffer.
 * The reader is public, in lustreapi.h.
 */
#ifndef _LUSTREAPI_LFU_H_
#define _LUSTREAPI_LFU_H_

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>
#include <linux/lustre/lustre_user.h>

#include <lustre/lustreapi.h>

/* the scan record and its parameters, from lustreapi_internal.h */
struct llapi_scan_param;
struct llapi_scan_rec;

/* the most objects one chunk names in its skipped list */
#define LFU_BUILD_SKIP_MAX	64

struct lfu_skip {
	struct lu_fid	ls_fid;
	int		ls_error;
};

/* One chunk being written.  Records grow from the front, EAs from the back. */
struct lfu_builder {
	__u64		*lb_table;	/* the 8-byte segment table */
	__u64		*lb_seg;	/* the segment, after it */
	__u32		 lb_words;	/* segment size */
	__u32		 lb_front;	/* first free word after the records */
	__u32		 lb_back;	/* first word used at the back */
	__u32		 lb_count;	/* records */
	__u32		 lb_nskip;	/* entries in lb_skip */
	struct lfu_skip	 lb_skip[LFU_BUILD_SKIP_MAX];
};

void lfu_build_begin(struct lfu_builder *b, void *buf, size_t bytes);
int lfu_build_inode(struct lfu_builder *b, const struct llapi_scan_inode *li);
int lfu_build_skipped(struct lfu_builder *b, const struct lu_fid *fid,
		      int error);
void lfu_build_finish(struct lfu_builder *b, __u32 scanned, __u32 errors,
		      const void *cursor, __u32 cursor_len);
/* the words a record takes in a chunk, its EAs included */
__u32 lfu_build_inode_words(const struct llapi_scan_inode *li);
/* and the bytes a chunk holding only that record needs */
size_t lfu_build_inode_bytes(const struct llapi_scan_inode *li);

/*
 * A stream, liblustreapi_lfu_stream.c.  The entry points check what the
 * caller passed and keep the totals; a source does the reading.
 */
struct lfu_stream_ops {
	/*
	 * Fill @buf, @max_slots slots of lf_info.lsi_chunk_size bytes, from
	 * @cursor on: @cursor_len is 0 for the start of the shard.  Set
	 * lsr_slots, lsr_eof and lsr_cursor; the totals are the caller's.
	 */
	int	(*lso_read)(struct llapi_scan *lfu, const void *cursor,
			    __u32 cursor_len, void *buf, __u32 max_slots,
			    struct llapi_scan_reply *reply);
	void	(*lso_close)(struct llapi_scan *lfu);
};

struct llapi_scan {
	const struct lfu_stream_ops	*lf_ops;
	void				*lf_priv;	/* the source's */
	struct llapi_scan_info		 lf_info;
	struct llapi_scan_summary	 lf_sum;
	/*
	 * The scan a source runs, a copy: from llapi_scan_open_param for
	 * llapi_scan_open(), or the library's own for lfu_open_scan(), whose
	 * lfsp_got and lfsp_stats are its caller's to read.
	 */
	struct llapi_scan_param		*lf_scan;
	void				*lf_scan_data;	/* for its lfsp_filter */
	/* LLAPI_SCAN_* the records answer, for lfsp_got */
	__u64				 lf_want;
	/* LFU_EA_BIT()s the consumer asked for; ~0: any the scan reads */
	__u32				 lf_eas;
	/* llapi_scan_open()'s filter, which lfu_filter_rec() calls */
	llapi_scan_filter_t		 lf_filter;
	void				*lf_data;
	__u64				 lf_start_usec;
};

/*
 * A chunk being filled by a source: the slots of one read, and the
 * counters of the chunk that is open.
 */
struct lfu_fill {
	struct lfu_builder	 lff_b;
	char			*lff_buf;
	__u32			 lff_chunk_size;
	__u32			 lff_max_slots;
	__u32			 lff_next_slot;	/* first slot not yet taken */
	__u32			 lff_open_slots; /* open chunk, 0: none */
	__u32			 lff_scanned;	/* of the open chunk */
	__u32			 lff_errors;
	__u32			 lff_need_slots;
	bool			 lff_jumbo;
	bool			 lff_skipped;
	struct llapi_scan_summary *lff_sum;
};

void lfu_fill_init(struct lfu_fill *f, struct llapi_scan *lfu, void *buf,
		   __u32 max_slots);
bool lfu_fill_open(struct lfu_fill *f);
void lfu_fill_close(struct lfu_fill *f, const void *cursor, __u32 len);
int lfu_fill_inode(struct lfu_fill *f, const struct llapi_scan_inode *li,
		   const void *cursor, __u32 cursor_len);

/*
 * A stream over a scan the library has set up itself, for its own
 * consumers: @sp as a device scan takes it, its filter given
 * @sp_data.  @lp's own selection, filter and fsname are not read.
 */
int lfu_open_scan(const char *target, const struct llapi_scan_open_param *lp,
		  const struct llapi_scan_param *sp, void *sp_data,
		  struct llapi_scan **lfup);
/* every scalar of an LfuInode, as LFU_ATTR_BIT()s */
#define LFU_ATTRS_ALL	(LFU_ATTR_BIT(LFU_ATTR_INO + 1) - 1)
/* the scalars a demand mask of LLAPI_SCAN_* fills */
__u32 lfu_want_attrs(__u64 want);
/* the scalars of a record as an LfuInode, li_valid saying which */
void lfu_rec_scalars(const struct llapi_scan_rec *rec,
		     struct llapi_scan_inode *li);

/* the sources */
int scan_device_lfu_open(const char *device, struct llapi_scan *lfu,
			 const struct llapi_scan_open_param *lp);
int scan_namespace_lfu_open(const char *path, struct llapi_scan *lfu,
			    const struct llapi_scan_open_param *lp);
/* a device stream's record, read back as lfs find judges it */
int scan_device_lfu_rec(struct llapi_scan *lfu,
			const struct llapi_scan_inode *li,
			struct llapi_scan_rec *rec);
int scan_device_lfu_root(const struct llapi_scan *lfu, struct lu_fid *root);

#endif /* _LUSTREAPI_LFU_H_ */

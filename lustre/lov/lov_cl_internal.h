/* SPDX-License-Identifier: GPL-2.0 */

/*
 * Copyright (c) 2008, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2012, 2017, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * Internal interfaces of LOV layer.
 *
 * Author: Nikita Danilov <nikita.danilov@sun.com>
 * Author: Jinshan Xiong <jinshan.xiong@intel.com>
 */

#ifndef LOV_CL_INTERNAL_H
#define LOV_CL_INTERNAL_H

#include <obd.h>
#include <cl_object.h>
#include "lov_internal.h"

/* \defgroup lov
 * Logical object volume layer. This layer implements data striping (raid0).
 *
 * At the lov layer top-entity (object, lock, io) is connected to one or
 * more sub-entities: top-object, representing a file is connected to a set of
 * sub-objects, each representing a stripe, file-level top-lock is connected
 * to a set of per-stripe sub-locks, and a top-level IO is connected to a set of
 * (potentially concurrent) sub-IO's.
 *
 * Sub-object and sub-io have well-defined top-object and top-io
 * respectively, while a single sub-lock can be part of multiple top-locks.
 *
 * Reference counting models are different for different types of entities:
 *
 *     - top-object keeps a reference to its sub-objects, and destroys them
 *       when it is destroyed.
 *
 *     - IO's are not reference counted.
 *
 * To implement a connection between top and sub entities, lov layer is split
 * into two pieces: lov ("upper half"), and lovsub ("bottom half"), both
 * implementing full set of cl-interfaces. For example, top-object has vvp and
 * lov layers, and it's sub-object has lovsub and osc layers. lovsub layer is
 * used to track child-parent relationship.
 *
 * @{
 */

struct lovsub_device;
struct lovsub_object;

enum lov_device_flags {
	LOV_DEV_INITIALIZED = BIT(0),
};

/*
 * Upper half.
 */

/* Data-on-MDT array item in lov_device::ld_md_tgts[] */
struct lovdom_device {
	struct cl_device	*ldm_mdc;
	int			 ldm_idx;
};

struct lov_device {
	/*
	 * XXX Locking of lov-private data is missing.
	 */
	struct cl_device          ld_cl;
	struct lov_obd           *ld_lov;
	/* size of lov_device::ld_target[] array */
	__u32                     ld_target_nr;
	struct lovsub_device    **ld_target;
	__u32                     ld_flags;

	/* Data-on-MDT devices */
	__u32			  ld_md_tgts_nr;
	struct lovdom_device	 *ld_md_tgts;
	struct obd_device	 *ld_lmv;
	/* LU site for subdevices */
	struct lu_site		  ld_site;
};

/*
 * Layout type.
 */
enum lov_layout_type {
	LLT_EMPTY,	/* empty file without body (mknod + truncate) */
	LLT_RELEASED,	/* file with no objects (data in HSM) */
	LLT_COMP,	/* support composite layout */
	LLT_FOREIGN,	/* foreign layout */
	LLT_NR
};

static inline char *llt2str(enum lov_layout_type llt)
{
	switch (llt) {
	case LLT_EMPTY:
		return "EMPTY";
	case LLT_RELEASED:
		return "RELEASED";
	case LLT_COMP:
		return "COMPOSITE";
	case LLT_FOREIGN:
		return "FOREIGN";
	case LLT_NR:
		LBUG();
	}
	LBUG();
	return "";
}

/*
 * Return lov_layout_entry_type associated with a given composite layout
 * entry.
 */
static inline __u32 lov_entry_type(struct lov_stripe_md_entry *lsme)
{
	if ((lov_pattern(lsme->lsme_pattern) & LOV_PATTERN_RAID0) ||
	    (lov_pattern(lsme->lsme_pattern) & LOV_PATTERN_PARITY) ||
	    (lov_pattern(lsme->lsme_pattern) & LOV_PATTERN_MDT) ||
	    (lov_pattern(lsme->lsme_pattern) == LOV_PATTERN_FOREIGN))
		return lov_pattern(lsme->lsme_pattern &
			   ~(LOV_PATTERN_OVERSTRIPING | LOV_PATTERN_COMPRESS));
	return 0;
}

/* Index 0 is valid, so check the flag instead of the index. */
static inline bool lov_io_has_designated_stripe(const struct cl_io *io)
{
	return io->ci_designated_mirror && io->ci_designated_stripe_set;
}

/*
 * true: do not filter by ci_designated_stripe (one stripe per slot, or
 * punch/truncate/fallocate/lseek). false: read/write must pick one of
 * the p stripes that share a slot.
 */
static inline bool
lov_io_visits_all_parity_stripes(const struct cl_io *io,
				 const struct lov_stripe_md_entry *lsme)
{
	return lsme_stripes_per_slot(lsme) == 1 ||
	       (io->ci_type != CIT_READ && io->ci_type != CIT_WRITE);
}

/**
 * lov_io_designated_stripe_valid() - Whether @io may visit @lsme
 * @io: I/O carrying the designated stripe
 * @lsme: component the I/O visits
 *
 * Read/write on a multi-stripe parity slot need a designated stripe
 * below p. Callers check this before lov_foreach_io_stripe().
 *
 * Return: true if @io may visit @lsme
 */
static inline bool
lov_io_designated_stripe_valid(const struct cl_io *io,
			       const struct lov_stripe_md_entry *lsme)
{
	if (lov_io_visits_all_parity_stripes(io, lsme))
		return true;
	return lov_io_has_designated_stripe(io) &&
	       io->ci_designated_stripe < lsme->lsme_cstripe_count;
}

/*
 * lov_stripe_number() gives the first stripe of a parity raidset; the
 * designated stripe picks one of its p. Returns -1 when read/write needs
 * a designated index and it is missing, not less than p, or first +
 * index is past lsme_stripe_count (short / non-multiple-of-p layout).
 */
static inline int
lov_io_stripe_number(const struct cl_io *io, struct lov_stripe_md *lsm,
		     int entry, u64 offset)
{
	struct lov_stripe_md_entry *lsme = lsm->lsm_entries[entry];
	unsigned int stripe;
	int first = lov_stripe_number(lsm, entry, offset);

	if (lov_io_visits_all_parity_stripes(io, lsme))
		return first;
	if (!lov_io_has_designated_stripe(io) ||
	    io->ci_designated_stripe >= lsme->lsme_cstripe_count)
		return -1;
	stripe = first + io->ci_designated_stripe;
	if (stripe >= lsme->lsme_stripe_count)
		return -1;
	return stripe;
}

/*
 * Next stripe after @stripe. Call after lov_io_designated_stripe_valid().
 * foreach passes -1 to start at 0 (all) or idx (designated); then += step.
 */
static inline int
lov_io_next_stripe(const struct cl_io *io,
		   const struct lov_stripe_md_entry *lsme, int stripe)
{
	int step = 1;

	if (!lov_io_visits_all_parity_stripes(io, lsme))
		step = lsme_stripes_per_slot(lsme);
	/* -1: first stripe; else advance by 1 or p */
	if (stripe < 0)
		stripe = step > 1 ? io->ci_designated_stripe : 0;
	else
		stripe += step;
	return stripe;
}

/* walk stripes [0, @nr) of @lsme that @io touches */
#define lov_foreach_io_stripe(io, lsme, stripe, nr)			\
	for (stripe = lov_io_next_stripe(io, lsme, -1); stripe < (nr);	\
	     stripe = lov_io_next_stripe(io, lsme, stripe))

struct lov_layout_entry;
struct lov_object;
struct lov_lock_sub;

struct lov_comp_layout_entry_ops {
	int (*lco_init)(const struct lu_env *env, struct lov_device *dev,
			struct lov_object *lov, unsigned int index,
			const struct cl_object_conf *conf,
			struct lov_layout_entry *lle);
	void (*lco_fini)(const struct lu_env *env,
			 struct lov_layout_entry *lle);
	int  (*lco_getattr)(const struct lu_env *env, struct lov_object *obj,
			    unsigned int index, struct lov_layout_entry *lle,
			    struct cl_attr **attr);
};

struct lov_layout_raid0 {
	unsigned int lo_nr;
	/*
	 * When this is true, lov_object::lo_attr contains
	 * valid up to date attributes for a top-level
	 * object. This field is reset to 0 when attributes of
	 * any sub-object change.
	 */
	bool		       lo_attr_valid;
	/*
	 * Array of sub-objects. Allocated when top-object is
	 * created (lov_init_raid0()).
	 *
	 * Top-object is a strict master of its sub-objects:
	 * it is created before them, and outlives its
	 * children (this later is necessary so that basic
	 * functions like cl_object_top() always
	 * work). Top-object keeps a reference on every
	 * sub-object.
	 *
	 * When top-object is destroyed (lov_delete_raid0())
	 * it releases its reference to a sub-object and waits
	 * until the latter is finally destroyed.
	 */
	struct lovsub_object **lo_sub;
	/*
	 * protect lo_sub
	 */
	spinlock_t		lo_sub_lock;
	/*
	 * Cached object attribute, built from sub-object
	 * attributes.
	 */
	struct cl_attr         lo_attr;
};

struct lov_layout_dom {
	/* keep this always at first place so DOM layout entry
	 * can be addressed also as RAID0 after initialization.
	 */
	struct lov_layout_raid0 lo_dom_r0;
	struct lovsub_object *lo_dom;
	struct lov_oinfo *lo_loi;
	unsigned short lo_mdt_idx;
};

struct lov_layout_entry {
	__u32				lle_type;
	unsigned int			lle_valid:1;
	unsigned int			lle_preference;
	struct lu_extent		*lle_extent;
	struct lov_stripe_md_entry	*lle_lsme;
	struct lov_comp_layout_entry_ops *lle_comp_ops;
	union {
		struct lov_layout_raid0	lle_raid0;
		struct lov_layout_dom	lle_dom;
	};
};

struct lov_mirror_entry {
	unsigned short	lre_mirror_id;
	unsigned short	lre_stale:1,	/* set if any components is stale */
			/* set if one of components in this mirror is valid */
			lre_valid:1,
			lre_foreign:1,	/* set if it is a foreign component */
			lre_parity:1;	/* set if mirror has parity component */
	int		lre_preference;	/* overall preference of this mirror */

	unsigned short	lre_start;	/* idx(lo_entries) start idx (mirror) */
	unsigned short	lre_end;	/* end index of this mirror */
};

enum lov_object_flags {
	/* Layout is invalid, set when layout lock is lost */
	LO_LAYOUT_INVALID	= 0x1,
	/* Layout change in progress, do not pass stripe KMS to the top object.
	 * Not LO_LAYOUT_INVALID: a same-layout refresh clears it without a
	 * prune, so KMS updates must still flow while it is set.
	 */
	LO_LAYOUT_CHANGING	= 0x2,
	/* Layout change has pruned the old layout */
	LO_LAYOUT_PRUNED	= 0x3,
};

/*
 * lov-specific file state.
 *
 * lov object has particular layout type, determining how top-object is built
 * on top of sub-objects. Layout type can change dynamically. When this
 * happens, lov_object::lo_type_guard semaphore is taken in exclusive mode,
 * all state pertaining to the old layout type is destroyed, and new state is
 * constructed. All object methods take said semaphore in the shared mode,
 * providing serialization against transition between layout types.
 *
 * To avoid multiple `if' or `switch' statements, selecting behavior for the
 * current layout type, object methods perform double-dispatch, invoking
 * function corresponding to the current layout type.
 */
struct lov_object {
	struct cl_object	lo_cl;
	struct inode		*lo_inode;
	/*
	 * Serializes object operations with transitions between layout types.
	 *
	 * This semaphore is taken in shared mode by all object methods, and
	 * is taken in exclusive mode when object type is changed.
	 *
	 * \see lov_object::lo_type
	 */
	struct rw_semaphore	lo_type_guard;
	/*
	 * Type of an object. Protected by lov_object::lo_type_guard.
	 */
	enum lov_layout_type	lo_type;
	/*
	 * Object flags.
	 */
	unsigned long		lo_obj_flags;
	/*
	 * How many IOs are on going on this object. Layout can be changed
	 * only if there is no active IO.
	 */
	atomic_t	       lo_active_ios;
	/*
	 * Waitq - wait for no one else is using lo_lsm
	 */
	wait_queue_head_t	lo_waitq;
	/*
	 * Layout metadata. NULL if empty layout.
	 */
	struct lov_stripe_md  *lo_lsm;

	union lov_layout_state {
		struct lov_layout_state_empty {
		} empty;
		struct lov_layout_state_released {
		} released;
		struct lov_layout_composite {
			/* flags of lov_comp_md_v1::lcm_flags. Mainly used
			 * by FLR.
			 */
			uint32_t        lo_flags;
			/* For FLR: index of preferred mirror to read.
			 * Preferred mirror is initialized by the preferred
			 * bit of lsme. It can be changed when the preferred
			 * is inaccessible.
			 */
			int             lo_preferred_mirror;
			/* For FLR: Number of (valid) mirrors. */
			unsigned int lo_mirror_count;
			/* For EC: a mirror has a parity component */
			bool		lo_has_parity;
			struct lov_mirror_entry *lo_mirrors;
			/* Current entry count of lo_entries, include
			 * invalid entries.
			 */
			unsigned int    lo_entry_count;
			struct lov_layout_entry *lo_entries;
		} composite;
	} u;
	/* Thread that acquired lov_object::lo_type_guard in exclusive mode. */
	struct task_struct            *lo_owner;
};

static inline const struct lu_fid *lov_object_fid(const struct lov_object *lov)
{
	return lu_object_fid(&lov->lo_cl.co_lu);
}

static inline struct lov_stripe_md_entry *lov_lse(struct lov_object *lov, int i)
{
	LASSERT(lov->lo_lsm != NULL);
	LASSERT(i < lov->lo_lsm->lsm_entry_count);

	return lov->lo_lsm->lsm_entries[i];
}

static inline unsigned int lov_flr_state(const struct lov_object *lov)
{
	if (lov->lo_type != LLT_COMP)
		return LCM_FL_NONE;

	return lov->u.composite.lo_flags & LCM_FL_FLR_MASK;
}

static inline bool lov_is_flr(const struct lov_object *lov)
{
	return lov_flr_state(lov) != LCM_FL_NONE;
}

static inline struct lov_layout_entry *lov_entry(struct lov_object *lov, int i)
{
	LASSERT(lov->lo_type == LLT_COMP);
	LASSERTF(i < lov->u.composite.lo_entry_count,
		 DFID" entry %d, entry_count %d\n",
		 PFID(lov_object_fid(lov)),
		 i, lov->u.composite.lo_entry_count);

	return &lov->u.composite.lo_entries[i];
}

static inline struct lov_layout_raid0 *lov_r0(struct lov_object *lov, int i)
{
	return &lov_entry(lov, i)->lle_raid0;
}

#define lov_for_layout_entry(lov, entry, start, end)			\
	if (lov->u.composite.lo_entries &&				\
	    lov->u.composite.lo_entry_count > 0)			\
		for (entry = lov_entry(lov, start);			\
		     entry <= lov_entry(lov, end); entry++)

#define lov_foreach_layout_entry(lov, entry)				\
	lov_for_layout_entry(lov, entry, 0,				\
			     (lov)->u.composite.lo_entry_count - 1)

#define lov_foreach_mirror_layout_entry(lov, entry, lre)		\
	lov_for_layout_entry(lov, entry, (lre)->lre_start, (lre)->lre_end)

static inline struct lov_mirror_entry *
lov_mirror_entry(struct lov_object *lov, int i)
{
	LASSERTF(i < lov->u.composite.lo_mirror_count,
		 DFID" entry %d, mirror_count %d\n",
		 PFID(lov_object_fid(lov)),
		 i, lov->u.composite.lo_mirror_count);

	return &lov->u.composite.lo_mirrors[i];
}

#define lov_foreach_mirror_entry(lov, lre)				\
	for (lre = lov_mirror_entry(lov, 0);				\
	     lre <= lov_mirror_entry(lov,				\
				lov->u.composite.lo_mirror_count - 1);	\
	     lre++)

/*
 * Whether parity or another data mirror holds an up-to-date copy of the data
 * of component @index, so it can be read while the OST of one of its stripes
 * is down.  Only a file in the RDONLY state has no stale parity or mirror.
 */
static inline bool lov_comp_is_redundant(struct lov_object *lov, int index)
{
	struct lov_mirror_entry *lre;
	int mirrors = 0;

	if (lov_flr_state(lov) != LCM_FL_RDONLY)
		return false;

	if (lsme_is_ec_data(lov_lse(lov, index)))
		return true;

	lov_foreach_mirror_entry(lov, lre) {
		if (lre->lre_valid && !lre->lre_foreign && !lre->lre_parity &&
		    ++mirrors > 1)
			return true;
	}

	return false;
}

static inline int
lov_mirror_index_by_id(struct lov_object *lov, __u16 mirror_id)
{
	struct lov_mirror_entry *lre;
	int i = 0;

	if (!lov_is_flr(lov))
		return -EINVAL;

	lov_foreach_mirror_entry(lov, lre) {
		if (lre->lre_mirror_id == mirror_id)
			return i;
		i++;
	}

	return -ENOENT;
}

static inline struct lov_mirror_entry *
lov_mirror_by_id(struct lov_object *lov, __u16 mirror_id)
{
	struct lov_mirror_entry *lre;

	if (!lov_is_flr(lov))
		return NULL;

	lov_foreach_mirror_entry(lov, lre) {
		if (lre->lre_mirror_id == mirror_id)
			return lre;
	}

	return NULL;
}

static inline unsigned
lov_layout_entry_index(struct lov_object *lov, struct lov_layout_entry *entry)
{
	struct lov_layout_entry *first = &lov->u.composite.lo_entries[0];
	unsigned int index = (unsigned int)(entry - first);

	LASSERT(entry >= first);
	LASSERT(index < lov->u.composite.lo_entry_count);

	return index;
}

/* State lov_lock keeps for each sub-lock. */
struct lov_lock_sub {
	/* sub-lock itself */
	struct cl_lock		sub_lock;
	/* Set if the sublock has ever been enqueued, meaning it may
	 * hold resources of underlying layers
	 */
	unsigned int		sub_is_enqueued:1;
	int			sub_index;
};

/* lov-specific lock state. */
struct lov_lock {
	struct cl_lock_slice	lls_cl;
	/* Number of sub-locks in this lock */
	int			lls_nr;
	/* sublock array */
	struct lov_lock_sub	lls_sub[];
};

/* Bottom half. */
struct lovsub_device {
	struct cl_device   acid_cl;
	struct cl_device  *acid_next;
};

enum lovsub_status {
	LSS_OK			= 0,
	LSS_READ_ERR,
};

struct lovsub_object {
	struct cl_object_header lso_header;
	struct cl_object        lso_cl;
	struct lov_object      *lso_super;
	int                     lso_index;
	/* File-coordinate KMS, protected by the top attribute lock. */
	loff_t			lso_kms;
	/* EC read hint shared by every IO on the file, each IO also tracks
	 * its own stripe failures in lov_io_sub::sub_ec_err
	 */
	enum lovsub_status	lso_status;
};

/* Describe the environment settings for sublocks. */
struct lov_sublock_env {
	const struct lu_env *lse_env;
	struct cl_io        *lse_io;
};

struct lov_thread_info {
	struct cl_object_conf   lti_stripe_conf;
	struct lu_fid           lti_fid;
	struct ost_lvb          lti_lvb;
	struct cl_2queue        lti_cl2q;
	struct cl_page_list     lti_plist;
};

/* State that lov_io maintains for every sub-io. */
struct lov_io_sub {
	/* Linkage into a list (hanging off lov_io::lis_subios) */
	struct list_head	sub_list;
	/* Linkage into a list (hanging off lov_io::lis_active) of all
	 * sub-io's active for the current IO iteration.
	 */
	struct list_head	sub_linkage;
	unsigned int		sub_subio_index;
	/* sub-io for a stripe. Ideally sub-io's can be stopped and resumed
	 * independently, with lov acting as a scheduler to maximize overall
	 * throughput.
	 */
	struct cl_io		sub_io;
	/* environment, in which sub-io executes. */
	struct lu_env		*sub_env;
	/* environment's refcheck. (cl_env_get()) */
	__u16			sub_refcheck;
	/* CIT_EC_RD: this IO holds no granted sub-lock on the stripe or
	 * failed to read it, so the stripe must be rebuilt from parity.
	 * CIT_LSEEK: the stripe could not be locked, so its holes are taken
	 * from parity, or it is reported as data
	 */
	bool			sub_ec_err;
};

/* IO state private for LOV. */
#define LIS_CACHE_ENTRY_NONE	-ENOENT
struct lov_io {
	/* super-class */
	struct cl_io_slice lis_cl;

	/* FLR: index to lo_mirrors. Valid only if lov_is_flr() returns true.
	 *
	 * The mirror index of this io. Preserved over cl_io_init()
	 * if io->ci_ndelay_tried is greater than zero.
	 */
	int			lis_mirror_index;
	/* FLR: the layout gen when lis_mirror_index was cached. The
	 * mirror index makes sense only when the layout gen doesn't
	 * change.
	 */
	int			lis_mirror_layout_gen;

	/* fields below this will be initialized in lov_io_init(). */
	unsigned int lis_preserved;

	/* Pointer to obj slice. Duplicate of lov_io::lis_cl::cis_object. */
	struct lov_object *lis_object;
	/* FLR: setattr of times/flags, sent to every mirror */
	bool			lis_all_mirrors;
	/*
	 * Original end-of-io position for this IO, set by the upper layer as
	 * cl_io::u::ci_rw::pos + cl_io::u::ci_rw::count. lov remembers this,
	 * changes pos and count to fit IO into a single stripe and uses saved
	 * value to determine when IO iterations have to stop.
	 *
	 * This is used only for CIT_READ and CIT_WRITE io's.
	 */
	loff_t             lis_io_endpos;

	/* Record stripe index before the truncate size, used for setting OST
	 * obj size for truncate. LU-14128. lis_trunc_stripe_index[i] refers to
	 * lov_object.u.composite.lo_entries[i]. For lsme_parity_raid10() the
	 * stored stripe names the previous raidset (all p share that offset).
	 * RAID0|PARITY stores the unique stripe.
	 */
	int *lis_trunc_stripe_index;
	/* CIT_EC_RD: reference on the import of an OST that recovery needs,
	 * waited for and put by lov_io_iter_fini() before the IO is restarted
	 */
	struct obd_import	*lis_ec_wait_imp;

	/* starting position within a file, for the current io loop iteration
	 * (stripe), used by ci_io_loop().
	 */
	loff_t			lis_pos;
	/* end position with in a file, for the current stripe io. This is
	 * exclusive (i.e., next offset after last byte affected by io).
	 */
	loff_t			lis_endpos;
	int			lis_nr_subios;
	/* CIT_LSEEK: lov_io_lseek_start() started every available stripe */
	bool			lis_lseek_started;

	/* the index of ls_single_subio in ls_subios array */
	int			lis_single_subio_index;
	struct lov_io_sub	lis_single_subio;

	/* List of active sub-io's. Active sub-io's are under the range
	 * of [lis_pos, lis_endpos).
	 */
	struct list_head	lis_active;
	/* All sub-io's created in this lov_io. */
	struct list_head	lis_subios;
	/* Cached results from stripe & offset calculations for page init */
	int			lis_cached_entry;
	int			lis_cached_stripe;
	loff_t			lis_cached_off;
	loff_t			lis_cached_suboff;
	struct lov_io_sub	*lis_cached_sub;
};

/*
 * Is @stripe the LU-14128 "prev" stripe of a truncate? For bare-PARITY EC
 * (lsme_parity_raid10()) the p objects of a raidset share one offset, so
 * every stripe of that raidset is.
 */
static inline bool
lov_io_is_trunc_prev_stripe(const struct lov_io *lio,
			    const struct lov_stripe_md_entry *lsme,
			    int entry, int stripe)
{
	int prev = lio->lis_trunc_stripe_index[entry];

	if (prev < 0)
		return false;
	if (lsme_stripes_per_slot(lsme) == 1)
		return stripe == prev;
	return lsme_stripe_slot(lsme, stripe) == lsme_stripe_slot(lsme, prev);
}

struct lov_session {
	struct lov_io          ls_io;
	struct lov_sublock_env ls_subenv;
};

extern struct lu_device_type lov_device_type;
extern struct lu_device_type lovsub_device_type;

extern struct lu_context_key lov_key;
extern struct lu_context_key lov_session_key;

extern struct kmem_cache *lov_lock_kmem;
extern struct kmem_cache *lov_object_kmem;
extern struct kmem_cache *lov_thread_kmem;
extern struct kmem_cache *lov_session_kmem;

extern struct kmem_cache *lovsub_object_kmem;

int   lov_lock_init_composite(const struct lu_env *env, struct cl_object *obj,
			   struct cl_lock *lock, const struct cl_io *io);
int   lov_lock_init_empty(const struct lu_env *env, struct cl_object *obj,
			   struct cl_lock *lock, const struct cl_io *io);
int   lov_io_init_composite(const struct lu_env *env, struct cl_object *obj,
			   struct cl_io *io);
int   lov_io_init_empty(const struct lu_env *env, struct cl_object *obj,
			   struct cl_io *io);
int   lov_io_init_released(const struct lu_env *env, struct cl_object *obj,
			   struct cl_io *io);

struct lov_io_sub *lov_sub_get(const struct lu_env *env, struct lov_io *lio,
			       int stripe);
struct lov_io_sub *lov_sub_lookup(struct lov_io *lio, int index);
int lov_ec_set_parity_budget(struct lov_io *lio, int mirror_index,
			     int index, int first, struct lu_extent *ext);
void lov_ec_raid_set(struct lov_stripe_md_entry *lsme, int stripe,
		     int *first, int *last);
struct cl_object *lov_sub_find(const struct lu_env *env, struct cl_device *dev,
			       const struct lu_fid *fid,
			       const struct cl_object_conf *conf);

enum {
	CP_LOV_INDEX_EMPTY = -1U,
};

static inline bool lov_pages_is_empty(struct cl_dio_pages *cdp)
{
	return cdp->cdp_lov_index == CP_LOV_INDEX_EMPTY;
}

static inline bool lov_page_is_empty(const struct cl_page *cp)
{
	return cp->cp_lov_index == CP_LOV_INDEX_EMPTY;
}


int lov_dio_pages_init_empty(const struct lu_env *env, struct cl_object *obj,
			     struct cl_dio_pages *cdp, pgoff_t index);
int lov_dio_pages_init_composite(const struct lu_env *env,
				 struct cl_object *obj,
				 struct cl_dio_pages *cdp, pgoff_t index);
int lov_dio_pages_init_foreign(const struct lu_env *env, struct cl_object *obj,
			       struct cl_dio_pages *cdp, pgoff_t index);
int   lov_page_init_empty(const struct lu_env *env, struct cl_object *obj,
			   struct cl_page *page, pgoff_t index);
int   lov_page_init_composite(const struct lu_env *env, struct cl_object *obj,
			   struct cl_page *page, pgoff_t index);
int   lov_page_init_foreign(const struct lu_env *env, struct cl_object *obj,
			     struct cl_page *page, pgoff_t index);
struct lu_object *lov_object_alloc(const struct lu_env *env,
				      const struct lu_object_header *hdr,
				      struct lu_device *dev);

struct lu_object *lovsub_object_alloc(const struct lu_env *env,
				      const struct lu_object_header *hdr,
				      struct lu_device *dev);

int lov_io_layout_at(struct lov_io *lio, __u64 offset);
int lov_io_layout_at_mirror(struct lov_io *lio, __u64 offset, int mirror_index);
size_t lov_dio_max_bytes(const struct lu_env *env, struct cl_object *obj,
			 struct cl_io *io, loff_t offset, size_t bytes);
bool lov_io_layout_at_confirm(struct lov_io *lio, int entry, __u64 offset);

static inline int lov_parity_mirror_index_from_data(struct lov_io *lio,
						    int data_mirror_index)
{
	struct lov_object *lov = lio->lis_object;
	struct lov_layout_entry *data_lle;
	__u16 parity_mirror_id;
	int index;

	if (data_mirror_index < 0)
		return -EINVAL;

	/* Use the data component covering the current position, matching
	 * how the parity-to-data direction walks the mirror's components.
	 * Fall back to the mirror's first component when the position is not
	 * covered (e.g. when called before the io range is set up).
	 */
	index = lov_io_layout_at_mirror(lio, lio->lis_pos, data_mirror_index);
	if (index < 0)
		index = lov_mirror_entry(lov, data_mirror_index)->lre_start;

	data_lle = lov_entry(lov, index);
	parity_mirror_id = data_lle->lle_lsme->lsme_mirror_link_id;

	return lov_mirror_index_by_id(lov, parity_mirror_id);
}

static inline struct lu_extent *lov_io_extent(struct lov_io *io, int i)
{
	return &lov_lse(io->lis_object, i)->lsme_extent;
}

/* For layout entries within @ext. */
#define lov_foreach_io_layout_mirror(ind, lio, ext, mir_idx)		\
	for (ind = lov_io_layout_at_mirror(lio,				\
					(ext)->e_start, mir_idx);	\
	     ind >= 0 &&						\
	     lu_extent_is_overlapped(lov_io_extent(lio, ind), ext);	\
	     ind = lov_io_layout_at_mirror(lio,				\
			lov_io_extent(lio, ind)->e_end, mir_idx))

/**
 * lov_io_layout_all_next() - Next entry of any mirror within @ext
 * @lio: lov_io with lis_all_mirrors set
 * @ext: extent the entry must overlap
 * @index: previous entry index, or -1 to start
 *
 * A stale entry is included if its pattern and magic are supported: "lfs
 * mirror resync" sets the times of the file before it clears the stale flag
 * of the mirror it has just written, and a later resync rewrites it anyway.
 *
 * Return: entry index, or -1 if there is none after @index
 */
static inline int lov_io_layout_all_next(struct lov_io *lio,
					 struct lu_extent *ext,
					 int index)
{
	struct lov_object *lov = lio->lis_object;

	while (++index < lov->u.composite.lo_entry_count) {
		struct lov_layout_entry *lle = lov_entry(lov, index);

		if (lov_pattern_supported(lle->lle_lsme->lsme_pattern) &&
		    lov_supported_comp_magic(lle->lle_lsme->lsme_magic) &&
		    !lsme_is_foreign(lle->lle_lsme) &&
		    lu_extent_is_overlapped(lle->lle_extent, ext))
			return index;
	}

	return -1;
}

/* FLR: component @index is outside the mirror picked for lis_all_mirrors IO */
static inline bool lov_io_other_mirror(struct lov_io *lio, int index)
{
	struct lov_mirror_entry *lre;

	if (!lio->lis_all_mirrors)
		return false;

	lre = lov_mirror_entry(lio->lis_object, lio->lis_mirror_index);
	return index < lre->lre_start || index > lre->lre_end;
}

/* FLR: @sub is outside the mirror picked for lis_all_mirrors IO */
static inline bool lov_sub_other_mirror(struct lov_io *lio,
					const struct lov_io_sub *sub)
{
	return lov_io_other_mirror(lio, lov_comp_entry(sub->sub_subio_index));
}

#define lov_foreach_io_layout(ind, lio, ext)				\
	for (ind = (lio)->lis_all_mirrors ?				\
		   lov_io_layout_all_next(lio, ext, -1) :		\
		   lov_io_layout_at_mirror(lio, (ext)->e_start,		\
					   (lio)->lis_mirror_index);	\
	     ind >= 0 &&						\
	     lu_extent_is_overlapped(lov_io_extent(lio, ind), ext);	\
	     ind = (lio)->lis_all_mirrors ?				\
		   lov_io_layout_all_next(lio, ext, ind) :		\
		   lov_io_layout_at_mirror(lio,				\
				lov_io_extent(lio, ind)->e_end,		\
				(lio)->lis_mirror_index))

/*
 * Type conversions.
 *
 * Accessors.
 */
static inline struct lov_session *lov_env_session(const struct lu_env *env)
{
	struct lov_session *ses;

	ses = lu_context_key_get(env->le_ses, &lov_session_key);
	LASSERT(ses != NULL);
	return ses;
}

static inline struct lov_io *lov_env_io(const struct lu_env *env)
{
	return &lov_env_session(env)->ls_io;
}

static inline int lov_is_object(const struct lu_object *obj)
{
	return obj->lo_dev->ld_type == &lov_device_type;
}

static inline int lovsub_is_object(const struct lu_object *obj)
{
	return obj->lo_dev->ld_type == &lovsub_device_type;
}

static inline struct lu_device *lov2lu_dev(struct lov_device *lov)
{
	return &lov->ld_cl.cd_lu_dev;
}

static inline struct lov_device *lu2lov_dev(const struct lu_device *d)
{
	LINVRNT(d->ld_type == &lov_device_type);
	return container_of(d, struct lov_device, ld_cl.cd_lu_dev);
}

static inline struct cl_device *lovsub2cl_dev(struct lovsub_device *lovsub)
{
	return &lovsub->acid_cl;
}

static inline struct lu_device *lovsub2lu_dev(struct lovsub_device *lovsub)
{
	return &lovsub2cl_dev(lovsub)->cd_lu_dev;
}

static inline struct lovsub_device *lu2lovsub_dev(const struct lu_device *d)
{
	LINVRNT(d->ld_type == &lovsub_device_type);
	return container_of(d, struct lovsub_device, acid_cl.cd_lu_dev);
}

static inline struct lovsub_device *cl2lovsub_dev(const struct cl_device *d)
{
	LINVRNT(d->cd_lu_dev.ld_type == &lovsub_device_type);
	return container_of(d, struct lovsub_device, acid_cl);
}

static inline struct lov_device *lov_object_dev(struct lov_object *obj)
{
	return lu2lov_dev(obj->lo_cl.co_lu.lo_dev);
}

static inline struct lu_object *lov2lu(struct lov_object *lov)
{
	return &lov->lo_cl.co_lu;
}

static inline struct cl_object *lov2cl(struct lov_object *lov)
{
	return &lov->lo_cl;
}

static inline struct lov_object *lu2lov(const struct lu_object *obj)
{
	LINVRNT(lov_is_object(obj));
	return container_of(obj, struct lov_object, lo_cl.co_lu);
}

static inline struct lov_object *cl2lov(const struct cl_object *obj)
{
	LINVRNT(lov_is_object(&obj->co_lu));
	return container_of(obj, struct lov_object, lo_cl);
}

static inline struct lu_object *lovsub2lu(struct lovsub_object *los)
{
	return &los->lso_cl.co_lu;
}

static inline struct cl_object *lovsub2cl(struct lovsub_object *los)
{
	return &los->lso_cl;
}

static inline struct lovsub_object *cl2lovsub(const struct cl_object *obj)
{
	LINVRNT(lovsub_is_object(&obj->co_lu));
	return container_of(obj, struct lovsub_object, lso_cl);
}

static inline struct lovsub_object *lu2lovsub(const struct lu_object *obj)
{
	LINVRNT(lovsub_is_object(obj));
	return container_of(obj, struct lovsub_object, lso_cl.co_lu);
}

static inline struct lov_lock *cl2lov_lock(const struct cl_lock_slice *slice)
{
	LINVRNT(lov_is_object(&slice->cls_obj->co_lu));
	return container_of(slice, struct lov_lock, lls_cl);
}

static inline struct lov_io *cl2lov_io(const struct lu_env *env,
				const struct cl_io_slice *ios)
{
	struct lov_io *lio;

	lio = container_of(ios, struct lov_io, lis_cl);
	LASSERT(lio == lov_env_io(env));
	return lio;
}

static inline struct lov_thread_info *lov_env_info(const struct lu_env *env)
{
	struct lov_thread_info *info;

	info = lu_context_key_get(&env->le_ctx, &lov_key);
	LASSERT(info != NULL);
	return info;
}

/* lov_pack.c */
int lov_getstripe(const struct lu_env *env, struct lov_object *obj,
		  struct lov_stripe_md *lsm, struct lov_user_md __user *lump,
		  size_t size);

#endif

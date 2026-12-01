// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (c) 2008, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2011, 2017, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * Implementation of cl_io for LOV layer.
 *
 * Author: Nikita Danilov <nikita.danilov@sun.com>
 * Author: Jinshan Xiong <jinshan.xiong@whamcloud.com>
 */

#define DEBUG_SUBSYSTEM S_LOV

#include <linux/lustre/erasure_code.h>
#include <lustre_crypto.h>
#include "lov_cl_internal.h"

/** \addtogroup lov
 *  @{
 */

/**
 * lov_sub_alloc() - Allocate a new sub IO
 * @lio: top level lov IO structure
 * @index: index into lov (stripe)
 *
 * Return Pointer to allocated lov_io_sub structure
 */
static inline struct lov_io_sub *lov_sub_alloc(struct lov_io *lio, int index)
{
	struct lov_io_sub *sub;

	if (lio->lis_nr_subios == 0) {
		LASSERT(lio->lis_single_subio_index == -1);
		sub = &lio->lis_single_subio;
		lio->lis_single_subio_index = index;
		memset(sub, 0, sizeof(*sub));
	} else {
		OBD_ALLOC_PTR(sub);
	}

	if (sub) {
		INIT_LIST_HEAD(&sub->sub_list);
		INIT_LIST_HEAD(&sub->sub_linkage);
		sub->sub_subio_index = index;
	}

	return sub;
}

/**
 * lov_sub_free() - Release a sub IO
 * @lio: top level lov IO structure
 * @sub: sub io to individual stripe
 */
static inline void lov_sub_free(struct lov_io *lio, struct lov_io_sub *sub)
{
	if (sub->sub_subio_index == lio->lis_single_subio_index) {
		LASSERT(sub == &lio->lis_single_subio);
		lio->lis_single_subio_index = -1;
	} else {
		OBD_FREE_PTR(sub);
	}
}

static void lov_io_sub_fini(const struct lu_env *env, struct lov_io *lio,
			    struct lov_io_sub *sub)
{
	ENTRY;

	cl_io_fini(sub->sub_env, &sub->sub_io);

	if (sub->sub_env && !IS_ERR(sub->sub_env)) {
		cl_env_put(sub->sub_env, &sub->sub_refcheck);
		sub->sub_env = NULL;
	}
	EXIT;
}

static inline bool
is_index_within_mirror(struct lov_object *lov, int index, int mirror_index)
{
	struct lov_mirror_entry *lre;

	if (mirror_index < 0)
		return false;

	lre = lov_mirror_entry(lov, mirror_index);

	return (index >= lre->lre_start && index <= lre->lre_end);
}

static int lov_io_sub_init(const struct lu_env *env, struct lov_io *lio,
			   struct lov_io_sub *sub)
{
	struct lov_object *lov = lio->lis_object;
	struct cl_io *sub_io;
	struct cl_object *sub_obj;
	struct cl_io *io = lio->lis_cl.cis_io;
	int index = lov_comp_entry(sub->sub_subio_index);
	int stripe = lov_comp_stripe(sub->sub_subio_index);
	int result = 0;

	LASSERT(sub->sub_env == NULL);
	ENTRY;

	if (unlikely(!lov_r0(lov, index)->lo_sub ||
		     !lov_r0(lov, index)->lo_sub[stripe]))
		RETURN(-EIO);

	LASSERTF(ergo(lov_is_flr(lov) && !lio->lis_all_mirrors,
		      /* within data mirror */
		      is_index_within_mirror(lov, index,
					     lio->lis_mirror_index) ||
		      /* within parity mirror */
		      is_index_within_mirror(lov, index,
					     lov_parity_mirror_index_from_data(
						     lio,
						     lio->lis_mirror_index))),
		 DFID "iot = %d, index = %d, mirror = %d\n",
		 PFID(lu_object_fid(lov2lu(lov))), io->ci_type, index,
		 lio->lis_mirror_index);

	/* obtain new environment */
	sub->sub_env = cl_env_get(&sub->sub_refcheck);
	if (IS_ERR(sub->sub_env)) {
		result = PTR_ERR(sub->sub_env);
		RETURN(result);
	}

	sub_obj = lovsub2cl(lov_r0(lov, index)->lo_sub[stripe]);
	sub_io  = &sub->sub_io;

	sub_io->ci_obj    = sub_obj;
	sub_io->ci_result = 0;

	sub_io->ci_parent  = io;
	sub_io->ci_lockreq = io->ci_lockreq;
	sub_io->ci_type    = io->ci_type;
	sub_io->ci_no_srvlock = io->ci_no_srvlock;
	sub_io->ci_noatime = io->ci_noatime;
	sub_io->ci_async_readahead = io->ci_async_readahead;
	sub_io->ci_lock_no_expand = io->ci_lock_no_expand;
	sub_io->ci_ndelay = io->ci_ndelay;
	sub_io->ci_layout_version = io->ci_layout_version;
	sub_io->ci_tried_all_mirrors = io->ci_tried_all_mirrors;
	sub_io->ci_parity_io = io->ci_parity_io;
	sub_io->ci_parity_eof = io->ci_parity_eof;

	result = cl_io_sub_init(sub->sub_env, sub_io, io->ci_type, sub_obj);

	if (result < 0)
		lov_io_sub_fini(env, lio, sub);

	RETURN(result);
}

/**
 * lov_sub_lookup() - Find an existing sub IO
 * @lio: top level lov IO structure
 * @index: composite index of the stripe, see lov_comp_index()
 *
 * Unlike lov_sub_get(), never allocate a new sub IO.
 *
 * Return: the sub IO for @index, or NULL if this IO has none
 */
struct lov_io_sub *lov_sub_lookup(struct lov_io *lio, int index)
{
	struct lov_io_sub *sub;

	list_for_each_entry(sub, &lio->lis_subios, sub_list) {
		if (sub->sub_subio_index == index)
			return sub;
	}

	return NULL;
}

struct lov_io_sub *lov_sub_get(const struct lu_env *env,
			       struct lov_io *lio, int index)
{
	struct lov_io_sub *sub;
	int rc = 0;

	ENTRY;

	sub = lov_sub_lookup(lio, index);
	if (!sub) {
		sub = lov_sub_alloc(lio, index);
		if (!sub)
			GOTO(out, rc = -ENOMEM);

		rc = lov_io_sub_init(env, lio, sub);
		if (rc < 0) {
			lov_sub_free(lio, sub);
			GOTO(out, rc);
		}

		list_add_tail(&sub->sub_list, &lio->lis_subios);
		lio->lis_nr_subios++;
	}
out:
	if (rc < 0)
		sub = ERR_PTR(rc);
	else
		sub->sub_io.ci_noquota = lio->lis_cl.cis_io->ci_noquota;
	RETURN(sub);
}

/*
 * Lov io operations.
 */

/**
 * lov_io_subio_init() -  Initilize LOV I/O operation
 * @env: lustre environment
 * @lio: Pointer to struct lov_io
 * @io: highlevel I/O request
 *
 * Return:
 * * %0 on success
 * * %negative on failure
 */
static int lov_io_subio_init(const struct lu_env *env, struct lov_io *lio,
			     struct cl_io *io)
{
	ENTRY;

	LASSERT(lio->lis_object != NULL);

	INIT_LIST_HEAD(&lio->lis_subios);
	lio->lis_single_subio_index = -1;
	lio->lis_nr_subios = 0;

	RETURN(0);
}

/*
 * Does a component in a non-primary mirror hold a copy of the data that is
 * about to be overwritten, so that the MDS has to mark it stale?
 *
 * This is deliberately not lle_valid.  lle_valid answers a second question
 * as well -- may this client do IO to the component -- and a component
 * whose pattern was not negotiated with the MDS (LOV_PATTERN_PARITY from an
 * MDS that does not advertise it) is !lle_valid while still mirroring
 * the data.  Skipping such a component here would let the write land
 * without the copy ever being marked stale, so a later resync would not
 * rebuild it.
 *
 * Components already flagged stale need nothing further, and components
 * whose pattern or magic this client does not understand at all are left
 * alone, as they were before layout pattern negotiation.
 *
 * Return: true if the MDS must stale @lle to allow the write.
 */
static bool lov_lle_needs_stale(const struct lov_layout_entry *lle)
{
	const struct lov_stripe_md_entry *lsme = lle->lle_lsme;

	if (lsme->lsme_flags & LCME_FL_STALE)
		return false;

	return lov_pattern_supported(lsme->lsme_pattern) &&
	       lov_supported_comp_magic(lsme->lsme_magic);
}

/*
 * Decide if it will need write intent RPC
 */
static int lov_io_mirror_write_intent(struct lov_io *lio,
	struct lov_object *obj, struct cl_io *io)
{
	struct lu_object *lobj = lov2lu(obj);
	struct lov_device *dev = lov_object_dev(obj);
	struct lov_layout_composite *comp = &obj->u.composite;
	struct lu_extent *ext = &io->ci_write_intent;
	struct lov_mirror_entry *lre;
	struct lov_mirror_entry *primary;
	struct lov_layout_entry *lle;
	size_t count = 0;

	ENTRY;

	*ext = (typeof(*ext)) { lio->lis_pos, lio->lis_endpos };
	io->ci_need_write_intent = 0;

	if (!(io->ci_type == CIT_WRITE || cl_io_is_mkwrite(io) ||
	      cl_io_is_fallocate(io) || cl_io_is_trunc(io)))
		RETURN(0);

	/*
	 * FLR: check if it needs to send a write intent RPC to server.
	 * Writing to sync_pending file needs write intent RPC to change
	 * the file state back to write_pending, so that the layout version
	 * can be increased when the state changes to sync_pending at a later
	 * time. Otherwise there exists a chance that an evicted client may
	 * dirty the file data while resync client is working on it.
	 * Designated I/O is allowed for resync workload.
	 */
	if (lov_flr_state(obj) == LCM_FL_RDONLY ||
	    (lov_flr_state(obj) == LCM_FL_SYNC_PENDING &&
	     io->ci_designated_mirror == 0)) {
		io->ci_need_write_intent = 1;
		RETURN(0);
	}

	LASSERT((lov_flr_state(obj) == LCM_FL_WRITE_PENDING));
	LASSERT(comp->lo_preferred_mirror >= 0);

	/*
	 * need to iterate all components to see if there are
	 * multiple components covering the writing component
	 */
	primary = &comp->lo_mirrors[comp->lo_preferred_mirror];
	if (primary->lre_stale || !primary->lre_valid) {
		/**
		 * new server could pick a primary mirror which old client
		 * does not recognize, and old client would mark it as
		 * invalid.
		 */
		CERROR("%s:"DFID": cannot find known valid non-stale mirror, could be new server picked a mirror which this client "
		       "does not recognize.\n",
		       lov2obd(dev->ld_lov)->obd_name,
		       PFID(lu_object_fid(lobj)));
		RETURN(-EIO);
	}

	lov_foreach_mirror_layout_entry(obj, lle, primary) {
		LASSERT(lle->lle_valid);
		if (!lu_extent_is_overlapped(ext, lle->lle_extent))
			continue;

		ext->e_start = min(ext->e_start, lle->lle_extent->e_start);
		ext->e_end = max(ext->e_end, lle->lle_extent->e_end);
		++count;
	}
	if (count == 0) {
		CERROR("%s:"DFID": cannot find any valid components covering file extent "
		       DEXT", mirror: %d\n",
		       lov2obd(dev->ld_lov)->obd_name,
		       PFID(lu_object_fid(lobj)), PEXT(ext),
		       primary->lre_mirror_id);
		RETURN(-EIO);
	}

	count = 0;
	lov_foreach_mirror_entry(obj, lre) {
		if (lre == primary)
			continue;

		lov_foreach_mirror_layout_entry(obj, lle, lre) {
			if (!lov_lle_needs_stale(lle))
				continue;

			if (lu_extent_is_overlapped(ext, lle->lle_extent)) {
				++count;
				break;
			}
		}
	}

	CDEBUG(D_VFSTRACE, DFID "there are %zd components to be staled to modify file extent "
	       DEXT", iot: %d\n",
	       PFID(lu_object_fid(lobj)), count, PEXT(ext), io->ci_type);

	io->ci_need_write_intent = count > 0;

	RETURN(0);
}

static bool lov_find_comp_with_ec(struct lov_io *lio, struct lov_object *lov,
				  int *mirror_index)
{
	struct lov_device *dev = lov_object_dev(lov);
	struct lov_layout_composite *comp = &lov->u.composite;
	struct lu_extent ext = { .e_start = lio->lis_pos,
				 .e_end = lio->lis_endpos };
	unsigned short mirror_count;
	__u16 data_mirror_id;
	int i;

	ENTRY;
	/* EC components are only used in FLR */
	if (!lov_is_flr(lov))
		RETURN(false);

	mirror_count = comp->lo_mirror_count;
	for (i = 0; i < mirror_count; i++) {
		struct lov_layout_entry *parity_lle = NULL;
		struct lov_layout_entry *lle;

		lov_foreach_mirror_layout_entry(lov, lle,
						&comp->lo_mirrors[i]) {
			if (!(lle->lle_lsme->lsme_flags & LCME_FL_PARITY))
				continue;

			/* a later server may map parity to data differently */
			if (lle->lle_lsme->lsme_ec_version >
			    LCME_EC_VERSION_MAX)
				continue;

			/* parity component */
			if (lu_extent_is_overlapped(&ext, lle->lle_extent)) {
				if (!lle->lle_valid) {
					/* skip parity that is stale, or that
					 * this client did not negotiate
					 */
					parity_lle = NULL;
					break;
				}

				/*
				 * capture the match while 'lle' is valid --
				 * after the loop it points one past the last
				 * entry (lle_lsme == NULL).
				 */
				parity_lle = lle;
			}
		}
		if (parity_lle) {
			/*
			 * a parity component's mirror_link_id is the id of
			 * the data mirror it protects.
			 */
			data_mirror_id =
				parity_lle->lle_lsme->lsme_mirror_link_id;
			*mirror_index = lov_mirror_index_by_id(
							lov, data_mirror_id);
			if (*mirror_index < 0) {
				CERROR("%s:"DFID": failed to find data mirror %u: rc = %d\n",
				       lov2obd(dev->ld_lov)->obd_name,
				       PFID(lu_object_fid(lov2lu(lov))),
				       data_mirror_id, *mirror_index);
				RETURN(false);
			}
			RETURN(true);
		}
	}

	RETURN(false);
}

/**
 * lov_parity_geom_init() - Parity placement of a data/parity component pair
 * @data_lsme: data component
 * @parity_lsme: parity component protecting @data_lsme
 * @g: geometry (output)
 *
 * The parity objects are addressed from lsme_stripe_origin(), set when the
 * layout is unpacked, so offsets mapped with @g must count from the same
 * origin. lsm_parity_origin_init() leaves the origin at e_start while
 * @data_lsme is not instantiated, or when the pair does not match; the
 * layout is unpacked again once the data component is instantiated.
 *
 * Return: 0, or -EIO if the pair does not match: no raid sets, another
 * stripe size, slot count or origin.
 */
static int lov_parity_geom_init(const struct lov_stripe_md_entry *data_lsme,
				const struct lov_stripe_md_entry *parity_lsme,
				struct ec_parity_geom *g)
{
	ec_parity_geom_init(g, data_lsme->lsme_stripe_count,
			    parity_lsme->lsme_dstripe_count,
			    data_lsme->lsme_stripe_size,
			    data_lsme->lsme_extent.e_start);
	if (!ec_raidset_count(&g->epg_split) ||
	    data_lsme->lsme_stripe_size != parity_lsme->lsme_stripe_size ||
	    ec_raidset_count(&g->epg_split) != lsme_slot_count(parity_lsme) ||
	    g->epg_origin != lsme_stripe_origin(parity_lsme))
		return -EIO;
	return 0;
}

/**
 * lov_io_parity_span() - Parity byte span for one data/parity pair
 * @data_lsme: data component stripe metadata
 * @parity_lsme: parity component stripe metadata
 * @data_end: exclusive end of data in file offset space
 *
 * Returns how many bytes of parity are written for data in
 * [data_lsme->lsme_extent.e_start, data_end).
 * May overestimate (holes) but must not be short.
 *
 * The return is a length in the parity-mirror offset space (added to
 * e_start by the caller). EC: one stripe_size per raidset.
 */
static loff_t lov_io_parity_span(struct lov_stripe_md_entry *data_lsme,
				 struct lov_stripe_md_entry *parity_lsme,
				 loff_t data_end)
{
	struct ec_parity_geom g;
	loff_t comp_start = data_lsme->lsme_extent.e_start;
	__u64 data_upto;
	__u64 width;
	loff_t size;

	if (data_end <= comp_start)
		return 0;

	data_upto = min_t(__u64, (__u64)data_end,
			  data_lsme->lsme_extent.e_end);
	ec_parity_geom_init(&g, data_lsme->lsme_stripe_count,
			    parity_lsme->lsme_dstripe_count,
			    data_lsme->lsme_stripe_size, comp_start);
	if (!ec_raidset_count(&g.epg_split))
		return 0;
	/* up to the end of the parity row holding the last data byte */
	size = ec_data_to_parity_row_end(&g, data_upto - 1) - comp_start;
	if (g.epg_origin == lsme_stripe_origin(parity_lsme))
		return size;

	/*
	 * Slots count from e_start (see lov_parity_geom_init()), so the parity
	 * may also lie within one parity row per data stripe set from
	 * e_start: take the larger bound, never an underestimate. The
	 * stripe width can reach 4GiB, more than do_div() can divide by.
	 */
	width = (__u64)data_lsme->lsme_stripe_count *
		data_lsme->lsme_stripe_size;
	return max_t(loff_t, size,
		     div64_u64(data_upto - comp_start + width - 1, width) *
		     ec_parity_width(ec_raidset_count(&g.epg_split),
				     parity_lsme->lsme_stripe_size));
}

/**
 * lov_io_find_data_comp() - Find data component matching parity extent
 * @obj: lov object
 * @data_lre: data mirror entry
 * @parity_ext: parity component extent
 *
 * Return: matching layout entry, or NULL
 */
static struct lov_layout_entry *
lov_io_find_data_comp(struct lov_object *obj, struct lov_mirror_entry *data_lre,
		      struct lu_extent *parity_ext)
{
	struct lov_layout_entry *data_lle;

	lov_foreach_mirror_layout_entry(obj, data_lle, data_lre) {
		if (lu_extent_is_equal(parity_ext,
				       &data_lle->lle_lsme->lsme_extent))
			return data_lle;
	}

	return NULL;
}

/**
 * lov_io_parity_eof() - Parity mirror EOF from @data_size and RAID geometry
 * @obj: lov object
 * @mirror_index: parity mirror index
 * @data_size: data mirror file size
 *
 * For each parity component below @data_size, add lov_io_parity_span() to
 * its extent start; return the maximum. May overestimate but not underestimate.
 *
 * Return: EOF in the parity-mirror offset space, or 0 on error
 */
static loff_t lov_io_parity_eof(struct lov_object *obj, int mirror_index,
				loff_t data_size)
{
	struct lov_device *dev = lov_object_dev(obj);
	struct lov_mirror_entry *parity_lre;
	struct lov_mirror_entry *data_lre;
	struct lov_layout_entry *parity_lle;
	struct lov_layout_entry *data_lle;
	struct lu_extent *ext;
	__u16 data_mirror_id;
	loff_t parity_eof = 0;

	if (data_size == 0)
		return 0;

	parity_lre = lov_mirror_entry(obj, mirror_index);
	parity_lle = lov_entry(obj, parity_lre->lre_start);

	if (!lsme_is_parity(parity_lle->lle_lsme))
		return 0;

	data_mirror_id = parity_lle->lle_lsme->lsme_mirror_link_id;
	data_lre = lov_mirror_by_id(obj, data_mirror_id);
	if (data_lre == NULL)
		return 0;

	lov_foreach_mirror_layout_entry(obj, parity_lle, parity_lre) {
		loff_t seg_eof;

		ext = &parity_lle->lle_lsme->lsme_extent;
		if (data_size <= ext->e_start)
			continue;

		/* a later server may map parity to data differently, so
		 * its size cannot be computed here: leave it out
		 */
		if (parity_lle->lle_lsme->lsme_ec_version >
		    LCME_EC_VERSION_MAX)
			continue;

		data_lle = lov_io_find_data_comp(obj, data_lre, ext);
		if (data_lle == NULL) {
			CERROR("%s:"DFID": no data component matching parity extent "DEXT" (parity mirror %u, data mirror %u)\n",
			       lov2obd(dev->ld_lov)->obd_name,
			       PFID(lu_object_fid(lov2lu(obj))), PEXT(ext),
			       parity_lre->lre_mirror_id, data_mirror_id);
			continue;
		}

		/*
		 * Or we could just find the last valid data component,
		 * e.g. the one with actual data written? For security, I
		 * prefer not to do this here.
		 */
		seg_eof = ext->e_start +
			  lov_io_parity_span(data_lle->lle_lsme,
					     parity_lle->lle_lsme,
					     data_size);
		if (seg_eof > parity_eof)
			parity_eof = seg_eof;
	}

	CDEBUG(D_INODE, DFID ": parity EOF calc: data_size=%lld parity_eof=%lld\n",
	       PFID(lu_object_fid(lov2lu(obj))), data_size, parity_eof);

	return parity_eof;
}

static loff_t lov_io_top_file_size(const struct lu_env *env,
				   struct lov_object *obj)
{
	struct cl_object *top_obj = cl_object_top(&obj->lo_cl);
	struct cl_attr attr = { 0 };

	cl_object_attr_lock(top_obj);
	if (top_obj->co_ops->coo_attr_get)
		top_obj->co_ops->coo_attr_get(env, top_obj, &attr);
	cl_object_attr_unlock(top_obj);

	return attr.cat_size;
}

/* The client OSC behind a sub-object, or NULL if its import is already
 * gone.
 */
static struct client_obd *lov_sub_cli(struct lovsub_object *los)
{
	struct lovsub_device *sub = lu2lovsub_dev(los->lso_cl.co_lu.lo_dev);
	struct obd_device *obd = sub->acid_next->cd_lu_dev.ld_obd;

	if (unlikely(!obd || !obd->u.cli.cl_import))
		return NULL;
	return &obd->u.cli;
}

/**
 * lov_sub_unreachable() - Is the sub-object's import unable to serve reads?
 * @los: LOV sub-object to check
 *
 * See imp_unreachable().
 */
static bool lov_sub_unreachable(struct lovsub_object *los)
{
	struct client_obd *cli = lov_sub_cli(los);
	struct obd_import *imp;

	if (!cli)
		return false;
	imp = cli->cl_import;
	if (unlikely(!imp))
		return false;

	return imp_unreachable(imp);
}

/* Did the OSC mark the import slow after a no-delay read hit its soft
 * deadline?  The mark is read without a lock; a stale answer only changes
 * routing for one IO.
 */
static bool lov_sub_slow(struct lovsub_object *los)
{
	struct client_obd *cli = lov_sub_cli(los);

	return cli && ktime_after(READ_ONCE(cli->cl_read_slow_until),
				  ktime_get());
}

/* A read should avoid this sub-object's OST. */
static bool lov_sub_unavailable(struct lovsub_object *los)
{
	return lov_sub_unreachable(los) || lov_sub_slow(los);
}

/**
 * lov_sub_loaded() - Is the sub-object's OST slower than it usually is?
 * @los: LOV sub-object to check
 * @pages: read size in pages, selects the latency estimates
 *
 * Compares the OSC's smoothed latency for reads of this size against the
 * median of all of its reads of this size since mount (io_latency_stats).
 * Most small reads are served from the OSS cache, so an OST reading from
 * disk is many times its median without being loaded; it must also be
 * slow on the scale of the soft deadline.  The estimates are read without
 * a lock; a stale answer only changes the policy for one IO.
 *
 * Return: true if the smoothed latency is above twice the median and
 * above an eighth of slow_read_min_ms
 */
static bool lov_sub_loaded(struct lovsub_object *los, u32 pages)
{
	struct client_obd *cli = lov_sub_cli(los);
	int bucket = min_t(int, fls(pages) - 1, OSC_LAT_BUCKETS - 1);
	struct obd_histogram *oh;
	unsigned long sum = 0;
	unsigned long half;
	u32 srtt;
	int i;

	if (!cli || !cli->cl_read_io_latency_by_size || bucket < 0)
		return false;

	srtt = READ_ONCE(cli->cl_read_rtt[bucket].ort_srtt);
	oh = &cli->cl_read_io_latency_by_size[bucket];
	for (i = 0; i < OBD_HIST_MAX; i++)
		sum += READ_ONCE(oh->oh_buckets[i]);
	/* too little history to tell what is usual */
	if (!srtt || sum < 16)
		return false;

	/* bucket i holds latencies up to 2^i usec */
	for (i = 0, half = 0; i < OBD_HIST_MAX; i++) {
		half += READ_ONCE(oh->oh_buckets[i]);
		if (half * 2 >= sum)
			break;
	}

	return srtt > 2UL << min(i, 30) &&
	       srtt > osc_slow_read_min_ms(cli) * USEC_PER_MSEC / 8;
}

/* The stripes [*@first, *@last) of the raid set that holds @stripe; a
 * component without parity is one set.
 */
void lov_ec_raid_set(struct lov_stripe_md_entry *lsme, int stripe,
		     int *first, int *last)
{
	struct ec_split_comp sc;
	int base = 0;
	int k;

	if (lsme->lsme_dstripe_count == 0) {
		*first = 0;
		*last = lsme->lsme_stripe_count;
		return;
	}

	ec_split_stripes(lsme->lsme_stripe_count, lsme->lsme_dstripe_count,
			 &sc);
	k = sc.esc_k0;
	if (stripe >= sc.esc_k0 * sc.esc_n0) {
		base = sc.esc_k0 * sc.esc_n0;
		k = sc.esc_k1;
	}
	*first = stripe - (stripe - base) % k;
	*last = *first + k;
}

/**
 * lov_ec_set_parity_budget() - Data stripes a raid set's parity can rebuild
 * @lio: LOV IO of the read
 * @mirror_index: index of the data mirror
 * @index: data component index
 * @first: first data stripe of the raid set
 * @ext: extent of the read
 *
 * The raid set holding stripe @first in each stripe row that @ext touches
 * has its own parity stripes; count those the read can use.
 *
 * Return: the smallest number of usable parity stripes of the raid set in
 * the rows @ext touches, 0 if it cannot be determined
 */
int lov_ec_set_parity_budget(struct lov_io *lio, int mirror_index,
			     int index, int first, struct lu_extent *ext)
{
	struct lov_object *lov = lio->lis_object;
	struct lov_stripe_md_entry *lsme = lov_lse(lov, index);
	u64 row_size = (u64)lsme->lsme_stripe_size * lsme->lsme_stripe_count;
	u64 start = max(ext->e_start, lsme->lsme_extent.e_start);
	u64 end = min(ext->e_end, lsme->lsme_extent.e_end);
	int parity_mir_idx;
	int budget = INT_MAX;
	u64 row;

	parity_mir_idx = lov_parity_mirror_index_from_data(lio, mirror_index);
	if (parity_mir_idx < 0 || !lsme->lsme_dstripe_count || start >= end)
		return 0;

	/* data stripe rows count from file offset 0, not from e_start */
	for (row = div64_u64(start, row_size); row * row_size < end; row++) {
		loff_t off = row * row_size;
		struct lov_stripe_md_entry *lsme_p;
		struct lov_layout_raid0 *r0;
		struct ec_parity_geom g;
		int pcount = lsme->lsme_cstripe_count;
		loff_t poff;
		int pindex;
		int base;
		int p;
		int i;

		/* as lov_io_ec_rd_start() finds this raid set's parity */
		pindex = lov_io_layout_at_mirror(lio, max_t(loff_t, off, start),
						 parity_mir_idx);
		if (pindex < 0 || !lsm_entry_inited(lov->lo_lsm, pindex) ||
		    !lov_entry(lov, pindex)->lle_valid)
			return 0;
		lsme_p = lov_lse(lov, pindex);
		if (lov_parity_geom_init(lsme, lsme_p, &g))
			return 0;
		/* @first starts the raid set in its stripe row */
		ec_data_to_parity(&g, off + (loff_t)first *
				  lsme->lsme_stripe_size, &poff);
		r0 = lov_r0(lov, pindex);
		base = lov_stripe_number(lov->lo_lsm, pindex, poff);
		for (i = 0, p = pcount; i < pcount; i++) {
			struct lovsub_object *los = r0->lo_sub[(base + i) %
							       r0->lo_nr];

			if (!los || lov_sub_unavailable(los))
				p--;
		}
		budget = min(budget, p);
	}

	return budget == INT_MAX ? 0 : budget;
}

/* Count the stripes in [@first, @last) of component @index that are on
 * unreachable OSTs (@hard) and on slow-marked ones (@slow), of those that
 * hold data of @ext.
 */
static void lov_ec_raid_set_count(struct lov_object *lov, int index,
				  int first, int last, struct lu_extent *ext,
				  int *hard, int *slow)
{
	struct lov_layout_raid0 *r0 = lov_r0(lov, index);
	int i;

	*hard = 0;
	*slow = 0;
	for (i = first; i < last && i < r0->lo_nr; i++) {
		struct lovsub_object *los = r0->lo_sub[i];

		if (!los || !lov_stripe_intersects(lov->lo_lsm, index, i, ext,
						   NULL, NULL))
			continue;
		if (lov_sub_unreachable(los))
			(*hard)++;
		else if (lov_sub_slow(los))
			(*slow)++;
	}
}

enum lov_ec_route {
	LOV_EC_INTACT,		/* every stripe the read touches is available */
	LOV_EC_RECONSTRUCT,	/* rebuild the unavailable ones from parity */
	LOV_EC_WAIT,		/* parity cannot stand in: read them and wait */
};

/* Does the read touch only part of the raid set [@first, @last) of
 * component @index, and are most of the stripes it does not touch on
 * loaded OSTs?  Reconstructing such a read reads all of those stripes,
 * many times the size of the read, so it would add to the load.
 */
static bool lov_ec_raid_set_busy(struct lov_object *lov, int index,
				 int first, int last, struct lu_extent *ext)
{
	struct lov_layout_raid0 *r0 = lov_r0(lov, index);
	u64 bytes = min_t(u64, ext->e_end - ext->e_start,
			  lov_lse(lov, index)->lsme_stripe_size);
	u32 pages = max_t(u32, bytes >> PAGE_SHIFT, 1);
	int touched = 0;
	int loaded = 0;
	int peers = 0;
	int i;

	for (i = first; i < last && i < r0->lo_nr; i++)
		if (lov_stripe_intersects(lov->lo_lsm, index, i, ext,
					  NULL, NULL))
			touched++;
	if (!touched)
		return false;

	for (i = first; i < last && i < r0->lo_nr; i++) {
		struct lovsub_object *los = r0->lo_sub[i];

		if (!los || lov_sub_unreachable(los) ||
		    lov_stripe_intersects(lov->lo_lsm, index, i, ext,
					  NULL, NULL))
			continue;
		peers++;
		if (lov_sub_loaded(los, pages))
			loaded++;
	}

	return loaded * 2 > peers;
}

/**
 * lov_ec_io_route() - Reconstruct a read's unavailable stripes, or wait?
 * @lio: LOV IO of the read, [lis_pos, lis_endpos)
 * @mirror_index: index of the data mirror to check
 * @file_size: size of the file, stripes past it hold no data to read
 * @busy: set if the read touches part of a raid set on loaded OSTs
 *
 * Looks at each raid set of the mirror's EC components in which the read
 * touches a data stripe on an unreachable or slow-marked OST.  A dead
 * stripe is reconstructed when the parity covers the set's dead stripes,
 * reading any slow ones, and a slow one only when the parity covers every
 * unavailable stripe of the set, as past that the reconstruction would
 * wait on a slow OST anyway.  Nor is a slow one when the read touches
 * only part of the raid set and most of the other stripes are on loaded
 * OSTs (lov_ec_raid_set_busy()), as the extra reads would add to the load
 * that likely made it slow.  Stripes the read does not touch are ignored,
 * so a read of a live stripe of a degraded file stays on the normal path.
 * A raid set with more dead stripes than its parity can stand in for
 * makes the whole read wait only if no other raid set it touches can be
 * rebuilt; otherwise CIT_EC_RD rebuilds those and waits for that raid set
 * alone (cl_io::ci_ec_wait).
 *
 * Return: LOV_EC_INTACT if the read touches no unavailable stripe,
 * LOV_EC_RECONSTRUCT to rebuild them from parity, LOV_EC_WAIT if the
 * parity cannot stand in for them.
 */
static enum lov_ec_route lov_ec_io_route(struct lov_io *lio, int mirror_index,
					 loff_t file_size, bool *busy)
{
	struct lov_object *lov = lio->lis_object;
	struct lov_mirror_entry *lre = lov_mirror_entry(lov, mirror_index);
	struct lu_extent ext = { .e_start = lio->lis_pos,
				 .e_end = lio->lis_endpos };
	struct lov_stripe_md_entry *lsme;
	struct lov_layout_entry *lle;
	struct lu_extent rows_ext;
	bool need_dead = false;
	bool wait_dead = false;
	bool skip_slow = false;
	bool wait_slow = false;
	u64 row_size;
	int budget;

	lov_foreach_mirror_layout_entry(lov, lle, lre) {
		struct lov_layout_raid0 *r0 = &lle->lle_raid0;
		int index;
		int first;
		int last;

		if (!lle->lle_valid || lle->lle_lsme->lsme_dstripe_count == 0 ||
		    !r0->lo_sub ||
		    !lu_extent_is_overlapped(&ext, lle->lle_extent))
			continue;

		index = lov_layout_entry_index(lov, lle);
		lsme = lle->lle_lsme;
		row_size = (u64)lsme->lsme_stripe_size *
			   lsme->lsme_stripe_count;
		/* stripe rows count from file offset 0, not from e_start */
		rows_ext.e_start = div64_u64(max(ext.e_start,
						 lsme->lsme_extent.e_start),
					     row_size) * row_size;
		rows_ext.e_end = file_size;
		if (ext.e_end < file_size && ext.e_end > rows_ext.e_start)
			rows_ext.e_end = min_t(u64, file_size,
				rows_ext.e_start + row_size *
				div64_u64(ext.e_end - rows_ext.e_start +
					  row_size - 1, row_size));
		for (first = 0; first < r0->lo_nr; first = last) {
			bool set_busy;
			int io_hard;
			int io_slow;
			int hard;
			int slow;

			lov_ec_raid_set(lle->lle_lsme, first, &first, &last);
			set_busy = lov_ec_raid_set_busy(lov, index, first,
							last, &ext);
			if (set_busy)
				*busy = true;
			lov_ec_raid_set_count(lov, index, first, last, &ext,
					      &io_hard, &io_slow);
			if (io_hard + io_slow == 0)
				continue;

			budget = lov_ec_set_parity_budget(lio, mirror_index,
							  index, first, &ext);
			/* the stripes of the rows the read touches holding
			 * data, which a reconstruction reads
			 */
			lov_ec_raid_set_count(lov, index, first, last,
					      &rows_ext, &hard, &slow);
			/* a dead stripe is rebuilt if the parity covers the
			 * dead ones, reading any slow ones; a slow one only if
			 * it covers them all
			 */
			if (io_hard > 0 && hard <= budget)
				need_dead = true;
			else if (io_hard > 0)
				wait_dead = true;
			else if (hard + slow <= budget && !set_busy)
				skip_slow = true;
			else
				wait_slow = true;
		}
	}

	/* CIT_EC_RD waits only for the raid sets it cannot rebuild; waiting
	 * for the whole read just spares it a pass when none can be rebuilt
	 */
	if (need_dead)
		return LOV_EC_RECONSTRUCT;
	if (wait_dead)
		return LOV_EC_WAIT;
	if (wait_slow)
		return LOV_EC_WAIT;
	return skip_slow ? LOV_EC_RECONSTRUCT : LOV_EC_INTACT;
}

static bool lov_has_parity_mirror(struct lov_object *obj)
{
	struct lov_mirror_entry *lre;

	lov_foreach_mirror_entry(obj, lre)
		if (lre->lre_parity)
			return true;

	return false;
}

/* Number of data mirrors with a valid component covering lis_pos */
static int lov_io_data_mirrors(struct lov_io *lio, struct lov_object *obj)
{
	struct lu_extent ext = { .e_start = lio->lis_pos,
				 .e_end = lio->lis_pos + 1 };
	struct lov_mirror_entry *lre;
	struct lov_layout_entry *lle;
	int count = 0;

	lov_foreach_mirror_entry(obj, lre) {
		if (!lre->lre_valid || lre->lre_foreign || lre->lre_parity)
			continue;

		lov_foreach_mirror_layout_entry(obj, lle, lre) {
			if (lle->lle_valid &&
			    lu_extent_is_overlapped(&ext, lle->lle_extent)) {
				count++;
				break;
			}
		}
	}

	return count;
}

static int lov_io_mirror_init(const struct lu_env *env, struct lov_io *lio,
			      struct lov_object *obj, struct cl_io *io)
{
	struct lov_layout_composite *comp = &obj->u.composite;
	bool skipped_parity = false;
	bool ec_degraded = false;
	bool ec_wait = false;
	bool parity_ok;
	int data_mirrors = 0;
	int index = -ENOENT;
	int pidx;
	int i;
	int result = 0;

	ENTRY;

	if (io->ci_type == CIT_EC_RD) {
		if (lov_find_comp_with_ec(lio, obj, &index)) {
			lio->lis_mirror_index = index;
			GOTO(ndelay_retry, result);
		}

		/* no parity in sync can rebuild the data, e.g. after a write
		 * before a resync, so read the stripes and wait for their
		 * OSTs, as for a file without parity.  A nowait read gets
		 * -EAGAIN, to be retried where it may block.
		 */
		if (io->ci_iocb_nowait)
			RETURN(-EAGAIN);

		CDEBUG(D_VFSTRACE, DFID": no parity in sync, wait for OSTs\n",
		       PFID(lu_object_fid(lov2lu(obj))));
		io->u.ci_ec.ec_wait_start = lio->lis_pos;
		io->u.ci_ec.ec_wait_end = lio->lis_endpos;
		io->ci_ec_wait = 1;
		io->ci_need_restart = 1;
		RETURN(-ENODATA);
	}

	if (!lov_is_flr(obj)) {
		/* only locks/pages are manipulated for CIT_MISC op, no
		 * cl_io_loop() will be called, don't check/set mirror info.
		 */
		if (io->ci_type != CIT_MISC) {
			LASSERT(comp->lo_preferred_mirror == 0);
			lio->lis_mirror_index = comp->lo_preferred_mirror;
		}
		io->ci_ndelay = 0;
		/* the OST stores the first layout version it sees, so a
		 * version not checked against lsm_layout_gen must not be
		 * sent to the OSTs.
		 */
		io->ci_layout_version = 0;
		RETURN(0);
	}

	/* transfer the layout version for verification */
	if (io->ci_layout_version == 0)
		io->ci_layout_version = obj->lo_lsm->lsm_layout_gen;

	/* In-sync parity behind the read is what makes it an EC read; with
	 * none, a slow or dead stripe is handled like a plain mirror's.
	 */
	parity_ok = lov_find_comp_with_ec(lio, obj, &pidx);
	data_mirrors = lov_io_data_mirrors(lio, obj);

	/* find the corresponding mirror for designated mirror IO, which has
	 * ci_ndelay only from LL_IO_SCOPE_FL_NDELAY, to fail rather than
	 * wait for an OST
	 */
	if (io->ci_designated_mirror > 0) {
		struct lov_mirror_entry *entry;

		CDEBUG(D_LAYOUT, "designated I/O mirror state: %d, ndelay %d\n",
		       lov_flr_state(obj), io->ci_ndelay);

		if ((cl_io_is_trunc(io) || io->ci_type == CIT_WRITE ||
		     cl_io_is_fallocate(io)) &&
		    (io->ci_layout_version != obj->lo_lsm->lsm_layout_gen)) {
			/*
			 * For resync I/O, the ci_layout_version was the layout
			 * version when resync starts. If it doesn't match the
			 * current object layout version, it means the layout
			 * has been changed
			 */
			RETURN(-ESTALE);
		}

		io->ci_layout_version |= LU_LAYOUT_RESYNC;

		index = 0;
		lio->lis_mirror_index = -1;
		lov_foreach_mirror_entry(obj, entry) {
			if (entry->lre_mirror_id ==
			    io->ci_designated_mirror) {
				lio->lis_mirror_index = index;
				break;
			}

			index++;
		}

		if (lio->lis_mirror_index < 0)
			RETURN(-EINVAL);

		/* a foreign mirror holds no file data in Lustre */
		if (lov_mirror_entry(obj, lio->lis_mirror_index)->lre_foreign)
			RETURN(-EINVAL);

		/* Set ci_parity_io if this is a parity mirror */
		io->ci_parity_io =
			lov_mirror_entry(obj, lio->lis_mirror_index)->lre_parity;

		/* Calculate parity EOF if this is a parity mirror */
		if (io->ci_parity_io) {
			loff_t file_size;

			/*
			 * Get file size from the top (VVP) layer only.
			 * We can't use cl_object_attr_get() here because it
			 * walks through all layers and the LOV layer would
			 * reset cat_size to 0 before recalculating from
			 * stripe attributes (which may not be populated yet).
			 * The VVP layer's coo_attr_get reads i_size directly
			 * from the inode.
			 */
			file_size = lov_io_top_file_size(env, obj);

			io->ci_parity_eof = lov_io_parity_eof(obj,
					lio->lis_mirror_index, file_size);
			CDEBUG(D_INODE, "designated parity IO: mirror_idx=%d, "
			       "file_size=%llu, parity_eof=%lld\n",
			       lio->lis_mirror_index, file_size,
			       io->ci_parity_eof);
		}

		RETURN(0);
	}

	result = lov_io_mirror_write_intent(lio, obj, io);
	if (result)
		RETURN(result);

	if (io->ci_need_write_intent) {
		CDEBUG(D_VFSTRACE, DFID " need write intent for [%llu, %llu)\n",
		       PFID(lu_object_fid(lov2lu(obj))),
		       lio->lis_pos, lio->lis_endpos);

		if (cl_io_is_trunc(io)) {
			/**
			 * for truncate, we uses [size, EOF) to judge whether
			 * a write intent needs to be send, but we need to
			 * restore the write extent to [0, size], in truncate,
			 * the byte in the size position is accessed.
			 */
			io->ci_write_intent.e_start = 0;
			io->ci_write_intent.e_end =
					io->u.ci_setattr.sa_attr.lvb_size + 1;
		}
		/* stop cl_io_init() loop */
		RETURN(1);
	}

	if (io->ci_ndelay_tried == 0 || /* first time to try */
	    /* reset the mirror index if layout has changed */
	    lio->lis_mirror_layout_gen != obj->lo_lsm->lsm_layout_gen) {
		lio->lis_mirror_layout_gen = obj->lo_lsm->lsm_layout_gen;
		index = lio->lis_mirror_index = comp->lo_preferred_mirror;
	} else {
		index = lio->lis_mirror_index;
		LASSERT(index >= 0);

		/* move mirror index to the next one */
		index = (index + 1) % comp->lo_mirror_count;
	}

	io->ci_ec_layout = comp->lo_has_parity;

	for (i = 0; i < comp->lo_mirror_count; i++) {
		struct lu_extent ext = { .e_start = lio->lis_pos,
					 .e_end   = lio->lis_pos + 1 };
		int mirror = (index + i) % comp->lo_mirror_count;
		struct lov_mirror_entry *lre;
		struct lov_layout_entry *lle;
		bool found = false;

		lre = lov_mirror_entry(obj, mirror);
		if (!lre->lre_valid)
			continue;

		if (lre->lre_foreign)
			continue;

		/* skip parity for read/fault/lseek unless designated */
		if (lre->lre_parity &&
		    (io->ci_type == CIT_READ || io->ci_type == CIT_FAULT ||
		     io->ci_type == CIT_LSEEK) &&
		    !io->ci_designated_mirror) {
			skipped_parity = true;
			continue;
		}

		lov_foreach_mirror_layout_entry(obj, lle, lre) {
			if (!lle->lle_valid)
				continue;

			if (lu_extent_is_overlapped(&ext, lle->lle_extent)) {
				found = true;
				if (!io->ci_cross_ec && !io->ci_no_ec_rd &&
				    parity_ok &&
				    lle->lle_lsme->lsme_dstripe_count != 0)
					io->ci_cross_ec = 1;
				break;
			}
		} /* each component of the mirror */

		/* Skip a mirror whose unavailable stripes in the IO parity
		 * can stand in for rather than wait on their OSTs; with no
		 * intact mirror left the read reconstructs below.  One whose
		 * parity cannot stand in for any of them is read like a plain
		 * mirror.  A read that llite restarted without the no-delay
		 * flag waits for the OSTs, e.g. for a raid set that parity
		 * cannot rebuild.
		 */
		ec_wait = false;
		io->ci_no_soft_tmo = 0;
		if (found && io->ci_type == CIT_READ && io->ci_cross_ec &&
		    io->ci_ndelay) {
			enum lov_ec_route route;
			bool busy = false;

			route = lov_ec_io_route(lio, mirror,
						lov_io_top_file_size(env, obj),
						&busy);
			io->ci_no_soft_tmo = busy;
			if (route == LOV_EC_RECONSTRUCT) {
				CDEBUG(D_VFSTRACE,
				       DFID" mirror %d: unavailable stripe in [%llu, %llu)\n",
				       PFID(lu_object_fid(lov2lu(obj))), mirror,
				       lio->lis_pos, lio->lis_endpos);
				ec_degraded = true;
				continue;
			}
			ec_wait = route == LOV_EC_WAIT;
		}

		if (found) {
			index = mirror;
			break;
		}
	} /* each mirror */

	if (i == comp->lo_mirror_count) {
		/* no intact mirror: reconstruct now, without the FLR backoff */
		if (ec_degraded) {
			CDEBUG(D_VFSTRACE,
			       DFID" no intact mirror, switch to CIT_EC_RD\n",
			       PFID(lu_object_fid(lov2lu(obj))));
			io->ci_switch_ec_io = 1;
			io->ci_need_restart = 1;
			io->ci_ndelay_tried = 0;
			RETURN(-ENODATA);
		}

		/* If we only skipped parity mirrors, return EINVAL */
		if (skipped_parity) {
			CERROR(DFID": only parity mirrors available at %llu\n",
			       PFID(lu_object_fid(lov2lu(obj))), lio->lis_pos);
			RETURN(-EINVAL);
		}

		CERROR(DFID": failed to find a component covering I/O region at %llu\n",
		       PFID(lu_object_fid(lov2lu(obj))), lio->lis_pos);

		dump_lsm(D_ERROR, obj->lo_lsm);

		RETURN(-EIO);
	}

	CDEBUG(D_VFSTRACE, DFID ": flr state: %d, move mirror from %d to %d, have retried: %d, mirror count: %d\n",
	       PFID(lu_object_fid(lov2lu(obj))), lov_flr_state(obj),
	       lio->lis_mirror_index, index, io->ci_ndelay_tried,
	       comp->lo_mirror_count);

	lio->lis_mirror_index = index;

	/* Set ci_parity_io if this is a parity mirror */
	io->ci_parity_io = lov_mirror_entry(obj, index)->lre_parity;

	/* Calculate parity EOF if this is a parity mirror */
	if (io->ci_parity_io) {
		loff_t file_size;

		/*
		 * Get file size from the top (VVP) layer only.
		 * See comment in designated mirror path above.
		 */
		file_size = lov_io_top_file_size(env, obj);

		io->ci_parity_eof = lov_io_parity_eof(obj, index, file_size);
		CDEBUG(D_INODE, "mirror selection parity IO: mirror_idx=%d, "
		       "file_size=%llu, parity_eof=%lld\n",
		       index, file_size, io->ci_parity_eof);
	}

	/* we can't use parity mirrors for write unless designated */
	if (lov_mirror_entry(obj, index)->lre_parity &&
	    io->ci_type == CIT_WRITE &&
	    io->ci_designated_mirror == 0) {
		CERROR(DFID": trying to use parity mirror %d for write\n",
		       PFID(lu_object_fid(lov2lu(obj))), index);
		RETURN(-EINVAL);
	}

	/*
	 * FLR: if all mirrors have been tried once, most likely the network
	 * of this client has been partitioned. We should relinquish CPU for
	 * a while before trying again.
	 */
ndelay_retry:
	if (io->ci_ndelay && io->ci_ndelay_tried > 0 &&
	    (io->ci_ndelay_tried % comp->lo_mirror_count == 0)) {
		schedule_timeout_interruptible(cfs_time_seconds(1) / 100);
		if (signal_pending(current))
			RETURN(-EINTR);

		/**
		 * we'd set ci_tried_all_mirrors to turn off fast mirror
		 * switching for read after we've tried all mirrors several
		 * rounds.
		 */
		io->ci_tried_all_mirrors = io->ci_ndelay_tried %
					   (comp->lo_mirror_count * 4) == 0;
		/* wait for the OSTs in this round, as for one mirror. EC
		 * decides on its own when to wait, a non-delay stripe that
		 * fails is rebuilt from parity
		 */
		if (io->ci_tried_all_mirrors && io->ci_type != CIT_EC_RD &&
		    !io->ci_cross_ec)
			io->ci_ndelay = 0;

		/* if the read or fault crosses possible erasure code, we'd
		 * change to CIT_EC_RD trying to recover data from parity
		 * objects.
		 */
		if ((io->ci_type == CIT_READ || io->ci_type == CIT_FAULT) &&
		    io->ci_cross_ec) {
			CDEBUG(D_VFSTRACE, DFID " switch to CIT_EC_RD\n",
			       PFID(lu_object_fid(lov2lu(obj))));
			io->ci_switch_ec_io = 1;
			io->ci_need_restart = 1;
			io->ci_ndelay_tried = 0;
			RETURN(-ENODATA);
		}
	}
	++io->ci_ndelay_tried;

	/* an EC file with no other data mirror and no parity to serve the
	 * read has nothing to switch to: read its stripes and wait
	 */
	if (io->ci_type == CIT_READ && !io->ci_cross_ec &&
	    data_mirrors <= 1 && lov_has_parity_mirror(obj)) {
		io->ci_tried_all_mirrors = 1;
		io->ci_ndelay = 0;
	}

	/* nor does one whose parity cannot stand in for the slow or dead
	 * stripes the read touches: wait for them, with no soft deadline to
	 * abandon a read on
	 */
	if (ec_wait && data_mirrors <= 1 && lov_has_parity_mirror(obj))
		io->ci_ndelay = 0;

	/* a plain mirrored file with no other mirror able to serve the read,
	 * e.g. while the others are stale, would only retry the same OST
	 */
	if (io->ci_type == CIT_READ && !io->ci_cross_ec && data_mirrors <= 1)
		io->ci_no_soft_tmo = 1;

	CDEBUG(D_VFSTRACE, "use %sdelayed RPC state for this IO\n",
	       io->ci_ndelay ? "non-" : "");

	RETURN(0);
}

static int lov_io_slice_init(const struct lu_env *env, struct lov_io *lio,
			     struct lov_object *obj, struct cl_io *io)
{
	int index;
	int result = 0;
	bool rdonly;

	ENTRY;

	io->ci_result = 0;
	lio->lis_object = obj;
	lio->lis_cached_entry = LIS_CACHE_ENTRY_NONE;
	lio->lis_lseek_started = false;

	rdonly = lsm_is_rdonly(obj->lo_lsm);
	switch (io->ci_type) {
	case CIT_EC_RD:
		io->u.ci_ec.ec_inner = io->u.ci_ec.ec_outer;
		fallthrough;
	case CIT_READ:
	case CIT_WRITE:
		if (io->ci_type == CIT_WRITE && rdonly) {
			io->ci_need_pccro_clear = 1;
			GOTO(out, result = 1);
		}
		lio->lis_pos = io->u.ci_rw.crw_pos;
		lio->lis_endpos = io->u.ci_rw.crw_pos + io->u.ci_rw.crw_bytes;
		lio->lis_io_endpos = lio->lis_endpos;
		if (io->ci_type == CIT_EC_RD)
			CDEBUG(D_VFSTRACE, "ec read outer [%llu, %llu-%llu)\n",
			       lio->lis_pos, lio->lis_endpos,
			       lio->lis_io_endpos);
		if (cl_io_is_append(io)) {
			/*
			 * If there is LOV EA hole, then we may cannot locate
			 * the current file-tail exactly.
			 */
			if (unlikely(obj->lo_lsm->lsm_entries[0]->lsme_pattern &
				     LOV_PATTERN_F_HOLE))
				GOTO(out, result = -EIO);
		}
		break;

	case CIT_SETATTR:
		if (cl_io_is_fallocate(io)) {
			if (rdonly) {
				io->ci_need_pccro_clear = 1;
				GOTO(out, result = 1);
			}
			lio->lis_pos = io->u.ci_setattr.sa_falloc_offset;
			lio->lis_endpos = io->u.ci_setattr.sa_falloc_end;
		} else if (cl_io_is_trunc(io)) {
			if (rdonly) {
				io->ci_need_pccro_clear = 1;
				GOTO(out, result = 1);
			}
			lio->lis_pos = io->u.ci_setattr.sa_attr.lvb_size;
			lio->lis_endpos = OBD_OBJECT_EOF;
		} else {
			lio->lis_pos = 0;
			lio->lis_endpos = OBD_OBJECT_EOF;
			/* stat merges the times of all mirrors (LU-21006) */
			lio->lis_all_mirrors = lov_is_flr(obj) &&
					       !io->ci_designated_mirror;
		}
		break;

	case CIT_DATA_VERSION:
		lio->lis_pos = 0;
		lio->lis_endpos = OBD_OBJECT_EOF;
		break;

	case CIT_FAULT: {
		pgoff_t index = io->u.ci_fault.ft_index;

		if (cl_io_is_mkwrite(io) && rdonly) {
			io->ci_need_pccro_clear = 1;
			GOTO(out, result = -ENODATA);
		}

		lio->lis_pos = index << PAGE_SHIFT;
		lio->lis_endpos = (index + 1) << PAGE_SHIFT;
		break;
	}

	case CIT_FSYNC: {
		lio->lis_pos = io->u.ci_fsync.fi_start;
		lio->lis_endpos = io->u.ci_fsync.fi_end;
		break;
	}

	case CIT_LADVISE: {
		lio->lis_pos = io->u.ci_ladvise.lio_start;
		lio->lis_endpos = io->u.ci_ladvise.lio_end;
		break;
	}

	case CIT_LSEEK: {
		lio->lis_pos = io->u.ci_lseek.ls_start;
		lio->lis_endpos = OBD_OBJECT_EOF;
		break;
	}

	case CIT_GLIMPSE:
		lio->lis_pos = 0;
		lio->lis_endpos = OBD_OBJECT_EOF;
		break;

	case CIT_MISC:
		lio->lis_pos = 0;
		lio->lis_endpos = OBD_OBJECT_EOF;
		break;

	default:
		LBUG();
	}

	/*
	 * CIT_MISC + ci_ignore_layout can identify the I/O from the OSC layer,
	 * it won't care/access lov layout related info.
	 */
	if (io->ci_ignore_layout && io->ci_type == CIT_MISC)
		GOTO(out, result = 0);

	LASSERT(obj->lo_lsm != NULL);

	result = lov_io_mirror_init(env, lio, obj, io);
	if (result)
		GOTO(out, result);

	/* check if it needs to instantiate layout */
	if (!(io->ci_type == CIT_WRITE || cl_io_is_mkwrite(io) ||
	      cl_io_is_fallocate(io) ||
	      (cl_io_is_trunc(io) && io->u.ci_setattr.sa_attr.lvb_size > 0)))
		GOTO(out, result = 0);

	/*
	 * for truncate, it only needs to instantiate the components
	 * before the truncated size.
	 */
	if (cl_io_is_trunc(io)) {
		io->ci_write_intent.e_start = 0;
		/* for writes, e_end is endpos, the location of the file
		 * pointer after the write is completed, so it is not accessed.
		 * For truncate, 'end' is the size, and *is* acccessed.
		 * In other words, writes are [start, end), but truncate is
		 * [start, size], where both are included.  So add 1 to the
		 * size when creating the write intent to account for this.
		 */
		io->ci_write_intent.e_end =
			io->u.ci_setattr.sa_attr.lvb_size + 1;
	} else {
		io->ci_write_intent.e_start = lio->lis_pos;
		io->ci_write_intent.e_end = lio->lis_endpos;
	}

	CDEBUG(D_LAYOUT, "%llu %llu\n", io->ci_write_intent.e_start,
	       io->ci_write_intent.e_end);

	index = 0;
	lov_foreach_io_layout(index, lio, &io->ci_write_intent) {
		if (!lsm_entry_inited(obj->lo_lsm, index)) {
			io->ci_need_write_intent = 1;
			break;
		}
	}

	if (io->ci_need_write_intent && io->ci_designated_mirror > 0) {
		/*
		 * REINT_SYNC RPC has already tried to instantiate all of the
		 * components involved, obviously it didn't succeed. Skip this
		 * mirror for now. The server won't be able to figure out
		 * which mirror it should instantiate components
		 */
		CERROR(DFID": trying to instantiate components for designated I/O, file state: %d\n",
		       PFID(lu_object_fid(lov2lu(obj))), lov_flr_state(obj));

		io->ci_need_write_intent = 0;
		GOTO(out, result = -EIO);
	}

	if (io->ci_need_write_intent)
		GOTO(out, result = 1);

	EXIT;

out:
	return result;
}

static void lov_io_fini(const struct lu_env *env, const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct lov_object *lov = cl2lov(ios->cis_obj);
	struct lov_io_sub *sub;
	struct cl_io *io = lio->lis_cl.cis_io;

	ENTRY;
	LASSERT(list_empty(&lio->lis_active));

	while ((sub = list_first_entry_or_null(&lio->lis_subios,
					       struct lov_io_sub,
					       sub_list)) != NULL) {
		list_del_init(&sub->sub_list);
		lio->lis_nr_subios--;

		lov_io_sub_fini(env, lio, sub);
		lov_sub_free(lio, sub);
	}
	LASSERT(lio->lis_nr_subios == 0);

	if (!(io->ci_ignore_layout && io->ci_type == CIT_MISC)) {
		LASSERT(atomic_read(&lov->lo_active_ios) > 0);
		if (atomic_dec_and_test(&lov->lo_active_ios))
			wake_up(&lov->lo_waitq);
	}
	EXIT;
}

static void lov_io_sub_inherit(struct lov_io_sub *sub, struct lov_io *lio,
			       loff_t start, loff_t end)
{
	struct cl_io *io = &sub->sub_io;
	struct lov_stripe_md *lsm = lio->lis_object->lo_lsm;
	struct cl_io *parent = lio->lis_cl.cis_io;
	int index = lov_comp_entry(sub->sub_subio_index);
	int stripe = lov_comp_stripe(sub->sub_subio_index);

	switch (io->ci_type) {
	case CIT_SETATTR: {
		struct lov_stripe_md_entry *lsme;

		io->u.ci_setattr.sa_attr = parent->u.ci_setattr.sa_attr;
		io->u.ci_setattr.sa_attr_flags =
			parent->u.ci_setattr.sa_attr_flags;
		io->u.ci_setattr.sa_avalid = parent->u.ci_setattr.sa_avalid;
		io->u.ci_setattr.sa_xvalid = parent->u.ci_setattr.sa_xvalid;
		io->u.ci_setattr.sa_falloc_mode =
			parent->u.ci_setattr.sa_falloc_mode;
		io->u.ci_setattr.sa_stripe_index = stripe;
		io->u.ci_setattr.sa_parent_fid =
					parent->u.ci_setattr.sa_parent_fid;
		/* For SETATTR(fallocate) pass the subtype to lower IO */
		io->u.ci_setattr.sa_subtype = parent->u.ci_setattr.sa_subtype;
		if (cl_io_is_fallocate(io)) {
			io->u.ci_setattr.sa_falloc_offset = start;
			io->u.ci_setattr.sa_falloc_end = end;
			io->u.ci_setattr.sa_attr_uid =
				parent->u.ci_setattr.sa_attr_uid;
			io->u.ci_setattr.sa_attr_gid =
				parent->u.ci_setattr.sa_attr_gid;
			io->u.ci_setattr.sa_attr_projid =
				parent->u.ci_setattr.sa_attr_projid;
		}
		if (cl_io_is_trunc(io)) {
			loff_t new_size = parent->u.ci_setattr.sa_attr.lvb_size;

			new_size = lov_size_to_stripe(lsm, index, new_size,
						      stripe);
			io->u.ci_setattr.sa_attr.lvb_size = new_size;
			io->u.ci_setattr.sa_attr_uid =
				parent->u.ci_setattr.sa_attr_uid;
			io->u.ci_setattr.sa_attr_gid =
				parent->u.ci_setattr.sa_attr_gid;
			io->u.ci_setattr.sa_attr_projid =
				parent->u.ci_setattr.sa_attr_projid;
		}
		lsme = lsm->lsm_entries[index];
		lov_lsm2layout(lsm, lsme, &io->u.ci_setattr.sa_layout);
		io->u.ci_setattr.sa_comp_flags = lsme->lsme_flags;
		io->u.ci_setattr.sa_dstripe_count = lsme->lsme_dstripe_count;
		io->u.ci_setattr.sa_cstripe_count = lsme->lsme_cstripe_count;
		io->u.ci_setattr.sa_mirror_link_id = lsme->lsme_mirror_link_id;
		break;
	}
	case CIT_DATA_VERSION: {
		io->u.ci_data_version.dv_data_version = 0;
		io->u.ci_data_version.dv_flags =
			parent->u.ci_data_version.dv_flags;
		break;
	}
	case CIT_FAULT: {
		loff_t off = parent->u.ci_fault.ft_index << PAGE_SHIFT;

		io->u.ci_fault = parent->u.ci_fault;
		off = lov_size_to_stripe(lsm, index, off, stripe);
		io->u.ci_fault.ft_index = off >> PAGE_SHIFT;
		break;
	}
	case CIT_FSYNC: {
		io->u.ci_fsync.fi_start = start;
		io->u.ci_fsync.fi_end = end;
		io->u.ci_fsync.fi_fid = parent->u.ci_fsync.fi_fid;
		io->u.ci_fsync.fi_mode = parent->u.ci_fsync.fi_mode;
		io->u.ci_fsync.fi_prio = parent->u.ci_fsync.fi_prio;
		break;
	}
	case CIT_READ:
	case CIT_WRITE: {
		io->u.ci_wr.wr_sync = cl_io_is_sync_write(parent);
		io->ci_tried_all_mirrors = parent->ci_tried_all_mirrors;
		if (cl_io_is_append(parent))
			io->u.ci_wr.wr_append = 1;

		io->u.ci_rw.crw_pos = start;
		io->u.ci_rw.crw_bytes = end - start;
		break;
	}
	case CIT_EC_RD: {
		io->u.ci_rw.crw_pos = start;
		io->u.ci_rw.crw_bytes = end - start;
		break;
	}
	case CIT_LADVISE: {
		io->u.ci_ladvise.lio_start = start;
		io->u.ci_ladvise.lio_end = end;
		io->u.ci_ladvise.lio_fid = parent->u.ci_ladvise.lio_fid;
		io->u.ci_ladvise.lio_advice = parent->u.ci_ladvise.lio_advice;
		io->u.ci_ladvise.lio_flags = parent->u.ci_ladvise.lio_flags;
		break;
	}
	case CIT_LSEEK: {
		io->u.ci_lseek.ls_start = start;
		io->u.ci_lseek.ls_whence = parent->u.ci_lseek.ls_whence;
		io->u.ci_lseek.ls_result = parent->u.ci_lseek.ls_result;
		break;
	}
	case CIT_GLIMPSE:
	case CIT_MISC:
	default:
		break;
	}
}

static loff_t lov_offset_mod(loff_t val, int delta)
{
	if (val != OBD_OBJECT_EOF)
		val += delta;
	return val;
}

static int lov_io_add_sub(const struct lu_env *env, struct lov_io *lio,
			  struct lov_io_sub *sub, u64 start, u64 end)
{
	int rc;

	end = lov_offset_mod(end, 1);
	lov_io_sub_inherit(sub, lio, start, end);
	rc = cl_io_iter_init(sub->sub_env, &sub->sub_io);
	if (rc != 0) {
		cl_io_iter_fini(sub->sub_env, &sub->sub_io);
		return rc;
	}

	list_add_tail(&sub->sub_linkage, &lio->lis_active);

	return rc;
}
static int lov_io_iter_init(const struct lu_env *env,
			    const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct lov_object *lov = lio->lis_object;
	struct lov_stripe_md *lsm = lov->lo_lsm;
	bool is_trunc = cl_io_is_trunc(ios->cis_io);
	struct lov_io_sub *sub;
	struct lu_extent ext;
	int index;
	int rc = 0;

	ENTRY;

	ext.e_start = lio->lis_pos;
	ext.e_end = lio->lis_endpos;

	if (is_trunc) {
		OBD_ALLOC_PTR_ARRAY(lio->lis_trunc_stripe_index,
				    lio->lis_object->u.composite.lo_entry_count);
		if (lio->lis_trunc_stripe_index == NULL)
			RETURN(-ENOMEM);
	}

	lov_foreach_io_layout(index, lio, &ext) {
		struct lov_layout_entry *le = lov_entry(lio->lis_object, index);
		struct lov_layout_raid0 *r0 = &le->lle_raid0;
		struct lov_stripe_md_entry *lsme;
		u64 start;
		u64 end;
		int sub_index;
		int stripe;
		bool tested_trunc_stripe = false;

		if (is_trunc)
			lio->lis_trunc_stripe_index[index] = -1;

		CDEBUG(D_VFSTRACE, "component[%d] flags %#x\n",
		       index, lsm->lsm_entries[index]->lsme_flags);
		if (!lsm_entry_inited(lsm, index)) {
			/*
			 * Read from uninitialized components should return
			 * zero filled pages.
			 */
			continue;
		}

		if (lsm_entry_is_foreign(lsm, index))
			continue;

		/* lov_io_layout_all_next() also takes stale entries */
		if (!le->lle_valid && !ios->cis_io->ci_designated_mirror &&
		    !lio->lis_all_mirrors) {
			CERROR("I/O to invalid component: %d, mirror: %d\n",
			       index, lio->lis_mirror_index);
			RETURN(-EIO);
		}

		lsme = lsm->lsm_entries[index];
		if (!lov_io_designated_stripe_valid(ios->cis_io, lsme))
			RETURN(-EINVAL);

		lov_foreach_io_stripe(ios->cis_io, lsme, stripe, r0->lo_nr) {
			if (!lov_stripe_intersects(lsm, index, stripe,
						   &ext, &start, &end))
				continue;

			if (unlikely(!r0->lo_sub[stripe])) {
				struct cl_io *io = ios->cis_io;
				struct lov_object *lov = lio->lis_object;

				/* a lost object of an EC raid set, such as
				 * the dummy slot LFSCK leaves for it, is
				 * rebuilt from parity, but not for AIO, whose
				 * earlier chunks may still be in flight
				 */
				if (io->ci_type == CIT_READ &&
				    io->ci_cross_ec &&
				    lsme->lsme_dstripe_count != 0 &&
				    !lsme_is_parity(lsme) &&
				    !(io->ci_dio_aio &&
				      io->ci_dio_aio->cda_is_aio)) {
					CDEBUG(D_VFSTRACE,
					       DFID": no object for stripe %u of comp %d, switch to CIT_EC_RD\n",
					       PFID(lu_object_fid(lov2lu(lov))),
					       stripe, index);
					io->ci_switch_ec_io = 1;
					io->ci_ndelay_tried = 0;
					io->ci_need_restart = 1;
					RETURN(-ENODATA);
				}
				if (io->ci_type == CIT_READ ||
				    io->ci_type == CIT_WRITE ||
				    io->ci_type == CIT_FAULT)
					RETURN(-EIO);

				continue;
			}

			if (is_trunc && !tested_trunc_stripe) {
				unsigned int per_slot;
				unsigned int slot;
				u64 tr_start;
				int prev;
				bool need_prev;

				/* last stripe of the previous slot */
				per_slot = lsme_stripes_per_slot(lsme);
				slot = lsme_stripe_slot(lsme, stripe);
				if (slot == 0)
					prev = r0->lo_nr - 1;
				else
					prev = slot * per_slot - 1;
				/*
				 * need_prev iff the truncate point is this
				 * stripe's start: prev is then outside
				 * [size, EOF) but its object size must change.
				 * Before this component: clamp to e_start
				 * (stripe-size aligned) so it is a start.
				 */
				tested_trunc_stripe = true;
				if (ext.e_start < lsme->lsme_extent.e_start) {
					need_prev = true;
				} else {
					div64_u64_rem(ext.e_start -
						      lsme_stripe_origin(lsme),
						      stripe_width(lsm, index),
						      &tr_start);
					need_prev = (tr_start == (u64)slot *
						lsme->lsme_stripe_size);
				}
				if (need_prev)
					lio->lis_trunc_stripe_index[index] =
						prev;
			}

			/* The trunc stripe intersects and gets a sub-io here
			 * (wrap case). For lsme_is_parity() the stored
			 * stripe is the last of its raidset; all p share one
			 * offset, so the whole raidset is handled by now.
			 */
			if (is_trunc &&
			    lio->lis_trunc_stripe_index[index] == stripe)
				lio->lis_trunc_stripe_index[index] = -1;

			sub_index = lov_comp_index(index, stripe);
			sub = lov_sub_get(env, lio, sub_index);
			if (IS_ERR(sub))
				rc = PTR_ERR(sub);
			else
				rc = lov_io_add_sub(env, lio, sub, start, end);
			/* the times of the other mirrors are best effort */
			if (rc != 0 && lov_io_other_mirror(lio, index)) {
				CDEBUG(D_INODE, DFID": skip sub %x: rc = %d\n",
				       PFID(lu_object_fid(lov2lu(lov))),
				       sub_index, rc);
				rc = 0;
				continue;
			}
			if (rc != 0)
				break;
		}
		if (rc != 0)
			break;

		/* The prev stripe did not intersect [size, EOF) but its OST
		 * object size must still be set (LU-14128). Same predicate as
		 * lov_lock_sub_init(): parity covers the whole previous
		 * raidset; RAID0 is that stripe alone.
		 */
		if (is_trunc && lio->lis_trunc_stripe_index[index] != -1) {
			struct cl_io *io = ios->cis_io;
			bool added = false;

			lov_foreach_io_stripe(io, lsme, stripe, r0->lo_nr) {
				int sub_index = lov_comp_index(index, stripe);

				if (unlikely(!r0->lo_sub[stripe]) ||
				    !lov_io_is_trunc_prev_stripe(lio, lsme,
								 index, stripe))
					continue;

				sub = lov_sub_get(env, lio, sub_index);
				if (IS_ERR(sub))
					return PTR_ERR(sub);

				/**
				 * the prev sub could be used by another
				 * truncate, we'd skip it. LU-14128 happends
				 * when expand truncate + read get wrong kms.
				 */
				if (!list_empty(&sub->sub_linkage))
					continue;

				(void)lov_stripe_intersects(lsm, index, stripe,
							    &ext, &start,
							    &end);
				rc = lov_io_add_sub(env, lio, sub, start, end);
				if (rc != 0)
					break;
				added = true;
			}
			if (rc != 0)
				break;
			/* Nothing new: the lock must not treat it as prev. */
			if (!added)
				lio->lis_trunc_stripe_index[index] = -1;
		}
	}
	RETURN(rc);
}

/**
 * lov_stripe_chunk_end() - end of the stripe chunk holding a file offset
 * @lse: layout component containing @pos
 * @pos: file offset
 *
 * Find the end of the contiguous part of @lse that is on the same OST
 * object as @pos, either the end of its stripe or the end of @lse.
 *
 * Return: file offset of the end of the stripe chunk (exclusive)
 */
static loff_t lov_stripe_chunk_end(struct lov_stripe_md_entry *lse, loff_t pos)
{
	loff_t next = MAX_LFS_FILESIZE;

	if (lse->lsme_stripe_count > 1) {
		unsigned long ssize = lse->lsme_stripe_size;
		u64 origin = lsme_stripe_origin(lse);
		loff_t stripe = div64_u64(pos - origin, ssize);

		next = (stripe + 1) * ssize;
		if (next <= stripe * ssize)
			next = MAX_LFS_FILESIZE;
		else
			next += origin;
	}

	return min_t(__u64, next, lse->lsme_extent.e_end);
}

/**
 * lov_dio_max_bytes() - limit a DIO page array or folio to one stripe chunk
 * @env: execution environment
 * @obj: lov object
 * @io: top-level IO
 * @offset: file offset of the page array or folio
 * @bytes: requested size of the page array or folio
 *
 * A cl_dio_pages array is submitted to the sub-object of its first page
 * (lov_dio_submit()), so it must not cross a stripe or component boundary,
 * and neither may a page cache folio (lov_page_init_composite()).
 * Non-append IO is already split per stripe by lov_io_rw_iter_init(), but
 * an append only learns its offset under the lock, and it has to stay in a
 * single iteration so it is written atomically at the end of the file.
 *
 * Context: called through cl_io_max_bytes() from cl_dio_pages_init() before
 * the user pages are pinned, and from ll_write_begin() before a folio is
 * allocated
 *
 * Return: number of bytes, at most @bytes, to put in this page array or folio
 */
size_t lov_dio_max_bytes(const struct lu_env *env, struct cl_object *obj,
			 struct cl_io *io, loff_t offset, size_t bytes)
{
	struct lov_object *lov = cl2lov(obj);
	loff_t next;
	int index;

	if (!cl_io_is_append(io) || lov->lo_type != LLT_COMP)
		return bytes;

	index = lov_io_layout_at(lov_env_io(env), offset);
	if (index < 0)
		return bytes;

	next = lov_stripe_chunk_end(lov_lse(lov, index), offset);

	return min_t(u64, bytes, next - offset);
}

static int lov_io_rw_iter_init(const struct lu_env *env,
			       const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct lov_stripe_md_entry *lse;
	loff_t next;
	int index;

	LASSERT(io->ci_type == CIT_READ || io->ci_type == CIT_WRITE);
	ENTRY;

	if (cl_io_is_append(io)) {
		struct lov_layout_entry *lle;
		struct lov_mirror_entry *lre;
		loff_t endpos = 0;

		/* cover the whole inited region for append */
		LASSERT(lio->lis_mirror_index >= 0);
		lre = lov_mirror_entry(lio->lis_object, lio->lis_mirror_index);
		lov_foreach_mirror_layout_entry(lio->lis_object, lle, lre) {
			if (!lsme_inited(lle->lle_lsme))
				break;

			endpos = lle->lle_lsme->lsme_extent.e_end;
		}

		lio->lis_pos = 0;
		if (endpos == OBD_OBJECT_EOF || lio->lis_endpos < endpos)
			lio->lis_endpos = endpos;

		io->u.ci_wr.wr_append_lockpos = lio->lis_endpos;
		RETURN(lov_io_iter_init(env, ios));
	}

	index = lov_io_layout_at(lio, io->u.ci_rw.crw_pos);
	if (index < 0) { /* non-existing layout component */
		if (io->ci_type == CIT_READ) {
			/*
			 * TODO: it needs to detect the next component and
			 * then set the next pos
			 */
			io->ci_continue = 0;

			RETURN(lov_io_iter_init(env, ios));
		}

		RETURN(-ENODATA);
	}

	if (!lov_entry(lio->lis_object, index)->lle_valid &&
	    !io->ci_designated_mirror)
		RETURN(io->ci_type == CIT_READ ? -EAGAIN : -EIO);

	lse = lov_lse(lio->lis_object, index);

	if (lsme_is_foreign(lse))
		RETURN(-EINVAL);

	LASSERTF(io->u.ci_rw.crw_pos >= lse->lsme_extent.e_start,
		 "pos %lld, [%lld, %lld)\n", io->u.ci_rw.crw_pos,
		 lse->lsme_extent.e_start, lse->lsme_extent.e_end);
	next = lov_stripe_chunk_end(lse, io->u.ci_rw.crw_pos);
	next = min_t(__u64, next, lio->lis_io_endpos);

	io->ci_continue = next < lio->lis_io_endpos;
	io->u.ci_rw.crw_bytes = next - io->u.ci_rw.crw_pos;
	lio->lis_pos    = io->u.ci_rw.crw_pos;
	lio->lis_endpos = io->u.ci_rw.crw_pos + io->u.ci_rw.crw_bytes;
	CDEBUG(D_VFSTRACE,
	       "comp: %d chunk: [%llu, %llu) %llu, %zd\n",
	       index, lio->lis_pos, lio->lis_endpos,
	       (__u64)lio->lis_io_endpos, io->u.ci_rw.crw_bytes);

	/*
	 * XXX The following call should be optimized: we know, that
	 * [lio->lis_pos, lio->lis_endpos) intersects with exactly one stripe.
	 */
	RETURN(lov_io_iter_init(env, ios));
}

static int lov_ecio_add_data_sub(const struct lu_env *env, struct lov_io *lio,
				 struct lu_extent *ext, int *err_nr)
{
	struct cl_io *io = lio->lis_cl.cis_io;
	struct lov_object *lov = lio->lis_object;
	struct lov_device *dev = lov_object_dev(lov);
	struct lov_stripe_md *lsm = lov->lo_lsm;
	struct lov_layout_entry *lle;
	struct lov_layout_raid0 *r0;
	struct lu_extent data_ext;
	loff_t file_size;
	int index;
	int rc = 0;

	ENTRY;
	/*
	 * Cap the extent to the actual file size.  lov_io_set_range() expands
	 * the extent to cover full RAID sets for parity calculation, but data
	 * stripes beyond EOF contain no data. If such a stripe is on an
	 * unavailable OST it would be falsely marked degraded, triggering
	 * recovery that corrupts valid data.
	 */
	file_size = io->u.ci_ec.ec_inode_size;
	data_ext = *ext;
	if (data_ext.e_end > file_size)
		data_ext.e_end = file_size;
	if (data_ext.e_end <= data_ext.e_start)
		RETURN(0);

	lov_foreach_io_layout(index, lio, &data_ext) {
		unsigned int stripe;
		bool skip_dead = false;
		bool skip_slow = false;
		int set_end = 0;

		if (!lsm_entry_inited(lsm, index))
			continue;

		lle = lov_entry(lov, index);
		if (!lle->lle_valid) {
			CWARN("%s: "DFID": I/O on invalid component %d: rc = %d\n",
			      lov2obd(dev->ld_lov)->obd_name,
			      PFID(lu_object_fid(lov2lu(lov))), index, -EIO);
			RETURN(-EIO);
		}

		r0 = &lle->lle_raid0;
		/* Error unavailable stripes up front rather than build a
		 * sub-IO that would wait for the OST being routed around:
		 * dead ones when the raid set's parity covers its dead
		 * stripes, slow ones when it covers all unavailable ones.
		 * Otherwise the reconstruction reads them and waits, e.g.
		 * for an OSS failover to finish.
		 */
		for (stripe = 0; stripe < r0->lo_nr; stripe++) {
			struct lov_io_sub *sub;
			u64 sub_start;
			u64 sub_end;

			if (stripe >= set_end) {
				int set_start;
				int budget;
				int hard;
				int slow;

				lov_ec_raid_set(lle->lle_lsme, stripe,
						&set_start, &set_end);
				lov_ec_raid_set_count(lov, index, set_start,
						      set_end, &data_ext,
						      &hard, &slow);
				budget = lov_ec_set_parity_budget(lio,
						lio->lis_mirror_index, index,
						set_start, &data_ext);
				skip_dead = hard <= budget;
				skip_slow = hard + slow <= budget;
			}

			if (!lov_stripe_intersects(lsm, index, stripe,
						   &data_ext,
						   &sub_start, &sub_end)) {
				/* Clear any READ_ERR set by the lock path
				 * for stripes not covered by this loop - no
				 * data means no recovery needed.
				 */
				if (r0->lo_sub[stripe])
					r0->lo_sub[stripe]->lso_status =
						LSS_OK;
				continue;
			}

			/* a stripe without an object in an EC raid set is lost,
			 * so rebuild it.  No lock covers its pages: they are
			 * kept only until the layout lock is cancelled, which
			 * any change of the data does first
			 */
			if (unlikely(!r0->lo_sub[stripe])) {
				if (lle->lle_lsme->lsme_dstripe_count == 0)
					RETURN(-EIO);
				io->u.ci_ec.ec_unprotected_recovery = true;
				(*err_nr)++;
				CDEBUG(D_INFO, DFID": stripe %u in comp %d has no object (%d)\n",
				       PFID(lu_object_fid(lov2lu(lov))),
				       stripe, index, *err_nr);
				continue;
			}

			/* no sub IO: neither read nor locked by this IO */
			if ((skip_dead &&
			     lov_sub_unreachable(r0->lo_sub[stripe])) ||
			    (skip_slow && lov_sub_slow(r0->lo_sub[stripe]))) {
				(*err_nr)++;
				CDEBUG(D_INFO, DFID": stripe %u in comp %d is unavailable (%d)\n",
				       PFID(lu_object_fid(lov2lu(lov))),
				       stripe, index, *err_nr);
				continue;
			}

			sub = lov_sub_get(env, lio,
					  lov_comp_index(index, stripe));
			if (IS_ERR(sub)) {
				r0->lo_sub[stripe]->lso_status = LSS_READ_ERR;
				(*err_nr)++;
				CDEBUG(D_INFO, DFID": stripe %u in comp %d is unavailable (%d): rc = %ld\n",
				       PFID(lu_object_fid(lov2lu(lov))),
				       stripe, index, *err_nr, PTR_ERR(sub));
				continue;
			}

			rc = lov_io_add_sub(env, lio, sub, sub_start, sub_end);
			if (rc != 0) {
				r0->lo_sub[stripe]->lso_status = LSS_READ_ERR;
				(*err_nr)++;
				CDEBUG(D_INFO, DFID": stripe %u in comp %d is unavailable (%d): rc = %d\n",
				       PFID(lu_object_fid(lov2lu(lov))),
				       stripe, index, *err_nr, rc);
				rc = 0;
				continue;
			} else {
				r0->lo_sub[stripe]->lso_status = LSS_OK;
				sub->sub_ec_err = false;
			}
		}
	}

	RETURN(rc);
}

static int lov_ecio_add_parity_sub(const struct lu_env *env, struct lov_io *lio,
				   struct lu_extent *ext,
				   struct lov_stripe_md_entry *data_lsme,
				   int nr)
{
	struct lov_object *lov = lio->lis_object;
	struct lov_device *dev = lov_object_dev(lov);
	struct lov_stripe_md *lsm = lov->lo_lsm;
	struct lov_layout_entry *lle;
	struct lov_layout_raid0 *r0;
	int parity_mir_idx;
	int index;
	int rc = 0;

	ENTRY;
	if (!lov->u.composite.lo_entries ||
	    lov->u.composite.lo_entry_count == 0)
		RETURN(rc);

	parity_mir_idx = lov_parity_mirror_index_from_data(lio,
						lio->lis_mirror_index);
	if (parity_mir_idx < 0) {
		CWARN("%s: "DFID": failed to find valid parity mirror for data mirror %d: rc = %d\n",
		      lov2obd(dev->ld_lov)->obd_name,
		      PFID(lu_object_fid(lov2lu(lov))), lio->lis_mirror_index,
		      parity_mir_idx);
		RETURN(-EINVAL);
	}
	lov_foreach_io_layout_mirror(index, lio, ext, parity_mir_idx) {
		struct lov_stripe_md_entry *lsme;
		struct lov_io_sub *sub;
		struct ec_parity_geom g;
		u64 pswidth;
		u64 poff;
		u64 sub_start;
		u64 sub_end;
		u64 end;
		int stripe;
		int added = 0;

		lle = lov_entry(lov, index);
		r0 = &lle->lle_raid0;

		if (!lsm_entry_inited(lsm, index))
			continue;

		if (!lle->lle_valid ||
		    !(lle->lle_lsme->lsme_flags & LCME_FL_PARITY)) {
			CWARN("%s: "DFID": I/O on invalid parity component %d: rc = %d\n",
			      lov2obd(dev->ld_lov)->obd_name,
			      PFID(lu_object_fid(lov2lu(lov))), index, -EIO);
			RETURN(-EIO);
		}

		if (nr > r0->lo_nr) {
			CWARN("%s: "DFID": too few parity (%d) components to recover data (%d): rc = %d\n",
			      lov2obd(dev->ld_lov)->obd_name,
			      PFID(lu_object_fid(lov2lu(lov))), r0->lo_nr, nr,
			      -EAGAIN);
			RETURN(-EAGAIN);
		}

		lsme = lle->lle_lsme;
		/* without a usable geometry, degraded reads fail later */
		if (lov_parity_geom_init(data_lsme, lsme, &g)) {
			CDEBUG(D_LAYOUT, DFID": no parity geometry for comp %d\n",
			       PFID(lu_object_fid(lov2lu(lov))), index);
			continue;
		}

		/*
		 * Map the data range to parity sub-object offsets: each
		 * parity row (one stripe_width of the parity component,
		 * counted from lsme_stripe_origin()) is one stripe_size on
		 * every parity sub-object.
		 */
		pswidth = stripe_width(lsm, index);
		ec_data_to_parity(&g, ext->e_start, &poff);
		sub_start = div64_u64(poff - g.epg_origin, pswidth) *
			    lsme->lsme_stripe_size;

		end = min(ext->e_end, lle->lle_extent->e_end);
		ec_data_to_parity(&g, end - 1, &poff);
		sub_end = (div64_u64(poff - g.epg_origin, pswidth) + 1) *
			  lsme->lsme_stripe_size;

		for (stripe = 0; stripe < r0->lo_nr; stripe++) {
			if (unlikely(!r0->lo_sub[stripe]))
				continue;

			sub = lov_sub_get(env, lio,
					  lov_comp_index(index, stripe));
			if (IS_ERR(sub))
				continue;

			/* page read from parity component doesn't cover with
			 * ldlm lock
			 */
			sub->sub_io.ci_lockless = 1;
			rc = lov_io_add_sub(env, lio, sub, sub_start, sub_end);
			if (rc != 0) {
				rc = 0;
				continue;
			}
			added++;
		}
		if (added < nr) {
			CWARN("%s: "DFID": available parity stripes %d < needed %d: rc = %d\n",
			      lov2obd(dev->ld_lov)->obd_name,
			      PFID(lu_object_fid(lov2lu(lov))),
			      added, nr, -EIO);
			RETURN(-EIO);
		}
	}

	RETURN(rc);
}

static int lov_io_ec_rd_iter_init(const struct lu_env *env,
				  const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct lov_object *lov = lio->lis_object;
	loff_t start = io->u.ci_ec.ec_inner.crw_pos;
	loff_t next;	/* file offset of next read cycle */
	struct lov_stripe_md_entry *lsme;
	struct lu_extent ext;
	struct ec_split_comp sc = { 0 };
	int index;
	int err_nr = 0;
	int rc = 0;

	ENTRY;
	index = lov_io_layout_at(lio, start);
	if (index < 0)
		RETURN(-ENODATA);

	/* use io inner range */
	lsme = lov_lse(lov, index);
	next = MAX_LFS_FILESIZE;
	if (lsme->lsme_dstripe_count >= 1) {
		u64 rs_start;
		unsigned int last;
		unsigned int set;
		unsigned int k;

		/* set next read offset to next raid set with different EC
		 * parameter
		 */
		ec_split_stripes(lsme->lsme_stripe_count,
				 lsme->lsme_dstripe_count, &sc);

		rs_start = ec_off_to_raidset_offset(&sc,
						    lsme->lsme_stripe_count,
						    lsme->lsme_stripe_size,
						    start, &set, &k);
		/* end of the esc_k0 raid sets, or of the row */
		last = set < sc.esc_n0 ? sc.esc_n0 : ec_raidset_count(&sc);
		next = rs_start + (u64)(last - set) * k *
				  lsme->lsme_stripe_size;

		CDEBUG(D_INFO, DFID
		       " next sc(%d/%d/%d/%d), set %u, next %lld\n",
		       PFID(lu_object_fid(lov2lu(lov))),
		       sc.esc_k0, sc.esc_n0, sc.esc_k1, sc.esc_n1,
		       set, next);
	}
	next = min_t(__u64, next, lsme->lsme_extent.e_end);
	next = min_t(loff_t, next, lio->lis_io_endpos);

	/* set this read cycle range */
	io->ci_continue = next < lio->lis_io_endpos;
	io->u.ci_ec.ec_inner.crw_bytes = next - start;
	lio->lis_pos    = start;
	lio->lis_endpos = next;

	CDEBUG(D_VFSTRACE, "ec read [%llu, %llu-%llu)\n",
	       (__u64)start, (__u64)next, (__u64)lio->lis_io_endpos);

	ext.e_start = start;
	ext.e_end = next;
	/* add data component sub io */
	rc = lov_ecio_add_data_sub(env, lio, &ext, &err_nr);
	if (rc < 0)
		RETURN(rc);
	/* Pre-add parity sub-IOs for an EC component.  Parity reads may be
	 * triggered later in lov_io_ec_rd_start() by transient BRW read
	 * errors on live data OSTs (network blips, fault injection), not
	 * only by imports that were already deactivated at iter_init
	 * time.  lov_sub_get() allocating a fresh parity sub on-demand
	 * there would miss ci_lockless=1 and skip cl_io_iter_init(), so
	 * osc_req_attr_set() would LBUG "uncovered page!" because parity
	 * OSCs have no DLM lock enqueued.
	 */
	if (lsme->lsme_dstripe_count >= 1) {
		rc = lov_ecio_add_parity_sub(env, lio, &ext, lsme, err_nr);
		if (rc < 0)
			RETURN(rc);
	}

	RETURN(rc);
}

/*
 * Client OST_SETATTR only carries times/flags; UID/GID/PROJID are pushed by
 * MDS osp_sync and ll_merge_attr() takes max(MDT, OST) times, so it need not
 * block on a down OST when the new times are >= known times (LU-20287).
 * Still block for truncate/fallocate, times earlier than ctime or than old
 * inode/cached OST times (else a skipped OST keeps a newer value that max()
 * never drops), and OP_XVALID_FLAGS (MDS never pushes flags to OSTs).
 * The other mirrors of an FLR file never block (lov_io_setattr_iter_init()),
 * so an earlier time can be lost on a mirror whose OST is down.
 */
static bool lov_io_setattr_ndelay(const struct cl_io *io)
{
	const struct cl_setattr_io *sa = &io->u.ci_setattr;

	return !cl_io_is_trunc(io) && !cl_io_is_fallocate(io) &&
	       !cl_io_setattr_time_backward(io) &&
	       !(sa->sa_xvalid & OP_XVALID_FLAGS);
}

static int lov_io_setattr_iter_init(const struct lu_env *env,
				    const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct lov_io_sub *sub;
	int index;
	int rc;

	ENTRY;

	if (cl_io_is_trunc(io) && lio->lis_pos > 0) {
		index = lov_io_layout_at(lio, lio->lis_pos - 1);
		/* no entry found for such offset */
		if (index < 0)
			RETURN(io->ci_result = -ENODATA);
	}

	rc = lov_io_iter_init(env, ios);
	if (rc)
		RETURN(rc);

	/* sub-IOs only: avoid the read ndelay walk in lov_io_mirror_init() */
	if (lov_io_setattr_ndelay(io))
		list_for_each_entry(sub, &lio->lis_active, sub_linkage)
			sub->sub_io.ci_ndelay = 1;

	/* the other mirrors get the times only if their OSTs are up, so an
	 * earlier time can be lost on an OST that is down until the next one
	 */
	list_for_each_entry(sub, &lio->lis_active, sub_linkage)
		if (lov_sub_other_mirror(lio, sub))
			sub->sub_io.ci_ndelay = 1;

	RETURN(0);
}

static int lov_io_call(const struct lu_env *env, struct lov_io *lio,
		       int (*iofunc)(const struct lu_env *, struct cl_io *))
{
	struct cl_io *parent = lio->lis_cl.cis_io;
	struct lov_io_sub *sub;
	int rc = 0;

	ENTRY;
	list_for_each_entry(sub, &lio->lis_active, sub_linkage) {
		rc = iofunc(sub->sub_env, &sub->sub_io);
		/* the times of the other mirrors are best effort */
		if ((rc || sub->sub_io.ci_result) &&
		    lov_sub_other_mirror(lio, sub)) {
			CDEBUG(D_INODE, DFID": skip sub %x: rc = %d/%d\n",
			       PFID(lu_object_fid(&parent->ci_obj->co_lu)),
			       sub->sub_subio_index, rc, sub->sub_io.ci_result);
			sub->sub_io.ci_result = 0;
			rc = 0;
			continue;
		}
		if (rc) {
			/**
			 * fsync race with truncate, we'd continue to other
			 * OST object's fsync to potentially discard
			 * caching pages (osc_cache_writeback_range).
			 */
			if (rc == -ENOENT && parent->ci_type == CIT_FSYNC)
				continue;
			break;
		}

		if (parent->ci_result == 0)
			parent->ci_result = sub->sub_io.ci_result;
	}
	RETURN(rc);
}

static int lov_io_lock(const struct lu_env *env, const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct cl_io *io = lio->lis_cl.cis_io;
	struct cl_object *obj = ios->cis_obj;
	struct cl_lock_descr descr = { 0 };
	int rc;

	ENTRY;
	if (io->ci_type == CIT_EC_RD) {
		__u32 enqflags = CEF_MUST | CEF_HEED_ERROR;

		descr.cld_obj = obj;
		descr.cld_start = io->u.ci_ec.ec_inner.crw_pos >> PAGE_SHIFT;
		descr.cld_end = (io->u.ci_ec.ec_inner.crw_pos +
				 io->u.ci_ec.ec_inner.crw_bytes - 1) >>
								PAGE_SHIFT;
		descr.cld_mode = CLM_READ;
		descr.cld_enq_flags = enqflags;

		/* Apply group-lock handling just like vvp_io_one_lock_index().
		 * If the file is group-locked (indicated by non-zero
		 * ci_group_gid), we must request a CLM_GROUP lock with the
		 * correct gid to match the existing group lock, rather than
		 * a regular LCK_PR which would deadlock against it.
		 */
		if (io->ci_group_gid != 0) {
			descr.cld_mode = CLM_GROUP;
			descr.cld_gid  = io->ci_group_gid;
			enqflags |= CEF_LOCK_MATCH;
			descr.cld_enq_flags = enqflags;
		}

		CDEBUG(D_INFO, DFID": ec read lock "DDESCR"\n",
		       PFID(lu_object_fid(lov2lu(lio->lis_object))),
		       PDESCR(&descr));

		/* add data stripe locks */
		rc = cl_io_lock_alloc_add(env, io, &descr);
		if (rc < 0)
			RETURN(rc);
	}

	rc = lov_io_call(env, cl2lov_io(env, ios), cl_io_lock);
	RETURN(rc);
}

static int lov_io_start(const struct lu_env *env, const struct cl_io_slice *ios)
{
	ENTRY;
	RETURN(lov_io_call(env, cl2lov_io(env, ios), cl_io_start));
}

static int lov_io_end_wrapper(const struct lu_env *env, struct cl_io *io)
{
	ENTRY;
	/*
	 * It's possible that lov_io_start() wasn't called against this
	 * sub-io, either because previous sub-io failed, or upper layer
	 * completed IO.
	 */
	if (io->ci_state == CIS_IO_GOING)
		cl_io_end(env, io);
	else
		io->ci_state = CIS_IO_FINISHED;
	RETURN(0);
}

static int lov_io_iter_fini_wrapper(const struct lu_env *env, struct cl_io *io)
{
	cl_io_iter_fini(env, io);
	RETURN(0);
}

static int lov_io_unlock_wrapper(const struct lu_env *env, struct cl_io *io)
{
	cl_io_unlock(env, io);
	RETURN(0);
}

static void lov_io_end(const struct lu_env *env, const struct cl_io_slice *ios)
{
	int rc;

	/* Before ending each i/o, we must set lis_cached_entry to tell the
	 * next i/o not to use stale cached lis information.
	 */
	cl2lov_io(env, ios)->lis_cached_entry = LIS_CACHE_ENTRY_NONE;

	rc = lov_io_call(env, cl2lov_io(env, ios), lov_io_end_wrapper);
	LASSERT(rc == 0);
}

enum ec_data_pg_state {
	EC_DPG_ZERO,		/* before comp, beyond EOF/RG */
	EC_DPG_UPTODATE,	/* already in page cache */
	EC_DPG_READ,		/* read successfully */
	EC_DPG_ERROR,		/* stripe dead or read failed */
};

/*
 * The parity of an encrypted file is computed from the data as stored on the
 * OSTs, so CIT_EC_RD rebuilds the ciphertext and decrypts it afterward.
 */
static inline bool lov_ec_decrypt_needed(struct inode *inode)
{
	return IS_ENCRYPTED(inode) && ll_has_encryption_key(inode);
}

/**
 * lov_ec_decrypt_page() - decrypt a page that CIT_EC_RD read or rebuilt
 * @clpage: owned page-cache page, or transient page of an O_DIRECT read with
 *	    cp_inode set, holding the data as stored on the OST
 *
 * Decrypt each encryption unit of the page as osc_brw_fini_request() does
 * after a normal read, and leave a unit of zeroes (a hole) as it is.  A page
 * larger than the unit can hold data after a hole.
 *
 * Return:
 * * %0 on success
 * * negative errno if decryption failed
 */
static int lov_ec_decrypt_page(struct cl_page *clpage)
{
	const unsigned int unit = LUSTRE_ENCRYPTION_UNIT_SIZE;
	struct folio *folio = clpage->cp_folio;
	struct inode *inode = clpage->cp_inode;
	bool empty = true;
	unsigned int offs;
	int rc;

	for (offs = 0; offs < PAGE_SIZE; offs += unit) {
		u64 lblk_num;
		unsigned int i;

		if (is_empty_folio(folio, clpage->cp_pgno, offs, unit))
			continue;
		empty = false;
		if (clpage->cp_type != CPT_TRANSIENT) {
			rc = llcrypt_decrypt_pagecache_blocks(folio,
							      clpage->cp_pgno,
							      unit, offs);
			if (rc)
				return rc;
			continue;
		}
		/* not in the page cache, so give the inode and block */
		lblk_num = ((u64)clpage->cp_page_index <<
			    (PAGE_SHIFT - inode->i_blkbits)) +
			   (offs >> inode->i_blkbits);
		for (i = offs; i < offs + unit; i += i_blocksize(inode)) {
			rc = llcrypt_decrypt_block_inplace(inode,
					folio_page(folio, clpage->cp_pgno),
					i_blocksize(inode), i, lblk_num++);
			if (rc)
				return rc;
		}
	}
	if (empty)
		folio_clear_private_2(folio);

	return 0;
}

/**
 * lov_ec_transient_start() - start reading transient pages
 * @sub:	sub-IO of the stripe
 * @queue:	pages to read in c2_qin
 * @anchor:	sync anchor the pages complete on
 *
 * cl_io_submit_start() refuses CPT_TRANSIENT pages, so attach @anchor to
 * the pages here.  The pages that were not sent are left in c2_qin.
 *
 * Return: %0 if lov_ec_transient_finish() must be called, negative errno
 * if no page was sent
 */
static int lov_ec_transient_start(struct lov_io_sub *sub,
				  struct cl_2queue *queue,
				  struct cl_sync_io *anchor)
{
	struct cl_page *clpage;
	int rc;

	cl_page_list_for_each(clpage, &queue->c2_qin)
		clpage->cp_sync_io = anchor;
	cl_sync_io_init(anchor, queue->c2_qin.pl_entries);
	rc = cl_io_submit_rw(sub->sub_env, &sub->sub_io, CRT_READ, queue);
	/* the pages that were not sent will not complete */
	cl_page_list_for_each(clpage, &queue->c2_qin) {
		clpage->cp_sync_io = NULL;
		cl_sync_io_note(sub->sub_env, anchor, 1);
	}

	return rc;
}

/**
 * lov_ec_transient_finish() - wait for pages of lov_ec_transient_start()
 * @sub:	sub-IO of the stripe
 * @queue:	queue passed to lov_ec_transient_start()
 * @anchor:	anchor passed to lov_ec_transient_start()
 *
 * Return: %0 on success, negative errno if the pages could not be read
 */
static int lov_ec_transient_finish(struct lov_io_sub *sub,
				   struct cl_2queue *queue,
				   struct cl_sync_io *anchor)
{
	int rc;

	rc = cl_sync_io_wait(sub->sub_env, anchor, 0);
	/* the pages that were not sent hold no data */
	if (!rc && queue->c2_qin.pl_entries)
		rc = -EIO;

	return rc;
}

/**
 * lov_ec_submit_transient() - read transient pages and wait for them
 * @sub:	sub-IO of the stripe
 * @queue:	pages to read in c2_qin
 *
 * Return: %0 on success, negative errno if the pages could not be read
 */
static int lov_ec_submit_transient(struct lov_io_sub *sub,
				   struct cl_2queue *queue)
{
	struct cl_sync_io anchor;
	int rc;

	rc = lov_ec_transient_start(sub, queue, &anchor);
	if (rc)
		return rc;

	return lov_ec_transient_finish(sub, queue, &anchor);
}

/* survivor stripe read submitted by lov_ec_read_stripe_pages() */
struct lov_ec_stripe_rd {
	struct cl_sync_io	esr_anchor;
	struct lov_io_sub	*esr_sub;
	int			esr_stripe;	/* physical stripe index */
	bool			esr_ciphertext;	/* decrypted after recovery */
	bool			esr_submitted;
};

/* the read of a survivor stripe failed: reconstruct its pages instead */
static void lov_ec_read_stripe_err(const struct lu_env *env, struct cl_io *io,
				   struct lov_layout_raid0 *r0,
				   struct lov_ec_stripe_rd *srd, int nfolios,
				   struct cl_page **out_pages,
				   enum ec_data_pg_state *out_states)
{
	struct lov_thread_info *lti = lov_env_info(srd->esr_sub->sub_env);
	struct cl_2queue *queue = &lti->lti_cl2q;
	int j;

	r0->lo_sub[srd->esr_stripe]->lso_status = LSS_READ_ERR;
	srd->esr_sub->sub_ec_err = true;
	/* EC_DPG_READ cl_pages read error, move them to ec_page_list */
	cl_page_list_splice(&queue->c2_qin, &io->u.ci_ec.ec_page_list);
	cl_page_list_splice(&queue->c2_qout, &io->u.ci_ec.ec_page_list);
	cl_2queue_fini(env, queue);
	for (j = 0; j < nfolios; j++) {
		if (out_states[j] == EC_DPG_READ) {
			out_pages[j]->cp_ciphertext = 0;
			out_pages[j]->cp_ec_recovery = 1;
			out_states[j] = EC_DPG_ERROR;
		}
	}
}

/**
 * lov_ec_readable_sub() - get the sub-IO to read an EC data stripe with
 * @lio: LOV I/O structure
 * @comp_i: composite layout component index
 * @stripe: stripe index in the component
 *
 * lso_status is shared with other readers, which can reset it to LSS_OK
 * while this IO holds no lock on the stripe (LU-12669), so read only a
 * stripe this IO added at iter_init and holds a granted sub-lock on.
 *
 * Return: the sub-IO of @stripe, or NULL if this IO must rebuild the stripe
 * from parity instead of reading it
 */
static struct lov_io_sub *lov_ec_readable_sub(struct lov_io *lio, int comp_i,
					      int stripe)
{
	struct lov_layout_raid0 *r0 = lov_r0(lio->lis_object, comp_i);
	struct lov_io_sub *sub;

	sub = lov_sub_lookup(lio, lov_comp_index(comp_i, stripe));
	if (!sub || list_empty(&sub->sub_linkage) || sub->sub_ec_err ||
	    r0->lo_sub[stripe]->lso_status == LSS_READ_ERR)
		return NULL;

	return sub;
}

/**
 * lov_ec_read_stripe_finish() - wait for a survivor stripe read
 * @env: lu_env context
 * @lio: LOV I/O structure
 * @comp_i: composite layout component index
 * @srd: read submitted by lov_ec_read_stripe_pages()
 * @nfolios: number of page positions
 * @out_pages: array[nfolios] of cl_page pointers of the stripe
 * @out_states: array[nfolios] of page states of the stripe
 * @dlist: cl_page_list the pages read are moved to
 *
 * All survivor stripes of a recovery group are submitted before any is
 * waited for, so they are read in parallel.  The transient pages of an
 * O_DIRECT read are moved to ec_page_list instead of @dlist.
 */
static void lov_ec_read_stripe_finish(const struct lu_env *env,
				      struct lov_io *lio, int comp_i,
				      struct lov_ec_stripe_rd *srd, int nfolios,
				      struct cl_page **out_pages,
				      enum ec_data_pg_state *out_states,
				      struct cl_page_list *dlist)
{
	struct lov_io_sub *sub = srd->esr_sub;
	struct cl_io *io = lio->lis_cl.cis_io;
	struct cl_2queue *queue;
	int rc;
	int j;

	if (!srd->esr_submitted)
		return;
	srd->esr_submitted = false;
	queue = &lov_env_info(sub->sub_env)->lti_cl2q;

	if (io->u.ci_ec.ec_dio)
		rc = lov_ec_transient_finish(sub, queue, &srd->esr_anchor);
	else
		rc = cl_io_submit_finish(sub->sub_env, &sub->sub_io, queue,
					 &srd->esr_anchor, 0);
	if (rc) {
		lov_ec_read_stripe_err(env, io, lov_r0(lio->lis_object, comp_i),
				       srd, nfolios, out_pages, out_states);
		return;
	}

	/* Success: pages are in c2_qout, assumed.  Splice to dlist.  The
	 * pages of an encrypted file become uptodate once decrypted.
	 */
	for (j = 0; j < nfolios; j++) {
		if (out_states[j] != EC_DPG_READ)
			continue;
		out_pages[j]->cp_ciphertext = 0;
		if (!srd->esr_ciphertext)
			folio_mark_uptodate(out_pages[j]->cp_folio);
	}
	if (io->u.ci_ec.ec_dio)
		dlist = &io->u.ci_ec.ec_page_list;
	cl_page_list_splice(&queue->c2_qin, dlist);
	cl_page_list_splice(&queue->c2_qout, dlist);
	cl_2queue_fini(env, queue);
}

/**
 * lov_ec_dio_page_get() - allocate a transient page for an O_DIRECT EC read
 * @env:	lu_env context
 * @lio:	LOV I/O structure
 * @index:	file page index
 *
 * An O_DIRECT read is rebuilt in pages of its own, which are copied to the
 * user buffer by vvp_io_ec_rd_dio_end(), so that no data is left in the page
 * cache, and O_CIPHERTEXT data is never decrypted there.
 *
 * Return: locked transient cl_page, or ERR_PTR on failure
 */
static struct cl_page *lov_ec_dio_page_get(const struct lu_env *env,
					   struct lov_io *lio, pgoff_t index)
{
	struct lov_object *lov = lio->lis_object;
	struct cl_page *clpage;
	struct folio *folio;

	folio = folio_alloc(GFP_NOFS, 0);
	if (!folio)
		return ERR_PTR(-ENOMEM);
	folio_lock(folio);

	/* the cached stripe of lov_page_init_composite() is only valid for
	 * pages in increasing file order on one stripe
	 */
	lio->lis_cached_entry = LIS_CACHE_ENTRY_NONE;
	clpage = cl_page_find(env, cl_object_top(lov2cl(lov)), index, folio, 0,
			      CPT_TRANSIENT);
	if (IS_ERR(clpage)) {
		folio_unlock(folio);
		folio_put(folio);
		return clpage;
	}
	/* needed by osc, and to decrypt the page after recovery */
	clpage->cp_inode = lov->lo_inode;

	return clpage;
}

/**
 * lov_ec_dio_page_put() - free a page of lov_ec_dio_page_get()
 * @env:	lu_env context
 * @clpage:	transient page, not on any page list
 */
static void lov_ec_dio_page_put(const struct lu_env *env,
				struct cl_page *clpage)
{
	struct folio *folio = clpage->cp_folio;

	cl_page_put(env, clpage);
	folio_unlock(folio);
	folio_put(folio);
}

/**
 * lov_ec_read_stripe_pages() - start reading all pages for one data stripe
 * across all page positions in a recovery group.
 *
 * Submits all pages for one stripe in a single batch without waiting, so the
 * stripes of a recovery group are read in parallel and then finished by
 * lov_ec_read_stripe_finish().  An O_DIRECT read uses transient pages
 * instead of the page cache.
 *
 * @env:        lu_env context
 * @lio:        LOV I/O structure
 * @comp_i:     composite layout component index
 * @stripe_i:   which data stripe (0..dcount-1)
 * @lsme:       stripe metadata entry
 * @soff:       start offset of recovery group
 * @eoff:       end offset of recovery group
 * @pg_start:   first page position in stripe
 * @nfolios:    number of PAGE_SIZE positions
 * @need_deferred_decrypt: read the pages of an encrypted file as stored on
 *		the OST, to decrypt them after recovery
 * @out_pages:  array[nfolios] of cl_page pointers (output)
 * @out_states: array[nfolios] of page states (output)
 * @srd:	read state of the stripe for lov_ec_read_stripe_finish()
 *
 * Returns 0 on success. Pages in state of EC_DPG_UPTODATE are assumed (owned)
 * in out_pages[], pages in state of EC_DPG_READ are being read, and pages in
 * state of EC_DPG_ERROR are owned in ec_page_list.  Vmpages can be accessed
 * via out_pages[]->cp_folio.  Returns -ENODATA, with io->ci_need_restart set,
 * if another reader is recovering a page, which is then referenced in
 * ec_wait_page for vvp_io_ec_rd_iter_fini() to wait on.
 */
static int
lov_ec_read_stripe_pages(const struct lu_env *env, struct lov_io *lio,
			 int comp_i, int stripe_i,
			 struct lov_stripe_md_entry *lsme,
			 unsigned long long soff, unsigned long long eoff,
			 int pg_start, int nfolios,
			 bool need_deferred_decrypt,
			 struct cl_page **out_pages,
			 enum ec_data_pg_state *out_states,
			 struct lov_ec_stripe_rd *srd)
{
	struct lov_object *lov = lio->lis_object;
	struct cl_object *obj = lov2cl(lov);
	struct cl_io *io = lio->lis_cl.cis_io;
	struct inode *inode = cl2lov(obj)->lo_inode;
	struct lov_layout_raid0 *r0 = lov_r0(lov, comp_i);
	unsigned long ss = lsme->lsme_stripe_size;
	bool dio = io->u.ci_ec.ec_dio;
	bool raw;
	int base_stripe;
	int stripe; /* physical stripe index */
	struct lov_io_sub *sub;
	struct cl_2queue *queue;
	int need_read = 0;
	int j;
	int rc = 0;

	ENTRY;
	base_stripe = lov_stripe_number(lov->lo_lsm, comp_i, soff);
	/* stripe_i is the i-th stripe within the recovery group */
	stripe = (base_stripe + stripe_i) % r0->lo_nr;
	sub = lov_ec_readable_sub(lio, comp_i, stripe);
	/* Phase 1: grab all pages, classify them */
	for (j = 0; j < nfolios; j++) {
		pgoff_t index;
		struct cl_page *clpage;
		struct folio *folio;
		bool retried;

		out_pages[j] = NULL;

		index = ((soff + stripe_i * ss) >> PAGE_SHIFT) + pg_start + j;

		/* raid set objects before e_start hold no data of @lsme, and
		 * no parity needs the pages before the read of a component
		 * without any, which this IO holds no lock on
		 */
		if ((index << PAGE_SHIFT) < lsme->lsme_extent.e_start ||
		    (lsme->lsme_dstripe_count == 0 &&
		     index < lio->lis_pos >> PAGE_SHIFT) ||
		    (index << PAGE_SHIFT) >= eoff ||
		    (index << PAGE_SHIFT) >= io->u.ci_ec.ec_inode_size) {
			out_states[j] = EC_DPG_ZERO;
			continue;
		}
		if (dio) {
			clpage = lov_ec_dio_page_get(env, lio, index);
			if (IS_ERR(clpage))
				GOTO(out_err, rc = PTR_ERR(clpage));
			out_pages[j] = clpage;
			if (!sub) {
				out_states[j] = EC_DPG_ERROR;
				cl_page_list_add(&io->u.ci_ec.ec_page_list,
						 clpage, false);
			} else {
				out_states[j] = EC_DPG_READ;
				need_read++;
			}
			continue;
		}

		retried = false;
retry:
		folio = get_folio_grab(inode->i_mapping, index,
				       FGP_LOCK | FGP_ACCESSED | FGP_CREAT,
				       mapping_gfp_mask(inode->i_mapping));
		if (IS_ERR_OR_NULL(folio))
			GOTO(out_err, rc = -ENOMEM);
		if (folio->mapping != inode->i_mapping) {
			folio_unlock(folio);
			folio_put(folio);
			GOTO(out_err, rc = -EAGAIN);
		}
		/* a fault may leave a large folio, which parity layouts
		 * cannot use: drop it and grab a base page
		 */
		if (folio_nr_pages(folio) > 1) {
			cfs_folio_delete_from_cache(folio);
			folio_unlock(folio);
			folio_put(folio);
			if (retried)
				GOTO(out_err, rc = -EAGAIN);
			retried = true;
			goto retry;
		}

		/* Create cl_page for this page. Determine state based on:
		 * - folio_test_uptodate: already in cache (UPTODATE)
		 * - no readable sub: stripe is down or not locked (ERROR)
		 * - Otherwise: needs I/O (READ)
		 */
		clpage = cl_page_find(env, cl_object_top(obj), index, folio, 0,
				      CPT_CACHEABLE);
		if (IS_ERR(clpage)) {
			folio_unlock(folio);
			folio_put(folio);
			GOTO(out_err, rc = PTR_ERR(clpage));
		}
		/* Another CIT_EC_RD is recovering this page.  Don't wait for
		 * it while holding other page locks, as its copy-out may
		 * fault on one of them.  Restart the IO, and wait for it in
		 * vvp_io_ec_rd_iter_fini() once everything is released.
		 */
		if (clpage->cp_ec_recovery) {
			folio_unlock(folio);
			folio_put(folio);
			io->u.ci_ec.ec_wait_page = clpage;
			io->ci_switch_ec_io = 1;
			io->ci_ndelay_tried = 0;
			io->ci_need_restart = 1;
			GOTO(out_err, rc = -ENODATA);
		}
		cl_page_assume(env, io, clpage);
		out_pages[j] = clpage;
		/* drop vmpage refcount added by get_folio_grab() */
		folio_put(folio);

		/* a readahead page is not marked Uptodate until it is used,
		 * but its data is good once its read completed, which taking
		 * the page lock waited for
		 */
		if (!folio_test_uptodate(folio) && clpage->cp_defer_uptodate) {
			clpage->cp_ra_used = 1;
			folio_mark_uptodate(folio);
		}

		if (folio_test_uptodate(folio)) {
			out_states[j] = EC_DPG_UPTODATE;
		} else if (!sub) {
			out_states[j] = EC_DPG_ERROR;
			clpage->cp_ec_recovery = 1;
			cl_page_list_add(&io->u.ci_ec.ec_page_list, clpage,
					 false);
		} else {
			out_states[j] = EC_DPG_READ;
			need_read++;
		}
	}

	if (need_read == 0)
		RETURN(0);

	/* Phase 2: submit all READ pages in one batch, completed by
	 * lov_ec_read_stripe_finish() once every stripe is submitted
	 */
	queue = &lov_env_info(sub->sub_env)->lti_cl2q;
	cl_2queue_init(queue);
	for (j = 0; j < nfolios; j++) {
		if (out_states[j] == EC_DPG_READ)
			cl_page_list_add(&queue->c2_qin,
					 out_pages[j], false);
	}

	/* decrypted by lov_ec_decrypt_pos() after recovery, or never for
	 * O_CIPHERTEXT
	 */
	raw = need_deferred_decrypt || (dio && IS_ENCRYPTED(inode));
	for (j = 0; j < nfolios; j++)
		if (out_states[j] == EC_DPG_READ)
			out_pages[j]->cp_ciphertext = raw;

	srd->esr_sub = sub;
	srd->esr_stripe = stripe;
	srd->esr_ciphertext = need_deferred_decrypt;
	if (dio)
		rc = lov_ec_transient_start(sub, queue, &srd->esr_anchor);
	else
		rc = cl_io_submit_start(sub->sub_env, &sub->sub_io, CRT_READ,
					queue, &srd->esr_anchor);
	if (rc) {
		lov_ec_read_stripe_err(env, io, r0, srd, nfolios, out_pages,
				       out_states);
		RETURN(0); /* not fatal, can try parity */
	}
	srd->esr_submitted = true;

	RETURN(0);

out_err:
	/* Release pages grabbed before the error.
	 * - UPTODATE: valid in the page cache, disown (unlock vmpage) and
	 *   drop the cl_page ref.  No discard.
	 * - READ: assumed/owned but never submitted, so not in dlist nor
	 *   ec_page_list.  Delete the cl_page, which is bound to this EC
	 *   mirror's stripe and would be submitted to the wrong sub-IO by a
	 *   later read through another mirror, then disown it to unlock the
	 *   vmpage and drop the cl_page ref.
	 * - ERROR: already in ec_page_list; vvp_io_ec_rd_end will delete it,
	 *   so just NULL the pointer.
	 * - READ, O_DIRECT: free the transient page.
	 */
	for (j = 0; j < nfolios; j++) {
		if (out_pages[j]) {
			if (out_states[j] == EC_DPG_READ && dio)
				lov_ec_dio_page_put(env, out_pages[j]);
			else if (out_states[j] == EC_DPG_READ)
				cl_page_delete(env, out_pages[j]);
			if (!dio && (out_states[j] == EC_DPG_UPTODATE ||
				     out_states[j] == EC_DPG_READ)) {
				cl_page_disown(env, io, out_pages[j]);
				cl_page_put(env, out_pages[j]);
			}
			out_pages[j] = NULL;
		}
	}
	RETURN(rc);
}

/**
 * lov_ec_read_raw_stripe() - read the pages of one stripe of a raid set
 * across all page positions in a recovery group, as stored on the OST
 *
 * This reads a parity stripe, or a data stripe for the recovery of an
 * encrypted file, without decryption.
 *
 * @comp_i:     composite layout component index of the stripe
 * @stripe_i:   which stripe of the raid set in the component
 * @rg_off:     file offset of the raid set in component @comp_i
 * @pg_start:   first page position
 * @nfolios:    number of PAGE_SIZE positions
 * @out_folios: array[nfolios] of folio pointers (output)
 * @out_clpages: array[nfolios] of cl_page pointers (output)
 * @plist:      page list to track allocated pages for cleanup
 */
static int
lov_ec_read_raw_stripe(const struct lu_env *env, struct lov_io *lio,
		       int comp_i, int stripe_i,
		       struct lov_stripe_md_entry *lsme,
		       unsigned long long rg_off, int pg_start,
		       int nfolios, struct folio **out_folios,
		       struct cl_page **out_clpages,
		       struct cl_page_list *plist)
{
	struct lov_object *lov = lio->lis_object;
	struct cl_object *obj = lov2cl(lov);
	struct lov_layout_raid0 *r0 = lov_r0(lov, comp_i);
	int start_stripe;
	int stripe;
	struct lov_io_sub *sub;
	struct cl_object *subobj;
	struct cl_2queue *queue;
	u64 foff;
	loff_t obdoff;
	int j;
	int rc = 0;

	ENTRY;

	foff = rg_off;
	if (lsme_stripes_per_slot(lsme) == 1)
		foff += (u64)stripe_i * lsme->lsme_stripe_size;
	start_stripe = lov_stripe_number(lov->lo_lsm, comp_i, rg_off);
	stripe = (start_stripe + stripe_i) % r0->lo_nr;
	lov_stripe_offset(lov->lo_lsm, comp_i, foff, stripe, &obdoff);

	if (unlikely(!r0->lo_sub[stripe]))
		RETURN(-EIO);

	sub = lov_sub_get(env, lio, lov_comp_index(comp_i, stripe));
	if (IS_ERR(sub))
		RETURN(-EIO);

	subobj = lovsub2cl(r0->lo_sub[stripe]);

	/* Phase 1: allocate all pages */
	for (j = 0; j < nfolios; j++) {
		pgoff_t index = (obdoff >> PAGE_SHIFT) + pg_start + j;
		struct folio *folio;

		folio = folio_alloc(GFP_NOFS, 0);
		if (!folio)
			GOTO(out_err, rc = -ENOMEM);
		folio_lock(folio);
		out_folios[j] = folio;

		out_clpages[j] = cl_page_alloc_sub(env, sub->sub_env, obj,
						   subobj, index, folio, 0,
						   CPT_TRANSIENT);
		if (IS_ERR(out_clpages[j])) {
			rc = PTR_ERR(out_clpages[j]);
			out_clpages[j] = NULL;
			folio_unlock(folio);
			folio_put(folio);
			out_folios[j] = NULL;
			GOTO(out_err, rc);
		}
		/* keep the data as stored on the OST, and send the encryption
		 * flag of the inode, as for the data reads
		 */
		out_clpages[j]->cp_ciphertext = 1;
		out_clpages[j]->cp_inode = lov->lo_inode;
	}

	/* Phase 2: submit all pages in one batch */
	queue = &lov_env_info(sub->sub_env)->lti_cl2q;
	cl_2queue_init(queue);
	for (j = 0; j < nfolios; j++)
		cl_page_list_add(&queue->c2_qin, out_clpages[j], false);

	rc = lov_ec_submit_transient(sub, queue);
	if (rc) {
		/* cl_2queue_fini() puts each cl_page in qin/qout (ref drops
		 * to 0, cl_page freed).  Null out_clpages[] before the
		 * out_err loop so it doesn't cl_page_put() the freed pages
		 * again -- that's a refcount underflow + UAF (LU-12668).
		 * folios are still ours to folio_unlock + folio_put.
		 */
		cl_2queue_fini(env, queue);
		for (j = 0; j < nfolios; j++)
			out_clpages[j] = NULL;
		GOTO(out_err, rc);
	}

	/* Success: move pages to plist for tracking */
	for (j = 0; j < nfolios; j++)
		folio_mark_uptodate(out_folios[j]);
	cl_page_list_splice(&queue->c2_qin, plist);
	cl_page_list_splice(&queue->c2_qout, plist);
	cl_2queue_fini(env, queue);

	RETURN(0);

out_err:
	for (j = 0; j < nfolios; j++) {
		if (out_clpages[j]) {
			cl_page_put(env, out_clpages[j]);
			out_clpages[j] = NULL;
		}
		if (out_folios[j]) {
			folio_unlock(out_folios[j]);
			folio_put(out_folios[j]);
			out_folios[j] = NULL;
		}
	}
	RETURN(rc);
}

/**
 * struct ec_recover_ctx - precomputed EC recovery tables
 *
 * The GF decode tables depend only on which stripes are  missing and which
 * parity stripes are used, not on page data.  Precompute once per recovery
 * group and reuse for every page position.
 */
struct ec_recover_ctx {
	u8		*erc_tbls;
	unsigned char	 erc_dcount;
	unsigned char	 erc_pcount;
	unsigned char	 erc_unavail_nr;
	unsigned int	 erc_tbls_size;
};

/**
 * struct lov_ec_rd_state - heap-allocated working buffers for one EC read
 * cycle (lov_io_ec_rd_start call).  Grouped so alloc/free can be split into
 * helpers and later swapped for pre-allocated pools without churning the
 * call sites.
 *
 * @ecr_err_array:	indices of unavailable data stripes [unavail_nr]
 * @ecr_parity_used:	indices of parity stripes used for recovery [unavail_nr]
 * @ecr_ptrs:		kmapped data page pointers (available + parity) [dcount]
 * @ecr_recov_ptrs:	kmapped recovery destination pointers [pcount]
 * @ecr_zerobuf:	PAGE_SIZE zero buffer for EC_DPG_ZERO slots
 * @ecr_encode_matrix:	Cauchy matrix [dcount * (dcount + pcount)], allocated
 *			only for dcount > 1 (parities are copies when k == 1)
 * @ecr_dcount:		data stripe count for this raid set
 * @ecr_pcount:		parity stripe count for this raid set
 * @ecr_temp_matrix:	scratch temp matrix for EC recovery
 *			[dcount * dcount]
 * @ecr_invert_matrix:	scratch inverted matrix for EC recovery
 *			[dcount * dcount]
 * @ecr_decode_matrix:	scratch decode matrix for EC recovery
 *			[pcount * dcount]
 * @ecr_gf_tbls:	GF tables for the RG-wide recovery ctx
 *			[dcount * pcount * 32]
 * @ecr_pp_gf_tbls:	GF tables for the per-page recovery ctx
 *			[dcount * pcount * 32]
 *
 * @ecr_temp_matrix, @ecr_invert_matrix and @ecr_decode_matrix are pure
 * scratch space used only within a single lov_ec_recover_init() call to
 * derive the GF tables; they are not read afterwards, so both the
 * RG-wide and per-page contexts can safely share one set (allocated
 * on-demand on first use).  @ecr_gf_tbls and @ecr_pp_gf_tbls, however,
 * are kept in independent buffers because @ecr_gf_tbls backs the
 * RG-wide ctx (recover_ctx), which must remain valid and unmodified
 * across the whole recovery group for fast-path pages, while
 * @ecr_pp_gf_tbls backs the per-page ctx that is rebuilt for every
 * slow-path page; sharing a single GF-tables buffer would let a
 * per-page rebuild silently corrupt the RG-wide tables.  Both are
 * allocated together on the RG-wide lov_ec_recover_init() call, before
 * the kmap loop starts, even though @ecr_pp_gf_tbls is only used by
 * later per-page calls inside the loop -- per-page calls happen while
 * kmap_local_folio() mappings may be atomic (kernels < 5.10), where
 * OBD_ALLOC() must not sleep.  @ecr_decode_matrix is sized for the
 * worst case (pcount) since either context may need an unavail_nr up
 * to pcount.
 */
struct lov_ec_rd_state {
	int		*ecr_err_array;
	int		*ecr_parity_used;
	unsigned char	**ecr_ptrs;
	unsigned char	**ecr_recov_ptrs;
	unsigned char	*ecr_zerobuf;
	u8		*ecr_encode_matrix;
	unsigned int	ecr_dcount;
	unsigned int	ecr_pcount;
	u8		*ecr_temp_matrix;
	u8		*ecr_invert_matrix;
	u8		*ecr_decode_matrix;
	u8		*ecr_gf_tbls;
	u8		*ecr_pp_gf_tbls;
};

static int
lov_ec_recover_init(struct ec_recover_ctx *ctx, struct lov_ec_rd_state *state,
		    int unavail_nr, bool reuse_state_bufs)
{
	int dcount = state->ecr_dcount;
	int pcount = state->ecr_pcount;
	u8 *encode_matrix = state->ecr_encode_matrix;
	int *err_array = state->ecr_err_array;
	int *parity_used = state->ecr_parity_used;
	u8 *temp_matrix = NULL;
	u8 *invert_matrix = NULL;
	u8 *decode_matrix = NULL;
	u8 *tbls = NULL;
	int i, j, k, r;
	int rc = 0;

	ENTRY;

	ctx->erc_dcount = dcount;
	ctx->erc_pcount = pcount;
	ctx->erc_unavail_nr = unavail_nr;
	ctx->erc_tbls_size = 0;
	ctx->erc_tbls = NULL;

	/* A raidset with a single data stripe has copies of that stripe as its
	 * parities (--ec 1+N), not RS codewords: lov_ec_recover_page() copies
	 * one of them, so there is no matrix to invert and no GF tables to
	 * precompute.  The per-page path never comes here with one data
	 * stripe either, since r_j always equals err_nr in that case.
	 */
	if (dcount == 1)
		RETURN(0);

	/* temp_matrix/invert_matrix/decode_matrix are pure scratch space
	 * used only within this call to derive the GF tables, so both the
	 * RG-wide and per-page contexts can share one set, allocated into
	 * @state on-demand on first use.  decode_matrix is sized for the
	 * worst case (pcount) since either context may need an unavail_nr
	 * up to pcount.
	 */
	if (!state->ecr_temp_matrix) {
		OBD_ALLOC(state->ecr_temp_matrix, dcount * dcount);
		if (!state->ecr_temp_matrix)
			GOTO(out, rc = -ENOMEM);
	}
	if (!state->ecr_invert_matrix) {
		OBD_ALLOC(state->ecr_invert_matrix, dcount * dcount);
		if (!state->ecr_invert_matrix)
			GOTO(out, rc = -ENOMEM);
	}
	if (!state->ecr_decode_matrix) {
		OBD_ALLOC(state->ecr_decode_matrix, pcount * dcount);
		if (!state->ecr_decode_matrix)
			GOTO(out, rc = -ENOMEM);
	}
	temp_matrix = state->ecr_temp_matrix;
	invert_matrix = state->ecr_invert_matrix;
	decode_matrix = state->ecr_decode_matrix;

	/* @ecr_gf_tbls (RG-wide) and @ecr_pp_gf_tbls (per-page) are kept
	 * independent: the RG-wide ctx must stay valid and unmodified
	 * across the whole recovery group for fast-path pages, while the
	 * per-page ctx is rebuilt for every slow-path page.  Sharing one
	 * buffer would let a per-page rebuild silently corrupt the
	 * RG-wide tables.
	 */
	if (!state->ecr_gf_tbls) {
		OBD_ALLOC(state->ecr_gf_tbls, dcount * pcount * 32);
		if (!state->ecr_gf_tbls)
			GOTO(out, rc = -ENOMEM);
	}
	if (!state->ecr_pp_gf_tbls) {
		OBD_ALLOC(state->ecr_pp_gf_tbls, dcount * pcount * 32);
		if (!state->ecr_pp_gf_tbls)
			GOTO(out, rc = -ENOMEM);
	}
	if (!reuse_state_bufs)
		tbls = state->ecr_gf_tbls;
	else
		tbls = state->ecr_pp_gf_tbls;

	ctx->erc_tbls_size = dcount * pcount * 32;
	ctx->erc_tbls = tbls;

	/* get rid of coefficient rows of failed data stripes */
	k = 0;
	r = 0;
	for (i = 0; i < dcount && r < dcount; i++, r++) {
		while (k < unavail_nr && err_array[k] == r) {
			k++;
			r++;
		}
		for (j = 0; j < dcount; j++)
			temp_matrix[i * dcount + j] =
				encode_matrix[r * dcount + j];
	}

	/* append coefficient rows of used parity stripes */
	if (parity_used) {
		for (i = 0; i < unavail_nr; i++) {
			int row = dcount + parity_used[i];

			for (j = 0; j < dcount; j++)
				temp_matrix[(dcount - unavail_nr + i) *
					    dcount + j] =
					encode_matrix[row * dcount + j];
		}
	}

	/* invert the matrix; a singular matrix here indicates a logic
	 * error in how err_array/parity_used were constructed
	 */
	rc = gf_invert_matrix(temp_matrix, invert_matrix, dcount);
	if (rc < 0)
		GOTO(out, rc = -EIO);

	/* generate decode matrix by using only rows of failed data stripes
	 * from the inverted matrix
	 */
	for (i = 0; i < unavail_nr; i++) {
		for (j = 0; j < dcount; j++)
			decode_matrix[i * dcount + j] =
				invert_matrix[err_array[i] * dcount + j];
	}

	ec_init_tables(dcount, unavail_nr, decode_matrix, ctx->erc_tbls);
	rc = 0;
out:
	/* The buffers are owned by state and will be freed in
	 * lov_ec_bufs_free(). We just need to handle error cleanup
	 * if allocation failed partway through.
	 */
	if (rc) {
		ctx->erc_tbls = NULL;

		if (!reuse_state_bufs) {
			OBD_FREE(state->ecr_gf_tbls, dcount * pcount * 32);
			state->ecr_gf_tbls = NULL;
		}
		OBD_FREE(state->ecr_pp_gf_tbls, dcount * pcount * 32);
		state->ecr_pp_gf_tbls = NULL;
		OBD_FREE(state->ecr_decode_matrix, pcount * dcount);
		state->ecr_decode_matrix = NULL;
		OBD_FREE(state->ecr_invert_matrix, dcount * dcount);
		state->ecr_invert_matrix = NULL;
		OBD_FREE(state->ecr_temp_matrix, dcount * dcount);
		state->ecr_temp_matrix = NULL;
	}

	RETURN(rc);
}

/**
 * lov_ec_recover_page() - reconstruct the error data pages of one page position
 * @ctx:	recovery context, from lov_ec_recover_init()
 * @ptrs:	kmapped data pages still available, then the parity pages used;
 *		the data part is empty when the only data stripe is in error
 * @recov_ptrs:	kmapped data pages to reconstruct
 *
 * A raidset with a single data stripe stores p copies of that stripe as its
 * parities rather than RS codewords (--ec 1+N, see
 * llapi_ec_compute_parities() and Documentation/ec.txt), so a lost data page
 * is restored by copying the first parity page that could be read.  Decoding
 * with the Cauchy matrix is only right for parity stripe 0, whose coefficient
 * is 1; for parity stripe i it expects data * gf_inv(i + 1), not the copy
 * that is on disk.
 */
static void
lov_ec_recover_page(struct ec_recover_ctx *ctx, unsigned char **ptrs,
		    unsigned char **recov_ptrs)
{
	if (ctx->erc_dcount == 1) {
		memcpy(recov_ptrs[0], ptrs[0], PAGE_SIZE);
		return;
	}

	ec_encode_data(PAGE_SIZE, ctx->erc_dcount, ctx->erc_unavail_nr,
		       ctx->erc_tbls, ptrs, recov_ptrs);
}

/**
 * lov_ec_bufs_free() - free per-cycle EC working buffers
 * @state:		state whose buffers to free
 *
 * Safe to call after lov_ec_bufs_alloc() whether it succeeded or not.
 */
static void lov_ec_bufs_free(struct lov_ec_rd_state *state)
{
	unsigned int dcount = state->ecr_dcount;
	unsigned int pcount = state->ecr_pcount;

	OBD_FREE(state->ecr_gf_tbls, dcount * pcount * 32);
	OBD_FREE(state->ecr_pp_gf_tbls, dcount * pcount * 32);
	OBD_FREE(state->ecr_decode_matrix, pcount * dcount);
	OBD_FREE(state->ecr_invert_matrix, dcount * dcount);
	OBD_FREE(state->ecr_temp_matrix, dcount * dcount);
	OBD_FREE(state->ecr_encode_matrix,
		 sizeof(*state->ecr_encode_matrix) *
		 dcount * (dcount + pcount));
	OBD_FREE(state->ecr_zerobuf, sizeof(*state->ecr_zerobuf) * PAGE_SIZE);
	OBD_FREE(state->ecr_recov_ptrs,
		 sizeof(*state->ecr_recov_ptrs) * pcount);
	OBD_FREE(state->ecr_ptrs, sizeof(*state->ecr_ptrs) * dcount);
	OBD_FREE(state->ecr_parity_used,
		 sizeof(*state->ecr_parity_used) * LOV_EC_MAX_CODING_STRIPES);
	OBD_FREE(state->ecr_err_array,
		 sizeof(*state->ecr_err_array) * LOV_EC_MAX_CODING_STRIPES);

	state->ecr_err_array = NULL;
	state->ecr_parity_used = NULL;
	state->ecr_ptrs = NULL;
	state->ecr_recov_ptrs = NULL;
	state->ecr_zerobuf = NULL;
	state->ecr_encode_matrix = NULL;
	state->ecr_temp_matrix = NULL;
	state->ecr_invert_matrix = NULL;
	state->ecr_decode_matrix = NULL;
	state->ecr_gf_tbls = NULL;
	state->ecr_pp_gf_tbls = NULL;
}

/**
 * lov_ec_bufs_alloc() - allocate per-cycle EC working buffers
 * @state:		state to populate
 * @dcount:		data stripe count
 * @pcount:		parity stripe count (0 if non-EC component)
 *
 * Allocates err_array/parity_used (sized to LOV_EC_MAX_CODING_STRIPES),
 * ptrs (dcount), and -- only when pcount > 0 -- recov_ptrs (pcount) and
 * zerobuf (PAGE_SIZE).  The encode matrix (dcount*(dcount+pcount)) is
 * allocated and filled in only for dcount > 1: with one data stripe the
 * parities are copies and nothing is ever decoded.
 *
 * Return: 0 on success, -ENOMEM on failure (all partial allocations freed)
 */
static int lov_ec_bufs_alloc(struct lov_ec_rd_state *state,
			     unsigned int dcount, unsigned int pcount)
{
	int rc = -ENOMEM;

	ENTRY;
	state->ecr_dcount = dcount;
	state->ecr_pcount = pcount;
	state->ecr_err_array = NULL;
	state->ecr_parity_used = NULL;
	state->ecr_ptrs = NULL;
	state->ecr_recov_ptrs = NULL;
	state->ecr_zerobuf = NULL;
	state->ecr_encode_matrix = NULL;
	state->ecr_temp_matrix = NULL;
	state->ecr_invert_matrix = NULL;
	state->ecr_decode_matrix = NULL;
	state->ecr_gf_tbls = NULL;
	state->ecr_pp_gf_tbls = NULL;

	OBD_ALLOC(state->ecr_err_array,
		  sizeof(*state->ecr_err_array) * LOV_EC_MAX_CODING_STRIPES);
	if (!state->ecr_err_array)
		GOTO(out, rc);

	OBD_ALLOC(state->ecr_parity_used,
		  sizeof(*state->ecr_parity_used) * LOV_EC_MAX_CODING_STRIPES);
	if (!state->ecr_parity_used)
		GOTO(out, rc);

	OBD_ALLOC(state->ecr_ptrs, sizeof(*state->ecr_ptrs) * dcount);
	if (!state->ecr_ptrs)
		GOTO(out, rc);

	if (pcount > 0) {
		OBD_ALLOC(state->ecr_recov_ptrs,
			  sizeof(*state->ecr_recov_ptrs) * pcount);
		if (!state->ecr_recov_ptrs)
			GOTO(out, rc);

		OBD_ALLOC(state->ecr_zerobuf,
			  sizeof(*state->ecr_zerobuf) * PAGE_SIZE);
		if (!state->ecr_zerobuf)
			GOTO(out, rc);

		if (dcount > 1) {
			OBD_ALLOC(state->ecr_encode_matrix,
				  sizeof(*state->ecr_encode_matrix) * dcount *
				  (dcount + pcount));
			if (!state->ecr_encode_matrix)
				GOTO(out, rc);

			gf_gen_cauchy1_matrix(state->ecr_encode_matrix,
					      dcount + pcount, dcount);
		}

		/* Recovery context buffers (temp_matrix, invert_matrix,
		 * decode_matrix, gf_tbls) are allocated on-demand in
		 * lov_ec_recover_init() when the RG-wide context is first
		 * built, then reused for per-page contexts. This avoids
		 * sleeping allocations inside the kmap loop while allowing
		 * buffer reuse.
		 */
	}
	rc = 0;
out:
	if (rc)
		lov_ec_bufs_free(state);
	RETURN(rc);
}

/* is any data page at position @j of the recovery group unavailable? */
static bool lov_ec_pos_has_error(enum ec_data_pg_state *all_states,
				 int nfolios, int j, unsigned int dcount)
{
	int k;

	for (k = 0; k < dcount; k++)
		if (all_states[k * nfolios + j] == EC_DPG_ERROR)
			return true;

	return false;
}

/* the import is disconnected, and reconnects by itself (not IDLE) */
static bool lov_ec_imp_reconnecting(struct obd_import *imp)
{
	enum lustre_imp_state state = READ_ONCE(imp->imp_state);

	return state != LUSTRE_IMP_FULL && state != LUSTRE_IMP_IDLE &&
	       state != LUSTRE_IMP_CLOSED &&
	       !test_bit(IMPF_INVALID, imp->imp_flags) &&
	       !test_bit(IMPF_DEACTIVE, imp->imp_flags) &&
	       !test_bit(OBDF_NO_RECOV, imp->imp_obd->obd_flags);
}

/**
 * lov_ec_stripe_imp() - get the OSC import of a stripe
 * @lio:	LOV I/O structure
 * @lsme:	stripe metadata entry
 * @stripe:	stripe index in the component
 *
 * Return: the import, without a reference, or NULL
 */
static struct obd_import *lov_ec_stripe_imp(struct lov_io *lio,
					    struct lov_stripe_md_entry *lsme,
					    int stripe)
{
	struct lov_object *lov = lio->lis_object;
	struct lu_tgt_desc *tgt;
	struct obd_export *exp;

	tgt = lov_tgt(lov_object_dev(lov)->ld_lov,
		      lsme->lsme_oinfo[stripe]->loi_ost_idx);

	if (!tgt)
		return NULL;
	exp = READ_ONCE(tgt->ltd_exp);

	return exp ? class_exp2cliimp(exp) : NULL;
}

/**
 * lov_ec_read_raw_cached() - read cached data stripes as stored on the OST
 * @env:	 lu_env context
 * @lio:	 LOV I/O structure
 * @comp_i:	 data component index
 * @lsme:	 data stripe metadata entry
 * @soff:	 start offset of the recovery group
 * @pg_start:	 first page position in each stripe
 * @nfolios:	 number of page positions
 * @dcount:	 data stripe count
 * @all_states:	 [nfolios * dcount] page states, indexed [stripe*nfolios + j]
 * @raw_folios:	 [nfolios * dcount] folios read (output), same indexing
 * @raw_clpages: [nfolios * dcount] cl_pages read (output), same indexing
 * @plist:	 page list to track the cl_pages for cleanup
 *
 * The cached pages of an encrypted file hold decrypted data, while its parity
 * is computed from the data as stored on the OSTs.  Read each data stripe with
 * a cached page at a position being rebuilt again without decryption, like the
 * parity.  A stripe that is deactivated, evicted or cannot be read is left
 * NULL in @raw_folios, which fails the read if a position being rebuilt
 * needs it.
 * A stripe whose OST is reconnecting, whether this IO added it or not,
 * restarts the IO, as for a page that another reader is recovering, which
 * waits for that OST, killably, in lov_io_iter_fini() once all of its pages
 * are released.  Waiting here would hold the page locks of the whole recovery
 * group.  A stripe that the IO did not add, as the parity seemed to cover it,
 * also restarts the IO once its OST is back, so that the restarted IO adds it.
 *
 * Return:
 * * %0 when the stripes were read, or failed and are left NULL
 * * %-ENODATA with io->ci_need_restart set, to wait for an OST
 * * %-EAGAIN for a nowait read that would restart
 */
static int lov_ec_read_raw_cached(const struct lu_env *env,
				  struct lov_io *lio, int comp_i,
				  struct lov_stripe_md_entry *lsme,
				  unsigned long long soff, int pg_start,
				  int nfolios, unsigned int dcount,
				  enum ec_data_pg_state *all_states,
				  struct folio **raw_folios,
				  struct cl_page **raw_clpages,
				  struct cl_page_list *plist)
{
	struct lov_object *lov = lio->lis_object;
	struct lov_layout_raid0 *r0 = lov_r0(lov, comp_i);
	int base_stripe = lov_stripe_number(lov->lo_lsm, comp_i, soff);
	struct cl_io *io = lio->lis_cl.cis_io;
	struct obd_import *imp;
	bool was_full = true;
	__u32 conn_cnt = 0;
	int rc;
	int j;
	int k;

	for (k = 0; k < dcount; k++) {
		int stripe = (base_stripe + k) % r0->lo_nr;

		for (j = 0; j < nfolios; j++)
			if (all_states[k * nfolios + j] == EC_DPG_UPTODATE &&
			    lov_ec_pos_has_error(all_states, nfolios, j,
						 dcount))
				break;
		if (j == nfolios)
			continue;

		if (!lov_ec_readable_sub(lio, comp_i, stripe)) {
			struct lovsub_object *los = r0->lo_sub[stripe];
			struct lov_io_sub *sub;
			struct client_obd *cli;
			bool back;

			/* a lost stripe has no object to reread */
			if (!los)
				continue;
			cli = lov_sub_cli(los);
			imp = cli ? READ_ONCE(cli->cl_import) : NULL;
			if (!imp)
				continue;
			/* a stripe not added at iter_init whose OST is back */
			sub = lov_sub_lookup(lio,
					     lov_comp_index(comp_i, stripe));
			back = (!sub || list_empty(&sub->sub_linkage)) &&
			       !lov_sub_unavailable(los);
			if (back || lov_ec_imp_reconnecting(imp))
				goto wait;
			continue;
		}

		imp = lov_ec_stripe_imp(lio, lsme, stripe);
		if (imp) {
			conn_cnt = READ_ONCE(imp->imp_conn_cnt);
			was_full = READ_ONCE(imp->imp_state) ==
				   LUSTRE_IMP_FULL;
		}
		rc = lov_ec_read_raw_stripe(env, lio, comp_i, k, lsme, soff,
					    pg_start, nfolios,
					    &raw_folios[k * nfolios],
					    &raw_clpages[k * nfolios],
					    plist);
		/* wait for an OST that is or was reconnecting during the
		 * reread, but not for an error from a connected OST
		 */
		if (rc == -EAGAIN && imp &&
		    (!was_full || lov_ec_imp_reconnecting(imp) ||
		     READ_ONCE(imp->imp_conn_cnt) != conn_cnt))
			goto wait;
		if (rc)
			CWARN("%s: "DFID": cannot reread stripe %d for recovery: rc = %d\n",
			      lov2obd(lov_object_dev(lov)->ld_lov)->obd_name,
			      PFID(lu_object_fid(lov2lu(lov))), stripe, rc);
	}

	return 0;

wait:
	/* a nowait read is retried where it may block */
	if (io->ci_iocb_nowait)
		return -EAGAIN;
	lio->lis_ec_wait_imp = class_import_get(imp);
	io->ci_switch_ec_io = 1;
	io->ci_ndelay_tried = 0;
	io->ci_need_restart = 1;
	return -ENODATA;
}

/**
 * lov_ec_decrypt_pos() - decrypt the pages of an encrypted file at a position
 * @all_pages:	[nfolios * dcount] cl_pages, indexed [stripe*nfolios + j]
 * @all_states:	[nfolios * dcount] page states, same indexing
 * @nfolios:	number of page positions in this RG
 * @j:		page position to decrypt
 * @dcount:	data stripe count
 *
 * Decrypt the pages that CIT_EC_RD read or rebuilt at position @j, once they
 * are no longer needed for recovery, and mark the read ones uptodate.  The
 * rebuilt ones are marked uptodate once the whole recovery group is done.
 *
 * Return:
 * * %0 on success
 * * negative errno if decryption failed
 */
static int lov_ec_decrypt_pos(struct cl_page **all_pages,
			      enum ec_data_pg_state *all_states,
			      int nfolios, int j, unsigned int dcount)
{
	int rc;
	int k;

	for (k = 0; k < dcount; k++) {
		int idx = k * nfolios + j;

		if (!all_pages[idx] || (all_states[idx] != EC_DPG_READ &&
					all_states[idx] != EC_DPG_ERROR))
			continue;

		rc = lov_ec_decrypt_page(all_pages[idx]);
		if (rc)
			return rc;
		if (all_states[idx] == EC_DPG_READ)
			folio_mark_uptodate(all_pages[idx]->cp_folio);
	}

	return 0;
}

/**
 * lov_ec_recover_page_pos() - reconstruct one page position in a recovery group
 * @env:	lu_env context
 * @io:		top-level cl_io
 * @state:	EC working buffers (ptrs, recov_ptrs, zerobuf, encode_matrix,
 *		err_array reused as per-page scratch, parity_used)
 * @recover_ctx: shared recovery tables built for @err_nr full-stripe errors
 * @all_pages:	[nfolios * dcount] cl_page pointers, indexed [stripe*nfolios + j]
 * @all_states:	[nfolios * dcount] page states, same indexing
 * @par_folios: [err_nr * nfolios] parity vmpages, indexed [pstripe*nfolios + j]
 * @raw_folios: [nfolios * dcount] data of the EC_DPG_UPTODATE pages of an
 *		encrypted file as stored on the OST, indexed as @all_pages,
 *		or NULL when the cached pages can be used
 * @need_deferred_decrypt: the pages of an encrypted file were read as stored
 *		on the OST, decrypt them after recovery
 * @nfolios:	number of page positions in this RG
 * @j:		page position to reconstruct
 * @err_nr:	number of error stripes for the shared ctx
 * @dcount:	data stripe count
 * @pcount:	parity stripe count
 *
 * For page position @j, classifies each stripe's page state, kmaps available
 * data and parity pages, and calls lov_ec_recover_page() to reconstruct
 * EC_DPG_ERROR pages from parity.  Uses the shared @recover_ctx when the
 * per-page error count (r_j) equals @err_nr (fast path), or builds a per-page
 * ctx for the r_j actual errors (slow path, mixed cached+ERROR at position j).
 *
 * The pages of an encrypted file are then decrypted.
 *
 * Return: 0 on success, negative errno on per-page recover_init failure,
 * missing @raw_folios or decryption failure.
 * On failure, io->ci_ec.ec_recovery_failed is set so the caller can bail.
 */
static int lov_ec_recover_page_pos(const struct lu_env *env,
				   struct cl_io *io,
				   struct lov_ec_rd_state *state,
				   struct ec_recover_ctx *recover_ctx,
				   struct cl_page **all_pages,
				   enum ec_data_pg_state *all_states,
				   struct folio **par_folios,
				   struct folio **raw_folios,
				   bool need_deferred_decrypt,
				   int nfolios, int j, int err_nr,
				   unsigned int dcount, unsigned int pcount)
{
	struct ec_recover_ctx per_page_ctx = { 0 };
	struct ec_recover_ctx *use_ctx = NULL;
	bool no_raw = false;
	int p_j = 0, r_j = 0;
	int rc = 0;
	int k;

	for (k = 0; k < dcount; k++) {
		struct folio *folio = NULL;
		int idx = k * nfolios + j;

		if (all_pages[idx])
			folio = all_pages[idx]->cp_folio;
		/* decrypted cached page of an encrypted file: use the data
		 * as stored on the OST, which the parity was computed from
		 */
		if (raw_folios && all_states[idx] == EC_DPG_UPTODATE) {
			folio = raw_folios[idx];
			if (!folio)
				no_raw = true;
		}

		switch (all_states[idx]) {
		case EC_DPG_ZERO:
			state->ecr_ptrs[p_j++] = state->ecr_zerobuf;
			break;
		case EC_DPG_UPTODATE:
		case EC_DPG_READ:
			if (!folio)
				break;
			if (raw_folios && all_states[idx] == EC_DPG_UPTODATE)
				state->ecr_ptrs[p_j++] =
					kmap_local_folio(folio, 0);
			else
				state->ecr_ptrs[p_j++] =
					cl_kmap_local(all_pages[idx]);
			break;
		case EC_DPG_ERROR:
			LASSERTF(r_j < pcount,
				 "error data index %d >= pcount %d\n",
				 r_j, pcount);
			state->ecr_err_array[r_j] = k;
			if (folio)
				state->ecr_recov_ptrs[r_j] =
					cl_kmap_local(all_pages[idx]);
			r_j++;
			break;
		}
	}

	/* Skip recovery if no errors, too many errors, or no parity pages
	 * available.
	 */
	if (r_j == 0 || r_j > pcount || !par_folios)
		goto skip_recovery;
	if (no_raw) {
		rc = -EIO;
		goto skip_recovery;
	}

	/* Fill parity ptrs from batch */
	for (k = 0; k < r_j; k++) {
		int pidx = k * nfolios + j;

		state->ecr_ptrs[p_j + k] =
			kmap_local_folio(par_folios[pidx], 0);
	}

	if (r_j == err_nr) {
		/* Fast path: err_array[0..r_j-1] == the original err_array[]
		 * exactly (same size, same sort order, same elements by
		 * construction).
		 */
		use_ctx = recover_ctx;
	} else {
		/* Slow path: mixed cached+ERROR at j.  Build a per-page ctx
		 * for the r_j actual errors and the first r_j parity stripes.
		 * Reuse the RG-wide buffers already in state to avoid sleeping
		 * allocations while kmap_local mappings are live.
		 */
		rc = lov_ec_recover_init(&per_page_ctx, state, r_j, true);
		if (rc == 0)
			use_ctx = &per_page_ctx;
	}

	if (use_ctx)
		lov_ec_recover_page(use_ctx, state->ecr_ptrs,
				    state->ecr_recov_ptrs);

	/* kunmap parity in reverse order of mapping.  kmap_local_page()
	 * mappings are stack-based and must be released in strict LIFO
	 * order (Documentation/mm/highmem.rst).  The parity pages were
	 * mapped last, in increasing k, so unmap them in decreasing k.
	 */
	for (k = r_j - 1; k >= 0; k--) {
		kunmap_local(state->ecr_ptrs[p_j + k]);
		state->ecr_ptrs[p_j + k] = NULL;
	}

skip_recovery:
	/* kunmap data and recovery pages.  These were acquired
	 * interleaved in the forward k loop above (available data pages
	 * into ecr_ptrs[], error data pages into ecr_recov_ptrs[]), so
	 * re-walk that loop in reverse and unmap each page as it is
	 * encountered, honouring the kmap_local LIFO contract.  p_j and
	 * r_j are decremented to track the next slot exactly as the
	 * forward loop advanced them; the vmpage checks mirror the
	 * "if (vmpage)" guards that gated each kmap_local_page().
	 */
	for (k = (int)dcount - 1; k >= 0; k--) {
		struct folio *folio = NULL;
		int idx = k * nfolios + j;

		if (all_pages[idx])
			folio = all_pages[idx]->cp_folio;
		if (raw_folios && all_states[idx] == EC_DPG_UPTODATE)
			folio = raw_folios[idx];

		switch (all_states[idx]) {
		case EC_DPG_ZERO:
			p_j--;
			break;
		case EC_DPG_UPTODATE:
		case EC_DPG_READ:
			if (folio) {
				p_j--;
				kunmap_local(state->ecr_ptrs[p_j]);
				state->ecr_ptrs[p_j] = NULL;
			}
			break;
		case EC_DPG_ERROR:
			r_j--;
			if (folio) {
				kunmap_local(state->ecr_recov_ptrs[r_j]);
				state->ecr_recov_ptrs[r_j] = NULL;
			}
			break;
		}
	}

	if (!rc && need_deferred_decrypt)
		rc = lov_ec_decrypt_pos(all_pages, all_states, nfolios, j,
					dcount);

	/* Per-page recover_init failed (-ENOMEM or -EIO from singular
	 * matrix): ERROR pages at positions 0..j are already in ec_page_list
	 * and will be disowned by vvp_io_ec_rd_end.
	 */
	if (rc)
		io->u.ci_ec.ec_recovery_failed = true;

	return rc;
}

static int lov_io_ec_rd_start(const struct lu_env *env,
			      const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct cl_io *io = ios->cis_io;
	struct lov_object *lov = lio->lis_object;
	struct lov_device *dev = lov_object_dev(lov);
	struct lov_layout_composite *comp = &lov->u.composite;
	struct lov_layout_entry *lle_d = NULL;	/* data component entry */
	struct lov_layout_entry *lle_p = NULL;	/* parity component entry */
	struct lov_stripe_md_entry *lsme_d;
	struct lov_stripe_md_entry *lsme_p;
	int data_mir_idx;	/* data mirror index */
	int parity_mir_idx;	/* parity mirror index */
	int index;	/* data component index */
	int pindex;	/* parity component index */

	struct lov_ec_rd_state state = { 0 };
	struct ec_recover_ctx recover_ctx = { 0 };
	struct ec_split_comp sc = { 0 };
	struct ec_parity_geom geom = { { 0 } };
	unsigned int dcount;	/* erasure parameters: data stripe count */
	unsigned int pcount;	/* erasure parameters: parity stripe count */
	unsigned int raid_set = 0; /* raid set number we are reading from */
	loff_t rs_start;	/* start of the first raid set */
	unsigned long long poff = 0;	/* parity offset of a raid set */
	unsigned long ss;		/* stripe size */
	unsigned int pgs_per_stripe;	/* pages per stripe */
	unsigned long RGs;		/* recovery group size */
	unsigned long long size;	/* read size of this cycle */

	int err_nr = 0;				/* # of missing data chunks */

	struct lov_ec_stripe_rd *srds = NULL;
	unsigned int srds_count = 0;
	struct cl_page **all_pages = NULL;
	enum ec_data_pg_state *all_states = NULL;
	unsigned int array_count = 0;

	struct cl_page **par_clpages = NULL;
	struct folio **par_folios = NULL;
	unsigned int par_arr_cnt;

	struct cl_page **raw_clpages = NULL;
	struct folio **raw_folios = NULL;
	/* O_CIPHERTEXT wants the data as stored on the OST */
	bool need_deferred_decrypt = lov_ec_decrypt_needed(lov->lo_inode) &&
				     !io->u.ci_ec.ec_ciphertext;

	struct cl_page_list dlist;
	struct cl_page_list plist;
	struct cl_page *page;
	int i, j, k;
	int rc = 0;

	ENTRY;
	cl_page_list_init(&dlist);
	cl_page_list_init(&plist);

	/* VFS readahead can trigger EC recovery for pages beyond EOF.  These
	 * pages have no data to recover - the VFS will zero-fill them - so
	 * just return success.  Nothing past this raid set can have data
	 * either, so stop cl_io_loop() here instead of letting it walk every
	 * remaining raid set of the request (each cycle costs a getattr and
	 * a lock enqueue).
	 */
	if (lio->lis_pos >= io->u.ci_ec.ec_inode_size) {
		io->u.ci_ec.ec_inner.crw_pos += io->u.ci_ec.ec_inner.crw_bytes;
		io->u.ci_ec.ec_inner.crw_bytes = 0;
		io->ci_continue = 0;

		rc = lov_io_start(env, ios);
		RETURN(rc);
	}

	data_mir_idx = lio->lis_mirror_index;
	/* get data component */
	index = lov_io_layout_at_mirror(lio, lio->lis_pos, data_mir_idx);
	if (index < 0 || !lsm_entry_inited(lov->lo_lsm, index)) {
		CWARN("%s: "DFID": failed to find valid data component covering file offset %llu, mirror: %d: rc = %d\n",
		      lov2obd(dev->ld_lov)->obd_name,
		      PFID(lu_object_fid(lov2lu(lov))), lio->lis_pos,
		      data_mir_idx, index);
		RETURN(index < 0 ? index : -EINVAL);
	}
	parity_mir_idx = lov_parity_mirror_index_from_data(lio, data_mir_idx);
	if (parity_mir_idx < 0) {
		CWARN("%s: "DFID": failed to find valid parity mirror for data mirror %d: rc = %d\n",
		      lov2obd(dev->ld_lov)->obd_name,
		      PFID(lu_object_fid(lov2lu(lov))), data_mir_idx,
		      parity_mir_idx);
		RETURN(parity_mir_idx);
	}
	lle_d = &comp->lo_entries[index];

	/* [lis_pos, lis_endpos] could be a non-ec component, just data read
	 * with dcount <= stripe_count, else must be a ec component read
	 * lov_io_ec_rd_iter_init() has set each read cycle to include stripes
	 * from raid sets with the same EC parameters or with no EC.
	 */
	lsme_d = lle_d->lle_lsme;
	dcount = lsme_d->lsme_dstripe_count;
	if (dcount > 0) {
		ec_split_stripes(lsme_d->lsme_stripe_count, dcount, &sc);
		/* the raid set holding e_start may start before it */
		rs_start = ec_off_to_raidset_offset(&sc,
						    lsme_d->lsme_stripe_count,
						    lsme_d->lsme_stripe_size,
						    lio->lis_pos, NULL,
						    &dcount);
		pcount = lsme_d->lsme_cstripe_count;
	} else {
		/* with stripes with no EC, dcount == 0, set it to 4 */
		if (lsme_d->lsme_stripe_count >= 4)
			dcount = 4;
		else
			dcount = lsme_d->lsme_stripe_count;
		pcount = 0;
		/* the page positions below are counted from a stripe start */
		rs_start = div64_u64(lio->lis_pos, lsme_d->lsme_stripe_size) *
			   lsme_d->lsme_stripe_size;
	}
	size = min_t(__u64,
		     lsme_d->lsme_extent.e_end - lsme_d->lsme_extent.e_start,
		     lio->lis_endpos - lio->lis_pos);
	ss = lsme_d->lsme_stripe_size;
	LASSERTF(ss >= PAGE_SIZE,
		 "stripe size %lu is smaller than page size %lu\n",
		 ss, PAGE_SIZE);

	/* size data to be read for each cycle, it's recovery group size for
	 * EC, or just data size for non EC read cycle
	 */
	RGs = ss * dcount;
	pgs_per_stripe = (ss + PAGE_SIZE - 1) >> PAGE_SHIFT;

	rc = lov_ec_bufs_alloc(&state, dcount, pcount);
	if (rc)
		GOTO(out, rc);

	if (lsme_d->lsme_dstripe_count > 0) {
		/* get parity component */
		pindex = lov_io_layout_at_mirror(lio, lio->lis_pos,
						 parity_mir_idx);
		if (pindex < 0 || !lsm_entry_inited(lov->lo_lsm, pindex)) {
			CWARN("%s: "DFID": failed to find valid parity component covering file offset %llu, mirror: %d: rc = %d\n",
			      lov2obd(dev->ld_lov)->obd_name,
			      PFID(lu_object_fid(lov2lu(lov))), lio->lis_pos,
			      parity_mir_idx, pindex);
			GOTO(out_ptrs, rc = pindex < 0 ? pindex : -EINVAL);
		}
		lle_p = &comp->lo_entries[pindex];
		lsme_p = lle_p->lle_lsme;
		rc = lov_parity_geom_init(lsme_d, lsme_p, &geom);
		if (rc) {
			CWARN("%s: "DFID": parity component %d does not match data component %d: rc = %d\n",
			      lov2obd(dev->ld_lov)->obd_name,
			      PFID(lu_object_fid(lov2lu(lov))), pindex, index,
			      rc);
			GOTO(out_ptrs, rc);
		}
	}

	CDEBUG(D_INODE, DFID": ec read comp %d (dcount %d pcount %d) from %llu to %llu, RGs %lu pgs_per_stripe %d\n",
	       PFID(lu_object_fid(lov2lu(lov))), index, dcount, pcount,
	       lio->lis_pos, lio->lis_pos + size, RGs, pgs_per_stripe);

	/* read size is within the raid sets of the same EC parameters */
	for (i = 0; i < DIV_ROUND_UP(lio->lis_pos + size - rs_start, RGs);
	     i++) {
		loff_t soff; /* start offset of a recovery group */
		loff_t eoff; /* end offset of a recovery group */
		unsigned int pg_seq_start;
		unsigned int pg_seq_end;
		unsigned int nfolios = 0;
		int par_stripes_used = 0;
		loff_t outer_start = io->u.ci_ec.ec_outer.crw_pos;
		loff_t outer_end = io->u.ci_ec.ec_outer.crw_pos +
				  io->u.ci_ec.ec_outer.crw_bytes;

		/* soff is at the beginning of a recovery group/raid set */
		soff = rs_start + i * RGs;
		eoff = soff + RGs;

		if (eoff > lio->lis_pos + size)
			eoff = lio->lis_pos + size;

		/* in the row of e_start, @poff may be before e_start: that
		 * part of the parity object is never written and reads as
		 * zero, as the data before e_start does
		 */
		if (lsme_d->lsme_dstripe_count > 0)
			raid_set = ec_data_to_parity(&geom, soff, &poff);

		/* each recovery groups contains dcount stripes, each page
		 * in these dcount stripes are calculated to get each page
		 * in the parity stripes.
		 *
		 * If outer read spans more than one stripe in a recovery group,
		 * we need to read the whole stripe.
		 */
		if (outer_start < soff)
			outer_start = soff;
		if (outer_end > eoff)
			outer_end = eoff;
		/* Read the whole stripe when the outer read spans more than
		 * one stripe within this RG (the per-stripe page ranges then
		 * differ between stripes, so only the full range is safe);
		 * otherwise read just the page positions the outer read needs.
		 */
		if (outer_end <= outer_start) {
			pg_seq_start = 0;
			pg_seq_end = 0;
		} else if ((outer_start - soff) / ss !=
			   (outer_end - 1 - soff) / ss) {
			pg_seq_start = 0;
			pg_seq_end = pgs_per_stripe;
		} else {
			pg_seq_start = ((outer_start - soff) >> PAGE_SHIFT) %
				       pgs_per_stripe;
			pg_seq_end = DIV_ROUND_UP(outer_end - soff, PAGE_SIZE) %
				     pgs_per_stripe;
			if (pg_seq_end == 0)
				pg_seq_end = pgs_per_stripe;
		}
		CDEBUG(D_INFO, DFID" read for page series from %d to %d\n",
		       PFID(lu_object_fid(lov2lu(lov))),
		       pg_seq_start, pg_seq_end);

		/* Batched per-stripe reads for this RG */
		nfolios = pg_seq_end - pg_seq_start;

		array_count = nfolios * dcount;
		OBD_ALLOC_PTR_ARRAY_LARGE(all_pages, array_count);
		OBD_ALLOC_PTR_ARRAY_LARGE(all_states, array_count);
		OBD_ALLOC_PTR_ARRAY(srds, dcount);
		srds_count = dcount;
		if (!all_pages || !all_states || !srds)
			GOTO(out_err, rc = -ENOMEM);

		/* Read all pages of all stripes, submitted together and
		 * then waited for.  Arrays indexed as
		 * [stripe * nfolios + page_pos].
		 */
		for (k = 0; k < dcount; k++) {
			rc = lov_ec_read_stripe_pages(env, lio, index, k,
					lsme_d, soff, eoff,
					pg_seq_start, nfolios,
					need_deferred_decrypt,
					&all_pages[k * nfolios],
					&all_states[k * nfolios],
					&srds[k]);
			if (rc) {
				/* -EAGAIN/-ENODATA: the IO is restarted */
				if (rc != -EAGAIN && rc != -ENODATA)
					CWARN("%s: "DFID": fail to read stripe %d: rc = %d\n",
					      lov2obd(dev->ld_lov)->obd_name,
					      PFID(lu_object_fid(lov2lu(lov))),
					      k, rc);
				io->u.ci_ec.ec_recovery_failed = true;
				break;
			}
		}
		/* wait for every stripe submitted, even after an error */
		for (k = 0; k < dcount; k++)
			lov_ec_read_stripe_finish(env, lio, index, &srds[k],
						  nfolios,
						  &all_pages[k * nfolios],
						  &all_states[k * nfolios],
						  &dlist);
		if (rc)
			GOTO(rg_cleanup, rc);

		/* Populate err_array from batch read states.  A stripe with
		 * any ERROR page is unavailable.
		 */
		err_nr = 0;
		for (k = 0; k < dcount; k++) {
			int pg;
			bool has_error = false;

			for (pg = 0; pg < nfolios; pg++) {
				if (all_states[k * nfolios + pg] ==
				    EC_DPG_ERROR) {
					has_error = true;
					break;
				}
			}
			if (has_error)
				state.ecr_err_array[err_nr++] = k;

			if (err_nr >= LOV_EC_MAX_CODING_STRIPES ||
			    err_nr > pcount)
				break;
		}

		/* Recheck after batch reads: per-page errors may exceed pcount
		 * even when the pre-check was OK (a second OST can die mid-IO,
		 * or all_states reveals more error stripes than lso_status
		 * predicted).
		 * Bail out cleanly so vvp_io_ec_rd_end skips the cache read,
		 * and restart as a read that waits for the stripes' OSTs, as
		 * for a file without parity, instead of returning zeros.
		 */
		if (err_nr >= LOV_EC_MAX_CODING_STRIPES || err_nr > pcount) {
			CWARN("%s: "DFID": too many unrecoverable stripes in raid set %u at %lld: err_nr %d > pcount %d: rc = %d\n",
			      lov2obd(dev->ld_lov)->obd_name,
			      PFID(lu_object_fid(lov2lu(lov))),
			      raid_set, soff, err_nr, pcount, -EIO);
			io->u.ci_ec.ec_recovery_failed = true;
			io->u.ci_ec.ec_wait_start = soff;
			io->u.ci_ec.ec_wait_end = eoff;
			io->ci_ec_wait = 1;
			GOTO(rg_cleanup, rc = -EAGAIN);
		}

		/* The cached pages of an encrypted file hold decrypted data,
		 * so read the stripes with a cached page at a position being
		 * rebuilt again as stored on the OST, like the parity.  The
		 * read fails if such a stripe cannot be read again.
		 */
		if (err_nr > 0 && need_deferred_decrypt) {
			OBD_ALLOC_PTR_ARRAY_LARGE(raw_folios, array_count);
			OBD_ALLOC_PTR_ARRAY_LARGE(raw_clpages, array_count);
			if (!raw_folios || !raw_clpages) {
				io->u.ci_ec.ec_recovery_failed = true;
				GOTO(rg_cleanup, rc = -ENOMEM);
			}
			rc = lov_ec_read_raw_cached(env, lio, index, lsme_d,
						    soff, pg_seq_start, nfolios,
						    dcount, all_states,
						    raw_folios, raw_clpages,
						    &plist);
			if (rc) {
				io->u.ci_ec.ec_recovery_failed = true;
				GOTO(rg_cleanup, rc);
			}
		}

		/* Batch parity reads if needed. par_folios/par_clpages
		 * indexed as [parity_stripe * nfolios + page_pos].
		 */
		par_arr_cnt = nfolios * err_nr;
		if (err_nr > 0 && err_nr <= pcount) {
			int pi, ps;
			DECLARE_BITMAP(par_tried, U8_MAX + 1);
			int pass, base;

			OBD_ALLOC_PTR_ARRAY_LARGE(par_folios, par_arr_cnt);
			OBD_ALLOC_PTR_ARRAY_LARGE(par_clpages, par_arr_cnt);
			if (!par_folios || !par_clpages) {
				io->u.ci_ec.ec_recovery_failed = true;
				GOTO(rg_cleanup, rc = -ENOMEM);
			}

			/* Read parity stripes until we have enough (err_nr),
			 * those on available OSTs first, then any others.
			 * Skip dead stripes.
			 */
			base = lov_stripe_number(lov->lo_lsm, pindex, poff);
			bitmap_zero(par_tried, U8_MAX + 1);
			for (pass = 0; pass < 2; pass++) {
				for (pi = 0; pi < pcount &&
				     par_stripes_used < err_nr; pi++) {
					struct lovsub_object *los;

					los = lov_r0(lov, pindex)->lo_sub[
						(base + pi) %
						lov_r0(lov, pindex)->lo_nr];
					if (!los || test_bit(pi, par_tried))
						continue;
					/* a slow mark can change while pass 0
					 * reads, so pass 1 takes the stripes
					 * pass 0 did not try rather than
					 * asking again
					 */
					if (pass == 0 &&
					    lov_sub_unavailable(los))
						continue;
					__set_bit(pi, par_tried);
					ps = par_stripes_used;
					rc = lov_ec_read_raw_stripe(env, lio,
						pindex, pi, lsme_p, poff,
						pg_seq_start, nfolios,
						&par_folios[ps * nfolios],
						&par_clpages[ps * nfolios],
						&plist);
					if (rc) {
						rc = 0; /* skip, try next */
						continue;
					}
					state.ecr_parity_used[
						par_stripes_used++] = pi;
				}
			}

			if (par_stripes_used < err_nr) {
				CWARN("%s: "DFID": not enough parity stripes (%d < %d): rc = %d\n",
				      lov2obd(dev->ld_lov)->obd_name,
				      PFID(lu_object_fid(lov2lu(lov))),
				      par_stripes_used, err_nr, -EIO);
				/* plist cleanup handled by rg_cleanup: path */
				io->u.ci_ec.ec_recovery_failed = true;
				io->u.ci_ec.ec_wait_start = soff;
				io->u.ci_ec.ec_wait_end = eoff;
				io->ci_ec_wait = 1;
				GOTO(rg_cleanup, rc = -EAGAIN);
			}

			/* Init recovery tables; allocates working buffers
			 * into state for reuse by per-page contexts.
			 */
			rc = lov_ec_recover_init(&recover_ctx, &state, err_nr,
						 false);
			if (rc) {
				io->u.ci_ec.ec_recovery_failed = true;
				/* plist cleanup handled by rg_cleanup: path */
				GOTO(rg_cleanup, rc);
			}
			/* err_array has been used to build recover_ctx, it is
			 * fine to reuse it in the per-page error array below.
			 */
		}

		/* Per-page reconstruction loop.
		 *
		 * The shared recover_ctx was built for err_nr unavailable
		 * stripes using err_array[].  At page position j, the number
		 * of actual EC_DPG_ERROR stripes (r_j) can be less than
		 * err_nr when some positions on an "error stripe" were
		 * already Uptodate in cache before recovery started.  Using
		 * the shared ctx with r_j < err_nr would write past the end
		 * of recov_ptrs[] and crash in ec_encode_data_base.
		 *
		 * Build a per-page subset in err_array[0..r_j-1] (same sort
		 * order as the original err_array[]) and use the shared ctx
		 * only when r_j == err_nr (full-stripe failure, common case).
		 * Otherwise build a per-page ctx with the err_array[] subset
		 * and the first r_j entries of parity_used[] -- any r_j
		 * distinct parity stripes we already read are enough to
		 * recover r_j data positions.  Reusing err_array[] is safe
		 * because recover_ctx already baked the original contents
		 * into erc_tbls.
		 */
		for (j = 0; j < nfolios; j++) {
			rc = lov_ec_recover_page_pos(env, io, &state,
						     &recover_ctx, all_pages,
						     all_states, par_folios,
						     raw_folios,
						     need_deferred_decrypt,
						     nfolios, j, err_nr,
						     dcount, pcount);
			if (rc)
				GOTO(rg_cleanup, rc);
		} /* for each page position */

		/* Mark the recovered pages of this raid set Uptodate after the
		 * entire reconstruction loop completes.  Doing this inside the
		 * per-page loop would mark pages for later positions Uptodate
		 * before they are actually reconstructed.  The transient pages
		 * of an O_DIRECT read need it too, as a splice to a pipe takes
		 * them by reference and drops a page that is not Uptodate.
		 */
		for (k = 0; !io->u.ci_ec.ec_recovery_failed && k < array_count;
		     k++)
			if (all_pages[k] && all_states[k] == EC_DPG_ERROR)
				folio_mark_uptodate(all_pages[k]->cp_folio);

rg_cleanup:
		/* release parity pages */
		if (par_folios) {
			for (k = 0; k < par_arr_cnt; k++) {
				if (par_folios[k]) {
					folio_unlock(par_folios[k]);
					folio_put(par_folios[k]);
				}
			}
		}
		if (raw_folios) {
			for (k = 0; k < array_count; k++) {
				if (raw_folios[k]) {
					folio_unlock(raw_folios[k]);
					folio_put(raw_folios[k]);
				}
			}
		}
		/* the ownership of cl_page in par_clpages[] and raw_clpages[]
		 * has been transferred to plist
		 */
		cl_page_list_fini(env, &plist);
		OBD_FREE_PTR_ARRAY_LARGE(par_clpages, par_arr_cnt);
		par_clpages = NULL;
		OBD_FREE_PTR_ARRAY_LARGE(par_folios, par_arr_cnt);
		par_folios = NULL;
		OBD_FREE_PTR_ARRAY_LARGE(raw_clpages, array_count);
		raw_clpages = NULL;
		OBD_FREE_PTR_ARRAY_LARGE(raw_folios, array_count);
		raw_folios = NULL;

		/* Release data pages.  A page of an encrypted file that was
		 * not decrypted holds the ciphertext, which a later read would
		 * return as data if it was a readahead page, so delete it.
		 */
		if (need_deferred_decrypt)
			cl_page_list_for_each(page, &dlist)
				if (!folio_test_uptodate(page->cp_folio))
					cl_page_delete(env, page);
		cl_page_list_disown(env, &dlist);
		cl_page_list_fini(env, &dlist);

		/* an O_DIRECT read keeps only the pages that it copies */
		for (k = 0; io->u.ci_ec.ec_dio && k < array_count; k++) {
			loff_t pg_start;

			if (!all_pages[k])
				continue;
			pg_start = (loff_t)all_pages[k]->cp_page_index <<
				   PAGE_SHIFT;
			if (pg_start + PAGE_SIZE > outer_start &&
			    pg_start < outer_end)
				continue;
			cl_page_list_del(env, &io->u.ci_ec.ec_page_list,
					 all_pages[k], false);
			lov_ec_dio_page_put(env, all_pages[k]);
		}

		/* Release pages not in dlist(READ) nor in ec_page_list(ERROR):
		 * - UPTODATE pages: never added to any list
		 */
		for (k = 0; k < array_count; k++) {
			if (all_pages[k]) {
				if (all_states[k] == EC_DPG_UPTODATE) {
					cl_page_disown(env, io, all_pages[k]);
					cl_page_put(env, all_pages[k]);
				}
				all_pages[k] = NULL;
			}
		}

		if (rc)
			GOTO(out_err, rc);

		OBD_FREE_PTR_ARRAY_LARGE(all_states, array_count);
		all_states = NULL;
		OBD_FREE_PTR_ARRAY_LARGE(all_pages, array_count);
		all_pages = NULL;
		OBD_FREE_PTR_ARRAY(srds, srds_count);
		srds = NULL;
		/* batch scope */
	} /* for each recovery group */

out_err:
	OBD_FREE_PTR_ARRAY_LARGE(all_states, array_count);
	OBD_FREE_PTR_ARRAY_LARGE(all_pages, array_count);
	OBD_FREE_PTR_ARRAY(srds, srds_count);
	/* If bail out in the middle of recovery, we need to cleanup everything,
	 * including kunmap data and parity pages, release them.
	 *
	 * In practice these loops are defensive no-ops:
	 * lov_ec_recover_page_pos() is self-contained and kunmaps/NULLs every
	 * slot it maps before returning (both the parity loop and the
	 * skip_recovery data loop run unconditionally before its return),
	 * so by the time any path reaches out_err, ecr_ptrs[]/ecr_recov_ptrs[]
	 * are all NULL. The reverse iteration and per-slot NULL guards keep
	 * this safe should a future change bail with live mappings; a fully
	 * correct LIFO unwind in that case would need to re-walk
	 * all_pages[]/all_states[] exactly as lov_ec_recover_page_pos() does,
	 * since data and error-data mappings are interleaved in a single
	 * kmap_local stack.
	 */
	if (state.ecr_recov_ptrs)
		for (k = (int)pcount - 1; k >= 0; k--)
			if (state.ecr_recov_ptrs[k])
				kunmap_local(state.ecr_recov_ptrs[k]);
	if (state.ecr_ptrs)
		for (k = (int)dcount - 1; k >= 0; k--)
			if (state.ecr_ptrs[k] &&
			    state.ecr_ptrs[k] != state.ecr_zerobuf)
				kunmap_local(state.ecr_ptrs[k]);
	cl_page_list_disown(env, &dlist);
	cl_page_list_fini(env, &dlist);

out_ptrs:
	lov_ec_bufs_free(&state);
out:
	if (rc != 0)
		CDEBUG(D_INODE,
		       DFID": ec read comp %d failed: rc = %d\n",
		       PFID(lu_object_fid(lov2lu(lov))), index, rc);

	/* inner io advance */
	if (rc == 0) {
		io->u.ci_ec.ec_inner.crw_pos += size;
		io->u.ci_ec.ec_inner.crw_bytes -= size;

		rc = lov_io_start(env, ios);
	}

	RETURN(rc);
}

/*
 * The data of a stripe can be read from parity or another mirror while its
 * OST is unavailable, so do not wait for the OST of such a stripe (LU-20961),
 * see lov_io_data_version_end().
 */
static int lov_io_data_version_iter_init(const struct lu_env *env,
					 const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct lov_object *lov = lio->lis_object;
	struct lov_io_sub *sub;
	int rc;

	ENTRY;
	rc = lov_io_iter_init(env, ios);
	if (rc)
		RETURN(rc);

	list_for_each_entry(sub, &lio->lis_active, sub_linkage) {
		int index = lov_comp_entry(sub->sub_subio_index);

		if (lov_comp_is_redundant(lov, index))
			sub->sub_io.ci_ndelay = 1;
	}

	RETURN(0);
}

static void
lov_io_data_version_end(const struct lu_env *env, const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct lov_object *lov = lio->lis_object;
	struct cl_io *parent = lio->lis_cl.cis_io;
	struct cl_data_version_io *pdv = &parent->u.ci_data_version;
	struct lov_io_sub *sub;
	bool degraded = false;

	ENTRY;
	list_for_each_entry(sub, &lio->lis_active, sub_linkage) {
		struct cl_data_version_io *sdv = &sub->sub_io.u.ci_data_version;

		lov_io_end_wrapper(sub->sub_env, &sub->sub_io);

		/* The OST of a redundant stripe could not be reached.  Leave
		 * the stripe out if the caller allows it, and clear the error,
		 * or lov_io_call() would pass it up later.  Otherwise, e.g. for
		 * HSM, which stores the version and releases the objects, fail
		 * with -EAGAIN.
		 */
		if (sub->sub_io.ci_ndelay && sub->sub_io.ci_result == -EAGAIN &&
		    pdv->dv_flags & LL_DV_DEGRADED_OK) {
			CDEBUG(D_INODE,
			       DFID": data version without stripe %#x\n",
			       PFID(lu_object_fid(lov2lu(lov))),
			       sub->sub_subio_index);
			sub->sub_io.ci_result = 0;
			degraded = true;
			continue;
		}

		pdv->dv_data_version += sdv->dv_data_version;
		if (pdv->dv_layout_version > sdv->dv_layout_version)
			pdv->dv_layout_version = sdv->dv_layout_version;

		if (parent->ci_result == 0)
			parent->ci_result = sub->sub_io.ci_result;
	}

	/*
	 * A version without a stripe must not stay the same if that stripe
	 * changed.  No object of an RDONLY file changes without a write
	 * intent, which changes the layout generation, as does the resync
	 * that makes the file RDONLY again, so add the generation.  Set the
	 * top bit, which a sum of object versions (transaction numbers)
	 * never reaches, so the version never matches one taken with every
	 * stripe, and check that the layout did not change during the IO.
	 */
	if (degraded && parent->ci_result == 0) {
		pdv->dv_data_version += lov->lo_lsm->lsm_layout_gen;
		pdv->dv_data_version |= LL_DATA_VERSION_DEGRADED;
		parent->ci_verify_layout = 1;
	}

	EXIT;
}

/**
 * lov_io_ec_wait_ost() - wait for the OST that EC recovery needs
 * @lio:	LOV I/O structure of a CIT_EC_RD IO about to restart
 *
 * The OST of a stripe that recovery needs was reconnecting.  Wait for it to
 * reconnect, or to be deactivated or evicted, now that no page or DLM locks
 * are held, or for the layout to change, which the waiting IO would block.
 * Not every state change wakes imp_recovery_waitq, so check again each
 * second.  If the wait is killed, do not restart the IO.
 *
 * Context: may sleep (killable)
 */
static void lov_io_ec_wait_ost(struct lov_io *lio)
{
	struct obd_import *imp = lio->lis_ec_wait_imp;
	struct lov_object *lov = lio->lis_object;
	struct cl_io *io = lio->lis_cl.cis_io;

	lio->lis_ec_wait_imp = NULL;
	while (lov_ec_imp_reconnecting(imp) &&
	       !test_bit(LO_LAYOUT_INVALID, &lov->lo_obj_flags)) {
		if (wait_event_killable_timeout(imp->imp_recovery_waitq,
						!lov_ec_imp_reconnecting(imp),
						cfs_time_seconds(1)) < 0) {
			io->ci_need_restart = 0;
			break;
		}
	}
	class_import_put(imp);
}

static void lov_io_iter_fini(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	int rc;

	ENTRY;

	OBD_FREE_PTR_ARRAY(lio->lis_trunc_stripe_index,
			   lio->lis_object->u.composite.lo_entry_count);
	lio->lis_trunc_stripe_index = NULL;

	rc = lov_io_call(env, lio, lov_io_iter_fini_wrapper);
	LASSERT(rc == 0);
	while (!list_empty(&lio->lis_active))
		list_del_init(lio->lis_active.next);
	if (lio->lis_ec_wait_imp)
		lov_io_ec_wait_ost(lio);
	EXIT;
}

static void lov_io_unlock(const struct lu_env *env,
			  const struct cl_io_slice *ios)
{
	int rc;

	ENTRY;
	rc = lov_io_call(env, cl2lov_io(env, ios), lov_io_unlock_wrapper);
	LASSERT(rc == 0);
	EXIT;
}

static int lov_io_read_ahead_prep(const struct lu_env *env,
				  const struct cl_io_slice *ios,
				  pgoff_t start, struct cl_read_ahead *ra)
{
	struct lov_io		*lio = cl2lov_io(env, ios);
	struct lov_object	*loo = lio->lis_object;
	struct lov_layout_raid0 *r0;
	struct lov_io_sub	*sub;
	loff_t			 offset;
	loff_t			 suboff;
	pgoff_t			 ra_end;
	unsigned int		 pps; /* pages per stripe */
	int			 stripe;
	int			 index;
	int			 rc;

	ENTRY;

	offset = start << PAGE_SHIFT;
	index = lov_io_layout_at(lio, offset);
	if (index < 0 || !lsm_entry_inited(loo->lo_lsm, index) ||
	    lsm_entry_is_foreign(loo->lo_lsm, index))
		RETURN(-ENODATA);

	/* avoid readahead to expand to stale components */
	if (!lov_entry(loo, index)->lle_valid)
		RETURN(-EIO);

	stripe = lov_io_stripe_number(ios->cis_io, loo->lo_lsm, index, offset);

	r0 = lov_r0(loo, index);
	if (stripe < 0 || stripe >= r0->lo_nr ||
	    unlikely(!r0->lo_sub[stripe]))
		RETURN(-EIO);

	sub = lov_sub_get(env, lio, lov_comp_index(index, stripe));
	if (IS_ERR(sub))
		RETURN(PTR_ERR(sub));

	lov_stripe_offset(loo->lo_lsm, index, offset, stripe, &suboff);
	rc = cl_io_read_ahead_prep(sub->sub_env, &sub->sub_io,
				   suboff >> PAGE_SHIFT, ra);

	CDEBUG(D_READA, DFID " cra_end = %lu, stripes = %d, rc = %d\n",
	       PFID(lu_object_fid(lov2lu(loo))), ra->cra_end_idx,
		    r0->lo_nr, rc);
	if (rc != 0)
		RETURN(rc);

	/**
	 * Adjust the stripe index by layout of comp. ra->cra_end is the
	 * maximum page index covered by an underlying DLM lock.
	 * This function converts cra_end from stripe level to file level, and
	 * make sure it's not beyond stripe and component boundary.
	 */

	/* cra_end is stripe level, convert it into file level */
	ra_end = ra->cra_end_idx;
	if (ra_end != CL_PAGE_EOF)
		ra->cra_end_idx = lov_stripe_pgoff(loo->lo_lsm, index,
						   ra_end, stripe);

	/* boundary of current component */
	ra_end = lov_io_extent(lio, index)->e_end >> PAGE_SHIFT;
	if (ra_end != CL_PAGE_EOF && ra->cra_end_idx >= ra_end)
		ra->cra_end_idx = ra_end - 1;

	if (r0->lo_nr == 1) /* single stripe file */
		RETURN(0);

	pps = lov_lse(loo, index)->lsme_stripe_size >> PAGE_SHIFT;

	CDEBUG(D_READA, DFID " max_index = %lu, pps = %u, index = %d, stripe_size = %u, stripe no = %u, start index = %lu\n",
	       PFID(lu_object_fid(lov2lu(loo))), ra->cra_end_idx, pps, index,
	       lov_lse(loo, index)->lsme_stripe_size, stripe, start);

	/* never exceed the end of the stripe */
	ra->cra_end_idx = min_t(pgoff_t, ra->cra_end_idx,
				start + pps - start % pps - 1);
	RETURN(0);
}

static int lov_io_lru_reserve(const struct lu_env *env,
			      const struct cl_io_slice *ios, loff_t pos,
			      size_t bytes)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct lov_stripe_md *lsm = lio->lis_object->lo_lsm;
	u8 order = ios->cis_io->ci_folio_order;
	struct lov_io_sub *sub;
	struct lu_extent folios;
	struct lu_extent ext;
	int index;
	int rc = 0;

	ENTRY;

	ext.e_start = pos;
	ext.e_end = pos + bytes;
	folios = ext;
	/* reserve whole folios, so the IO never waits holding queued ones */
	if (order && (pos & ~PAGE_MASK) + bytes > PAGE_SIZE) {
		folios.e_start = round_down(pos, PAGE_SIZE << order);
		folios.e_end = round_up(pos + bytes, PAGE_SIZE << order);
	}
	lov_foreach_io_layout(index, lio, &ext) {
		struct lov_layout_entry *le = lov_entry(lio->lis_object, index);
		struct lov_layout_raid0 *r0 = &le->lle_raid0;
		struct lov_stripe_md_entry *lsme;
		u64 start;
		u64 end;
		int stripe;

		if (!lsm_entry_inited(lsm, index))
			continue;

		if (!le->lle_valid && !ios->cis_io->ci_designated_mirror) {
			CERROR(DFID": I/O to invalid component: %d, mirror: %d\n",
			       PFID(lu_object_fid(lov2lu(lio->lis_object))),
			       index, lio->lis_mirror_index);
			RETURN(-EIO);
		}

		lsme = lsm->lsm_entries[index];
		if (!lov_io_designated_stripe_valid(ios->cis_io, lsme))
			RETURN(-EINVAL);

		lov_foreach_io_stripe(ios->cis_io, lsme, stripe, r0->lo_nr) {
			if (!lov_stripe_intersects(lsm, index, stripe,
						   &ext, NULL, NULL))
				continue;

			lov_stripe_intersects(lsm, index, stripe, &folios,
					      &start, &end);
			if (unlikely(!r0->lo_sub[stripe]))
				RETURN(-EIO);

			sub = lov_sub_get(env, lio,
					  lov_comp_index(index, stripe));
			if (IS_ERR(sub))
				return PTR_ERR(sub);

			rc = cl_io_lru_reserve(sub->sub_env, &sub->sub_io, start,
					       end - start + 1);
			if (rc != 0)
				RETURN(rc);
		}
	}

	RETURN(0);
}

static int lov_dio_submit(const struct lu_env *env,
			  struct cl_io *io,
			  const struct cl_io_slice *ios,
			  enum cl_req_type crt, struct cl_dio_pages *cdp)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct lov_io_sub *sub;
	int rc = 0;
	int index;

	ENTRY;

	if (lov_pages_is_empty(cdp)) {
		cl_dio_pages_complete(env, cdp, cdp->cdp_page_count, 0);
		RETURN(0);
	}

	index = cdp->cdp_lov_index;

	sub = lov_sub_get(env, lio, index);
	if (!IS_ERR(sub)) {
		rc = cl_dio_submit_rw(sub->sub_env, &sub->sub_io,
				      crt, cdp);
	} else {
		rc = PTR_ERR(sub);
	}

	RETURN(rc);
}

/**
 * lov_io_submit() - lov implementation of cl_operations::cio_submit() method.
 * @env: lustre execution environment
 * @io: highlevel I/O request
 * @ios: LOV specific IO
 * @crt: Requested transfer type
 * @queue: Page queue
 *
 * lov implementation of cl_operations::cio_submit() method. It takes a list
 * of pages in @queue, splits it into per-stripe sub-lists, invokes
 * cl_io_submit() on underlying devices to submit sub-lists, and then splices
 * everything back.
 *
 * Major complication of this function is a need to handle memory cleansing:
 * cl_io_submit() is called to write out pages as a part of VM memory
 * reclamation, and hence it may not fail due to memory shortages (system
 * dead-locks otherwise). To deal with this, some resources (sub-lists,
 * sub-environment, etc.) are allocated per-device on "startup" (i.e., in a
 * not-memory cleansing context), and in case of memory shortage, these
 * pre-allocated resources are used by lov_io_submit() under
 * lov_device::ld_mutex mutex.
 *
 * Return:
 * * %0 on success
 * * %negative on failure
 */
static int lov_io_submit(const struct lu_env *env,
			 struct cl_io *io,
			 const struct cl_io_slice *ios,
			 enum cl_req_type crt, struct cl_2queue *queue)
{
	struct cl_page_list	*qin = &queue->c2_qin;
	struct lov_io		*lio = cl2lov_io(env, ios);
	struct lov_io_sub	*sub;
	struct cl_page_list	*plist = &lov_env_info(env)->lti_plist;
	struct cl_page		*page;
	struct cl_page		*tmp;
	int index;
	int rc = 0;

	ENTRY;

	cl_page_list_init(plist);
	while (qin->pl_entries > 0) {
		struct cl_2queue  *cl2q = &lov_env_info(env)->lti_cl2q;

		page = cl_page_list_first(qin);
		if (lov_page_is_empty(page)) {
			cl_page_list_move(&queue->c2_qout, qin, page);

			/*
			 * it could only be mirror read to get here therefore
			 * the pages will be transient. We don't care about
			 * the return code of cl_page_prep() at all.
			 */
			LASSERT(page->cp_type == CPT_TRANSIENT);
			cl_page_complete(env, page, crt, 0);
			continue;
		}

		cl_2queue_init(cl2q);
		cl_page_list_move(&cl2q->c2_qin, qin, page);

		index = page->cp_lov_index;
		cl_page_list_for_each_safe(page, tmp, qin) {
			/* this page is not on this stripe */
			if (index != page->cp_lov_index)
				continue;

			cl_page_list_move(&cl2q->c2_qin, qin, page);
		}

		sub = lov_sub_get(env, lio, index);
		if (!IS_ERR(sub)) {
			rc = cl_io_submit_rw(sub->sub_env, &sub->sub_io,
					     crt, cl2q);
		} else {
			rc = PTR_ERR(sub);
		}

		cl_page_list_splice(&cl2q->c2_qin, plist);
		cl_page_list_splice(&cl2q->c2_qout, &queue->c2_qout);
		cl_2queue_fini(env, cl2q);

		if (rc != 0)
			break;
	}

	cl_page_list_splice(plist, qin);
	cl_page_list_fini(env, plist);

	RETURN(rc);
}

static int lov_io_commit_async(const struct lu_env *env,
			       const struct cl_io_slice *ios,
			       struct cl_page_list *queue, int from, int to,
			       cl_commit_cbt cb, enum cl_io_priority prio)
{
	struct cl_page_list *plist = &lov_env_info(env)->lti_plist;
	struct lov_io *lio = cl2lov_io(env, ios);
	bool hp = cl_io_high_prio(prio);
	struct lov_io_sub *sub;
	struct cl_page *page;
	int rc = 0;

	ENTRY;

	if (lio->lis_nr_subios == 1) {
		int idx = lio->lis_single_subio_index;

		LASSERT(!lov_page_is_empty(cl_page_list_first(queue)));

		sub = lov_sub_get(env, lio, idx);
		LASSERT(!IS_ERR(sub));
		LASSERT(sub == &lio->lis_single_subio);
		rc = cl_io_commit_async(sub->sub_env, &sub->sub_io, queue,
					from, to, cb, prio);
		RETURN(rc);
	}

	cl_page_list_init(plist);
	while (queue->pl_entries > 0) {
		int stripe_to = to;
		int index;

		LASSERT(plist->pl_entries == 0);
		page = cl_page_list_first(queue);
		LASSERT(!lov_page_is_empty(page));

		cl_page_list_move(plist, queue, page);

		index = page->cp_lov_index;
		while (queue->pl_entries > 0) {
			page = cl_page_list_first(queue);
			if (index != page->cp_lov_index)
				break;

			cl_page_list_move(plist, queue, page);
		}

		if (queue->pl_entries > 0) /* still has more pages */
			stripe_to = cl_page_size(cl_page_list_last(plist));

		sub = lov_sub_get(env, lio, index);
		if (!IS_ERR(sub)) {
			rc = cl_io_commit_async(sub->sub_env, &sub->sub_io,
						plist, from, stripe_to, cb,
						prio);
		} else {
			rc = PTR_ERR(sub);
			break;
		}

		if (plist->pl_entries > 0) /* short write */
			break;

		from = 0;

		if (!hp && lov_comp_entry(index) !=
		    lov_comp_entry(page->cp_lov_index))
			cl_io_extent_release(sub->sub_env, &sub->sub_io, prio);
	}

	if (rc == 0 && hp) {
		list_for_each_entry(sub, &lio->lis_subios, sub_list)
			cl_io_extent_release(sub->sub_env, &sub->sub_io, prio);
	}

	/* for error case, add the page back into the qin list */
	LASSERT(ergo(rc == 0, plist->pl_entries == 0));
	while (plist->pl_entries > 0) {
		/* error occurred, add the uncommitted pages back into queue */
		page = cl_page_list_last(plist);
		cl_page_list_move_head(queue, plist, page);
	}

	RETURN(rc);
}

static int lov_io_fault_start(const struct lu_env *env,
			      const struct cl_io_slice *ios)
{
	struct cl_fault_io *fio;
	struct lov_io      *lio;
	struct lov_io_sub  *sub;
	loff_t offset;
	int entry;
	int stripe;

	ENTRY;

	fio = &ios->cis_io->u.ci_fault;
	lio = cl2lov_io(env, ios);

	/**
	 * LU-14502: ft_page could be an existing cl_page associated with
	 * the vmpage covering the fault index, and the page may still
	 * refer to another mirror of an old IO.
	 */
	if (lov_is_flr(lio->lis_object)) {
		offset = fio->ft_index << PAGE_SHIFT;
		entry = lov_io_layout_at(lio, offset);
		if (entry < 0) {
			CERROR(DFID": page fault index %lu invalid component: %d, mirror: %d\n",
			       PFID(lu_object_fid(&ios->cis_obj->co_lu)),
			       fio->ft_index, entry,
			       lio->lis_mirror_index);
			RETURN(-EIO);
		}
		stripe = lov_stripe_number(lio->lis_object->lo_lsm,
					   entry, offset);

		if (fio->ft_page->cp_lov_index !=
		    lov_comp_index(entry, stripe)) {
			CDEBUG(D_INFO, DFID": page fault at index %lu, at mirror %u comp entry %u stripe %u, "
			       "been used with comp entry %u stripe %u\n",
			       PFID(lu_object_fid(&ios->cis_obj->co_lu)),
			       fio->ft_index, lio->lis_mirror_index,
			       entry, stripe,
			       lov_comp_entry(fio->ft_page->cp_lov_index),
			       lov_comp_stripe(fio->ft_page->cp_lov_index));

			fio->ft_page->cp_lov_index =
					lov_comp_index(entry, stripe);
		}
	}

	sub = lov_sub_get(env, lio, fio->ft_page->cp_lov_index);
	sub->sub_io.u.ci_fault.ft_bytes = fio->ft_bytes;

	RETURN(lov_io_start(env, ios));
}

static int lov_io_setattr_start(const struct lu_env *env,
				const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct cl_io *parent = ios->cis_io;
	struct lov_io_sub *sub;
	struct lov_stripe_md *lsm = lio->lis_object->lo_lsm;

	ENTRY;

	if (cl_io_is_fallocate(parent)) {
		list_for_each_entry(sub, &lio->lis_active, sub_linkage) {
			loff_t size = parent->u.ci_setattr.sa_attr.lvb_size;
			int index = lov_comp_entry(sub->sub_subio_index);
			int stripe = lov_comp_stripe(sub->sub_subio_index);

			size = lov_size_to_stripe(lsm, index, size, stripe);
			sub->sub_io.u.ci_setattr.sa_attr.lvb_size = size;
			sub->sub_io.u.ci_setattr.sa_avalid =
						parent->u.ci_setattr.sa_avalid;
		}
	}

	RETURN(lov_io_start(env, ios));
}

static void lov_io_fsync_end(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct lov_io_sub *sub;
	unsigned int *written = &ios->cis_io->u.ci_fsync.fi_nr_written;

	ENTRY;

	*written = 0;
	list_for_each_entry(sub, &lio->lis_active, sub_linkage) {
		struct cl_io *subio = &sub->sub_io;

		lov_io_end_wrapper(sub->sub_env, subio);

		if (subio->ci_result == 0)
			*written += subio->u.ci_fsync.fi_nr_written;
	}
	RETURN_EXIT;
}

/* lseek results of the stripes in one slot */
struct lov_lseek_slot {
	/* component; -1 if no slot is open */
	int		lsl_entry;
	/* slot in that component: one RAID0 stripe, or one parity raidset */
	unsigned int	lsl_slot;
	/* smallest file offset (not stripe object offset) in the slot;
	 * SEEK_DATA result
	 */
	loff_t		lsl_min_lov_off;
	/* largest file offset in the slot; SEEK_HOLE result, exact only
	 * when equal to lsl_min_lov_off
	 */
	loff_t		lsl_max_lov_off;
};

/**
 * lov_io_lseek_slot_end() - Fold one slot's lseek results into @offset
 * @lsm: stripe metadata
 * @sl: slot results, ignored when lsl_entry < 0
 * @seek_hole: true for SEEK_HOLE
 * @offset: closest file offset so far
 * @unconfirmed: adopted SEEK_HOLE may still have parity data
 * @hole_off: component end kept when the hole lies past it
 *
 * Stripes of one slot (one RAID0 stripe, or one parity raidset) share file
 * offsets. SEEK_DATA is the minimum. SEEK_HOLE is the maximum: exact when
 * every stripe agrees, otherwise a lower bound that ll_lseek() confirms
 * with SEEK_DATA.
 *
 * Example, p = 2 (parity objects P0, P1), SEEK_HOLE from 0, A < B < C:
 *
 * - P0 and P1 both have data [0, A), then a hole: both report A,
 *   min == max, A is the hole.
 * - P0 has data [0, A) and [B, C), P1 has data [0, B): P0 reports A,
 *   P1 reports B. P1 has data in [A, B), so the hole is at or past B,
 *   but P0 has data at B: B is unconfirmed. SEEK_DATA from B returns B,
 *   so SEEK_HOLE runs again from B: P0 reports C, P1 reports B. SEEK_DATA
 *   from C finds no data at C, so C is the hole.
 */
static void lov_io_lseek_slot_end(struct lov_stripe_md *lsm,
				  struct lov_lseek_slot *sl, bool seek_hole,
				  loff_t *offset, bool *unconfirmed,
				  __u64 *hole_off)
{
	__u64 comp_end;
	loff_t off;

	if (sl->lsl_entry < 0)
		return;

	comp_end = lsm->lsm_entries[sl->lsl_entry]->lsme_extent.e_end;
	off = seek_hole ? sl->lsl_max_lov_off : sl->lsl_min_lov_off;
	/* A SEEK_HOLE result at or past comp_end is a virtual hole, not a
	 * real hole in this component: the stripe object is full, so the
	 * OST returned its size as the hole start, which maps to comp_end.
	 * Skip it and let a later component report the real hole, but save
	 * comp_end as a fallback in case no later component has one.
	 * hole_off takes the maximum so a fully-written tail reports EOF.
	 * Otherwise fold this slot into offset, which takes the minimum to
	 * keep the hole/data closest to ls_start.
	 */
	if (off >= comp_end) {
		*hole_off = max_t(__u64, comp_end, *hole_off);
	} else if ((__u64)off < (__u64)*offset) {
		*offset = off;
		*unconfirmed = seek_hole &&
			       sl->lsl_min_lov_off != sl->lsl_max_lov_off;
	}
}

/* LSEEK does not start a sub-IO whose stripe could not be locked */
static int lov_io_lseek_start(const struct lu_env *env,
			      const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct cl_io *parent = lio->lis_cl.cis_io;
	struct lov_io_sub *sub;
	int rc = 0;

	ENTRY;
	list_for_each_entry(sub, &lio->lis_active, sub_linkage) {
		if (sub->sub_ec_err)
			continue;

		rc = cl_io_start(sub->sub_env, &sub->sub_io);
		if (rc)
			break;

		if (parent->ci_result == 0)
			parent->ci_result = sub->sub_io.ci_result;
	}
	lio->lis_lseek_started = rc == 0;
	RETURN(rc);
}

/**
 * lov_io_lseek_parity() - SEEK_DATA/SEEK_HOLE of an unavailable EC stripe
 * @env: execution environment
 * @lio: LOV IO of the lseek
 * @dsub: sub-IO of the EC data stripe that could not be locked
 *
 * Resync writes parity only where a data stripe of the raid set has data,
 * page aligned, and punches the rest, so a hole in an in-sync parity
 * stripe is a hole in every data stripe of its raid set.  Seek a parity
 * stripe of the raid set from the offset matching @dsub's start instead.
 * Each row of the raid set holds one stripe_size chunk in every data and
 * parity object, so offsets in the two objects advance together.  The
 * result can report data where only another stripe of the raid set has
 * data, but never a hole where the stripe may have data.
 *
 * Return: 0 with @dsub's ls_result set, or a negative errno if no parity
 * stripe can answer, and the stripe is then reported as data
 */
static int lov_io_lseek_parity(const struct lu_env *env, struct lov_io *lio,
			       struct lov_io_sub *dsub)
{
	struct lov_object *lov = lio->lis_object;
	struct lov_stripe_md *lsm = lov->lo_lsm;
	struct cl_lseek_io *dls = &dsub->sub_io.u.ci_lseek;
	int dindex = lov_comp_entry(dsub->sub_subio_index);
	int dstripe = lov_comp_stripe(dsub->sub_subio_index);
	struct lov_stripe_md_entry *dlsme = lsm->lsm_entries[dindex];
	struct lov_stripe_md_entry *plsme;
	struct lov_layout_entry *plle;
	struct ec_parity_geom g;
	u64 ss = dlsme->lsme_stripe_size;
	u64 file_off;
	loff_t pstart;
	u64 poff;
	int pcount = dlsme->lsme_cstripe_count;
	int pmirror;
	int pindex;
	int base;
	int rc = -ENODATA;
	int pi;

	ENTRY;
	if (!dlsme->lsme_dstripe_count || !pcount)
		RETURN(-EINVAL);

	pmirror = lov_parity_mirror_index_from_data(lio, lio->lis_mirror_index);
	if (pmirror < 0)
		RETURN(pmirror);

	/* the file offset of the first byte of the stripe from the start */
	file_off = lov_stripe_size(lsm, dindex, dls->ls_start + 1, dstripe) - 1;
	pindex = lov_io_layout_at_mirror(lio, file_off, pmirror);
	if (pindex < 0)
		RETURN(pindex);
	plle = lov_entry(lov, pindex);
	plsme = plle->lle_lsme;
	if (!lsm_entry_inited(lsm, pindex) || !plle->lle_valid ||
	    !(plsme->lsme_flags & LCME_FL_PARITY) ||
	    plsme->lsme_flags & LCME_FL_STALE ||
	    plsme->lsme_stripe_size != ss ||
	    plsme->lsme_extent.e_start != dlsme->lsme_extent.e_start)
		RETURN(-ESTALE);

	/* the parity stripes of the raid set, as lov_io_ec_rd_start() finds
	 * them, each with one stripe_size per data row
	 */
	if (lov_parity_geom_init(dlsme, plsme, &g))
		RETURN(-EINVAL);
	ec_data_to_parity(&g, file_off, &poff);
	base = lov_stripe_number(lsm, pindex, poff);
	lov_stripe_offset(lsm, pindex, poff, base, &pstart);

	for (pi = 0; pi < pcount; pi++) {
		struct lov_layout_raid0 *r0 = &plle->lle_raid0;
		struct lov_io_sub *psub;
		struct lu_tgt_desc *tgt;
		struct cl_io *pio;
		loff_t pres;
		int pstripe = (base + pi) % r0->lo_nr;

		if (!r0->lo_sub[pstripe])
			continue;
		tgt = lov_tgt(lov_object_dev(lov)->ld_lov,
			      plsme->lsme_oinfo[pstripe]->loi_ost_idx);
		if (!tgt || !tgt->ltd_active)
			continue;

		psub = lov_sub_get(env, lio, lov_comp_index(pindex, pstripe));
		if (IS_ERR(psub))
			continue;

		/* parity is not covered by the lseek lock, use a server lock,
		 * and do not wait for its OST
		 */
		pio = &psub->sub_io;
		pio->ci_lockless = 1;
		pio->ci_ndelay = 1;
		pio->ci_result = 0;
		pio->u.ci_lseek.ls_start = pstart;
		pio->u.ci_lseek.ls_whence = dls->ls_whence;
		pio->u.ci_lseek.ls_result = 0;
		rc = cl_io_iter_init(psub->sub_env, pio);
		if (!rc)
			rc = cl_io_lock(psub->sub_env, pio);
		if (!rc) {
			rc = cl_io_start(psub->sub_env, pio);
			cl_io_end(psub->sub_env, pio);
			cl_io_unlock(psub->sub_env, pio);
		}
		cl_io_iter_fini(psub->sub_env, pio);
		if (!rc)
			rc = pio->ci_result;
		pres = pio->u.ci_lseek.ls_result;
		CDEBUG(D_INFO, DFID": stripe %d: parity %d SEEK_%s from %lld: %lld, rc = %d\n",
		       PFID(lu_object_fid(lov2lu(lov))), dstripe, pstripe,
		       dls->ls_whence == SEEK_HOLE ? "HOLE" : "DATA", pstart,
		       pres, rc);
		if (rc)
			continue;

		if (pres == -ENXIO) {
			/* no parity data after pstart, so no stripe data */
			dls->ls_result = dls->ls_whence == SEEK_HOLE ?
					 dls->ls_start : -ENXIO;
			RETURN(0);
		}
		if (pres < pstart) {
			rc = -EINVAL;
			continue;
		}
		dls->ls_result = dls->ls_start + (pres - pstart);
		/* parity data in a partial last row where this stripe has no
		 * chunk, so the stripe has no data from ls_start
		 */
		if (dls->ls_whence == SEEK_DATA &&
		    lov_stripe_size(lsm, dindex, dls->ls_result + 1,
				    dstripe) > dlsme->lsme_extent.e_end)
			dls->ls_result = -ENXIO;
		RETURN(0);
	}

	RETURN(rc);
}

static void lov_io_lseek_end(const struct lu_env *env,
			     const struct cl_io_slice *ios)
{
	struct lov_io *lio = cl2lov_io(env, ios);
	struct cl_io *io = lio->lis_cl.cis_io;
	struct lov_stripe_md *lsm = lio->lis_object->lo_lsm;
	struct lov_lseek_slot sl = { .lsl_entry = -1 };
	struct lov_io_sub *sub;
	loff_t offset = -ENXIO;
	__u64 hole_off = 0;
	bool seek_hole = io->u.ci_lseek.ls_whence == SEEK_HOLE;
	bool unconfirmed = false;
	bool skipped = false;

	ENTRY;

	list_for_each_entry(sub, &lio->lis_active, sub_linkage) {
		struct cl_io *subio = &sub->sub_io;
		int index = lov_comp_entry(sub->sub_subio_index);
		int stripe = lov_comp_stripe(sub->sub_subio_index);
		loff_t sub_off, lov_off;
		unsigned int slot;
		__u64 comp_end = lsm->lsm_entries[index]->lsme_extent.e_end;

		lov_io_end_wrapper(sub->sub_env, subio);

		/* An unavailable EC stripe has holes where its raid set's
		 * parity does, otherwise it is all data, from where this IO
		 * starts in it, and has no hole before its end.  Do not ask
		 * the parity OSTs if the seek already failed, or never reached
		 * the stripes, e.g. -ENXIO from vvp_io_lseek_start().
		 */
		if (sub->sub_ec_err &&
		    (!lio->lis_lseek_started || io->ci_result ||
		     lov_io_lseek_parity(env, lio, sub) < 0)) {
			if (seek_hole) {
				skipped = true;
				continue;
			}
			subio->u.ci_lseek.ls_result =
				subio->u.ci_lseek.ls_start;
		} else if (!sub->sub_ec_err && io->ci_result == 0) {
			io->ci_result = sub->sub_io.ci_result;
		}

		if (io->ci_result)
			continue;

		CDEBUG(D_INFO, DFID": entry %x stripe %u: SEEK_%s from %lld\n",
		       PFID(lu_object_fid(lov2lu(lio->lis_object))),
		       index, stripe, seek_hole ? "HOLE" : "DATA",
		       subio->u.ci_lseek.ls_start);

		/* first subio with positive result is what we need */
		sub_off = subio->u.ci_lseek.ls_result;
		/* Expected error, offset is out of stripe file size */
		if (sub_off == -ENXIO)
			continue;
		/* Any other errors are not expected with ci_result == 0 */
		if (sub_off < 0) {
			CDEBUG(D_INFO, "unexpected error: rc = %lld\n",
			       sub_off);
			io->ci_result = sub_off;
			continue;
		}
		lov_off = lov_stripe_size(lsm, index, sub_off + 1, stripe) - 1;
		if (lov_off < 0) {
			/* the only way to get negatove lov_off here is too big
			 * result. Return -EOVERFLOW then.
			 */
			io->ci_result = -EOVERFLOW;
			CDEBUG(D_INFO, "offset %llu is too big: rc = %d\n",
			       (u64)lov_off, io->ci_result);
			continue;
		}
		if (lov_off < io->u.ci_lseek.ls_start) {
			io->ci_result = -EINVAL;
			CDEBUG(D_INFO, "offset %lld < start %lld: rc = %d\n",
			       sub_off, io->u.ci_lseek.ls_start, io->ci_result);
			continue;
		}
		/* only SEEK_HOLE can return a virtual hole past comp_end */
		if (unlikely(lov_off >= comp_end && !seek_hole)) {
			io->ci_result = -EINVAL;
			CDEBUG(D_INFO, "off %lld >= comp_end %llu: rc = %d\n",
			       lov_off, comp_end, io->ci_result);
			continue;
		}

		CDEBUG(D_INFO, "SEEK_%s: %lld->%lld/%lld: rc = %d\n",
		       seek_hole ? "HOLE" : "DATA",
		       subio->u.ci_lseek.ls_start, sub_off, lov_off,
		       sub->sub_io.ci_result);

		/* sub-ios of one slot are consecutive in lis_active */
		slot = lsme_stripe_slot(lsm->lsm_entries[index], stripe);
		if (sl.lsl_entry != index || sl.lsl_slot != slot) {
			lov_io_lseek_slot_end(lsm, &sl, seek_hole, &offset,
					      &unconfirmed, &hole_off);
			sl.lsl_entry = index;
			sl.lsl_slot = slot;
			sl.lsl_min_lov_off = lov_off;
			sl.lsl_max_lov_off = lov_off;
		} else {
			sl.lsl_min_lov_off = min(sl.lsl_min_lov_off, lov_off);
			sl.lsl_max_lov_off = max(sl.lsl_max_lov_off, lov_off);
		}
	}
	lov_io_lseek_slot_end(lsm, &sl, seek_hole, &offset, &unconfirmed,
			      &hole_off);
	/* no result but some component returns hole as component end, unless
	 * a skipped stripe may have data after it, then the hole is at EOF
	 */
	if (seek_hole && offset == -ENXIO && hole_off > 0 && !skipped)
		offset = hole_off;

	io->u.ci_lseek.ls_result = offset;
	io->u.ci_lseek.ls_unconfirmed = unconfirmed;
	RETURN_EXIT;
}

static const struct cl_io_operations lov_io_ops = {
	.op = {
		[CIT_READ] = {
			.cio_fini      = lov_io_fini,
			.cio_iter_init = lov_io_rw_iter_init,
			.cio_iter_fini = lov_io_iter_fini,
			.cio_lock      = lov_io_lock,
			.cio_unlock    = lov_io_unlock,
			.cio_start     = lov_io_start,
			.cio_end       = lov_io_end
		},
		[CIT_WRITE] = {
			.cio_fini      = lov_io_fini,
			.cio_iter_init = lov_io_rw_iter_init,
			.cio_iter_fini = lov_io_iter_fini,
			.cio_lock      = lov_io_lock,
			.cio_unlock    = lov_io_unlock,
			.cio_start     = lov_io_start,
			.cio_end       = lov_io_end
		},
		[CIT_EC_RD] = {
			.cio_fini      = lov_io_fini,
			.cio_iter_init = lov_io_ec_rd_iter_init,
			.cio_iter_fini = lov_io_iter_fini,
			.cio_lock      = lov_io_lock,
			.cio_unlock    = lov_io_unlock,
			.cio_start     = lov_io_ec_rd_start,
			.cio_end       = lov_io_end,
		},
		[CIT_SETATTR] = {
			.cio_fini      = lov_io_fini,
			.cio_iter_init = lov_io_setattr_iter_init,
			.cio_iter_fini = lov_io_iter_fini,
			.cio_lock      = lov_io_lock,
			.cio_unlock    = lov_io_unlock,
			.cio_start     = lov_io_setattr_start,
			.cio_end       = lov_io_end
		},
		[CIT_DATA_VERSION] = {
			.cio_fini       = lov_io_fini,
			.cio_iter_init  = lov_io_data_version_iter_init,
			.cio_iter_fini  = lov_io_iter_fini,
			.cio_lock       = lov_io_lock,
			.cio_unlock     = lov_io_unlock,
			.cio_start      = lov_io_start,
			.cio_end        = lov_io_data_version_end,
		},
		[CIT_FAULT] = {
			.cio_fini      = lov_io_fini,
			.cio_iter_init = lov_io_iter_init,
			.cio_iter_fini = lov_io_iter_fini,
			.cio_lock      = lov_io_lock,
			.cio_unlock    = lov_io_unlock,
			.cio_start     = lov_io_fault_start,
			.cio_end       = lov_io_end
		},
		[CIT_FSYNC] = {
			.cio_fini      = lov_io_fini,
			.cio_iter_init = lov_io_iter_init,
			.cio_iter_fini = lov_io_iter_fini,
			.cio_lock      = lov_io_lock,
			.cio_unlock    = lov_io_unlock,
			.cio_start     = lov_io_start,
			.cio_end       = lov_io_fsync_end
		},
		[CIT_LADVISE] = {
			.cio_fini      = lov_io_fini,
			.cio_iter_init = lov_io_iter_init,
			.cio_iter_fini = lov_io_iter_fini,
			.cio_lock      = lov_io_lock,
			.cio_unlock    = lov_io_unlock,
			.cio_start     = lov_io_start,
			.cio_end       = lov_io_end
		},
		[CIT_LSEEK] = {
			.cio_fini      = lov_io_fini,
			.cio_iter_init = lov_io_iter_init,
			.cio_iter_fini = lov_io_iter_fini,
			.cio_lock      = lov_io_lock,
			.cio_unlock    = lov_io_unlock,
			.cio_start     = lov_io_lseek_start,
			.cio_end       = lov_io_lseek_end
		},
		[CIT_GLIMPSE] = {
			.cio_fini      = lov_io_fini,
		},
		[CIT_MISC] = {
			.cio_fini      = lov_io_fini
		}
	},
	.cio_read_ahead_prep		= lov_io_read_ahead_prep,
	.cio_lru_reserve		= lov_io_lru_reserve,
	.cio_submit			= lov_io_submit,
	.cio_dio_submit			= lov_dio_submit,
	.cio_commit_async		= lov_io_commit_async,
};

/*
 * Empty lov io operations.
 */
static void lov_empty_io_fini(const struct lu_env *env,
			      const struct cl_io_slice *ios)
{
	struct lov_object *lov = cl2lov(ios->cis_obj);
	struct lov_io *lio = cl2lov_io(env, ios);
	struct cl_io *io = lio->lis_cl.cis_io;

	ENTRY;

	if (!(io->ci_type == CIT_MISC && io->ci_ignore_layout) &&
		atomic_dec_and_test(&lov->lo_active_ios))
		wake_up(&lov->lo_waitq);
	EXIT;
}

static int lov_empty_dio_submit(const struct lu_env *env,
				struct cl_io *io,
				const struct cl_io_slice *ios,
				enum cl_req_type crt, struct cl_dio_pages *cdp)
{
	return -EBADF;
}

static int lov_empty_io_submit(const struct lu_env *env,
			       struct cl_io *io,
			       const struct cl_io_slice *ios,
			       enum cl_req_type crt, struct cl_2queue *queue)
{
	return -EBADF;
}

static void lov_empty_impossible(const struct lu_env *env,
				 struct cl_io_slice *ios)
{
	LBUG();
}

#define LOV_EMPTY_IMPOSSIBLE ((void *)lov_empty_impossible)

/*
 * An io operation vector for files without stripes.
 */
static const struct cl_io_operations lov_empty_io_ops = {
	.op = {
		[CIT_READ] = {
			.cio_fini       = lov_empty_io_fini,
#if 0
			.cio_iter_init  = LOV_EMPTY_IMPOSSIBLE,
			.cio_lock       = LOV_EMPTY_IMPOSSIBLE,
			.cio_start      = LOV_EMPTY_IMPOSSIBLE,
			.cio_end        = LOV_EMPTY_IMPOSSIBLE
#endif
		},
		[CIT_WRITE] = {
			.cio_fini      = lov_empty_io_fini,
			.cio_iter_init = LOV_EMPTY_IMPOSSIBLE,
			.cio_lock      = LOV_EMPTY_IMPOSSIBLE,
			.cio_start     = LOV_EMPTY_IMPOSSIBLE,
			.cio_end       = LOV_EMPTY_IMPOSSIBLE
		},
		[CIT_SETATTR] = {
			.cio_fini      = lov_empty_io_fini,
			.cio_iter_init = LOV_EMPTY_IMPOSSIBLE,
			.cio_lock      = LOV_EMPTY_IMPOSSIBLE,
			.cio_start     = LOV_EMPTY_IMPOSSIBLE,
			.cio_end       = LOV_EMPTY_IMPOSSIBLE
		},
		[CIT_FAULT] = {
			.cio_fini      = lov_empty_io_fini,
			.cio_iter_init = LOV_EMPTY_IMPOSSIBLE,
			.cio_lock      = LOV_EMPTY_IMPOSSIBLE,
			.cio_start     = LOV_EMPTY_IMPOSSIBLE,
			.cio_end       = LOV_EMPTY_IMPOSSIBLE
		},
		[CIT_FSYNC] = {
			.cio_fini      = lov_empty_io_fini
		},
		[CIT_LADVISE] = {
			.cio_fini   = lov_empty_io_fini
		},
		[CIT_GLIMPSE] = {
			.cio_fini      = lov_empty_io_fini
		},
		[CIT_MISC] = {
			.cio_fini      = lov_empty_io_fini
		}
	},
	.cio_submit                    = lov_empty_io_submit,
	.cio_dio_submit                = lov_empty_dio_submit,
	.cio_commit_async              = LOV_EMPTY_IMPOSSIBLE
};

/**
 * lov_io_p2pdma_check() - check P2P DMA support of all targets of a DIO
 * @lio: LOV IO, set up by lov_io_slice_init()
 * @io: top-level IO
 *
 * cl_dio_pages_init() pins the user pages with ITER_ALLOW_P2PDMA unless
 * ci_p2pdma_unsupported is set. cl_io_loop() handles one stripe chunk per
 * iteration and only creates the sub-IO (osc_io_init()/mdc_io_init()) of
 * that stripe, so a target without P2P DMA support would only be found
 * after P2P pages were already submitted to the earlier stripes. Check
 * the import of every stripe this IO can reach in the selected mirror
 * before any page is pinned.
 */
static void lov_io_p2pdma_check(struct lov_io *lio, struct cl_io *io)
{
	struct lov_object *lov = lio->lis_object;
	struct lov_stripe_md *lsm = lov->lo_lsm;
	struct lu_extent ext = {
		.e_start = lio->lis_pos,
		.e_end = lio->lis_endpos,
	};
	int index;

	if (cl_io_top(io)->ci_p2pdma_unsupported)
		return;

	/* the append offset is only known under the lock, so the IO may
	 * reach every instantiated component, see lov_io_rw_iter_init()
	 */
	if (cl_io_is_append(io)) {
		ext.e_start = 0;
		ext.e_end = OBD_OBJECT_EOF;
	}

	/* same components of the selected mirror as lov_io_iter_init() */
	lov_foreach_io_layout(index, lio, &ext) {
		struct lov_layout_raid0 *r0 = lov_r0(lov, index);
		int i;

		/* lle_valid is not checked: designated mirror IO (resync) can
		 * write to stale components. r0->lo_nr is 0 for components
		 * without sub-objects (uninstantiated, unsupported pattern).
		 */
		if (!lsm_entry_inited(lsm, index) ||
		    lsm_entry_is_foreign(lsm, index))
			continue;

		/* for DoM, lle_dom.lo_dom_r0 is an alias of lle_raid0 */
		for (i = 0; i < r0->lo_nr; i++) {
			struct lovsub_object *los = r0->lo_sub[i];
			struct lovsub_device *lsd;
			struct obd_device *obd;
			struct obd_import *imp;

			/* layout hole (dummy oinfo), lov_io_iter_init() fails
			 * the IO if it reaches this stripe
			 */
			if (!los ||
			    !lov_stripe_intersects(lsm, index, i, &ext,
						   NULL, NULL))
				continue;

			/* the lovsub device has no obd, use the OSC/MDC one */
			lsd = lu2lovsub_dev(lovsub2lu(los)->lo_dev);
			obd = cl2lu_dev(lsd->acid_next)->ld_obd;
			imp = obd->u.cli.cl_import;
			if (!imp || !imp->imp_p2pdma) {
				CDEBUG(D_VFSTRACE,
				       DFID": %s lacks P2P DMA (%d:%d)\n",
				       PFID(lu_object_fid(lov2lu(lov))),
				       obd->obd_name, index, i);
				cl_io_top(io)->ci_p2pdma_unsupported = 1;
				return;
			}
		}
	}
}

int lov_io_init_composite(const struct lu_env *env, struct cl_object *obj,
			  struct cl_io *io)
{
	struct lov_io *lio = lov_env_io(env);
	struct lov_object *lov = cl2lov(obj);
	int result;

	ENTRY;

	INIT_LIST_HEAD(&lio->lis_active);
	result = lov_io_slice_init(env, lio, lov, io);
	if (result)
		GOTO(out, result);

	if (io->ci_dio_aio &&
	    (io->ci_type == CIT_READ || io->ci_type == CIT_WRITE))
		lov_io_p2pdma_check(lio, io);

	result = lov_io_subio_init(env, lio, io);
	if (!result) {
		cl_io_slice_add(io, &lio->lis_cl, obj, &lov_io_ops);
		if (!(io->ci_ignore_layout && io->ci_type == CIT_MISC))
			atomic_inc(&lov->lo_active_ios);
	}
	EXIT;
out:
	io->ci_result = result < 0 ? result : 0;
	return result;
}

int lov_io_init_empty(const struct lu_env *env, struct cl_object *obj,
		      struct cl_io *io)
{
	struct lov_object *lov = cl2lov(obj);
	struct lov_io *lio = lov_env_io(env);
	int result = 0;

	ENTRY;

	lio->lis_object = lov;
	switch (io->ci_type) {
	case CIT_MISC:
	case CIT_GLIMPSE:
	case CIT_READ:
	case CIT_EC_RD:
		result = 0;
		break;
	case CIT_FSYNC:
	case CIT_LADVISE:
	case CIT_LSEEK:
	case CIT_SETATTR:
	case CIT_DATA_VERSION:
		result = +1;
		break;
	case CIT_WRITE:
		result = -EBADF;
		break;
	case CIT_FAULT:
		result = -EFAULT;
		CERROR("Page fault on a file without stripes: "DFID"\n",
		       PFID(lu_object_fid(&obj->co_lu)));
		break;
	default:
		LBUG();
	}
	if (result == 0) {
		cl_io_slice_add(io, &lio->lis_cl, obj, &lov_empty_io_ops);
		if (!(io->ci_ignore_layout && io->ci_type == CIT_MISC))
			atomic_inc(&lov->lo_active_ios);
	}

	io->ci_result = result < 0 ? result : 0;
	RETURN(result);
}

int lov_io_init_released(const struct lu_env *env, struct cl_object *obj,
			 struct cl_io *io)
{
	struct lov_object *lov = cl2lov(obj);
	struct lov_io *lio = lov_env_io(env);
	int result;

	ENTRY;

	LASSERT(lov->lo_lsm != NULL);
	lio->lis_object = lov;

	switch (io->ci_type) {
	default:
		LASSERTF(0, "invalid type %d\n", io->ci_type);
		result = -EOPNOTSUPP;
		break;
	case CIT_GLIMPSE:
	case CIT_MISC:
	case CIT_FSYNC:
	case CIT_LADVISE:
	case CIT_DATA_VERSION:
		result = 1;
		break;
	case CIT_SETATTR:
		/*
		 * the truncate to 0 is managed by MDT:
		 * - in open, for open O_TRUNC
		 * - in setattr, for truncate
		 */
		/*
		 * the truncate is for size > 0 so triggers a restore,
		 * also trigger a restore for prealloc/punch
		 */
		if (cl_io_is_trunc(io) || cl_io_is_fallocate(io)) {
			io->ci_restore_needed = 1;
			result = -ENODATA;
		} else
			result = 1;
		break;
	case CIT_READ:
	case CIT_WRITE:
	case CIT_FAULT:
	case CIT_LSEEK:
	case CIT_EC_RD:
		io->ci_restore_needed = 1;
		result = -ENODATA;
		break;
	}

	if (result == 0) {
		cl_io_slice_add(io, &lio->lis_cl, obj, &lov_empty_io_ops);
		if (!(io->ci_ignore_layout && io->ci_type == CIT_MISC))
			atomic_inc(&lov->lo_active_ios);
	}

	io->ci_result = result < 0 ? result : 0;
	RETURN(result);
}

/* confirm this offset is in the given layout entry */
bool lov_io_layout_at_confirm(struct lov_io *lio, int entry, __u64 offset)
{
	struct lov_object *lov = lio->lis_object;
	struct lov_layout_entry *lle = lov_entry(lov, entry);

	if ((offset >= lle->lle_extent->e_start &&
	     offset < lle->lle_extent->e_end) ||
	    (offset == OBD_OBJECT_EOF &&
	     lle->lle_extent->e_end == OBD_OBJECT_EOF))
		return true;
	return false;
}

/**
 * lov_io_layout_at_mirror() - Return the index in composite layout given
 * file offset
 *
 * @lio: Pointer to struct lov_io
 * @offset: Offset in the composite layout
 * @mirror_idx: for FLR, index of the mirror where to find the component
 *
 * Return the index in composite:lo_entries by the file offset
 *
 * Return:
 * * %>=0 composite index where offset is located
 * * %negative on error
 */
int lov_io_layout_at_mirror(struct lov_io *lio, __u64 offset, int mirror_index)
{
	struct lov_object *lov = lio->lis_object;
	struct lov_layout_composite *comp = &lov->u.composite;
	int start_index = 0;
	int end_index = comp->lo_entry_count - 1;
	int i;

	LASSERT(lov->lo_type == LLT_COMP);

	/* This is actual file offset so nothing can cover eof. */
	if (offset == LUSTRE_EOF)
		return -EINVAL;

	if (lov_is_flr(lov)) {
		struct lov_mirror_entry *lre;

		if (mirror_index < 0 ||
		    mirror_index >= lov->u.composite.lo_mirror_count)
			return -EINVAL;

		lre = lov_mirror_entry(lov, mirror_index);
		start_index = lre->lre_start;
		end_index = lre->lre_end;
	}

	for (i = start_index; i <= end_index; i++) {
		struct lov_layout_entry *lle = lov_entry(lov, i);

		LASSERT(!lsme_is_foreign(lle->lle_lsme));

		if (offset >= lle->lle_extent->e_start &&
		    offset < lle->lle_extent->e_end)
			return i;
	}

	return -EINVAL;
}

int lov_io_layout_at(struct lov_io *lio, __u64 offset)
{
	return lov_io_layout_at_mirror(lio, offset, lio->lis_mirror_index);
}

/** @} lov */

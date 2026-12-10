// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright  2009 Sun Microsystems, Inc. All rights reserved
 * Use is subject to license terms.
 *
 * Copyright (c) 2012, 2017, Intel Corporation.
 */

/*
 * This file contains implementations of methods for the OSD API
 * for the Logical Object Device (LOD) layer, which provides a virtual
 * local OSD object interface to the MDD layer, and abstracts the
 * addressing of local (OSD) and remote (OSP) objects. The API is
 * described in the file lustre/include/dt_object.h and in
 * Documentation/osd-api.txt.
 *
 * Author: Alex Zhuravlev <alexey.zhuravlev@intel.com>
 */

#define DEBUG_SUBSYSTEM S_MDS

#include <linux/random.h>

#include <obd.h>
#include <obd_class.h>
#include <obd_support.h>

#include <lustre_fid.h>
#include <lustre_linkea.h>
#include <lustre_lmv.h>
#include <uapi/linux/lustre/lustre_param.h>
#include <lustre_swab.h>
#include <uapi/linux/lustre/lustre_ver.h>
#include <lprocfs_status.h>
#include <md_object.h>

#include "lod_internal.h"

static const char dot[] = ".";
static const char dotdot[] = "..";

/*
 * Implementation of dt_index_operations::dio_lookup
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_index_operations::dio_lookup() in the API description for details.
 */
static int lod_lookup(const struct lu_env *env, struct dt_object *dt,
		      struct dt_rec *rec, const struct dt_key *key)
{
	struct dt_object *next = dt_object_child(dt);
	int rc;

	rc = dt_lookup(env, next, rec, key);
	if (rc == 0)
		rc = 1;
	else if (rc == -ENOENT)
		rc = 0;

	return rc;
}

/*
 * Implementation of dt_index_operations::dio_declare_insert.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_index_operations::dio_declare_insert() in the API description
 * for details.
 */
static int lod_declare_insert(const struct lu_env *env, struct dt_object *dt,
			      const struct dt_rec *rec,
			      const struct dt_key *key, struct thandle *th)
{
	return lod_sub_declare_insert(env, dt_object_child(dt), rec, key, th);
}

/*
 * Implementation of dt_index_operations::dio_insert.
 *
 * Used with regular (non-striped) objects
 *
 * see dt_index_operations::dio_insert() in the API description for details.
 */
static int lod_insert(const struct lu_env *env, struct dt_object *dt,
		      const struct dt_rec *rec, const struct dt_key *key,
		      struct thandle *th)
{
	return lod_sub_insert(env, dt_object_child(dt), rec, key, th);
}

/*
 * Implementation of dt_index_operations::dio_declare_delete.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_index_operations::dio_declare_delete() in the API description
 * for details.
 */
static int lod_declare_delete(const struct lu_env *env, struct dt_object *dt,
			      const struct dt_key *key, struct thandle *th)
{
	return lod_sub_declare_delete(env, dt_object_child(dt), key, th);
}

/*
 * Implementation of dt_index_operations::dio_delete.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_index_operations::dio_delete() in the API description for details.
 */
static int lod_delete(const struct lu_env *env, struct dt_object *dt,
		      const struct dt_key *key, struct thandle *th)
{
	return lod_sub_delete(env, dt_object_child(dt), key, th);
}

/*
 * Implementation of dt_it_ops::init.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_it_ops::init() in the API description for details.
 */
static struct dt_it *lod_it_init(const struct lu_env *env,
				 struct dt_object *dt, __u32 attr)
{
	struct dt_object	*next = dt_object_child(dt);
	struct lod_it		*it = &lod_env_info(env)->lti_it;
	struct dt_it		*it_next;

	it_next = next->do_index_ops->dio_it.init(env, next, attr);
	if (IS_ERR(it_next))
		return it_next;

	/* currently we do not use more than one iterator per thread
	 * so we store it in thread info. if at some point we need
	 * more active iterators in a single thread, we can allocate
	 * additional ones */
	LASSERT(it->lit_obj == NULL);

	it->lit_it = it_next;
	it->lit_obj = next;

	return (struct dt_it *)it;
}

#define LOD_CHECK_IT(env, it)					\
do {								\
	LASSERT((it)->lit_obj != NULL);				\
	LASSERT((it)->lit_it != NULL);				\
} while (0)

/*
 * Implementation of dt_index_operations::dio_it.fini.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_index_operations::dio_it.fini() in the API description for details.
 */
static void lod_it_fini(const struct lu_env *env, struct dt_it *di)
{
	struct lod_it *it = (struct lod_it *)di;

	LOD_CHECK_IT(env, it);
	it->lit_obj->do_index_ops->dio_it.fini(env, it->lit_it);

	/* the iterator not in use any more */
	it->lit_obj = NULL;
	it->lit_it = NULL;
}

/*
 * Implementation of dt_it_ops::get.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_it_ops::get() in the API description for details.
 */
static int lod_it_get(const struct lu_env *env, struct dt_it *di,
		      const struct dt_key *key)
{
	const struct lod_it *it = (const struct lod_it *)di;

	LOD_CHECK_IT(env, it);
	return it->lit_obj->do_index_ops->dio_it.get(env, it->lit_it, key);
}

/*
 * Implementation of dt_it_ops::put.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_it_ops::put() in the API description for details.
 */
static void lod_it_put(const struct lu_env *env, struct dt_it *di)
{
	struct lod_it *it = (struct lod_it *)di;

	LOD_CHECK_IT(env, it);
	return it->lit_obj->do_index_ops->dio_it.put(env, it->lit_it);
}

/*
 * Implementation of dt_it_ops::next.
 *
 * Used with regular (non-striped) objects
 *
 * see dt_it_ops::next() in the API description for details.
 */
static int lod_it_next(const struct lu_env *env, struct dt_it *di)
{
	struct lod_it *it = (struct lod_it *)di;

	LOD_CHECK_IT(env, it);
	return it->lit_obj->do_index_ops->dio_it.next(env, it->lit_it);
}

/*
 * Implementation of dt_it_ops::key.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_it_ops::key() in the API description for details.
 */
static struct dt_key *lod_it_key(const struct lu_env *env,
				 const struct dt_it *di)
{
	const struct lod_it *it = (const struct lod_it *)di;

	LOD_CHECK_IT(env, it);
	return it->lit_obj->do_index_ops->dio_it.key(env, it->lit_it);
}

/*
 * Implementation of dt_it_ops::key_size.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_it_ops::key_size() in the API description for details.
 */
static int lod_it_key_size(const struct lu_env *env, const struct dt_it *di)
{
	struct lod_it *it = (struct lod_it *)di;

	LOD_CHECK_IT(env, it);
	return it->lit_obj->do_index_ops->dio_it.key_size(env, it->lit_it);
}

/*
 * Implementation of dt_it_ops::rec.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_it_ops::rec() in the API description for details.
 */
static int lod_it_rec(const struct lu_env *env, const struct dt_it *di,
		      struct dt_rec *rec, __u32 attr)
{
	const struct lod_it *it = (const struct lod_it *)di;

	LOD_CHECK_IT(env, it);
	return it->lit_obj->do_index_ops->dio_it.rec(env, it->lit_it, rec,
						     attr);
}

/*
 * Implementation of dt_it_ops::rec_size.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_it_ops::rec_size() in the API description for details.
 */
static int lod_it_rec_size(const struct lu_env *env, const struct dt_it *di,
			   __u32 attr)
{
	const struct lod_it *it = (const struct lod_it *)di;

	LOD_CHECK_IT(env, it);
	return it->lit_obj->do_index_ops->dio_it.rec_size(env, it->lit_it,
							  attr);
}

/*
 * Implementation of dt_it_ops::store.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_it_ops::store() in the API description for details.
 */
static __u64 lod_it_store(const struct lu_env *env, const struct dt_it *di)
{
	const struct lod_it *it = (const struct lod_it *)di;

	LOD_CHECK_IT(env, it);
	return it->lit_obj->do_index_ops->dio_it.store(env, it->lit_it);
}

/*
 * Implementation of dt_it_ops::load.
 *
 * Used with regular (non-striped) objects.
 *
 * see dt_it_ops::load() in the API description for details.
 */
static int lod_it_load(const struct lu_env *env, const struct dt_it *di,
		       __u64 hash)
{
	const struct lod_it *it = (const struct lod_it *)di;

	LOD_CHECK_IT(env, it);
	return it->lit_obj->do_index_ops->dio_it.load(env, it->lit_it, hash);
}

static const struct dt_index_operations lod_index_ops = {
	.dio_lookup		= lod_lookup,
	.dio_declare_insert	= lod_declare_insert,
	.dio_insert		= lod_insert,
	.dio_declare_delete	= lod_declare_delete,
	.dio_delete		= lod_delete,
	.dio_it	= {
		.init		= lod_it_init,
		.fini		= lod_it_fini,
		.get		= lod_it_get,
		.put		= lod_it_put,
		.next		= lod_it_next,
		.key		= lod_it_key,
		.key_size	= lod_it_key_size,
		.rec		= lod_it_rec,
		.rec_size	= lod_it_rec_size,
		.store		= lod_it_store,
		.load		= lod_it_load,
	}
};

/*
 * Implementation of dt_index_operations::dio_lookup
 *
 * Used with striped directories.
 *
 * see dt_index_operations::dio_lookup() in the API description for details.
 */
static int lod_striped_lookup(const struct lu_env *env, struct dt_object *dt,
		      struct dt_rec *rec, const struct dt_key *key)
{
	struct lod_object *lo = lod_dt_obj(dt);
	struct dt_object *next;
	const char *name = (const char *)key;
	int rc;

	LASSERT(lo->ldo_dir_stripe_count > 0);

	if (strcmp(name, dot) == 0) {
		struct lu_fid *fid = (struct lu_fid *)rec;

		*fid = *lod_object_fid(lo);
		return 1;
	}

	if (strcmp(name, dotdot) == 0) {
		next = dt_object_child(dt);
	} else {
		int index;

		index = __lmv_name_to_stripe_index(lo->ldo_dir_hash_type,
						   lo->ldo_dir_stripe_count,
						   lo->ldo_dir_migrate_hash,
						   lo->ldo_dir_migrate_offset,
						   name, strlen(name), true);
		if (index < 0)
			return index;

		next = lo->ldo_stripe[index];
		if (!next || !dt_object_exists(next))
			return -ENODEV;
	}

	rc = dt_lookup(env, next, rec, key);
	if (rc == 0)
		rc = 1;
	else if (rc == -ENOENT)
		rc = 0;

	return rc;
}

/*
 * Implementation of dt_it_ops::init.
 *
 * Used with striped objects. Internally just initializes the iterator
 * on the first stripe.
 *
 * see dt_it_ops::init() in the API description for details.
 */
static struct dt_it *lod_striped_it_init(const struct lu_env *env,
					 struct dt_object *dt, __u32 attr)
{
	struct lod_object *lo = lod_dt_obj(dt);
	struct dt_object *next;
	struct lod_it *it = &lod_env_info(env)->lti_it;
	struct dt_it *it_next;
	__u16 index = 0;

	LASSERT(lo->ldo_dir_stripe_count > 0);

	do {
		next = lo->ldo_stripe[index];
		if (next && dt_object_exists(next))
			break;
	} while (++index < lo->ldo_dir_stripe_count);

	/* no valid stripe */
	if (!next || !dt_object_exists(next))
		return ERR_PTR(-ENODEV);

	LASSERT(next->do_index_ops != NULL);

	it_next = next->do_index_ops->dio_it.init(env, next, attr);
	if (IS_ERR(it_next))
		return it_next;

	/* currently we do not use more than one iterator per thread
	 * so we store it in thread info. if at some point we need
	 * more active iterators in a single thread, we can allocate
	 * additional ones */
	LASSERT(it->lit_obj == NULL);

	it->lit_stripe_index = index;
	it->lit_attr = attr;
	it->lit_it = it_next;
	it->lit_obj = dt;

	return (struct dt_it *)it;
}

#define LOD_CHECK_STRIPED_IT(env, it, lo)				\
do {									\
	LASSERT((it)->lit_obj != NULL);					\
	LASSERT((it)->lit_it != NULL);					\
	LASSERT((lo)->ldo_dir_stripe_count > 0);			\
	LASSERT((it)->lit_stripe_index < (lo)->ldo_dir_stripe_count);	\
} while (0)

/*
 * Implementation of dt_it_ops::fini.
 *
 * Used with striped objects.
 *
 * see dt_it_ops::fini() in the API description for details.
 */
static void lod_striped_it_fini(const struct lu_env *env, struct dt_it *di)
{
	struct lod_it		*it = (struct lod_it *)di;
	struct lod_object	*lo = lod_dt_obj(it->lit_obj);
	struct dt_object	*next;

	/* If lit_it == NULL, then it means the sub_it has been finished,
	 * which only happens in failure cases, see lod_striped_it_next() */
	if (it->lit_it != NULL) {
		LOD_CHECK_STRIPED_IT(env, it, lo);

		next = lo->ldo_stripe[it->lit_stripe_index];
		if (next) {
			LASSERT(next->do_index_ops != NULL);
			next->do_index_ops->dio_it.fini(env, it->lit_it);
		}
	}

	/* the iterator not in use any more */
	it->lit_obj = NULL;
	it->lit_it = NULL;
	it->lit_stripe_index = 0;
}

/*
 * Implementation of dt_it_ops::get.
 *
 * Right now it's not used widely, only to reset the iterator to the
 * initial position. It should be possible to implement a full version
 * which chooses a correct stripe to be able to position with any key.
 *
 * see dt_it_ops::get() in the API description for details.
 */
static int lod_striped_it_get(const struct lu_env *env, struct dt_it *di,
			      const struct dt_key *key)
{
	const struct lod_it *it = (const struct lod_it *)di;
	struct lod_object *lo = lod_dt_obj(it->lit_obj);
	struct dt_object *next;

	LOD_CHECK_STRIPED_IT(env, it, lo);

	next = lo->ldo_stripe[it->lit_stripe_index];
	LASSERT(next != NULL);
	LASSERT(dt_object_exists(next));
	LASSERT(next->do_index_ops != NULL);

	return next->do_index_ops->dio_it.get(env, it->lit_it, key);
}

/*
 * Implementation of dt_it_ops::put.
 *
 * Used with striped objects.
 *
 * see dt_it_ops::put() in the API description for details.
 */
static void lod_striped_it_put(const struct lu_env *env, struct dt_it *di)
{
	struct lod_it *it = (struct lod_it *)di;
	struct lod_object *lo = lod_dt_obj(it->lit_obj);
	struct dt_object *next;

	/*
	 * If lit_it == NULL, then it means the sub_it has been finished,
	 * which only happens in failure cases, see lod_striped_it_next()
	 */
	if (!it->lit_it)
		return;

	LOD_CHECK_STRIPED_IT(env, it, lo);

	next = lo->ldo_stripe[it->lit_stripe_index];
	LASSERT(next != NULL);
	LASSERT(next->do_index_ops != NULL);

	return next->do_index_ops->dio_it.put(env, it->lit_it);
}

/*
 * Implementation of dt_it_ops::next.
 *
 * Used with striped objects. When the end of the current stripe is
 * reached, the method takes the next stripe's iterator.
 *
 * see dt_it_ops::next() in the API description for details.
 */
static int lod_striped_it_next(const struct lu_env *env, struct dt_it *di)
{
	struct lod_it *it = (struct lod_it *)di;
	struct lod_object *lo = lod_dt_obj(it->lit_obj);
	struct dt_object *next;
	struct dt_it *it_next;
	__u32 index;
	int rc;

	ENTRY;

	LOD_CHECK_STRIPED_IT(env, it, lo);

	next = lo->ldo_stripe[it->lit_stripe_index];
	LASSERT(next != NULL);
	LASSERT(dt_object_exists(next));
	LASSERT(next->do_index_ops != NULL);
again:
	rc = next->do_index_ops->dio_it.next(env, it->lit_it);
	if (rc < 0)
		RETURN(rc);

	if (rc == 0 && it->lit_stripe_index == 0)
		RETURN(rc);

	if (rc == 0 && it->lit_stripe_index > 0) {
		struct lu_dirent *ent;

		ent = (struct lu_dirent *)lod_env_info(env)->lti_key;

		rc = next->do_index_ops->dio_it.rec(env, it->lit_it,
						    (struct dt_rec *)ent,
						    it->lit_attr);
		if (rc != 0)
			RETURN(rc);

		/* skip . and .. for slave stripe */
		if ((strncmp(ent->lde_name, ".",
			     le16_to_cpu(ent->lde_namelen)) == 0 &&
		     le16_to_cpu(ent->lde_namelen) == 1) ||
		    (strncmp(ent->lde_name, "..",
			     le16_to_cpu(ent->lde_namelen)) == 0 &&
		     le16_to_cpu(ent->lde_namelen) == 2))
			goto again;

		RETURN(rc);
	}

	next->do_index_ops->dio_it.put(env, it->lit_it);
	next->do_index_ops->dio_it.fini(env, it->lit_it);
	it->lit_it = NULL;

	/* go to next stripe */
	index = it->lit_stripe_index;
	while (++index < lo->ldo_dir_stripe_count) {
		next = lo->ldo_stripe[index];
		if (!next)
			continue;

		if (!dt_object_exists(next))
			continue;

		rc = next->do_ops->do_index_try(env, next,
						&dt_directory_features);
		if (rc != 0)
			RETURN(rc);

		LASSERT(next->do_index_ops != NULL);

		it_next = next->do_index_ops->dio_it.init(env, next,
							  it->lit_attr);
		if (IS_ERR(it_next))
			RETURN(PTR_ERR(it_next));

		rc = next->do_index_ops->dio_it.get(env, it_next,
						    (const struct dt_key *)"");
		if (rc <= 0)
			RETURN(rc == 0 ? -EIO : rc);

		it->lit_it = it_next;
		it->lit_stripe_index = index;
		goto again;

	}

	RETURN(1);
}

/*
 * Implementation of dt_it_ops::key.
 *
 * Used with striped objects.
 *
 * see dt_it_ops::key() in the API description for details.
 */
static struct dt_key *lod_striped_it_key(const struct lu_env *env,
					 const struct dt_it *di)
{
	const struct lod_it	*it = (const struct lod_it *)di;
	struct lod_object	*lo = lod_dt_obj(it->lit_obj);
	struct dt_object	*next;

	LOD_CHECK_STRIPED_IT(env, it, lo);

	next = lo->ldo_stripe[it->lit_stripe_index];
	LASSERT(next != NULL);
	LASSERT(next->do_index_ops != NULL);

	return next->do_index_ops->dio_it.key(env, it->lit_it);
}

/*
 * Implementation of dt_it_ops::key_size.
 *
 * Used with striped objects.
 *
 * see dt_it_ops::size() in the API description for details.
 */
static int lod_striped_it_key_size(const struct lu_env *env,
				   const struct dt_it *di)
{
	struct lod_it		*it = (struct lod_it *)di;
	struct lod_object	*lo = lod_dt_obj(it->lit_obj);
	struct dt_object	*next;

	LOD_CHECK_STRIPED_IT(env, it, lo);

	next = lo->ldo_stripe[it->lit_stripe_index];
	LASSERT(next != NULL);
	LASSERT(next->do_index_ops != NULL);

	return next->do_index_ops->dio_it.key_size(env, it->lit_it);
}

/*
 * Implementation of dt_it_ops::rec.
 *
 * Used with striped objects.
 *
 * see dt_it_ops::rec() in the API description for details.
 */
static int lod_striped_it_rec(const struct lu_env *env, const struct dt_it *di,
			      struct dt_rec *rec, __u32 attr)
{
	const struct lod_it	*it = (const struct lod_it *)di;
	struct lod_object	*lo = lod_dt_obj(it->lit_obj);
	struct dt_object	*next;

	LOD_CHECK_STRIPED_IT(env, it, lo);

	next = lo->ldo_stripe[it->lit_stripe_index];
	LASSERT(next != NULL);
	LASSERT(next->do_index_ops != NULL);

	return next->do_index_ops->dio_it.rec(env, it->lit_it, rec, attr);
}

/*
 * Implementation of dt_it_ops::rec_size.
 *
 * Used with striped objects.
 *
 * see dt_it_ops::rec_size() in the API description for details.
 */
static int lod_striped_it_rec_size(const struct lu_env *env,
				   const struct dt_it *di, __u32 attr)
{
	struct lod_it		*it = (struct lod_it *)di;
	struct lod_object	*lo = lod_dt_obj(it->lit_obj);
	struct dt_object	*next;

	LOD_CHECK_STRIPED_IT(env, it, lo);

	next = lo->ldo_stripe[it->lit_stripe_index];
	LASSERT(next != NULL);
	LASSERT(next->do_index_ops != NULL);

	return next->do_index_ops->dio_it.rec_size(env, it->lit_it, attr);
}

/*
 * Implementation of dt_it_ops::store.
 *
 * Used with striped objects.
 *
 * see dt_it_ops::store() in the API description for details.
 */
static __u64 lod_striped_it_store(const struct lu_env *env,
				  const struct dt_it *di)
{
	const struct lod_it	*it = (const struct lod_it *)di;
	struct lod_object	*lo = lod_dt_obj(it->lit_obj);
	struct dt_object	*next;

	LOD_CHECK_STRIPED_IT(env, it, lo);

	next = lo->ldo_stripe[it->lit_stripe_index];
	LASSERT(next != NULL);
	LASSERT(next->do_index_ops != NULL);

	return next->do_index_ops->dio_it.store(env, it->lit_it);
}

/*
 * Implementation of dt_it_ops::load.
 *
 * Used with striped objects.
 *
 * see dt_it_ops::load() in the API description for details.
 */
static int lod_striped_it_load(const struct lu_env *env,
			       const struct dt_it *di, __u64 hash)
{
	const struct lod_it	*it = (const struct lod_it *)di;
	struct lod_object	*lo = lod_dt_obj(it->lit_obj);
	struct dt_object	*next;

	LOD_CHECK_STRIPED_IT(env, it, lo);

	next = lo->ldo_stripe[it->lit_stripe_index];
	LASSERT(next != NULL);
	LASSERT(next->do_index_ops != NULL);

	return next->do_index_ops->dio_it.load(env, it->lit_it, hash);
}

static const struct dt_index_operations lod_striped_index_ops = {
	.dio_lookup		= lod_striped_lookup,
	.dio_declare_insert	= lod_declare_insert,
	.dio_insert		= lod_insert,
	.dio_declare_delete	= lod_declare_delete,
	.dio_delete		= lod_delete,
	.dio_it	= {
		.init		= lod_striped_it_init,
		.fini		= lod_striped_it_fini,
		.get		= lod_striped_it_get,
		.put		= lod_striped_it_put,
		.next		= lod_striped_it_next,
		.key		= lod_striped_it_key,
		.key_size	= lod_striped_it_key_size,
		.rec		= lod_striped_it_rec,
		.rec_size	= lod_striped_it_rec_size,
		.store		= lod_striped_it_store,
		.load		= lod_striped_it_load,
	}
};

/**
 * lod_load_lmv_shards() - Append the FID for each shard of the striped
 * directory after the given LMV EA header.
 * @env: pointer to the thread context
 * @lo: pointer to the master object of the striped directory
 * @buf: pointer to the lu_buf which will hold the LMV EA
 * @resize: whether re-allocate the buffer if it is not big enough
 *
 * To simplify striped directory and the consistency verification,
 * we only store the LMV EA header on disk, for both master object
 * and slave objects. When someone wants to know the whole LMV EA,
 * such as client readdir(), we can build the entrie LMV EA on the
 * MDT side (in RAM) via iterating the sub-directory entries that
 * are contained in the master object of the stripe directory.
 *
 * For the master object of the striped directroy, the valid name
 * for each shard is composed of the ${shard_FID}:${shard_idx}.
 *
 * There may be holes in the LMV EA if some shards' name entries
 * are corrupted or lost.
 *
 * Return:
 * * %positive size of the LMV EA
 * * %0 for nothing to be loaded
 * * %negative error number on failure
 */
int lod_load_lmv_shards(const struct lu_env *env, struct lod_object *lo,
			struct lu_buf *buf, bool resize)
{
	struct lu_dirent	*ent	=
			(struct lu_dirent *)lod_env_info(env)->lti_key;
	struct lod_device	*lod	= lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct dt_object	*obj	= dt_object_child(&lo->ldo_obj);
	struct lmv_mds_md_v1	*lmv1	= buf->lb_buf;
	struct dt_it		*it;
	const struct dt_it_ops	*iops;
	__u32			 stripes;
	__u32			 magic	= le32_to_cpu(lmv1->lmv_magic);
	size_t			 lmv1_size;
	int			 rc;
	ENTRY;

	if (magic != LMV_MAGIC_V1)
		RETURN(0);

	stripes = le32_to_cpu(lmv1->lmv_stripe_count);
	if (stripes < 1)
		RETURN(0);

	rc = lmv_mds_md_size(stripes, magic);
	if (rc < 0)
		RETURN(rc);
	lmv1_size = rc;
	if (buf->lb_len < lmv1_size) {
		struct lu_buf tbuf;

		if (!resize)
			RETURN(-ERANGE);

		tbuf = *buf;
		buf->lb_buf = NULL;
		buf->lb_len = 0;
		lu_buf_alloc(buf, lmv1_size);
		lmv1 = buf->lb_buf;
		if (lmv1 == NULL)
			RETURN(-ENOMEM);

		memcpy(buf->lb_buf, tbuf.lb_buf, tbuf.lb_len);
	}

	if (unlikely(!dt_try_as_dir(env, obj, true)))
		RETURN(-ENOTDIR);

	memset(&lmv1->lmv_stripe_fids[0], 0, stripes * sizeof(struct lu_fid));
	iops = &obj->do_index_ops->dio_it;
	it = iops->init(env, obj, LUDA_64BITHASH);
	if (IS_ERR(it))
		RETURN(PTR_ERR(it));

	rc = iops->load(env, it, 0);
	if (rc == 0)
		rc = iops->next(env, it);
	else if (rc > 0)
		rc = 0;

	while (rc == 0) {
		char		 name[FID_LEN + 2] = "";
		struct lu_fid	 fid;
		__u32		 index;
		int		 len;

		rc = iops->rec(env, it, (struct dt_rec *)ent, LUDA_64BITHASH);
		if (rc != 0)
			break;

		rc = -EIO;

		fid_le_to_cpu(&fid, &ent->lde_fid);
		ent->lde_namelen = le16_to_cpu(ent->lde_namelen);
		if (ent->lde_name[0] == '.') {
			if (ent->lde_namelen == 1)
				goto next;

			if (ent->lde_namelen == 2 && ent->lde_name[1] == '.')
				goto next;
		}

		len = scnprintf(name, sizeof(name),
				DFID":", PFID(&ent->lde_fid));
		/* The ent->lde_name is composed of ${FID}:${index} */
		if (ent->lde_namelen < len + 1 ||
		    memcmp(ent->lde_name, name, len) != 0) {
			CDEBUG_LIMIT(lod->lod_lmv_failout ? D_ERROR : D_INFO,
				     "%s: invalid shard name %.*s with the FID "DFID" for the striped directory "DFID", %s\n",
				     lod2obd(lod)->obd_name, ent->lde_namelen,
				     ent->lde_name, PFID(&fid),
				     PFID(lu_object_fid(&obj->do_lu)),
				     lod->lod_lmv_failout ? "failout" : "skip");

			if (lod->lod_lmv_failout)
				break;

			goto next;
		}

		index = 0;
		do {
			if (ent->lde_name[len] < '0' ||
			    ent->lde_name[len] > '9') {
				CDEBUG_LIMIT(lod->lod_lmv_failout ?
					     D_ERROR : D_INFO,
					     "%s: invalid shard name %.*s with the FID "DFID" for the striped directory "DFID", %s\n",
					     lod2obd(lod)->obd_name,
					     ent->lde_namelen,
					     ent->lde_name, PFID(&fid),
					     PFID(lu_object_fid(&obj->do_lu)),
					     lod->lod_lmv_failout ?
					     "failout" : "skip");

				if (lod->lod_lmv_failout)
					break;

				goto next;
			}

			index = index * 10 + ent->lde_name[len++] - '0';
		} while (len < ent->lde_namelen);

		if (len == ent->lde_namelen) {
			/* Out of LMV EA range. */
			if (index >= stripes) {
				CERROR("%s: the shard %.*s for the striped "
				       "directory "DFID" is out of the known "
				       "LMV EA range [0 - %u], failout\n",
				       lod2obd(lod)->obd_name, ent->lde_namelen,
				       ent->lde_name,
				       PFID(lu_object_fid(&obj->do_lu)),
				       stripes - 1);

				break;
			}

			/* The slot has been occupied. */
			if (!fid_is_zero(&lmv1->lmv_stripe_fids[index]) &&
			    !CFS_FAIL_CHECK(OBD_FAIL_LFSCK_BAD_SLAVE_NAME)) {
				struct lu_fid fid0;

				fid_le_to_cpu(&fid0,
					&lmv1->lmv_stripe_fids[index]);
				CERROR("%s: both the shard "DFID" and "DFID
				       " for the striped directory "DFID
				       " claim the same LMV EA slot at the "
				       "index %d, failout\n",
				       lod2obd(lod)->obd_name,
				       PFID(&fid0), PFID(&fid),
				       PFID(lu_object_fid(&obj->do_lu)), index);

				break;
			}

			/* stored as LE mode */
			lmv1->lmv_stripe_fids[index] = ent->lde_fid;

next:
			rc = iops->next(env, it);
		}
	}

	iops->put(env, it);
	iops->fini(env, it);

	RETURN(rc > 0 ? lmv_mds_md_size(stripes, magic) : rc);
}

/*
 * Implementation of dt_object_operations::do_index_try.
 *
 * see dt_object_operations::do_index_try() in the API description for details.
 */
static int lod_index_try(const struct lu_env *env, struct dt_object *dt,
			 const struct dt_index_features *feat)
{
	struct lod_object	*lo = lod_dt_obj(dt);
	struct dt_object	*next = dt_object_child(dt);
	int			rc;
	ENTRY;

	LASSERT(next->do_ops);
	LASSERT(next->do_ops->do_index_try);

	rc = lod_striping_load(env, lo);
	if (rc != 0)
		RETURN(rc);

	rc = next->do_ops->do_index_try(env, next, feat);
	if (rc != 0)
		RETURN(rc);

	if (lo->ldo_dir_stripe_count > 0) {
		int i;

		for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
			if (!lo->ldo_stripe[i])
				continue;
			if (!dt_object_exists(lo->ldo_stripe[i]))
				continue;
			rc = lo->ldo_stripe[i]->do_ops->do_index_try(env,
						lo->ldo_stripe[i], feat);
			if (rc != 0)
				RETURN(rc);
		}
		smp_wmb();	/* pairs with dt_try_as_dir() */
		dt->do_index_ops = &lod_striped_index_ops;
	} else {
		smp_wmb();	/* as above */
		dt->do_index_ops = &lod_index_ops;
	}

	RETURN(rc);
}

/*
 * Implementation of dt_object_operations::do_read_lock.
 *
 * see dt_object_operations::do_read_lock() in the API description for details.
 */
static void lod_read_lock(const struct lu_env *env, struct dt_object *dt,
			  unsigned role)
{
	dt_read_lock(env, dt_object_child(dt), role);
}

/*
 * Implementation of dt_object_operations::do_write_lock.
 *
 * see dt_object_operations::do_write_lock() in the API description for
 * details.
 */
static void lod_write_lock(const struct lu_env *env, struct dt_object *dt,
			   unsigned role)
{
	dt_write_lock(env, dt_object_child(dt), role);
}

/*
 * Implementation of dt_object_operations::do_read_unlock.
 *
 * see dt_object_operations::do_read_unlock() in the API description for
 * details.
 */
static void lod_read_unlock(const struct lu_env *env, struct dt_object *dt)
{
	dt_read_unlock(env, dt_object_child(dt));
}

/*
 * Implementation of dt_object_operations::do_write_unlock.
 *
 * see dt_object_operations::do_write_unlock() in the API description for
 * details.
 */
static void lod_write_unlock(const struct lu_env *env, struct dt_object *dt)
{
	dt_write_unlock(env, dt_object_child(dt));
}

/*
 * Implementation of dt_object_operations::do_write_locked.
 *
 * see dt_object_operations::do_write_locked() in the API description for
 * details.
 */
static int lod_write_locked(const struct lu_env *env, struct dt_object *dt)
{
	return dt_write_locked(env, dt_object_child(dt));
}

/*
 * Implementation of dt_object_operations::do_attr_get.
 *
 * see dt_object_operations::do_attr_get() in the API description for details.
 */
static int lod_attr_get(const struct lu_env *env,
			struct dt_object *dt,
			struct lu_attr *attr)
{
	struct lod_object *lo = lod_dt_obj(dt);
	int rc;

	/* Note: for striped directory, client will merge attributes
	 * from all of the sub-stripes see lmv_merge_attr(), and there
	 * no MDD logic depend on directory nlink/size/time, so we can
	 * always use master inode nlink and size for now. */
	attr->la_valid &= ~LA_FLR_STATE;
	rc = dt_attr_get(env, dt_object_child(dt), attr);

	/* The FLR state is known while the file layout is cached, or from
	 * the last read of the layout xattr.  It is read without
	 * ldo_layout_mutex, so it is only a hint.
	 */
	if (rc == 0 && S_ISREG(lo->ldo_obj.do_lu.lo_header->loh_attr)) {
		__u16 hint = READ_ONCE(lo->ldo_flr_hint);

		if (lo->ldo_comp_cached) {
			attr->la_flr_state = lo->ldo_flr_state &
					     LCM_FL_FLR_MASK;
			attr->la_valid |= LA_FLR_STATE;
		} else if (hint & LOD_FLR_HINT_VALID) {
			attr->la_flr_state = hint & LCM_FL_FLR_MASK;
			attr->la_valid |= LA_FLR_STATE;
		}
	}

	return rc;
}

void lod_adjust_stripe_size(struct lod_layout_component *comp,
			    __u32 def_stripe_size)
{
	__u64 comp_end = comp->llc_extent.e_end;

	/* Choose stripe size if not set. Note that default stripe size can't
	 * be used as is, because it must be multiplier of given component end.
	 *  - first check if default stripe size can be used
	 *  - if not than select the lowest set bit from component end and use
	 *    that value as stripe size
	 */
	if (!comp->llc_stripe_size) {
		if (comp_end == LUSTRE_EOF || !(comp_end % def_stripe_size))
			comp->llc_stripe_size = def_stripe_size;
		else
			comp->llc_stripe_size = comp_end & ~(comp_end - 1);
	} else {
		if (comp_end != LUSTRE_EOF &&
		    comp_end & (LOV_MIN_STRIPE_SIZE - 1)) {
			CWARN("Component end %llu is not a multiple of min size %u\n",
			      comp_end, LOV_MIN_STRIPE_SIZE);
			comp_end = round_up(comp_end, LOV_MIN_STRIPE_SIZE);
		}
		/* check stripe size is multiplier of comp_end */
		if (comp_end != LUSTRE_EOF &&
		    comp_end != comp->llc_extent.e_start &&
		    comp_end % comp->llc_stripe_size) {
			/* fix that even for defined stripe size but warn
			 * about the problem, that must not happen
			 */
			CWARN("Component end %llu is not aligned by the stripe size %u\n",
			      comp_end, comp->llc_stripe_size);
			comp->llc_stripe_size = comp_end & ~(comp_end - 1);
		}
	}
}

static inline void lod_adjust_stripe_info(struct lod_layout_component *comp,
					  struct lov_desc *desc,
					  int append_stripes)
{
	if (!(comp->llc_pattern & LOV_PATTERN_MDT)) {
		if (append_stripes) {
			comp->llc_stripe_count = append_stripes;
		} else if (!comp->llc_stripe_count) {
			comp->llc_stripe_count =
				desc->ld_default_stripe_count;
		}
	}

	lod_adjust_stripe_size(comp, desc->ld_default_stripe_size);
}

int lod_obj_for_each_stripe(const struct lu_env *env, struct lod_object *lo,
			    struct thandle *th,
			    struct lod_obj_stripe_cb_data *data)
{
	struct lod_layout_component *lod_comp;
	int i, j, rc = 0;
	ENTRY;

	mutex_lock(&lo->ldo_layout_mutex);
	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		lod_comp = &lo->ldo_comp_entries[i];

		if (lod_comp->llc_magic == LOV_MAGIC_FOREIGN)
			continue;

		if (lod_comp->llc_stripe == NULL)
			continue;

		/* has stripe but not inited yet, this component has been
		 * declared to be created, but hasn't created yet.
		 */
		if (!lod_comp_inited(lod_comp) && !data->locd_declare)
			continue;

		if (data->locd_comp_skip_cb &&
		    data->locd_comp_skip_cb(env, lo, i, data))
			continue;

		if (data->locd_comp_cb) {
			rc = data->locd_comp_cb(env, lo, i, data);
			if (rc)
				GOTO(unlock, rc);
		}

		/* could used just to do sth about component, not each
		 * stripes
		 */
		if (!data->locd_stripe_cb)
			continue;

		LASSERT(lod_comp->llc_stripe_count > 0);
		for (j = 0; j < lod_comp->llc_stripe_count; j++) {
			struct dt_object *dt = lod_comp->llc_stripe[j];

			if (dt == NULL)
				continue;
			rc = data->locd_stripe_cb(env, lo, dt, th, i, j, data);
			if (rc != 0)
				GOTO(unlock, rc);
		}
	}
unlock:
	mutex_unlock(&lo->ldo_layout_mutex);
	RETURN(rc);
}

static inline int
lod_obj_stripe_attr_set_cb(const struct lu_env *env, struct lod_object *lo,
			   struct dt_object *dt, struct thandle *th,
			   int comp_idx, int stripe_idx,
			   struct lod_obj_stripe_cb_data *data)
{
	if (data->locd_declare)
		return lod_sub_declare_attr_set(env, dt, data->locd_attr, th);

	if (data->locd_attr->la_valid & LA_LAYOUT_VERSION) {
		CDEBUG(D_LAYOUT, DFID": set layout version: %u, comp_idx: %d\n",
		       PFID(lu_object_fid(&dt->do_lu)),
		       data->locd_attr->la_layout_version, comp_idx);
	}

	return lod_sub_attr_set(env, dt, data->locd_attr, th);
}

/*
 * Implementation of dt_object_operations::do_declare_attr_set.
 *
 * If the object is striped, then apply the changes to all the stripes.
 *
 * \see dt_object_operations::do_declare_attr_set() in the API description
 * for details.
 */
static int lod_declare_attr_set(const struct lu_env *env,
				struct dt_object *dt,
				const struct lu_attr *attr,
				struct thandle *th)
{
	struct dt_object  *next = dt_object_child(dt);
	struct lod_object *lo = lod_dt_obj(dt);
	int                rc, i;
	ENTRY;

	/*
	 * declare setattr on the local object
	 */
	rc = lod_sub_declare_attr_set(env, next, attr, th);
	if (rc)
		RETURN(rc);

	/* osp_declare_attr_set() ignores all attributes other than
	 * UID, GID, PROJID, and size, and osp_attr_set() ignores all
	 * but UID, GID and PROJID. Declaration of size attr setting
	 * happens through lod_declare_init_size(), and not through
	 * this function. Therefore we need not load striping unless
	 * ownership is changing.  This should save memory and (we hope)
	 * speed up rename().
	 */
	if (!S_ISDIR(dt->do_lu.lo_header->loh_attr)) {
		if (!(attr->la_valid & LA_REMOTE_ATTR_SET))
			RETURN(rc);

		if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_BAD_OWNER))
			RETURN(0);
	} else {
		if (!(attr->la_valid & (LA_UID | LA_GID | LA_PROJID | LA_MODE |
					LA_ATIME | LA_MTIME | LA_CTIME |
					LA_FLAGS)))
			RETURN(rc);
	}
	/*
	 * load striping information, notice we don't do this when object
	 * is being initialized as we don't need this information till
	 * few specific cases like destroy, chown
	 */
	rc = lod_striping_load(env, lo);
	if (rc)
		RETURN(rc);

	if (!lod_obj_is_striped(dt))
		RETURN(0);

	/*
	 * if object is striped declare changes on the stripes
	 */
	if (S_ISDIR(dt->do_lu.lo_header->loh_attr)) {
		LASSERT(lo->ldo_stripe);
		for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
			if (lo->ldo_stripe[i] == NULL)
				continue;
			if (!dt_object_exists(lo->ldo_stripe[i]))
				continue;
			rc = lod_sub_declare_attr_set(env, lo->ldo_stripe[i],
						      attr, th);
			if (rc != 0)
				RETURN(rc);
		}
	} else {
		struct lod_obj_stripe_cb_data data = { { 0 } };

		data.locd_attr = attr;
		data.locd_declare = true;
		data.locd_stripe_cb = lod_obj_stripe_attr_set_cb;
		rc = lod_obj_for_each_stripe(env, lo, th, &data);
	}

	if (rc)
		RETURN(rc);

	if (!dt_object_exists(next) || dt_object_remote(next) ||
	    !S_ISREG(attr->la_mode))
		RETURN(0);

	if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_STRIPE)) {
		rc = lod_sub_declare_xattr_del(env, next, XATTR_NAME_LOV, th);
		RETURN(rc);
	}

	if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_CHANGE_STRIPE) ||
	    CFS_FAIL_CHECK(OBD_FAIL_LFSCK_BAD_PFL_RANGE)) {
		struct lod_thread_info *info = lod_env_info(env);
		struct lu_buf *buf = &info->lti_buf;

		*buf = info->lti_ea_buf;
		rc = lod_sub_declare_xattr_set(env, next, buf, XATTR_NAME_LOV,
					       LU_XATTR_REPLACE, th);
	}

	RETURN(rc);
}

/*
 * Implementation of dt_object_operations::do_attr_set.
 *
 * If the object is striped, then apply the changes to all or subset of
 * the stripes depending on the object type and specific attributes.
 *
 * \see dt_object_operations::do_attr_set() in the API description for details.
 */
static int lod_attr_set(const struct lu_env *env,
			struct dt_object *dt,
			const struct lu_attr *attr,
			struct thandle *th)
{
	struct dt_object	*next = dt_object_child(dt);
	struct lod_object	*lo = lod_dt_obj(dt);
	int			rc, i;
	ENTRY;

	/*
	 * apply changes to the local object
	 */
	rc = lod_sub_attr_set(env, next, attr, th);
	if (rc)
		RETURN(rc);

	if (!S_ISDIR(dt->do_lu.lo_header->loh_attr)) {
		if (!(attr->la_valid & LA_REMOTE_ATTR_SET))
			RETURN(rc);

		if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_BAD_OWNER))
			RETURN(0);
	} else {
		if (!(attr->la_valid & (LA_UID | LA_GID | LA_MODE | LA_PROJID |
					LA_ATIME | LA_MTIME | LA_CTIME |
					LA_FLAGS)))
			RETURN(rc);
	}

	/* FIXME: a tricky case in the code path of mdd_layout_change():
	 * the in-memory striping information has been freed in lod_xattr_set()
	 * due to layout change. It has to load stripe here again. It only
	 * changes flags of layout so declare_attr_set() is still accurate */
	rc = lod_striping_load(env, lo);
	if (rc)
		RETURN(rc);

	if (!lod_obj_is_striped(dt))
		RETURN(0);

	/*
	 * if object is striped, apply changes to all the stripes
	 */
	if (S_ISDIR(dt->do_lu.lo_header->loh_attr)) {
		LASSERT(lo->ldo_stripe);
		for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
			if (unlikely(lo->ldo_stripe[i] == NULL))
				continue;

			if ((dt_object_exists(lo->ldo_stripe[i]) == 0))
				continue;

			rc = lod_sub_attr_set(env, lo->ldo_stripe[i], attr, th);
			if (rc != 0)
				break;
		}
	} else {
		struct lod_obj_stripe_cb_data data = { { 0 } };

		data.locd_attr = attr;
		data.locd_declare = false;
		data.locd_stripe_cb = lod_obj_stripe_attr_set_cb;
		rc = lod_obj_for_each_stripe(env, lo, th, &data);
	}

	if (rc)
		RETURN(rc);

	if (!dt_object_exists(next) || dt_object_remote(next) ||
	    !S_ISREG(attr->la_mode))
		RETURN(0);

	if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_STRIPE)) {
		rc = lod_sub_xattr_del(env, next, XATTR_NAME_LOV, th);
		RETURN(rc);
	}

	if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_CHANGE_STRIPE)) {
		struct lod_thread_info *info = lod_env_info(env);
		struct lu_buf *buf = &info->lti_buf;
		struct ost_id *oi = &info->lti_ostid;
		struct lu_fid *fid = &info->lti_fid;
		struct lov_mds_md_v1 *lmm;
		struct lov_ost_data_v1 *objs;
		__u32 magic;

		rc = lod_get_lov_ea(env, lo);
		if (rc <= 0)
			RETURN(rc);

		*buf = info->lti_ea_buf;
		lmm = buf->lb_buf;
		magic = le32_to_cpu(lmm->lmm_magic);
		if (magic == LOV_MAGIC_COMP_V1 || magic == LOV_MAGIC_SEL) {
			struct lov_comp_md_v1 *lcm = buf->lb_buf;
			struct lov_comp_md_entry_v1 *lcme =
						&lcm->lcm_entries[0];

			lmm = buf->lb_buf + le32_to_cpu(lcme->lcme_offset);
			magic = le32_to_cpu(lmm->lmm_magic);
		}

		if (magic == LOV_MAGIC_V1)
			objs = &(lmm->lmm_objects[0]);
		else
			objs = &((struct lov_mds_md_v3 *)lmm)->lmm_objects[0];
		ostid_le_to_cpu(&objs->l_ost_oi, oi);
		ostid_to_fid(fid, oi, le32_to_cpu(objs->l_ost_idx));
		fid->f_oid--;
		fid_to_ostid(fid, oi);
		ostid_cpu_to_le(oi, &objs->l_ost_oi);

		rc = lod_sub_xattr_set(env, next, buf, XATTR_NAME_LOV,
				       LU_XATTR_REPLACE, th);
	} else if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_BAD_PFL_RANGE)) {
		struct lod_thread_info *info = lod_env_info(env);
		struct lu_buf *buf = &info->lti_buf;
		struct lov_comp_md_v1 *lcm;
		struct lov_comp_md_entry_v1 *lcme;

		rc = lod_get_lov_ea(env, lo);
		if (rc <= 0)
			RETURN(rc);

		*buf = info->lti_ea_buf;
		lcm = buf->lb_buf;
		if (le32_to_cpu(lcm->lcm_magic) != LOV_MAGIC_COMP_V1 &&
		    le32_to_cpu(lcm->lcm_magic) != LOV_MAGIC_SEL)
			RETURN(-EINVAL);

		le32_add_cpu(&lcm->lcm_layout_gen, 1);
		lcme = &lcm->lcm_entries[0];
		le64_add_cpu(&lcme->lcme_extent.e_start, 1);
		le64_add_cpu(&lcme->lcme_extent.e_end, -1);

		rc = lod_sub_xattr_set(env, next, buf, XATTR_NAME_LOV,
				       LU_XATTR_REPLACE, th);
	}

	RETURN(rc);
}

/**
 * lod_flr_hint_set() - remember the FLR state of a layout xattr just read
 * @lo: regular file object
 * @lcm: layout xattr
 * @len: length of the layout xattr
 *
 * The MDT reads the layout xattr of a file on open without LOD parsing it,
 * so remember its FLR state for lod_attr_get().  This saves a second read of
 * the layout to check for a stale mirror on close (LU-20852).
 */
static void lod_flr_hint_set(struct lod_object *lo,
			     const struct lov_comp_md_v1 *lcm, int len)
{
	__u16 hint = LOD_FLR_HINT_VALID;

	if (lo->ldo_comp_cached || len < (int)sizeof(lcm->lcm_magic))
		return;

	if (lcm->lcm_magic == cpu_to_le32(LOV_MAGIC_COMP_V1)) {
		if (len < (int)sizeof(*lcm))
			return;
		/* as lod_parse_striping() does */
		if (le16_to_cpu(lcm->lcm_mirror_count) > 0)
			hint |= le16_to_cpu(lcm->lcm_flags) & LCM_FL_FLR_MASK;
	}
	WRITE_ONCE(lo->ldo_flr_hint, hint);
}

/*
 * Implementation of dt_object_operations::do_xattr_get.
 *
 * If LOV EA is requested from the root object and it's not
 * found, then return default striping for the filesystem.
 *
 * \see dt_object_operations::do_xattr_get() in the API description for details.
 */
static int lod_xattr_get(const struct lu_env *env, struct dt_object *dt,
			 struct lu_buf *buf, const char *name)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_device *dev = lu2lod_dev(dt->do_lu.lo_dev);
	int is_root;
	int rc;
	ENTRY;

	rc = dt_xattr_get(env, dt_object_child(dt), buf, name);
	if (strcmp(name, XATTR_NAME_LMV) == 0) {
		struct lmv_mds_md_v1	*lmv1;
		struct lmv_foreign_md	*lfm;
		int			 rc1 = 0;

		if (rc > (typeof(rc))sizeof(*lmv1))
			RETURN(rc);

		/* short (<= sizeof(struct lmv_mds_md_v1)) foreign LMV case */
		/* XXX empty foreign LMV is not allowed */
		if (rc <= offsetof(typeof(*lfm), lfm_value))
			RETURN(rc = rc > 0 ? -EINVAL : rc);

		if (buf->lb_buf == NULL || buf->lb_len == 0) {
			BUILD_BUG_ON(sizeof(*lmv1) > sizeof(info->lti_key));

			/* lti_buf is large enough for *lmv1 or a short
			 * (<= sizeof(struct lmv_mds_md_v1)) foreign LMV
			 */
			info->lti_buf.lb_buf = info->lti_key;
			info->lti_buf.lb_len = sizeof(*lmv1);
			rc = dt_xattr_get(env, dt_object_child(dt),
					  &info->lti_buf, name);
			if (unlikely(rc <= offsetof(typeof(*lfm),
						    lfm_value)))
				RETURN(rc = rc > 0 ? -EINVAL : rc);

			lfm = info->lti_buf.lb_buf;
			if (le32_to_cpu(lfm->lfm_magic) == LMV_MAGIC_FOREIGN)
				RETURN(rc);

			if (unlikely(rc != sizeof(*lmv1)))
				RETURN(rc = rc > 0 ? -EINVAL : rc);

			lmv1 = info->lti_buf.lb_buf;
			/* The on-disk LMV EA only contains header, but the
			 * returned LMV EA size should contain the space for
			 * the FIDs of all shards of the striped directory. */
			if (le32_to_cpu(lmv1->lmv_magic) == LMV_MAGIC_V1)
				rc = lmv_mds_md_size(
					le32_to_cpu(lmv1->lmv_stripe_count),
					le32_to_cpu(lmv1->lmv_magic));
		} else {
			lmv1 = buf->lb_buf;
			if (le32_to_cpu(lmv1->lmv_magic) != LMV_MAGIC_V1)
				RETURN(rc);

			if (rc != sizeof(*lmv1))
				RETURN(rc = rc > 0 ? -EINVAL : rc);

			/* fail_val is the top byte of the hash flags << 16 |
			 * migrate offset, only the LMV returned is changed
			 */
			if (CFS_FAIL_CHECK(OBD_FAIL_MIGRATE_BAD_OFFSET)) {
				lmv1->lmv_hash_type |= cpu_to_le32(
					((__u32)cfs_fail_val << 8) &
					LMV_HASH_FLAG_LAYOUT_CHANGE);
				lmv1->lmv_migrate_offset =
					cpu_to_le32(cfs_fail_val & 0xffff);
				lmv1->lmv_migrate_hash = lmv1->lmv_hash_type &
					cpu_to_le32(LMV_HASH_TYPE_MASK);
			}

			rc1 = lod_load_lmv_shards(env, lod_dt_obj(dt),
						  buf, false);
		}

		RETURN(rc = rc1 != 0 ? rc1 : rc);
	}

	if ((rc > 0) && buf->lb_buf && strcmp(name, XATTR_NAME_LOV) == 0) {
		struct lov_comp_md_v1 *lcm = buf->lb_buf;

		if (lcm->lcm_magic == cpu_to_le32(LOV_MAGIC_SEL))
			lcm->lcm_magic = cpu_to_le32(LOV_MAGIC_COMP_V1);
		if (lcm->lcm_magic == cpu_to_le32(LOV_MAGIC_COMP_V1))
			lod_lovea_scrub(lcm, rc);
		if (S_ISREG(dt->do_lu.lo_header->loh_attr))
			lod_flr_hint_set(lod_dt_obj(dt), lcm, rc);
	}

	if (rc != -ENODATA || !S_ISDIR(dt->do_lu.lo_header->loh_attr & S_IFMT))
		RETURN(rc);

	/*
	 * XXX: Only used by lfsck
	 *
	 * lod returns default striping on the real root of the device
	 * this is like the root stores default striping for the whole
	 * filesystem. historically we've been using a different approach
	 * and store it in the config.
	 */
	dt_root_get(env, dev->lod_child, &info->lti_fid);
	is_root = lu_fid_eq(&info->lti_fid, lu_object_fid(&dt->do_lu));

	if (is_root && strcmp(XATTR_NAME_LOV, name) == 0) {
		struct lov_user_md *lum = buf->lb_buf;
		struct lov_desc *desc = &dev->lod_ost_descs.ltd_lov_desc;

		if (buf->lb_buf == NULL) {
			rc = sizeof(*lum);
		} else if (buf->lb_len >= sizeof(*lum)) {
			lum->lmm_magic = cpu_to_le32(LOV_USER_MAGIC_V1);
			lmm_oi_set_seq(&lum->lmm_oi, FID_SEQ_LOV_DEFAULT);
			lmm_oi_set_id(&lum->lmm_oi, 0);
			lmm_oi_cpu_to_le(&lum->lmm_oi, &lum->lmm_oi);
			lum->lmm_pattern = cpu_to_le32(desc->ld_pattern);
			lum->lmm_stripe_size = cpu_to_le32(
						desc->ld_default_stripe_size);
			lum->lmm_stripe_count = cpu_to_le16(
						desc->ld_default_stripe_count);
			lum->lmm_stripe_offset = cpu_to_le16(
						desc->ld_default_stripe_offset);
			rc = sizeof(*lum);
		} else {
			rc = -ERANGE;
		}
	}

	RETURN(rc);
}

/**
 * lod_verify_md_striping() - Verify LVM EA.
 * @lod: lod device
 * @lum: a buffer storing LMV EA to verify
 *
 * Checks that the magic of the stripe is sane.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_verify_md_striping(struct lod_device *lod,
				  const struct lmv_user_md_v1 *lum)
{
	if (unlikely(le32_to_cpu(lum->lum_magic) != LMV_USER_MAGIC)) {
		CERROR("%s: invalid lmv_user_md: magic = %x, "
		       "stripe_offset = %d, stripe_count = %u: rc = %d\n",
		       lod2obd(lod)->obd_name, le32_to_cpu(lum->lum_magic),
		       (int)le32_to_cpu(lum->lum_stripe_offset),
		       le32_to_cpu(lum->lum_stripe_count), -EINVAL);
		return -EINVAL;
	}

	return 0;
}

/**
 * lod_prep_slave_lmv_md() - Initialize LMV EA for a slave.
 * @master_lmv: a buffer containing master's EA
 * @slave_lmv: a buffer where slave's EA will be stored [out]
 *
 * Initialize slave's LMV EA from the master's LMV EA.
 */
static void lod_prep_slave_lmv_md(struct lmv_mds_md_v1 *slave_lmv,
				  const struct lmv_mds_md_v1 *master_lmv)
{
	*slave_lmv = *master_lmv;
	slave_lmv->lmv_magic = cpu_to_le32(LMV_MAGIC_STRIPE);
}

/**
 * lod_prep_lmv_md() - Generate LMV EA.
 * @env: execution environment
 * @dt: object
 * @lmv_buf: buffer storing generated LMV EA
 *
 * Generate LMV EA from the object passed as \a dt. The object must have
 * the stripes created and initialized.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_prep_lmv_md(const struct lu_env *env, struct dt_object *dt,
			   struct lu_buf *lmv_buf)
{
	struct lod_thread_info	*info = lod_env_info(env);
	struct lod_device	*lod = lu2lod_dev(dt->do_lu.lo_dev);
	struct lod_object	*lo = lod_dt_obj(dt);
	struct lmv_mds_md_v1	*lmm1;
	int			stripe_count;
	int			type = LU_SEQ_RANGE_ANY;
	int			rc;
	__u32			mdtidx;
	ENTRY;

	if (unlikely(!lo->ldo_dir_striped || lo->ldo_dir_stripe_count <= 0)) {
		rc = -EINVAL;
		CERROR("%s: "DFID" is not striped: count %d hash %#x: rc = %d\n",
		       dt->do_lu.lo_dev->ld_obd->obd_name,
		       PFID(lu_object_fid(&dt->do_lu)),
		       lo->ldo_dir_stripe_count, lo->ldo_dir_hash_type, rc);
		RETURN(rc);
	}
	stripe_count = lo->ldo_dir_stripe_count;
	/* Only store the LMV EA heahder on the disk. */
	if (info->lti_ea_store_size < sizeof(*lmm1)) {
		rc = lod_ea_store_resize(info, sizeof(*lmm1));
		if (rc != 0)
			RETURN(rc);
	} else {
		memset(info->lti_ea_store, 0, sizeof(*lmm1));
	}

	lmm1 = (struct lmv_mds_md_v1 *)info->lti_ea_buf.lb_buf;
	memset(lmm1, 0, sizeof(*lmm1));
	lmm1->lmv_magic = cpu_to_le32(LMV_MAGIC);
	lmm1->lmv_stripe_count = cpu_to_le32(stripe_count);
	lmm1->lmv_hash_type = cpu_to_le32(lo->ldo_dir_hash_type);
	lmm1->lmv_layout_version = cpu_to_le32(lo->ldo_dir_layout_version);
	if (lod_is_layout_changing(lo)) {
		lmm1->lmv_migrate_hash = cpu_to_le32(lo->ldo_dir_migrate_hash);
		lmm1->lmv_migrate_offset =
			cpu_to_le32(lo->ldo_dir_migrate_offset);
	}
	rc = lod_fld_lookup(env, lod, lu_object_fid(&dt->do_lu),
			    &mdtidx, &type);
	if (rc != 0)
		RETURN(rc);

	lmm1->lmv_master_mdt_index = cpu_to_le32(mdtidx);
	lmv_buf->lb_buf = info->lti_ea_buf.lb_buf;
	lmv_buf->lb_len = sizeof(*lmm1);

	RETURN(rc);
}

/**
 * lod_parse_dir_striping() - Create in-core represenation for a striped
 * directory.
 * @env: execution environment
 * @lo: lod object
 * @buf: buffer containing LMV EA
 *
 * Parse the buffer containing LMV EA and instantiate LU objects
 * representing the stripe objects. The pointers to the objects are
 * stored in ldo_stripe field of \a lo. This function is used when
 * we need to access an already created object (i.e. load from a disk).
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
int lod_parse_dir_striping(const struct lu_env *env, struct lod_object *lo,
			   const struct lu_buf *buf)
{
	struct lod_thread_info	*info = lod_env_info(env);
	struct lod_device	*lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_tgt_descs	*ltd = &lod->lod_mdt_descs;
	struct dt_object	**stripe;
	union lmv_mds_md	*lmm = buf->lb_buf;
	struct lmv_mds_md_v1	*lmv1 = &lmm->lmv_md_v1;
	struct lu_fid		*fid = &info->lti_fid;
	unsigned int		i;
	int			rc = 0;
	ENTRY;

	LASSERT(mutex_is_locked(&lo->ldo_layout_mutex));

	/* XXX may be useless as not called for foreign LMV ?? */
	if (le32_to_cpu(lmv1->lmv_magic) == LMV_MAGIC_FOREIGN)
		RETURN(0);

	if (le32_to_cpu(lmv1->lmv_magic) == LMV_MAGIC_STRIPE) {
		lo->ldo_dir_layout_version =
					le32_to_cpu(lmv1->lmv_layout_version);
		lo->ldo_dir_slave_stripe = 1;
		RETURN(0);
	}

	if (!lmv_is_sane(lmv1))
		RETURN(-EINVAL);

	LASSERT(lo->ldo_stripe == NULL);
	OBD_ALLOC_PTR_ARRAY(stripe, le32_to_cpu(lmv1->lmv_stripe_count));
	if (stripe == NULL)
		RETURN(-ENOMEM);

	for (i = 0; i < le32_to_cpu(lmv1->lmv_stripe_count); i++) {
		struct dt_device	*tgt_dt;
		struct dt_object	*dto;
		int			type = LU_SEQ_RANGE_ANY;
		__u32			idx;

		fid_le_to_cpu(fid, &lmv1->lmv_stripe_fids[i]);
		if (!fid_is_sane(fid)) {
			stripe[i] = NULL;
			continue;
		}

		rc = lod_fld_lookup(env, lod, fid, &idx, &type);
		if (rc != 0)
			GOTO(out, rc);

		if (idx == lod2lu_dev(lod)->ld_site->ld_seq_site->ss_node_id) {
			tgt_dt = lod->lod_child;
		} else {
			struct lod_tgt_desc	*tgt;

			tgt = LTD_TGT(ltd, idx);
			if (tgt == NULL)
				GOTO(out, rc = -ESTALE);
			tgt_dt = tgt->ltd_tgt;
		}

		dto = dt_locate_at(env, tgt_dt, fid,
				  lo->ldo_obj.do_lu.lo_dev->ld_site->ls_top_dev,
				  NULL);
		if (IS_ERR(dto))
			GOTO(out, rc = PTR_ERR(dto));

		stripe[i] = dto;
	}
out:
	lo->ldo_stripe = stripe;
	lo->ldo_is_foreign = 0;
	lo->ldo_dir_stripe_count = le32_to_cpu(lmv1->lmv_stripe_count);
	lo->ldo_dir_stripes_allocated = le32_to_cpu(lmv1->lmv_stripe_count);
	lo->ldo_dir_layout_version = le32_to_cpu(lmv1->lmv_layout_version);
	lo->ldo_dir_migrate_offset = le32_to_cpu(lmv1->lmv_migrate_offset);
	lo->ldo_dir_migrate_hash = le32_to_cpu(lmv1->lmv_migrate_hash);
	lo->ldo_dir_hash_type = le32_to_cpu(lmv1->lmv_hash_type);
	if (rc != 0)
		lod_striping_free_nolock(env, lo);

	RETURN(rc);
}

/**
 * lod_dir_declare_create_stripes() - Declare create a striped directory.
 * @env: execution environment
 * @dt: object
 * @attr: attributes to initialize the objects with
 * @dof: type of objects to be created
 * @th: transaction handle
 *
 * Declare creating a striped directory with a given stripe pattern on the
 * specified MDTs. A striped directory is represented as a regular directory
 * - an index listing all the stripes. The stripes point back to the master
 * object with ".." and LinkEA. The master object gets LMV EA which
 * identifies it as a striped directory. The function allocates FIDs
 * for all stripes.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_dir_declare_create_stripes(const struct lu_env *env,
					  struct dt_object *dt,
					  struct lu_attr *attr,
					  struct dt_object_format *dof,
					  struct thandle *th)
{
	struct lod_thread_info	*info = lod_env_info(env);
	struct lu_buf		lmv_buf;
	struct lu_buf		slave_lmv_buf;
	struct lmv_mds_md_v1	*lmm;
	struct lmv_mds_md_v1	*slave_lmm = NULL;
	struct dt_insert_rec	*rec = &info->lti_dt_rec;
	struct lod_object	*lo = lod_dt_obj(dt);
	int			rc;
	__u32			i;
	ENTRY;

	rc = lod_prep_lmv_md(env, dt, &lmv_buf);
	if (rc != 0)
		GOTO(out, rc);
	lmm = lmv_buf.lb_buf;

	OBD_ALLOC_PTR(slave_lmm);
	if (slave_lmm == NULL)
		GOTO(out, rc = -ENOMEM);

	lod_prep_slave_lmv_md(slave_lmm, lmm);
	slave_lmv_buf.lb_buf = slave_lmm;
	slave_lmv_buf.lb_len = sizeof(*slave_lmm);

	if (!dt_try_as_dir(env, dt_object_child(dt), false))
		GOTO(out, rc = -EINVAL);

	rec->rec_type = S_IFDIR;
	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		struct dt_object	*dto = lo->ldo_stripe[i];
		char			*stripe_name = info->lti_key;
		struct lu_name		*sname;
		struct linkea_data	 ldata		= { NULL };
		struct lu_buf		linkea_buf;

		/* OBD_FAIL_MDS_STRIPE_FID may leave stripe uninitialized */
		if (!dto)
			continue;

		/* directory split skip create for existing stripes */
		if (!(lod_is_splitting(lo) && i < lo->ldo_dir_split_offset)) {
			rc = lod_sub_declare_create(env, dto, attr, NULL, dof,
						    th);
			if (rc != 0)
				GOTO(out, rc);

			if (!dt_try_as_dir(env, dto, false))
				GOTO(out, rc = -EINVAL);

			rc = lod_sub_declare_ref_add(env, dto, th);
			if (rc != 0)
				GOTO(out, rc);

			rec->rec_fid = lu_object_fid(&dto->do_lu);
			rc = lod_sub_declare_insert(env, dto,
						    (const struct dt_rec *)rec,
						    (const struct dt_key *)dot,
						    th);
			if (rc != 0)
				GOTO(out, rc);

			/* master stripe FID will be put to .. */
			rec->rec_fid = lu_object_fid(&dt->do_lu);
			rc = lod_sub_declare_insert(env, dto,
						  (const struct dt_rec *)rec,
						  (const struct dt_key *)dotdot,
						  th);
			if (rc != 0)
				GOTO(out, rc);

			if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_BAD_SLAVE_NAME) &&
			    cfs_fail_val == i)
				snprintf(stripe_name, sizeof(info->lti_key),
					 DFID":%u",
					 PFID(lu_object_fid(&dto->do_lu)),
					 i + 1);
			else
				snprintf(stripe_name, sizeof(info->lti_key),
					 DFID":%u",
					 PFID(lu_object_fid(&dto->do_lu)), i);

			sname = lod_name_get(env, stripe_name,
					     strlen(stripe_name));
			rc = linkea_links_new(&ldata, &info->lti_linkea_buf,
					      sname, lu_object_fid(&dt->do_lu));
			if (rc != 0)
				GOTO(out, rc);

			linkea_buf.lb_buf = ldata.ld_buf->lb_buf;
			linkea_buf.lb_len = ldata.ld_leh->leh_len;
			rc = lod_sub_declare_xattr_set(env, dto, &linkea_buf,
						       XATTR_NAME_LINK, 0, th);
			if (rc != 0)
				GOTO(out, rc);

			rec->rec_fid = lu_object_fid(&dto->do_lu);
			rc = lod_sub_declare_insert(env, dt_object_child(dt),
					(const struct dt_rec *)rec,
					(const struct dt_key *)stripe_name, th);
			if (rc != 0)
				GOTO(out, rc);

			rc = lod_sub_declare_ref_add(env, dt_object_child(dt),
						     th);
			if (rc != 0)
				GOTO(out, rc);
		}

		if (!CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_SLAVE_LMV) ||
		    cfs_fail_val != i) {
			if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_BAD_SLAVE_LMV) &&
			    cfs_fail_val == i)
				slave_lmm->lmv_master_mdt_index =
							cpu_to_le32(i + 1);
			else
				slave_lmm->lmv_master_mdt_index =
							cpu_to_le32(i);
			rc = lod_sub_declare_xattr_set(env, dto, &slave_lmv_buf,
						       XATTR_NAME_LMV, 0, th);
			if (rc != 0)
				GOTO(out, rc);
		}
	}

	rc = lod_sub_declare_xattr_set(env, dt_object_child(dt),
				       &lmv_buf, XATTR_NAME_LMV, 0, th);
	if (rc != 0)
		GOTO(out, rc);
out:
	OBD_FREE_PTR(slave_lmm);

	RETURN(rc);
}

/**
 * lod_mdt_alloc_specific() - Allocate a striping on a predefined set of MDTs.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @stripes: striping created
 * @mdt_indices: MDT indices of striping created
 * @is_specific: true if the MDTs are provided by lum; false if only the
 * starting MDT index is provided
 *
 * Allocates new striping using the MDT index range provided by the data from
 * the lum_objects contained in the lmv_user_md passed to this method if
 * \a is_specific is true; or allocates new layout starting from MDT index in
 * lo->ldo_dir_stripe_offset. The exact order of MDTs is not important and
 * varies depending on MDT status. The number of stripes needed and stripe
 * offset are taken from the object. If that number cannot be met, then the
 * function returns an error and then it's the caller's responsibility to
 * release the stripes allocated. All the internal structures are protected,
 * but no concurrent allocation is allowed on the same objects.
 *
 * Return:
 * * %positive stripes allocated, including the first stripe allocated outside
 * * %negative errno on failure
 */
static int lod_mdt_alloc_specific(const struct lu_env *env,
				  struct lod_object *lo,
				  struct dt_object **stripes,
				  __u32 *mdt_indices, bool is_specific)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lu_tgt_descs *ltd = &lod->lod_mdt_descs;
	struct lu_tgt_desc *tgt = NULL;
	struct lu_object_conf conf = { .loc_flags = LOC_F_NEW };
	struct dt_device *tgt_dt = NULL;
	struct lu_fid fid = { 0 };
	struct dt_object *dto;
	u32 master_index;
	u32 stripe_count = lo->ldo_dir_stripe_count;
	int stripe_idx = 1;
	int j;
	u32 idx;
	int rc;

	master_index = lu_site2seq(lod2lu_dev(lod)->ld_site)->ss_node_id;
	if (!is_specific && stripe_count > 1)
		/* Set the start index for the 2nd stripe allocation */
		mdt_indices[1] = (mdt_indices[0] + 1) %
					(lod->lod_remote_mdt_count + 1);

	for (; stripe_idx < stripe_count; stripe_idx++) {
		/* Try to find next avaible target */
		idx = mdt_indices[stripe_idx];
		for (j = 0; j < lod->lod_remote_mdt_count;
		     j++, idx = (idx + 1) % (lod->lod_remote_mdt_count + 1)) {
			bool already_allocated = false;
			__u32 k;

			CDEBUG(D_INFO,
			       "try idx %u, mdt cnt %u, allocated %u, specific %d count %hu offset %d hash %#X\n",
			       idx, lod->lod_remote_mdt_count + 1, stripe_idx,
			       is_specific, lo->ldo_dir_stripe_count,
			       (int)lo->ldo_dir_stripe_offset,
			       lo->ldo_dir_hash_type);

			if (likely(!is_specific &&
				   !CFS_FAIL_CHECK(OBD_FAIL_LARGE_STRIPE) &&
				   !(lo->ldo_dir_hash_type &
				     LMV_HASH_FLAG_OVERSTRIPED))) {
				/* check whether the idx already exists
				 * in current allocated array */
				for (k = 0; k < stripe_idx; k++) {
					if (mdt_indices[k] == idx) {
						already_allocated = true;
						break;
					}
				}

				if (already_allocated)
					continue;
			}

			/* Sigh, this index is not in the bitmap, let's check
			 * next available target */
			if (idx != master_index &&
			    (idx >= ltd->ltd_tgts_size ||
			     !test_bit(idx, ltd->ltd_tgt_bitmap)))
				continue;

			if (idx == master_index) {
				/* Allocate the FID locally */
				tgt_dt = lod->lod_child;
				rc = dt_fid_alloc(env, tgt_dt, &fid, NULL,
						  NULL);
				if (rc < 0)
					continue;
				break;
			}

			/* check the status of the OSP */
			tgt = LTD_TGT(ltd, idx);
			if (!tgt)
				continue;

			tgt_dt = tgt->ltd_tgt;
			if (!tgt->ltd_active)
				/* this OSP doesn't feel well */
				continue;

			if (tgt->ltd_statfs.os_state & OS_STATFS_NOCREATE)
				continue;

			rc = dt_fid_alloc(env, tgt_dt, &fid, NULL, NULL);
			if (rc < 0)
				continue;

			break;
		}

		/* Can not allocate more stripes */
		if (j == lod->lod_remote_mdt_count) {
			CDEBUG(D_INFO, "%s: require stripes %u only get %d\n",
			       lod2obd(lod)->obd_name, stripe_count,
			       stripe_idx);
			break;
		}

		CDEBUG(D_INFO, "Get idx %u, for stripe %d "DFID"\n",
		       idx, stripe_idx, PFID(&fid));
		mdt_indices[stripe_idx] = idx;
		/* Set the start index for next stripe allocation */
		if (!is_specific && stripe_idx < stripe_count - 1) {
			/*
			 * for large dir test, put all other slaves on one
			 * remote MDT, otherwise we may save too many local
			 * slave locks which will exceed RS_MAX_LOCKS.
			 */
			if (unlikely(CFS_FAIL_CHECK(OBD_FAIL_LARGE_STRIPE)))
				idx = master_index;
			mdt_indices[stripe_idx + 1] = (idx + 1) %
					   (lod->lod_remote_mdt_count + 1);
		}
		/* tgt_dt and fid must be ready after search avaible OSP
		 * in the above loop */
		LASSERT(tgt_dt != NULL);
		LASSERT(fid_is_sane(&fid));

		/* fail a remote stripe FID allocation */
		if (stripe_idx && CFS_FAIL_CHECK(OBD_FAIL_MDS_STRIPE_FID))
			continue;

		dto = dt_locate_at(env, tgt_dt, &fid,
				  lo->ldo_obj.do_lu.lo_dev->ld_site->ls_top_dev,
				  &conf);
		if (IS_ERR(dto)) {
			rc = PTR_ERR(dto);
			goto error;
		}

		stripes[stripe_idx] = dto;
	}

	return stripe_idx;

error:
	for (j = 1; j < stripe_idx; j++) {
		LASSERT(stripes[j] != NULL);
		dt_object_put(env, stripes[j]);
		stripes[j] = NULL;
	}
	return rc;
}

/**
 * lod_dir_stripes_share_mdt() - Check if two directory stripes are on one MDT
 * @stripes: stripe objects, as located on their MDT device; may hold NULLs
 * @count: number of entries in @stripes
 *
 * Return: true if two of the stripes are on the same MDT
 */
static bool lod_dir_stripes_share_mdt(struct dt_object **stripes, int count)
{
	struct lu_device *dev;
	int i;
	int j;

	for (i = 1; i < count; i++) {
		if (!stripes[i])
			continue;

		dev = stripes[i]->do_lu.lo_dev;
		for (j = 0; j < i; j++)
			if (stripes[j] && stripes[j]->do_lu.lo_dev == dev)
				return true;
	}

	return false;
}

static int lod_prep_md_striped_create(const struct lu_env *env,
				      struct dt_object *dt,
				      struct lu_attr *attr,
				      const struct lmv_user_md_v1 *lum,
				      struct dt_object_format *dof,
				      struct thandle *th)
{
	struct lod_device *lod = lu2lod_dev(dt->do_lu.lo_dev);
	struct lod_object *lo = lod_dt_obj(dt);
	struct dt_object **stripes;
	struct lu_object_conf conf = { .loc_flags = LOC_F_NEW };
	struct lu_fid fid = { 0 };
	int mdt_count = lod->lod_remote_mdt_count + 1;
	__u32 stripe_count;
	int i;
	int rc = 0;

	ENTRY;

	/* the lum is checked in mdt_lmv_user_md_check() */
	if (unlikely(le32_to_cpu(lum->lum_magic) != LMV_USER_MAGIC &&
		     le32_to_cpu(lum->lum_magic) != LMV_USER_MAGIC_SPECIFIC)) {
		rc = -EINVAL;
		CERROR("%s: "DFID" bad lum magic %#x: rc = %d\n",
		       lod2obd(lod)->obd_name, PFID(lu_object_fid(&dt->do_lu)),
		       le32_to_cpu(lum->lum_magic), rc);
		RETURN(rc);
	}

	/* a specific layout lists its MDTs, starting with this one */
	if (le32_to_cpu(lum->lum_magic) == LMV_USER_MAGIC_SPECIFIC &&
	    le32_to_cpu(lum->lum_stripe_offset) == LMV_OFFSET_DEFAULT)
		RETURN(-EINVAL);

	stripe_count = lo->ldo_dir_stripe_count;
	/* silently clear OVERSTRIPED flag on single MDT system */
	if (mdt_count == 1)
		lo->ldo_dir_hash_type &= ~LMV_HASH_FLAG_OVERSTRIPED;
	if (lo->ldo_dir_hash_type & LMV_HASH_FLAG_OVERSTRIPED) {
		/* silently clamp stripe count if MDTs are not specific,
		 * but not for migration, see lod_ah_init()
		 */
		if (stripe_count > mdt_count * lod->lod_max_stripes_per_mdt) {
			if (le32_to_cpu(lum->lum_magic) == LMV_USER_MAGIC &&
			    !lod_is_migrating(lo))
				stripe_count = mdt_count *
					       lod->lod_max_stripes_per_mdt;
			else
				RETURN(-E2BIG);
		}
		/* clear OVERSTRIPED if not overstriped */
		if (stripe_count <= mdt_count &&
		    le32_to_cpu(lum->lum_magic) == LMV_USER_MAGIC)
			lo->ldo_dir_hash_type &= ~LMV_HASH_FLAG_OVERSTRIPED;
	} else if (stripe_count > mdt_count) {
		RETURN(-E2BIG);
	}

	OBD_ALLOC_PTR_ARRAY(stripes, stripe_count);
	if (!stripes)
		RETURN(-ENOMEM);

	/* Allocate the first stripe locally */
	rc = dt_fid_alloc(env, lod->lod_child, &fid, NULL, NULL);
	if (rc < 0)
		GOTO(out, rc);

	stripes[0] = dt_locate_at(env, lod->lod_child, &fid,
				  dt->do_lu.lo_dev->ld_site->ls_top_dev, &conf);
	if (IS_ERR(stripes[0]))
		GOTO(out, rc = PTR_ERR(stripes[0]));

	if (lo->ldo_dir_stripe_offset == LMV_OFFSET_DEFAULT) {
		lod_qos_statfs_update(env, lod, &lod->lod_mdt_descs);
		rc = lod_mdt_alloc_qos(env, lo, stripes, 1, stripe_count);
		if (rc == -EAGAIN)
			rc = lod_mdt_alloc_rr(env, lo, stripes, 1,
					      stripe_count);
	} else {
		u32 *idx_array;
		u32 master_index;
		bool is_specific = false;

		OBD_ALLOC_PTR_ARRAY(idx_array, stripe_count);
		if (!idx_array)
			GOTO(out, rc = -ENOMEM);

		master_index =
			lu_site2seq(lod2lu_dev(lod)->ld_site)->ss_node_id;
		/* stripe 0 is local */
		idx_array[0] = master_index;
		if (le32_to_cpu(lum->lum_magic) == LMV_USER_MAGIC_SPECIFIC) {
			struct lu_tgt_descs *ltd = &lod->lod_mdt_descs;
			bool overstriped = false;
			u32 mds;
			int j;

			is_specific = true;

			/* only use MDTs that are configured */
			lod_getref(ltd);
			for (i = 1; i < stripe_count; i++) {
				mds = le32_to_cpu(lum->lum_objects[i].lum_mds);
				if (mds != master_index &&
				    (mds >= ltd->ltd_tgts_size ||
				     !test_bit(mds, ltd->ltd_tgt_bitmap)))
					break;
				idx_array[i] = mds;
			}
			lod_putref(lod, ltd);
			if (i < stripe_count) {
				CDEBUG(D_LAYOUT,
				       "%s: "DFID" stripe %d on unknown MDT %u\n",
				       lod2obd(lod)->obd_name,
				       PFID(lu_object_fid(&dt->do_lu)), i, mds);
				GOTO(out_free, rc = -EINVAL);
			}

			/* Verify we do not exceed the stripes per MDT limit */
			for (i = 0; i < stripe_count; i++) {
				int stripes_per_mdt = 1;

				for (j = i + 1; j < stripe_count; j++) {
					if (idx_array[j] == idx_array[i])
						stripes_per_mdt++;
				}
				if (stripes_per_mdt >
				    lod->lod_max_stripes_per_mdt)
					GOTO(out_free, rc = -EINVAL);
				if (stripes_per_mdt > 1)
					overstriped = true;
			}
			if (!overstriped &&
			    (lo->ldo_dir_hash_type & LMV_HASH_FLAG_OVERSTRIPED))
				lo->ldo_dir_hash_type &=
					~LMV_HASH_FLAG_OVERSTRIPED;
			else if (overstriped &&
				 !(lo->ldo_dir_hash_type &
				   LMV_HASH_FLAG_OVERSTRIPED))
				GOTO(out_free, rc = -EINVAL);
		}

		rc = lod_mdt_alloc_specific(env, lo, stripes, idx_array,
					    is_specific);
out_free:
		OBD_FREE_PTR_ARRAY(idx_array, stripe_count);
	}

	if (rc < 0)
		GOTO(out, rc);

	LASSERT(rc > 0);

	/* fewer stripes than asked for, e.g. if an MDT is inactive, may be on
	 * separate MDTs, and then the layout is not overstriped
	 */
	if ((lo->ldo_dir_hash_type & LMV_HASH_FLAG_OVERSTRIPED) &&
	    rc <= mdt_count && !lod_dir_stripes_share_mdt(stripes, rc))
		lo->ldo_dir_hash_type &= ~LMV_HASH_FLAG_OVERSTRIPED;

	lo->ldo_dir_striped = 1;
	lo->ldo_stripe = stripes;
	lo->ldo_dir_stripe_count = rc;
	lo->ldo_dir_stripes_allocated = stripe_count;
	smp_mb();
	lo->ldo_dir_stripe_loaded = 1;

	rc = lod_dir_declare_create_stripes(env, dt, attr, dof, th);
	if (rc < 0)
		lod_striping_free(env, lo);

	RETURN(rc);

out:
	LASSERT(rc < 0);
	if (!IS_ERR_OR_NULL(stripes[0]))
		dt_object_put(env, stripes[0]);
	for (i = 1; i < stripe_count; i++)
		LASSERT(!stripes[i]);
	OBD_FREE_PTR_ARRAY(stripes, stripe_count);

	return rc;
}

/**
 * lod_alloc_foreign_lov() - Alloc cached foreign LOV
 * @lo: object
 * @size: size of foreign LOV
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
int lod_alloc_foreign_lov(struct lod_object *lo, size_t size)
{
	OBD_ALLOC_LARGE(lo->ldo_foreign_lov, size);
	if (lo->ldo_foreign_lov == NULL)
		return -ENOMEM;
	lo->ldo_foreign_lov_size = size;
	lo->ldo_is_foreign = 1;
	return 0;
}

/**
 * lod_free_foreign_lov() - Free cached foreign LOV
 * @lo: object
 */
void lod_free_foreign_lov(struct lod_object *lo)
{
	if (lo->ldo_foreign_lov != NULL)
		OBD_FREE_LARGE(lo->ldo_foreign_lov, lo->ldo_foreign_lov_size);
	lo->ldo_foreign_lov = NULL;
	lo->ldo_foreign_lov_size = 0;
	lo->ldo_is_foreign = 0;
}

/**
 * lod_alloc_foreign_lmv() - Alloc cached foreign LMV
 * @lo: object
 * @size: size of foreign LMV
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_alloc_foreign_lmv(struct lod_object *lo, size_t size)
{
	OBD_ALLOC_LARGE(lo->ldo_foreign_lmv, size);
	if (lo->ldo_foreign_lmv == NULL)
		return -ENOMEM;
	lo->ldo_foreign_lmv_size = size;
	lo->ldo_is_foreign = 1;

	return 0;
}

static int lod_prep_md_replayed_create(const struct lu_env *env,
				       struct dt_object *dt,
				       struct lu_attr *attr,
				       const struct lu_buf *lmv_buf,
				       struct dt_object_format *dof,
				       struct thandle *th)
{
	struct lod_object *lo = lod_dt_obj(dt);
	int rc;

	ENTRY;

	mutex_lock(&lo->ldo_layout_mutex);
	rc = lod_parse_dir_striping(env, lo, lmv_buf);
	if (rc == 0) {
		lo->ldo_dir_stripe_loaded = 1;
		lo->ldo_dir_striped = 1;
		rc = lod_dir_declare_create_stripes(env, dt, attr, dof, th);
	}
	mutex_unlock(&lo->ldo_layout_mutex);

	RETURN(rc);
}

/**
 * lod_free_foreign_lmv() - Free cached foreign LMV
 * @lo: object
 */
static void lod_free_foreign_lmv(struct lod_object *lo)
{
	if (lo->ldo_foreign_lmv != NULL)
		OBD_FREE_LARGE(lo->ldo_foreign_lmv, lo->ldo_foreign_lmv_size);
	lo->ldo_foreign_lmv = NULL;
	lo->ldo_foreign_lmv_size = 0;
	lo->ldo_is_foreign = 0;
}

/**
 * lod_declare_xattr_set_lmv() - Declare create striped md object.
 * @env: execution environment
 * @dt: object
 * @attr: attributes to initialize the objects with
 * @lum_buf: a pattern specifying the number of stripes and MDT to start from
 * @dof: type of objects to be created
 * @th: transaction handle
 *
 * The function declares intention to create a striped directory. This is a
 * wrapper for lod_prep_md_striped_create(). The only additional functionality
 * is to verify pattern @lum_buf is good. Check that function for the details.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_declare_xattr_set_lmv(const struct lu_env *env,
				     struct dt_object *dt,
				     struct lu_attr *attr,
				     const struct lu_buf *lum_buf,
				     struct dt_object_format *dof,
				     struct thandle *th)
{
	struct lod_object *lo = lod_dt_obj(dt);
	struct lmv_user_md_v1 *lum = lum_buf->lb_buf;
	int rc;

	ENTRY;
	LASSERT(lum != NULL);

	CDEBUG(D_INFO,
	       "lum magic=%x hash=%x count=%u offset=%d inherit=%u rr=%u\n",
	       le32_to_cpu(lum->lum_magic), le32_to_cpu(lum->lum_hash_type),
	       le32_to_cpu(lum->lum_stripe_count),
	       (int)le32_to_cpu(lum->lum_stripe_offset),
	       lum->lum_max_inherit, lum->lum_max_inherit_rr);

	if (lo->ldo_dir_stripe_count == 0) {
		if (lo->ldo_is_foreign) {
			rc = lod_alloc_foreign_lmv(lo, lum_buf->lb_len);
			if (rc != 0)
				RETURN(rc);
			memcpy(lo->ldo_foreign_lmv, lum, lum_buf->lb_len);
			lo->ldo_dir_stripe_loaded = 1;
		}
		RETURN(0);
	}

	/* client replay striped directory creation with LMV, this happens when
	 * all involved MDTs were rebooted, or MDT recovery was aborted.
	 */
	if (le32_to_cpu(lum->lum_magic) == LMV_MAGIC_V1)
		rc = lod_prep_md_replayed_create(env, dt, attr, lum_buf, dof,
						 th);
	else
		rc = lod_prep_md_striped_create(env, dt, attr, lum, dof, th);
	if (rc != 0)
		/* failed to create striping, let's reset
		 * config so that others don't get confused */
		lod_striping_free(env, lo);

	RETURN(rc);
}

/**
 * lod_dir_layout_set() - Set or replace striped directory layout, and LFSCK
 * may set layout on a plain directory, so don't check stripe count.
 * @env: execution environment
 * @dt: target object
 * @lmv_buf: LMV buf which contains source stripe FIDs
 * @fl: set or replace
 * @th: transaction handle
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_dir_layout_set(const struct lu_env *env,
			      struct dt_object *dt,
			      const struct lu_buf *lmv_buf,
			      int fl,
			      struct thandle *th)
{
	struct dt_object *next = dt_object_child(dt);
	struct lod_object *lo = lod_dt_obj(dt);
	struct lod_device *lod = lu2lod_dev(lod2lu_obj(lo)->lo_dev);
	struct lmv_mds_md_v1 *lmv = lmv_buf->lb_buf;
	struct lmv_mds_md_v1 *slave_lmv;
	struct lu_buf slave_buf;
	int i;
	int rc;

	ENTRY;

	if (!lmv_is_sane2(lmv))
		RETURN(-EINVAL);

	/* adjust hash for dir merge, which may not be set in user command */
	if (lmv_is_merging(lmv) &&
	    !(lmv->lmv_migrate_hash & LMV_HASH_TYPE_MASK))
		lmv->lmv_merge_hash |=
			lod->lod_mdt_descs.ltd_lmv_desc.ld_pattern &
			LMV_HASH_TYPE_MASK;

	LMV_DEBUG(D_INFO, lmv, "set");

	rc = lod_sub_xattr_set(env, next, lmv_buf, XATTR_NAME_LMV, fl, th);
	if (rc)
		RETURN(rc);

	/* directory restripe may update stripe LMV directly */
	if (!lo->ldo_dir_stripe_count)
		RETURN(0);

	lo->ldo_dir_hash_type = le32_to_cpu(lmv->lmv_hash_type);
	lo->ldo_dir_migrate_offset = le32_to_cpu(lmv->lmv_migrate_offset);
	lo->ldo_dir_migrate_hash = le32_to_cpu(lmv->lmv_migrate_hash);
	lo->ldo_dir_layout_version = le32_to_cpu(lmv->lmv_layout_version);

	OBD_ALLOC_PTR(slave_lmv);
	if (!slave_lmv)
		RETURN(-ENOMEM);

	lod_prep_slave_lmv_md(slave_lmv, lmv);
	slave_buf.lb_buf = slave_lmv;
	slave_buf.lb_len = sizeof(*slave_lmv);

	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		if (!lo->ldo_stripe[i])
			continue;

		if (!dt_object_exists(lo->ldo_stripe[i]))
			continue;

		slave_lmv->lmv_master_mdt_index = cpu_to_le32(i);
		rc = lod_sub_xattr_set(env, lo->ldo_stripe[i], &slave_buf,
				       XATTR_NAME_LMV, fl, th);
		if (rc)
			break;
	}

	OBD_FREE_PTR(slave_lmv);

	RETURN(rc);
}

/*
 * Implementation of dt_object_operations::do_declare_xattr_set.
 *
 * Used with regular (non-striped) objects. Basically it
 * initializes the striping information and applies the
 * change to all the stripes.
 *
 * \see dt_object_operations::do_declare_xattr_set() in the API description
 * for details.
 */
static int lod_dir_declare_xattr_set(const struct lu_env *env,
				     struct dt_object *dt,
				     const struct lu_buf *buf,
				     const char *name, int fl,
				     struct thandle *th)
{
	struct dt_object	*next = dt_object_child(dt);
	struct lod_device	*d = lu2lod_dev(dt->do_lu.lo_dev);
	struct lod_object	*lo = lod_dt_obj(dt);
	int			i;
	int			rc;
	ENTRY;

	if (strcmp(name, XATTR_NAME_DEFAULT_LMV) == 0) {
		struct lmv_user_md_v1 *lum;

		LASSERT(buf != NULL);
		if (!buf->lb_buf || buf->lb_len < sizeof(*lum))
			RETURN(-EFAULT);

		lum = buf->lb_buf;
		rc = lod_verify_md_striping(d, lum);
		if (rc != 0)
			RETURN(rc);
	} else if (strcmp(name, XATTR_NAME_LOV) == 0) {
		rc = lod_verify_striping(env, d, lo, buf, false);
		if (rc != 0)
			RETURN(rc);
	}

	rc = lod_sub_declare_xattr_set(env, next, buf, name, fl, th);
	if (rc != 0)
		RETURN(rc);

	/* Note: Do not set LinkEA on sub-stripes, otherwise
	 * it will confuse the fid2path process(see mdt_path_current()).
	 * The linkEA between master and sub-stripes is set in
	 * lod_xattr_set_lmv(). */
	if (strcmp(name, XATTR_NAME_LINK) == 0)
		RETURN(0);

	/* set xattr to each stripes, if needed */
	rc = lod_striping_load(env, lo);
	if (rc != 0)
		RETURN(rc);

	if (lo->ldo_dir_stripe_count == 0)
		RETURN(0);

	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		if (!lo->ldo_stripe[i])
			continue;

		if (!dt_object_exists(lo->ldo_stripe[i]))
			continue;

		rc = lod_sub_declare_xattr_set(env, lo->ldo_stripe[i],
					       buf, name, fl, th);
		if (rc != 0)
			break;
	}

	RETURN(rc);
}

/**
 * lod_ost_offline() - Check whether an OST cannot modify its objects
 * @env: execution environment
 * @lod: LOD device
 * @idx: OST index
 *
 * An OST is offline if its OSP import is not connected or is invalid
 * (deactivated), or if it reported itself read-only, so a truncate or
 * parent FID update would fail there.  Check the import and the OSP's
 * cached statfs, as osp_offline_count_refresh() does, not ltd_discon or
 * ltd_statfs, which LOD only updates on its next statfs of the OST and
 * which would keep a reconnected OST offline until then.  A full or
 * no-create OST can still modify its objects and is not offline.
 *
 * Return: %true if the OST is offline
 */
static bool lod_ost_offline(const struct lu_env *env, struct lod_device *lod,
			    __u32 idx)
{
	struct obd_statfs *sfs = &lod_env_info(env)->lti_osfs;
	struct lod_tgt_desc *ost;
	struct obd_import *imp;
	int rc;

	if (validate_lod_and_idx(lod, idx) != 0)
		return true;

	ost = OST_TGT(lod, idx);
	imp = ost->ltd_exp ? class_exp2cliimp(ost->ltd_exp) : NULL;
	if (!imp || test_bit(IMPF_INVALID, imp->imp_flags) ||
	    READ_ONCE(imp->imp_state) != LUSTRE_IMP_FULL)
		return true;

	/* the OSP returns its cached statfs without an RPC, also with an
	 * error such as -EAGAIN while it reconnects, except when inactive
	 */
	rc = dt_statfs(env, ost->ltd_tgt, sfs);
	if (rc == -ENOTCONN || rc == -ESHUTDOWN)
		return true;

	return sfs->os_state & OS_STATFS_READONLY;
}

/**
 * lod_sub_th_declared() - Check whether a sub-transaction was declared
 * @th: top transaction handle
 * @dt: remote sub-object
 *
 * The OSP sub-transaction of an OST is created only when an update on it
 * is declared, so an update must not be executed on an OST without one.
 *
 * Return: %true if @th has a sub-transaction for the device of @dt
 */
static bool lod_sub_th_declared(struct thandle *th, struct dt_object *dt)
{
	struct top_thandle *tth;

	if (th->th_top == NULL || !th->th_complex)
		return true;

	tth = container_of(th, struct top_thandle, tt_super);

	return tth->tt_multiple_thandle &&
	       lookup_sub_thandle(tth->tt_multiple_thandle,
				  lu2dt_dev(dt->do_lu.lo_dev));
}

static int
lod_obj_stripe_replace_parent_fid_cb(const struct lu_env *env,
				     struct lod_object *lo,
				     struct dt_object *dt, struct thandle *th,
				     int comp_idx, int stripe_idx,
				     struct lod_obj_stripe_cb_data *data)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_layout_component *comp = &lo->ldo_comp_entries[comp_idx];
	struct filter_fid *ff = &info->lti_ff;
	struct lu_buf *buf = &info->lti_buf;
	int rc;

	buf->lb_buf = info->lti_ff_buf;
	buf->lb_len = sizeof(info->lti_ff_buf);
	rc = dt_xattr_get(env, dt, buf, XATTR_NAME_FID);
	if (rc < 0) {
		if (rc == -ENODATA)
			return 0;
		return rc;
	}

	/*
	 * locd_buf is set if it's called by dir migration, which doesn't check
	 * pfid and comp id.
	 */
	if (data->locd_buf) {
		memset(ff, 0, sizeof(*ff));
		ff->ff_parent = *(struct lu_fid *)data->locd_buf->lb_buf;
	} else {
		filter_fid_le_to_cpu(ff, ff, rc);

		if (lu_fid_eq(lod_object_fid(lo), &ff->ff_parent) &&
		    ff->ff_layout.ol_comp_id == comp->llc_id)
			return 0;

		memset(ff, 0, sizeof(*ff));
		ff->ff_parent = *lu_object_fid(&lo->ldo_obj.do_lu);
	}

	/* rewrite filter_fid */
	ff->ff_parent.f_ver = stripe_idx;
	ff->ff_layout.ol_stripe_size = comp->llc_stripe_size;
	ff->ff_layout.ol_stripe_count = comp->llc_stripe_count;
	ff->ff_layout.ol_comp_id = comp->llc_id;
	ff->ff_layout.ol_comp_start = comp->llc_extent.e_start;
	ff->ff_layout.ol_comp_end = comp->llc_extent.e_end;
	ff->ff_layout_version = lo->ldo_layout_gen;
	ff->ff_comp_flags = filter_fid_comp_flags(comp->llc_flags,
						  comp->llc_dstripe_count,
						  comp->llc_cstripe_count,
						  comp->llc_mirror_link_id);
	ff->ff_dstripe_count = comp->llc_dstripe_count;
	ff->ff_cstripe_count = comp->llc_cstripe_count;
	ff->ff_mirror_link_id = comp->llc_mirror_link_id;
	buf->lb_len = filter_fid_sizeof(ff);
	filter_fid_cpu_to_le(ff, ff, buf->lb_len);

	if (data->locd_declare)
		rc = lod_sub_declare_xattr_set(env, dt, buf, XATTR_NAME_FID,
					       LU_XATTR_REPLACE, th);
	else
		rc = lod_sub_xattr_set(env, dt, buf, XATTR_NAME_FID,
				       LU_XATTR_REPLACE, th);

	return rc;
}

/**
 * lod_obj_stripe_replace_parent_fid_offline_cb() - Skip offline OSTs then
 * replace parent FID.
 * @env: execution environment
 * @lo: LOD object
 * @dt: stripe object
 * @th: transaction handle
 * @comp_idx: component index
 * @stripe_idx: stripe index within the component
 * @data: stripe callback data
 *
 * An RPC to an offline OST would wait for it while the caller holds the
 * layout lock; LFSCK repairs the parent FID later.  Skip at execute too
 * if the OST was offline at declare and has reconnected since, as nothing
 * was declared for it.
 *
 * Return: %0 on success or skip, %negative errno on failure
 */
static int
lod_obj_stripe_replace_parent_fid_offline_cb(const struct lu_env *env,
		struct lod_object *lo, struct dt_object *dt, struct thandle *th,
		int comp_idx, int stripe_idx,
		struct lod_obj_stripe_cb_data *data)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_layout_component *lod_comp = &lo->ldo_comp_entries[comp_idx];

	if (!data->locd_declare && !lod_sub_th_declared(th, dt))
		return 0;
	if (lod_ost_any_offline(lod) &&
	    lod_ost_offline(env, lod, lod_comp->llc_ost_indices[stripe_idx]))
		return 0;

	return lod_obj_stripe_replace_parent_fid_cb(env, lo, dt, th, comp_idx,
						    stripe_idx, data);
}

/**
 * lod_replace_parent_fid() - Reset parent FID on OST object
 * @env: execution environment
 * @dt: dt_object whose stripes's parent FID will be reset
 * @buf: buffer holding parent FID
 * @th: thandle
 * @declare: if it is declare
 *
 * Replace parent FID with @dt object FID, which is only called during migration
 * to reset the parent FID after the MDT object is migrated to the new MDT, i.e.
 * the FID is changed.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_replace_parent_fid(const struct lu_env *env,
				  struct dt_object *dt,
				  const struct lu_buf *buf,
				  struct thandle *th, bool declare)
{
	struct lod_object *lo = lod_dt_obj(dt);
	struct lod_thread_info	*info = lod_env_info(env);
	struct filter_fid *ff;
	struct lod_obj_stripe_cb_data data = { { 0 } };
	int rc;
	ENTRY;

	LASSERT(S_ISREG(dt->do_lu.lo_header->loh_attr));

	/* set xattr to each stripes, if needed */
	rc = lod_striping_load(env, lo);
	if (rc != 0)
		RETURN(rc);

	if (!lod_obj_is_striped(dt))
		RETURN(0);

	if (info->lti_ea_store_size < sizeof(*ff)) {
		rc = lod_ea_store_resize(info, sizeof(*ff));
		if (rc != 0)
			RETURN(rc);
	}

	data.locd_declare = declare;
	data.locd_stripe_cb = lod_obj_stripe_replace_parent_fid_offline_cb;
	data.locd_buf = buf;
	rc = lod_obj_for_each_stripe(env, lo, th, &data);

	RETURN(rc);
}

__u16 lod_comp_entry_stripe_count(struct lod_object *lo, int comp_idx,
				  bool is_dir)
{
	struct lod_device *lod = lu2lod_dev(lod2lu_obj(lo)->lo_dev);
	struct lod_layout_component *entry;
	enum lod_uses_hint flags = LOD_USES_ASSIGNED_STRIPE;

	if (is_dir) {
		entry = &lo->ldo_def_striping->lds_def_comp_entries[comp_idx];
		return entry->llc_ostlist.op_count;
	}

	entry = &lo->ldo_comp_entries[comp_idx];
	if (lod_comp_inited(entry))
		return entry->llc_stripe_count;
	if (entry->llc_stripe_count <= LOV_ALL_STRIPES &&
	    entry->llc_stripe_count >= LOV_ALL_STRIPES_WIDE)
		return lod_get_stripe_count_plain(lod, lo,
						  entry->llc_stripe_count,
						  entry->llc_pattern &
						      LOV_PATTERN_OVERSTRIPING,
						  &flags);

	return lod_get_stripe_count(lod, lo, comp_idx, entry->llc_stripe_count,
				 entry->llc_pattern & LOV_PATTERN_OVERSTRIPING,
				 &flags);
}

static int lod_comp_md_size(struct lod_object *lo, bool is_dir)
{
	int magic, size = 0, i;
	struct lod_layout_component *comp_entries;
	__u16 comp_cnt;
	bool is_composite, is_foreign = false;

	if (is_dir) {
		comp_cnt = lo->ldo_def_striping->lds_def_comp_cnt;
		comp_entries = lo->ldo_def_striping->lds_def_comp_entries;
		is_composite =
			lo->ldo_def_striping->lds_def_striping_is_composite;
	} else {
		comp_cnt = lo->ldo_comp_cnt;
		comp_entries = lo->ldo_comp_entries;
		is_composite = lo->ldo_is_composite;
		is_foreign = lo->ldo_is_foreign;
	}

	if (is_foreign)
		return lo->ldo_foreign_lov_size;

	LASSERT(comp_cnt != 0 && comp_entries != NULL);
	if (is_composite) {
		size = sizeof(struct lov_comp_md_v1) +
		       sizeof(struct lov_comp_md_entry_v1) * comp_cnt;
		LASSERT(size % sizeof(__u64) == 0);
	}

	for (i = 0; i < comp_cnt; i++) {
		__u16 stripe_count;

		if (comp_entries[i].llc_magic == LOV_MAGIC_FOREIGN) {
			size += lov_foreign_md_size(comp_entries[i].llc_length);
		} else {
			magic = comp_entries[i].llc_pool ? LOV_MAGIC_V3 :
							   LOV_MAGIC_V1;
			stripe_count = lod_comp_entry_stripe_count(lo, i,
								   is_dir);
			if (!is_dir && is_composite)
				lod_comp_shrink_stripe_count(&comp_entries[i],
							     &stripe_count,
							     false);
			if (is_dir && comp_entries[i].llc_ostlist.op_count)
				magic = LOV_MAGIC_SPECIFIC;

			size += lov_user_md_size(stripe_count, magic);
		}
		LASSERT(size % sizeof(__u64) == 0);
	}
	return size;
}

static int lod_layout_convert(struct lu_buf *buf);

/**
 * lod_comp_from_user() - Set up a component from a user layout
 * @lod_comp: component to set up
 * @comp_v1: user layout, in host byte order
 * @i: index of the component in @comp_v1
 * @desc: LOV description for the default striping
 *
 * Return:
 * * %0 on success
 * * %negative if the pool name could not be set
 */
static int lod_comp_from_user(struct lod_layout_component *lod_comp,
			      struct lov_comp_md_v1 *comp_v1, int i,
			      struct lov_desc *desc)
{
	struct lov_user_md_v1 *v1;
	struct lu_extent *ext;
	int rc;

	v1 = (struct lov_user_md *)((char *)comp_v1 +
				    comp_v1->lcm_entries[i].lcme_offset);
	ext = &comp_v1->lcm_entries[i].lcme_extent;

	lod_comp->llc_extent.e_start = ext->e_start;
	lod_comp->llc_extent.e_end = ext->e_end;
	lod_comp->llc_stripe_offset = v1->lmm_stripe_offset;
	lod_comp->llc_flags = comp_v1->lcm_entries[i].lcme_flags;
	lod_comp->llc_dstripe_count =
		comp_v1->lcm_entries[i].lcme_dstripe_count;
	lod_comp->llc_cstripe_count =
		comp_v1->lcm_entries[i].lcme_cstripe_count;
	lod_comp->llc_ec_version =
		comp_v1->lcm_entries[i].lcme_ec_version;

	lod_comp->llc_stripe_size = v1->lmm_stripe_size;
	lod_comp->llc_stripe_count = v1->lmm_stripe_count;
	lod_comp->llc_pattern = v1->lmm_pattern;

	/* set parity component pattern */
	if (lod_comp->llc_flags & LCME_FL_PARITY)
		lod_comp_set_ec_pattern(&lod_comp->llc_pattern);
	lod_comp_shrink_to_extent(lod_comp);
	lod_adjust_stripe_info(lod_comp, desc, 0);

	if (v1->lmm_magic == LOV_USER_MAGIC_V3) {
		struct lov_user_md_v3 *v3 = (typeof(*v3) *) v1;

		if (v3->lmm_pool_name[0] != '\0' &&
		    !lov_pool_is_ignored(v3->lmm_pool_name)) {
			rc = lod_set_pool(&lod_comp->llc_pool,
					  v3->lmm_pool_name);
			if (rc)
				return rc;
		}
	}

	return 0;
}

/**
 * lod_declare_layout_add() - Declare component add
 * @env: execution environment
 * @dt: dt_object to add components on
 * @buf: buffer contains components to be added
 * @th: thandle
 *
 * Declare component add. The xattr name is XATTR_LUSTRE_LOV.add, and
 * the xattr value is binary lov_comp_md_v1 which contains component(s)
 * to be added.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_declare_layout_add(const struct lu_env *env,
				  struct dt_object *dt,
				  const struct lu_buf *buf,
				  struct thandle *th)
{
	struct lod_thread_info	*info = lod_env_info(env);
	struct lod_layout_component *comp_array, *lod_comp, *old_array;
	struct lod_device *d = lu2lod_dev(dt->do_lu.lo_dev);
	struct dt_object *next = dt_object_child(dt);
	struct lov_desc	*desc = &d->lod_ost_descs.ltd_lov_desc;
	struct lod_object *lo = lod_dt_obj(dt);
	struct lov_comp_md_v1 *comp_v1 = buf->lb_buf;
	__u32 magic;
	int i, rc, array_cnt, old_array_cnt;
	ENTRY;

	LASSERT(lo->ldo_is_composite);

	if (lo->ldo_flr_state != LCM_FL_NONE)
		RETURN(-EBUSY);

	rc = lod_verify_striping(env, d, lo, buf, false);
	if (rc != 0)
		RETURN(rc);

	magic = comp_v1->lcm_magic;
	if (magic == __swab32(LOV_USER_MAGIC_COMP_V1)) {
		lustre_swab_lov_comp_md_v1(comp_v1);
		magic = comp_v1->lcm_magic;
	}

	if (magic != LOV_USER_MAGIC_COMP_V1)
		RETURN(-EINVAL);

	mutex_lock(&lo->ldo_layout_mutex);

	array_cnt = lo->ldo_comp_cnt + comp_v1->lcm_entry_count;
	OBD_ALLOC_PTR_ARRAY_LARGE(comp_array, array_cnt);
	if (comp_array == NULL) {
		mutex_unlock(&lo->ldo_layout_mutex);
		RETURN(-ENOMEM);
	}


	memcpy(comp_array, lo->ldo_comp_entries,
	       sizeof(*comp_array) * lo->ldo_comp_cnt);

	for (i = 0; i < comp_v1->lcm_entry_count; i++) {
		rc = lod_comp_from_user(&comp_array[lo->ldo_comp_cnt + i],
					comp_v1, i, desc);
		if (rc)
			GOTO(error, rc);
	}

	old_array = lo->ldo_comp_entries;
	old_array_cnt = lo->ldo_comp_cnt;

	lo->ldo_comp_entries = comp_array;
	lo->ldo_comp_cnt = array_cnt;

	/* No need to increase layout generation here, it will be increased
	 * later when generating component ID for the new components */

	info->lti_buf.lb_len = lod_comp_md_size(lo, false);
	rc = lod_sub_declare_xattr_set(env, next, &info->lti_buf,
					      XATTR_NAME_LOV, 0, th);
	if (rc) {
		lo->ldo_comp_entries = old_array;
		lo->ldo_comp_cnt = old_array_cnt;
		GOTO(error, rc);
	}

	OBD_FREE_PTR_ARRAY_LARGE(old_array, old_array_cnt);

	LASSERT(lo->ldo_mirror_count == 1);
	lo->ldo_mirrors[0].lme_end = array_cnt - 1;

	mutex_unlock(&lo->ldo_layout_mutex);

	RETURN(0);

error:
	for (i = lo->ldo_comp_cnt; i < array_cnt; i++) {
		lod_comp = &comp_array[i];
		OBD_FREE_STR(lod_comp->llc_pool);
	}
	OBD_FREE_PTR_ARRAY_LARGE(comp_array, array_cnt);
	mutex_unlock(&lo->ldo_layout_mutex);

	RETURN(rc);
}

/**
 * lod_last_non_stale_mirror() - Check if a mirror is the last non-stale mirror.
 * @mirror_id: Mirror id to be checked.
 * @lo: LOD object.
 *
 * This function checks if a mirror with specified @mirror_id is the last
 * non-stale mirror of a LOD object @lo.
 *
 * Return: true or false.
 */
static inline
bool lod_last_non_stale_mirror(__u16 mirror_id, struct lod_object *lo)
{
	struct lod_layout_component *lod_comp;
	bool has_stale_flag;
	int i;

	for (i = 0; i < lo->ldo_mirror_count; i++) {
		if (lo->ldo_mirrors[i].lme_id == mirror_id ||
		    lo->ldo_mirrors[i].lme_stale)
			continue;

		has_stale_flag = false;
		lod_foreach_mirror_comp(lod_comp, lo, i) {
			if (lod_comp->llc_flags & LCME_FL_STALE) {
				has_stale_flag = true;
				break;
			}
		}
		if (!has_stale_flag)
			return false;
	}

	return true;
}

/**
 * lod_declare_layout_set() - Declare component set
 * @env: execution environment
 * @dt: dt_object to be modified
 * @op: operation string, like "set.flags"
 * @buf: buffer contains components to be set
 * @th: thandle
 *
 * Declare component set. The xattr is name XATTR_LUSTRE_LOV.set.$field,
 * the '$field' can only be 'flags' now. The xattr value is binary
 * lov_comp_md_v1 which contains the component ID(s) and the value of
 * the field to be modified. Please update allowed_lustre_lov macro if $field
 * groks more values in the future.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_declare_layout_set(const struct lu_env *env,
				  struct dt_object *dt,
				  char *op, const struct lu_buf *buf,
				  struct thandle *th)
{
	struct lod_layout_component	*lod_comp;
	struct lod_thread_info	*info = lod_env_info(env);
	struct lod_device	*d = lu2lod_dev(dt->do_lu.lo_dev);
	struct lod_object	*lo = lod_dt_obj(dt);
	struct lov_comp_md_v1	*comp_v1 = buf->lb_buf;
	__u32	magic;
	int	i, j, rc;
	bool	changed = false;
	ENTRY;

	/* Please update allowed_lustre_lov macro if op
	 * groks more values in the future
	 */
	if (strcmp(op, "set.flags") != 0) {
		CDEBUG(D_LAYOUT, "%s: operation (%s) not supported.\n",
		       lod2obd(d)->obd_name, op);
		RETURN(-ENOTSUPP);
	}

	magic = comp_v1->lcm_magic;
	if (magic == __swab32(LOV_USER_MAGIC_COMP_V1)) {
		lustre_swab_lov_comp_md_v1(comp_v1);
		magic = comp_v1->lcm_magic;
	}

	if (magic != LOV_USER_MAGIC_COMP_V1)
		RETURN(-EINVAL);

	if (comp_v1->lcm_entry_count == 0) {
		CDEBUG(D_LAYOUT, "%s: entry count is zero.\n",
		       lod2obd(d)->obd_name);
		RETURN(-EINVAL);
	}

	mutex_lock(&lo->ldo_layout_mutex);
	for (i = 0; i < comp_v1->lcm_entry_count; i++) {
		__u32 id = comp_v1->lcm_entries[i].lcme_id;
		__u32 flags = comp_v1->lcm_entries[i].lcme_flags;
		__u32 mirror_flag = flags & LCME_MIRROR_FLAGS;
		__u16 mirror_id = mirror_id_of(id);
		bool neg = flags & LCME_FL_NEG;

		/* do not allow to set/clear the internal flags */
		if (flags & LCME_INTERNAL_COMP_FLAGS) {
			if (changed)
				lod_striping_free_nolock(env, lo);
			mutex_unlock(&lo->ldo_layout_mutex);
			RETURN(-EINVAL);
		}

		flags &= ~(LCME_MIRROR_FLAGS | LCME_FL_NEG);
		for (j = 0; j < lo->ldo_comp_cnt; j++) {
			lod_comp = &lo->ldo_comp_entries[j];

			/* lfs only put one flag in each entry */
			if ((flags && id != lod_comp->llc_id) ||
			    (mirror_flag && mirror_id !=
					    mirror_id_of(lod_comp->llc_id)))
				continue;

			if (neg) {
				if (flags)
					lod_comp->llc_flags &= ~flags;
				if (mirror_flag)
					lod_comp->llc_flags &= ~mirror_flag;
			} else {
				if (flags) {
					if ((flags & LCME_FL_STALE) &&
					    lod_last_non_stale_mirror(mirror_id,
								      lo)) {
						mutex_unlock(
							&lo->ldo_layout_mutex);
						RETURN(-EUCLEAN);
					}
					/* Parity components cannot have any
					 * prefer flags set
					 */
					if ((flags & LCME_FL_PREF_RW) &&
					    (lod_comp->llc_flags &
					     LCME_FL_PARITY)) {
						mutex_unlock(
							&lo->ldo_layout_mutex);
						RETURN(-EINVAL);
					}
					if (flags & LCME_FL_NOCOMPR &&
					    lod_comp->llc_compr_type != 0) {
						mutex_unlock(
							&lo->ldo_layout_mutex);
						RETURN(-EINVAL);
					}
					lod_comp->llc_flags |= flags;
				}
				if (mirror_flag) {
					lod_comp->llc_flags |= mirror_flag;
					if (mirror_flag & LCME_FL_NOSYNC)
						lod_comp->llc_timestamp =
							ktime_get_real_seconds();
				}
			}
			changed = true;
		}
	}
	mutex_unlock(&lo->ldo_layout_mutex);

	if (!changed) {
		CDEBUG(D_LAYOUT, "%s: requested component(s) not found.\n",
		       lod2obd(d)->obd_name);
		RETURN(-EINVAL);
	}

	lod_obj_inc_layout_gen(lo);

	info->lti_buf.lb_len = lod_comp_md_size(lo, false);
	rc = lod_sub_declare_xattr_set(env, dt_object_child(dt), &info->lti_buf,
				       XATTR_NAME_LOV, LU_XATTR_REPLACE, th);
	RETURN(rc);
}

/**
 * lod_declare_layout_del() - Declare component deletion. The xattr name is
 * XATTR_LUSTRE_LOV.del, and the xattr value is a unique component ID or a
 * special lcme_id.
 * @env: execution environment
 * @dt: dt_object to be operated on
 * @buf: buffer contains component ID or lcme_id
 * @th: thandle
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_declare_layout_del(const struct lu_env *env,
				  struct dt_object *dt,
				  const struct lu_buf *buf,
				  struct thandle *th)
{
	struct lod_thread_info	*info = lod_env_info(env);
	struct dt_object *next = dt_object_child(dt);
	struct lod_device *d = lu2lod_dev(dt->do_lu.lo_dev);
	struct lod_object *lo = lod_dt_obj(dt);
	struct lu_attr *attr = &lod_env_info(env)->lti_attr;
	struct lov_comp_md_v1 *comp_v1 = buf->lb_buf;
	__u32 magic, id, flags, neg_flags = 0;
	int rc, i, j, left;
	ENTRY;

	LASSERT(lo->ldo_is_composite);

	if (lo->ldo_flr_state != LCM_FL_NONE)
		RETURN(-EBUSY);

	magic = comp_v1->lcm_magic;
	if (magic == __swab32(LOV_USER_MAGIC_COMP_V1)) {
		lustre_swab_lov_comp_md_v1(comp_v1);
		magic = comp_v1->lcm_magic;
	}

	if (magic != LOV_USER_MAGIC_COMP_V1)
		RETURN(-EINVAL);

	id = comp_v1->lcm_entries[0].lcme_id;
	flags = comp_v1->lcm_entries[0].lcme_flags;

	if (id > LCME_ID_MAX || (flags & ~LCME_KNOWN_FLAGS)) {
		CDEBUG(D_LAYOUT, "%s: invalid component id %#x, flags %#x\n",
		       lod2obd(d)->obd_name, id, flags);
		RETURN(-EINVAL);
	}

	if (id != LCME_ID_INVAL && flags != 0) {
		CDEBUG(D_LAYOUT, "%s: specified both id and flags.\n",
		       lod2obd(d)->obd_name);
		RETURN(-EINVAL);
	}

	if (id == LCME_ID_INVAL && !flags) {
		CDEBUG(D_LAYOUT, "%s: no id or flags specified.\n",
		       lod2obd(d)->obd_name);
		RETURN(-EINVAL);
	}

	if (flags & LCME_FL_NEG) {
		neg_flags = flags & ~LCME_FL_NEG;
		flags = 0;
	}

	mutex_lock(&lo->ldo_layout_mutex);

	left = lo->ldo_comp_cnt;
	if (left <= 0) {
		mutex_unlock(&lo->ldo_layout_mutex);
		RETURN(-EINVAL);
	}

	for (i = (lo->ldo_comp_cnt - 1); i >= 0; i--) {
		struct lod_layout_component *lod_comp;

		lod_comp = &lo->ldo_comp_entries[i];

		if (id != LCME_ID_INVAL && id != lod_comp->llc_id)
			continue;
		else if (flags && !(flags & lod_comp->llc_flags))
			continue;
		else if (neg_flags && (neg_flags & lod_comp->llc_flags))
			continue;

		if (left != (i + 1)) {
			CDEBUG(D_LAYOUT, "%s: this deletion will create "
			       "a hole.\n", lod2obd(d)->obd_name);
			mutex_unlock(&lo->ldo_layout_mutex);
			RETURN(-EINVAL);
		}
		left--;

		/* Mark the component as deleted */
		lod_comp->llc_id = LCME_ID_INVAL;

		/* Not instantiated component */
		if (lod_comp->llc_stripe == NULL)
			continue;

		LASSERT(lod_comp->llc_stripe_count > 0);
		for (j = 0; j < lod_comp->llc_stripe_count; j++) {
			struct dt_object *obj = lod_comp->llc_stripe[j];

			if (obj == NULL)
				continue;
			rc = lod_sub_declare_destroy(env, obj, th);
			if (rc) {
				mutex_unlock(&lo->ldo_layout_mutex);
				RETURN(rc);
			}
		}
	}

	LASSERTF(left >= 0, "left = %d\n", left);
	if (left == lo->ldo_comp_cnt) {
		CDEBUG(D_LAYOUT, "%s: requested component id:%#x not found\n",
		       lod2obd(d)->obd_name, id);
		mutex_unlock(&lo->ldo_layout_mutex);
		RETURN(-EINVAL);
	}

	mutex_unlock(&lo->ldo_layout_mutex);

	memset(attr, 0, sizeof(*attr));
	attr->la_valid = LA_SIZE;
	rc = lod_sub_declare_attr_set(env, next, attr, th);
	if (rc)
		RETURN(rc);

	if (left > 0) {
		info->lti_buf.lb_len = lod_comp_md_size(lo, false);
		rc = lod_sub_declare_xattr_set(env, next, &info->lti_buf,
					       XATTR_NAME_LOV, 0, th);
	} else {
		rc = lod_sub_declare_xattr_del(env, next, XATTR_NAME_LOV, th);
	}

	RETURN(rc);
}

/**
 * lod_extend_check_dom() - Check the DoM size of a mirror to add to a file
 * @d: LOD device
 * @lo: file to add the mirror to
 * @comp_v1: components of the new mirror
 *
 * All DoM components of a file must have the same size, or
 * lod_parse_striping() refuses the layout and the file cannot be used.
 *
 * Return: %0 if the sizes match, %-EINVAL if they do not
 */
static int lod_extend_check_dom(struct lod_device *d, struct lod_object *lo,
				const struct lov_comp_md_v1 *comp_v1)
{
	__u64 dom_size = 0;
	int i;

	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		struct lod_layout_component *comp = &lo->ldo_comp_entries[i];

		if (comp->llc_pattern & LOV_PATTERN_MDT) {
			dom_size = comp->llc_extent.e_end;
			break;
		}
	}
	if (!dom_size)
		return 0;

	for (i = 0; i < comp_v1->lcm_entry_count; i++) {
		const struct lov_comp_md_entry_v1 *ent;
		const struct lov_user_md_v1 *v1;

		ent = &comp_v1->lcm_entries[i];
		v1 = (const struct lov_user_md_v1 *)((const char *)comp_v1 +
						     ent->lcme_offset);
		if (v1->lmm_pattern & LOV_PATTERN_MDT &&
		    ent->lcme_extent.e_end != dom_size) {
			CDEBUG(D_LAYOUT,
			       "%s: DoM size %#llx of new mirror is not %#llx\n",
			       lod2obd(d)->obd_name, ent->lcme_extent.e_end,
			       dom_size);
			return -EINVAL;
		}
	}

	return 0;
}

/**
 * lod_declare_layout_extend() - Declare adding a mirror to a file
 * @env: execution environment
 * @dt: file to add the mirror to
 * @buf: lov_comp_md_v1 with the components of one new mirror
 * @th: transaction handle
 *
 * Add the components of @buf to the file as a new stale mirror, without
 * allocating its objects.  The resync of the mirror instantiates it while
 * the other mirrors of the file are in view, so that it avoids their OSTs,
 * OSSs and failure domains (LU-15834).  A copy made in a separate file and
 * merged into this one is allocated without that view.  The xattr name is
 * XATTR_LUSTRE_LOV.extend.
 *
 * A parity component in @buf protects the data component of the mirror
 * named by its link id that has the same extent.  On error, the caller
 * frees the cached layout of @dt, which is changed here before the
 * transaction.
 *
 * Return:
 * * %0 on success
 * * %-EINVAL if @buf is not one mirror, its DoM size differs from that of
 *   the file, a parity link is not valid, or every mirror of the file is
 *   stale
 * * %-EEXIST if a data component is already protected by parity
 * * %-ERANGE if the file already has the maximum number of mirrors
 * * %-ENODATA if the file has no layout yet
 * * %-ENOMEM if memory could not be allocated
 * * %-EOPNOTSUPP if @buf names the OSTs of a component, which an
 *   uninstantiated component cannot keep until the resync, has an
 *   extension component, which only a write instantiates, or a foreign
 *   or released component, or if the file is released, cached by PCC-RO,
 *   or in SYNC_PENDING
 */
static int lod_declare_layout_extend(const struct lu_env *env,
				     struct dt_object *dt,
				     const struct lu_buf *buf,
				     struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_device *d = lu2lod_dev(dt->do_lu.lo_dev);
	struct lov_desc *desc = &d->lod_ost_descs.ltd_lov_desc;
	struct lod_layout_component *comp_array, *lod_comp;
	struct lod_object *lo = lod_dt_obj(dt);
	struct lov_comp_md_v1 *comp_v1 = buf->lb_buf;
	struct lod_mirror_entry *mirrors;
	int i, j, rc, array_cnt, old_cnt;
	__u16 mirror_id = 0;
	__u32 magic;

	ENTRY;

	/* the new mirror is a layout of its own, not the file's continued */
	rc = lod_verify_layout(env, d, lo, buf, false, false);
	if (rc)
		RETURN(rc);

	magic = comp_v1->lcm_magic;
	if (magic == __swab32(LOV_USER_MAGIC_COMP_V1)) {
		lustre_swab_lov_comp_md_v1(comp_v1);
		magic = comp_v1->lcm_magic;
	}
	if (magic != LOV_USER_MAGIC_COMP_V1 || comp_v1->lcm_mirror_count)
		RETURN(-EINVAL);

	/* an OST list is not stored for a component without objects, so it
	 * would be lost before the resync, the resync cannot instantiate
	 * an extension component, and a foreign or released component has
	 * no objects to copy into; the caller merges a copy instead
	 */
	for (i = 0; i < comp_v1->lcm_entry_count; i++) {
		struct lov_user_md_v1 *v1;

		v1 = (struct lov_user_md_v1 *)((char *)comp_v1 +
				comp_v1->lcm_entries[i].lcme_offset);
		if (v1->lmm_magic == LOV_USER_MAGIC_SPECIFIC ||
		    v1->lmm_magic == LOV_USER_MAGIC_FOREIGN ||
		    v1->lmm_pattern & LOV_PATTERN_F_RELEASED ||
		    comp_v1->lcm_entries[i].lcme_flags & LCME_FL_EXTENSION)
			RETURN(-EOPNOTSUPP);
	}

	/* A released file is restored by the read of the copy that is merged
	 * instead.  A released mirror next to the new one would leave a
	 * mirrored layout that is not released, so not handled as one.  The
	 * resync of a PCC-RO file is refused until PCC-RO is cleared, while
	 * a merged copy is already in sync.  The resync of a file left in
	 * SYNC_PENDING does not instantiate a new mirror.
	 */
	if (lo->ldo_flr_state & LCM_FL_PCC_RDONLY ||
	    (lo->ldo_flr_state & LCM_FL_FLR_MASK) == LCM_FL_SYNC_PENDING)
		RETURN(-EOPNOTSUPP);
	for (i = 0; lo->ldo_is_composite && i < lo->ldo_comp_cnt; i++) {
		lod_comp = &lo->ldo_comp_entries[i];
		if (lod_comp->llc_magic != LOV_MAGIC_FOREIGN &&
		    lod_comp->llc_pattern & LOV_PATTERN_F_RELEASED)
			RETURN(-EOPNOTSUPP);
	}

	/* a plain file becomes a composite file with one component */
	if (!lo->ldo_is_composite) {
		struct lov_mds_md *lmm;

		rc = lod_get_lov_ea(env, lo);
		if (rc <= 0)
			RETURN(rc ? : -ENODATA);

		lmm = info->lti_ea_buf.lb_buf;
		magic = le32_to_cpu(lmm->lmm_magic);
		if (magic != LOV_MAGIC_V1 && magic != LOV_MAGIC_V3)
			RETURN(-EINVAL);
		if (le32_to_cpu(lmm->lmm_pattern) & LOV_PATTERN_F_RELEASED)
			RETURN(-EOPNOTSUPP);

		rc = lod_layout_convert(&info->lti_ea_buf);
		if (rc)
			RETURN(rc);

		rc = lod_striping_reload(env, lo, &info->lti_ea_buf, 0);
		if (rc)
			RETURN(rc);
	}

	if (lo->ldo_mirror_count + 1 > d->lod_mirror_count_max)
		RETURN(-ERANGE);

	/* the resync copies from a mirror that is not stale */
	for (i = 0; i < lo->ldo_mirror_count; i++)
		if (!lo->ldo_mirrors[i].lme_stale)
			break;
	if (i == lo->ldo_mirror_count)
		RETURN(-EINVAL);

	mutex_lock(&lo->ldo_layout_mutex);

	rc = lod_extend_check_dom(d, lo, comp_v1);
	if (rc)
		GOTO(unlock, rc);

	old_cnt = lo->ldo_comp_cnt;
	array_cnt = old_cnt + comp_v1->lcm_entry_count;
	OBD_ALLOC_PTR_ARRAY_LARGE(comp_array, array_cnt);
	if (!comp_array)
		GOTO(unlock, rc = -ENOMEM);

	OBD_ALLOC_PTR_ARRAY(mirrors, lo->ldo_mirror_count + 1);
	if (!mirrors) {
		OBD_FREE_PTR_ARRAY_LARGE(comp_array, array_cnt);
		GOTO(unlock, rc = -ENOMEM);
	}

	/* the components of a file without mirrors become mirror 1 */
	for (i = 0; i < old_cnt; i++) {
		lod_comp = &lo->ldo_comp_entries[i];
		if (lo->ldo_mirror_count == 1 &&
		    mirror_id_of(lod_comp->llc_id) == 0)
			lod_comp->llc_id = pflr_id(1, lod_comp->llc_id);
		mirror_id = max(mirror_id, mirror_id_of(lod_comp->llc_id));
	}
	mirror_id++;

	memcpy(comp_array, lo->ldo_comp_entries, sizeof(*comp_array) * old_cnt);
	for (i = 0; i < comp_v1->lcm_entry_count; i++) {
		struct lov_comp_md_entry_v1 *ent = &comp_v1->lcm_entries[i];

		lod_comp = &comp_array[old_cnt + i];
		rc = lod_comp_from_user(lod_comp, comp_v1, i, desc);
		if (rc) {
			for (j = old_cnt; j <= old_cnt + i; j++)
				lod_set_pool(&comp_array[j].llc_pool, NULL);
			OBD_FREE_PTR_ARRAY_LARGE(comp_array, array_cnt);
			OBD_FREE_PTR_ARRAY(mirrors, lo->ldo_mirror_count + 1);
			GOTO(unlock, rc);
		}
		/* only the flags a client may set at creation, as for the
		 * copy merged by the old extend; the resync instantiates and
		 * fills the new mirror
		 */
		lod_comp->llc_flags &= LCME_CL_COMP_FLAGS;
		lod_comp->llc_flags |= LCME_FL_STALE;
		lod_comp->llc_id = LCME_ID_INVAL;
		if (lod_comp->llc_flags & LCME_FL_PARITY) {
			lod_comp->llc_mirror_link_id =
				lcme_timestamp_id_unpack(ent->lcme_time_and_id);
		} else {
			/* no parity of the file protects a new mirror */
			lod_comp->llc_flags &= ~LCME_FL_IS_LINK_ID;
			lod_comp->llc_dstripe_count = 0;
			lod_comp->llc_cstripe_count = 0;
		}
		if (lov_pattern(lod_comp->llc_pattern) & LOV_PATTERN_COMPRESS) {
			lod_comp->llc_compr_type = ent->lcme_compr_type;
			lod_comp->llc_compr_lvl = ent->lcme_compr_lvl;
			lod_comp->llc_compr_chunk_lum_bits =
				ent->lcme_compr_chunk_lum_bits;
		}
	}

	OBD_FREE_PTR_ARRAY_LARGE(lo->ldo_comp_entries, old_cnt);
	lo->ldo_comp_entries = comp_array;
	lo->ldo_comp_cnt = array_cnt;
	OBD_FREE_PTR_ARRAY(lo->ldo_mirrors, lo->ldo_mirror_count);
	lo->ldo_mirrors = mirrors;
	lo->ldo_mirror_count++;
	lo->ldo_is_composite = 1;
	/* lod_striping_reload() of a plain file leaves it uncached */
	lo->ldo_comp_cached = 1;
	if (lo->ldo_flr_state == LCM_FL_NONE)
		lo->ldo_flr_state = LCM_FL_RDONLY;

	/* number the new components as a merge does */
	lod_obj_inc_layout_gen(lo);
	for (i = old_cnt; i < array_cnt; i++) {
		struct lod_layout_component *data;

		lod_comp = &lo->ldo_comp_entries[i];
		lod_comp->llc_id = pflr_id(mirror_id, i - old_cnt + 1);

		if (!(lod_comp->llc_flags & LCME_FL_PARITY))
			continue;

		/* bind the parity to the data component it protects */
		if (lod_comp->llc_flags & LCME_FL_IS_LINK_ID)
			GOTO(unlock, rc = -EINVAL);

		for (j = 0; j < old_cnt; j++) {
			data = &lo->ldo_comp_entries[j];
			if (data->llc_flags & LCME_FL_PARITY ||
			    mirror_id_of(data->llc_id) !=
			    lod_comp->llc_mirror_link_id ||
			    !lu_extent_is_equal(&data->llc_extent,
						&lod_comp->llc_extent))
				continue;

			if (data->llc_mirror_link_id)
				GOTO(unlock, rc = -EEXIST);

			data->llc_mirror_link_id = mirror_id;
			data->llc_dstripe_count = lod_comp->llc_dstripe_count;
			data->llc_cstripe_count = lod_comp->llc_cstripe_count;
			break;
		}
		if (j == old_cnt)
			GOTO(unlock, rc = -EINVAL);
	}

	rc = lod_fill_mirrors(lo);
	if (rc)
		GOTO(unlock, rc);

	info->lti_buf.lb_len = lod_comp_md_size(lo, false);
	rc = lod_sub_declare_xattr_set(env, dt_object_child(dt), &info->lti_buf,
				       XATTR_NAME_LOV, 0, th);
unlock:
	mutex_unlock(&lo->ldo_layout_mutex);

	RETURN(rc);
}

/**
 * lod_declare_modify_layout() - Declare layout add/set/del
 * @env: execution environment
 * @dt: object
 * @name: name of xattr
 * @buf: lu_buf contains xattr value
 * @th: transaction handle
 *
 * operations issued by special xattr names:
 * XATTR_LUSTRE_LOV.add		add component(s) to existing file
 * XATTR_LUSTRE_LOV.del		delete component(s) from existing file
 * XATTR_LUSTRE_LOV.set.$field	set specified field of certain component(s)
 * XATTR_LUSTRE_LOV.extend	add a stale mirror to existing file
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_declare_modify_layout(const struct lu_env *env,
				     struct dt_object *dt,
				     const char *name,
				     const struct lu_buf *buf,
				     struct thandle *th)
{
	struct lod_device *d = lu2lod_dev(dt->do_lu.lo_dev);
	struct lod_object *lo = lod_dt_obj(dt);
	char *op;
	int rc, len = strlen(XATTR_LUSTRE_LOV);
	ENTRY;

	LASSERT(dt_object_exists(dt));

	if (strlen(name) <= len || name[len] != '.') {
		CDEBUG(D_LAYOUT, "%s: invalid xattr name: %s\n",
		       lod2obd(d)->obd_name, name);
		RETURN(-EINVAL);
	}
	len++;

	rc = lod_striping_load(env, lo);
	if (rc)
		GOTO(unlock, rc);

	op = (char *)name + len;
	if (strcmp(op, "extend") == 0) {
		rc = lod_declare_layout_extend(env, dt, buf, th);
		GOTO(unlock, rc);
	}

	/* the layout to be modified must be a composite layout */
	if (!lo->ldo_is_composite) {
		CDEBUG(D_LAYOUT, "%s: object "DFID" isn't a composite file.\n",
		       lod2obd(d)->obd_name, PFID(lu_object_fid(&dt->do_lu)));
		GOTO(unlock, rc = -EINVAL);
	}

	if (strcmp(op, "add") == 0) {
		rc = lod_declare_layout_add(env, dt, buf, th);
	} else if (strcmp(op, "del") == 0) {
		rc = lod_declare_layout_del(env, dt, buf, th);
	} else if (strncmp(op, "set", strlen("set")) == 0) {
		rc = lod_declare_layout_set(env, dt, op, buf, th);
	} else  {
		CDEBUG(D_LAYOUT, "%s: unsupported xattr name:%s\n",
		       lod2obd(d)->obd_name, name);
		GOTO(unlock, rc = -ENOTSUPP);
	}
unlock:
	if (rc)
		lod_striping_free(env, lo);

	RETURN(rc);
}

/**
 * lod_layout_convert() - Convert a plain file lov_mds_md to a composite layout
 * @buf: (lu_buf struct)buffer contains little endian plain file layout [in,out]
 *
 * Returns 0 on success, <0 on failure
 */
static int lod_layout_convert(struct lu_buf *buf)
{
	struct lov_mds_md *lmm = buf->lb_buf;
	struct lov_mds_md *lmm_save;
	struct lov_comp_md_v1 *lcm;
	struct lov_comp_md_entry_v1 *lcme;
	size_t size;
	__u32 blob_size;
	int rc = 0;
	ENTRY;

	/* realloc buffer to a composite layout which contains one component */
	blob_size = lov_mds_md_size(le16_to_cpu(lmm->lmm_stripe_count),
				    le32_to_cpu(lmm->lmm_magic));
	size = sizeof(*lcm) + sizeof(*lcme) + blob_size;

	OBD_ALLOC_LARGE(lmm_save, blob_size);
	if (!lmm_save)
		GOTO(out, rc = -ENOMEM);

	memcpy(lmm_save, lmm, blob_size);

	lu_buf_check_and_alloc(buf, size_roundup_power2(size));
	if (buf->lb_buf == NULL)
		GOTO(out, rc = -ENOMEM);

	lcm = buf->lb_buf;
	memset(lcm, 0, sizeof(*lcm) + sizeof(*lcme));
	lcm->lcm_magic = cpu_to_le32(LOV_MAGIC_COMP_V1);
	lcm->lcm_size = cpu_to_le32(size);
	lcm->lcm_layout_gen = cpu_to_le32(le16_to_cpu(
						lmm_save->lmm_layout_gen));
	lcm->lcm_flags = cpu_to_le16(LCM_FL_NONE);
	lcm->lcm_entry_count = cpu_to_le16(1);

	lcme = &lcm->lcm_entries[0];
	lcme->lcme_id = cpu_to_le32(1);
	lcme->lcme_flags = cpu_to_le32(LCME_FL_INIT);
	lcme->lcme_extent.e_start = 0;
	lcme->lcme_extent.e_end = cpu_to_le64(OBD_OBJECT_EOF);
	lcme->lcme_offset = cpu_to_le32(sizeof(*lcm) + sizeof(*lcme));
	lcme->lcme_size = cpu_to_le32(blob_size);

	memcpy((char *)lcm + lcme->lcme_offset, (char *)lmm_save, blob_size);

	EXIT;
out:
	if (lmm_save)
		OBD_FREE_LARGE(lmm_save, blob_size);
	return rc;
}

/*
 * Merge layouts to form a mirrored file.
 */
static int lod_declare_layout_merge(const struct lu_env *env,
				    struct dt_object *dt,
				    const struct lu_buf *mbuf, bool stale,
				    struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lu_buf *buf = &info->lti_buf;
	struct lod_object *lo = lod_dt_obj(dt);
	struct lov_comp_md_v1 *lcm;
	struct lov_comp_md_v1 *cur_lcm;
	struct lov_comp_md_v1 *merge_lcm;
	struct lov_comp_md_entry_v1 *lcme;
	struct lov_mds_md_v1 *lmm;
	size_t size = 0;
	size_t offset;
	__u16 cur_entry_count;
	__u16 merge_entry_count;
	__u16 new_entry_count;
	__u32 id = 0;
	__u16 mirror_id = 0;
	__u32 mirror_count;
	int rc, i;
	bool merge_has_dom;

	ENTRY;

	merge_lcm = mbuf->lb_buf;
	if (mbuf->lb_len < sizeof(*merge_lcm))
		RETURN(-EINVAL);

	/* must be an existing layout from disk */
	if (le32_to_cpu(merge_lcm->lcm_magic) != LOV_MAGIC_COMP_V1)
		RETURN(-EINVAL);

	merge_entry_count = le16_to_cpu(merge_lcm->lcm_entry_count);

	/* do not allow to merge two mirrored files */
	if (le16_to_cpu(merge_lcm->lcm_mirror_count))
		RETURN(-EBUSY);

	/* verify the target buffer */
	rc = lod_get_lov_ea(env, lo);
	if (rc <= 0)
		RETURN(rc ? : -ENODATA);

	cur_lcm = info->lti_ea_buf.lb_buf;
	switch (le32_to_cpu(cur_lcm->lcm_magic)) {
	case LOV_MAGIC_V1:
	case LOV_MAGIC_V3:
		rc = lod_layout_convert(&info->lti_ea_buf);
		break;
	case LOV_MAGIC_COMP_V1:
	case LOV_MAGIC_SEL:
		rc = 0;
		break;
	default:
		rc = -EINVAL;
	}
	if (rc)
		RETURN(rc);

	/* info->lti_ea_buf could be reallocated in lod_layout_convert() */
	cur_lcm = info->lti_ea_buf.lb_buf;
	cur_entry_count = le16_to_cpu(cur_lcm->lcm_entry_count);

	/* 'lcm_mirror_count + 1' is the current # of mirrors the file has */
	mirror_count = le16_to_cpu(cur_lcm->lcm_mirror_count) + 1;
	if (mirror_count + 1 >
	    lu2lod_dev(lo->ldo_obj.do_lu.lo_dev)->lod_mirror_count_max)
		RETURN(-ERANGE);

	/* size of new layout */
	size = le32_to_cpu(cur_lcm->lcm_size) +
	       le32_to_cpu(merge_lcm->lcm_size) - sizeof(*cur_lcm);

	memset(buf, 0, sizeof(*buf));
	lu_buf_alloc(buf, size);
	if (buf->lb_buf == NULL)
		RETURN(-ENOMEM);

	lcm = buf->lb_buf;
	memcpy(lcm, cur_lcm, sizeof(*lcm) + cur_entry_count * sizeof(*lcme));

	offset = sizeof(*lcm) +
		 sizeof(*lcme) * (cur_entry_count + merge_entry_count);
	for (i = 0; i < cur_entry_count; i++) {
		struct lov_comp_md_entry_v1 *cur_lcme;

		lcme = &lcm->lcm_entries[i];
		cur_lcme = &cur_lcm->lcm_entries[i];

		lcme->lcme_offset = cpu_to_le32(offset);
		memcpy((char *)lcm + offset,
		       (char *)cur_lcm + le32_to_cpu(cur_lcme->lcme_offset),
		       le32_to_cpu(lcme->lcme_size));

		offset += le32_to_cpu(lcme->lcme_size);

		if (mirror_count == 1 &&
		    mirror_id_of(le32_to_cpu(lcme->lcme_id)) == 0) {
			/* Add mirror from a non-flr file, create new mirror ID.
			 * Otherwise, keep existing mirror's component ID, used
			 * for mirror extension.
			 */
			id = pflr_id(1, i + 1);
			lcme->lcme_id = cpu_to_le32(id);
		}

		id = max(le32_to_cpu(lcme->lcme_id), id);
	}

	mirror_id = mirror_id_of(id) + 1;

	/* check if first entry in new layout is DOM */
	lmm = (struct lov_mds_md_v1 *)((char *)merge_lcm +
					merge_lcm->lcm_entries[0].lcme_offset);
	merge_has_dom = lov_pattern(le32_to_cpu(lmm->lmm_pattern)) &
			LOV_PATTERN_MDT;

	for (i = 0; i < merge_entry_count; i++) {
		struct lov_comp_md_entry_v1 *merge_lcme;

		merge_lcme = &merge_lcm->lcm_entries[i];
		lcme = &lcm->lcm_entries[cur_entry_count + i];

		*lcme = *merge_lcme;
		lcme->lcme_offset = cpu_to_le32(offset);
		if ((merge_has_dom && i == 0) || stale)
			lcme->lcme_flags |= cpu_to_le32(LCME_FL_STALE);

		id = pflr_id(mirror_id, i + 1);
		lcme->lcme_id = cpu_to_le32(id);

		memcpy((char *)lcm + offset,
		       (char *)merge_lcm + le32_to_cpu(merge_lcme->lcme_offset),
		       le32_to_cpu(lcme->lcme_size));

		offset += le32_to_cpu(lcme->lcme_size);
	}

	/*
	 * A parity component merged by 'lfs mirror extend --ec' names the
	 * on-disk data component it protects in lcme_mirror_link_id, out of
	 * reach of lod_bind_data_parity(). Point that data component back at
	 * the parity mirror id, or 'lfs mirror split' cannot see the pair,
	 * and give it the EC geometry, as llapi_layout_comp_add_ec() does:
	 * lod_comp_prep_create() keys the EC allocation of a data component
	 * off lcme_dstripe_count, so a data component instantiated after the
	 * extend would otherwise be placed as a plain component.
	 * A link that resolves to nothing means the data mirror went away
	 * after the client read the layout: refuse the merge rather than
	 * store a half-linked pair that resync can never repair. A data
	 * component that already carries a link id belongs to another parity
	 * mirror; re-stamping it would strand that mirror, so refuse the
	 * merge.
	 */
	new_entry_count = cur_entry_count + merge_entry_count;
	for (i = cur_entry_count; i < new_entry_count; i++) {
		__u32 flags;
		__u16 link_id;
		int j;

		lcme = &lcm->lcm_entries[i];
		flags = le32_to_cpu(lcme->lcme_flags);
		if (!(flags & LCME_FL_PARITY) || flags & LCME_FL_IS_LINK_ID)
			continue;

		link_id = lcme_timestamp_id_unpack(
				le64_to_cpu(lcme->lcme_time_and_id));
		if (!link_id)
			GOTO(out, rc = -EINVAL);

		for (j = 0; j < cur_entry_count; j++) {
			struct lov_comp_md_entry_v1 *data_lcme;
			__u64 time_and_id;
			__u64 timestamp;
			__u16 parity_mid;

			data_lcme = &lcm->lcm_entries[j];
			if (le32_to_cpu(data_lcme->lcme_flags) & LCME_FL_PARITY)
				continue;
			if (mirror_id_of(le32_to_cpu(data_lcme->lcme_id)) !=
			    link_id)
				continue;
			if (data_lcme->lcme_extent.e_start !=
			    lcme->lcme_extent.e_start ||
			    data_lcme->lcme_extent.e_end !=
			    lcme->lcme_extent.e_end)
				continue;

			time_and_id = le64_to_cpu(data_lcme->lcme_time_and_id);
			if (lcme_timestamp_id_unpack(time_and_id))
				GOTO(out, rc = -EEXIST);

			timestamp = lcme_timestamp_time_unpack(time_and_id);
			parity_mid = mirror_id_of(le32_to_cpu(lcme->lcme_id));
			time_and_id = lcme_timestamp_and_id_pack(timestamp,
								 parity_mid);
			data_lcme->lcme_time_and_id = cpu_to_le64(time_and_id);
			data_lcme->lcme_dstripe_count = lcme->lcme_dstripe_count;
			data_lcme->lcme_cstripe_count = lcme->lcme_cstripe_count;
			break;
		}
		if (j == cur_entry_count)
			GOTO(out, rc = -EINVAL);
	}

	/* fixup layout information */
	lcm->lcm_size = cpu_to_le32(size);
	lcm->lcm_entry_count = cpu_to_le16(new_entry_count);
	lcm->lcm_mirror_count = cpu_to_le16(mirror_count);
	if ((le16_to_cpu(lcm->lcm_flags) & LCM_FL_FLR_MASK) == LCM_FL_NONE)
		lcm->lcm_flags = cpu_to_le16((le16_to_cpu(lcm->lcm_flags) &
					      ~LCM_FL_FLR_MASK) |
					     LCM_FL_RDONLY);

	rc = lod_striping_reload(env, lo, buf, LVF_ALL_STALE);
	if (rc)
		GOTO(out, rc);

	lod_obj_inc_layout_gen(lo);
	lcm->lcm_layout_gen = cpu_to_le32(lo->ldo_layout_gen);

	rc = lod_sub_declare_xattr_set(env, dt_object_child(dt), buf,
				       XATTR_NAME_LOV, LU_XATTR_REPLACE, th);

out:
	lu_buf_free(buf);
	RETURN(rc);
}

/*
 * Split layouts, just set the LOVEA with the layout from mbuf.
 */
static int lod_declare_layout_split(const struct lu_env *env,
		struct dt_object *dt, const struct lu_buf *mbuf,
		struct thandle *th)
{
	struct lod_object *lo = lod_dt_obj(dt);
	struct lov_comp_md_v1 *lcm = mbuf->lb_buf;
	int rc;
	ENTRY;

	rc = lod_striping_reload(env, lo, mbuf, LVF_ALL_STALE);
	if (rc)
		RETURN(rc);

	lod_obj_inc_layout_gen(lo);
	/* fix on-disk layout gen */
	lcm->lcm_layout_gen = cpu_to_le32(lo->ldo_layout_gen);

	rc = lod_sub_declare_xattr_set(env, dt_object_child(dt), mbuf,
				       XATTR_NAME_LOV, LU_XATTR_REPLACE, th);
	RETURN(rc);
}

static int lod_layout_declare_or_purge_mirror(const struct lu_env *env,
			struct dt_object *dt, const struct lu_buf *buf,
			struct thandle *th, bool declare)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_device *d = lu2lod_dev(dt->do_lu.lo_dev);
	struct lod_object *lo = lod_dt_obj(dt);
	struct lov_comp_md_v1 *comp_v1 = buf->lb_buf;
	struct lov_comp_md_entry_v1 *entry;
	struct lov_mds_md_v1 *lmm;
	struct dt_object **sub_objs = NULL;
	int rc = 0, i, k, array_count = 0;

	ENTRY;

	/**
	 * other ops (like lod_declare_destroy) could destroying sub objects
	 * as well.
	 */
	mutex_lock(&lo->ldo_layout_mutex);

	if (!declare) {
		/* prepare sub-objects array */
		for (i = 0; i < comp_v1->lcm_entry_count; i++) {
			entry = &comp_v1->lcm_entries[i];

			if (!(entry->lcme_flags & LCME_FL_INIT))
				continue;

			lmm = (struct lov_mds_md_v1 *)
					((char *)comp_v1 + entry->lcme_offset);
			array_count += lmm->lmm_stripe_count;
		}
		OBD_ALLOC_PTR_ARRAY(sub_objs, array_count);
		if (sub_objs == NULL) {
			mutex_unlock(&lo->ldo_layout_mutex);
			RETURN(-ENOMEM);
		}
	}

	k = 0;	/* sub_objs index */
	for (i = 0; i < comp_v1->lcm_entry_count; i++) {
		struct lov_ost_data_v1 *objs;
		struct lu_object *o, *n;
		struct dt_object *dto;
		struct lu_device *nd;
		struct lov_mds_md_v3 *v3;
		__u32 idx;
		int j;

		entry = &comp_v1->lcm_entries[i];

		if (!(entry->lcme_flags & LCME_FL_INIT))
			continue;

		lmm = (struct lov_mds_md_v1 *)
				((char *)comp_v1 + entry->lcme_offset);
		v3 = (struct lov_mds_md_v3 *)lmm;
		if (lmm->lmm_magic == LOV_MAGIC_V3)
			objs = &v3->lmm_objects[0];
		else
			objs = &lmm->lmm_objects[0];

		for (j = 0; j < lmm->lmm_stripe_count; j++) {
			idx = objs[j].l_ost_idx;
			rc = ostid_to_fid(&info->lti_fid, &objs[j].l_ost_oi,
					  idx);
			if (rc)
				GOTO(out, rc);

			if (!fid_is_sane(&info->lti_fid)) {
				CERROR("%s: sub-object insane fid "DFID"\n",
				       lod2obd(d)->obd_name,
				       PFID(&info->lti_fid));
				GOTO(out, rc = -EINVAL);
			}

			lod_getref(&d->lod_ost_descs);

			rc = validate_lod_and_idx(d, idx);
			if (unlikely(rc)) {
				lod_putref(d, &d->lod_ost_descs);
				GOTO(out, rc);
			}

			nd = &OST_TGT(d, idx)->ltd_tgt->dd_lu_dev;
			lod_putref(d, &d->lod_ost_descs);

			o = lu_object_find_at(env, nd, &info->lti_fid, NULL);
			if (IS_ERR(o))
				GOTO(out, rc = PTR_ERR(o));

			n = lu_object_locate(o->lo_header, nd->ld_type);
			if (unlikely(!n)) {
				lu_object_put(env, n);
				GOTO(out, rc = -ENOENT);
			}

			dto = container_of(n, struct dt_object, do_lu);

			if (declare) {
				rc = lod_sub_declare_destroy(env, dto, th);
				dt_object_put(env, dto);
				if (rc)
					GOTO(out, rc);
			} else {
				/**
				 * collect to-be-destroyed sub objects, the
				 * reference would be released after actual
				 * deletion.
				 */
				sub_objs[k] = dto;
				k++;
			}
		} /* for each stripe */
	} /* for each component in the mirror */
out:
	if (!declare) {
		i = 0;
		if (!rc) {
			/* destroy the sub objects */
			for (; i < k; i++) {
				rc = lod_sub_destroy(env, sub_objs[i], th);
				if (rc)
					break;
				dt_object_put(env, sub_objs[i]);
			}
		}
		/**
		 * if a sub object destroy failed, we'd release sub objects
		 * reference get from above sub_objs collection.
		 */
		for (; i < k; i++)
			dt_object_put(env, sub_objs[i]);

		OBD_FREE_PTR_ARRAY(sub_objs, array_count);
	}
	mutex_unlock(&lo->ldo_layout_mutex);

	RETURN(rc);
}

/*
 * Purge layouts, delete sub objects in the mirror stored in the vic_buf,
 * and set the LOVEA with the layout from mbuf.
 */
static int lod_declare_layout_purge(const struct lu_env *env,
		struct dt_object *dt, const struct lu_buf *buf,
		struct thandle *th)
{
	struct lod_device *d = lu2lod_dev(dt->do_lu.lo_dev);
	struct lov_comp_md_v1 *comp_v1 = buf->lb_buf;
	int rc;

	ENTRY;

	if (le32_to_cpu(comp_v1->lcm_magic) != LOV_MAGIC_COMP_V1) {
		CERROR("%s: invalid layout magic %#x != %#x\n",
		       lod2obd(d)->obd_name, le32_to_cpu(comp_v1->lcm_magic),
		       LOV_MAGIC_COMP_V1);
		RETURN(-EINVAL);
	}

	if (cpu_to_le32(LOV_MAGIC_COMP_V1) != LOV_MAGIC_COMP_V1)
		lustre_swab_lov_comp_md_v1(comp_v1);

	/* from now on, @buf contains cpu endian data */

	/* Allow purging a single mirror, or a data + parity mirror pair */
	if (comp_v1->lcm_mirror_count > 1) {
		rc = -EINVAL;
		CERROR("%s: cannot purge %u mirrors at once from "DFID": rc = %d\n",
		       lod2obd(d)->obd_name, comp_v1->lcm_mirror_count + 1,
		       PFID(lu_object_fid(&dt->do_lu)), rc);
		RETURN(rc);
	}

	/* delcare sub objects deletion in the mirror stored in @buf */
	rc = lod_layout_declare_or_purge_mirror(env, dt, buf, th, true);
	RETURN(rc);
}

/* delete sub objects from the mirror stored in @buf */
static int lod_layout_purge(const struct lu_env *env, struct dt_object *dt,
			    const struct lu_buf *buf, struct thandle *th)
{
	int rc;

	ENTRY;
	rc = lod_layout_declare_or_purge_mirror(env, dt, buf, th, false);
	RETURN(rc);
}

/*
 * Implementation of dt_object_operations::do_declare_xattr_set.
 *
 * \see dt_object_operations::do_declare_xattr_set() in the API description
 * for details.
 *
 * the extension to the API:
 *   - declaring LOVEA requests striping creation
 *   - LU_XATTR_REPLACE means layout swap
 */
static int lod_declare_xattr_set(const struct lu_env *env,
				 struct dt_object *dt,
				 const struct lu_attr *attr,
				 const struct lu_buf *buf,
				 const char *name, int fl,
				 struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct dt_object *next = dt_object_child(dt);
	struct lod_object *lo = lod_dt_obj(dt);
	__u32		  mode;
	int		  rc;
	ENTRY;

	mode = dt->do_lu.lo_header->loh_attr & S_IFMT;
	if ((S_ISREG(mode) || mode == 0) &&
	    !(fl & (LU_XATTR_REPLACE | LU_XATTR_MERGE | LU_XATTR_SPLIT |
		    LU_XATTR_PURGE)) &&
	    (strcmp(name, XATTR_NAME_LOV) == 0 ||
	     strcmp(name, XATTR_LUSTRE_LOV) == 0)) {
		struct lu_attr	 *lattr = &lod_env_info(env)->lti_attr;

		/*
		 * this is a request to create object's striping.
		 *
		 * allow to declare predefined striping on a new (!mode) object
		 * which is supposed to be replay of regular file creation
		 * (when LOV setting is declared)
		 *
		 * LU_XATTR_REPLACE is set to indicate a layout swap
		 */
		if (dt_object_exists(dt)) {
			rc = dt_attr_get(env, next, lattr);
			if (rc)
				RETURN(rc);
		} else {
			memset(lattr, 0, sizeof(*lattr));
			lattr->la_valid = LA_TYPE | LA_MODE;
			lattr->la_mode = S_IFREG;
		}
		rc = lod_declare_striped_create(env, dt, lattr, buf, th);
	} else if (fl & LU_XATTR_MERGE) {
		LASSERT(strcmp(name, XATTR_NAME_LOV) == 0 ||
			strcmp(name, XATTR_LUSTRE_LOV) == 0);
		rc = lod_declare_layout_merge(env, dt, buf,
					      !!(fl & LU_XATTR_MERGE_STALE),
					      th);
	} else if (fl & LU_XATTR_SPLIT) {
		LASSERT(strcmp(name, XATTR_NAME_LOV) == 0 ||
			strcmp(name, XATTR_LUSTRE_LOV) == 0);
		rc = lod_declare_layout_split(env, dt, buf, th);
	} else if (fl & LU_XATTR_PURGE) {
		LASSERT(strcmp(name, XATTR_NAME_LOV) == 0 ||
			strcmp(name, XATTR_LUSTRE_LOV) == 0);
		rc = lod_declare_layout_purge(env, dt, buf, th);
	} else if (S_ISREG(mode) &&
		   strlen(name) >= sizeof(XATTR_LUSTRE_LOV) + 3 &&
		   allowed_lustre_lov(name)) {
		/*
		 * this is a request to modify object's striping.
		 * add/set/del component(s).
		 */
		if (!dt_object_exists(dt))
			RETURN(-ENOENT);

		rc = lod_declare_modify_layout(env, dt, name, buf, th);
	} else if (S_ISDIR(mode)) {
		rc = lod_dir_declare_xattr_set(env, dt, buf, name, fl, th);
	} else if (strcmp(name, XATTR_NAME_FID) == 0) {
		rc = lod_replace_parent_fid(env, dt, buf, th, true);
	} else {
		rc = lod_sub_declare_xattr_set(env, next, buf, name, fl, th);
	}

	if (rc == 0 &&
	    (strcmp(name, XATTR_NAME_LOV) == 0 ||
	     strcmp(name, XATTR_LUSTRE_LOV) == 0 || allowed_lustre_lov(name)))
		rc = lod_save_layout_gen_intrans(info, lo);

	RETURN(rc);
}

/**
 * lod_xattr_set_internal() - Apply xattr changes to the object.
 * @env: execution environment
 * @dt: object
 * @buf: buffer pointing to the new value of xattr
 * @name: name of xattr
 * @fl: flags
 * @th: transaction handle
 *
 * Applies xattr changes to the object and the stripes if the latter exist.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_xattr_set_internal(const struct lu_env *env,
				  struct dt_object *dt,
				  const struct lu_buf *buf,
				  const char *name, int fl,
				  struct thandle *th)
{
	struct dt_object	*next = dt_object_child(dt);
	struct lod_object	*lo = lod_dt_obj(dt);
	int			rc;
	int			i;
	ENTRY;

	rc = lod_sub_xattr_set(env, next, buf, name, fl, th);
	if (rc != 0 || !S_ISDIR(dt->do_lu.lo_header->loh_attr))
		RETURN(rc);

	/* Note: Do not set LinkEA on sub-stripes, otherwise
	 * it will confuse the fid2path process(see mdt_path_current()).
	 * The linkEA between master and sub-stripes is set in
	 * lod_xattr_set_lmv(). */
	if (lo->ldo_dir_stripe_count == 0 || strcmp(name, XATTR_NAME_LINK) == 0)
		RETURN(0);

	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		if (!lo->ldo_stripe[i])
			continue;

		if (!dt_object_exists(lo->ldo_stripe[i]))
			continue;

		rc = lod_sub_xattr_set(env, lo->ldo_stripe[i], buf, name,
				       fl, th);
		if (rc != 0)
			break;
	}

	RETURN(rc);
}

/**
 * lod_xattr_del_internal() - Delete an extended attribute.
 * @env: execution environment
 * @dt: object
 * @name: name of xattr
 * @th: transaction handle
 *
 * Deletes specified xattr from the object and the stripes if the latter exist.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_xattr_del_internal(const struct lu_env *env,
				  struct dt_object *dt,
				  const char *name, struct thandle *th)
{
	struct dt_object *next = dt_object_child(dt);
	struct lod_object *lo = lod_dt_obj(dt);
	int i;
	int rc;

	ENTRY;

	rc = lod_sub_xattr_del(env, next, name, th);
	if (rc != 0 || !S_ISDIR(dt->do_lu.lo_header->loh_attr))
		RETURN(rc);

	if (lo->ldo_dir_stripe_count == 0)
		RETURN(rc);

	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		if (!lo->ldo_stripe[i])
			continue;

		if (!dt_object_exists(lo->ldo_stripe[i]))
			continue;

		rc = lod_sub_xattr_del(env, lo->ldo_stripe[i], name, th);
		if (rc != 0)
			break;
	}

	RETURN(rc);
}

/**
 * lod_xattr_set_lov_on_dir() - Set default striping on a directory.
 * @env: execution environment
 * @dt: the striped object
 * @buf: buffer with the striping
 * @name: name of EA
 * @fl: xattr flag (see OSD API description)
 * @th: transaction handle
 *
 * Sets specified striping on a directory object unless it matches the default
 * striping (LOVEA_DELETE_VALUES() macro). In the latter case remove existing
 * EA. This striping will be used when regular file is being created in this
 * directory.
 *
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_xattr_set_lov_on_dir(const struct lu_env *env,
				    struct dt_object *dt,
				    const struct lu_buf *buf,
				    const char *name, int fl,
				    struct thandle *th)
{
	struct lov_user_md_v1	*lum;
	struct lov_user_md_v3	*v3 = NULL;
	const char		*pool_name = NULL;
	int			 rc;
	bool			 is_del;
	ENTRY;

	LASSERT(buf != NULL && buf->lb_buf != NULL);
	lum = buf->lb_buf;

	switch (lum->lmm_magic) {
	case LOV_USER_MAGIC_SPECIFIC:
	case LOV_USER_MAGIC_V3:
		v3 = buf->lb_buf;
		if (lov_pool_is_reserved(v3->lmm_pool_name))
			memset(v3->lmm_pool_name, 0, sizeof(v3->lmm_pool_name));
		else if (v3->lmm_pool_name[0] != '\0')
			pool_name = v3->lmm_pool_name;
		fallthrough;
	case LOV_USER_MAGIC_V1:
		/* if { size, offset, count } = { 0, -1, 0 } and no pool
		 * (i.e. all default values specified) then delete default
		 * striping from dir. */
		CDEBUG(D_LAYOUT,
		       "set default striping: sz %u # %u offset %d %s %s\n",
		       (unsigned)lum->lmm_stripe_size,
		       (unsigned)lum->lmm_stripe_count,
		       (int)lum->lmm_stripe_offset,
		       v3 ? "from" : "", v3 ? v3->lmm_pool_name : "");

		is_del = LOVEA_DELETE_VALUES(lum->lmm_stripe_size,
					     lum->lmm_stripe_count,
					     lum->lmm_stripe_offset,
					     pool_name);
		break;
	case LOV_USER_MAGIC_COMP_V1:
	{
		struct lov_comp_md_v1 *lcm = (struct lov_comp_md_v1 *)lum;
		struct lov_comp_md_entry_v1 *lcme;
		int i, comp_cnt;

		comp_cnt = le16_to_cpu(lcm->lcm_entry_count);
		for (i = 0; i < comp_cnt; i++) {
			lcme = &lcm->lcm_entries[i];
			if (lcme->lcme_flags & cpu_to_le32(LCME_FL_EXTENSION)) {
				lcm->lcm_magic = cpu_to_le32(LOV_MAGIC_SEL);
				break;
			}
		}

		is_del = false;
		break;
	}
	default:
		CERROR("Invalid magic %x\n", lum->lmm_magic);
		RETURN(-EINVAL);
	}

	if (is_del) {
		rc = lod_xattr_del_internal(env, dt, name, th);
		if (rc == -ENODATA)
			rc = 0;
	} else {
		rc = lod_xattr_set_internal(env, dt, buf, name, fl, th);
	}

	RETURN(rc);
}

static int lod_get_default_lov_striping(const struct lu_env *env,
				       struct lod_object *lo,
				       struct lod_default_striping *lds,
				       struct dt_allocation_hint *ah);

/**
 * embed_pool_to_comp_v1() - Helper function to convert compound layout to
 * compound layout with pool
 * @src: source layout
 * @pool: pool to use in @tgt
 * @tgt: target layout [out]
 *
 * Copy lcm_entries array of @src to @tgt. Replace lov_user_md_v1
 * components of @src with lov_user_md_v3 using @pool.  Components are
 * written to @tgt one after another following the entry array, as the
 * caller sized @tgt, whatever the component offsets and sizes in @src.
 */
static void embed_pool_to_comp_v1(const struct lov_comp_md_v1 *src,
				  const char *pool,
				  struct lov_comp_md_v1 *tgt)
{
	int count = le16_to_cpu(src->lcm_entry_count);
	struct lov_comp_md_entry_v1 *entry;
	struct lov_user_md_v1 *lum;
	struct lov_user_md_v3 *lum3;
	__u32 offset;
	int i;

	entry = tgt->lcm_entries;
	offset = sizeof(*tgt) + count * sizeof(tgt->lcm_entries[0]);
	for (i = 0; i < count; i++, entry++) {
		*entry = src->lcm_entries[i];
		entry->lcme_offset = cpu_to_le32(offset);

		lum = (struct lov_user_md_v1 *)((char *)src +
			le32_to_cpu(src->lcm_entries[i].lcme_offset));
		lum3 = (struct lov_user_md_v3 *)((char *)tgt + offset);
		*(struct lov_user_md_v1 *)lum3 = *lum;
		if (lum->lmm_pattern & cpu_to_le32(LOV_PATTERN_MDT)) {
			lum3->lmm_magic = cpu_to_le32(LOV_USER_MAGIC_V1);
			entry->lcme_size = cpu_to_le32(sizeof(*lum));
			offset += sizeof(*lum);
		} else {
			lum3->lmm_magic = cpu_to_le32(LOV_USER_MAGIC_V3);
			entry->lcme_size = cpu_to_le32(sizeof(*lum3));
			strscpy(lum3->lmm_pool_name, pool,
				sizeof(lum3->lmm_pool_name));
			offset += sizeof(*lum3);
		}
	}
}

/**
 * lod_xattr_set_default_lov_on_dir() - Set default striping on a directory.
 * @env: execution environment
 * @dt: the striped object
 * @buf: buffer with the striping
 * @name: name of EA
 * @fl: xattr flag (see OSD API description)
 * @th: transaction handle
 *
 * Sets specified striping on a directory object unless it matches the default
 * striping (LOVEA_DELETE_VALUES() macro). In the latter case remove existing
 * EA. This striping will be used when regular file is being created in this
 * directory.
 * If current default striping includes a pool but specifed striping
 * does not - retain the pool if it exists.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_xattr_set_default_lov_on_dir(const struct lu_env *env,
					    struct dt_object *dt,
					    const struct lu_buf *buf,
					    const char *name, int fl,
					    struct thandle *th)
{
	struct lod_default_striping	*lds = lod_lds_buf_get(env);
	struct lov_user_md_v1		*v1 = buf->lb_buf;
	char				 pool[LOV_MAXPOOLNAME + 1];
	bool				 is_del;
	int				 rc;

	ENTRY;

	/* get existing striping config */
	rc = lod_get_default_lov_striping(env, lod_dt_obj(dt), lds, NULL);
	if (rc)
		RETURN(rc);

	memset(pool, 0, sizeof(pool));
	if (lds->lds_def_striping_set == 1)
		lod_layout_get_pool(lds->lds_def_comp_entries,
				    lds->lds_def_comp_cnt, pool,
				    sizeof(pool));

	is_del = LOVEA_DELETE_VALUES(v1->lmm_stripe_size,
				     v1->lmm_stripe_count,
				     v1->lmm_stripe_offset,
				     NULL);

	/* Retain the pool name if it is not given */
	if (v1->lmm_magic == LOV_USER_MAGIC_V1 && pool[0] != '\0' &&
	    !is_del) {
		struct lod_thread_info *info = lod_env_info(env);
		struct lov_user_md_v3 *v3  = info->lti_ea_buf.lb_buf;

		memset(v3, 0, sizeof(*v3));
		v3->lmm_magic = cpu_to_le32(LOV_USER_MAGIC_V3);
		v3->lmm_pattern = cpu_to_le32(v1->lmm_pattern);
		v3->lmm_stripe_count = cpu_to_le32(v1->lmm_stripe_count);
		v3->lmm_stripe_offset =	cpu_to_le32(v1->lmm_stripe_offset);
		v3->lmm_stripe_size = cpu_to_le32(v1->lmm_stripe_size);

		strscpy(v3->lmm_pool_name, pool, sizeof(v3->lmm_pool_name));

		info->lti_buf.lb_buf = v3;
		info->lti_buf.lb_len = sizeof(*v3);
		rc = lod_xattr_set_lov_on_dir(env, dt, &info->lti_buf,
					      name, fl, th);
	} else if (v1->lmm_magic == LOV_USER_MAGIC_COMP_V1 &&
		   pool[0] != '\0' && !is_del) {
		/*
		 * try to retain the pool from default layout if the
		 * specified component layout does not provide pool
		 * info explicitly
		 */
		struct lod_thread_info *info = lod_env_info(env);
		struct lov_comp_md_v1 *comp_v1 = buf->lb_buf;
		struct lov_comp_md_v1 *comp_v1p;
		struct lov_user_md_v1 *lum;
		int entry_count;
		int i;
		__u32 offset;
		struct lov_comp_md_entry_v1 *entry;
		int size;

		entry_count = le16_to_cpu(comp_v1->lcm_entry_count);
		size = sizeof(*comp_v1) +
			entry_count * sizeof(comp_v1->lcm_entries[0]);
		entry = comp_v1->lcm_entries;
		for (i = 0; i < entry_count; i++, entry++) {
			offset = le32_to_cpu(entry->lcme_offset);
			lum = (struct lov_user_md_v1 *)((char *)comp_v1 +
							offset);
			if (le32_to_cpu(lum->lmm_magic) != LOV_USER_MAGIC_V1)
				/* the i-th component includes pool info */
				break;
			if (lum->lmm_pattern & cpu_to_le32(LOV_PATTERN_MDT))
				size += sizeof(struct lov_user_md_v1);
			else
				size += sizeof(struct lov_user_md_v3);
		}

		if (i == entry_count) {
			/*
			 * re-compose the layout to include the pool for
			 * each component
			 */
			if (info->lti_ea_store_size < size)
				rc = lod_ea_store_resize(info, size);

			if (rc == 0) {
				comp_v1p = info->lti_ea_buf.lb_buf;
				*comp_v1p = *comp_v1;
				comp_v1p->lcm_size = cpu_to_le32(size);
				embed_pool_to_comp_v1(comp_v1, pool, comp_v1p);

				info->lti_buf.lb_buf = comp_v1p;
				info->lti_buf.lb_len = size;
				rc = lod_xattr_set_lov_on_dir(env, dt,
							      &info->lti_buf,
							      name, fl, th);
			}
		} else {
			rc = lod_xattr_set_lov_on_dir(env, dt, buf, name, fl,
						      th);
		}
	} else {
		rc = lod_xattr_set_lov_on_dir(env, dt, buf, name, fl, th);
	}

	if (lds->lds_def_striping_set == 1 && lds->lds_def_comp_entries != NULL)
		lod_free_def_comp_entries(lds);

	RETURN(rc);
}

/**
 * lod_xattr_set_default_lmv_on_dir() - Set default striping on directory object
 * @env: execution environment
 * @dt: the striped object
 * @buf: buffer with the striping
 * @name: name of EA
 * @fl: xattr flag (see OSD API description)
 * @th: transaction handle
 *
 * Sets specified striping on a directory object unless it matches the default
 * striping (LOVEA_DELETE_VALUES() macro). In the latter case remove existing
 * EA. This striping will be used when a new directory is being created in the
 * directory.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_xattr_set_default_lmv_on_dir(const struct lu_env *env,
					    struct dt_object *dt,
					    const struct lu_buf *buf,
					    const char *name, int fl,
					    struct thandle *th)
{
	struct lmv_user_md_v1 *lum;
	int rc;

	ENTRY;

	LASSERT(buf != NULL && buf->lb_buf != NULL);
	lum = buf->lb_buf;

	CDEBUG(D_INFO,
	       "set default stripe_count # %u stripe_offset %d hash %u\n",
	      le32_to_cpu(lum->lum_stripe_count),
	      (int)le32_to_cpu(lum->lum_stripe_offset),
	      le32_to_cpu(lum->lum_hash_type));

	if (LMVEA_DELETE_VALUES((le32_to_cpu(lum->lum_stripe_count)),
				 le32_to_cpu(lum->lum_stripe_offset)) &&
	    le32_to_cpu(lum->lum_magic) == LMV_USER_MAGIC) {
		rc = lod_xattr_del_internal(env, dt, name, th);
		if (rc == -ENODATA)
			rc = 0;
	} else {
		rc = lod_xattr_set_internal(env, dt, buf, name, fl, th);
		if (rc != 0)
			RETURN(rc);
	}

	RETURN(rc);
}

/**
 * lod_xattr_set_lmv() - Turn directory into a striped directory.
 * @env: execution environment
 * @dt: the striped object
 * @buf: buf lmv_user_md for create, or lmv_mds_md for replay
 * @name: not used currently
 * @fl: xattr flag (see OSD API description)
 * @th: transaction handle
 *
 * During replay the client sends the striping created before MDT
 * failure, then the layer above LOD sends this defined striping
 * using ->do_xattr_set(), so LOD uses this method to replay creation
 * of the stripes. Notice the original information for the striping
 * (#stripes, FIDs, etc) was transferred in declare path.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_xattr_set_lmv(const struct lu_env *env, struct dt_object *dt,
			     const struct lu_buf *buf, const char *name,
			     int fl, struct thandle *th)
{
	struct lod_object *lo = lod_dt_obj(dt);
	struct lod_thread_info *info = lod_env_info(env);
	struct lu_attr *attr = &info->lti_attr;
	struct dt_object_format *dof = &info->lti_format;
	struct lu_buf lmv_buf;
	struct lu_buf slave_lmv_buf;
	struct lmv_user_md *lum = buf->lb_buf;
	struct lmv_mds_md_v1 *lmm;
	struct lmv_mds_md_v1 *slave_lmm = NULL;
	struct dt_insert_rec *rec = &info->lti_dt_rec;
	int i;
	int rc;
	ENTRY;

	/* lum is used to know whether it's replay */
	LASSERT(lum);
	if (!S_ISDIR(dt->do_lu.lo_header->loh_attr))
		RETURN(-ENOTDIR);

	/* The stripes are supposed to be allocated in declare phase,
	 * if there are no stripes being allocated, it will skip */
	if (lo->ldo_dir_stripe_count == 0) {
		if (lo->ldo_is_foreign) {
			rc = lod_sub_xattr_set(env, dt_object_child(dt), buf,
					       XATTR_NAME_LMV, fl, th);
			if (rc != 0)
				RETURN(rc);
		}
		RETURN(0);
	}

	rc = dt_attr_get(env, dt_object_child(dt), attr);
	if (rc != 0)
		RETURN(rc);

	attr->la_valid &= LA_ATIME | LA_MTIME | LA_CTIME | LA_FLAGS |
			  LA_MODE | LA_UID | LA_GID | LA_TYPE | LA_PROJID;
	dof->dof_type = DFT_DIR;

	rc = lod_prep_lmv_md(env, dt, &lmv_buf);
	if (rc != 0)
		RETURN(rc);
	lmm = lmv_buf.lb_buf;

	OBD_ALLOC_PTR(slave_lmm);
	if (slave_lmm == NULL)
		RETURN(-ENOMEM);

	lod_prep_slave_lmv_md(slave_lmm, lmm);
	slave_lmv_buf.lb_buf = slave_lmm;
	slave_lmv_buf.lb_len = sizeof(*slave_lmm);

	rec->rec_type = S_IFDIR;
	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		struct dt_object *dto = lo->ldo_stripe[i];
		char *stripe_name = info->lti_key;
		struct lu_name *sname;
		struct linkea_data ldata = { NULL };
		struct lu_buf linkea_buf;
		bool stripe_created = false;

		/* OBD_FAIL_MDS_STRIPE_FID may leave stripe uninitialized */
		if (!dto)
			continue;

		/* fail a remote stripe creation */
		if (i && CFS_FAIL_CHECK(OBD_FAIL_MDS_STRIPE_CREATE))
			continue;

		/* if it's replay by client request, and stripe exists on remote
		 * MDT, it means mkdir was partially executed: stripe was
		 * created on remote MDT successfully, but target not in last
		 * run.
		 */
		if (unlikely((le32_to_cpu(lum->lum_magic) == LMV_MAGIC_V1) &&
			     dt_object_exists(dto) && dt_object_remote(dto)))
			stripe_created = true;

		/* don't create stripe if:
		 * 1. it's source stripe of migrating directory
		 * 2. it's existed stripe of splitting directory
		 */
		if ((lod_is_migrating(lo) && i >= lo->ldo_dir_migrate_offset) ||
		    (lod_is_splitting(lo) && i < lo->ldo_dir_split_offset)) {
			if (!dt_object_exists(dto))
				GOTO(out, rc = -EINVAL);
		} else if (!stripe_created) {
			dt_write_lock(env, dto, DT_TGT_CHILD);
			rc = lod_sub_create(env, dto, attr, NULL, dof, th);
			if (rc != 0) {
				dt_write_unlock(env, dto);
				GOTO(out, rc);
			}

			rc = lod_sub_ref_add(env, dto, th);
			dt_write_unlock(env, dto);
			if (rc != 0)
				GOTO(out, rc);

			rec->rec_fid = lu_object_fid(&dto->do_lu);
			rc = lod_sub_insert(env, dto,
					    (const struct dt_rec *)rec,
					    (const struct dt_key *)dot, th);
			if (rc != 0)
				GOTO(out, rc);
		}

		if (!CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_SLAVE_LMV) ||
		    cfs_fail_val != i) {
			if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_BAD_SLAVE_LMV) &&
			    cfs_fail_val == i)
				slave_lmm->lmv_master_mdt_index =
							cpu_to_le32(i + 1);
			else
				slave_lmm->lmv_master_mdt_index =
							cpu_to_le32(i);

			rc = lod_sub_xattr_set(env, dto, &slave_lmv_buf,
					       XATTR_NAME_LMV, 0, th);
			if (rc != 0)
				GOTO(out, rc);
		}

		/* don't insert stripe if it's existed stripe of splitting
		 * directory (this directory is striped).
		 * NB, plain directory will insert itself as the first
		 * stripe in target.
		 */
		if (lod_is_splitting(lo) && lo->ldo_dir_split_offset > 1 &&
		    lo->ldo_dir_split_offset > i)
			continue;

		if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_BAD_SLAVE_NAME) &&
		    cfs_fail_val == i)
			snprintf(stripe_name, sizeof(info->lti_key), DFID":%d",
				 PFID(lu_object_fid(&dto->do_lu)), i + 1);
		else
			snprintf(stripe_name, sizeof(info->lti_key), DFID":%d",
				 PFID(lu_object_fid(&dto->do_lu)), i);

		if (!stripe_created) {
			rec->rec_fid = lu_object_fid(&dt->do_lu);
			rc = lod_sub_insert(env, dto, (struct dt_rec *)rec,
					    (const struct dt_key *)dotdot, th);
			if (rc != 0)
				GOTO(out, rc);

			sname = lod_name_get(env, stripe_name,
					     strlen(stripe_name));
			rc = linkea_links_new(&ldata, &info->lti_linkea_buf,
					      sname, lu_object_fid(&dt->do_lu));
			if (rc != 0)
				GOTO(out, rc);

			linkea_buf.lb_buf = ldata.ld_buf->lb_buf;
			linkea_buf.lb_len = ldata.ld_leh->leh_len;
			rc = lod_sub_xattr_set(env, dto, &linkea_buf,
					       XATTR_NAME_LINK, 0, th);
			if (rc != 0)
				GOTO(out, rc);
		}

		rec->rec_fid = lu_object_fid(&dto->do_lu);
		rc = lod_sub_insert(env, dt_object_child(dt),
				    (const struct dt_rec *)rec,
				    (const struct dt_key *)stripe_name, th);
		if (rc == -EEXIST) {
			CDEBUG(D_INFO, DFID": can't insert stripe %i "DFID"\n",
			     PFID(lod_object_fid(lo)), i,
			     PFID(lu_object_fid(&dt->do_lu)));
			continue;
		}
		if (rc != 0)
			GOTO(out, rc);

		rc = lod_sub_ref_add(env, dt_object_child(dt), th);
		if (rc != 0)
			GOTO(out, rc);
	}

	if (!CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_MASTER_LMV))
		rc = lod_sub_xattr_set(env, dt_object_child(dt),
				       &lmv_buf, XATTR_NAME_LMV, fl, th);
out:
	OBD_FREE_PTR(slave_lmm);

	RETURN(rc);
}

/**
 * lod_dir_striping_create_internal() - Helper function to declare/execute
 * creation of a striped directory
 * @env: execution environment
 * @dt: object
 * @attr: attributes the stripes will be created with
 * @lmu: lmv_user_md if MDT indices are specified
 * @dof: format of stripes (see OSD API description)
 * @th: transaction handle
 * @declare: where to call "declare" or "execute" methods
 *
 * Called in declare/create object path, prepare striping for a directory
 * and prepare defaults data striping for the objects to be created in
 * that directory. Notice the function calls "declaration" or "execution"
 * methods depending on \a declare param. This is a consequence of the
 * current approach while we don't have natural distributed transactions:
 * we basically execute non-local updates in the declare phase. So, the
 * arguments for the both phases are the same and this is the reason for
 * this function to exist.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_dir_striping_create_internal(const struct lu_env *env,
					    struct dt_object *dt,
					    struct lu_attr *attr,
					    const struct lu_buf *lmu,
					    struct dt_object_format *dof,
					    struct thandle *th,
					    bool declare)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_object *lo = lod_dt_obj(dt);
	const struct lod_default_striping *lds = lo->ldo_def_striping;
	int rc;
	ENTRY;

	LASSERT(ergo(lds != NULL,
		     lds->lds_def_striping_set ||
		     lds->lds_dir_def_striping_set));
	LASSERT(lmu);

	if (!LMVEA_DELETE_VALUES(lo->ldo_dir_stripe_count,
				 lo->ldo_dir_stripe_offset)) {
		if (!lmu->lb_buf) {
			/* mkdir by default LMV */
			struct lmv_user_md_v1 *v1 = info->lti_ea_buf.lb_buf;
			int stripe_count = lo->ldo_dir_stripe_count;

			if (info->lti_ea_store_size < sizeof(*v1)) {
				rc = lod_ea_store_resize(info, sizeof(*v1));
				if (rc != 0)
					RETURN(rc);
				v1 = info->lti_ea_buf.lb_buf;
			}

			memset(v1, 0, sizeof(*v1));
			v1->lum_magic = cpu_to_le32(LMV_USER_MAGIC);
			v1->lum_stripe_count = cpu_to_le32(stripe_count);
			v1->lum_stripe_offset =
					cpu_to_le32(lo->ldo_dir_stripe_offset);

			info->lti_buf.lb_buf = v1;
			info->lti_buf.lb_len = sizeof(*v1);
			lmu = &info->lti_buf;
		}

		if (declare)
			rc = lod_declare_xattr_set_lmv(env, dt, attr, lmu, dof,
						       th);
		else
			rc = lod_xattr_set_lmv(env, dt, lmu, XATTR_NAME_LMV, 0,
					       th);
		if (rc != 0)
			RETURN(rc);
	} else if (lmu->lb_buf) {
		/* foreign LMV EA case */
		if (declare) {
			struct lmv_foreign_md *lfm = lmu->lb_buf;

			if (lfm->lfm_magic == LMV_MAGIC_FOREIGN)
				rc = lod_declare_xattr_set_lmv(env, dt, attr,
							       lmu, dof, th);
		} else if (lo->ldo_is_foreign) {
			LASSERT(lo->ldo_foreign_lmv != NULL &&
				lo->ldo_foreign_lmv_size > 0);
			info->lti_buf.lb_buf = lo->ldo_foreign_lmv;
			info->lti_buf.lb_len = lo->ldo_foreign_lmv_size;
			lmu = &info->lti_buf;
			rc = lod_xattr_set_lmv(env, dt, lmu, XATTR_NAME_LMV, 0,
					       th);
		}
	}

	/* Transfer default LMV striping from the parent */
	if (lds != NULL && lds->lds_dir_def_striping_set &&
	    lds->lds_dir_def_max_inherit != LMV_INHERIT_END &&
	    lds->lds_dir_def_max_inherit != LMV_INHERIT_NONE &&
	    !(LMVEA_DELETE_VALUES(lds->lds_dir_def_stripe_count,
				 lds->lds_dir_def_stripe_offset) &&
	      le32_to_cpu(lds->lds_dir_def_hash_type) !=
	      LMV_HASH_TYPE_UNKNOWN)) {
		struct lmv_user_md_v1 *v1 = info->lti_ea_buf.lb_buf;

		if (info->lti_ea_store_size < sizeof(*v1)) {
			rc = lod_ea_store_resize(info, sizeof(*v1));
			if (rc != 0)
				RETURN(rc);
			v1 = info->lti_ea_buf.lb_buf;
		}

		memset(v1, 0, sizeof(*v1));
		v1->lum_magic = cpu_to_le32(LMV_USER_MAGIC);
		v1->lum_stripe_count =
			cpu_to_le32(lds->lds_dir_def_stripe_count);
		v1->lum_stripe_offset =
			cpu_to_le32(lds->lds_dir_def_stripe_offset);
		v1->lum_hash_type =
			cpu_to_le32(lds->lds_dir_def_hash_type);
		v1->lum_max_inherit =
			lmv_inherit_next(lds->lds_dir_def_max_inherit);
		v1->lum_max_inherit_rr =
			lmv_inherit_rr_next(lds->lds_dir_def_max_inherit_rr);

		info->lti_buf.lb_buf = v1;
		info->lti_buf.lb_len = sizeof(*v1);
		if (declare)
			rc = lod_dir_declare_xattr_set(env, dt, &info->lti_buf,
						       XATTR_NAME_DEFAULT_LMV,
						       0, th);
		else
			rc = lod_xattr_set_default_lmv_on_dir(env, dt,
						  &info->lti_buf,
						  XATTR_NAME_DEFAULT_LMV, 0,
						  th);
		if (rc != 0)
			RETURN(rc);
	}

	/* Transfer default LOV striping from the parent */
	if (lds != NULL && lds->lds_def_striping_set &&
	    lds->lds_def_comp_cnt != 0) {
		struct lov_mds_md *lmm;
		int lmm_size = lod_comp_md_size(lo, true);

		if (info->lti_ea_store_size < lmm_size) {
			rc = lod_ea_store_resize(info, lmm_size);
			if (rc != 0)
				RETURN(rc);
		}
		lmm = info->lti_ea_buf.lb_buf;

		memset(lmm, 0, lmm_size);

		rc = lod_generate_lovea(env, lo, lmm, &lmm_size, true);
		if (rc != 0)
			RETURN(rc);

		info->lti_buf.lb_buf = lmm;
		info->lti_buf.lb_len = lmm_size;

		if (declare)
			rc = lod_dir_declare_xattr_set(env, dt, &info->lti_buf,
						       XATTR_NAME_LOV, 0, th);
		else
			rc = lod_xattr_set_lov_on_dir(env, dt, &info->lti_buf,
						      XATTR_NAME_LOV, 0, th);
		if (rc != 0)
			RETURN(rc);
	}

	/* ldo_def_striping is not allocated, clear after use, in case directory
	 * layout is changed later.
	 */
	if (!declare)
		lo->ldo_def_striping = NULL;

	RETURN(0);
}

static int lod_declare_dir_striping_create(const struct lu_env *env,
					   struct dt_object *dt,
					   struct lu_attr *attr,
					   struct lu_buf *lmu,
					   struct dt_object_format *dof,
					   struct thandle *th)
{
	return lod_dir_striping_create_internal(env, dt, attr, lmu, dof, th,
						true);
}

static int lod_dir_striping_create(const struct lu_env *env,
				   struct dt_object *dt,
				   struct lu_attr *attr,
				   const struct lu_buf *lmu,
				   struct dt_object_format *dof,
				   struct thandle *th)
{
	return lod_dir_striping_create_internal(env, dt, attr, lmu, dof, th,
						false);
}

/**
 * lod_generate_and_set_lovea() - Make LOV EA for striped object.
 * @env: execution environment for this thread
 * @lo: LOD object
 * @th: transaction handle
 *
 * Generate striping information and store it in the LOV EA of the given
 * object. The caller must ensure nobody else is calling the function
 * against the object concurrently. The transaction must be started.
 * FLDB service must be running as well; it's used to map FID to the target,
 * which is stored in LOV EA.
 *
 * Return:
 * * %0 if LOV EA is stored successfully
 * * %negative error number on failure
 */
static int lod_generate_and_set_lovea(const struct lu_env *env,
				      struct lod_object *lo,
				      struct thandle *th)
{
	struct lod_thread_info	*info = lod_env_info(env);
	struct dt_object	*next = dt_object_child(&lo->ldo_obj);
	struct lov_mds_md_v1	*lmm;
	int			 rc, lmm_size;
	ENTRY;

	LASSERT(lo);

	if (lo->ldo_comp_cnt == 0 && !lo->ldo_is_foreign) {
		lod_striping_free_nolock(env, lo);
		rc = lod_sub_xattr_del(env, next, XATTR_NAME_LOV, th);
		RETURN(rc);
	}

	lmm_size = lod_comp_md_size(lo, false);
	if (info->lti_ea_store_size < lmm_size) {
		rc = lod_ea_store_resize(info, lmm_size);
		if (rc)
			RETURN(rc);
	}
	lmm = info->lti_ea_buf.lb_buf;

	memset(lmm, 0, lmm_size);

	rc = lod_generate_lovea(env, lo, lmm, &lmm_size, false);
	if (rc)
		RETURN(rc);

	info->lti_buf.lb_buf = lmm;
	info->lti_buf.lb_len = lmm_size;
	rc = lod_sub_xattr_set(env, next, &info->lti_buf,
			       XATTR_NAME_LOV, 0, th);
	RETURN(rc);
}

static __u32 lod_gen_component_id(struct lod_object *lo,
				  int mirror_id, int comp_idx);

/**
 * lod_layout_repeat_comp() - Repeat an existing component
 * @env: execution environment for this thread
 * @lo: object to update the layout of
 * @index: index of component to copy
 *
 * Creates a new layout by replicating an existing component.  Uses striping
 * policy from previous component as a template for the striping for the new
 * new component.
 *
 * New component starts with zero length, will be extended (or removed) before
 * returning layout to client.
 *
 * NB: Reallocates layout components array (lo->ldo_comp_entries), invalidating
 * any pre-existing pointers to components.  Handle with care.
 *
 * Return:
 * * %0 on success
 * * %negative errno on error
 */
static int lod_layout_repeat_comp(const struct lu_env *env,
				  struct lod_object *lo, int index)
{
	struct lod_layout_component *lod_comp;
	struct lod_layout_component *new_comp = NULL;
	struct lod_layout_component *comp_array;
	int rc = 0, i, new_cnt = lo->ldo_comp_cnt + 1;
	__u16 mirror_id;
	int offset = 0;
	ENTRY;

	lod_comp = &lo->ldo_comp_entries[index];
	LASSERT(lod_comp_inited(lod_comp) && lod_comp->llc_id != LCME_ID_INVAL);

	CDEBUG(D_LAYOUT, "repeating component %d\n", index);

	OBD_ALLOC_PTR_ARRAY_LARGE(comp_array, new_cnt);
	if (comp_array == NULL)
		GOTO(out, rc = -ENOMEM);

	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		memcpy(&comp_array[i + offset], &lo->ldo_comp_entries[i],
		       sizeof(*comp_array));

		/* Duplicate this component in to the next slot */
		if (i == index) {
			new_comp = &comp_array[i + 1];
			memcpy(&comp_array[i + 1], &lo->ldo_comp_entries[i],
			       sizeof(*comp_array));
			/* We must now skip this new component when copying */
			offset = 1;
		}
	}

	/* Set up copied component */
	new_comp->llc_flags &= ~LCME_FL_INIT;
	new_comp->llc_stripe = NULL;
	new_comp->llc_stripes_allocated = 0;
	new_comp->llc_ost_indices = NULL;
	new_comp->llc_lost_stripe = false;
	new_comp->llc_stripe_offset = LOV_OFFSET_DEFAULT;
	/* for uninstantiated components, layout gen stores default stripe
	 * offset */
	new_comp->llc_layout_gen = lod_comp->llc_stripe_offset;
	/* This makes the repeated component zero-length, placed at the end of
	 * the preceding component */
	new_comp->llc_extent.e_start = new_comp->llc_extent.e_end;
	new_comp->llc_mirror_link_id = lod_comp->llc_mirror_link_id;
	new_comp->llc_timestamp = lod_comp->llc_timestamp;
	new_comp->llc_pool = NULL;

	rc = lod_set_pool(&new_comp->llc_pool, lod_comp->llc_pool);
	if (rc)
		GOTO(out, rc);

	if (new_comp->llc_ostlist.op_array) {
		__u32 *op_array = NULL;

		OBD_ALLOC(op_array, new_comp->llc_ostlist.op_size);
		if (!op_array)
			GOTO(out, rc = -ENOMEM);
		memcpy(op_array, new_comp->llc_ostlist.op_array,
		       new_comp->llc_ostlist.op_size);
		new_comp->llc_ostlist.op_array = op_array;
	}

	OBD_FREE_PTR_ARRAY_LARGE(lo->ldo_comp_entries, lo->ldo_comp_cnt);
	lo->ldo_comp_entries = comp_array;
	lo->ldo_comp_cnt = new_cnt;

	/* Generate an id for the new component */
	mirror_id = mirror_id_of(new_comp->llc_id);
	new_comp->llc_id = LCME_ID_INVAL;
	new_comp->llc_id = lod_gen_component_id(lo, mirror_id, index + 1);
	if (new_comp->llc_id == LCME_ID_INVAL)
		GOTO(out, rc = -ERANGE);

	EXIT;
out:
	if (rc)
		OBD_FREE_PTR_ARRAY_LARGE(comp_array, new_cnt);

	return rc;
}

static int lod_layout_data_init(struct lod_thread_info *info, __u32 comp_cnt)
{
	ENTRY;

	/* clear memory region that will be used for layout change */
	memset(&info->lti_layout_attr, 0, sizeof(struct lu_attr));
	info->lti_count = 0;

	if (info->lti_comp_size >= comp_cnt)
		RETURN(0);

	if (info->lti_comp_size > 0) {
		OBD_FREE_PTR_ARRAY(info->lti_comp_idx, info->lti_comp_size);
		info->lti_comp_size = 0;
	}

	OBD_ALLOC_PTR_ARRAY(info->lti_comp_idx, comp_cnt);
	if (!info->lti_comp_idx)
		RETURN(-ENOMEM);

	info->lti_comp_size = comp_cnt;
	RETURN(0);
}

/**
 * lod_layout_del_prep_layout() - Prepare new layout minus deleted components
 * @env: execution environment for this thread
 * @lo: object to update the layout of
 * @th: transaction handle for this operation
 *
 * Removes components marked for deletion (LCME_ID_INVAL) by copying to a new
 * layout and skipping those components.  Removes stripe objects if any exist.
 *
 * NB:
 * Reallocates layout components array (lo->ldo_comp_entries), invalidating
 * any pre-existing pointers to components.
 *
 * Caller is responsible for updating mirror end (ldo_mirror[].lme_end).
 *
 * Return:
 * * %positive# of components deleted
 * * %negative errno on error
 */
static int lod_layout_del_prep_layout(const struct lu_env *env,
				      struct lod_object *lo,
				      struct thandle *th)
{
	struct lod_layout_component     *lod_comp;
	struct lod_thread_info  *info = lod_env_info(env);
	int rc = 0, i, j, deleted = 0;

	ENTRY;

	LASSERT(lo->ldo_is_composite);
	LASSERT(lo->ldo_comp_cnt > 0 && lo->ldo_comp_entries != NULL);

	rc = lod_layout_data_init(info, lo->ldo_comp_cnt);
	if (rc)
		RETURN(rc);

	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		lod_comp = &lo->ldo_comp_entries[i];

		if (lod_comp->llc_id != LCME_ID_INVAL) {
			/* Build array of things to keep */
			info->lti_comp_idx[info->lti_count++] = i;
			continue;
		}

		if (lod_comp->llc_magic == LOV_MAGIC_FOREIGN)
			continue;

		lod_obj_set_pool(lo, i, NULL);
		if (lod_comp->llc_ostlist.op_array) {
			OBD_FREE(lod_comp->llc_ostlist.op_array,
				 lod_comp->llc_ostlist.op_size);
			lod_comp->llc_ostlist.op_array = NULL;
			lod_comp->llc_ostlist.op_size = 0;
		}

		deleted++;
		CDEBUG(D_LAYOUT, "deleting comp %d, left %d\n", i,
		       lo->ldo_comp_cnt - deleted);

		/* No striping info for this component */
		if (lod_comp->llc_stripe == NULL)
			continue;

		LASSERT(lod_comp->llc_stripe_count > 0);
		for (j = 0; j < lod_comp->llc_stripe_count; j++) {
			struct dt_object *obj = lod_comp->llc_stripe[j];

			if (obj == NULL)
				continue;

			/* components which are not init have no sub objects
			 * to destroy */
			if (lod_comp_inited(lod_comp)) {
				rc = lod_sub_destroy(env, obj, th);
				if (rc)
					GOTO(out, rc);
			}

			lu_object_put(env, &obj->do_lu);
			lod_comp->llc_stripe[j] = NULL;
		}
		OBD_FREE_PTR_ARRAY(lod_comp->llc_stripe,
				   lod_comp->llc_stripes_allocated);
		lod_comp->llc_stripe = NULL;
		OBD_FREE_PTR_ARRAY(lod_comp->llc_ost_indices,
				   lod_comp->llc_stripes_allocated);
		lod_comp->llc_ost_indices = NULL;
		lod_comp->llc_stripes_allocated = 0;
		lod_comp->llc_lost_stripe = false;
	}

	/* info->lti_count has the amount of left components */
	LASSERTF(info->lti_count >= 0 && info->lti_count < lo->ldo_comp_cnt,
		 "left = %d, lo->ldo_comp_cnt %d\n", (int)info->lti_count,
		 (int)lo->ldo_comp_cnt);

	if (info->lti_count > 0) {
		struct lod_layout_component *comp_array;

		OBD_ALLOC_PTR_ARRAY_LARGE(comp_array, info->lti_count);
		if (comp_array == NULL)
			GOTO(out, rc = -ENOMEM);

		for (i = 0; i < info->lti_count; i++) {
			memcpy(&comp_array[i],
			       &lo->ldo_comp_entries[info->lti_comp_idx[i]],
			       sizeof(*comp_array));
		}

		OBD_FREE_PTR_ARRAY_LARGE(lo->ldo_comp_entries,
					 lo->ldo_comp_cnt);
		lo->ldo_comp_entries = comp_array;
		lo->ldo_comp_cnt = info->lti_count;
	} else {
		lod_free_comp_entries(lo);
	}

	EXIT;
out:
	return rc ? rc : deleted;
}

/**
 * lod_layout_del() - Delete layout component(s)
 * @env: execution environment for this thread
 * @dt: object
 * @th: transaction handle
 *
 * This function sets up the layout data in the env and does the setattrs
 * required to write out the new layout.  The layout itself is modified in
 * lod_layout_del_prep_layout.
 *
 * Return:
 * * %0 on success
 * * %negative error number on failure
 */
static int lod_layout_del(const struct lu_env *env, struct dt_object *dt,
			  struct thandle *th)
{
	struct lod_object *lo = lod_dt_obj(dt);
	struct dt_object *next = dt_object_child(dt);
	struct lu_attr *attr = &lod_env_info(env)->lti_attr;
	int rc;

	LASSERT(lo->ldo_mirror_count == 1);

	mutex_lock(&lo->ldo_layout_mutex);

	rc = lod_layout_del_prep_layout(env, lo, th);
	if (rc < 0)
		GOTO(out, rc);

	/* Only do this if we didn't delete all components */
	if (lo->ldo_comp_cnt > 0) {
		lo->ldo_mirrors[0].lme_end = lo->ldo_comp_cnt - 1;
		lod_obj_inc_layout_gen(lo);
	}

	LASSERT(dt_object_exists(dt));
	rc = dt_attr_get(env, next, attr);
	if (rc)
		GOTO(out, rc);

	if (attr->la_size > 0) {
		attr->la_size = 0;
		attr->la_valid = LA_SIZE;
		rc = lod_sub_attr_set(env, next, attr, th);
		if (rc)
			GOTO(out, rc);
	}

	rc = lod_generate_and_set_lovea(env, lo, th);
	EXIT;
out:
	if (rc)
		lod_striping_free_nolock(env, lo);

	mutex_unlock(&lo->ldo_layout_mutex);

	return rc;
}


/**
 * lod_xattr_set() - Implementation of dt_object_operations::do_xattr_set
 * @env: execution environment for this thread
 * @dt: object to lock for reading
 * @buf: unused, may be removed in the future
 * @name: name of the extended attribute
 * @fl:	LU_XATTR_CREATE - fail if EA exists
 *      LU_XATTR_REPLACE - fail if EA doesn't exist
 * @th: transaction handle
 *
 * Sets specified extended attribute on the object. Three types of EAs are
 * special:
 *   LOV EA - stores striping for a regular file or default striping (when set
 *	      on a directory)
 *   LMV EA - stores a marker for the striped directories
 *   DMV EA - stores default directory striping
 *
 * When striping is applied to a non-striped existing object (this is called
 * late striping), then LOD notices the caller wants to turn the object into a
 * striped one. The stripe objects are created and appropriate EA is set:
 * LOV EA storing all the stripes directly or LMV EA storing just a small header
 * with striping configuration.
 *
 * see dt_object_operations::do_xattr_set() in the API description for details.
 *
 * Return:
 * * %0 on success
 * * %negative on failure
 */
static int lod_xattr_set(const struct lu_env *env,
			 struct dt_object *dt, const struct lu_buf *buf,
			 const char *name, int fl, struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct dt_object *next = dt_object_child(dt);
	struct lod_object *lo = lod_dt_obj(dt);
	int rc = 0;

	ENTRY;

	if (S_ISDIR(dt->do_lu.lo_header->loh_attr) &&
	    !strcmp(name, XATTR_NAME_LMV)) {
		switch (fl) {
		case LU_XATTR_CREATE:
			rc = lod_dir_striping_create(env, dt, NULL, buf, NULL,
						     th);
			break;
		case 0:
		case LU_XATTR_REPLACE:
			rc = lod_dir_layout_set(env, dt, buf, fl, th);
			break;
		default:
			LBUG();
		}

		RETURN(rc);
	} else if (S_ISDIR(dt->do_lu.lo_header->loh_attr) &&
		   strcmp(name, XATTR_NAME_LOV) == 0) {
		rc = lod_xattr_set_default_lov_on_dir(env, dt, buf, name, fl,
						      th);
		RETURN(rc);
	} else if (S_ISDIR(dt->do_lu.lo_header->loh_attr) &&
		   strcmp(name, XATTR_NAME_DEFAULT_LMV) == 0) {
		/* default LMVEA */
		rc = lod_xattr_set_default_lmv_on_dir(env, dt, buf, name, fl,
						      th);
		RETURN(rc);
	} else if (S_ISREG(dt->do_lu.lo_header->loh_attr) &&
		   (strcmp(name, XATTR_NAME_LOV) == 0 ||
		    strcmp(name, XATTR_LUSTRE_LOV) == 0 ||
		    allowed_lustre_lov(name))) {
		/* layout has been changed by others in the transaction */
		rc = lod_check_layout_gen_intrans(info, lo);
		if (rc > 0) {
			CDEBUG(D_LAYOUT,
			       "%s: obj "DFID" gen changed from %d to %d in transaction, retry the transaction\n",
			       dt->do_lu.lo_dev->ld_obd->obd_name,
			       PFID(lu_object_fid(&dt->do_lu)),
			       info->lti_gen[rc - 1], lo->ldo_layout_gen);
			RETURN(-EAGAIN);
		}

		/* in case of lov EA swap, just set it
		 * if not, it is a replay so check striping match what we
		 * already have during req replay, declare_xattr_set()
		 * defines striping, then create() does the work */
		if (fl & LU_XATTR_REPLACE) {
			/* free stripes, then update disk */
			lod_striping_free(env, lod_dt_obj(dt));

			rc = lod_sub_xattr_set(env, next, buf, name, fl, th);
			/* drop a hint set from the old layout meanwhile */
			WRITE_ONCE(lo->ldo_flr_hint, 0);
		} else if (fl & LU_XATTR_SPLIT) {
			rc = lod_sub_xattr_set(env, next, buf, name, fl, th);
			if (rc)
				RETURN(rc);

			rc = lod_striping_reload(env, lo, buf, LVF_ALL_STALE);
			if (rc)
				RETURN(rc);
		} else if (fl & LU_XATTR_PURGE) {
			rc = lod_layout_purge(env, dt, buf, th);
		} else if (dt_object_remote(dt)) {
			/* This only happens during migration, see
			 * mdd_migrate_create(), in which Master MDT will
			 * create a remote target object, and only set
			 * (migrating) stripe EA on the remote object,
			 * and does not need creating each stripes. */
			rc = lod_sub_xattr_set(env, next, buf, name,
						      fl, th);
		} else if (strcmp(name, XATTR_LUSTRE_LOV".del") == 0) {
			/* delete component(s) */
			LASSERT(lod_dt_obj(dt)->ldo_comp_cached);
			rc = lod_layout_del(env, dt, th);
		} else {
			/*
			 * When 'name' is XATTR_LUSTRE_LOV or XATTR_NAME_LOV,
			 * it's going to create file with specified
			 * component(s), the striping must have not being
			 * cached in this case;
			 *
			 * Otherwise, it's going to add/change component(s) to
			 * an existing file, the striping must have been cached
			 * in this case.
			 */
			if (!(fl & LU_XATTR_MERGE))
				LASSERT(equi(!strcmp(name, XATTR_LUSTRE_LOV) ||
					     !strcmp(name, XATTR_NAME_LOV),
					!lod_dt_obj(dt)->ldo_comp_cached));

			rc = lod_striped_create(env, dt, NULL, NULL, th);
			if (rc)
				RETURN(rc);
		}
		RETURN(rc);
	} else if (strcmp(name, XATTR_NAME_FID) == 0) {
		rc = lod_replace_parent_fid(env, dt, buf, th, false);

		RETURN(rc);
	}

	/* then all other xattr */
	rc = lod_xattr_set_internal(env, dt, buf, name, fl, th);

	RETURN(rc);
}

/*
 * Implementation of dt_object_operations::do_declare_xattr_del.
 *
 * see dt_object_operations::do_declare_xattr_del() in the API description
 * for details.
 */
static int lod_declare_xattr_del(const struct lu_env *env,
				 struct dt_object *dt, const char *name,
				 struct thandle *th)
{
	struct lod_object *lo = lod_dt_obj(dt);
	struct dt_object *next = dt_object_child(dt);
	int i;
	int rc;
	ENTRY;

	rc = lod_sub_declare_xattr_del(env, next, name, th);
	if (rc != 0)
		RETURN(rc);

	if (!S_ISDIR(dt->do_lu.lo_header->loh_attr))
		RETURN(0);

	/* NB: don't delete stripe LMV, because when we do this, normally we
	 * will remove stripes, besides, if directory LMV is corrupt, this will
	 * prevent deleting its LMV and fixing it (via LFSCK).
	 */
	if (!strcmp(name, XATTR_NAME_LMV))
		RETURN(0);

	rc = lod_striping_load(env, lo);
	if (rc != 0)
		RETURN(rc);

	if (lo->ldo_dir_stripe_count == 0)
		RETURN(0);

	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		struct dt_object *dto = lo->ldo_stripe[i];

		if (!dto)
			continue;

		if (!dt_object_exists(dto))
			continue;

		rc = lod_sub_declare_xattr_del(env, dto, name, th);
		if (rc != 0)
			break;
	}

	RETURN(rc);
}

/*
 * Implementation of dt_object_operations::do_xattr_del.
 *
 * If EA storing a regular striping is being deleted, then release
 * all the references to the stripe objects in core.
 *
 * see dt_object_operations::do_xattr_del() in the API description for details.
 */
static int lod_xattr_del(const struct lu_env *env, struct dt_object *dt,
			 const char *name, struct thandle *th)
{
	int rc;

	ENTRY;

	if (!strcmp(name, XATTR_NAME_LOV) || !strcmp(name, XATTR_NAME_LMV))
		lod_striping_free(env, lod_dt_obj(dt));

	rc = lod_xattr_del_internal(env, dt, name, th);

	RETURN(rc);
}

/*
 * Implementation of dt_object_operations::do_xattr_list.
 *
 * see dt_object_operations::do_xattr_list() in the API description
 * for details.
 */
static int lod_xattr_list(const struct lu_env *env,
			  struct dt_object *dt, const struct lu_buf *buf)
{
	return dt_xattr_list(env, dt_object_child(dt), buf);
}

static inline int lod_object_will_be_striped(int is_reg, const struct lu_fid *fid)
{
	return (is_reg && fid_seq(fid) != FID_SEQ_LOCAL_FILE);
}

/**
 * lod_comp_copy_ost_lists() - Copy OST list from layout provided by user.
 * @lod_comp: layout_component to be filled
 * @v3: LOV EA V3 user data
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
int lod_comp_copy_ost_lists(struct lod_layout_component *lod_comp,
			    struct lov_user_md_v3 *v3)
{
	int j;

	ENTRY;

	if (v3->lmm_stripe_offset == LOV_OFFSET_DEFAULT)
		v3->lmm_stripe_offset = v3->lmm_objects[0].l_ost_idx;

	if (lod_comp->llc_ostlist.op_array) {
		if (lod_comp->llc_ostlist.op_size >=
		    v3->lmm_stripe_count * sizeof(__u32))  {
			lod_comp->llc_ostlist.op_count =
					v3->lmm_stripe_count;
			goto skip;
		}
		OBD_FREE(lod_comp->llc_ostlist.op_array,
			 lod_comp->llc_ostlist.op_size);
	}

	/* copy ost list from lmm */
	lod_comp->llc_ostlist.op_count = v3->lmm_stripe_count;
	lod_comp->llc_ostlist.op_size = v3->lmm_stripe_count * sizeof(__u32);
	OBD_ALLOC(lod_comp->llc_ostlist.op_array,
		  lod_comp->llc_ostlist.op_size);
	if (!lod_comp->llc_ostlist.op_array)
		RETURN(-ENOMEM);
skip:
	for (j = 0; j < v3->lmm_stripe_count; j++) {
		lod_comp->llc_ostlist.op_array[j] =
			v3->lmm_objects[j].l_ost_idx;
	}

	RETURN(0);
}


/**
 * lod_get_default_lov_striping() - Get default striping.
 * @env: execution environment
 * @lo: object
 * @lds: default striping
 * @dah: pointer to a struct that gives allocation hints
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_get_default_lov_striping(const struct lu_env *env,
					struct lod_object *lo,
					struct lod_default_striping *lds,
					struct dt_allocation_hint *dah)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lov_user_md_v1 *v1 = NULL;
	struct lov_user_md_v3 *v3 = NULL;
	struct lov_comp_md_v1 *lcm = NULL;
	struct lov_comp_md_entry_v1 *lcme = NULL;
	__u32 magic;
	int append_stripe_count = dah != NULL ? dah->dah_append_stripe_count : 0;
	const char *append_pool = (dah != NULL &&
				   dah->dah_append_pool != NULL &&
				   dah->dah_append_pool[0] != '\0') ?
				  dah->dah_append_pool : NULL;
	__u16 entry_count = 1;
	__u16 mirror_count = 0;
	bool want_composite = false;
	int rc, i, j;

	ENTRY;

	lds->lds_def_striping_set = 0;

	rc = lod_get_lov_ea(env, lo);
	if (rc < 0)
		RETURN(rc);

	if (rc < (typeof(rc))sizeof(struct lov_user_md))
		RETURN(0);

	magic = *(__u32 *)info->lti_ea_buf.lb_buf;
	if (magic == __swab32(LOV_USER_MAGIC_V1)) {
		lustre_swab_lov_user_md_v1(info->lti_ea_store);
	} else if (magic == __swab32(LOV_USER_MAGIC_V3)) {
		lustre_swab_lov_user_md_v3(info->lti_ea_store);
	} else if (magic == __swab32(LOV_USER_MAGIC_SPECIFIC)) {
		v3 = (struct lov_user_md_v3 *)info->lti_ea_store;
		lustre_swab_lov_user_md_v3(v3);
		lustre_swab_lov_user_md_objects(v3->lmm_objects,
						v3->lmm_stripe_count);
	} else if (magic == __swab32(LOV_USER_MAGIC_COMP_V1) ||
		   magic == __swab32(LOV_USER_MAGIC_SEL)) {
		lustre_swab_lov_comp_md_v1(info->lti_ea_buf.lb_buf);
	}

	switch (magic) {
	case LOV_MAGIC_V1:
	case LOV_MAGIC_V3:
	case LOV_USER_MAGIC_SPECIFIC:
		v1 = info->lti_ea_buf.lb_buf;
		break;
	case LOV_MAGIC_COMP_V1:
	case LOV_MAGIC_SEL:
		lcm = info->lti_ea_buf.lb_buf;
		entry_count = lcm->lcm_entry_count;
		if (entry_count == 0)
			RETURN(-EINVAL);

		mirror_count = lcm->lcm_mirror_count + 1;
		want_composite = true;
		break;
	default:
		RETURN(-ENOTSUPP);
	}

	if (append_stripe_count != 0 || append_pool != NULL) {
		entry_count = 1;
		mirror_count = 0;
		want_composite = false;
	}

	/* realloc default comp entries if necessary */
	rc = lod_def_striping_comp_resize(lds, entry_count);
	if (rc < 0)
		RETURN(rc);

	lds->lds_def_comp_cnt = entry_count;
	lds->lds_def_striping_is_composite = want_composite;
	lds->lds_def_mirror_cnt = mirror_count;

	for (i = 0; i < entry_count; i++) {
		struct lod_layout_component *llc = &lds->lds_def_comp_entries[i];
		const char *pool;

		/*
		 * reset llc values, llc_stripes is always NULL in the
		 * default striping template, llc_pool will be reset
		 * later below using lod_set_pool().
		 *
		 * XXX At this point llc_pool may point to valid (!)
		 * kmalloced strings from previous RPCs.
		 */
		memset(llc, 0, offsetof(typeof(*llc), llc_pool));

		if (lcm != NULL) {
			lcme = &lcm->lcm_entries[i];
			v1 = (struct lov_user_md *)((char *)lcm +
						    lcme->lcme_offset);

			if (want_composite) {
				llc->llc_extent = lcme->lcme_extent;
				/* We only inherit certain flags from the layout */
				llc->llc_flags = lcme->lcme_flags &
						 LCME_TEMPLATE_FLAGS;

				/*
				 * A directory default is a template that
				 * persists the unbound EC link between data and
				 * parity comps (LCME_FL_IS_LINK_ID + shared
				 * id). For directory templates that have a link
				 * id set, the ids and its flag must be
				 * inherited as well to files to be created. The
				 * link is later bound by lod_bind_data_parity()
				 */
				if (lcme->lcme_flags & LCME_FL_IS_LINK_ID) {
					llc->llc_mirror_link_id =
						lcme_timestamp_id_unpack(
							lcme->lcme_time_and_id);
					llc->llc_flags |= LCME_FL_IS_LINK_ID;
				}
			}
			llc->llc_dstripe_count = lcme->lcme_dstripe_count;
			llc->llc_cstripe_count = lcme->lcme_cstripe_count;
			llc->llc_ec_version = lcme->lcme_ec_version;
		}

		CDEBUG(D_LAYOUT,
		       DFID" magic = %#08x, pattern = %#x, stripe_count = %hd, stripe_size = %u, stripe_offset = %hd, append_pool = '%s', append_stripe_count = %d, dstripe_count = %u, cstripe_count = %u\n",
		       PFID(lu_object_fid(&lo->ldo_obj.do_lu)), v1->lmm_magic,
		       v1->lmm_pattern, (__s16)v1->lmm_stripe_count,
		       v1->lmm_stripe_size, (__s16)v1->lmm_stripe_offset,
		       append_pool ?: "", append_stripe_count,
		       llc->llc_dstripe_count, llc->llc_cstripe_count);

		if (!lov_pattern_available(v1->lmm_pattern) &&
		    !(v1->lmm_pattern & LOV_PATTERN_F_RELEASED)) {
			lod_free_def_comp_entries(lds);
			RETURN(-EINVAL);
		}

		llc->llc_stripe_count = v1->lmm_stripe_count;
		llc->llc_stripe_size = v1->lmm_stripe_size;
		llc->llc_stripe_offset = v1->lmm_stripe_offset;
		llc->llc_pattern = v1->lmm_pattern;

		if (append_stripe_count != 0 || append_pool != NULL)
			llc->llc_pattern = LOV_PATTERN_RAID0;

		/* set parity component pattern */
		if (want_composite && (llc->llc_flags & LCME_FL_PARITY))
			lod_comp_set_ec_pattern(&llc->llc_pattern);

		if (append_stripe_count != 0)
			llc->llc_stripe_count = append_stripe_count;

		pool = NULL;
		if (append_pool != NULL) {
			pool = append_pool;
		} else if (v1->lmm_magic == LOV_USER_MAGIC_V3) {
			/* XXX: sanity check here */
			v3 = (struct lov_user_md_v3 *)v1;
			if (v3->lmm_pool_name[0] != '\0')
				pool = v3->lmm_pool_name;
		}

		lod_set_pool(&llc->llc_pool, pool);

		if (v1->lmm_magic == LOV_USER_MAGIC_SPECIFIC &&
		    append_stripe_count == 0 &&
		    append_pool == NULL) {
			v3 = (struct lov_user_md_v3 *)v1;
			rc = lod_comp_copy_ost_lists(llc, v3);
			if (rc)
				RETURN(rc);
		} else if (llc->llc_ostlist.op_array &&
			   llc->llc_ostlist.op_count) {
			for (j = 0; j < llc->llc_ostlist.op_count; j++)
				llc->llc_ostlist.op_array[j] = -1;
			llc->llc_ostlist.op_count = 0;
		}
	}

	/* a default copied from an EC file pairs data/parity by mirror id */
	if (want_composite)
		lod_layout_unbind_ec_links(lds->lds_def_comp_entries,
					   lds->lds_def_comp_cnt,
					   lcm->lcm_entries);

	/* unconditional: the O_APPEND path copies the EC stripe counts but
	 * clears lds_def_striping_is_composite
	 */
	lod_layout_scrub(lds->lds_def_comp_entries, lds->lds_def_comp_cnt);

	lds->lds_def_striping_set = 1;
	RETURN(rc);
}

static inline void lod_lum2lds(struct lod_default_striping *lds,
			       const struct lmv_user_md *lum)
{
	lds->lds_dir_def_stripe_count = le32_to_cpu(lum->lum_stripe_count);
	lds->lds_dir_def_stripe_offset = le32_to_cpu(lum->lum_stripe_offset);
	lds->lds_dir_def_hash_type = le32_to_cpu(lum->lum_hash_type);
	lds->lds_dir_def_max_inherit = lum->lum_max_inherit;
	lds->lds_dir_def_max_inherit_rr = lum->lum_max_inherit_rr;
	lds->lds_dir_def_striping_set = 1;
}

/**
 * lod_get_default_lmv_striping() - Get default directory striping.
 * @env: execution environment
 * @lo: object
 * @lds: default striping
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_get_default_lmv_striping(const struct lu_env *env,
					struct lod_object *lo,
					struct lod_default_striping *lds)
{
	struct lmv_user_md *lmu;
	int rc;

	lds->lds_dir_def_striping_set = 0;

	rc = lod_get_default_lmv_ea(env, lo);
	if (rc < 0)
		return rc;

	if (rc >= (int)sizeof(*lmu)) {
		struct lod_thread_info *info = lod_env_info(env);

		lmu = info->lti_ea_buf.lb_buf;
		lod_lum2lds(lds, lmu);
	}

	return 0;
}

/**
 * lod_get_default_striping() - Get default striping in the object.
 * @env: execution environment
 * @lo: object
 * @ah: pointer to a struct that gives allocation hints
 * @lds: default striping
 *
 * Get object default striping and default directory striping.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_get_default_striping(const struct lu_env *env,
				    struct lod_object *lo,
				    struct dt_allocation_hint *ah,
				    struct lod_default_striping *lds)
{
	int rc, rc1;

	rc = lod_get_default_lov_striping(env, lo, lds, NULL);
	if (lds->lds_def_striping_set) {
		struct lod_thread_info *info = lod_env_info(env);
		struct lod_device *d = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);

		rc = lod_verify_striping(env, d, lo, &info->lti_buf, false);
		if (rc)
			lds->lds_def_striping_set = 0;
	}

	if (ah->dah_eadata_is_dmv) {
		lod_lum2lds(lds, ah->dah_eadata);
	} else if (ah->dah_dmv_imp_inherit) {
		lds->lds_dir_def_striping_set = 0;
	} else {
		rc1 = lod_get_default_lmv_striping(env, lo, lds);
		if (rc == 0 && rc1 < 0)
			rc = rc1;
	}

	return rc;
}

/**
 * lod_striping_from_default() - Apply default striping on object.
 * @lo: new object
 * @lds: default striping
 * @mode: new object's mode
 *
 * If object striping pattern is not set, set to the one in default striping.
 * The default striping is from parent or fs.
 */
static void lod_striping_from_default(struct lod_object *lo,
				      const struct lod_default_striping *lds,
				      umode_t mode)
{
	struct lod_device *d = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	int i, rc;

	if (lds->lds_def_striping_set && S_ISREG(mode)) {
		struct lov_desc *desc = &d->lod_ost_descs.ltd_lov_desc;

		rc = lod_alloc_comp_entries(lo, lds->lds_def_mirror_cnt,
					    lds->lds_def_comp_cnt);
		if (rc != 0)
			return;

		lo->ldo_is_composite = lds->lds_def_striping_is_composite;
		if (lds->lds_def_mirror_cnt > 1)
			lo->ldo_flr_state = LCM_FL_RDONLY;

		for (i = 0; i < lo->ldo_comp_cnt; i++) {
			struct lod_layout_component *obj_comp =
						&lo->ldo_comp_entries[i];
			struct lod_layout_component *def_comp =
						&lds->lds_def_comp_entries[i];

			CDEBUG(D_LAYOUT,
			       "inherit "DFID" file layout from default: flags=%#x size=%u nr=%u offset=%u pattern=%#x pool=%s\n",
			       PFID(lu_object_fid(&lo->ldo_obj.do_lu)),
			       def_comp->llc_flags,
			       def_comp->llc_stripe_size,
			       def_comp->llc_stripe_count,
			       def_comp->llc_stripe_offset,
			       def_comp->llc_pattern,
			       def_comp->llc_pool ?: "");

			*obj_comp = *def_comp;
			if (def_comp->llc_pool != NULL) {
				/* pointer was copied from def_comp */
				obj_comp->llc_pool = NULL;
				lod_obj_set_pool(lo, i, def_comp->llc_pool);
			}

			/* copy ost list */
			if (def_comp->llc_ostlist.op_array &&
			    def_comp->llc_ostlist.op_count) {
				OBD_ALLOC(obj_comp->llc_ostlist.op_array,
					  obj_comp->llc_ostlist.op_size);
				if (!obj_comp->llc_ostlist.op_array)
					return;
				memcpy(obj_comp->llc_ostlist.op_array,
				       def_comp->llc_ostlist.op_array,
				       obj_comp->llc_ostlist.op_size);
			} else if (def_comp->llc_ostlist.op_array) {
				obj_comp->llc_ostlist.op_array = NULL;
			}

			/*
			 * Don't initialize these fields for plain layout
			 * (v1/v3) here, they are inherited in the order of
			 * 'parent' -> 'fs default (root)' -> 'global default
			 * values for stripe_count & stripe_size'.
			 *
			 * see lod_ah_init().
			 */
			if (!lo->ldo_is_composite)
				continue;

			lod_adjust_stripe_info(obj_comp, desc, 0);
		}
	} else if (lds->lds_dir_def_striping_set && S_ISDIR(mode)) {
		if (lo->ldo_dir_stripe_count == 0)
			lo->ldo_dir_stripe_count =
				lds->lds_dir_def_stripe_count;
		if (lo->ldo_dir_stripe_offset == LMV_OFFSET_DEFAULT)
			lo->ldo_dir_stripe_offset =
				lds->lds_dir_def_stripe_offset;
		if (lo->ldo_dir_hash_type == LMV_HASH_TYPE_UNKNOWN)
			lo->ldo_dir_hash_type = lds->lds_dir_def_hash_type;

		CDEBUG(D_LAYOUT,
		       "inherit "DFID" dir layout from default: count=%hu offset=%u hash_type=%x\n",
		       PFID(lu_object_fid(&lo->ldo_obj.do_lu)),
		       lo->ldo_dir_stripe_count, lo->ldo_dir_stripe_offset,
		       lo->ldo_dir_hash_type);
	}
}

static inline bool lod_need_inherit_more(struct lod_object *lo, bool from_root,
					 const char *append_pool)
{
	struct lod_layout_component *lod_comp;

	if (lo->ldo_comp_cnt == 0)
		return true;

	if (lo->ldo_is_composite)
		return false;

	lod_comp = &lo->ldo_comp_entries[0];

	if (lod_comp->llc_stripe_count <= 0 ||
	    lod_comp->llc_stripe_size <= 0)
		return true;

	if (from_root && (lod_comp->llc_pool == NULL ||
			  lod_comp->llc_stripe_offset == LOV_OFFSET_DEFAULT))
		return true;

	if (append_pool && append_pool[0])
		return true;

	return false;
}

/*
 * Implementation of dt_object_operations::do_ah_init.
 *
 * This method is used to make a decision on the striping configuration for the
 * object being created. It can be taken from the \a parent object if it exists,
 * or filesystem's default. The resulting configuration (number of stripes,
 * stripe size/offset, pool name, hash_type, etc.) is stored in the object
 * itself and will be used by the methods like ->doo_declare_create().
 *
 * see dt_object_operations::do_ah_init() in the API description for details.
 */
static void lod_ah_init(const struct lu_env *env,
			struct dt_allocation_hint *ah,
			struct dt_object *parent,
			struct dt_object *child,
			umode_t child_mode)
{
	struct lod_device *d = lu2lod_dev(child->do_lu.lo_dev);
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_default_striping *lds = lod_lds_buf_get(env);
	struct dt_object *nextp = NULL;
	struct dt_object *nextc;
	struct lod_object *lp = NULL;
	struct lod_object *lc;
	struct lov_desc *desc;
	struct lod_layout_component *lod_comp;
	int rc;
	ENTRY;

	LASSERT(child);

	if (ah->dah_append_stripe_count == -1)
		ah->dah_append_stripe_count =
			d->lod_ost_descs.ltd_lov_desc.ld_tgt_count;

	if (likely(parent)) {
		nextp = dt_object_child(parent);
		lp = lod_dt_obj(parent);
	}

	nextc = dt_object_child(child);
	lc = lod_dt_obj(child);

	LASSERT(!lod_obj_is_striped(child));
	/* default layout template may have been set on the regular file
	 * when this is called from mdd_create_data() */
	if (S_ISREG(child_mode))
		lod_free_comp_entries(lc);

	if (!dt_object_exists(nextc))
		nextc->do_ops->do_ah_init(env, ah, nextp, nextc, child_mode);

	if (S_ISDIR(child_mode)) {
		const struct lmv_user_md_v1 *lum1 = ah->dah_eadata;
		int max_stripe_count = 0;
		int mdt_count = d->lod_remote_mdt_count + 1;

		/* other default values are 0 */
		lc->ldo_dir_stripe_offset = LMV_OFFSET_DEFAULT;

		/* no default striping configuration is needed for
		 * foreign dirs
		 */
		if (ah->dah_eadata != NULL && ah->dah_eadata_len != 0 &&
		    le32_to_cpu(lum1->lum_magic) == LMV_MAGIC_FOREIGN) {
			lc->ldo_is_foreign = true;
			/* keep stripe_count 0 and stripe_offset -1 */
			CDEBUG(D_INFO, "no default striping for foreign dir\n");
			RETURN_EXIT;
		}

		if (likely(lp != NULL))
			lod_get_default_striping(env, lp, ah, lds);

		/* It should always honour the specified stripes */
		if (ah->dah_eadata && ah->dah_eadata_len &&
		    !ah->dah_eadata_is_dmv &&
		    (le32_to_cpu(lum1->lum_magic) == LMV_USER_MAGIC ||
		     le32_to_cpu(lum1->lum_magic) == LMV_USER_MAGIC_SPECIFIC ||
		     le32_to_cpu(lum1->lum_magic) == LMV_MAGIC_V1)) {
			lc->ldo_dir_stripe_count =
				le32_to_cpu(lum1->lum_stripe_count);
			lc->ldo_dir_stripe_offset =
				le32_to_cpu(lum1->lum_stripe_offset);
			lc->ldo_dir_hash_type =
				le32_to_cpu(lum1->lum_hash_type);
			CDEBUG(D_INFO,
			       "set dirstripe: count %hu, offset %d, hash %x\n",
				lc->ldo_dir_stripe_count,
				(int)lc->ldo_dir_stripe_offset,
				lc->ldo_dir_hash_type);

			if (d->lod_mdt_descs.ltd_lmv_desc.ld_active_tgt_count &&
			    lc->ldo_dir_stripe_count < 2 &&
			    lum1->lum_max_inherit != LMV_INHERIT_NONE) {
				/* when filesystem-wide default LMV is set, dirs
				 * will be created on MDT by space usage, but if
				 * dir is created with "lfs mkdir -c 1 ...", its
				 * subdirs should be kept on the same MDT. To
				 * guarantee this, set default LMV for such dir.
				 */
				lds->lds_dir_def_stripe_count =
					le32_to_cpu(lum1->lum_stripe_count);
				/* if "-1" stripe offset is set, save current
				 * MDT index in default LMV.
				 */
				if (le32_to_cpu(lum1->lum_stripe_offset) ==
				    LMV_OFFSET_DEFAULT)
					lds->lds_dir_def_stripe_offset =
						lod2lu_dev(d)->ld_site->ld_seq_site->ss_node_id;
				else
					lds->lds_dir_def_stripe_offset =
						le32_to_cpu(lum1->lum_stripe_offset);
				lds->lds_dir_def_hash_type =
					le32_to_cpu(lum1->lum_hash_type);
				lds->lds_dir_def_max_inherit =
					lum1->lum_max_inherit;
				/* it will be decreased by 1 later in setting */
				if (lum1->lum_max_inherit >= LMV_INHERIT_END &&
				    lum1->lum_max_inherit < LMV_INHERIT_MAX)
					lds->lds_dir_def_max_inherit++;
				lds->lds_dir_def_max_inherit_rr =
					lum1->lum_max_inherit_rr;
				lds->lds_dir_def_striping_set = 1;
				/* don't inherit LOV from ROOT */
				if (lds->lds_def_striping_set &&
				    fid_is_root(lod_object_fid(lp)))
					lds->lds_def_striping_set = 0;
				lc->ldo_def_striping = lds;
			} else if (lds->lds_def_striping_set &&
				   !fid_is_root(lod_object_fid(lp))) {
				/* don't inherit default LMV for "lfs mkdir" */
				lds->lds_dir_def_striping_set = 0;
				lc->ldo_def_striping = lds;
			}
		} else {
			/* inherit default striping except ROOT */
			if ((lds->lds_def_striping_set ||
			     lds->lds_dir_def_striping_set) &&
			    !fid_is_root(lod_object_fid(lp)))
				lc->ldo_def_striping = lds;

			/* transfer defaults LMV to new directory */
			lod_striping_from_default(lc, lds, child_mode);

			/* set count 0 to create normal directory */
			if (lc->ldo_dir_stripe_count == 1)
				lc->ldo_dir_stripe_count = 0;

			/* do not save default LMV on server */
			if (ah->dah_dmv_imp_inherit) {
				lds->lds_dir_def_striping_set = 0;
				if (!lds->lds_def_striping_set)
					lc->ldo_def_striping = NULL;
			}
		}

		/*
		 * 1. overstriped case(< 0), adjust stripe count given
		 * overstriped factor by mdt_countmdt_count;
		 *   1.1 use lod_max_mdt_stripecount as max_stripe_count;
		 * 2. overstriped case(> 0), multiply max_stripe_count by
		 * max_stripes_per_mdt;
		 */
		max_stripe_count = mdt_count;
		if (lc->ldo_dir_stripe_count >= LMV_OVERSTRIPE_COUNT_MAX &&
		    lc->ldo_dir_stripe_count <= LMV_OVERSTRIPE_COUNT_MIN) {
			lc->ldo_dir_stripe_count =
				mdt_count * -lc->ldo_dir_stripe_count;
			max_stripe_count = d->lod_max_mdt_stripecount ?:
				mdt_count * d->lod_max_stripes_per_mdt;
		} else if (lc->ldo_dir_hash_type & LMV_HASH_FLAG_OVERSTRIPED) {
			max_stripe_count *= d->lod_max_stripes_per_mdt;
		}
		/* shrink the stripe_count to max stripe count, except for a
		 * migration target: an older client finishes the migration
		 * with the stripe count it asked for, so it cannot finish a
		 * clamped migration.  lod_prep_md_striped_create() rejects a
		 * count that is too large (LU-21256).
		 */
		if (lc->ldo_dir_stripe_count > max_stripe_count &&
		    !lod_is_migrating(lc) &&
		    !CFS_FAIL_CHECK(OBD_FAIL_LARGE_STRIPE)) {
			lc->ldo_dir_stripe_count = max_stripe_count;
			if (lc->ldo_dir_stripe_count == 1)
				lc->ldo_dir_stripe_count = 0;
		}

		if (!lmv_is_known_hash_type(lc->ldo_dir_hash_type))
			lc->ldo_dir_hash_type =
				(lc->ldo_dir_hash_type & LMV_HASH_FLAG_KNOWN) |
				d->lod_mdt_descs.ltd_lmv_desc.ld_pattern;

		/* make sure all fscrypt metadata stays on same mdt */
		if (child->do_lu.lo_header->loh_attr & LOHA_FSCRYPT_MD) {
			lc->ldo_dir_stripe_count = 0;
			lds->lds_dir_def_stripe_offset =
				lod2lu_dev(d)->ld_site->ld_seq_site->ss_node_id;
			lds->lds_dir_def_striping_set = 1;
			lc->ldo_def_striping = lds;
		}

		CDEBUG(D_INFO, "final dir stripe_count=%hu offset=%d hash=%x\n",
		       lc->ldo_dir_stripe_count,
		       (int)lc->ldo_dir_stripe_offset, lc->ldo_dir_hash_type);

		RETURN_EXIT;
	}

	/* child object regular file*/

	if (!lod_object_will_be_striped(S_ISREG(child_mode),
					lu_object_fid(&child->do_lu)))
		RETURN_EXIT;

	/* If object is going to be striped over OSTs, transfer default
	 * striping information to the child, so that we can use it
	 * during declaration and creation.
	 *
	 * Try from the parent first.
	 */
	if (likely(lp != NULL)) {
		rc = lod_get_default_lov_striping(env, lp, lds, ah);
		if (rc == 0 && lds->lds_def_striping_set) {
			rc = lod_verify_striping(env, d, lp, &info->lti_buf,
						 false);
			if (rc == 0)
				lod_striping_from_default(lc, lds, child_mode);
		}
	}

	/* Initialize lod_device::lod_md_root object reference */
	if (d->lod_md_root == NULL) {
		struct dt_object *root;
		struct lod_object *lroot;

		lu_root_fid(&info->lti_fid);
		root = dt_locate(env, &d->lod_dt_dev, &info->lti_fid);
		if (!IS_ERR(root)) {
			lroot = lod_dt_obj(root);

			spin_lock(&d->lod_lock);
			if (d->lod_md_root != NULL)
				dt_object_put(env, &d->lod_md_root->ldo_obj);
			d->lod_md_root = lroot;
			spin_unlock(&d->lod_lock);
		}
	}

	/* try inherit layout from the root object (fs default) when:
	 *  - parent does not have default layout; or
	 *  - parent has plain(v1/v3) default layout, and some attributes
	 *    are not specified in the default layout;
	 */
	if (d->lod_md_root != NULL &&
	    lod_need_inherit_more(lc, true, ah->dah_append_pool)) {
		rc = lod_get_default_lov_striping(env, d->lod_md_root, lds,
						  ah);
		if (rc || !lds->lds_def_striping_set)
			goto out;

		rc = lod_verify_striping(env, d, d->lod_md_root, &info->lti_buf,
					 false);
		if (rc)
			goto out;

		if (lc->ldo_comp_cnt == 0) {
			lod_striping_from_default(lc, lds, child_mode);
		} else if (!lds->lds_def_striping_is_composite) {
			struct lod_layout_component *def_comp;

			LASSERT(!lc->ldo_is_composite);
			lod_comp = &lc->ldo_comp_entries[0];
			def_comp = &lds->lds_def_comp_entries[0];

			if (lod_comp->llc_stripe_count <= 0)
				lod_comp->llc_stripe_count =
					def_comp->llc_stripe_count;
			if (lod_comp->llc_stripe_size <= 0)
				lod_comp->llc_stripe_size =
					def_comp->llc_stripe_size;
			if (lod_comp->llc_stripe_offset == LOV_OFFSET_DEFAULT &&
			    (!lod_comp->llc_pool || !lod_comp->llc_pool[0]))
				lod_comp->llc_stripe_offset =
					def_comp->llc_stripe_offset;
			if (lod_comp->llc_pool == NULL)
				lod_qos_set_pool(lc, 0, def_comp->llc_pool);
		}
	}
out:
	/*
	 * fs default striping may not be explicitly set, or historically set
	 * in config log, use them.
	 */
	if (lod_need_inherit_more(lc, false, ah->dah_append_pool)) {
		if (lc->ldo_comp_cnt == 0) {
			rc = lod_alloc_comp_entries(lc, 0, 1);
			if (rc)
				/* fail to allocate memory, will create a
				 * non-striped file. */
				RETURN_EXIT;
			lc->ldo_is_composite = 0;
			lod_comp = &lc->ldo_comp_entries[0];
			lod_comp->llc_stripe_offset = LOV_OFFSET_DEFAULT;
		}
		LASSERT(!lc->ldo_is_composite);
		lod_comp = &lc->ldo_comp_entries[0];
		desc = &d->lod_ost_descs.ltd_lov_desc;
		lod_adjust_stripe_info(lod_comp, desc,
				       ah->dah_append_stripe_count);
		if (ah->dah_append_pool && ah->dah_append_pool[0])
			lod_qos_set_pool(lc, 0, ah->dah_append_pool);
	}

	EXIT;
}

/**
 * lod_declare_init_size() - Size initialization on late striping.
 *
 * Propagate the size of a truncated object to a deferred striping.
 * This function handles a special case when truncate was done on a
 * non-striped object and now while the striping is being created
 * we can't lose that size, so we have to propagate it to the stripes
 * being created.
 *
 * @env: execution environment
 * @dt: object
 * @th: transaction handle
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_declare_init_size(const struct lu_env *env,
				 struct dt_object *dt, struct thandle *th)
{
	struct dt_object	*next = dt_object_child(dt);
	struct lod_object	*lo = lod_dt_obj(dt);
	struct dt_object	**objects = NULL;
	struct lu_attr	*attr = &lod_env_info(env)->lti_attr;
	uint64_t	size, offs;
	int	i, rc, stripe, stripe_count = 0, stripe_size = 0;
	struct lu_extent size_ext;
	ENTRY;

	if (!lod_obj_is_striped(dt))
		RETURN(0);

	rc = dt_attr_get(env, next, attr);
	LASSERT(attr->la_valid & LA_SIZE);
	if (rc)
		RETURN(rc);

	size = attr->la_size;
	if (size == 0)
		RETURN(0);

	size_ext = (typeof(size_ext)){ .e_start = size - 1, .e_end = size };
	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		struct lod_layout_component *lod_comp;
		struct lu_extent *extent;

		lod_comp = &lo->ldo_comp_entries[i];

		if (lod_comp->llc_stripe == NULL)
			continue;

		extent = &lod_comp->llc_extent;
		CDEBUG(D_INFO, "%lld "DEXT"\n", size, PEXT(extent));
		if (!lo->ldo_is_composite ||
		    lu_extent_is_overlapped(extent, &size_ext)) {
			objects = lod_comp->llc_stripe;
			stripe_count = lod_comp->llc_stripe_count;
			stripe_size = lod_comp->llc_stripe_size;

			/* next mirror */
			if (stripe_count == 0)
				continue;

			LASSERT(objects != NULL && stripe_size != 0);
			do_div(size, stripe_size);
			stripe = do_div(size, stripe_count);
			LASSERT(objects[stripe] != NULL);

			size = size * stripe_size;
			offs = attr->la_size;
			size += do_div(offs, stripe_size);

			attr->la_valid = LA_SIZE;
			attr->la_size = size;

			rc = lod_sub_declare_attr_set(env, objects[stripe],
						      attr, th);
		}
	}

	RETURN(rc);
}

/**
 * lod_declare_striped_create() - Declare creation of striped object.
 *
 * The function declares creation stripes for a regular object. The function
 * also declares whether the stripes will be created with non-zero size if
 * previously size was set non-zero on the master object. If object @dt is
 * not local, then only fully defined striping can be applied in @lovea.
 * Otherwise @lovea can be in the form of pattern, see lod_qos_parse_config()
 * for the details.
 *
 * @env: execution environment
 * @dt: object
 * @attr: attributes the stripes will be created with
 * @lovea: a buffer containing striping description
 * @th: transaction handle
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
int lod_declare_striped_create(const struct lu_env *env, struct dt_object *dt,
			       struct lu_attr *attr,
			       const struct lu_buf *lovea, struct thandle *th)
{
	struct lod_thread_info	*info = lod_env_info(env);
	struct dt_object	*next = dt_object_child(dt);
	struct lod_object	*lo = lod_dt_obj(dt);
	int			 rc;
	ENTRY;

	if (CFS_FAIL_CHECK(OBD_FAIL_MDS_ALLOC_OBDO))
		GOTO(out, rc = -ENOMEM);

	if (!dt_object_remote(next)) {
		/* choose OST and generate appropriate objects */
		rc = lod_prepare_create(env, lo, attr, lovea, th);
		if (rc)
			GOTO(out, rc);

		/* declare storage for striping data */
		info->lti_buf.lb_len = lod_comp_md_size(lo, false);
	} else {
		/* LOD can not choose OST objects for remote objects, i.e.
		 * stripes must be ready before that. Right now, it can only
		 * happen during migrate, i.e. migrate process needs to create
		 * remote regular file (mdd_migrate_create), then the migrate
		 * process will provide stripeEA. */
		if (unlikely(lovea == NULL)) {
			/* A declare for a remote striped object must carry the
			 * layout, since LOD cannot pick OST objects here;
			 * reject a request that reaches this with no layout.
			 */
			CERROR("%s: no layout for remote striped object "DFID": rc = %d\n",
			       lod2obd(lu2lod_dev(dt->do_lu.lo_dev))->obd_name,
			       PFID(lod_object_fid(lo)), -EINVAL);
			GOTO(out, rc = -EINVAL);
		}
		info->lti_buf = *lovea;
	}

	rc = lod_sub_declare_xattr_set(env, next, &info->lti_buf,
				       XATTR_NAME_LOV, 0, th);
	if (rc)
		GOTO(out, rc);

	/*
	 * if striping is created with local object's size > 0,
	 * we have to propagate this size to specific object
	 * the case is possible only when local object was created previously
	 */
	if (dt_object_exists(next))
		rc = lod_declare_init_size(env, dt, th);

out:
	/* failed to create striping or to set initial size, let's reset
	 * config so that others don't get confused */
	if (rc)
		lod_striping_free(env, lo);

	RETURN(rc);
}

/*
 * Implementation of dt_object_operations::do_declare_create.
 *
 * The method declares creation of a new object. If the object will be striped,
 * then helper functions are called to find FIDs for the stripes, declare
 * creation of the stripes and declare initialization of the striping
 * information to be stored in the master object.
 *
 * see dt_object_operations::do_declare_create() in the API description
 * for details.
 */
static int lod_declare_create(const struct lu_env *env, struct dt_object *dt,
			      struct lu_attr *attr,
			      struct dt_allocation_hint *hint,
			      struct dt_object_format *dof, struct thandle *th)
{
	struct dt_object *next = dt_object_child(dt);
	struct lod_object *lo = lod_dt_obj(dt);
	int rc;
	ENTRY;

	LASSERT(dof);
	LASSERT(attr);
	LASSERT(th);

	/*
	 * first of all, we declare creation of local object
	 */
	rc = lod_sub_declare_create(env, next, attr, hint, dof, th);
	if (rc != 0)
		GOTO(out, rc);

	/* Inject EDQUOT for sanity-quota test_98 */
	if (CFS_FAIL_CHECK(OBD_FAIL_QUOTA_EDQUOT) && S_ISDIR(attr->la_mode)) {
		struct seq_server_site *ss;

		ss = lu_site2seq(dt->do_lu.lo_dev->ld_site);
		if (cfs_fail_index(cfs_fail_val, ss->ss_node_id)) {
			rc = -EDQUOT;
			CERROR("%s: Injecting -EDQUOT for directory create on MDT%04x (fail_val=%llx): rc = %d\n",
			       dt->do_lu.lo_dev->ld_obd->obd_name,
			       ss->ss_node_id, cfs_fail_val, rc);
			GOTO(out, rc);
		}
	}

	/*
	 * it's lod_ah_init() that has decided the object will be striped
	 */
	if (dof->dof_type == DFT_REGULAR) {
		/* callers don't want stripes */
		/* XXX: all tricky interactions with ->ah_make_hint() decided
		 * to use striping, then ->declare_create() behaving differently
		 * should be cleaned */
		if (dof->u.dof_reg.striped != 0)
			rc = lod_declare_striped_create(env, dt, attr,
							NULL, th);
	} else if (dof->dof_type == DFT_DIR) {
		struct seq_server_site *ss;
		struct lu_buf buf = { NULL };

		ss = lu_site2seq(dt->do_lu.lo_dev->ld_site);
		if (hint && (!hint->dah_eadata || hint->dah_eadata_is_dmv)) {
			if (CFS_FAIL_CHECK(OBD_FAIL_MDS_STALE_DIR_LAYOUT))
				GOTO(out, rc = -EREMOTE);
		} else if (hint) {
			LASSERT(hint->dah_eadata && !hint->dah_eadata_is_dmv);
			buf.lb_buf = (void *)hint->dah_eadata;
			buf.lb_len = hint->dah_eadata_len;
		}


		/* if dir target MDT is not current MDT, it's possible that
		 * directory creation is disabled on the target MDT.
		 */
		if (lo->ldo_dir_stripe_offset != LMV_OFFSET_DEFAULT &&
		    lo->ldo_dir_stripe_offset != ss->ss_node_id) {
			struct lod_device *lod;
			struct lu_tgt_desc *mdt = NULL;
			bool no_create = false;

			lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
			rc = -EINVAL;
			lod_foreach_mdt(lod, mdt) {
				if (mdt->ltd_index ==
				    lo->ldo_dir_stripe_offset) {
					if (unlikely(hint && !hint->dah_eadata))
						/* old client may not cache DMV,
						 * allow it to retry.
						 */
						rc = -EREMOTE;
					else
						rc = -EPROTO;
					/* refresh statfs */
					dt_statfs(env, mdt->ltd_tgt,
						  &mdt->ltd_statfs);
					no_create = (mdt->ltd_statfs.os_state &
						     OS_STATFS_NOCREATE);
					break;
				}
			}

			if (!no_create)
				GOTO(out, rc);
		}

		rc = lod_declare_dir_striping_create(env, dt, attr, &buf, dof,
						     th);
	}
out:
	/* failed to create striping or to set initial size, let's reset
	 * config so that others don't get confused */
	if (rc)
		lod_striping_free(env, lo);
	RETURN(rc);
}

/**
 * lod_gen_component_id() - Generate component ID for new created component.
 * @lo: LOD object
 * @mirror_id: New generated component will have this @mirror_id
 * @comp_idx: index of ldo_comp_entries
 *
 * Return:
 * * %component ID on success
 * * %LCME_ID_INVAL on failure
 */
static __u32 lod_gen_component_id(struct lod_object *lo,
				  int mirror_id, int comp_idx)
{
	struct lod_layout_component *lod_comp;
	__u32	id, start, end;
	int	i;

	LASSERT(lo->ldo_comp_entries[comp_idx].llc_id == LCME_ID_INVAL);

	lod_obj_inc_layout_gen(lo);
	id = lo->ldo_layout_gen;
	if (likely(id <= SEQ_ID_MAX))
		RETURN(pflr_id(mirror_id, id & SEQ_ID_MASK));

	/* Layout generation wraps, need to check collisions. */
	start = id & SEQ_ID_MASK;
	end = SEQ_ID_MAX;
again:
	for (id = start; id <= end; id++) {
		for (i = 0; i < lo->ldo_comp_cnt; i++) {
			lod_comp = &lo->ldo_comp_entries[i];
			if (pflr_id(mirror_id, id) == lod_comp->llc_id)
				break;
		}
		/* Found the ununsed ID */
		if (i == lo->ldo_comp_cnt)
			RETURN(pflr_id(mirror_id, id));
	}

	if (end == SEQ_ID_MAX) {
		end = min_t(__u32, start, SEQ_ID_MAX) - 1;
		start = 1;
		goto again;
	}

	RETURN(LCME_ID_INVAL);
}

/**
 * lod_bind_data_parity() - Bind a parity component to its data component
 * @lo: LOD object
 * @parity_index: index of the parity component
 *
 * This function binds a parity component to its corresponding data component
 * with their mirror ids. The binding is indicated by LCME_FL_IS_LINK_ID flag
 * set by the llapi. This binding is resolved here and replaced by the mirror id
 * set by the lod.
 *
 * Return:
 * * %0 on success or if already bound
 * * %-EINVAL if no matching data component found
 */
static int lod_bind_data_parity(struct lod_object *lo, int parity_index)
{
	struct lod_layout_component *comp;
	struct lod_layout_component *comp_parity =
		&lo->ldo_comp_entries[parity_index];
	int i;

	ENTRY;

	/* If LCME_FL_IS_LINK_ID is not set, component is already bound */
	if (!(comp_parity->llc_flags & LCME_FL_IS_LINK_ID))
		RETURN(0);

	/* Search for data component with matching link id */
	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		comp = &lo->ldo_comp_entries[i];

		/* Skip parity comps and data comps without link id */
		if ((comp->llc_flags & LCME_FL_PARITY) ||
		    !(comp->llc_flags & LCME_FL_IS_LINK_ID))
			continue;

		if (comp->llc_mirror_link_id != comp_parity->llc_mirror_link_id)
			continue;

		/* Link id matches - extents must also match */
		if (!lu_extent_is_equal(&comp->llc_extent,
					&comp_parity->llc_extent))
			RETURN(-EINVAL);

		/* Bind comps with their mirror ids, replace llapi link id */
		comp_parity->llc_mirror_link_id = mirror_id_of(comp->llc_id);
		comp->llc_mirror_link_id = mirror_id_of(comp_parity->llc_id);
		comp_parity->llc_flags &= ~LCME_FL_IS_LINK_ID;
		comp->llc_flags &= ~LCME_FL_IS_LINK_ID;

		RETURN(0);
	}

	RETURN(-EINVAL);
}

/**
 * lod_striped_create() - Creation of a striped regular object.
 * @env: execution environment
 * @dt: object
 * @attr: attributes the stripes will be created with
 * @dof: format of stripes (see OSD API description)
 * @th: transaction handle
 *
 * The function is called to create the stripe objects for a regular
 * striped file. This can happen at the initial object creation or
 * when the caller asks LOD to do so using ->do_xattr_set() method
 * (so called late striping). Notice all the information are already
 * prepared in the form of the list of objects (ldo_stripe field).
 * This is done during declare phase.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
int lod_striped_create(const struct lu_env *env, struct dt_object *dt,
		       struct lu_attr *attr, struct dt_object_format *dof,
		       struct thandle *th)
{
	struct lod_layout_component	*lod_comp;
	struct lod_object	*lo = lod_dt_obj(dt);
	__u16	mirror_id;
	int	rc = 0, i, j;
	ENTRY;

	mutex_lock(&lo->ldo_layout_mutex);

	LASSERT((lo->ldo_comp_cnt != 0 && lo->ldo_comp_entries != NULL) ||
		lo->ldo_is_foreign);

	mirror_id = 0; /* non-flr file's mirror_id is 0 */
	if (lo->ldo_mirror_count > 1) {
		for (i = 0; i < lo->ldo_comp_cnt; i++) {
			lod_comp = &lo->ldo_comp_entries[i];
			if (lod_comp->llc_id != LCME_ID_INVAL &&
			    mirror_id_of(lod_comp->llc_id) > mirror_id)
				mirror_id = mirror_id_of(lod_comp->llc_id);
		}
	}

	/* create all underlying objects */
	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		lod_comp = &lo->ldo_comp_entries[i];

		if (lod_comp->llc_id == LCME_ID_INVAL) {
			/* only the component of FLR layout with more than 1
			 * mirror has mirror ID in its component ID.
			 */
			if (lod_comp->llc_extent.e_start == 0 &&
			    lo->ldo_mirror_count > 1)
				++mirror_id;

			lod_comp->llc_id = lod_gen_component_id(lo,
								mirror_id, i);
			if (lod_comp->llc_id == LCME_ID_INVAL)
				GOTO(out, rc = -ERANGE);

			/* if this is a parity component, we'd setup the
			 * llc_mirror_link_id for both data and parity comps
			 */
			if (lod_comp->llc_flags & LCME_FL_PARITY) {
				rc = lod_bind_data_parity(lo, i);
				if (rc)
					GOTO(out, rc);
			}
		}

		if (lod_comp_inited(lod_comp))
			continue;

		if (lod_comp->llc_magic == LOV_MAGIC_FOREIGN) {
			lod_comp_set_init(lod_comp);
			continue;
		}

		if (lod_comp->llc_pattern & LOV_PATTERN_F_RELEASED)
			lod_comp_set_init(lod_comp);

		if (lov_pattern(lod_comp->llc_pattern) & LOV_PATTERN_MDT)
			lod_comp_set_init(lod_comp);

		if (lod_comp->llc_stripe == NULL)
			continue;

		LASSERT(lod_comp->llc_stripe_count);
		for (j = 0; j < lod_comp->llc_stripe_count; j++) {
			struct dt_object *object = lod_comp->llc_stripe[j];
			LASSERT(object != NULL);
			rc = lod_sub_create(env, object, attr, NULL, dof, th);
			if (rc)
				GOTO(out, rc);
		}
		lod_comp_set_init(lod_comp);
	}

	rc = lod_fill_mirrors(lo);
	if (rc)
		GOTO(out, rc);

	lo->ldo_comp_cached = 1;

	rc = lod_generate_and_set_lovea(env, lo, th);
	if (rc)
		GOTO(out, rc);

	mutex_unlock(&lo->ldo_layout_mutex);

	RETURN(0);

out:
	lod_striping_free_nolock(env, lo);
	mutex_unlock(&lo->ldo_layout_mutex);

	RETURN(rc);
}

static inline bool lod_obj_is_dom(struct dt_object *dt)
{
	struct lod_object *lo = lod_dt_obj(dt);

	if (!dt_object_exists(dt_object_child(dt)))
		return false;

	if (S_ISDIR(dt->do_lu.lo_header->loh_attr))
		return false;

	if (!lo->ldo_comp_cnt)
		return false;

	return (lov_pattern(lo->ldo_comp_entries[0].llc_pattern) &
		LOV_PATTERN_MDT);
}

/*
 * Implementation of dt_object_operations::do_create.
 *
 * If any of preceeding methods (like ->do_declare_create(),
 * ->do_ah_init(), etc) chose to create a striped object,
 * then this method will create the master and the stripes.
 *
 * see dt_object_operations::do_create() in the API description for details.
 */
static int lod_create(const struct lu_env *env, struct dt_object *dt,
		      struct lu_attr *attr, struct dt_allocation_hint *hint,
		      struct dt_object_format *dof, struct thandle *th)
{
	int		    rc;
	ENTRY;

	/* create local object */
	rc = lod_sub_create(env, dt_object_child(dt), attr, hint, dof, th);
	if (rc != 0)
		RETURN(rc);

	if (S_ISREG(dt->do_lu.lo_header->loh_attr) &&
	    (lod_obj_is_striped(dt) || lod_obj_is_dom(dt)) &&
	    dof->u.dof_reg.striped != 0) {
		LASSERT(lod_dt_obj(dt)->ldo_comp_cached == 0);
		rc = lod_striped_create(env, dt, attr, dof, th);
	}

	RETURN(rc);
}

static inline int
lod_obj_stripe_destroy_cb(const struct lu_env *env, struct lod_object *lo,
			  struct dt_object *dt, struct thandle *th,
			  int comp_idx, int stripe_idx,
			  struct lod_obj_stripe_cb_data *data)
{
	if (data->locd_declare)
		return lod_sub_declare_destroy(env, dt, th);

	if (!CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_SPEOBJ) ||
	    stripe_idx == cfs_fail_val)
		return lod_sub_destroy(env, dt, th);

	return 0;
}

/*
 * Implementation of dt_object_operations::do_declare_destroy.
 *
 * If the object is a striped directory, then the function declares reference
 * removal from the master object (this is an index) to the stripes and declares
 * destroy of all the stripes. In all the cases, it declares an intention to
 * destroy the object itself.
 *
 * see dt_object_operations::do_declare_destroy() in the API description
 * for details.
 */
static int lod_declare_destroy(const struct lu_env *env, struct dt_object *dt,
			       struct thandle *th)
{
	struct dt_object *next = dt_object_child(dt);
	struct lod_object *lo = lod_dt_obj(dt);
	struct lod_thread_info *info = lod_env_info(env);
	struct dt_object *stripe;
	char *stripe_name = info->lti_key;
	int rc, i;

	ENTRY;

	/*
	 * load striping information, notice we don't do this when object
	 * is being initialized as we don't need this information till
	 * few specific cases like destroy, chown
	 */
	rc = lod_striping_load(env, lo);
	if (rc)
		RETURN(rc);

	/* declare destroy for all underlying objects */
	if (S_ISDIR(dt->do_lu.lo_header->loh_attr)) {
		rc = next->do_ops->do_index_try(env, next,
						&dt_directory_features);
		if (rc != 0)
			RETURN(rc);

		for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
			stripe = lo->ldo_stripe[i];
			if (!stripe)
				continue;

			rc = lod_sub_declare_ref_del(env, next, th);
			if (rc != 0)
				RETURN(rc);

			snprintf(stripe_name, sizeof(info->lti_key),
				 DFID":%d",
				 PFID(lu_object_fid(&stripe->do_lu)), i);
			rc = lod_sub_declare_delete(env, next,
					(const struct dt_key *)stripe_name, th);
			if (rc != 0)
				RETURN(rc);
		}
	}

	/*
	 * we declare destroy for the local object
	 */
	rc = lod_sub_declare_destroy(env, next, th);
	if (rc)
		RETURN(rc);

	if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_MDTOBJ) ||
	    CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_MDTOBJ2))
		RETURN(0);

	if (!lod_obj_is_striped(dt))
		RETURN(0);

	/* declare destroy all striped objects */
	if (S_ISDIR(dt->do_lu.lo_header->loh_attr)) {
		for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
			stripe = lo->ldo_stripe[i];
			if (!stripe)
				continue;

			if (!dt_object_exists(stripe))
				continue;

			rc = lod_sub_declare_ref_del(env, stripe, th);
			if (rc != 0)
				break;

			rc = lod_sub_declare_destroy(env, stripe, th);
			if (rc != 0)
				break;
		}
	} else {
		struct lod_obj_stripe_cb_data data = { { 0 } };

		data.locd_declare = true;
		data.locd_stripe_cb = lod_obj_stripe_destroy_cb;
		rc = lod_obj_for_each_stripe(env, lo, th, &data);
	}

	RETURN(rc);
}

/*
 * Implementation of dt_object_operations::do_destroy.
 *
 * If the object is a striped directory, then the function removes references
 * from the master object (this is an index) to the stripes and destroys all
 * the stripes. In all the cases, the function destroys the object itself.
 *
 * see dt_object_operations::do_destroy() in the API description for details.
 */
static int lod_destroy(const struct lu_env *env, struct dt_object *dt,
		       struct thandle *th)
{
	struct dt_object  *next = dt_object_child(dt);
	struct lod_object *lo = lod_dt_obj(dt);
	struct lod_thread_info *info = lod_env_info(env);
	char *stripe_name = info->lti_key;
	struct dt_object *stripe;
	unsigned int i;
	int rc;

	ENTRY;

	/* destroy sub-stripe of master object */
	if (S_ISDIR(dt->do_lu.lo_header->loh_attr)) {
		rc = next->do_ops->do_index_try(env, next,
						&dt_directory_features);
		if (rc != 0)
			RETURN(rc);

		for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
			stripe = lo->ldo_stripe[i];
			if (!stripe)
				continue;

			rc = lod_sub_ref_del(env, next, th);
			if (rc != 0)
				RETURN(rc);

			snprintf(stripe_name, sizeof(info->lti_key), DFID":%d",
				PFID(lu_object_fid(&stripe->do_lu)), i);

			CDEBUG(D_INFO, DFID" delete stripe %s "DFID"\n",
			       PFID(lu_object_fid(&dt->do_lu)), stripe_name,
			       PFID(lu_object_fid(&stripe->do_lu)));

			rc = lod_sub_delete(env, next,
				       (const struct dt_key *)stripe_name, th);
			if (rc != 0)
				RETURN(rc);
		}
	}

	rc = lod_sub_destroy(env, next, th);
	if (rc != 0)
		RETURN(rc);

	if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_MDTOBJ) ||
	    CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_MDTOBJ2))
		RETURN(0);

	if (!lod_obj_is_striped(dt))
		RETURN(0);

	/* destroy all striped objects */
	if (S_ISDIR(dt->do_lu.lo_header->loh_attr)) {
		for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
			stripe = lo->ldo_stripe[i];
			if (!stripe)
				continue;

			if (!dt_object_exists(stripe))
				continue;

			if (!CFS_FAIL_CHECK(OBD_FAIL_LFSCK_LOST_SPEOBJ) ||
			    i == cfs_fail_val) {
				dt_write_lock(env, stripe, DT_TGT_CHILD);
				rc = lod_sub_ref_del(env, stripe, th);
				dt_write_unlock(env, stripe);
				if (rc != 0)
					break;

				rc = lod_sub_destroy(env, stripe, th);
				if (rc != 0)
					break;
			}
		}
	} else {
		struct lod_obj_stripe_cb_data data = { { 0 } };

		data.locd_declare = false;
		data.locd_stripe_cb = lod_obj_stripe_destroy_cb;
		rc = lod_obj_for_each_stripe(env, lo, th, &data);
	}

	RETURN(rc);
}

/*
 * Implementation of dt_object_operations::do_declare_ref_add.
 *
 * see dt_object_operations::do_declare_ref_add() in the API description
 * for details.
 */
static int lod_declare_ref_add(const struct lu_env *env,
			       struct dt_object *dt, struct thandle *th)
{
	return lod_sub_declare_ref_add(env, dt_object_child(dt), th);
}

/*
 * Implementation of dt_object_operations::do_ref_add.
 *
 * see dt_object_operations::do_ref_add() in the API description for details.
 */
static int lod_ref_add(const struct lu_env *env,
		       struct dt_object *dt, struct thandle *th)
{
	return lod_sub_ref_add(env, dt_object_child(dt), th);
}

/*
 * Implementation of dt_object_operations::do_declare_ref_del.
 *
 * see dt_object_operations::do_declare_ref_del() in the API description
 * for details.
 */
static int lod_declare_ref_del(const struct lu_env *env,
			       struct dt_object *dt, struct thandle *th)
{
	return lod_sub_declare_ref_del(env, dt_object_child(dt), th);
}

/*
 * Implementation of dt_object_operations::do_ref_del
 *
 * see dt_object_operations::do_ref_del() in the API description for details.
 */
static int lod_ref_del(const struct lu_env *env,
		       struct dt_object *dt, struct thandle *th)
{
	return lod_sub_ref_del(env, dt_object_child(dt), th);
}

/*
 * Implementation of dt_object_operations::do_object_sync.
 *
 * see dt_object_operations::do_object_sync() in the API description
 * for details.
 */
static int lod_object_sync(const struct lu_env *env, struct dt_object *dt,
			   __u64 start, __u64 end)
{
	return dt_object_sync(env, dt_object_child(dt), start, end);
}

/*
 * Implementation of dt_object_operations::do_object_unlock.
 *
 * Used to release LDLM lock(s).
 *
 * see dt_object_operations::do_object_unlock() in the API description
 * for details.
 */
static int lod_object_unlock(const struct lu_env *env, struct dt_object *dt,
			     struct ldlm_enqueue_info *einfo,
			     union ldlm_policy_data *policy)
{
	struct lod_object *lo = lod_dt_obj(dt);
	struct lustre_handle_array *slave_locks = einfo->ei_cbdata;
	int slave_locks_size;
	int i;
	ENTRY;

	if (slave_locks == NULL)
		RETURN(0);

	LASSERT(S_ISDIR(dt->do_lu.lo_header->loh_attr));
	/* Note: for remote lock for single stripe dir, MDT will cancel
	 * the lock by lockh directly */
	LASSERT(!dt_object_remote(dt_object_child(dt)));

	/* locks were unlocked in MDT layer */
	for (i = 0; i < slave_locks->ha_count; i++)
		LASSERT(!lustre_handle_is_used(&slave_locks->ha_handles[i]));

	/*
	 * NB, ha_count may not equal to ldo_dir_stripe_count, because dir
	 * layout may change, e.g., shrink dir layout after migration.
	 */
	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		if (lo->ldo_stripe[i])
			dt_invalidate(env, lo->ldo_stripe[i]);
	}

	slave_locks_size = offsetof(typeof(*slave_locks),
				    ha_handles[slave_locks->ha_count]);
	OBD_FREE(slave_locks, slave_locks_size);
	einfo->ei_cbdata = NULL;

	RETURN(0);
}

/*
 * Implementation of dt_object_operations::do_object_lock.
 *
 * Used to get LDLM lock on the non-striped and striped objects.
 *
 * see dt_object_operations::do_object_lock() in the API description
 * for details.
 */
static int lod_object_lock(const struct lu_env *env,
			   struct dt_object *dt,
			   struct lustre_handle *lh,
			   struct ldlm_enqueue_info *einfo,
			   union ldlm_policy_data *policy)
{
	struct lod_object *lo = lod_dt_obj(dt);
	int slave_locks_size;
	struct lustre_handle_array *slave_locks = NULL;
	int i;
	int rc;
	ENTRY;

	/* remote object lock */
	if (!einfo->ei_enq_slave) {
		LASSERT(dt_object_remote(dt));
		return dt_object_lock(env, dt_object_child(dt), lh, einfo,
				      policy);
	}

	if (!S_ISDIR(dt->do_lu.lo_header->loh_attr))
		RETURN(-ENOTDIR);

	rc = lod_striping_load(env, lo);
	if (rc != 0)
		RETURN(rc);

	/* No stripes */
	if (lo->ldo_dir_stripe_count == 0)
		RETURN(0);

	slave_locks_size = offsetof(typeof(*slave_locks),
				    ha_handles[lo->ldo_dir_stripe_count]);
	/* Freed in lod_object_unlock */
	OBD_ALLOC(slave_locks, slave_locks_size);
	if (!slave_locks)
		RETURN(-ENOMEM);
	slave_locks->ha_count = lo->ldo_dir_stripe_count;

	/* striped directory lock */
	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		struct lustre_handle lockh;
		struct ldlm_res_id *res_id;
		struct dt_object *stripe;

		stripe = lo->ldo_stripe[i];
		if (!stripe)
			continue;

		res_id = &lod_env_info(env)->lti_res_id;
		fid_build_reg_res_name(lu_object_fid(&stripe->do_lu), res_id);
		einfo->ei_res_id = res_id;

		if (dt_object_remote(stripe)) {
			set_bit(i, (void *)slave_locks->ha_map);
			rc = dt_object_lock(env, stripe, &lockh, einfo, policy);
		} else {
			struct ldlm_namespace *ns = einfo->ei_namespace;
			ldlm_blocking_callback blocking = einfo->ei_cb_local_bl;
			ldlm_completion_callback completion = einfo->ei_cb_cp;
			__u64 dlmflags = LDLM_FL_ATOMIC_CB;

			LASSERT(ns != NULL);
			rc = ldlm_cli_enqueue_local(env, ns, res_id, LDLM_IBITS,
						    policy, einfo->ei_mode,
						    &dlmflags, blocking,
						    completion, NULL,
						    NULL, 0, LVB_T_NONE,
						    NULL, &lockh);
		}
		if (rc) {
			while (i--)
				ldlm_lock_decref_and_cancel(
						&slave_locks->ha_handles[i],
						einfo->ei_mode);
			OBD_FREE(slave_locks, slave_locks_size);
			RETURN(rc);
		}
		slave_locks->ha_handles[i] = lockh;
	}
	einfo->ei_cbdata = slave_locks;

	RETURN(0);
}

/*
 * Implementation of dt_object_operations::do_invalidate.
 *
 * see dt_object_operations::do_invalidate() in the API description for details
 */
static int lod_invalidate(const struct lu_env *env, struct dt_object *dt)
{
	return dt_invalidate(env, dt_object_child(dt));
}

static int lod_declare_instantiate_components(const struct lu_env *env,
					      struct lod_object *lo,
					      struct thandle *th,
					      __u64 reserve)
{
	struct lod_thread_info *info = lod_env_info(env);
	int i, n, out;
	int rc = 0;
	ENTRY;

	/* a parity is only instantiated with or after its data component;
	 * one without any linked data is an error
	 */
	n = info->lti_count;
	for (i = 0, out = 0; i < n; i++) {
		__u32 idx = info->lti_comp_idx[i];
		struct lod_layout_component *lod_comp =
			&lo->ldo_comp_entries[idx];
		struct lod_layout_component *data;
		__u32 data_idx;
		int j;

		if (!(lod_comp->llc_flags & LCME_FL_PARITY)) {
			info->lti_comp_idx[out++] = idx;
			continue;
		}

		data = lod_comp_find_linked(lo, lod_comp);
		if (!data)
			RETURN(-EINVAL);

		if (!lod_comp_inited(data)) {
			data_idx = data - lo->ldo_comp_entries;
			for (j = 0; j < n; j++)
				if (info->lti_comp_idx[j] == data_idx)
					break;
			if (j == n) {
				CDEBUG(D_LAYOUT,
				       "skip parity %#x: data %#x uninit\n",
				       lod_comp->llc_id, data->llc_id);
				continue;
			}
		}
		info->lti_comp_idx[out++] = idx;
	}
	info->lti_count = out;

	LASSERT(info->lti_count < lo->ldo_comp_cnt);

	for (i = 0; i < info->lti_count; i++) {
		rc = lod_comp_prep_create(env, lo, NULL, th,
					  info->lti_comp_idx[i], reserve);
		if (rc)
			break;
	}

	if (!rc) {
		info->lti_buf.lb_len = lod_comp_md_size(lo, false);
		rc = lod_sub_declare_xattr_set(env, lod_object_child(lo),
				&info->lti_buf, XATTR_NAME_LOV, 0, th);
	}

	RETURN(rc);
}

/**
 * lod_sel_osts_allowed() - Check OSTs for an existing component for further
 * extension
 * @env: execution environment for this thread
 * @lo: object we're checking
 * @index: index of this component
 * @reserve: space to be reserved for each OST.
 * @extent: layout extent for requested operation
 * @comp_extent: extension component extent
 * @write: if this is write operation
 *
 * Checks if OSTs are still healthy and not out of space.  Gets free space
 * on OSTs (relative to allocation watermark rmb_low) and compares to
 * the proposed new_end for this component.
 *
 * Decides whether or not to extend a component on its current OSTs.
 *
 * Return:
 * * %true - OK to extend on current OSTs
 * * %false - do not extend on current OSTs
 */
static bool lod_sel_osts_allowed(const struct lu_env *env,
				 struct lod_object *lo,
				 int index, __u64 reserve,
				 struct lu_extent *extent,
				 struct lu_extent *comp_extent, int write)
{
	struct lod_layout_component *lod_comp = &lo->ldo_comp_entries[index];
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_thread_info *tinfo = lod_env_info(env);
	struct obd_statfs *sfs = &tinfo->lti_osfs;
	__u64 available = 0;
	bool ret = true;
	int i, rc;

	ENTRY;

	LASSERT(lod_comp->llc_stripe_count != 0);

	lod_getref(&lod->lod_ost_descs);
	for (i = 0; i < lod_comp->llc_stripe_count; i++) {
		int index = lod_comp->llc_ost_indices[i];
		struct lod_tgt_desc *ost = OST_TGT(lod, index);
		struct obd_statfs_info info = { 0 };
		int j, repeated = 0;

		LASSERT(ost);

		/* Get the number of times this OST repeats in this component.
		 * Note: inter-component repeats are not counted as this is
		 * considered as a rare case: we try to not repeat OST in other
		 * components if possible. */
		for (j = 0; j < lod_comp->llc_stripe_count; j++) {
			if (index != lod_comp->llc_ost_indices[j])
				continue;

			/* already handled */
			if (j < i)
				break;

			repeated++;
		}
		if (j < lod_comp->llc_stripe_count)
			continue;

		if (!test_bit(index, lod->lod_ost_bitmap)) {
			CDEBUG(D_LAYOUT, "ost %d no longer present\n", index);
			ret = false;
			break;
		}

		rc = dt_statfs_info(env, ost->ltd_tgt, sfs, &info);
		if (rc) {
			CDEBUG(D_LAYOUT, "statfs failed for ost %d, error %d\n",
			       index, rc);
			ret = false;
			break;
		}

		if (sfs->os_state & OS_STATFS_ENOSPC ||
		    sfs->os_state & OS_STATFS_READONLY ||
		    sfs->os_state & OS_STATFS_NOCREATE ||
		    sfs->os_state & OS_STATFS_DEGRADED) {
			CDEBUG(D_LAYOUT,
			       "OST%04x unusable for SEL extension, state %x\n",
			       index, sfs->os_state);
			ret = false;
			break;
		}

		/* In bytes */
		available = sfs->os_bavail * sfs->os_bsize;
		/* 'available' is relative to the allocation threshold */
		available -= (__u64) info.os_reserved_mb_low << 20;

		CDEBUG(D_LAYOUT, "ost %d lowwm: %d highwm: %d, "
		       "%llu %% blocks available, %llu %% blocks free\n",
		       index, info.os_reserved_mb_low, info.os_reserved_mb_high,
		       (100ull * sfs->os_bavail) / sfs->os_blocks,
		       (100ull * sfs->os_bfree) / sfs->os_blocks);

		if (reserve * repeated > available) {
			ret = false;
			CDEBUG(D_LAYOUT, "low space on ost %d, available %llu "
			       "< extension size %llu repeated %d\n", index,
			       available, reserve, repeated);
			break;
		}
	}
	lod_putref(lod, &lod->lod_ost_descs);

	RETURN(ret);
}

/**
 * lod_sel_adjust_extents() - Adjust extents after component removal
 * @env: execution environment for this thread
 * @lo: object
 * @max_comp: layout component
 * @index: index of this component
 *
 * When we remove an extension component, we move the start of the next
 * component to match the start of the extension component, so no space is left
 * without layout.
 *
 * Return:
 * * %0 on success
 * * %negative errno on error
 */
static void lod_sel_adjust_extents(const struct lu_env *env,
				   struct lod_object *lo,
				   int max_comp, int index)
{
	struct lod_layout_component *lod_comp = NULL;
	struct lod_layout_component *next = NULL;
	struct lod_layout_component *prev = NULL;
	__u64 new_start = 0;
	__u64 start;
	int i;

	/* Extension space component */
	lod_comp = &lo->ldo_comp_entries[index];
	next = &lo->ldo_comp_entries[index + 1];
	prev = &lo->ldo_comp_entries[index - 1];

	LASSERT(lod_comp != NULL && prev != NULL && next != NULL);
	LASSERT(lod_comp->llc_flags & LCME_FL_EXTENSION);

	/* Previous is being removed */
	if (prev && prev->llc_id == LCME_ID_INVAL)
		new_start = prev->llc_extent.e_start;
	else
		new_start = lod_comp->llc_extent.e_start;

	for (i = index + 1; i < max_comp; i++) {
		lod_comp = &lo->ldo_comp_entries[i];

		start = lod_comp->llc_extent.e_start;
		lod_comp->llc_extent.e_start = new_start;

		/* We only move zero length extendable components */
		if (!(start == lod_comp->llc_extent.e_end))
			break;

		LASSERT(!(lod_comp->llc_flags & LCME_FL_INIT));

		lod_comp->llc_extent.e_end = new_start;
	}
}

/* Calculate the proposed 'new end' for a component we're extending */
static __u64 lod_extension_new_end(__u64 extension_size, __u64 extent_end,
				   __u32 stripe_size, __u64 component_end,
				   __u64 extension_end)
{
	__u64 new_end;

	LASSERT(extension_size != 0 && stripe_size != 0);

	/* Round up to extension size */
	if (extent_end == OBD_OBJECT_EOF) {
		new_end = OBD_OBJECT_EOF;
	} else {
		/* Add at least extension_size to the previous component_end,
		 * covering the req layout extent */
		new_end = max(extent_end - component_end, extension_size);
		new_end = roundup(new_end, extension_size);
		new_end += component_end;

		/* Component end must be min stripe size aligned */
		if (new_end % stripe_size) {
			CDEBUG(D_LAYOUT, "new component end is not aligned "
			       "by the stripe size %u: [%llu, %llu) ext size "
			       "%llu new end %llu, aligning\n",
			       stripe_size, component_end, extent_end,
			       extension_size, new_end);
			new_end = roundup(new_end, stripe_size);
		}

		/* Overflow */
		if (new_end < extent_end)
			new_end = OBD_OBJECT_EOF;
	}

	/* Don't extend past the end of the extension component */
	if (new_end > extension_end)
		new_end = extension_end;

	return new_end;
}

/**
 * lod_sel_stripe_reserved() - Calculate reservation (per-OST extension_size)
 * @lod_comp: lod component we are checking
 *
 * Calculate the exact reservation (per-OST extension_size) on the OSTs being
 * instantiated. It needs to be calculated in advance and taken into account at
 * the instantiation time, because otherwise lod_statfs_and_check() may consider
 * an OST as OK, but SEL needs its extension_size to fit the free space and the
 * OST may turn out to be low-on-space, thus inappropriate OST may be used and
 * ENOSPC occurs.
 *
 * Returns size to reserved on each OST of lod_comp's stripe.
 */
static __u64 lod_sel_stripe_reserved(struct lod_layout_component *lod_comp)
{
	/* extension_size is file level, so we must divide by stripe count to
	 * compare it to available space on a single OST */
	return  lod_comp->llc_stripe_size * SEL_UNIT_SIZE /
		lod_comp->llc_stripe_count;
}

/* As lod_sel_handler() could be re-entered for the same component several
 * times, this is the data for the next call. Fields could be changed to
 * component indexes when needed, (e.g. if there is no need to instantiate
 * all the previous components up to the current position) to tell the caller
 * where to start over from.
 */
struct sel_data {
	int sd_force;
	int sd_repeat;
};

/**
 * lod_sel_handler() - Process extent updates for a particular layout component
 * @env: execution environment for this thread
 * @lo: object to update the layout of
 * @extent: layout extent for requested operation, update layout to fit this
 * operation
 * @th: transaction handle for this operation
 * @max_comp: the highest comp for the portion of the layout we are operating
 * on (For FLR, the chosen replica).  Updated because we may remove components.
 * @index: index of the extension space component we're working on
 * @write: if this is write op
 * @sd: if the extension is to be forced; set here to force it on the arshad
 * 2nd call for the same extension component
 *
 * Handle layout updates for a particular extension space component touched by
 * a layout update operation.  Core function of self-extending PFL feature.
 *
 * In general, this function processes exactly *one* stage of an extension
 * operation, modifying the layout accordingly, then returns to the caller.
 * The caller is responsible for restarting processing with the new layout,
 * which may repeatedly return to this function until the extension updates
 * are complete.
 *
 * This function does one of a few things to the layout:
 * 1. Extends the component before the current extension space component to
 * allow it to accomodate the requested operation (if space/policy permit that
 * component to continue on its current OSTs)
 *
 * 2. If extension of the existing component fails, we do one of two things:
 *    a. If there is a component after the extension space, we remove the
 *       extension space component, move the start of the next component down
 *       accordingly, then notify the caller to restart processing w/the new
 *       layout.
 *    b. If there is no following component, we try repeating the current
 *       component, creating a new component using the current one as a
 *       template (keeping its stripe properties but not specific striping),
 *       and try assigning striping for this component.  If there is sufficient
 *       free space on the OSTs chosen for this component, it is instantiated
 *       and i/o continues there.
 *
 *       If there is not sufficient space on the new OSTs, we remove this new
 *       component & extend the current component.
 *
 * Note further that uninited components followed by extension space can be zero
 * length meaning that we will try to extend them before initializing them, and
 * if that fails, they will be removed without initialization.
 *
 * 3. If we extend to/beyond the end of an extension space component, that
 * component is exhausted (all of its range has been given to real components),
 * so we remove it and restart processing.
 *
 * Return:
 * * %0 on success
 * * %negative errno on error
 */
static int lod_sel_handler(const struct lu_env *env,
			  struct lod_object *lo,
			  struct lu_extent *extent,
			  struct thandle *th, int *max_comp,
			  int index, int write,
			  struct sel_data *sd)
{
	struct lod_device *d = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_layout_component *lod_comp;
	struct lod_layout_component *prev;
	struct lod_layout_component *next = NULL;
	__u64 extension_size, reserve;
	__u64 new_end = 0;
	bool repeated;
	int change = 0;
	int rc = 0;
	ENTRY;

	/* First component cannot be extension space */
	if (index == 0) {
		CERROR("%s: "DFID" first component cannot be extension space\n",
		       lod2obd(d)->obd_name, PFID(lod_object_fid(lo)));
		RETURN(-EINVAL);
	}

	lod_comp = &lo->ldo_comp_entries[index];
	prev = &lo->ldo_comp_entries[index - 1];
	if ((index + 1) < *max_comp)
		next = &lo->ldo_comp_entries[index + 1];

	/* extension size uses the stripe size field as KiB */
	extension_size = lod_comp->llc_stripe_size * SEL_UNIT_SIZE;

	CDEBUG(D_LAYOUT, "prev start %llu, extension start %llu, extension end"
	       " %llu, extension size %llu\n", prev->llc_extent.e_start,
	       lod_comp->llc_extent.e_start, lod_comp->llc_extent.e_end,
	       extension_size);

	/* Two extension space components cannot be adjacent & extension space
	 * components cannot be init */
	if ((prev->llc_flags & LCME_FL_EXTENSION) ||
	    !(ergo(next, !(next->llc_flags & LCME_FL_EXTENSION))) ||
	     lod_comp_inited(lod_comp)) {
		CERROR("%s: "DFID" invalid extension space components\n",
		       lod2obd(d)->obd_name, PFID(lod_object_fid(lo)));
		RETURN(-EINVAL);
	}

	reserve = lod_sel_stripe_reserved(lod_comp);

	if (!prev->llc_stripe) {
		CDEBUG(D_LAYOUT, "Previous component not inited\n");
		info->lti_count = 1;
		info->lti_comp_idx[0] = index - 1;
		rc = lod_declare_instantiate_components(env, lo, th, reserve);
		/* ENOSPC tells us we can't use this component.  If there is
		 * a next or we are repeating, we either spill over (next) or
		 * extend the original comp (repeat).  Otherwise, return the
		 * error to the user. */
		if (rc == -ENOSPC && (next || sd->sd_repeat))
			rc = 1;
		if (rc < 0)
			RETURN(rc);
	}

	if (sd->sd_force == 0 && rc == 0)
		rc = !lod_sel_osts_allowed(env, lo, index - 1, reserve, extent,
					   &lod_comp->llc_extent, write);

	repeated = !!(sd->sd_repeat);
	sd->sd_repeat = 0;
	sd->sd_force = 0;

	/* Extend previous component */
	if (rc == 0) {
		new_end = lod_extension_new_end(extension_size, extent->e_end,
						prev->llc_stripe_size,
						prev->llc_extent.e_end,
						lod_comp->llc_extent.e_end);

		CDEBUG(D_LAYOUT, "new end %llu\n", new_end);
		lod_comp->llc_extent.e_start = new_end;
		prev->llc_extent.e_end = new_end;

		if (prev->llc_extent.e_end == lod_comp->llc_extent.e_end) {
			CDEBUG(D_LAYOUT, "Extension component exhausted\n");
			lod_comp->llc_id = LCME_ID_INVAL;
			change--;
		}
	} else {
		/* rc == 1, failed to extend current component */
		LASSERT(rc == 1);
		if (next) {
			/* Normal 'spillover' case - Remove the extension
			 * space component & bring down the start of the next
			 * component. */
			lod_comp->llc_id = LCME_ID_INVAL;
			change--;
			if (!(prev->llc_flags & LCME_FL_INIT)) {
				prev->llc_id = LCME_ID_INVAL;
				change--;
			}
			lod_sel_adjust_extents(env, lo, *max_comp, index);
		} else if (lod_comp_inited(prev)) {
			/* If there is no next, and the previous component is
			 * INIT'ed, try repeating the previous component. */
			LASSERT(repeated == 0);
			rc = lod_layout_repeat_comp(env, lo, index - 1);
			if (rc < 0)
				RETURN(rc);
			change++;
			/* The previous component is a repeated component.
			 * Record this so we don't keep trying to repeat it. */
			sd->sd_repeat = 1;
		} else {
			/* If the previous component is not INIT'ed, this may
			 * be a component we have just instantiated but failed
			 * to extend. Or even a repeated component we failed
			 * to prepare a striping for. Do not repeat but instead
			 * remove the repeated component & force the extention
			 * of the original one */
			sd->sd_force = 1;
			if (repeated) {
				prev->llc_id = LCME_ID_INVAL;
				change--;
			}
		}
	}

	if (change < 0) {
		rc = lod_layout_del_prep_layout(env, lo, NULL);
		if (rc < 0)
			RETURN(rc);
		LASSERTF(-rc == change,
			 "number deleted %d != requested %d\n", -rc,
			 change);
	}
	*max_comp = *max_comp + change;

	/* lod_del_prep_layout reallocates ldo_comp_entries, so we must
	 * refresh these pointers before using them */
	lod_comp = &lo->ldo_comp_entries[index];
	prev = &lo->ldo_comp_entries[index - 1];
	CDEBUG(D_LAYOUT, "After extent updates: prev start %llu, current start "
	       "%llu, current end %llu max_comp %d ldo_comp_cnt %d\n",
	       prev->llc_extent.e_start, lod_comp->llc_extent.e_start,
	       lod_comp->llc_extent.e_end, *max_comp, lo->ldo_comp_cnt);

	/* Layout changed successfully */
	RETURN(0);
}

/**
 * lod_declare_update_extents() - Declare layout extent updates
 * @env: execution environment for this thread
 * @lo: object to update the layout of
 * @extent: layout extent for requested operation, update layout to
 * fit this operation
 * @th: transaction handle for this operation
 * @pick: identifies chosen mirror for FLR layouts
 * @write: if this is write op
 *
 * Handles extensions.  Identifies extension components touched by current
 * operation and passes them to processing function.
 *
 * Restarts with updated layouts from the processing function until the current
 * operation no longer touches an extension space component.
 *
 * Return:
 * * %1 on layout changed
 * * %0 on no change
 * * %negative errno on error
 */
static int lod_declare_update_extents(const struct lu_env *env,
		struct lod_object *lo, struct lu_extent *extent,
		struct thandle *th, int pick, int write)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_layout_component *lod_comp;
	bool layout_changed = false;
	struct sel_data sd = { 0 };
	int start_index;
	int i = 0;
	int max_comp = 0;
	int rc = 0, rc2;
	int change = 0;
	ENTRY;

	/* This makes us work on the components of the chosen mirror */
	if (lo->ldo_mirrors) {
		start_index = lo->ldo_mirrors[pick].lme_start;
		max_comp = lo->ldo_mirrors[pick].lme_end + 1;
	} else {
		start_index = 0;
		max_comp = lo->ldo_comp_cnt;
	}
	if (lo->ldo_flr_state == LCM_FL_NONE)
		LASSERT(start_index == 0 && max_comp == lo->ldo_comp_cnt);

	CDEBUG(D_LAYOUT, "extent->e_start %llu, extent->e_end %llu\n",
	       extent->e_start, extent->e_end);
	for (i = start_index; i < max_comp; i++) {
		lod_comp = &lo->ldo_comp_entries[i];

		/* We've passed all components of interest */
		if (lod_comp->llc_extent.e_start >= extent->e_end)
			break;

		if (lod_comp->llc_flags & LCME_FL_EXTENSION) {
			layout_changed = true;
			rc = lod_sel_handler(env, lo, extent, th, &max_comp,
					     i, write, &sd);
			if (rc < 0)
				GOTO(out, rc);

			/* Nothing has changed behind the prev one */
			i -= 2;
			continue;
		}
	}

	/* We may have added or removed components.  If so, we must update the
	 * start & ends of all the mirrors after the current one, and the end
	 * of the current mirror. */
	if (lo->ldo_mirrors) {
		change = max_comp - 1 - lo->ldo_mirrors[pick].lme_end;
		if (change) {
			lo->ldo_mirrors[pick].lme_end += change;
			for (i = pick + 1; i < lo->ldo_mirror_count; i++) {
				lo->ldo_mirrors[i].lme_start += change;
				lo->ldo_mirrors[i].lme_end += change;
			}
		}
	}

	EXIT;
out:
	/* The amount of components has changed, adjust the lti_comp_idx */
	rc2 = lod_layout_data_init(info, lo->ldo_comp_cnt);

	return rc < 0 ? rc : rc2 < 0 ? rc2 : layout_changed;
}

/* If striping is already instantiated or INIT'ed DOM? */
static bool lod_is_instantiation_needed(struct lod_layout_component *comp)
{
	if (comp->llc_magic == LOV_MAGIC_FOREIGN)
		return false;

	return !(((lov_pattern(comp->llc_pattern) & LOV_PATTERN_MDT) &&
		  lod_comp_inited(comp)) || comp->llc_stripe);
}

/**
 * lod_declare_update_plain() - Declare layout update for a non-FLR layout.
 * @env: execution environment for this thread
 * @lo: object to update the layout of
 * @layout: layout intent for requested operation, "update" is a process of
 * reacting to this
 * @buf: buffer containing lov ea (see comment on usage inline)
 * @th: transaction handle for this operation
 *
 * Return:
 * * %0 on success
 * * %negative errno on error
 */
static int lod_declare_update_plain(const struct lu_env *env,
		struct lod_object *lo, struct layout_intent *layout,
		const struct lu_buf *buf, struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_device *d = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_layout_component *lod_comp;
	struct lov_comp_md_v1 *comp_v1 = NULL;
	bool layout_changed = false;
	bool replay = false;
	int i, rc;
	ENTRY;

	LASSERT(lo->ldo_flr_state == LCM_FL_NONE);

	/*
	 * In case the client is passing lovea, which only happens during
	 * the replay of layout intent write RPC for now, we may need to
	 * parse the lovea and apply new layout configuration.
	 */
	if (buf && buf->lb_len)  {
		struct lov_user_md_v1 *v1 = buf->lb_buf;

		if (v1->lmm_magic != (LOV_MAGIC_DEFINED | LOV_MAGIC_COMP_V1) &&
		    v1->lmm_magic != __swab32(LOV_MAGIC_DEFINED |
					      LOV_MAGIC_COMP_V1)) {
			CERROR("%s: the replay buffer of layout extend "
			       "(magic %#x) does not contain expected "
			       "composite layout.\n",
			       lod2obd(d)->obd_name, v1->lmm_magic);
			GOTO(out, rc = -EINVAL);
		}

		rc = lod_use_defined_striping(env, lo, buf);
		if (rc)
			GOTO(out, rc);
		lo->ldo_comp_cached = 1;

		rc = lod_get_lov_ea(env, lo);
		if (rc <= 0)
			GOTO(out, rc);
		/* old on-disk EA is stored in info->lti_buf */
		comp_v1 = (struct lov_comp_md_v1 *)info->lti_buf.lb_buf;
		replay = true;
		layout_changed = true;

		rc = lod_layout_data_init(info, lo->ldo_comp_cnt);
		if (rc)
			GOTO(out, rc);
	} else {
		/* non replay path */
		rc = lod_striping_load(env, lo);
		if (rc)
			GOTO(out, rc);
	}

	/* Make sure defined layout covers the requested write range. */
	lod_comp = &lo->ldo_comp_entries[lo->ldo_comp_cnt - 1];
	if (lo->ldo_comp_cnt > 1 &&
	    lod_comp->llc_extent.e_end != OBD_OBJECT_EOF &&
	    lod_comp->llc_extent.e_end < layout->lai_extent.e_end) {
		CDEBUG_LIMIT(replay ? D_ERROR : D_LAYOUT,
			     "%s: the defined layout [0, %#llx) does not "
			     "covers the write range "DEXT"\n",
			     lod2obd(d)->obd_name, lod_comp->llc_extent.e_end,
			     PEXT(&layout->lai_extent));
		GOTO(out, rc = -EINVAL);
	}

	CDEBUG(D_LAYOUT, "%s: "DFID": update components "DEXT"\n",
	       lod2obd(d)->obd_name, PFID(lod_object_fid(lo)),
	       PEXT(&layout->lai_extent));

	if (!replay) {
		rc = lod_declare_update_extents(env, lo, &layout->lai_extent,
				th, 0, layout->lai_opc == LAYOUT_INTENT_WRITE);
		if (rc < 0)
			GOTO(out, rc);
		else if (rc)
			layout_changed = true;
	}

	/*
	 * Iterate ld->ldo_comp_entries, find the component whose extent under
	 * the write range and not instantianted.
	 */
	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		lod_comp = &lo->ldo_comp_entries[i];

		if (lod_comp->llc_extent.e_start >= layout->lai_extent.e_end)
			break;

		if (!replay) {
			/* If striping is instantiated or INIT'ed DOM skip */
			if (!lod_is_instantiation_needed(lod_comp))
				continue;
		} else {
			/**
			 * In replay path, lod_comp is the EA passed by
			 * client replay buffer,  comp_v1 is the pre-recovery
			 * on-disk EA, we'd sift out those components which
			 * were init-ed in the on-disk EA.
			 */
			if (le32_to_cpu(comp_v1->lcm_entries[i].lcme_flags) &
			    LCME_FL_INIT)
				continue;
		}
		/*
		 * this component hasn't instantiated in normal path, or during
		 * replay it needs replay the instantiation.
		 */

		/* A released component is being extended */
		if (lod_comp->llc_pattern & LOV_PATTERN_F_RELEASED)
			GOTO(out, rc = -EINVAL);

		LASSERT(info->lti_comp_idx != NULL);
		info->lti_comp_idx[info->lti_count++] = i;
		layout_changed = true;
	}

	if (!layout_changed)
		RETURN(-EALREADY);

	lod_obj_inc_layout_gen(lo);
	rc = lod_declare_instantiate_components(env, lo, th, 0);
	EXIT;
out:
	if (rc)
		lod_striping_free(env, lo);
	return rc;
}

static inline int lod_comp_index(struct lod_object *lo,
				 struct lod_layout_component *lod_comp)
{
	LASSERT(lod_comp >= lo->ldo_comp_entries &&
		lod_comp <= &lo->ldo_comp_entries[lo->ldo_comp_cnt - 1]);

	return lod_comp - lo->ldo_comp_entries;
}

/*
 * Stale other mirrors by writing extent, and all parity if @stale_parity is
 * set.
 */
static int lod_stale_components(const struct lu_env *env, struct lod_object *lo,
				int primary, struct lu_extent *extent,
				bool stale_parity, struct thandle *th)
{
	struct lod_layout_component *pri_comp, *lod_comp;
	struct lu_extent pri_extent;
	int rc = 0;
	int i;
	ENTRY;

	/* The writing extent decides which components in the primary
	 * are affected... */
	CDEBUG(D_LAYOUT, "primary mirror %d, "DEXT"\n", primary, PEXT(extent));

restart:
	lod_foreach_mirror_comp(pri_comp, lo, primary) {
		if (!lu_extent_is_overlapped(extent, &pri_comp->llc_extent))
			continue;

		CDEBUG(D_LAYOUT, "primary comp %u "DEXT"\n",
		       lod_comp_index(lo, pri_comp),
		       PEXT(&pri_comp->llc_extent));

		pri_extent.e_start = pri_comp->llc_extent.e_start;
		pri_extent.e_end = pri_comp->llc_extent.e_end;

		for (i = 0; i < lo->ldo_mirror_count; i++) {
			if (i == primary)
				continue;

			rc = lod_declare_update_extents(env, lo, &pri_extent,
							th, i, 0);
			/* if update_extents changed the layout, it may have
			 * reallocated the component array, so start over to
			 * avoid using stale pointers */
			if (rc == 1)
				goto restart;
			if (rc < 0)
				RETURN(rc);

			/* ... and then stale other components that are
			 * overlapping with primary components */
			lod_foreach_mirror_comp(lod_comp, lo, i) {
				if (!lu_extent_is_overlapped(
							&pri_extent,
							&lod_comp->llc_extent))
					continue;

				CDEBUG(D_LAYOUT, "stale: %u / %u\n",
				      i, lod_comp_index(lo, lod_comp));

				lod_comp->llc_flags |= LCME_FL_STALE;
				lo->ldo_mirrors[i].lme_stale = 1;
				if (lod_is_hsm(lod_comp))
					lod_comp->llc_foreign_flags |= HS_DIRTY;
			}
		}
	}

	/* a client that cannot see the parity sends no write intent to stale
	 * the parity of what it writes next, see mdt_lmm_filter()
	 */
	if (!stale_parity)
		RETURN(rc);

	for (i = 0; i < lo->ldo_mirror_count; i++) {
		if (i == primary)
			continue;

		lod_foreach_mirror_comp(lod_comp, lo, i) {
			if (!(lod_comp->llc_flags & LCME_FL_PARITY))
				continue;

			lod_comp->llc_flags |= LCME_FL_STALE;
			lo->ldo_mirrors[i].lme_stale = 1;
		}
	}

	RETURN(rc);
}

/**
 * lod_ost_avail() - check an OST's availability for a write
 * @lo: lod object
 * @idx: OST index of a stripe of @lo
 * @index: mirror index
 *
 * An OST is unavailable while LOD has it inactive, so this also avoids
 * an OST that is full, read-only or not precreating objects.
 *
 * Return: %true if OST @idx is available
 */
static bool lod_ost_avail(struct lod_object *lo, __u32 idx, int index)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);

	if (validate_lod_and_idx(lod, idx) != 0)
		return false;

	if (OST_TGT(lod, idx)->ltd_active == 0) {
		CDEBUG(D_LAYOUT, DFID ": mirror %d OST%d unavail\n",
		       PFID(lod_object_fid(lo)), index, idx);
		return false;
	}

	return true;
}

/**
 * lod_mirror_is_parity() - Check if a mirror has parity components.
 * @lo: object
 * @mirror_idx: mirror index
 *
 * This function checks if a mirror contains parity components. The parity
 * status is cached in the lme_parity flag during mirror initialization in
 * lod_fill_mirrors().
 *
 * Return:
 * * %true if mirror has only parity components
 * * %false if mirror has no parity components
 */
static inline bool lod_mirror_is_parity(struct lod_object *lo, int mirror_idx)
{
	return lo->ldo_mirrors[mirror_idx].lme_parity;
}

/**
 * lod_primary_pick() - Pick primary mirror for write
 * @env: execution environment
 * @lo: object
 * @extent: write range
 *
 * Return:
 * * %0 on success
 * * %negative on failure
 */
static int lod_primary_pick(const struct lu_env *env, struct lod_object *lo,
			    struct lu_extent *extent)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	unsigned int seq = 0;
	struct lod_layout_component *lod_comp;
	int i, j, rc;
	int picked = -1, second_pick = -1, third_pick = -1;
	bool any_inactive;
	ENTRY;

	if (CFS_FAIL_CHECK(OBD_FAIL_FLR_RANDOM_PICK_MIRROR)) {
		get_random_bytes(&seq, sizeof(seq));
		seq %= lo->ldo_mirror_count;
	}

	/**
	 * Pick a mirror as the primary, and check the availability of OSTs.
	 *
	 * This algo can be revised later after knowing the topology of
	 * cluster.
	 */
	lod_qos_statfs_update(env, lod, &lod->lod_ost_descs);
	/* skip per-stripe checks while no OST is inactive (LU-20211) */
	any_inactive = lod_ost_any_inactive(lod);

	rc = lod_fill_mirrors(lo);
	if (rc)
		RETURN(rc);

	for (i = 0; i < lo->ldo_mirror_count; i++) {
		bool ost_avail = true;
		int index = (i + seq) % lo->ldo_mirror_count;

		if (lo->ldo_mirrors[index].lme_stale) {
			CDEBUG(D_LAYOUT, DFID": mirror %d stale\n",
			       PFID(lod_object_fid(lo)), index);
			continue;
		}

		/* parity mirrors should never be selected for writes */
		if (lod_mirror_is_parity(lo, index)) {
			CDEBUG(D_LAYOUT, DFID": mirror %d has parity\n",
			       PFID(lod_object_fid(lo)), index);
			continue;
		}

		/* HSM mirrors have no OST objects to write to */
		if (lo->ldo_mirrors[index].lme_hsm) {
			CDEBUG(D_LAYOUT, DFID": mirror %d is HSM\n",
			       PFID(lod_object_fid(lo)), index);
			continue;
		}

		/* 2nd pick is for the primary mirror containing unavail OST */
		if (lo->ldo_mirrors[index].lme_prefer && second_pick < 0)
			second_pick = index;

		/* 3rd pick is for non-primary mirror containing unavail OST */
		if (second_pick < 0 && third_pick < 0)
			third_pick = index;

		/**
		 * we found a non-primary 1st pick, we'd like to find a
		 * potential pirmary mirror.
		 */
		if (picked >= 0 && !lo->ldo_mirrors[index].lme_prefer)
			continue;

		/* check the availability of OSTs */
		lod_foreach_mirror_comp(lod_comp, lo, index) {
			if (!lod_comp_inited(lod_comp) || !lod_comp->llc_stripe)
				continue;
			/* a lost (dummy) stripe is never available */
			if (lod_comp->llc_lost_stripe) {
				ost_avail = false;
				break;
			}
			if (!any_inactive)
				continue;

			for (j = 0; j < lod_comp->llc_stripe_count; j++) {
				__u32 idx = lod_comp->llc_ost_indices[j];

				ost_avail = lod_ost_avail(lo, idx, index);
				if (!ost_avail)
					break;
			} /* for all dt object in one component */
			if (!ost_avail)
				break;
		} /* for all components in a mirror */

		/**
		 * the OSTs where allocated objects locates in the components
		 * of the mirror are available.
		 */
		if (!ost_avail)
			continue;

		/* this mirror has all OSTs available */
		picked = index;

		/**
		 * primary with all OSTs are available, this is the perfect
		 * 1st pick.
		 */
		if (lo->ldo_mirrors[index].lme_prefer)
			break;
	} /* for all mirrors */

	/* failed to pick a sound mirror, lower our expectation */
	if (picked < 0)
		picked = second_pick;
	if (picked < 0)
		picked = third_pick;
	if (picked < 0)
		RETURN(-ENODATA);

	RETURN(picked);
}

/*
 * Size of the object of stripe @j of @comp for a file of @size: RAID0 maps
 * file offsets from 0, and an object holds nothing before its component.
 */
static u64 lod_ec_stripe_obj_size(struct lod_layout_component *comp, int j,
				  u64 size)
{
	u64 ssize = comp->llc_stripe_size;
	u64 swidth = ssize * comp->llc_stripe_count;
	u64 rows;
	u64 rem;

	if (size <= comp->llc_extent.e_start)
		return 0;
	if (size > comp->llc_extent.e_end)
		size = comp->llc_extent.e_end;

	rows = div64_u64_rem(size, swidth, &rem);
	rem = rem > j * ssize ? min(rem - j * ssize, ssize) : 0;

	return rows * ssize + rem;
}

/* file size stored as strict SOM by the last resync, or -ENODATA */
static int lod_ec_swap_som(const struct lu_env *env, struct lod_object *lo,
			   u64 *size)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lustre_som_attrs *som = &info->lti_som;
	struct lu_buf *buf = &info->lti_buf;
	int rc;

	buf->lb_buf = som;
	buf->lb_len = sizeof(*som);
	rc = dt_xattr_get(env, dt_object_child(&lo->ldo_obj), buf,
			  XATTR_NAME_SOM);
	if (rc < (int)sizeof(*som) ||
	    !(le16_to_cpu(som->lsa_valid) & SOM_FL_STRICT)) {
		CDEBUG(D_LAYOUT, DFID": no strict SOM to swap EC data: rc = %d\n",
		       PFID(lod_object_fid(lo)), rc);
		return -ENODATA;
	}
	*size = le64_to_cpu(som->lsa_size);

	return 0;
}

/**
 * lod_ec_swap_stripe() - Swap an unavailable data object with a parity copy
 * @env: execution environment
 * @lo: object
 * @primary: index of the primary (data) mirror
 * @comp: data component whose raid sets each have one data stripe
 * @j: data stripe of @comp, which is raid set @j
 * @parity: parity component linked to @comp
 * @p: parity objects per raid set
 * @size: file size at the last resync, loaded on first use if U64_MAX
 *
 * Only a parity copy of the size of the data object is swapped in, since
 * the swapped-in object counts for the file size: the resync of an older
 * lfs left the copy at EOF page aligned or short of a trailing hole, and a
 * copy past EOF is not trimmed.  The MDD rewrites the filter_fid of the
 * swapped-in object after the layout change (md_layout_change::
 * mlc_pfid_replace).
 *
 * Return: %true if the data object was swapped
 */
static bool lod_ec_swap_stripe(const struct lu_env *env, struct lod_object *lo,
			       int primary, struct lod_layout_component *comp,
			       int j, struct lod_layout_component *parity,
			       __u16 p, u64 *size)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lu_attr attr = { 0 };
	struct dt_object *dt;
	u64 want;
	__u32 idx;
	int i, rc;

	if (!comp->llc_stripe[j])
		return false;

	if (lod_ost_avail(lo, comp->llc_ost_indices[j], primary))
		return false;
	/* an OST that is only full or takes no new objects can be written */
	if (!lod_ost_offline(env, lod, comp->llc_ost_indices[j]))
		return false;

	if (*size == U64_MAX && lod_ec_swap_som(env, lo, size) < 0)
		return false;

	/* data stripe j has its copies in parity objects [j * p, j * p + p) */
	want = lod_ec_stripe_obj_size(comp, j, *size);
	for (i = j * p; i < (j + 1) * p; i++) {
		if (!parity->llc_stripe[i])
			continue;
		/* an OST that LOD keeps active while it reconnects would
		 * hold the getattr below, and the layout lock, until then
		 */
		if (!lod_ost_avail(lo, parity->llc_ost_indices[i], primary) ||
		    lod_ost_offline(env, lod, parity->llc_ost_indices[i]))
			continue;

		/* the size cached by OSP may predate the last resync */
		dt_invalidate(env, parity->llc_stripe[i]);
		rc = dt_attr_get(env, parity->llc_stripe[i], &attr);
		if (rc == 0 && !(attr.la_valid & LA_SIZE))
			rc = -ENODATA;
		if (rc == 0 && attr.la_size == want)
			break;
		CDEBUG(D_LAYOUT,
		       DFID": parity comp %u stripe %d size %llu != %llu: rc = %d\n",
		       PFID(lod_object_fid(lo)), parity->llc_id, i,
		       rc == 0 ? attr.la_size : 0, want, rc);
	}
	if (i == (j + 1) * p)
		return false;

	CDEBUG(D_LAYOUT,
	       DFID": swap data comp %u stripe %d OST%04x with parity comp %u stripe %d OST%04x\n",
	       PFID(lod_object_fid(lo)), comp->llc_id, j,
	       comp->llc_ost_indices[j], parity->llc_id, i,
	       parity->llc_ost_indices[i]);

	/* lod_obj_for_each_stripe() may walk the stripes meanwhile */
	mutex_lock(&lo->ldo_layout_mutex);
	dt = comp->llc_stripe[j];
	comp->llc_stripe[j] = parity->llc_stripe[i];
	parity->llc_stripe[i] = dt;
	idx = comp->llc_ost_indices[j];
	comp->llc_ost_indices[j] = parity->llc_ost_indices[i];
	parity->llc_ost_indices[i] = idx;
	mutex_unlock(&lo->ldo_layout_mutex);

	return true;
}

/**
 * lod_ec_swap_unavail_data() - Swap unavailable 1-data EC stripes with
 *				in-sync parity copies
 * @env: execution environment
 * @lo: object
 * @primary: index of the primary (data) mirror
 * @extent: extent that the write will stale in the other mirrors
 *
 * The parity of a raid set with one data stripe is a copy of the data, and
 * when every raid set of a component has one data stripe (1+N, or a single
 * stripe) its parity origin is 0 (ec_parity_geom_init()), so each parity
 * object holds the copy at the same object offsets as the data object.  If
 * a data object of such a component is on an unavailable OST when a write
 * era starts, the parity is still in sync, so swap the data object with a
 * parity object of the same raid set on an available OST.  The data mirror
 * stays the primary and can be written, while the parity component, which
 * the write stales anyway, takes the unavailable object until the next
 * resync rebuilds it.
 *
 * The size of a parity copy is checked against the file size that the last
 * resync stored as strict SOM, so nothing is swapped without it.
 *
 * Return: number of data objects swapped
 */
static int lod_ec_swap_unavail_data(const struct lu_env *env,
				    struct lod_object *lo, int primary,
				    struct lu_extent *extent)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_layout_component *lod_comp;
	struct lod_layout_component *parity;
	u64 size = U64_MAX;
	int swapped = 0;
	int j;

	/* a swapped data object is on an offline OST */
	if (!lod_ost_any_offline(lod))
		return 0;

	lod_foreach_mirror_comp(lod_comp, lo, primary) {
		__u16 p;

		if (!lu_extent_is_overlapped(extent, &lod_comp->llc_extent))
			continue;
		if (!lod_comp_inited(lod_comp) || !lod_comp->llc_stripe ||
		    lod_comp->llc_flags & LCME_FL_PARITY)
			continue;

		parity = lod_comp_find_linked(lo, lod_comp);
		if (!parity || !(parity->llc_flags & LCME_FL_PARITY) ||
		    parity->llc_flags & LCME_FL_STALE ||
		    !lod_comp_inited(parity) || !parity->llc_stripe ||
		    parity->llc_stripe_size != lod_comp->llc_stripe_size ||
		    parity->llc_ec_version > LCME_EC_VERSION_MAX)
			continue;

		/* every raid set must have one data stripe */
		if (lod_comp->llc_stripe_count != 1 &&
		    parity->llc_dstripe_count != 1)
			continue;
		p = parity->llc_cstripe_count;
		if (!p || parity->llc_stripe_count !=
			  lod_comp->llc_stripe_count * p)
			continue;

		for (j = 0; j < lod_comp->llc_stripe_count; j++)
			swapped += lod_ec_swap_stripe(env, lo, primary,
						      lod_comp, j, parity, p,
						      &size);
	}

	return swapped;
}

static int lod_prepare_resync_mirror(const struct lu_env *env,
				     struct lod_object *lo,
				     __u16 mirror_id)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_layout_component *lod_comp;
	bool neg = !!(MIRROR_ID_NEG & mirror_id);
	int i;

	mirror_id &= ~MIRROR_ID_NEG;

	for (i = 0; i < lo->ldo_mirror_count; i++) {
		if ((!neg && lo->ldo_mirrors[i].lme_id != mirror_id) ||
		    (neg && lo->ldo_mirrors[i].lme_id == mirror_id))
			continue;

		lod_foreach_mirror_comp(lod_comp, lo, i) {
			if (lod_comp_inited(lod_comp))
				continue;

			info->lti_comp_idx[info->lti_count++] =
				lod_comp_index(lo, lod_comp);
		}
	}

	return 0;
}

/*
 * figure out the components should be instantiated for resync.
 */
static int lod_prepare_resync(const struct lu_env *env, struct lod_object *lo,
			      struct lu_extent *extent, __u64 resync_end)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_layout_component *lod_comp;
	unsigned int need_sync = 0;
	int i;

	/* no objects are needed beyond the end of the file */
	if (resync_end && extent->e_end > resync_end)
		extent->e_end = resync_end;

	CDEBUG(D_LAYOUT,
	       DFID": instantiate all stale components in "DEXT"\n",
	       PFID(lod_object_fid(lo)), PEXT(extent));

	/**
	 * instantiate all components within this extent, even non-stale
	 * components.
	 */
	for (i = 0; i < lo->ldo_mirror_count; i++) {
		if (!lo->ldo_mirrors[i].lme_stale)
			continue;

		lod_foreach_mirror_comp(lod_comp, lo, i) {
			if (!lu_extent_is_overlapped(extent,
						&lod_comp->llc_extent))
				break;

			need_sync++;

			if (lod_comp_inited(lod_comp))
				continue;

			CDEBUG(D_LAYOUT, "resync instantiate %d / %d\n",
			       i, lod_comp_index(lo, lod_comp));
			info->lti_comp_idx[info->lti_count++] =
					lod_comp_index(lo, lod_comp);
		}
	}

	return need_sync ? 0 : -EALREADY;
}

static int lod_layout_pccro_check(const struct lu_env *env,
				  struct dt_object *dt,
				  struct md_layout_change *mlc)
{
	struct lod_object *lo = lod_dt_obj(dt);
	int rc;

	rc = lod_striping_load(env, lo);
	if (rc)
		return rc;

	return lo->ldo_flr_state & LCM_FL_PCC_RDONLY ? -EALREADY : 0;
}

static int lod_dir_layout_version_check(const struct lu_env *env,
					struct dt_object *dt,
					struct md_layout_change *mlc)
{
	if (mlc->mlc_layout_ver != lod_dt_obj(dt)->ldo_dir_layout_version) {
		CDEBUG(D_LAYOUT, "Stale version from a client %d != %d\n",
		       mlc->mlc_layout_ver,
		       lod_dt_obj(dt)->ldo_dir_layout_version);
		return -ESTALE;
	}
	return 0;
}

/* Check if the dir layout conforms the requested one */
static int lod_dir_layout_check(const struct lu_env *env,
				struct dt_object *dt,
				struct md_layout_change *mlc)
{
	struct lmv_user_md_v1 *lum = mlc->mlc_buf.lb_buf;
	size_t lum_len = mlc->mlc_buf.lb_len;
	struct lod_object *lo = lod_dt_obj(dt);
	struct lod_device *ld = lu2lod_dev(dt->do_lu.lo_dev);
	int lum_stripe_count, lum_num_objs;
	int rc;
	int i;
	ENTRY;


	if (mlc->mlc_opc == MD_LAYOUT_VERSION && dt_object_exists(dt)) {
		struct dt_object *child = dt_object_child(dt);

		if (dt_object_exists(child) && dt_object_stale(child))
			lod_striping_free(env, lo);
	}

	rc = lod_striping_load(env, lo);
	if (rc)
		RETURN(rc);

	if (mlc->mlc_opc == MD_LAYOUT_VERSION) {
		CDEBUG(D_LAYOUT, "%s: Checking layout version for "DFID
		       " %u vs %u, striped:slave %u:%u\n",
		       dt->do_lu.lo_dev->ld_obd->obd_name,
		       PFID(lu_object_fid(&dt->do_lu)), mlc->mlc_layout_ver,
		       lo->ldo_dir_layout_version, lo->ldo_dir_striped,
		       lo->ldo_dir_slave_stripe);
		rc = lod_dir_layout_version_check(env, dt, mlc);
		/*
		 * The LMV of a remote directory may have been parsed before
		 * it changed. A remote lock invalidates OSP's cache, but the
		 * next attr_get clears opo_stale, so the check above can miss
		 * it. Reload the LMV once before rejecting the client.
		 */
		if (rc == -ESTALE && dt_object_remote(dt_object_child(dt))) {
			lod_striping_free(env, lo);
			rc = lod_striping_load(env, lo);
			if (!rc)
				rc = lod_dir_layout_version_check(env, dt, mlc);
		}
		RETURN(rc);
	}

	lum_stripe_count = le32_to_cpu(lum->lum_stripe_count);
	if (le32_to_cpu(lum->lum_magic) == LMV_USER_MAGIC_SPECIFIC)
		lum_num_objs = lmv_foreign_to_md_stripes(lum_len);
	else
		lum_num_objs = 0;

	if (lmv_hash_is_migrating(lo->ldo_dir_hash_type))
		lum_stripe_count = lo->ldo_dir_migrate_offset;

	/* the migrate offset is from disk, it may not fit ldo_stripe[] */
	if (lum_num_objs > lum_stripe_count ||
	    lum_num_objs > lo->ldo_dir_stripe_count)
		RETURN(-EINVAL);

	for (i = 0; i < lum_num_objs; i++) {
		struct lmv_user_mds_data *stripe_desc = lum->lum_objects + i;
		struct dt_object *stripe_obj = lo->ldo_stripe[i];
		__u32 lum_mds_idx, dt_mds_idx;
		int type = LU_SEQ_RANGE_MDT;

		/* the stripe FID on disk was bad, see lod_parse_dir_striping */
		if (!stripe_obj)
			RETURN(-EBADF);

		lum_mds_idx = le32_to_cpu(stripe_desc->lum_mds);
		rc = lod_fld_lookup(env, ld, lu_object_fid(&stripe_obj->do_lu),
				    &dt_mds_idx, &type);
		if (rc < 0)
			RETURN(rc);

		if (lum_mds_idx == LMV_OFFSET_DEFAULT)
			continue;
		if (lum_mds_idx != dt_mds_idx) {
			if (!lmv_hash_is_migrating(lo->ldo_dir_hash_type))
				RETURN(0);
			CERROR("%s: attempt to resume migration, stripe #%d mismatch: %u != %u, rc = %d\n",
			       dt->do_lu.lo_dev->ld_obd->obd_name, i,
			       lum_mds_idx, dt_mds_idx, -EPERM);
			RETURN(-EPERM);
		}
	}

	/* all compatibility check passed */
	RETURN(-EALREADY);
}

/**
 * lod_stripe_first_offset() - File offset of the first chunk of a stripe
 * @comp: instantiated RAID0 component
 * @idx: stripe index within @comp
 *
 * Return: offset of the first byte of @comp that stripe @idx holds, which
 * may be at or beyond the end of @comp if the stripe holds no data
 */
static __u64 lod_stripe_first_offset(const struct lod_layout_component *comp,
				     int idx)
{
	__u64 start = comp->llc_extent.e_start;
	__u64 chunk = div_u64(start, comp->llc_stripe_size);
	__u32 cur;

	div_u64_rem(chunk, comp->llc_stripe_count, &cur);
	chunk += (idx + comp->llc_stripe_count - cur) %
		 comp->llc_stripe_count;

	/* a component may start part way into its first chunk */
	return max(chunk * comp->llc_stripe_size, start);
}

/**
 * lod_replacement_ost_taken() - Check if another replacement took an OST
 * @idx: OST index to check
 * @mlc: layout change with the replacements picked so far
 * @first: first replacement picked for the component
 * @count: number of replacements picked so far
 * @offline_idx: offline OST being replaced
 *
 * Return: true if a replacement in the component for another offline OST
 * already took @idx
 */
static bool lod_replacement_ost_taken(__u32 idx,
				      const struct md_layout_change *mlc,
				      int first, int count, __u32 offline_idx)
{
	int i;

	for (i = first; i < count; i++)
		if (mlc->mlc_stripes[i].mls_ost_idx == idx &&
		    mlc->mlc_stripes[i].mls_offline_idx != offline_idx)
			return true;

	return false;
}

/**
 * lod_replacement_ost_used() - Check if a component uses an OST
 * @idx: OST index to check
 * @comp: instantiated component
 * @mlc: layout change with the replacements picked so far
 * @first: first replacement picked for the component
 * @count: number of replacements picked so far
 * @offline_idx: offline OST being replaced
 *
 * Return: true if the component uses @idx, or a replacement in the
 * component for another offline OST already took @idx
 */
static bool lod_replacement_ost_used(__u32 idx,
				     const struct lod_layout_component *comp,
				     const struct md_layout_change *mlc,
				     int first, int count, __u32 offline_idx)
{
	int i;

	for (i = 0; i < comp->llc_stripe_count; i++)
		if (comp->llc_stripe[i] && comp->llc_ost_indices[i] == idx)
			return true;

	return lod_replacement_ost_taken(idx, mlc, first, count, offline_idx);
}

/* failure domain of OST @idx, or 0 if it has none or is not configured */
static __u32 lod_ost_fdom(struct lod_device *lod, __u32 idx)
{
	if (validate_lod_and_idx(lod, idx) != 0)
		return 0;

	return OST_TGT(lod, idx)->ltd_qos.ltq_failure_domain;
}

/* whether a stripe on OST @idx fails with OST @used: the same OST or domain */
static bool lod_ost_fails_with(struct lod_device *lod, __u32 idx, __u32 used)
{
	__u32 fdom;

	if (idx == used)
		return true;

	fdom = lod_ost_fdom(lod, idx);

	return fdom && fdom == lod_ost_fdom(lod, used);
}

/**
 * lod_mirror_ost_used() - Check whether another mirror uses an OST here
 * @lod: LOD device
 * @lo: LOD object
 * @comp: component of the replaced stripe
 * @idx: OST index
 *
 * Return: %true if a component of another mirror that overlaps @comp has a
 * stripe on OST @idx or in its failure domain, so one failure could lose
 * both copies
 */
static bool lod_mirror_ost_used(struct lod_device *lod, struct lod_object *lo,
				struct lod_layout_component *comp, __u32 idx)
{
	__u16 mirror_id = mirror_id_of(comp->llc_id);
	struct lod_layout_component *other;
	int i, j;

	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		other = &lo->ldo_comp_entries[i];
		if (mirror_id_of(other->llc_id) == mirror_id ||
		    other->llc_magic == LOV_MAGIC_FOREIGN ||
		    !lod_comp_inited(other) || !other->llc_stripe ||
		    !lu_extent_is_overlapped(&other->llc_extent,
					     &comp->llc_extent))
			continue;
		/* a lost stripe has no object and no OST index */
		for (j = 0; j < other->llc_stripe_count; j++)
			if (other->llc_stripe[j] &&
			    lod_ost_fails_with(lod, idx,
					       other->llc_ost_indices[j]))
				return true;
	}

	return false;
}

/**
 * lod_comp_fdom_used() - Check whether @comp has a stripe in OST's domain
 * @lod: LOD device
 * @comp: component of the replaced stripe
 * @idx: OST index
 * @offline_idx: offline OST whose stripes are being replaced
 *
 * Return: %true if OST @idx has a failure domain that another stripe of
 * @comp, not on @offline_idx, is already in
 */
static bool lod_comp_fdom_used(struct lod_device *lod,
			       struct lod_layout_component *comp, __u32 idx,
			       __u32 offline_idx)
{
	__u32 fdom = lod_ost_fdom(lod, idx);
	int i;

	if (!fdom)
		return false;

	for (i = 0; i < comp->llc_stripe_count; i++) {
		__u32 used = comp->llc_ost_indices[i];

		if (comp->llc_stripe[i] && used != offline_idx &&
		    lod_ost_fdom(lod, used) == fdom)
			return true;
	}

	return false;
}

/**
 * lod_pick_replacement_ost() - Pick the OST for a replaced stripe
 * @env: execution environment
 * @lo: LOD object
 * @comp: component of the replaced stripe
 * @mlc: layout change with the replacements picked so far
 * @first: first replacement picked for @comp
 * @count: number of replacements picked so far
 * @offline_idx: offline OST of the replaced stripe
 *
 * Move all objects of one offline OST to the same new OST, so an overstriped
 * component keeps its stripes per OST.  Otherwise pick the active OST with
 * the most free space in @comp's pool, or among all OSTs without a pool, that
 * @comp does not use and no replacement in @comp for another offline OST
 * took, so a new object puts two stripes of @comp on one OST only if every
 * usable OST is taken, e.g. for a file striped over all OSTs.  Among those,
 * prefer an OST that shares neither its index nor its failure domain with an
 * overlapping component of another mirror, then one in a failure domain that
 * @comp does not use yet, as normal allocation does.  Then reuse
 * the OST of @comp with the most free space, preferring one no other
 * replacement took, and the single-stripe swap marks @comp overstriped.
 * A compressed component cannot be overstriped, so it gets no OST then.
 *
 * Return: OST index, or %-ENOSPC if there is no suitable OST
 */
static int lod_pick_replacement_ost(const struct lu_env *env,
				    struct lod_object *lo,
				    struct lod_layout_component *comp,
				    struct md_layout_change *mlc, int first,
				    int count, __u32 offline_idx)
{
	bool can_overstripe = !(comp->llc_pattern & LOV_PATTERN_PARITY) &&
			      lov_pattern_supported(comp->llc_pattern |
						    LOV_PATTERN_OVERSTRIPING);
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_pool_desc *pool = NULL;
	__u64 best_avail = 0, used_avail = 0;
	int best = -ENOSPC, best_used = -ENOSPC;
	bool used_taken = true;
	int best_rank = INT_MAX;
	struct lu_tgt_desc *tgt;
	int i;

	if (comp->llc_pool && comp->llc_pool[0] != '\0') {
		pool = lod_find_pool(lod, comp->llc_pool);
		if (!pool)
			return -ENOSPC;
	}

	/* newest first, so @comp's own mapping wins over another component */
	for (i = count - 1; i >= 0; i--) {
		__u32 idx = mlc->mlc_stripes[i].mls_ost_idx;

		if (mlc->mlc_stripes[i].mls_offline_idx != offline_idx)
			continue;
		if (i >= first)
			GOTO(out_pool, best = idx);
		if (pool && lod_check_index_in_pool(idx, pool))
			continue;
		if (!lod_replacement_ost_used(idx, comp, mlc, first, count,
					      offline_idx))
			GOTO(out_pool, best = idx);
	}

	lod_getref(&lod->lod_ost_descs);
	ltd_foreach_tgt(&lod->lod_ost_descs, tgt) {
		__u32 idx = tgt->ltd_index;
		bool in_use;
		__u64 avail;

		if (!tgt->ltd_active || lod_ost_offline(env, lod, idx))
			continue;
		if (pool && lod_check_index_in_pool(idx, pool))
			continue;

		in_use = lod_replacement_ost_used(idx, comp, mlc, first, count,
						  offline_idx);
		avail = tgt->ltd_statfs.os_bavail * tgt->ltd_statfs.os_bsize;
		if (!in_use) {
			int rank = lod_comp_fdom_used(lod, comp, idx,
						      offline_idx);

			if (lo->ldo_mirror_count > 1 &&
			    lod_mirror_ost_used(lod, lo, comp, idx))
				rank += 2;
			if (best < 0 || rank < best_rank ||
			    (rank == best_rank && avail > best_avail)) {
				best = idx;
				best_avail = avail;
				best_rank = rank;
			}
		} else if (can_overstripe) {
			bool taken = lod_replacement_ost_taken(idx, mlc, first,
							       count,
							       offline_idx);

			if (best_used < 0 || (used_taken && !taken) ||
			    (used_taken == taken && avail > used_avail)) {
				best_used = idx;
				used_avail = avail;
				used_taken = taken;
			}
		}
	}
	lod_putref(lod, &lod->lod_ost_descs);
	if (best < 0)
		best = best_used;
out_pool:
	if (pool)
		lod_pool_putref(pool);

	return best;
}

/**
 * lod_layout_stripe_max() - Upper bound of stripes to replace
 * @lo: LOD object with loaded striping
 *
 * Return: number of stripes in the instantiated components of @lo
 */
static int lod_layout_stripe_max(struct lod_object *lo)
{
	int count = 0;
	int i;

	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		struct lod_layout_component *comp = &lo->ldo_comp_entries[i];

		if (lod_comp_inited(comp) && comp->llc_stripe)
			count += comp->llc_stripe_count;
	}

	return count;
}

/**
 * lod_layout_has_unavailable_stripe() - Check for stripes on offline OSTs
 * @env: execution environment
 * @lo: LOD object with loaded striping
 * @mirror_idx: mirror to check, or -1 to check all components
 * @mlc: layout change parameters
 *
 * Only a deactivated, disconnected or read-only OST (lod_ost_offline())
 * makes a stripe unavailable.  An OST that is full or not accepting creates
 * can still be truncated and must not trigger a layout replacement.
 *
 * Without @mlc->mlc_trunc_size any offline stripe makes the layout
 * unavailable.  With it, list the offline stripes (FID, stripe size, pool
 * and an OST for the new object) for a truncate to that size in an array
 * allocated in @mlc->mlc_stripes: each must hold no data before that size
 * and have an OST to move to, and no other mirror may be in sync,
 * otherwise none can be replaced and none are listed.
 *
 * Return:
 * * %1 if any stripe sits on an offline OST (and is listed, if asked)
 * * %0 if all checked stripes are usable, or with @mlc->mlc_trunc_size
 *   if the offline stripes cannot be replaced (data before the size, EC
 *   parity, an in-sync mirror or no OST to move to)
 * * %negative errno on failure
 */
static int lod_layout_has_unavailable_stripe(const struct lu_env *env,
					     struct lod_object *lo,
					     int mirror_idx,
					     struct md_layout_change *mlc)
{
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lod_layout_component *lod_comp;
	int count = 0, comp_first = 0;
	int i, j, rc = 0;

	mlc->mlc_stripe_count = 0;
	/* the other mirrors keep their data past the size until the
	 * client's write intent marks them stale, so a client lost before
	 * that would leave in-sync mirrors with different data
	 */
	for (i = 0; mlc->mlc_trunc_size && mirror_idx >= 0 &&
		    i < lo->ldo_mirror_count; i++) {
		struct lu_extent tail = { .e_start = mlc->mlc_trunc_size,
					  .e_end = OBD_OBJECT_EOF };

		if (i == mirror_idx)
			continue;

		lod_foreach_mirror_comp(lod_comp, lo, i) {
			if (!lod_comp_inited(lod_comp) ||
			    lod_comp->llc_flags & LCME_FL_STALE ||
			    !lu_extent_is_overlapped(&tail,
						     &lod_comp->llc_extent))
				continue;

			CDEBUG(D_LAYOUT, DFID": mirror %d in sync\n",
			       PFID(lod_object_fid(lo)), i);
			GOTO(out, rc = 0);
		}
	}

	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		lod_comp = &lo->ldo_comp_entries[i];

		/* EC parity covers the data before the size in every stripe
		 * of a raid set, so a partial replace would break it
		 */
		if (mlc->mlc_trunc_size &&
		    lod_comp->llc_flags & LCME_FL_PARITY) {
			CDEBUG(D_LAYOUT, DFID": keep EC layout\n",
			       PFID(lod_object_fid(lo)));
			GOTO(out, rc = 0);
		}

		if (mirror_idx >= 0 &&
		    (i < lo->ldo_mirrors[mirror_idx].lme_start ||
		     i > lo->ldo_mirrors[mirror_idx].lme_end))
			continue;

		if (lod_comp->llc_magic == LOV_MAGIC_FOREIGN)
			continue;

		if (lod_comp->llc_pattern & LOV_PATTERN_F_RELEASED)
			continue;

		if (lov_pattern(lod_comp->llc_pattern) & LOV_PATTERN_MDT)
			continue;

		if (!lod_comp_inited(lod_comp) || !lod_comp->llc_stripe)
			continue;

		comp_first = count;
		for (j = 0; j < lod_comp->llc_stripe_count; j++) {
			struct dt_object *stripe = lod_comp->llc_stripe[j];
			__u32 idx = lod_comp->llc_ost_indices[j];
			struct md_layout_stripe *mls;
			__u64 first;
			int ost;

			if (!lod_comp->llc_stripe[j])
				continue;

			if (!lod_ost_offline(env, lod, idx))
				continue;

			CDEBUG(D_LAYOUT, DFID": OST%04x offline\n",
			       PFID(lod_object_fid(lo)), idx);
			if (!mlc->mlc_trunc_size)
				GOTO(out, rc = 1);

			/* truncate keeps data before the new size; a plain
			 * layout has no extent and covers the whole file
			 */
			first = lod_stripe_first_offset(lod_comp, j);
			if (first < mlc->mlc_trunc_size &&
			    (!lo->ldo_is_composite ||
			     first < lod_comp->llc_extent.e_end)) {
				CDEBUG(D_LAYOUT,
				       DFID": OST%04x data at %llu < %llu\n",
				       PFID(lod_object_fid(lo)), idx, first,
				       mlc->mlc_trunc_size);
				GOTO(out, rc = 0);
			}
			if (!mlc->mlc_stripes) {
				int max = lod_layout_stripe_max(lo);

				OBD_ALLOC_PTR_ARRAY_LARGE(mlc->mlc_stripes,
							  max);
				if (!mlc->mlc_stripes)
					GOTO(out, rc = -ENOMEM);
				mlc->mlc_stripes_size = max;
			}

			ost = lod_pick_replacement_ost(env, lo, lod_comp, mlc,
						       comp_first, count, idx);
			if (ost < 0) {
				CDEBUG(D_LAYOUT,
				       DFID": no OST to replace OST%04x\n",
				       PFID(lod_object_fid(lo)), idx);
				GOTO(out, rc = 0);
			}

			mls = &mlc->mlc_stripes[count++];
			mls->mls_fid = *lu_object_fid(&stripe->do_lu);
			mls->mls_stripe_size = lod_comp->llc_stripe_size;
			mls->mls_ost_idx = ost;
			mls->mls_offline_idx = idx;
			strscpy(mls->mls_pool, lod_comp->llc_pool ?: "",
				sizeof(mls->mls_pool));
		}
	}
	mlc->mlc_stripe_count = count;
	rc = count > 0;
out:
	if (rc <= 0)
		md_layout_stripes_free(mlc);

	return rc;
}

/**
 * lod_layout_unavailable_check() - Check for stripes on offline OSTs.
 * @env: execution environment
 * @dt: LOD object to check
 * @mlc: layout change parameters
 *
 * Non-FLR layouts (plain or PFL) are scanned component by component.  For
 * FLR layouts only the mirror lod_primary_pick() would write to is checked,
 * so an offline OST in another mirror does not cause a replacement.
 *
 * Return:
 * * %0 if all checked stripes are usable, or with @mlc->mlc_trunc_size
 *   if the offline stripes cannot be replaced
 * * %1 if any checked stripe sits on an offline OST
 * * %negative errno on failure
 */
static int lod_layout_unavailable_check(const struct lu_env *env,
					struct dt_object *dt,
					struct md_layout_change *mlc)
{
	struct lod_object *lo = lod_dt_obj(dt);
	struct lu_extent extent = { .e_start = 0, .e_end = OBD_OBJECT_EOF };
	int mirror_idx = -1;
	int rc;

	ENTRY;

	rc = lod_striping_load(env, lo);
	if (rc)
		RETURN(rc);

	mutex_lock(&lo->ldo_layout_mutex);
	if (lod_is_flr(lo)) {
		mirror_idx = lod_primary_pick(env, lo, &extent);
		if (mirror_idx < 0)
			GOTO(out_unlock, rc = mirror_idx);
	}
	rc = lod_layout_has_unavailable_stripe(env, lo, mirror_idx, mlc);
	if (rc > 0)
		CDEBUG(D_LAYOUT, DFID": layout unavailable (mirror %d)\n",
		       PFID(lod_object_fid(lo)), mirror_idx);

out_unlock:
	mutex_unlock(&lo->ldo_layout_mutex);
	RETURN(rc);
}

/**
 * lod_layout_check() - Perform additional layout checks.
 * @env: execution environment
 * @dt: LOD object
 * @mlc: layout check parameters (see enum md_layout_opc)
 *
 * Return:
 * * %0 if the object does not conform (action needed)
 * * %-EALREADY if the object already conforms
 * * %negative errno on failure
 */
static int lod_layout_check(const struct lu_env *env,
			    struct dt_object *dt,
			    struct md_layout_change *mlc)
{
	if (mlc->mlc_opc == MD_LAYOUT_UNAVAILABLE) {
		struct lod_device *lod;
		int rc;

		if (!S_ISREG(dt->do_lu.lo_header->loh_attr))
			return -EALREADY;

		/* an OSP counts itself as soon as its import disconnects
		 * or is deactivated, or the OST reports itself read-only,
		 * so no OST is offline at a zero count
		 */
		lod = lu2lod_dev(dt->do_lu.lo_dev);
		if (!lod_ost_any_offline(lod))
			return -EALREADY;
		lod_qos_statfs_update(env, lod, &lod->lod_ost_descs);

		rc = lod_layout_unavailable_check(env, dt, mlc);
		if (rc < 0)
			return rc;
		/* 0: usable or not replaceable; >0: replace the layout */
		return rc ? 0 : -EALREADY;
	}

	if (S_ISDIR(dt->do_lu.lo_header->loh_attr))
		return lod_dir_layout_check(env, dt, mlc);

	if (!S_ISREG(dt->do_lu.lo_header->loh_attr))
		return -ENOTDIR;

	return lod_layout_pccro_check(env, dt, mlc);
}

static struct lod_layout_component *
lod_locate_comp_hsm(struct lod_object *lo, int *hsm_mirror_id)
{
	struct lod_layout_component *lod_comp = NULL;
	int i;

	if (!lo->ldo_is_composite)
		return NULL;

	for (i = 0; i < lo->ldo_mirror_count; i++) {
		/*
		 * FIXME: In the current design, there is only one HSM
		 * mirror component in range [0, EOF] for a FLR file. This
		 * should be fixed to support multiple HSM mirror components
		 * with different HSM backend types and partial file ranges
		 * in the future.
		 */
		if (lo->ldo_mirrors[i].lme_hsm) {
			__u16 start_idx;
			__u16 end_idx;

			if (hsm_mirror_id)
				*hsm_mirror_id = i;
			start_idx = lo->ldo_mirrors[i].lme_start;
			end_idx = lo->ldo_mirrors[i].lme_end;
			LASSERT(start_idx == end_idx);
			lod_comp = &lo->ldo_comp_entries[start_idx];
			LASSERT(lo->ldo_is_composite && lod_is_hsm(lod_comp) &&
				lod_comp->llc_extent.e_start == 0 &&
				lod_comp->llc_extent.e_end == LUSTRE_EOF);
			break;
		}
	}

	return lod_comp;
}

static int lod_declare_pccro_set(const struct lu_env *env,
				 struct dt_object *dt, struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lu_buf *buf = &info->lti_buf;
	struct lod_object *lo = lod_dt_obj(dt);
	struct lod_layout_component *lod_comp;
	struct lod_layout_component *comp_array;
	struct lod_mirror_entry *mirror_array;
	__u16 mirror_id;
	int hsm_mirror_id;
	int mirror_cnt;
	int new_cnt;
	int rc;
	int i;

	ENTRY;

	rc = lod_striping_load(env, lo);
	if (rc)
		RETURN(rc);

	if (lo->ldo_flr_state & LCM_FL_PCC_RDONLY)
		RETURN(-EALREADY);

	rc = lod_layout_data_init(info, lo->ldo_comp_cnt);
	if (rc)
		RETURN(rc);

	lod_comp = lod_locate_comp_hsm(lo, &hsm_mirror_id);
	if (lod_comp) {
		if (lod_comp->llc_foreign_flags & HS_PCCRO) {
			CDEBUG(D_LAYOUT, "bad HSM flags: %#x\n",
			       lod_comp->llc_foreign_flags);
			RETURN(-EINVAL);
		}

		lod_obj_inc_layout_gen(lo);
		lod_comp->llc_foreign_flags |= HS_PCCRO;
		lod_comp->llc_foreign_flags &= ~HS_DIRTY;
		lod_comp->llc_flags &= ~LCME_FL_STALE;
		lo->ldo_mirrors[hsm_mirror_id].lme_stale = 0;
		lo->ldo_flr_state |= LCM_FL_PCC_RDONLY;
		buf->lb_len = lod_comp_md_size(lo, false);
		rc = lod_sub_declare_xattr_set(env, lod_object_child(lo),
					       buf, XATTR_NAME_LOV, 0, th);
		RETURN(rc);
	}

	/*
	 * Create an new composite layout with only one HSM component.
	 * Field @lhm_archive_uuid is used to be the identifier within HSM
	 * backend for the archive copy. In the PCC case with a POSIX archive,
	 * This can just be the original inode FID. This is important because
	 * the inode FID may change due to layout swaps or migration to a new
	 * MDT, and we do not want that to cause problems with finding the copy
	 * in HSM/PCC.
	 */
	mirror_cnt = lo->ldo_mirror_count + 1;
	if (!lo->ldo_is_composite) {
		LASSERT(lo->ldo_mirror_count == 0);
		mirror_cnt++;
	}

	OBD_ALLOC_PTR_ARRAY(mirror_array, mirror_cnt);
	if (mirror_array == NULL)
		RETURN(-ENOMEM);

	new_cnt = lo->ldo_comp_cnt + 1;
	OBD_ALLOC_PTR_ARRAY_LARGE(comp_array, new_cnt);
	if (comp_array == NULL) {
		OBD_FREE_PTR_ARRAY(mirror_array, mirror_cnt);
		RETURN(-ENOMEM);
	}

	mirror_id = 0;
	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		lod_comp = &lo->ldo_comp_entries[i];

		/*
		 * Add mirror from a non-flr file, create new mirror ID.
		 * Otherwise, keep existing mirror's component ID, used
		 * for mirror extension.
		 */
		if (lo->ldo_mirror_count <= 1 &&
		    mirror_id_of(lod_comp->llc_id) == 0) {
			__u16 seqid = lo->ldo_is_composite ?
				lod_comp->llc_id : i + 1;

			lod_comp->llc_id = pflr_id(1, seqid);
		}

		if (lod_comp->llc_id != LCME_ID_INVAL &&
		    mirror_id_of(lod_comp->llc_id) > mirror_id)
			mirror_id = mirror_id_of(lod_comp->llc_id);

		if (!lo->ldo_is_composite) {
			lod_comp->llc_extent.e_start = 0;
			lod_comp->llc_extent.e_end = LUSTRE_EOF;
			lod_comp_set_init(lod_comp);
		}
	}

	memcpy(comp_array, lo->ldo_comp_entries,
	       sizeof(*comp_array) * lo->ldo_comp_cnt);

	lod_comp = &comp_array[new_cnt - 1];
	lod_comp->llc_magic = LOV_MAGIC_FOREIGN;
	lod_comp->llc_extent.e_start = 0;
	lod_comp->llc_extent.e_end = LUSTRE_EOF;
	lod_comp->llc_length = sizeof(struct lov_hsm_base);
	lod_comp->llc_type = LU_FOREIGN_TYPE_PCCRO;
	lod_comp->llc_foreign_flags = HS_EXISTS | HS_ARCHIVED | HS_PCCRO;
	memset(&lod_comp->llc_hsm, 0, sizeof(lod_comp->llc_hsm));

	if (lo->ldo_mirrors)
		OBD_FREE_PTR_ARRAY(lo->ldo_mirrors, lo->ldo_mirror_count);
	OBD_FREE_PTR_ARRAY_LARGE(lo->ldo_comp_entries, lo->ldo_comp_cnt);

	/*
	 * The @ldo_mirror will be refilled by lod_fill_mirrors() when
	 * call lod_striped_create() for layout change.
	 */
	lo->ldo_mirrors = mirror_array;
	lo->ldo_mirror_count = mirror_cnt;
	lo->ldo_comp_entries = comp_array;
	lo->ldo_comp_cnt = new_cnt;
	lo->ldo_is_composite = 1;

	++mirror_id;
	lod_comp->llc_id = LCME_ID_INVAL;
	lod_comp->llc_id = lod_gen_component_id(lo, mirror_id, new_cnt - 1);

	if (lo->ldo_flr_state == LCM_FL_NONE)
		lo->ldo_flr_state = LCM_FL_RDONLY;
	lo->ldo_flr_state |= LCM_FL_PCC_RDONLY;
	buf->lb_len = lod_comp_md_size(lo, false);
	rc = lod_sub_declare_xattr_set(env, lod_object_child(lo),
				       buf, XATTR_NAME_LOV, 0, th);
	if (rc)
		lod_striping_free(env, lo);

	RETURN(rc);
}

/*
 * TODO: When clear LCM_FL_PCC_RDONLY flag from the layouts, it means the file
 * is going to be modified. Currently it needs two RPCs: first one is to clear
 * LCM_FL_PCC_RDONLY flag; the second one is to pick primary mirror and mark
 * the file as LCM_FL_WRITE_PENDING.
 * These two RPCs can be combined in one RPC call.
 */
static int lod_declare_pccro_clear(const struct lu_env *env,
				   struct dt_object *dt, struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_object *lo = lod_dt_obj(dt);
	struct lod_layout_component *lod_comp;
	int rc;

	ENTRY;

	rc = lod_striping_load(env, lo);
	if (rc)
		RETURN(rc);

	if (!(lo->ldo_flr_state & LCM_FL_PCC_RDONLY))
		RETURN(-EALREADY);

	rc = lod_layout_data_init(info, lo->ldo_comp_cnt);
	if (rc)
		RETURN(rc);

	lod_comp = lod_locate_comp_hsm(lo, NULL);
	if (lod_comp == NULL) {
		CDEBUG(D_LAYOUT, "Not found any HSM component\n");
		GOTO(out, rc = -EINVAL);
	}

	lod_comp->llc_foreign_flags &= ~HS_PCCRO;
	lo->ldo_flr_state &= ~LCM_FL_PCC_RDONLY;
	lod_obj_inc_layout_gen(lo);
	info->lti_buf.lb_len = lod_comp_md_size(lo, false);
	rc = lod_sub_declare_xattr_set(env, lod_object_child(lo),
				       &info->lti_buf, XATTR_NAME_LOV, 0, th);
out:
	if (rc)
		lod_striping_free(env, lo);

	RETURN(rc);
}

static int lod_declare_update_pccro(const struct lu_env *env,
				    struct dt_object *dt,
				    struct md_layout_change *mlc,
				    struct thandle *th)
{
	struct layout_intent *intent = mlc->mlc_intent;
	int rc;

	switch (intent->lai_opc) {
	case LAYOUT_INTENT_PCCRO_SET:
		rc = lod_declare_pccro_set(env, dt, th);
		break;
	case LAYOUT_INTENT_PCCRO_CLEAR:
		rc = lod_declare_pccro_clear(env, dt, th);
		break;
	default:
		rc = -EOPNOTSUPP;
		break;
	}

	return rc;
}

static int lod_declare_update_rdonly(const struct lu_env *env,
		struct lod_object *lo, struct md_layout_change *mlc,
		struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lu_attr *layout_attr = &info->lti_layout_attr;
	struct lod_layout_component *lod_comp;
	struct lu_extent extent = { 0 };
	int swapped;
	int rc;
	ENTRY;

	LASSERT(lo->ldo_flr_state == LCM_FL_RDONLY);
	LASSERT(mlc->mlc_opc == MD_LAYOUT_WRITE ||
		mlc->mlc_opc == MD_LAYOUT_RESYNC);
	LASSERT(lo->ldo_mirror_count > 0);

	if (mlc->mlc_opc == MD_LAYOUT_WRITE) {
		struct layout_intent *layout = mlc->mlc_intent;
		int write = layout->lai_opc == LAYOUT_INTENT_WRITE;
		int picked;

		extent = layout->lai_extent;
		CDEBUG(D_LAYOUT, DFID": trying to write :"DEXT"\n",
		       PFID(lod_object_fid(lo)), PEXT(&extent));

		picked = lod_primary_pick(env, lo, &extent);
		if (picked < 0)
			RETURN(picked);

		CDEBUG(D_LAYOUT, DFID": picked mirror id %u as primary\n",
		       PFID(lod_object_fid(lo)),
		       lo->ldo_mirrors[picked].lme_id);

		/* Update extents of primary before staling */
		rc = lod_declare_update_extents(env, lo, &extent, th, picked,
						write);
		if (rc < 0)
			GOTO(out, rc);

		if (layout->lai_opc == LAYOUT_INTENT_TRUNC) {
			/**
			 * trunc transfers [0, size) in the intent extent, we'd
			 * stale components overlapping [size, eof).
			 */
			extent.e_start = extent.e_end;
			extent.e_end = OBD_OBJECT_EOF;
		}

		/* use an in-sync parity copy of an unavailable data object;
		 * without one the write waits for the OST as before
		 */
		swapped = lod_ec_swap_unavail_data(env, lo, picked, &extent);
		/* the swapped-in objects still name their parity stripes */
		if (swapped > 0)
			mlc->mlc_pfid_replace = true;

		/* stale overlapping components from other mirrors */
		rc = lod_stale_components(env, lo, picked, &extent,
					  mlc->mlc_stale_parity, th);
		if (rc < 0)
			GOTO(out, rc);

		/* restore truncate intent extent */
		if (layout->lai_opc == LAYOUT_INTENT_TRUNC)
			extent.e_end = extent.e_start;

		/* instantiate components for the picked mirror, start from 0 */
		extent.e_start = 0;

		lod_foreach_mirror_comp(lod_comp, lo, picked) {
			if (!lu_extent_is_overlapped(&extent,
						     &lod_comp->llc_extent))
				break;

			if (!lod_is_instantiation_needed(lod_comp))
				continue;

			info->lti_comp_idx[info->lti_count++] =
						lod_comp_index(lo, lod_comp);
		}

		lo->ldo_flr_state = LCM_FL_WRITE_PENDING;
	} else { /* MD_LAYOUT_RESYNC */
		int i;

		/**
		 * could contain multiple non-stale mirrors, so we need to
		 * prep uninited all components assuming any non-stale mirror
		 * could be picked as the primary mirror.
		 */
		if (mlc->mlc_mirror_id == 0) {
			/* normal resync */
			for (i = 0; i < lo->ldo_mirror_count; i++) {
				if (lo->ldo_mirrors[i].lme_stale)
					continue;

				lod_foreach_mirror_comp(lod_comp, lo, i) {
					if (!lod_comp_inited(lod_comp))
						break;

					if (extent.e_end <
						lod_comp->llc_extent.e_end)
						extent.e_end =
						     lod_comp->llc_extent.e_end;
				}
			}
			rc = lod_prepare_resync(env, lo, &extent,
						mlc->mlc_resync_end);
			if (rc)
				GOTO(out, rc);
		} else {
			/* mirror write, try to init its all components */
			rc = lod_prepare_resync_mirror(env, lo,
						       mlc->mlc_mirror_id);
			if (rc)
				GOTO(out, rc);
		}

		/* change the file state to SYNC_PENDING */
		lo->ldo_flr_state = LCM_FL_SYNC_PENDING;
	}

	/* Reset the layout version once it's becoming too large.
	 * This way it can make sure that the layout version is
	 * monotonously increased in this writing era. */
	lod_obj_inc_layout_gen(lo);

	rc = lod_declare_instantiate_components(env, lo, th, 0);
	if (rc)
		GOTO(out, rc);

	layout_attr->la_valid = LA_LAYOUT_VERSION;
	layout_attr->la_layout_version = 0;
	if (mlc->mlc_opc == MD_LAYOUT_RESYNC)
		layout_attr->la_layout_version = LU_LAYOUT_RESYNC;
	rc = lod_declare_attr_set(env, &lo->ldo_obj, layout_attr, th);
	if (rc)
		GOTO(out, rc);

out:
	if (rc)
		lod_striping_free(env, lo);
	RETURN(rc);
}

static int lod_declare_update_write_pending(const struct lu_env *env,
		struct lod_object *lo, struct md_layout_change *mlc,
		struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct lu_attr *layout_attr = &info->lti_layout_attr;
	struct lod_layout_component *lod_comp;
	struct lu_extent extent = { 0 };
	int primary = -1;
	int i;
	int rc;
	ENTRY;

	LASSERT(lo->ldo_flr_state == LCM_FL_WRITE_PENDING);
	LASSERT(mlc->mlc_opc == MD_LAYOUT_WRITE ||
		mlc->mlc_opc == MD_LAYOUT_RESYNC);

	/* look for the first preferred mirror */
	for (i = 0; i < lo->ldo_mirror_count; i++) {
		if (lo->ldo_mirrors[i].lme_stale)
			continue;
		if (lo->ldo_mirrors[i].lme_prefer == 0)
			continue;
		if (lo->ldo_mirrors[i].lme_hsm)
			continue;
		if (lod_mirror_is_parity(lo, i)) {
			CERROR("%s: "DFID" found non-stale parity mirror %d\n",
			       lod2obd(lod)->obd_name,
			       PFID(lod_object_fid(lo)),
			       lo->ldo_mirrors[i].lme_id);
			GOTO(out, rc = -EUCLEAN);
		}

		primary = i;
		break;
	}
	if (primary < 0) {
		/* no primary, use any in-sync */
		for (i = 0; i < lo->ldo_mirror_count; i++) {
			if (lo->ldo_mirrors[i].lme_stale)
				continue;
			if (lo->ldo_mirrors[i].lme_hsm)
				continue;
			if (lod_mirror_is_parity(lo, i)) {
				CERROR("%s: "DFID" found non-stale parity mirror %d\n",
				       lod2obd(lod)->obd_name,
				       PFID(lod_object_fid(lo)),
				       lo->ldo_mirrors[i].lme_id);
				GOTO(out, rc = -EUCLEAN);
			}
			primary = i;
			break;
		}
		if (primary < 0) {
			CERROR(DFID ": doesn't have a primary mirror\n",
			       PFID(lod_object_fid(lo)));
			GOTO(out, rc = -ENODATA);
		}
	}

	CDEBUG(D_LAYOUT, DFID": found primary %u\n",
	       PFID(lod_object_fid(lo)), lo->ldo_mirrors[primary].lme_id);

	LASSERT(!lo->ldo_mirrors[primary].lme_stale);

	/* for LAYOUT_WRITE opc, it has to do the following operations:
	 * 1. stale overlapping componets from stale mirrors;
	 * 2. instantiate components of the primary mirror;
	 * 3. transfter layout version to all objects of the primary;
	 *
	 * for LAYOUT_RESYNC opc, it will do:
	 * 1. instantiate components of all stale mirrors;
	 * 2. transfer layout version to all objects to close write era. */

	if (mlc->mlc_opc == MD_LAYOUT_WRITE) {
		struct layout_intent *layout = mlc->mlc_intent;
		int write = layout->lai_opc == LAYOUT_INTENT_WRITE;

		LASSERT(layout != NULL);

		extent = layout->lai_extent;

		CDEBUG(D_LAYOUT, DFID": intent to write: "DEXT"\n",
		       PFID(lod_object_fid(lo)), PEXT(&extent));

		/* 1. Update extents of primary before staling */
		rc = lod_declare_update_extents(env, lo, &extent, th, primary,
						write);
		if (rc < 0)
			GOTO(out, rc);

		if (layout->lai_opc == LAYOUT_INTENT_TRUNC) {
			/**
			 * trunc transfers [0, size) in the intent extent, we'd
			 * stale components overlapping [size, eof).
			 */
			extent.e_start = extent.e_end;
			extent.e_end = OBD_OBJECT_EOF;
		}

		/* 2. stale overlapping components */
		rc = lod_stale_components(env, lo, primary, &extent,
					  mlc->mlc_stale_parity, th);
		if (rc < 0)
			GOTO(out, rc);

		/* 3. find the components which need instantiating.
		 * instantiate [0, mlc->mlc_intent->e_end) */

		/* restore truncate intent extent */
		if (layout->lai_opc == LAYOUT_INTENT_TRUNC)
			extent.e_end = extent.e_start;
		extent.e_start = 0;

		lod_foreach_mirror_comp(lod_comp, lo, primary) {
			if (!lu_extent_is_overlapped(&extent,
						     &lod_comp->llc_extent))
				break;

			if (!lod_is_instantiation_needed(lod_comp))
				continue;

			CDEBUG(D_LAYOUT, "write instantiate %d / %d\n",
			       primary, lod_comp_index(lo, lod_comp));
			info->lti_comp_idx[info->lti_count++] =
						lod_comp_index(lo, lod_comp);
		}
	} else { /* MD_LAYOUT_RESYNC */
		if (mlc->mlc_mirror_id == 0) {
			/* normal resync */
			lod_foreach_mirror_comp(lod_comp, lo, primary) {
				if (!lod_comp_inited(lod_comp))
					break;

				extent.e_end = lod_comp->llc_extent.e_end;
			}

			rc = lod_prepare_resync(env, lo, &extent,
						mlc->mlc_resync_end);
			if (rc)
				GOTO(out, rc);
		} else {
			/* mirror write, try to init its all components */
			rc = lod_prepare_resync_mirror(env, lo,
						       mlc->mlc_mirror_id);
			if (rc)
				GOTO(out, rc);
		}

		/* change the file state to SYNC_PENDING */
		lo->ldo_flr_state = LCM_FL_SYNC_PENDING;
	}

	rc = lod_declare_instantiate_components(env, lo, th, 0);
	if (rc)
		GOTO(out, rc);

	lod_obj_inc_layout_gen(lo);

	/* 3. transfer layout version to OST objects.
	 * transfer new layout version to OST objects so that stale writes
	 * can be denied. It also ends an era of writing by setting
	 * LU_LAYOUT_RESYNC. Normal client can never use this bit to
	 * send write RPC; only resync RPCs could do it. */
	layout_attr->la_valid = LA_LAYOUT_VERSION;
	layout_attr->la_layout_version = 0;
	if (mlc->mlc_opc == MD_LAYOUT_RESYNC)
		layout_attr->la_layout_version = LU_LAYOUT_RESYNC;
	rc = lod_declare_attr_set(env, &lo->ldo_obj, layout_attr, th);
	if (rc)
		GOTO(out, rc);
out:
	if (rc)
		lod_striping_free(env, lo);
	RETURN(rc);
}

static int lod_declare_update_sync_pending(const struct lu_env *env,
		struct lod_object *lo, struct md_layout_change *mlc,
		struct thandle *th)
{
	struct lod_thread_info  *info = lod_env_info(env);
	struct lu_attr *layout_attr = &info->lti_layout_attr;
	unsigned sync_components = 0;
	unsigned resync_components = 0;
	int i;
	int rc;
	ENTRY;

	LASSERT(lo->ldo_flr_state == LCM_FL_SYNC_PENDING);
	LASSERT(mlc->mlc_opc == MD_LAYOUT_RESYNC_DONE ||
		mlc->mlc_opc == MD_LAYOUT_WRITE);

	CDEBUG(D_LAYOUT, DFID ": received op %d in sync pending\n",
	       PFID(lod_object_fid(lo)), mlc->mlc_opc);

	if (mlc->mlc_opc == MD_LAYOUT_WRITE) {
		CDEBUG(D_LAYOUT, DFID": cocurrent write to sync pending\n",
		       PFID(lod_object_fid(lo)));

		lo->ldo_flr_state = LCM_FL_WRITE_PENDING;
		return lod_declare_update_write_pending(env, lo, mlc, th);
	}

	/* MD_LAYOUT_RESYNC_DONE */

	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		struct lod_layout_component *lod_comp;
		int j;

		lod_comp = &lo->ldo_comp_entries[i];

		/* only a copytool brings an HSM or PCC mirror back in sync,
		 * but an older "lfs mirror resync" may list it
		 */
		if (lod_is_hsm(lod_comp)) {
			for (j = 0; j < mlc->mlc_resync_count; j++)
				if (lod_comp->llc_id == mlc->mlc_resync_ids[j])
					mlc->mlc_resync_ids[j] = LCME_ID_INVAL;
			continue;
		} else if (!(lod_comp->llc_flags & LCME_FL_STALE)) {
			sync_components++;
			continue;
		}

		for (j = 0; j < mlc->mlc_resync_count; j++) {
			if (lod_comp->llc_id != mlc->mlc_resync_ids[j])
				continue;

			mlc->mlc_resync_ids[j] = LCME_ID_INVAL;
			lod_comp->llc_flags &= ~LCME_FL_STALE;
			resync_components++;
			break;
		}
	}

	/* Set resync timestamps on EC-linked components */
	for (i = 0; i < lo->ldo_comp_cnt; i++) {
		struct lod_layout_component *lod_comp;

		lod_comp = &lo->ldo_comp_entries[i];

		if (lod_comp->llc_mirror_link_id == 0)
			continue;

		if (lod_comp->llc_flags & LCME_FL_PARITY) {
			struct lod_layout_component *data_comp;
			int j;

			/* Find linked data component */
			for (j = 0; j < lo->ldo_comp_cnt; j++) {
				data_comp = &lo->ldo_comp_entries[j];
				if (data_comp->llc_flags & LCME_FL_PARITY)
					continue;
				if (mirror_id_of(data_comp->llc_id) !=
				    lod_comp->llc_mirror_link_id)
					continue;
				if (!lu_extent_is_equal(
					&data_comp->llc_extent,
					&lod_comp->llc_extent))
					continue;
				break;
			}
			/*
			 * NOSYNC data comp: inherit its timestamp
			 * (reflects when the data was written).
			 * Otherwise use current wall clock time.
			 */
			if (j < lo->ldo_comp_cnt &&
			    (data_comp->llc_flags & LCME_FL_NOSYNC) &&
			    data_comp->llc_timestamp != 0)
				lod_comp->llc_timestamp =
					data_comp->llc_timestamp;
			else
				lod_comp->llc_timestamp =
					ktime_get_real_seconds();
		} else {
			/*
			 * Data component linked to parity:
			 * preserve existing NOSYNC timestamp,
			 * otherwise set current time.
			 */
			if (lod_comp->llc_flags & LCME_FL_NOSYNC)
				continue;
			lod_comp->llc_timestamp = ktime_get_real_seconds();
		}
	}

	/* valid check */
	for (i = 0; i < mlc->mlc_resync_count; i++) {
		if (mlc->mlc_resync_ids[i] == LCME_ID_INVAL)
			continue;

		CDEBUG(D_LAYOUT, DFID": lcme id %u (%d / %zd) not exist "
		       "or already synced\n", PFID(lod_object_fid(lo)),
		       mlc->mlc_resync_ids[i], i, mlc->mlc_resync_count);
		GOTO(out, rc = -EINVAL);
	}

	if (!sync_components || (mlc->mlc_resync_count && !resync_components)) {
		CDEBUG(D_LAYOUT, DFID": no mirror in sync\n",
		       PFID(lod_object_fid(lo)));

		/* tend to return an error code here to prevent
		 * the MDT from setting SoM attribute */
		GOTO(out, rc = -EINVAL);
	}

	CDEBUG(D_LAYOUT, DFID": synced %u resynced %u/%zu components\n",
	       PFID(lod_object_fid(lo)),
	       sync_components, resync_components, mlc->mlc_resync_count);

	lo->ldo_flr_state = LCM_FL_RDONLY;
	lod_obj_inc_layout_gen(lo);

	/* re-push IDs to repair objects that missed setattr (LU-20287) */
	layout_attr->la_valid = LA_LAYOUT_VERSION | LA_UID | LA_GID | LA_PROJID;
	layout_attr->la_layout_version = 0;
	rc = lod_declare_attr_set(env, &lo->ldo_obj, layout_attr, th);
	if (rc)
		GOTO(out, rc);

	info->lti_buf.lb_len = lod_comp_md_size(lo, false);
	rc = lod_sub_declare_xattr_set(env, lod_object_child(lo),
				       &info->lti_buf, XATTR_NAME_LOV, 0, th);
	EXIT;

out:
	if (rc)
		lod_striping_free(env, lo);
	RETURN(rc);
}

typedef int (*mlc_handler)(const struct lu_env *env, struct dt_object *dt,
			   const struct md_layout_change *mlc,
			   struct thandle *th);

/**
 * lod_dir_declare_layout_attach() - Attach stripes after target's for migrating
 * directory. NB, we only need to declare this, the actual work is done inside
 * lod_xattr_set_lmv().
 * @env: execution environment
 * @dt: target object
 * @mlc: layout change data
 * @th: transaction handle
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_dir_declare_layout_attach(const struct lu_env *env,
					 struct dt_object *dt,
					 const struct md_layout_change *mlc,
					 struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_device *lod = lu2lod_dev(dt->do_lu.lo_dev);
	struct lod_tgt_descs *ltd = &lod->lod_mdt_descs;
	struct lod_object *lo = lod_dt_obj(dt);
	struct dt_object *next = dt_object_child(dt);
	struct dt_object_format *dof = &info->lti_format;
	struct lmv_mds_md_v1 *lmv = mlc->mlc_buf.lb_buf;
	struct dt_object **stripes;
	__u32 stripe_count = le32_to_cpu(lmv->lmv_stripe_count);
	struct lu_fid *fid = &info->lti_fid;
	struct lod_tgt_desc *tgt;
	struct dt_object *dto;
	struct dt_device *tgt_dt;
	int type = LU_SEQ_RANGE_ANY;
	struct dt_insert_rec *rec = &info->lti_dt_rec;
	char *stripe_name = info->lti_key;
	struct lu_name *sname;
	struct linkea_data ldata = { NULL };
	struct lu_buf linkea_buf;
	__u32 idx;
	int i;
	int rc;

	ENTRY;

	if (!lmv_is_sane(lmv))
		RETURN(-EINVAL);

	/* lod_prep_lmv_md() needs a striped migration target */
	if (unlikely(lod_is_migrating(lo) &&
		     (!lo->ldo_dir_striped || lo->ldo_dir_stripe_count <= 0)))
		RETURN(-EINVAL);

	if (lo->ldo_dir_stripe_count + stripe_count > LMV_MAX_STRIPE_COUNT)
		RETURN(-E2BIG);

	if (!dt_try_as_dir(env, dt, false))
		RETURN(-ENOTDIR);

	dof->dof_type = DFT_DIR;

	OBD_ALLOC_PTR_ARRAY(stripes, (lo->ldo_dir_stripe_count + stripe_count));
	if (!stripes)
		RETURN(-ENOMEM);

	for (i = 0; i < lo->ldo_dir_stripe_count; i++)
		stripes[i] = lo->ldo_stripe[i];

	rec->rec_type = S_IFDIR;

	for (i = 0; i < stripe_count; i++) {
		fid_le_to_cpu(fid,
			&lmv->lmv_stripe_fids[i]);
		if (!fid_is_sane(fid))
			continue;

		rc = lod_fld_lookup(env, lod, fid, &idx, &type);
		if (rc)
			GOTO(out, rc);

		if (idx == lod2lu_dev(lod)->ld_site->ld_seq_site->ss_node_id) {
			tgt_dt = lod->lod_child;
		} else {
			tgt = LTD_TGT(ltd, idx);
			if (tgt == NULL)
				GOTO(out, rc = -ESTALE);
			tgt_dt = tgt->ltd_tgt;
		}

		dto = dt_locate_at(env, tgt_dt, fid,
				  lo->ldo_obj.do_lu.lo_dev->ld_site->ls_top_dev,
				  NULL);
		if (IS_ERR(dto))
			GOTO(out, rc = PTR_ERR(dto));

		stripes[i + lo->ldo_dir_stripe_count] = dto;

		if (!dt_try_as_dir(env, dto, true))
			GOTO(out, rc = -ENOTDIR);

		rc = lod_sub_declare_ref_add(env, dto, th);
		if (rc)
			GOTO(out, rc);

		rec->rec_fid = lu_object_fid(&dto->do_lu);
		rc = lod_sub_declare_insert(env, dto,
					    (const struct dt_rec *)rec,
					    (const struct dt_key *)dot, th);
		if (rc)
			GOTO(out, rc);

		rc = lod_sub_declare_insert(env, dto,
					    (const struct dt_rec *)rec,
					    (const struct dt_key *)dotdot, th);
		if (rc)
			GOTO(out, rc);

		rc = lod_sub_declare_xattr_set(env, dto, &mlc->mlc_buf,
						XATTR_NAME_LMV, 0, th);
		if (rc)
			GOTO(out, rc);

		snprintf(stripe_name, sizeof(info->lti_key), DFID":%u",
			 PFID(lu_object_fid(&dto->do_lu)),
			 i + lo->ldo_dir_stripe_count);

		sname = lod_name_get(env, stripe_name, strlen(stripe_name));
		rc = linkea_links_new(&ldata, &info->lti_linkea_buf,
				      sname, lu_object_fid(&dt->do_lu));
		if (rc)
			GOTO(out, rc);

		linkea_buf.lb_buf = ldata.ld_buf->lb_buf;
		linkea_buf.lb_len = ldata.ld_leh->leh_len;
		rc = lod_sub_declare_xattr_set(env, dto, &linkea_buf,
					       XATTR_NAME_LINK, 0, th);
		if (rc)
			GOTO(out, rc);

		rc = lod_sub_declare_insert(env, next,
					    (const struct dt_rec *)rec,
					    (const struct dt_key *)stripe_name,
					    th);
		if (rc)
			GOTO(out, rc);

		rc = lod_sub_declare_ref_add(env, next, th);
		if (rc)
			GOTO(out, rc);
	}

	if (lo->ldo_stripe)
		OBD_FREE_PTR_ARRAY(lo->ldo_stripe,
				   lo->ldo_dir_stripes_allocated);
	lo->ldo_stripe = stripes;
	lo->ldo_is_foreign = 0;
	lo->ldo_dir_migrate_offset = lo->ldo_dir_stripe_count;
	lo->ldo_dir_migrate_hash = le32_to_cpu(lmv->lmv_hash_type);
	lo->ldo_dir_stripe_count += stripe_count;
	lo->ldo_dir_layout_version++;
	lo->ldo_dir_stripes_allocated = lo->ldo_dir_stripe_count;

	/* plain directory split creates target as a plain directory, while
	 * after source attached as the first stripe, it becomes a striped
	 * directory, set correct do_index_ops, otherwise it can't be unlinked.
	 */
	dt->do_index_ops = &lod_striped_index_ops;

	RETURN(0);
out:
	/* stripes with a bad FID were skipped and left NULL */
	for (i = lo->ldo_dir_stripe_count;
	     i < lo->ldo_dir_stripe_count + stripe_count; i++)
		if (stripes[i])
			dt_object_put(env, stripes[i]);

	OBD_FREE_PTR_ARRAY(stripes, stripe_count + lo->ldo_dir_stripe_count);
	return rc;
}

static int lod_dir_declare_layout_detach(const struct lu_env *env,
					 struct dt_object *dt,
					 const struct md_layout_change *unused,
					 struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_object *lo = lod_dt_obj(dt);
	struct dt_object *next = dt_object_child(dt);
	char *stripe_name = info->lti_key;
	struct dt_object *dto;
	int i;
	int rc = 0;
	ENTRY;

	if (!dt_try_as_dir(env, dt, true))
		return -ENOTDIR;

	if (!lo->ldo_dir_stripe_count)
		RETURN(lod_sub_declare_delete(env, next,
					(const struct dt_key *)dotdot, th));

	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		dto = lo->ldo_stripe[i];
		if (!dto)
			continue;

		if (!dt_try_as_dir(env, dto, true))
			RETURN(-ENOTDIR);

		rc = lod_sub_declare_delete(env, dto,
					(const struct dt_key *)dotdot, th);
		if (rc)
			RETURN(rc);

		snprintf(stripe_name, sizeof(info->lti_key), DFID":%d",
			 PFID(lu_object_fid(&dto->do_lu)), i);

		rc = lod_sub_declare_delete(env, next,
					(const struct dt_key *)stripe_name, th);
		if (rc)
			RETURN(rc);

		rc = lod_sub_declare_ref_del(env, next, th);
		if (rc)
			RETURN(rc);
	}

	RETURN(0);
}

static int dt_dir_is_empty(const struct lu_env *env,
			   struct dt_object *obj)
{
	struct dt_it *it;
	const struct dt_it_ops *iops;
	int rc;

	ENTRY;

	if (!dt_try_as_dir(env, obj, true))
		RETURN(-ENOTDIR);

	iops = &obj->do_index_ops->dio_it;
	it = iops->init(env, obj, LUDA_64BITHASH);
	if (IS_ERR(it))
		RETURN(PTR_ERR(it));

	rc = iops->get(env, it, (const struct dt_key *)"");
	if (rc > 0) {
		int i;

		for (rc = 0, i = 0; rc == 0 && i < 3; ++i)
			rc = iops->next(env, it);
		if (!rc)
			rc = -ENOTEMPTY;
		else if (rc == 1)
			rc = 0;
	} else if (!rc) {
		/* Huh? Index contains no zero key? */
		rc = -EIO;
	}

	iops->put(env, it);
	iops->fini(env, it);

	RETURN(rc);
}

static int lod_dir_declare_layout_shrink(const struct lu_env *env,
					 struct dt_object *dt,
					 const struct md_layout_change *mlc,
					 struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_object *lo = lod_dt_obj(dt);
	struct dt_object *next = dt_object_child(dt);
	struct lmv_user_md *lmu = mlc->mlc_buf.lb_buf;
	char *stripe_name = info->lti_key;
	struct lu_buf *lmv_buf = &info->lti_buf;
	__u32 final_stripe_count;
	struct dt_object *dto;
	int i;
	int rc;

	LASSERT(lmu);

	if (!dt_try_as_dir(env, dt, true))
		return -ENOTDIR;

	/* shouldn't be called on plain directory */
	LASSERT(lo->ldo_dir_stripe_count);

	lmv_buf->lb_buf = &info->lti_lmv.lmv_md_v1;
	lmv_buf->lb_len = sizeof(info->lti_lmv.lmv_md_v1);

	final_stripe_count = le32_to_cpu(lmu->lum_stripe_count);
	/* checked by the MDT against the on-disk LMV */
	if (unlikely(!final_stripe_count ||
		     final_stripe_count >= lo->ldo_dir_stripe_count))
		return -EINVAL;

	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		dto = lo->ldo_stripe[i];
		if (!dto)
			continue;

		if (i < final_stripe_count) {
			rc = lod_sub_declare_xattr_set(env, dto, lmv_buf,
						       XATTR_NAME_LMV,
						       LU_XATTR_REPLACE, th);
			if (rc)
				return rc;

			continue;
		}

		rc = dt_dir_is_empty(env, dto);
		if (rc < 0)
			return rc;

		rc = lod_sub_declare_ref_del(env, dto, th);
		if (rc)
			return rc;

		rc = lod_sub_declare_destroy(env, dto, th);
		if (rc)
			return rc;

		snprintf(stripe_name, sizeof(info->lti_key), DFID":%d",
			 PFID(lu_object_fid(&dto->do_lu)), i);

		rc = lod_sub_declare_delete(env, next,
					(const struct dt_key *)stripe_name, th);
		if (rc)
			return rc;

		rc = lod_sub_declare_ref_del(env, next, th);
		if (rc)
			return rc;
	}

	rc = lod_sub_declare_xattr_set(env, next, lmv_buf, XATTR_NAME_LMV,
				       LU_XATTR_REPLACE, th);
	return rc;
}

/**
 * lod_dir_declare_layout_split() - Allocate stripes for split directory.
 * @env: execution environment
 * @dt: target object
 * @mlc: layout change data
 * @th: transaction handle
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_dir_declare_layout_split(const struct lu_env *env,
					struct dt_object *dt,
					const struct md_layout_change *mlc,
					struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_device *lod = lu2lod_dev(dt->do_lu.lo_dev);
	struct lod_object *lo = lod_dt_obj(dt);
	struct dt_object_format *dof = &info->lti_format;
	struct lmv_user_md_v1 *lum = mlc->mlc_spec->u.sp_ea.eadata;
	struct dt_object **stripes;
	int mdt_count = lod->lod_remote_mdt_count + 1;
	__u32 saved_hash = lo->ldo_dir_hash_type;
	int stripe_count;
	int saved_count;
	int i;
	int rc;

	ENTRY;

	/* the MDT restripes only with such a lum */
	if (unlikely(le32_to_cpu(lum->lum_magic) != LMV_USER_MAGIC ||
		     le32_to_cpu(lum->lum_stripe_offset) !=
		     LMV_OFFSET_DEFAULT)) {
		rc = -EINVAL;
		CERROR("%s: "DFID" bad lum magic %#x offset %d for split: rc = %d\n",
		       dt->do_lu.lo_dev->ld_obd->obd_name,
		       PFID(lu_object_fid(&dt->do_lu)),
		       le32_to_cpu(lum->lum_magic),
		       (int)le32_to_cpu(lum->lum_stripe_offset), rc);
		RETURN(rc);
	}

	saved_count = lo->ldo_dir_stripe_count;
	stripe_count = (__s32)le32_to_cpu(lum->lum_stripe_count);
	/* -N stripes per MDT, as lod_ah_init() does for mkdir */
	if (stripe_count >= LMV_OVERSTRIPE_COUNT_MAX &&
	    stripe_count <= LMV_OVERSTRIPE_COUNT_MIN) {
		stripe_count = mdt_count * -stripe_count;
		if (lod->lod_max_mdt_stripecount)
			stripe_count = min_t(int, stripe_count,
					     lod->lod_max_mdt_stripecount);
	}
	if (stripe_count <= saved_count)
		RETURN(-EINVAL);

	/* if the split target is overstriped, we need to put that flag in the
	 * current layout so it can allocate the larger number of stripes
	 *
	 * Note we need to pick up any hash *flags* which affect allocation
	 * *before* allocation, so they're used in allocating the directory,
	 * rather than after when we finalize directory setup (at the end of
	 * this function).
	 */
	if (mdt_count > 1 &&
	    (le32_to_cpu(lum->lum_hash_type) & LMV_HASH_FLAG_OVERSTRIPED)) {
		/* silently clamp stripe count if it exceeds limit */
		stripe_count = min_t(int, stripe_count,
				     mdt_count * lod->lod_max_stripes_per_mdt);
		stripe_count = min_t(int, stripe_count, LMV_MAX_STRIPE_COUNT);
		if (stripe_count > mdt_count)
			lo->ldo_dir_hash_type |= LMV_HASH_FLAG_OVERSTRIPED;
	} else if (stripe_count > mdt_count) {
		RETURN(-E2BIG);
	}

	if (stripe_count <= saved_count)
		GOTO(out_hash, rc = -EINVAL);

	dof->dof_type = DFT_DIR;

	OBD_ALLOC(stripes, sizeof(*stripes) * stripe_count);
	if (!stripes)
		GOTO(out_hash, rc = -ENOMEM);

	for (i = 0; i < saved_count; i++)
		stripes[i] = lo->ldo_stripe[i];

	lod_qos_statfs_update(env, lod, &lod->lod_mdt_descs);

	rc = lod_mdt_alloc_qos(env, lo, stripes, saved_count, stripe_count);
	if (rc == -EAGAIN)
		rc = lod_mdt_alloc_rr(env, lo, stripes, saved_count,
				      stripe_count);
	if (rc < 0) {
		OBD_FREE(stripes, sizeof(*stripes) * stripe_count);
		GOTO(out_hash, rc);
	}

	LASSERT(rc > saved_count);
	OBD_FREE(lo->ldo_stripe,
		 sizeof(*stripes) * lo->ldo_dir_stripes_allocated);
	lo->ldo_stripe = stripes;
	lo->ldo_is_foreign = 0;
	lo->ldo_dir_striped = 1;
	lo->ldo_dir_stripe_count = rc;
	lo->ldo_dir_stripes_allocated = stripe_count;
	lo->ldo_dir_split_hash = saved_hash;
	lo->ldo_dir_hash_type = le32_to_cpu(lum->lum_hash_type);
	if (!lmv_is_known_hash_type(lo->ldo_dir_hash_type))
		lo->ldo_dir_hash_type =
			lod->lod_mdt_descs.ltd_lmv_desc.ld_pattern;
	if (lod_dir_stripes_share_mdt(stripes, rc))
		lo->ldo_dir_hash_type |= LMV_HASH_FLAG_OVERSTRIPED;
	else
		lo->ldo_dir_hash_type &= ~LMV_HASH_FLAG_OVERSTRIPED;
	lo->ldo_dir_hash_type |= LMV_HASH_FLAG_SPLIT | LMV_HASH_FLAG_MIGRATION;
	lo->ldo_dir_split_offset = saved_count;
	lo->ldo_dir_layout_version++;
	lo->ldo_dir_stripe_loaded = 1;

	rc = lod_dir_declare_create_stripes(env, dt, mlc->mlc_attr, dof, th);
	if (rc)
		lod_striping_free(env, lo);

	RETURN(rc);

out_hash:
	lo->ldo_dir_hash_type = saved_hash;
	RETURN(rc);
}

/**
 * lod_dir_layout_detach() - detach all stripes from dir master object
 * @env: execution environment
 * @dt: target object
 * @mlc: layout change data
 * @th: transaction handle
 *
 * Detach all stripes from dir master object, NB, stripes are not destroyed, but
 * deleted from it's parent namespace, this function is called in two places:
 * 1. mdd_migrate_mdt() detach stripes from source, and attach them to
 *    target.
 * 2. mdd_dir_layout_update() detach stripe before turning 1-stripe directory to
 *    a plain directory.
 *
 * Return:
 * * %0 on success
 * * %negative if failed
 */
static int lod_dir_layout_detach(const struct lu_env *env,
				 struct dt_object *dt,
				 const struct md_layout_change *mlc,
				 struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_object *lo = lod_dt_obj(dt);
	struct dt_object *next = dt_object_child(dt);
	char *stripe_name = info->lti_key;
	struct dt_object *dto;
	int i;
	int rc = 0;

	ENTRY;

	/* not in the declare phase, which may fail after it (LU-21256) */
	lo->ldo_dir_layout_version++;
	CDEBUG(D_LAYOUT, "%s: layout version change for "DFID" %d\n",
	       dt->do_lu.lo_dev->ld_obd->obd_name,
	       PFID(lu_object_fid(&dt->do_lu)), lo->ldo_dir_layout_version);

	if (!lo->ldo_dir_stripe_count) {
		/* plain directory delete .. */
		rc = lod_sub_delete(env, next,
				    (const struct dt_key *)dotdot, th);
		RETURN(rc);
	}

	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		dto = lo->ldo_stripe[i];
		if (!dto)
			continue;

		rc = lod_sub_delete(env, dto,
				    (const struct dt_key *)dotdot, th);
		if (rc)
			break;

		snprintf(stripe_name, sizeof(info->lti_key), DFID":%d",
			 PFID(lu_object_fid(&dto->do_lu)), i);

		rc = lod_sub_delete(env, next,
				    (const struct dt_key *)stripe_name, th);
		if (rc)
			break;

		rc = lod_sub_ref_del(env, next, th);
		if (rc)
			break;
	}

	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		dto = lo->ldo_stripe[i];
		if (dto)
			dt_object_put(env, dto);
	}
	OBD_FREE_PTR_ARRAY(lo->ldo_stripe, lo->ldo_dir_stripes_allocated);
	lo->ldo_stripe = NULL;
	lo->ldo_dir_stripes_allocated = 0;
	lo->ldo_dir_stripe_count = 0;
	dt->do_index_ops = &lod_index_ops;

	RETURN(rc);
}

static int lod_dir_layout_shrink(const struct lu_env *env,
				 struct dt_object *dt,
				 const struct md_layout_change *mlc,
				 struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lod_object *lo = lod_dt_obj(dt);
	struct lod_device *lod = lu2lod_dev(lo->ldo_obj.do_lu.lo_dev);
	struct dt_object *next = dt_object_child(dt);
	struct lmv_user_md *lmu = mlc->mlc_buf.lb_buf;
	__u32 final_stripe_count;
	char *stripe_name = info->lti_key;
	struct dt_object *dto;
	struct lu_buf *lmv_buf = &info->lti_buf;
	struct lmv_mds_md_v1 *lmv = &info->lti_lmv.lmv_md_v1;
	u32 hash_flags = LMV_HASH_FLAG_FIXED;
	u32 mdtidx;
	int type = LU_SEQ_RANGE_ANY;
	int i;
	int rc;

	ENTRY;

	final_stripe_count = le32_to_cpu(lmu->lum_stripe_count);

	/* The stripes kept by a migration are its target layout, whose
	 * OVERSTRIPED flag was set at create only if it is overstriped.
	 * A merge keeps the first stripes of the old layout, which may not
	 * be overstriped any more.
	 */
	if (lmv_hash_is_migrating(lo->ldo_dir_hash_type))
		hash_flags |= LMV_HASH_FLAG_OVERSTRIPED;

	lmv_buf->lb_buf = lmv;
	lmv_buf->lb_len = sizeof(*lmv);
	lmv->lmv_magic = cpu_to_le32(LMV_MAGIC_STRIPE);
	lmv->lmv_stripe_count = cpu_to_le32(final_stripe_count);
	lmv->lmv_hash_type = cpu_to_le32(lo->ldo_dir_hash_type &
					 (LMV_HASH_TYPE_MASK | hash_flags));
	/* write the master and stripe LMV without a hash type (fail_val=0),
	 * or migrating as LFSCK repaired it before (fail_val=1, LU-17635)
	 */
	if (CFS_FAIL_CHECK(OBD_FAIL_LFSCK_BAD_LMV_HASH)) {
		if (cfs_fail_val == 1)
			lmv->lmv_hash_type =
				cpu_to_le32(LMV_HASH_TYPE_FNV_1A_64 |
					    LMV_HASH_FLAG_MIGRATION);
		else
			lmv->lmv_hash_type &= cpu_to_le32(~LMV_HASH_TYPE_MASK);
	}
	lmv->lmv_layout_version =
			cpu_to_le32(lo->ldo_dir_layout_version + 1);
	lmv->lmv_migrate_offset = 0;
	lmv->lmv_migrate_hash = 0;

	for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
		dto = lo->ldo_stripe[i];
		if (!dto)
			continue;

		if (i < final_stripe_count) {
			lmv->lmv_master_mdt_index = cpu_to_le32(i);
			rc = lod_sub_xattr_set(env, dto, lmv_buf,
					       XATTR_NAME_LMV,
					       LU_XATTR_REPLACE, th);
			if (rc)
				RETURN(rc);

			continue;
		}

		dt_write_lock(env, dto, DT_TGT_CHILD);
		rc = lod_sub_ref_del(env, dto, th);
		dt_write_unlock(env, dto);
		if (rc)
			RETURN(rc);

		rc = lod_sub_destroy(env, dto, th);
		if (rc)
			RETURN(rc);

		snprintf(stripe_name, sizeof(info->lti_key), DFID":%d",
			 PFID(lu_object_fid(&dto->do_lu)), i);

		rc = lod_sub_delete(env, next,
				    (const struct dt_key *)stripe_name, th);
		if (rc)
			RETURN(rc);

		rc = lod_sub_ref_del(env, next, th);
		if (rc)
			RETURN(rc);
	}

	rc = lod_fld_lookup(env, lod, lu_object_fid(&dt->do_lu), &mdtidx,
			    &type);
	if (rc)
		RETURN(rc);

	lmv->lmv_magic = cpu_to_le32(LMV_MAGIC_V1);
	lmv->lmv_master_mdt_index = cpu_to_le32(mdtidx);
	rc = lod_sub_xattr_set(env, next, lmv_buf, XATTR_NAME_LMV,
			       LU_XATTR_REPLACE, th);
	if (rc)
		RETURN(rc);

	for (i = final_stripe_count; i < lo->ldo_dir_stripe_count; i++) {
		dto = lo->ldo_stripe[i];
		if (dto)
			dt_object_put(env, dto);
		lo->ldo_stripe[i] = NULL;
	}
	/* match the new layout on disk, as lod_dir_layout_set() does */
	lo->ldo_dir_stripe_count = final_stripe_count;
	lo->ldo_dir_hash_type = le32_to_cpu(lmv->lmv_hash_type);
	lo->ldo_dir_layout_version = le32_to_cpu(lmv->lmv_layout_version);
	lo->ldo_dir_migrate_offset = 0;
	lo->ldo_dir_migrate_hash = 0;

	RETURN(rc);
}

static mlc_handler dir_mlc_declare_ops[MD_LAYOUT_MAX] = {
	[MD_LAYOUT_ATTACH] = lod_dir_declare_layout_attach,
	[MD_LAYOUT_DETACH] = lod_dir_declare_layout_detach,
	[MD_LAYOUT_SHRINK] = lod_dir_declare_layout_shrink,
	[MD_LAYOUT_SPLIT]  = lod_dir_declare_layout_split,
};

static mlc_handler dir_mlc_ops[MD_LAYOUT_MAX] = {
	[MD_LAYOUT_DETACH] = lod_dir_layout_detach,
	[MD_LAYOUT_SHRINK] = lod_dir_layout_shrink,
};

/**
 * lod_declare_layout_instantiate() - Declare layout instantiation
 * on @dt from @mlc->mlc_source pattern.
 * @env: execution environment
 * @dt: target DT object to instantiate
 * @mlc: layout change with @mlc_source; see also @mlc_no_inherit
 * @th: transaction handle
 *
 * Generate LOVEA from the source layout into per-thread @info->lti_ea_buf and
 * declare stripe creation on @dt. Pre-allocation size is stored in
 * @info->lti_layout_attr for execute.
 *
 * as_template omits placement hints (-i/-o) and existing OST stripes so
 * new stripes use QoS/RR, and rewrites EC pairs to unbound link-id form.
 * SEL magic is coerced to COMP_V1 for lod_qos_parse_config().
 *
 * Return: %0 on success, %negative errno on failure
 */
static int lod_declare_layout_instantiate(const struct lu_env *env,
					  struct dt_object *dt,
					  struct md_layout_change *mlc,
					  struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct dt_object *source_dt;
	struct lod_object *source_lo;
	struct lu_attr *layout_attr = &info->lti_layout_attr;
	struct lu_buf *buf = &info->lti_buf;
	struct lov_comp_md_v1 *lcm;
	int lmm_size = 0;
	int i;
	int rc;

	ENTRY;

	source_dt = lu2dt_obj(lu_object_next(&mlc->mlc_source->mo_lu));
	source_lo = lod_dt_obj(source_dt);
	rc = lod_striping_load(env, source_lo);
	if (rc)
		RETURN(rc);

	mutex_lock(&source_lo->ldo_layout_mutex);
	memset(layout_attr, 0, sizeof(*layout_attr));
	layout_attr->la_valid = LA_SIZE;
	/* Composite: size for components that may be instantiated on target. */
	if (source_lo->ldo_is_composite) {
		__u64 alloc_size = 0;

		for (i = 0; i < source_lo->ldo_comp_cnt; i++) {
			struct lod_layout_component *lod_comp =
				&source_lo->ldo_comp_entries[i];
			__u64 start_off;

			if (!lod_comp_inited(lod_comp))
				continue;

			start_off = lod_comp->llc_extent.e_start;
			if (alloc_size <= start_off)
				alloc_size = start_off + 1;
		}
		layout_attr->la_size = alloc_size;
	}

	/*
	 * lti_buf carries the logical LOVEA size; leave lti_ea_buf.lb_len
	 * as the allocation size for lu_buf_free. This is a parse-time
	 * view only: QoS reuses lti_ea_buf, then declare uses lb_len.
	 */
	lmm_size = lod_comp_md_size(source_lo, false);
	rc = lod_ea_store_resize(info, lmm_size);
	if (rc)
		GOTO(out_unlock, rc);

	buf->lb_buf = info->lti_ea_buf.lb_buf;
	rc = lod_generate_lovea_template(env, source_lo, buf->lb_buf,
					 &lmm_size);
	if (rc)
		GOTO(out_unlock, rc);
	buf->lb_len = lmm_size;

	/*
	 * lod_qos_parse_config() accepts COMP_V1 hints, not on-disk SEL.
	 * Keep LCME_FL_EXTENSION; lod_generate_and_set_lovea() rebuilds
	 * LOVEA from components and stamps SEL on disk.
	 */
	lcm = buf->lb_buf;
	if (lcm->lcm_magic == cpu_to_le32(LOV_MAGIC_SEL))
		lcm->lcm_magic = cpu_to_le32(LOV_MAGIC_COMP_V1);

out_unlock:
	mutex_unlock(&source_lo->ldo_layout_mutex);
	if (rc)
		RETURN(rc);

	/* drop ah_init defaults so parse does not inherit their pool */
	if (mlc->mlc_no_inherit)
		lod_striping_free(env, lod_dt_obj(dt));

	RETURN(lod_declare_striped_create(env, dt, layout_attr, buf, th));
}

/**
 * lod_layout_instantiate() - Instantiate layout on @dt from @mlc->mlc_source
 * pattern prepared in declare phase.
 * @env: execution environment
 * @dt: target DT object to instantiate
 * @mlc: layout change with @mlc_source pattern
 * @th: transaction handle
 *
 * Return: %0 on success, %negative errno on failure
 */
static int lod_layout_instantiate(const struct lu_env *env,
				  struct dt_object *dt,
				  struct md_layout_change *mlc,
				  struct thandle *th)
{
	struct lu_attr *layout_attr = &lod_env_info(env)->lti_layout_attr;
	int rc;

	ENTRY;

	LASSERT(layout_attr->la_valid & LA_SIZE);

	rc = lod_striped_create(env, dt, layout_attr, NULL, th);
	RETURN(rc);
}

/**
 * lod_lcm_find_ec_kp() - Find the EC geometry of a data component
 * @lcm: composite layout, as stored on disk
 * @size: size of @lcm
 * @lod_comp: data component to look for
 * @ext: extent of @lod_comp
 * @kp: set to the k and p protecting the data component
 *
 * Return: true if @lcm has a data component with the same extent, stripe
 * count and stripe size as @lod_comp, linked to a parity component
 */
static bool lod_lcm_find_ec_kp(const struct lov_comp_md_v1 *lcm, size_t size,
			       const struct lod_layout_component *lod_comp,
			       const struct lu_extent *ext,
			       struct lod_ec_kp *kp)
{
	const struct lov_comp_md_entry_v1 *ent, *par;
	const struct lov_mds_md *lmm;
	__u16 count = le16_to_cpu(lcm->lcm_entry_count);
	__u32 offset;
	__u16 link;
	int i, j;

	if (size < sizeof(*lcm) + count * sizeof(*ent))
		return false;

	for (i = 0; i < count; i++) {
		ent = &lcm->lcm_entries[i];
		offset = le32_to_cpu(ent->lcme_offset);
		if (le32_to_cpu(ent->lcme_flags) & LCME_FL_PARITY ||
		    !ent->lcme_dstripe_count || !ent->lcme_cstripe_count ||
		    le64_to_cpu(ent->lcme_extent.e_start) != ext->e_start ||
		    le64_to_cpu(ent->lcme_extent.e_end) != ext->e_end ||
		    offset > size - sizeof(*lmm))
			continue;

		lmm = (const void *)lcm + offset;
		if (le16_to_cpu(lmm->lmm_stripe_count) !=
		    lod_comp->llc_stripe_count ||
		    le32_to_cpu(lmm->lmm_stripe_size) !=
		    lod_comp->llc_stripe_size)
			continue;

		link = lcme_timestamp_id_unpack(
				le64_to_cpu(ent->lcme_time_and_id));
		for (j = 0; j < count; j++) {
			par = &lcm->lcm_entries[j];
			if (le32_to_cpu(par->lcme_flags) & LCME_FL_PARITY &&
			    mirror_id_of(le32_to_cpu(par->lcme_id)) == link &&
			    par->lcme_extent.e_start ==
			    ent->lcme_extent.e_start &&
			    par->lcme_extent.e_end == ent->lcme_extent.e_end) {
				kp->lek_k = ent->lcme_dstripe_count;
				kp->lek_p = ent->lcme_cstripe_count;
				return true;
			}
		}
	}

	return false;
}

/**
 * lod_add_saved_parity() - Add the parity of a previous layout in memory
 * @lo: object whose layout was swapped, loaded, with ldo_layout_mutex held
 * @mlc: layout change, with the previous layout of @lo in @mlc_buf
 *
 * A layout swapped in by a client that cannot see the parity, such as one
 * copied by "lfs migrate" or an HSM restore, has none.  Protect a data mirror
 * of it again with the parity of the previous layout, if its components have
 * the same extents, stripe counts and stripe sizes as data components
 * protected there.  The new parity is stale, for a resync to rebuild it.
 *
 * Return:
 * * %0 on success
 * * %-EALREADY if no parity is added, and @lo is unchanged
 * * %negative on other errors, then @lo must be freed
 */
static int lod_add_saved_parity(struct lod_object *lo,
				struct md_layout_change *mlc)
{
	const struct lov_comp_md_v1 *lcm = mlc->mlc_buf.lb_buf;
	struct lod_layout_component *lod_comp;
	struct lod_ec_kp *kp;
	struct lu_extent ext;
	int start, end, count, kp_cnt;
	int i, m, rc;

	if (lo->ldo_is_foreign || !lo->ldo_comp_cnt)
		return -EALREADY;

	for (i = 0; i < lo->ldo_comp_cnt; i++)
		if (lo->ldo_comp_entries[i].llc_flags & LCME_FL_PARITY)
			return -EALREADY;

	kp_cnt = lo->ldo_comp_cnt;
	OBD_ALLOC_PTR_ARRAY(kp, kp_cnt);
	if (!kp)
		return -ENOMEM;

	/* the first data mirror in sync whose components all match */
	for (m = 0; m < max_t(int, lo->ldo_mirror_count, 1); m++) {
		start = lo->ldo_mirror_count > 1 ?
			lo->ldo_mirrors[m].lme_start : 0;
		end = lo->ldo_mirror_count > 1 ?
		      lo->ldo_mirrors[m].lme_end : lo->ldo_comp_cnt - 1;
		count = end - start + 1;
		if (lo->ldo_mirror_count > 1 &&
		    (lo->ldo_mirrors[m].lme_hsm ||
		     lo->ldo_mirrors[m].lme_stale))
			continue;

		for (i = 0; i < count; i++) {
			lod_comp = &lo->ldo_comp_entries[start + i];
			ext = lo->ldo_is_composite ? lod_comp->llc_extent :
			      (struct lu_extent){ 0, LUSTRE_EOF };
			if (!lod_comp_can_add_parity(lod_comp) ||
			    !lod_lcm_find_ec_kp(lcm, mlc->mlc_buf.lb_len,
						lod_comp, &ext, &kp[i]))
				break;
		}
		if (i == count)
			break;
	}
	if (m == max_t(int, lo->ldo_mirror_count, 1))
		GOTO(free, rc = -EALREADY);

	rc = lod_layout_add_parity(lo, start, end, kp, true);
	if (rc)
		GOTO(free, rc);

	lo->ldo_flr_state = (lo->ldo_flr_state & LCM_FL_PCC_RDONLY) |
			    LCM_FL_WRITE_PENDING;
	lod_obj_inc_layout_gen(lo);
free:
	OBD_FREE_PTR_ARRAY(kp, kp_cnt);

	return rc;
}

/**
 * lod_declare_add_parity() - Declare adding the parity of a previous layout
 * @env: execution environment
 * @lo: object whose layout was swapped
 * @mlc: layout change, with the previous layout of @lo in @mlc_buf
 * @th: transaction handle
 *
 * Build the layout with the parity only to declare its size, then drop it:
 * lod_layout_add_parity_exec() builds it again under the object lock, so the
 * cache never holds a layout that the transaction might not write.
 *
 * Return:
 * * %0 on success
 * * %-EALREADY if no parity is added
 * * %negative on other errors
 */
static int lod_declare_add_parity(const struct lu_env *env,
				  struct lod_object *lo,
				  struct md_layout_change *mlc,
				  struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	const struct lov_comp_md_v1 *lcm = mlc->mlc_buf.lb_buf;
	int rc;

	ENTRY;

	if (!lcm || mlc->mlc_buf.lb_len < sizeof(*lcm) ||
	    le32_to_cpu(lcm->lcm_magic) != LOV_MAGIC_COMP_V1)
		RETURN(-EALREADY);

	rc = lod_striping_load(env, lo);
	if (rc)
		RETURN(rc);

	/* the object is cached, and lod_obj_for_each_stripe() may walk it */
	mutex_lock(&lo->ldo_layout_mutex);
	/* the generation that lod_layout_add_parity_exec() must still find */
	rc = lod_save_layout_gen_intrans(info, lo);
	if (!rc)
		rc = lod_add_saved_parity(lo, mlc);
	if (!rc)
		info->lti_buf.lb_len = lod_comp_md_size(lo, false);
	if (rc != -EALREADY)
		lod_striping_free_nolock(env, lo);
	mutex_unlock(&lo->ldo_layout_mutex);
	if (rc)
		RETURN(rc);

	rc = lod_sub_declare_xattr_set(env, lod_object_child(lo),
				       &info->lti_buf, XATTR_NAME_LOV, 0, th);
	RETURN(rc);
}

/**
 * lod_layout_add_parity_exec() - Add the parity of a previous layout
 * @env: execution environment
 * @lo: object whose layout was swapped
 * @mlc: layout change, with the previous layout of @lo in @mlc_buf
 * @th: transaction handle
 *
 * Return: %0 on success, %-EAGAIN if the layout changed since
 * lod_declare_add_parity(), or %negative on other errors
 */
static int lod_layout_add_parity_exec(const struct lu_env *env,
				      struct lod_object *lo,
				      struct md_layout_change *mlc,
				      struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	int rc;

	ENTRY;

	rc = lod_striping_load(env, lo);
	if (rc)
		RETURN(rc);

	mutex_lock(&lo->ldo_layout_mutex);
	rc = lod_check_layout_gen_intrans(info, lo);
	if (rc > 0)
		rc = -EAGAIN;
	else if (!rc)
		rc = lod_add_saved_parity(lo, mlc);
	if (rc && rc != -EALREADY)
		lod_striping_free_nolock(env, lo);
	mutex_unlock(&lo->ldo_layout_mutex);
	if (rc)
		RETURN(rc);

	rc = lod_striped_create(env, &lo->ldo_obj, &info->lti_attr, NULL, th);
	if (rc)
		lod_striping_free(env, lo);

	RETURN(rc);
}

static int lod_declare_layout_change(const struct lu_env *env,
		struct dt_object *dt, struct md_layout_change *mlc,
		struct thandle *th)
{
	struct lod_thread_info	*info = lod_env_info(env);
	struct lod_object *lo = lod_dt_obj(dt);
	bool pccro_cleared = false;
	int rc;

	ENTRY;

	if (mlc->mlc_opc == MD_LAYOUT_ADD_PARITY) {
		if (!S_ISREG(dt->do_lu.lo_header->loh_attr) ||
		    !dt_object_exists(dt) ||
		    dt_object_remote(dt_object_child(dt)))
			RETURN(-EALREADY);

		rc = lod_declare_add_parity(env, lo, mlc, th);
		RETURN(rc);
	}

	if (S_ISDIR(dt->do_lu.lo_header->loh_attr)) {
		LASSERT(dir_mlc_declare_ops[mlc->mlc_opc]);
		rc = dir_mlc_declare_ops[mlc->mlc_opc](env, dt, mlc, th);
		RETURN(rc);
	}

	if (!S_ISREG(dt->do_lu.lo_header->loh_attr) || !dt_object_exists(dt) ||
	    dt_object_remote(dt_object_child(dt)))
		RETURN(-EINVAL);

	if (mlc->mlc_opc == MD_LAYOUT_INSTANTIATE) {
		rc = lod_declare_layout_instantiate(env, dt, mlc, th);
		RETURN(rc);
	}

	if (mlc->mlc_opc == MD_LAYOUT_WRITE) {
		struct layout_intent *intent = mlc->mlc_intent;

		if (intent->lai_opc == LAYOUT_INTENT_PCCRO_SET ||
		    intent->lai_opc == LAYOUT_INTENT_PCCRO_CLEAR) {
			if (!S_ISREG(dt->do_lu.lo_header->loh_attr))
				RETURN(-EINVAL);

			rc = lod_declare_update_pccro(env, dt, mlc, th);
			RETURN(rc);
		}
	}

	rc = lod_striping_load(env, lo);
	if (rc)
		GOTO(out, rc);

	LASSERT(lo->ldo_comp_cnt > 0);

	rc = lod_layout_data_init(info, lo->ldo_comp_cnt);
	if (rc)
		GOTO(out, rc);

	/* A layout change invalidates PCC-RO copies. */
	if (lo->ldo_flr_state & LCM_FL_PCC_RDONLY &&
	    (mlc->mlc_opc == MD_LAYOUT_WRITE ||
	     mlc->mlc_opc == MD_LAYOUT_RESYNC ||
	     mlc->mlc_opc == MD_LAYOUT_RESYNC_DONE)) {
		struct lod_layout_component *hsm_comp;

		hsm_comp = lod_locate_comp_hsm(lo, NULL);
		if (hsm_comp)
			hsm_comp->llc_foreign_flags &= ~HS_PCCRO;
		lo->ldo_flr_state &= ~LCM_FL_PCC_RDONLY;
		pccro_cleared = true;
	}

	switch (lo->ldo_flr_state) {
	case LCM_FL_NONE:
		rc = lod_declare_update_plain(env, lo, mlc->mlc_intent,
					      &mlc->mlc_buf, th);
		break;
	case LCM_FL_RDONLY:
		rc = lod_declare_update_rdonly(env, lo, mlc, th);
		break;
	case LCM_FL_WRITE_PENDING:
		rc = lod_declare_update_write_pending(env, lo, mlc, th);
		break;
	case LCM_FL_SYNC_PENDING:
		rc = lod_declare_update_sync_pending(env, lo, mlc, th);
		break;
	default:
		rc = -ENOTSUPP;
		break;
	}
	if (rc == 0)
		rc = lod_save_layout_gen_intrans(info, lo);

out:
	if (rc && pccro_cleared)
		lod_striping_free(env, lo);
	RETURN(rc);
}

/**
 * lod_layout_change() - Client is trying to write to un-instantiated
 *                      layout component.
 * @env: execution environment for this thread
 * @dt: object
 * @mlc: data structure to describe the changes to the DT object's layout
 * @th: transactional handle (for atomic changes)
 *
 * Instantiate layout component objects which covers the intent write
 * offset.
 *
 * Return: 0 on success, negative on error
 */
static int lod_layout_change(const struct lu_env *env, struct dt_object *dt,
			     struct md_layout_change *mlc, struct thandle *th)
{
	struct lod_thread_info *info = lod_env_info(env);
	struct lu_attr *attr = &lod_env_info(env)->lti_attr;
	struct lu_attr *layout_attr = &info->lti_layout_attr;
	struct lod_object *lo = lod_dt_obj(dt);
	int rc;

	ENTRY;

	if (S_ISDIR(dt->do_lu.lo_header->loh_attr)) {
		LASSERT(dir_mlc_ops[mlc->mlc_opc]);
		rc = dir_mlc_ops[mlc->mlc_opc](env, dt, mlc, th);
		RETURN(rc);
	}

	if (mlc->mlc_opc == MD_LAYOUT_INSTANTIATE) {
		rc = lod_layout_instantiate(env, dt, mlc, th);
		RETURN(rc);
	}

	if (mlc->mlc_opc == MD_LAYOUT_ADD_PARITY) {
		rc = lod_layout_add_parity_exec(env, lo, mlc, th);
		RETURN(rc);
	}

	rc = lod_check_layout_gen_intrans(info, lo);
	if (rc > 0) {
		CDEBUG(D_LAYOUT,
		       "%s: obj "DFID" gen changed from %d to %d in transaction, retry the transaction \n",
		       dt->do_lu.lo_dev->ld_obd->obd_name,
		       PFID(lu_object_fid(&dt->do_lu)),
		       info->lti_gen[rc - 1], lo->ldo_layout_gen);
		RETURN(-EAGAIN);
	}

	rc = lod_striped_create(env, dt, attr, NULL, th);
	if (!rc && layout_attr->la_valid & LA_UID) {
		rc = dt_attr_get(env, dt_object_child(dt), attr);
		if (!rc) {
			layout_attr->la_uid = attr->la_uid;
			layout_attr->la_gid = attr->la_gid;
			layout_attr->la_projid = attr->la_projid;
		}
	}
	if (!rc && layout_attr->la_valid & LA_LAYOUT_VERSION) {
		layout_attr->la_layout_version |= lo->ldo_layout_gen;
		rc = lod_attr_set(env, dt, layout_attr, th);
	}

	RETURN(rc);
}

const struct dt_object_operations lod_obj_ops = {
	.do_read_lock		= lod_read_lock,
	.do_write_lock		= lod_write_lock,
	.do_read_unlock		= lod_read_unlock,
	.do_write_unlock	= lod_write_unlock,
	.do_write_locked	= lod_write_locked,
	.do_attr_get		= lod_attr_get,
	.do_declare_attr_set	= lod_declare_attr_set,
	.do_attr_set		= lod_attr_set,
	.do_xattr_get		= lod_xattr_get,
	.do_declare_xattr_set	= lod_declare_xattr_set,
	.do_xattr_set		= lod_xattr_set,
	.do_declare_xattr_del	= lod_declare_xattr_del,
	.do_xattr_del		= lod_xattr_del,
	.do_xattr_list		= lod_xattr_list,
	.do_ah_init		= lod_ah_init,
	.do_declare_create	= lod_declare_create,
	.do_create		= lod_create,
	.do_declare_destroy	= lod_declare_destroy,
	.do_destroy		= lod_destroy,
	.do_index_try		= lod_index_try,
	.do_declare_ref_add	= lod_declare_ref_add,
	.do_ref_add		= lod_ref_add,
	.do_declare_ref_del	= lod_declare_ref_del,
	.do_ref_del		= lod_ref_del,
	.do_object_sync		= lod_object_sync,
	.do_object_lock		= lod_object_lock,
	.do_object_unlock	= lod_object_unlock,
	.do_invalidate		= lod_invalidate,
	.do_declare_layout_change = lod_declare_layout_change,
	.do_layout_change	= lod_layout_change,
	.do_layout_check	= lod_layout_check,
};

/*
 * Implementation of dt_body_operations::dbo_read.
 *
 * see dt_body_operations::dbo_read() in the API description for details.
 */
static ssize_t lod_read(const struct lu_env *env, struct dt_object *dt,
			struct lu_buf *buf, loff_t *pos)
{
	struct dt_object *next = dt_object_child(dt);

	LASSERT(S_ISREG(dt->do_lu.lo_header->loh_attr) ||
		S_ISLNK(dt->do_lu.lo_header->loh_attr));
	return next->do_body_ops->dbo_read(env, next, buf, pos);
}

/*
 * Implementation of dt_body_operations::dbo_declare_write.
 *
 * see dt_body_operations::dbo_declare_write() in the API description
 * for details.
 */
static ssize_t lod_declare_write(const struct lu_env *env,
				 struct dt_object *dt,
				 const struct lu_buf *buf, loff_t pos,
				 struct thandle *th)
{
	return lod_sub_declare_write(env, dt_object_child(dt), buf, pos, th);
}

/*
 * Implementation of dt_body_operations::dbo_write.
 *
 * see dt_body_operations::dbo_write() in the API description for details.
 */
static ssize_t lod_write(const struct lu_env *env, struct dt_object *dt,
			 const struct lu_buf *buf, loff_t *pos,
			 struct thandle *th)
{
	LASSERT(S_ISREG(dt->do_lu.lo_header->loh_attr) ||
		S_ISLNK(dt->do_lu.lo_header->loh_attr));
	return lod_sub_write(env, dt_object_child(dt), buf, pos, th);
}

static int lod_declare_punch(const struct lu_env *env, struct dt_object *dt,
			     __u64 start, __u64 end, struct thandle *th)
{
	if (dt_object_remote(dt))
		return -ENOTSUPP;

	return lod_sub_declare_punch(env, dt_object_child(dt), start, end, th);
}

static int lod_punch(const struct lu_env *env, struct dt_object *dt,
		     __u64 start, __u64 end, struct thandle *th)
{
	if (dt_object_remote(dt))
		return -ENOTSUPP;

	LASSERT(S_ISREG(dt->do_lu.lo_header->loh_attr));
	return lod_sub_punch(env, dt_object_child(dt), start, end, th);
}

/*
 * different type of files use the same body_ops because object may be created
 * in OUT, where there is no chance to set correct body_ops for each type, so
 * body_ops themselves will check file type inside, see lod_read/write/punch for
 * details.
 */
static const struct dt_body_operations lod_body_ops = {
	.dbo_read		= lod_read,
	.dbo_declare_write	= lod_declare_write,
	.dbo_write		= lod_write,
	.dbo_declare_punch	= lod_declare_punch,
	.dbo_punch		= lod_punch,
};

/**
 * lod_object_init() - Implementation of lu_object_operations::loo_object_init.
 * @env: execution environment
 * @lo: pointer to lu_object (based on FID)
 * @conf: @lo configuration
 *
 * The function determines the type and the index of the target device using
 * sequence of the object's FID. Then passes control down to the
 * corresponding device: OSD for the local objects, OSP for remote
 *
 * see lu_object_operations::loo_object_init() in the API description
 * for details.
 *
 * Return:
 * * %0 on Success
 * * %negative on Error
 */
static int lod_object_init(const struct lu_env *env, struct lu_object *lo,
			   const struct lu_object_conf *conf)
{
	struct lod_device	*lod	= lu2lod_dev(lo->lo_dev);
	struct lu_device	*cdev	= NULL;
	struct lu_object	*cobj;
	struct lod_tgt_descs	*ltd	= NULL;
	struct lod_tgt_desc	*tgt;
	u32			 idx	= 0;
	int			 type	= LU_SEQ_RANGE_ANY;
	int			 rc;
	ENTRY;

	rc = lod_fld_lookup(env, lod, lu_object_fid(lo), &idx, &type);
	if (rc != 0)
		RETURN(rc);

	if (type == LU_SEQ_RANGE_MDT &&
	    idx == lu_site2seq(lo->lo_dev->ld_site)->ss_node_id) {
		cdev = &lod->lod_child->dd_lu_dev;
	} else if (conf != NULL && conf->loc_flags & LOC_F_LOCAL) {
		RETURN(-EREMOTE);
	} else if (type == LU_SEQ_RANGE_MDT) {
		ltd = &lod->lod_mdt_descs;
		lod_getref(ltd);
	} else if (type == LU_SEQ_RANGE_OST) {
		ltd = &lod->lod_ost_descs;
		lod_getref(ltd);
	} else {
		LBUG();
	}

	if (ltd != NULL) {
		if (ltd->ltd_tgts_size > idx &&
		    test_bit(idx, ltd->ltd_tgt_bitmap)) {
			tgt = LTD_TGT(ltd, idx);

			LASSERT(tgt != NULL);
			LASSERT(tgt->ltd_tgt != NULL);

			cdev = &(tgt->ltd_tgt->dd_lu_dev);
		}
		lod_putref(lod, ltd);
	}

	if (unlikely(cdev == NULL))
		RETURN(-ENOENT);

	cobj = cdev->ld_ops->ldo_object_alloc(env, lo->lo_header, cdev);
	if (unlikely(cobj == NULL))
		RETURN(-ENOMEM);

	lu2lod_obj(lo)->ldo_obj.do_body_ops = &lod_body_ops;

	lu_object_add(lo, cobj);

	RETURN(0);
}

/**
 * lod_striping_free_nolock() - Release resources associated with striping.
 * @env: execution environment
 * @lo: object (file/folder)
 *
 * If the object is striped (regular or directory), then release
 * the stripe objects references and free the ldo_stripe array.
 */
void lod_striping_free_nolock(const struct lu_env *env, struct lod_object *lo)
{
	struct lod_layout_component *lod_comp;
	__u32 obj_attr = lo->ldo_obj.do_lu.lo_header->loh_attr;
	int i, j;
	ENTRY;

	if (S_ISREG(obj_attr))
		WRITE_ONCE(lo->ldo_flr_hint, 0);

	if (unlikely(lo->ldo_is_foreign)) {
		if (S_ISREG(obj_attr)) {
			lod_free_foreign_lov(lo);
			lo->ldo_comp_cached = 0;
		} else if (S_ISDIR(obj_attr)) {
			lod_free_foreign_lmv(lo);
			lo->ldo_dir_stripe_loaded = 0;
		}
	} else if (lo->ldo_stripe != NULL) {
		LASSERT(lo->ldo_comp_entries == NULL);
		LASSERT(lo->ldo_dir_stripes_allocated > 0);

		for (i = 0; i < lo->ldo_dir_stripe_count; i++) {
			if (lo->ldo_stripe[i])
				dt_object_put(env, lo->ldo_stripe[i]);
		}

		j = sizeof(struct dt_object *) * lo->ldo_dir_stripes_allocated;
		OBD_FREE(lo->ldo_stripe, j);
		lo->ldo_stripe = NULL;
		lo->ldo_dir_stripes_allocated = 0;
		lo->ldo_dir_stripe_loaded = 0;
		lo->ldo_dir_stripe_count = 0;
		lo->ldo_obj.do_index_ops = NULL;
	} else if (lo->ldo_comp_entries != NULL) {
		for (i = 0; i < lo->ldo_comp_cnt; i++) {
			/* free lod_layout_component::llc_stripe array */
			lod_comp = &lo->ldo_comp_entries[i];

			/* HSM layout component */
			if (lod_comp->llc_magic == LOV_MAGIC_FOREIGN)
				continue;
			if (lod_comp->llc_stripe == NULL)
				continue;
			LASSERT(lod_comp->llc_stripes_allocated != 0);
			for (j = 0; j < lod_comp->llc_stripes_allocated; j++) {
				if (lod_comp->llc_stripe[j] != NULL)
					lu_object_put(env,
					       &lod_comp->llc_stripe[j]->do_lu);
			}
			OBD_FREE_PTR_ARRAY(lod_comp->llc_stripe,
					   lod_comp->llc_stripes_allocated);
			lod_comp->llc_stripe = NULL;
			OBD_FREE_PTR_ARRAY(lod_comp->llc_ost_indices,
					   lod_comp->llc_stripes_allocated);
			lod_comp->llc_ost_indices = NULL;
			lod_comp->llc_stripes_allocated = 0;
		}
		lod_free_comp_entries(lo);
		lo->ldo_comp_cached = 0;
	} else if (S_ISDIR(obj_attr)) {
		lo->ldo_dir_stripe_loaded = 0;
	}

	EXIT;
}

void lod_striping_free(const struct lu_env *env, struct lod_object *lo)
{
	mutex_lock(&lo->ldo_layout_mutex);
	lod_striping_free_nolock(env, lo);
	mutex_unlock(&lo->ldo_layout_mutex);
}

/*
 * Implementation of lu_object_operations::loo_object_free.
 *
 * see lu_object_operations::loo_object_free() in the API description
 * for details.
 */
static void lod_object_free(const struct lu_env *env, struct lu_object *o)
{
	struct lod_object *lo = lu2lod_obj(o);

	/* release all underlying object pinned */
	lod_striping_free(env, lo);
	lu_object_fini(o);
	/* lo doesn't contain a lu_object_header, so we don't need call_rcu */
	OBD_SLAB_FREE_PTR(lo, lod_object_kmem);
}

/*
 * Implementation of lu_object_operations::loo_object_print.
 *
 * see lu_object_operations::loo_object_print() in the API description
 * for details.
 */
static int lod_object_print(const struct lu_env *env, void *cookie,
			    lu_printer_t p, const struct lu_object *l)
{
	struct lod_object *o = lu2lod_obj((struct lu_object *) l);

	return (*p)(env, cookie, LUSTRE_LOD_NAME"-object@%p", o);
}

const struct lu_object_operations lod_lu_obj_ops = {
	.loo_object_init	= lod_object_init,
	.loo_object_free	= lod_object_free,
	.loo_object_print	= lod_object_print,
};

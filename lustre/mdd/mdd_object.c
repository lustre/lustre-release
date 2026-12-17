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
 * Lustre Metadata Server (mdd) routines
 *
 * Author: Wang Di <wangdi@clusterfs.com>
 */

#define DEBUG_SUBSYSTEM S_MDS

#include <linux/module.h>
#include <obd.h>
#include <obd_class.h>
#include <obd_support.h>
#include <lprocfs_status.h>
/* fid_be_cpu(), fid_cpu_to_be(). */
#include <lustre_fid.h>
#include <lustre_idmap.h>
#include <uapi/linux/lustre/lustre_param.h>
#include <lustre_mds.h>

#include "mdd_internal.h"

static const struct lu_object_operations mdd_lu_obj_ops;

struct mdd_object_user {
	struct list_head	mou_list;	/* linked off mod_users */
	enum mds_open_flags	mou_open_flags;	/* open mode by client */
	__u64			mou_uidgid;	/* uid_gid on client */
	int			mou_opencount;	/* # opened */
	/* time of next access denied notificaiton */
	ktime_t			mou_deniednext;
};

static int mdd_xattr_get(const struct lu_env *env,
			 struct md_object *obj, struct lu_buf *buf,
			 const char *name);

static int mdd_changelog_data_store_by_fid(const struct lu_env *env,
					   struct mdd_device *mdd,
					   enum changelog_rec_type type,
					   enum changelog_rec_flags clf_flags,
					   const struct lu_fid *fid,
					   const struct lu_fid *pfid,
					   const char *xattr_name,
					   struct thandle *handle);

static inline bool has_prefix(const char *str, const char *prefix);

static u32 mdd_open_flags_to_mode(enum mds_open_flags open_flags)
{
	u32 open_mode = 0;

	if (open_flags & MDS_FMODE_EXEC) {
		open_mode = MDS_FMODE_EXEC;
	} else {
		if (open_flags & MDS_FMODE_READ)
			open_mode = MDS_FMODE_READ;
		if (open_flags &
		    (MDS_FMODE_WRITE | MDS_OPEN_TRUNC | MDS_OPEN_APPEND))
			open_mode |= MDS_FMODE_WRITE;
	}

	return open_mode;
}

/**
 * mdd_obj_user_alloc() - Allocate/init a user and its sub-structures.
 * @o_flags: open flags passed from client
 * @uid: client uid
 * @gid: client gid
 *
 * Return populated mdd_object_user with valid struct on success
 */
static struct mdd_object_user *mdd_obj_user_alloc(enum mds_open_flags o_flags,
						  uid_t uid, gid_t gid)
{
	struct mdd_object_user *mou;
	enum mds_open_flags open_flags = o_flags;

	ENTRY;

	OBD_SLAB_ALLOC_PTR(mou, mdd_object_kmem);
	if (mou == NULL)
		RETURN(ERR_PTR(-ENOMEM));

	mou->mou_open_flags = open_flags;
	mou->mou_uidgid = ((__u64)uid << 32) | gid;
	mou->mou_opencount = 0;
	mou->mou_deniednext = ktime_set(0, 0);

	RETURN(mou);
}

/**
 * mdd_obj_user_free() - Free a user and its sub-structures.
 * @mou: user to be freed.
 */
static void mdd_obj_user_free(struct mdd_object_user *mou)
{
	OBD_SLAB_FREE_PTR(mou, mdd_object_kmem);
}

/**
 * mdd_obj_user_find() - Find if UID/GID already has this file open
 * @mdd_obj: Metadata server side object
 * @uid: Client UID
 * @gid: Client GID
 * @open_flags: MDS flags passed from client
 *
 * Caller should have write-locked on param @mdd_obj.
 *
 * Return: mdd_object_user pointer or NULL if not found
 */
static
struct mdd_object_user *mdd_obj_user_find(struct mdd_object *mdd_obj,
					  uid_t uid, gid_t gid,
					  enum mds_open_flags open_flags)
{
	struct mdd_object_user *mou;
	__u64 uidgid;

	ENTRY;

	uidgid = ((__u64)uid << 32) | gid;
	list_for_each_entry(mou, &mdd_obj->mod_users, mou_list) {
		if (mou->mou_uidgid == uidgid &&
		    mdd_open_flags_to_mode(mou->mou_open_flags) ==
		    mdd_open_flags_to_mode(open_flags))
			RETURN(mou);
	}
	RETURN(NULL);
}

/**
 * mdd_obj_user_add() - Add a user to the list of openers for this file
 * @mdd_obj: mdd_obj
 * @mou: user
 * @denied: Flag to indicate 'access denied' if true
 *
 * Caller should have write-locked @mdd_obj.
 *
 * Return:
 * * %0 success
 * * %negative failure
 */
static int mdd_obj_user_add(struct mdd_object *mdd_obj,
			    struct mdd_object_user *mou,
			    bool denied)
{
	struct mdd_device *mdd = mdd_obj2mdd_dev(mdd_obj);
	struct mdd_object_user *tmp;
	__u32 uid = mou->mou_uidgid >> 32;
	__u32 gid = mou->mou_uidgid & ((1UL << 32) - 1);

	ENTRY;
	tmp = mdd_obj_user_find(mdd_obj, uid, gid, mou->mou_open_flags);
	if (tmp != NULL)
		RETURN(-EEXIST);

	list_add_tail(&mou->mou_list, &mdd_obj->mod_users);

	if (denied)
		/* next 'access denied' notification cannot happen before
		 * mou_deniednext
		 */
		mou->mou_deniednext =
			ktime_add(ktime_get(),
				  ktime_set(mdd->mdd_cl.mc_deniednext, 0));
	else
		mou->mou_opencount++;

	RETURN(0);
}

/**
 * mdd_obj_user_remove() - Remove UID from the list
 * @mdd_obj: mdd_obj
 * @mou: user
 *
 * Caller should have write-locked @mdd_obj.
 *
 * Returns %0 on success or %negative failure
 */
static int mdd_obj_user_remove(struct mdd_object *mdd_obj,
			       struct mdd_object_user *mou)
{
	ENTRY;

	if (mou == NULL)
		RETURN(-ENOENT);

	list_del_init(&mou->mou_list);

	mdd_obj_user_free(mou);

	RETURN(0);
}

int mdd_la_get(const struct lu_env *env, struct mdd_object *obj,
	       struct lu_attr *la)
{
	int rc;

	if (mdd_object_exists(obj) == 0)
		return -ENOENT;

	rc = mdo_attr_get(env, obj, la);
	if (unlikely(rc != 0)) {
		if (rc == -ENOENT)
			obj->mod_flags |= DEAD_OBJ;
		return rc;
	}

	if (la->la_valid & LA_FLAGS && la->la_flags & LUSTRE_ORPHAN_FL)
		obj->mod_flags |= ORPHAN_OBJ | DEAD_OBJ;

	return 0;
}

struct mdd_thread_info *mdd_env_info(const struct lu_env *env)
{
	return lu_env_info(env, &mdd_thread_key);
}

struct lu_buf *mdd_buf_get(const struct lu_env *env, void *area, ssize_t len)
{
	struct lu_buf *buf;

	buf = &mdd_env_info(env)->mdi_buf[0];
	buf->lb_buf = area;
	buf->lb_len = len;
	return buf;
}

const struct lu_buf *mdd_buf_get_const(const struct lu_env *env,
				       const void *area, ssize_t len)
{
	struct lu_buf *buf;

	buf = &mdd_env_info(env)->mdi_buf[0];
	buf->lb_buf = (void *)area;
	buf->lb_len = len;
	return buf;
}

struct lu_object *mdd_object_alloc(const struct lu_env *env,
				   const struct lu_object_header *hdr,
				   struct lu_device *d)
{
	struct mdd_object *mdd_obj;
	struct lu_object *o;

	OBD_SLAB_ALLOC_PTR_GFP(mdd_obj, mdd_object_kmem, GFP_NOFS);
	if (!mdd_obj)
		return NULL;

	o = mdd2lu_obj(mdd_obj);
	lu_object_init(o, NULL, d);
	mdd_obj->mod_obj.mo_ops = &mdd_obj_ops;
	mdd_obj->mod_obj.mo_dir_ops = &mdd_dir_ops;
	mdd_obj->mod_count = 0;
	o->lo_ops = &mdd_lu_obj_ops;
	INIT_LIST_HEAD(&mdd_obj->mod_users);

	return o;
}

static int mdd_object_init(const struct lu_env *env, struct lu_object *o,
			   const struct lu_object_conf *unused)
{
	struct mdd_device *d = lu2mdd_dev(o->lo_dev);
	struct mdd_object *mdd_obj = lu2mdd_obj(o);
	struct lu_object  *below;
	struct lu_device  *under;

	ENTRY;

	mdd_obj->mod_cltime = ktime_set(0, 0);
	under = &d->mdd_child->dd_lu_dev;
	below = under->ld_ops->ldo_object_alloc(env, o->lo_header, under);
	if (IS_ERR(below))
		RETURN(PTR_ERR(below));

	lu_object_add(o, below);

	RETURN(0);
}

static int mdd_object_start(const struct lu_env *env, struct lu_object *o)
{
	int rc = 0;

	if (lu_object_exists(o)) {
		struct mdd_object *mdd_obj = lu2mdd_obj(o);
		struct lu_attr *attr = MDD_ENV_VAR(env, la_for_start);

		rc = mdd_la_get(env, mdd_obj, attr);
	}

	return rc;
}

static void mdd_object_free(const struct lu_env *env, struct lu_object *o)
{
	struct mdd_object *mdd = lu2mdd_obj(o);
	struct mdd_object_user *mou, *tmp2;

	/* free user list */
	list_for_each_entry_safe(mou, tmp2, &mdd->mod_users, mou_list) {
		list_del(&mou->mou_list);
		mdd_obj_user_free(mou);
	}

	lu_object_fini(o);
	/* mdd doesn't contain an lu_object_header, so don't need call_rcu */
	OBD_SLAB_FREE_PTR(mdd, mdd_object_kmem);
}

static int mdd_object_print(const struct lu_env *env, void *cookie,
			    lu_printer_t p, const struct lu_object *o)
{
	struct mdd_object *mdd = lu2mdd_obj((struct lu_object *)o);

	return (*p)(env, cookie,
		    LUSTRE_MDD_NAME"-object@%p(open_count=%d, valid=%x, cltime=%lldns, flags=%lx)",
		    mdd, mdd->mod_count, mdd->mod_valid,
		    ktime_to_ns(mdd->mod_cltime), mdd->mod_flags);
}

static const struct lu_object_operations mdd_lu_obj_ops = {
	.loo_object_init    = mdd_object_init,
	.loo_object_start   = mdd_object_start,
	.loo_object_free    = mdd_object_free,
	.loo_object_print   = mdd_object_print,
};

struct mdd_object *mdd_object_find(const struct lu_env *env,
				   struct mdd_device *d,
				   const struct lu_fid *f)
{
	struct md_object *o = md_object_find_slice(env, &d->mdd_md_dev, f);

	if (IS_ERR(o))
		return ERR_CAST(o);

	return md2mdd_obj(o);
}

/*
 * No permission check is needed.
 */
int mdd_attr_get(const struct lu_env *env, struct md_object *obj,
		 struct md_attr *ma)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	int		  rc;

	ENTRY;

	rc = mdd_la_get(env, mdd_obj, &ma->ma_attr);
	if ((ma->ma_need & MA_INODE) != 0 && mdd_is_dead_obj(mdd_obj))
		ma->ma_attr.la_nlink = 0;

	RETURN(rc);
}

/*
 * No permission check is needed.
 */
static int mdd_xattr_get(const struct lu_env *env,
			 struct md_object *obj, struct lu_buf *buf,
			 const char *name)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	struct mdd_device *mdd;
	int rc;

	ENTRY;

	if (mdd_object_exists(mdd_obj) == 0) {
		rc = -ENOENT;
		CERROR("%s: object "DFID" not found: rc = %d\n",
		       mdd_obj_dev_name(mdd_obj),
		       PFID(mdd_object_fid(mdd_obj)), rc);
		return rc;
	}

	/* If the object has been destroyed, then do not get LMVEA, because
	 * it needs to load stripes from the iteration of the master object,
	 * and it will cause problem if master object has been destroyed, see
	 * LU-6427
	 */
	if (unlikely((mdd_obj->mod_flags & DEAD_OBJ) &&
		     !(mdd_obj->mod_flags & ORPHAN_OBJ) &&
		      strcmp(name, XATTR_NAME_LMV) == 0))
		RETURN(-ENOENT);

	/* If the object has been delete from the namespace, then
	 * get linkEA should return -ENOENT as well
	 */
	if (unlikely((mdd_obj->mod_flags & (DEAD_OBJ | ORPHAN_OBJ)) &&
		      strcmp(name, XATTR_NAME_LINK) == 0))
		RETURN(-ENOENT);

	mdd_read_lock(env, mdd_obj, DT_TGT_CHILD);
	rc = mdo_xattr_get(env, mdd_obj, buf, name);
	mdd_read_unlock(env, mdd_obj);

	mdd = mdo2mdd(obj);

	/* record only getting user xattrs and acls */
	if (rc >= 0 && buf->lb_buf &&
	    mdd_changelog_enabled(env, mdd, CL_GETXATTR) &&
	    (has_prefix(name, XATTR_USER_PREFIX) ||
	     has_prefix(name, XATTR_NAME_POSIX_ACL_ACCESS) ||
	     has_prefix(name, XATTR_NAME_POSIX_ACL_DEFAULT))) {
		struct thandle *handle;
		int rc2;

		LASSERT(mdd_object_fid(mdd_obj) != NULL);

		handle = mdd_trans_create(env, mdd);
		if (IS_ERR(handle))
			RETURN(PTR_ERR(handle));

		rc2 = mdd_declare_changelog_store(env, mdd, CL_GETXATTR, NULL,
						  NULL, handle);
		if (rc2)
			GOTO(stop, rc2);

		rc2 = mdd_trans_start(env, mdd, handle);
		if (rc2)
			GOTO(stop, rc2);

		rc2 = mdd_changelog_data_store_by_fid(env, mdd, CL_GETXATTR, 0,
						      mdd_object_fid(mdd_obj),
						      NULL, name, handle);

stop:
		rc2 = mdd_trans_stop(env, mdd, rc2, handle);
		if (rc2)
			rc = rc2;
	}

	RETURN(rc);
}

/* Permission check is done when open, no need check again. */
int mdd_readlink(const struct lu_env *env, struct md_object *obj,
		 struct lu_buf *buf)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	struct dt_object *next;
	loff_t pos = 0;
	int rc;

	ENTRY;

	if (mdd_object_exists(mdd_obj) == 0) {
		rc = -ENOENT;
		CERROR("%s: object "DFID" not found: rc = %d\n",
		       mdd_obj_dev_name(mdd_obj),
		       PFID(mdd_object_fid(mdd_obj)), rc);
		return rc;
	}

	next = mdd_object_child(mdd_obj);
	LASSERT(next != NULL);
	LASSERT(next->do_body_ops != NULL);
	LASSERT(next->do_body_ops->dbo_read != NULL);
	mdd_read_lock(env, mdd_obj, DT_TGT_CHILD);
	rc = dt_read(env, next, buf, &pos);
	mdd_read_unlock(env, mdd_obj);
	RETURN(rc);
}

/* No permission check is needed.  */
static int mdd_xattr_list(const struct lu_env *env, struct md_object *obj,
			  struct lu_buf *buf)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	int rc;

	ENTRY;

	mdd_read_lock(env, mdd_obj, DT_TGT_CHILD);
	rc = mdo_xattr_list(env, mdd_obj, buf);
	mdd_read_unlock(env, mdd_obj);

	/* If the buffer is NULL then we are only here to get the
	 * length of the xattr name list.
	 */
	if (rc < 0 || buf->lb_buf == NULL)
		RETURN(rc);

	/*
	 * Filter out XATTR_NAME_LINK if this is an orphan object.  See
	 * mdd_xattr_get().
	 */
	if (unlikely(mdd_obj->mod_flags & (DEAD_OBJ | ORPHAN_OBJ))) {
		char   *end = (char *)buf->lb_buf + rc;
		char   *p = buf->lb_buf;

		while (p < end) {
			char   *next = p + strlen(p) + 1;

			if (strcmp(p, XATTR_NAME_LINK) == 0) {
				if (end - next > 0)
					memmove(p, next, end - next);
				rc -= next - p;
				CDEBUG(D_INFO, "Filtered out "XATTR_NAME_LINK
				       " of orphan "DFID"\n",
				       PFID(mdd_object_fid(mdd_obj)));
				break;
			}

			p = next;
		}
	}

	RETURN(rc);
}

int mdd_invalidate(const struct lu_env *env, struct md_object *obj)
{
	return mdo_invalidate(env, md2mdd_obj(obj));
}

int mdd_declare_create_object_internal(const struct lu_env *env,
				       struct mdd_object *p,
				       struct mdd_object *c,
				       struct lu_attr *attr,
				       struct thandle *handle,
				       const struct md_op_spec *spec,
				       struct dt_allocation_hint *hint)
{
	struct dt_object_format *dof = &mdd_env_info(env)->mdi_dof;
	const struct dt_index_features *feat = spec->sp_feat;
	int rc;

	ENTRY;

	if (feat != &dt_directory_features && feat != NULL) {
		dof->dof_type = DFT_INDEX;
		dof->u.dof_idx.di_feat = feat;
	} else {
		dof->dof_type = dt_mode_to_dft(attr->la_mode);
		if (dof->dof_type == DFT_REGULAR) {
			dof->u.dof_reg.striped =
				md_should_create(spec->sp_cr_flags);
			if (spec->sp_cr_flags & MDS_OPEN_HAS_EA)
				dof->u.dof_reg.striped = 0;
			/* is this replay? */
			if (spec->no_create)
				dof->u.dof_reg.striped = 0;
		}
	}

	rc = mdo_declare_create_object(env, c, attr, hint, dof, handle);

	RETURN(rc);
}

int mdd_create_object_internal(const struct lu_env *env, struct mdd_object *p,
			       struct mdd_object *c, struct lu_attr *attr,
			       struct thandle *handle,
			       const struct md_op_spec *spec,
			       struct dt_allocation_hint *hint)
{
	struct dt_object_format *dof = &mdd_env_info(env)->mdi_dof;
	int rc;

	ENTRY;

	LASSERT(!mdd_object_exists(c));

	rc = mdo_create_object(env, c, attr, hint, dof, handle);

	RETURN(rc);
}

int mdd_attr_set_internal(const struct lu_env *env, struct mdd_object *obj,
			  const struct lu_attr *attr, struct thandle *handle,
			  int needacl)
{
	int rc;

	ENTRY;

	rc = mdo_attr_set(env, obj, attr, handle);
#ifdef CONFIG_LUSTRE_FS_POSIX_ACL
	if (!rc && (attr->la_valid & LA_MODE) && needacl)
		rc = mdd_acl_chmod(env, obj, attr->la_mode, handle);
#endif
	RETURN(rc);
}

int mdd_update_time(const struct lu_env *env, struct mdd_object *obj,
		    const struct lu_attr *oattr, struct lu_attr *attr,
		    struct thandle *handle)
{
	int rc = 0;

	ENTRY;

	LASSERT(attr->la_valid & LA_CTIME);
	LASSERT(oattr != NULL);

	/* Make sure the ctime is increased only, however, it's not strictly
	 * reliable at here because there is not guarantee to hold lock on
	 * object, so we just bypass some unnecessary cmtime setting first
	 * and OSD has to check it again.
	 */
	if (attr->la_ctime < oattr->la_ctime)
		attr->la_valid &= ~(LA_MTIME | LA_CTIME);
	else if (attr->la_valid == LA_CTIME &&
		 attr->la_ctime == oattr->la_ctime)
		attr->la_valid &= ~LA_CTIME;

	if (attr->la_valid != 0)
		rc = mdd_attr_set_internal(env, obj, attr, handle, 0);
	RETURN(rc);
}


static bool is_project_state_change(const struct lu_attr *oattr,
				    struct lu_attr *la)
{
	if (la->la_valid & LA_PROJID &&
	    oattr->la_projid != la->la_projid)
		return true;

	if ((la->la_valid & LA_FLAGS) &&
	    (la->la_flags & LUSTRE_PROJINHERIT_FL) !=
	    (oattr->la_flags & LUSTRE_PROJINHERIT_FL))
		return true;

	return false;
}

/**
 * mdd_attr_protected_valid() - check a change to a protected object
 * @attr_flags: request attribute flags (ma_attr_flags), e.g. MDS_PERM_BYPASS
 * @obj_flags: current object flags
 * @old_mode: current object mode
 * @new_mode: requested object mode
 * @valid: valid bits for the requested attributes
 *
 * For an immutable object, this only allows a change of its flags.  For
 * an append-only object, it also allows the setuid/setgid strip that the
 * kernel forces on write or truncate (ATTR_FORCE with ATTR_KILL_SUID/SGID),
 * and no other mode change.  MDS_PERM_BYPASS does not skip this check.
 *
 * Return: %true if the change is allowed, including any change to an
 * object that is neither immutable nor append-only.
 */
static bool mdd_attr_protected_valid(unsigned long attr_flags, __u32 obj_flags,
				     __u32 old_mode, __u32 new_mode,
				     __u64 valid)
{
	if (!(obj_flags & (LUSTRE_IMMUTABLE_FL | LUSTRE_APPEND_FL)))
		return true;

	if (!(valid & ~LA_FLAGS))
		return true;

	if ((obj_flags & LUSTRE_APPEND_FL) && (attr_flags & MDS_PERM_BYPASS) &&
	    !(valid & ~(LA_FLAGS | LA_KILL_SUID | LA_KILL_SGID | LA_MODE)) &&
	    (valid & (LA_KILL_SUID | LA_KILL_SGID))) {
		/* kill bits alone only remove the setid bits */
		if (!(valid & LA_MODE))
			return true;
		if (valid & LA_KILL_SUID)
			old_mode &= ~S_ISUID;
		if (valid & LA_KILL_SGID)
			old_mode &= ~S_ISGID;

		return (new_mode & S_IALLUGO) == (old_mode & S_IALLUGO);
	}

	return false;
}

/**
 * mdd_force_setid_strip() - check a forced setid strip by a non-owner
 * @env: execution environment
 * @obj: object whose mode is changed
 * @oattr: current object attributes
 * @la: requested attributes, with LA_KILL_SUID/SGID already applied
 * @attr_flags: request attribute flags (ma_attr_flags)
 *
 * A write or truncate by a user that is not the owner of a regular file
 * clears its setuid/setgid bits with ATTR_FORCE (MDS_PERM_BYPASS).  Allow
 * that mode change without the owner check only if it clears nothing but
 * those bits, and the caller can write the file.  A write through a file
 * descriptor opened before the caller lost write access is refused.
 *
 * Return: %true if the mode change is such a setid strip.
 */
static bool mdd_force_setid_strip(const struct lu_env *env,
				  struct mdd_object *obj,
				  const struct lu_attr *oattr,
				  const struct lu_attr *la,
				  unsigned long attr_flags)
{
	__u32 old_mode = oattr->la_mode;
	__u32 new_mode = la->la_mode;

	if (!(attr_flags & MDS_PERM_BYPASS) || !S_ISREG(old_mode))
		return false;

	if (new_mode == (umode_t)-1)
		new_mode = old_mode;

	/* only S_ISUID/S_ISGID may change, and only be cleared */
	if ((old_mode ^ new_mode) & S_IALLUGO & ~(S_ISUID | S_ISGID))
		return false;
	if (new_mode & ~old_mode & (S_ISUID | S_ISGID))
		return false;

	return mdd_permission_internal(env, obj, oattr, MAY_WRITE) == 0;
}

/**
 * mdd_fix_attr() - adjust file attributes
 * @env: execution environment
 * @obj: metadata object which attributes are adjusted/fixed
 * @oattr: Original, current object attributes.
 * @la: New attributes to be evaluated and potentially modified depending on
 * @oattr content and other rules. [in, out]
 * @ma: sturct md_attr to be evaluated for that object.
 *
 * This gives the same functionality as the code between sys_chmod and
 * inode_setattr chown_common and inode_setattr utimes and inode_setattr
 * This API is ported from mds_fix_attr but remove some unnecesssary stuff.
 *
 * @param[in]     oattr  Original, current object attributes.
 * @param[in,out] la     New attributes to be evaluated and potentially
 *                       modified depending on oattr content and other rules.
 * @param[in]     ma     md_attr to be evaluated for that object.
 */
static int mdd_fix_attr(const struct lu_env *env, struct mdd_object *obj,
			const struct lu_attr *oattr, struct lu_attr *la,
			const struct md_attr *ma)
{
	struct lu_ucred  *uc;
	int		  rc = 0;
	const unsigned long flags = ma->ma_attr_flags;

	ENTRY;

	if (!la->la_valid)
		RETURN(0);

	/* Do not permit change file type */
	if (la->la_valid & LA_TYPE)
		RETURN(-EPERM);

	/* They should not be processed by setattr */
	if (la->la_valid & (LA_NLINK | LA_RDEV | LA_BLKSIZE))
		RETURN(-EPERM);

	LASSERT(oattr != NULL);

	uc = lu_ucred_check(env);
	if (uc == NULL)
		RETURN(0);

	if (is_project_state_change(oattr, la)) {
		/* we want rbac roles to have precedence over any other
		 * permission or capability checks
		 */
		if (!uc->uc_rbac_file_perms ||
		    (!cap_raised(uc->uc_cap, CAP_SYS_RESOURCE) &&
		     !lustre_in_group_p(uc, ma->ma_enable_chprojid_gid) &&
		     !(ma->ma_enable_chprojid_gid == MDT_INVALID_GID &&
		       mdd_permission_internal(env, obj, oattr, MAY_WRITE))))
			RETURN(-EPERM);
	}

	if (la->la_valid == LA_CTIME) {
		if (!(flags & MDS_PERM_BYPASS))
			/* This is only for set ctime when rename's source is
			 * on remote MDS.
			 */
			rc = mdd_may_delete(env, NULL, NULL, obj, oattr, NULL,
					    1, 0);
		if (rc == 0 && la->la_ctime <= oattr->la_ctime)
			la->la_valid &= ~LA_CTIME;
		RETURN(rc);
	}

	if (flags & MDS_CLOSE_UPDATE_TIMES) {
		/* This is an atime/mtime/ctime update for close RPCs. */
		if (!(la->la_valid & LA_CTIME) ||
		    (la->la_ctime <= oattr->la_ctime))
			la->la_valid &= ~(LA_MTIME | LA_CTIME);

		if (la->la_valid & LA_ATIME &&
		    (la->la_atime <= obj->mod_atime_set ||
		     la->la_atime <= (oattr->la_atime +
				      mdd_obj2mdd_dev(obj)->mdd_atime_diff)))
			la->la_valid &= ~LA_ATIME;
		else
			obj->mod_atime_set = la->la_atime;
		if (la->la_valid & LA_MTIME && la->la_mtime <= oattr->la_mtime)
			la->la_valid &= ~LA_MTIME;
		RETURN(0);
	}

	/* Check if flags change. */
	if (la->la_valid & LA_FLAGS) {
		unsigned int oldflags = oattr->la_flags &
				(LUSTRE_IMMUTABLE_FL | LUSTRE_APPEND_FL);
		unsigned int newflags = la->la_flags &
				(LUSTRE_IMMUTABLE_FL | LUSTRE_APPEND_FL);
		unsigned int changed = oldflags ^ newflags;

		/* we want rbac roles to have precedence over any other
		 * permission or capability checks
		 */
		if (changed && !uc->uc_rbac_immutable_flags)
			RETURN(-EPERM);

		if ((uc->uc_fsuid != oattr->la_uid) &&
		    !cap_raised(uc->uc_cap, CAP_FOWNER))
			RETURN(-EPERM);

		/* The IMMUTABLE and APPEND_ONLY flags can
		 * only be changed by the relevant capability.
		 */
		if (changed && !cap_raised(uc->uc_cap, CAP_LINUX_IMMUTABLE))
			RETURN(-EPERM);

		if (!S_ISDIR(oattr->la_mode)) {
			la->la_flags &= ~(LUSTRE_DIRSYNC_FL | LUSTRE_TOPDIR_FL);
		} else if (la->la_flags & LUSTRE_ENCRYPT_FL) {
			/* when trying to add encryption flag on dir,
			 * make sure it is empty
			 */
			rc = mdd_dir_is_empty(env, obj);
			if (rc)
				RETURN(rc);
			rc = 0;
		}
	}

	/* A forced setid strip by a non-owner only clears bits in the
	 * current mode, which the client may have cached stale.
	 */
	if ((flags & MDS_PERM_BYPASS) && (la->la_valid & LA_MODE) &&
	    (la->la_valid & (LA_KILL_SUID | LA_KILL_SGID)) &&
	    uc->uc_fsuid != oattr->la_uid &&
	    !cap_raised(uc->uc_cap, CAP_FOWNER)) {
		la->la_mode = oattr->la_mode;
		if (la->la_valid & LA_KILL_SUID)
			la->la_mode &= ~S_ISUID;
		if (la->la_valid & LA_KILL_SGID)
			la->la_mode &= ~S_ISGID;
	}

	if (!mdd_attr_protected_valid(flags, oattr->la_flags, oattr->la_mode,
				      la->la_mode, la->la_valid))
		RETURN(-EPERM);

	/* Check for setting the obj time. */
	if ((la->la_valid & (LA_MTIME | LA_ATIME | LA_CTIME)) &&
	    !(la->la_valid & ~(LA_MTIME | LA_ATIME | LA_CTIME))) {
		if ((uc->uc_fsuid != oattr->la_uid) &&
		    !cap_raised(uc->uc_cap, CAP_FOWNER)) {
			rc = mdd_permission_internal(env, obj, oattr,
						     MAY_WRITE);
			if (rc)
				RETURN(rc);
		}
	}

	if (la->la_valid & LA_KILL_SUID) {
		la->la_valid &= ~LA_KILL_SUID;
		if ((oattr->la_mode & S_ISUID) &&
		    !(la->la_valid & LA_MODE)) {
			la->la_mode = oattr->la_mode;
			la->la_valid |= LA_MODE;
		}
		la->la_mode &= ~S_ISUID;
	}

	if (la->la_valid & LA_KILL_SGID) {
		la->la_valid &= ~LA_KILL_SGID;
		if (((oattr->la_mode & (S_ISGID | 0010)) ==
			(S_ISGID | 0010)) &&
		    !(la->la_valid & LA_MODE)) {
			la->la_mode = oattr->la_mode;
			la->la_valid |= LA_MODE;
		}
		la->la_mode &= ~S_ISGID;
	}

	/* Make sure a caller can chmod. */
	if (la->la_valid & LA_MODE) {
		/* we want rbac roles to have precedence over any other
		 * permission or capability checks
		 */
		if (!uc->uc_rbac_file_perms ||
		    ((uc->uc_fsuid != oattr->la_uid) &&
		     !cap_raised(uc->uc_cap, CAP_FOWNER) &&
		     !mdd_force_setid_strip(env, obj, oattr, la, flags)))
			RETURN(-EPERM);

		if (la->la_mode == (umode_t) -1)
			la->la_mode = oattr->la_mode;
		else
			la->la_mode = (la->la_mode & S_IALLUGO) |
					(oattr->la_mode & ~S_IALLUGO);

		/* Also check the setgid bit! */
		if (!lustre_in_group_p(uc, (la->la_valid & LA_GID) ?
				       la->la_gid : oattr->la_gid) &&
		    !cap_raised(uc->uc_cap, CAP_FSETID))
			la->la_mode &= ~S_ISGID;
	} else {
		la->la_mode = oattr->la_mode;
	}

	/* Make sure a caller can chown. */
	if (la->la_valid & LA_UID) {
		if (la->la_uid == (uid_t) -1)
			la->la_uid = oattr->la_uid;
		/* we want rbac roles to have precedence over any other
		 * permission or capability checks
		 */
		if (!uc->uc_rbac_file_perms ||
		    ((uc->uc_fsuid != oattr->la_uid ||
		      la->la_uid != oattr->la_uid) &&
		     !cap_raised(uc->uc_cap, CAP_CHOWN)))
			RETURN(-EPERM);

		/* If the user or group of a non-directory has been
		 * changed by a non-root user, remove the setuid bit.
		 * 19981026 David C Niemi <niemi@tux.org>
		 *
		 * Changed this to apply to all users, including root,
		 * to avoid some races. This is the behavior we had in
		 * 2.0. The check for non-root was definitely wrong
		 * for 2.2 anyway, as it should have been using
		 * CAP_FSETID rather than fsuid -- 19990830 SD.
		 */
		if (((oattr->la_mode & S_ISUID) == S_ISUID) &&
		!S_ISDIR(oattr->la_mode)) {
			la->la_mode &= ~S_ISUID;
			la->la_valid |= LA_MODE;
		}
	}

	/* Make sure caller can chgrp. */
	if (la->la_valid & LA_GID) {
		if (la->la_gid == (gid_t) -1)
			la->la_gid = oattr->la_gid;
		/* we want rbac roles to have precedence over any other
		 * permission or capability checks
		 */
		if (!uc->uc_rbac_file_perms ||
		    ((uc->uc_fsuid != oattr->la_uid ||
		      (la->la_gid != oattr->la_gid &&
		       !lustre_in_group_p(uc, la->la_gid))) &&
		     !cap_raised(uc->uc_cap, CAP_CHOWN)))
			RETURN(-EPERM);

		/* Likewise, if the user or group of a non-directory
		 * has been changed by a non-root user, remove the
		 * setgid bit UNLESS there is no group execute bit
		 * (this would be a file marked for mandatory
		 * locking).  19981026 David C Niemi <niemi@tux.org>
		 *
		 * Removed the fsuid check (see the comment above) --
		 * 19990830 SD.
		 */
		if (((oattr->la_mode & (S_ISGID | 0010)) ==
		    (S_ISGID | 0010)) && !S_ISDIR(oattr->la_mode)) {
			la->la_mode &= ~S_ISGID;
			la->la_valid |= LA_MODE;
		}
	}

	if (la->la_valid & (LA_SIZE | LA_BLOCKS)) {
		if (!((flags & MDS_OWNEROVERRIDE) &&
		      (uc->uc_fsuid == oattr->la_uid))) {
			int mask = MAY_WRITE;

			/* for chgrp, allow the update with
			 * read-only permissions
			 */
			if (S_ISREG(oattr->la_mode) && la->la_valid & LA_GID &&
			    la->la_gid != oattr->la_gid)
				mask = MAY_READ;
			rc = mdd_permission_internal(env, obj, oattr,
						     mask);
			if (rc != 0)
				RETURN(rc);
		}
	}

	if (la->la_valid & LA_CTIME) {
		/**
		 * The pure setattr, it has the priority over what is
		 * already set, do not drop it if ctime is equal.
		 *
		 * Inter-client clock skew can cause the client's
		 * ctime to be less than the existing ctime (set by
		 * another client whose clock is ahead). Rather than
		 * dropping all time updates, clamp the ctime to at
		 * least the existing value so that explicit
		 * time-setting operations (e.g. utimensat) are not
		 * silently rejected.
		 */
		if (la->la_ctime < oattr->la_ctime)
			la->la_ctime = oattr->la_ctime;
	}

	if ((la->la_valid & LA_ATIME) && (la->la_valid & LA_CTIME)) {
		/* save the time when atime was changed, in case this is
		 * set-in-past, to not lose it later on close.
		 */
		obj->mod_atime_set = la->la_ctime;
	}

	RETURN(0);
}

static int mdd_changelog_data_store_by_fid(const struct lu_env *env,
					   struct mdd_device *mdd,
					   enum changelog_rec_type type,
					   enum changelog_rec_flags clf_flags,
					   const struct lu_fid *fid,
					   const struct lu_fid *pfid,
					   const char *xattr_name,
					   struct thandle *handle)
{
	const struct lu_ucred *uc = lu_ucred(env);
	enum changelog_rec_extra_flags xflags = CLFE_INVALID;
	struct llog_changelog_rec *rec;
	struct lu_buf *buf;
	int reclen;
	int rc;

	clf_flags = (clf_flags & CLF_FLAGMASK) | CLF_VERSION | CLF_EXTRA_FLAGS;

	if (uc) {
		if (uc->uc_jobid[0] != '\0')
			clf_flags |= CLF_JOBID;
		xflags |= CLFE_UIDGID;
		xflags |= CLFE_NID;
		xflags |= CLFE_NID_BE;
	}
	if (type == CL_OPEN || type == CL_DN_OPEN)
		xflags |= CLFE_OPEN;
	if (type == CL_SETXATTR || type == CL_GETXATTR)
		xflags |= CLFE_XATTR;

	reclen = llog_data_len(LLOG_CHANGELOG_HDR_SZ +
			       changelog_rec_offset(clf_flags & CLF_SUPPORTED,
						    xflags & CLFE_SUPPORTED));
	buf = lu_buf_check_and_alloc(&mdd_env_info(env)->mdi_chlg_buf, reclen);
	if (buf->lb_buf == NULL)
		RETURN(-ENOMEM);
	rec = buf->lb_buf;

	rec->cr_hdr.lrh_len = reclen;
	rec->cr.cr_flags = clf_flags;
	rec->cr.cr_type = (__u32)type;
	rec->cr.cr_tfid = *fid;
	if (pfid)
		rec->cr.cr_pfid = *pfid;
	rec->cr.cr_namelen = 0;

	if (clf_flags & CLF_JOBID)
		mdd_changelog_rec_ext_jobid(&rec->cr, uc->uc_jobid);

	if (clf_flags & CLF_EXTRA_FLAGS) {
		mdd_changelog_rec_ext_extra_flags(&rec->cr, xflags);
		if (xflags & CLFE_UIDGID)
			mdd_changelog_rec_extra_uidgid(&rec->cr,
						       uc->uc_uid, uc->uc_gid);
		if (xflags & CLFE_NID)
			mdd_changelog_rec_extra_nid(&rec->cr, &uc->uc_nid);
		if (xflags & CLFE_OPEN)
			mdd_changelog_rec_extra_omode(&rec->cr, clf_flags);
		if (xflags & CLFE_XATTR) {
			if (xattr_name == NULL)
				RETURN(-EINVAL);
			mdd_changelog_rec_extra_xattr(&rec->cr, xattr_name);
		}
	}

	rc = mdd_changelog_store(env, mdd, rec, handle);
	RETURN(rc);
}


/** Store a data change changelog record
 * If this fails, we must fail the whole transaction; we don't
 * want the change to commit without the log entry.
 * \param mdd_obj - mdd_object of change
 * \param handle - transaction handle
 * \param pfid - parent FID for CL_MTIME changelogs
 */
int mdd_changelog_data_store(const struct lu_env *env, struct mdd_device *mdd,
			     enum changelog_rec_type type,
			     enum changelog_rec_flags clf_flags,
			     struct mdd_object *mdd_obj, struct thandle *handle,
			     const struct lu_fid *pfid)
{
	int				 rc;

	LASSERT(mdd_obj != NULL);
	LASSERT(handle != NULL);

	if (!mdd_changelog_enabled(env, mdd, type))
		RETURN(0);

	if (mdd_is_volatile_obj(mdd_obj))
		RETURN(0);

	if ((type >= CL_MTIME) && (type <= CL_ATIME) &&
	    ktime_before(mdd->mdd_cl.mc_starttime, mdd_obj->mod_cltime)) {
		/* Don't need multiple updates in this log */
		/* Don't check under lock - no big deal if we get extra entry */
		RETURN(0);
	}

	rc = mdd_changelog_data_store_by_fid(env, mdd, type, clf_flags,
					     mdd_object_fid(mdd_obj), pfid,
					     NULL, handle);
	if (rc == 0)
		mdd_obj->mod_cltime = ktime_get();

	RETURN(rc);
}

int mdd_changelog_data_store_xattr(const struct lu_env *env,
				   struct mdd_device *mdd,
				   enum changelog_rec_type type,
				   enum changelog_rec_flags clf_flags,
				   struct mdd_object *mdd_obj,
				   const char *xattr_name,
				   struct thandle *handle)
{
	int rc;

	LASSERT(mdd_obj != NULL);
	LASSERT(handle != NULL);

	if (!mdd_changelog_enabled(env, mdd, type))
		RETURN(0);

	if (mdd_is_volatile_obj(mdd_obj))
		RETURN(0);

	if ((type >= CL_MTIME) && (type <= CL_ATIME) &&
	    ktime_before(mdd->mdd_cl.mc_starttime, mdd_obj->mod_cltime)) {
		/* Don't need multiple updates in this log */
		/* Don't check under lock - no big deal if we get an extra
		 * entry
		 */
		RETURN(0);
	}

	rc = mdd_changelog_data_store_by_fid(env, mdd, type, clf_flags,
					     mdd_object_fid(mdd_obj), NULL,
					     xattr_name, handle);
	if (rc == 0)
		mdd_obj->mod_cltime = ktime_get();

	RETURN(rc);
}

/* Only the bottom CLF_FLAGMASK bits of @flags are stored in the record,
 * except for open flags have a dedicated record to store 32 bits of flags.
 */
static int mdd_changelog(const struct lu_env *env, enum changelog_rec_type type,
			 enum changelog_rec_flags clf_flags,
			 struct md_device *m, const struct lu_fid *fid)
{
	struct thandle *handle;
	struct mdd_device *mdd = lu2mdd_dev(&m->md_lu_dev);
	int rc;

	ENTRY;

	LASSERT(fid != NULL);

	/* We'll check this again below, but we check now before we
	 * start a transaction.
	 */
	if (!mdd_changelog_enabled(env, mdd, type))
		RETURN(0);

	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		RETURN(PTR_ERR(handle));

	rc = mdd_declare_changelog_store(env, mdd, type, NULL, NULL, handle);
	if (rc)
		GOTO(stop, rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		GOTO(stop, rc);

	/* note we only store the low CLF_FLAGMASK bits of la_valid */
	rc = mdd_changelog_data_store_by_fid(env, mdd, type,
					     clf_flags & CLF_FLAGMASK,
					     fid, NULL, NULL, handle);

stop:
	rc = mdd_trans_stop(env, mdd, rc, handle);

	RETURN(rc);
}

/*
 * Save LMA extended attributes with data from \a ma.
 *
 * HSM and Size-On-MDS data will be extracted from \ma if they are valid, if
 * not, LMA EA will be first read from disk, modified and write back.
 *
 */

/**
 * mdd_attr_set_changelog() - add attribute changes in the Lustre changelog.
 * @env: execution environment
 * @obj: metadata object which is getting modified
 * @handle: transaction handle
 * @pfid: Parent FID
 * @valid: valid attributes
 *
 * Precedence for choosing record type when multiple attributes
 * change: setattr > mtime > ctime > atime
 * (ctime changes when mtime does, plus chmod/chown. atime and ctime are
 * independent)
 *
 * Return:
 * * %0 on success
 * * %negative on failure
 */
static int mdd_attr_set_changelog(const struct lu_env *env,
				  struct md_object *obj, struct thandle *handle,
				  const struct lu_fid *pfid, __u64 valid)
{
	struct mdd_device *mdd = mdo2mdd(obj);
	int bits, type = 0;

	bits =  (valid & LA_SIZE)  ? BIT(CL_TRUNC) : 0;
	bits |= (valid & ~(LA_CTIME|LA_MTIME|LA_ATIME)) ? BIT(CL_SETATTR) : 0;
	bits |= (valid & LA_MTIME) ? BIT(CL_MTIME) : 0;
	bits |= (valid & LA_CTIME) ? BIT(CL_CTIME) : 0;
	bits |= (valid & LA_ATIME) ? BIT(CL_ATIME) : 0;
	bits = bits & mdd->mdd_cl.mc_current_mask;
	/* This is an implementation limit rather than a protocol limit */
	BUILD_BUG_ON(CL_LAST > sizeof(int) * 8);
	if (bits == 0)
		return 0;

	/* The record type is the lowest non-masked set bit */
	type = __ffs(bits);

	/* only the low CLF_FLAGMASK bits of la_valid are stored */
	return mdd_changelog_data_store(env, mdd, type, valid & CLF_FLAGMASK,
					md2mdd_obj(obj), handle, pfid);
}

static int mdd_declare_attr_set(const struct lu_env *env,
				struct mdd_device *mdd,
				struct mdd_object *obj,
				const struct lu_attr *attr,
				struct thandle *handle)
{
	unsigned long mask = 0;
	int rc;

	rc = mdo_declare_attr_set(env, obj, attr, handle);
	if (rc)
		return rc;

#ifdef CONFIG_LUSTRE_FS_POSIX_ACL
	if (attr->la_valid & LA_MODE) {
		mdd_read_lock(env, obj, DT_TGT_CHILD);
		rc = mdo_xattr_get(env, obj, &LU_BUF_NULL,
				   XATTR_NAME_ACL_ACCESS);
		mdd_read_unlock(env, obj);
		if (rc == -EOPNOTSUPP || rc == -ENODATA)
			rc = 0;
		else if (rc < 0)
			return rc;

		if (rc != 0) {
			struct lu_buf *buf = mdd_buf_get(env, NULL, rc);

			rc = mdo_declare_xattr_set(env, obj, buf,
						   XATTR_NAME_ACL_ACCESS, 0,
						   handle);
			if (rc)
				return rc;
		}
	}
#endif

	/*
	 * any enabled operation can cause a new record to the changelog,
	 * see mdd_attr_set_changelog() for the details above.
	 */
	if (mdd_changelog_enabled(env, mdd, mask = CL_TRUNC) ||
	    mdd_changelog_enabled(env, mdd, mask = CL_SETATTR) ||
	    mdd_changelog_enabled(env, mdd, mask = CL_MTIME) ||
	    mdd_changelog_enabled(env, mdd, mask = CL_CTIME) ||
	    mdd_changelog_enabled(env, mdd, mask = CL_ATIME))
		rc = mdd_declare_changelog_store(env, mdd, mask, NULL,
						 NULL, handle);

	return rc;
}

/*
 * LU-3671
 * LU-7239
 *
 * permission changes may require sync operation, to mitigate performance
 * impact, only do this for dir and when permission is reduced.
 *
 * For regular files, version is updated with permission change (see VBR), async
 * permission won't cause any issue, while missing permission change on
 * directory may affect accessibility of other objects after recovery.
 */
static inline bool permission_needs_sync(const struct lu_attr *old,
					 const struct lu_attr *new)
{
	if (!S_ISDIR(old->la_mode))
		return false;

	if (new->la_valid & LA_UID && old->la_uid != new->la_uid)
		return true;

	if (new->la_valid & LA_GID && old->la_gid != new->la_gid)
		return true;

	if (new->la_valid & LA_MODE) {
		/* turned on sticky bit */
		if (!(old->la_mode & S_ISVTX) && (new->la_mode & S_ISVTX))
			return true;

		/* set-GID has no impact on what is allowed, not checked */

		/* turned off setuid bit, or one of rwx for someone */
		if (((new->la_mode & old->la_mode) & (0777 | S_ISUID)) !=
		     (old->la_mode & (0777 | S_ISUID)))
			return true;
	}

	return false;
}

static inline __u64 mdd_lmm_dom_size(void *buf)
{
	struct lov_mds_md *lmm = buf;
	struct lov_comp_md_v1 *comp_v1;
	struct lov_mds_md *v1;
	__u32 off;

	if (lmm == NULL)
		return 0;

	if (le32_to_cpu(lmm->lmm_magic) != LOV_MAGIC_COMP_V1)
		return 0;

	comp_v1 = (struct lov_comp_md_v1 *)lmm;
	off = le32_to_cpu(comp_v1->lcm_entries[0].lcme_offset);
	v1 = (struct lov_mds_md *)((char *)comp_v1 + off);

	/* DoM entry is the first entry always */
	if (lov_pattern(le32_to_cpu(v1->lmm_pattern)) & LOV_PATTERN_MDT)
		return le64_to_cpu(comp_v1->lcm_entries[0].lcme_extent.e_end);

	return 0;
}

/* each mirror can start with a DoM component, not only the first one */
static bool mdd_lmm_has_dom(const struct lu_buf *buf)
{
	struct lov_comp_md_v1 *lcm = buf->lb_buf;
	struct lov_mds_md *v1;
	__u32 off;
	int count;
	int i;

	if (!lcm || buf->lb_len < sizeof(*lcm) ||
	    le32_to_cpu(lcm->lcm_magic) != LOV_MAGIC_COMP_V1)
		return false;

	count = le16_to_cpu(lcm->lcm_entry_count);
	/* without mirrors only the first component can be DoM */
	if (!lcm->lcm_mirror_count)
		count = min(count, 1);

	for (i = 0; i < count; i++) {
		if (offsetof(typeof(*lcm), lcm_entries[i + 1]) > buf->lb_len)
			break;
		off = le32_to_cpu(lcm->lcm_entries[i].lcme_offset);
		if (off + sizeof(*v1) > buf->lb_len)
			continue;
		v1 = (struct lov_mds_md *)((char *)lcm + off);
		if (le32_to_cpu(v1->lmm_magic) == LOV_MAGIC_FOREIGN)
			continue;
		if (lov_pattern(le32_to_cpu(v1->lmm_pattern)) & LOV_PATTERN_MDT)
			return true;
	}

	return false;
}

/* set attr and LOV EA at once, return updated attr */
int mdd_attr_set(const struct lu_env *env, struct md_object *obj,
		 const struct md_attr *ma)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	struct mdd_device *mdd = mdo2mdd(obj);
	struct thandle *handle = NULL;
	struct lu_attr *la_copy = &mdd_env_info(env)->mdi_la_for_fix;
	struct lu_attr *attr = MDD_ENV_VAR(env, cattr);
	const struct lu_attr *la = &ma->ma_attr;
	struct lu_ucred  *uc;
	struct lquota_id_info qi;
	bool quota_reserved = false;
	bool chrgrp_by_unprivileged_user = false;
	int rc;

	ENTRY;

	/* we do not use ->attr_set() for LOV/HSM EA any more */
	LASSERT((ma->ma_valid & MA_LOV) == 0);
	LASSERT((ma->ma_valid & MA_HSM) == 0);

	rc = mdd_la_get(env, mdd_obj, attr);
	if (rc)
		RETURN(rc);

	*la_copy = ma->ma_attr;
	mdd_write_lock(env, mdd_obj, DT_TGT_CHILD);
	rc = mdd_fix_attr(env, mdd_obj, attr, la_copy, ma);
	mdd_write_unlock(env, mdd_obj);
	if (rc)
		RETURN(rc);

	/* no need to setattr anymore */
	if (la_copy->la_valid == 0) {
		CDEBUG(D_INODE,
		       "%s: no valid attribute on "DFID", previous was %#llx\n",
		       mdd_obj_dev_name(mdd_obj),
		       PFID(mdd_object_fid(mdd_obj)), la->la_valid);

		RETURN(0);
	}

	uc = lu_ucred_check(env);
	memset(&qi, 0, sizeof(qi));
	if (S_ISREG(attr->la_mode) && la->la_valid & LA_GID &&
	    la->la_gid != attr->la_gid && uc != NULL && uc->uc_fsuid != 0) {
		CDEBUG(D_QUOTA, "%s: reserve quota for changing group: gid=%u size=%llu\n",
		       mdd2obd_dev(mdd)->obd_name, la->la_gid, la->la_size);

		if (la->la_valid & LA_BLOCKS)
			qi.lqi_space = la->la_blocks << 9;
		else if (la->la_valid & LA_SIZE)
			qi.lqi_space = la->la_size;
		/* use local attr gotten above */
		else if (attr->la_valid & LA_BLOCKS)
			qi.lqi_space = attr->la_blocks << 9;
		else if (attr->la_valid & LA_SIZE)
			qi.lqi_space = attr->la_size;

		if (qi.lqi_space > 0) {
			qi.lqi_id.qid_gid = la->la_gid;
			qi.lqi_type = GRPQUOTA;
			qi.lqi_space = stoqb(qi.lqi_space);
			qi.lqi_is_blk = true;
			rc = dt_reserve_or_free_quota(env, mdd->mdd_bottom,
						      &qi);

			if (rc) {
				CDEBUG(D_QUOTA, "%s: failed to reserve quota for gid %d size %llu\n",
				       mdd2obd_dev(mdd)->obd_name,
				       la->la_gid, qi.lqi_space);

				GOTO(out, rc);
			}

			quota_reserved = true;
		}

		chrgrp_by_unprivileged_user = true;

		/* Flush the possible existing client setattr requests to OSTs
		 * to keep the order with the current setattr operation that
		 * will be sent directly to OSTs. see LU-5152
		 *
		 * LU-11303 disable sync as this is too heavyweight.
		 * This should be replaced with a sync only for the object
		 * being modified here, not the whole filesystem.
		   rc = dt_sync(env, mdd->mdd_child);
		   if (rc)
			GOTO(out, rc);
		 */
	}

	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle)) {
		rc = PTR_ERR(handle);
		handle = NULL;

		GOTO(out, rc);
	}

	rc = mdd_declare_attr_set(env, mdd, mdd_obj, la_copy, handle);
	if (rc)
		GOTO(out, rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		GOTO(out, rc);

	if (!chrgrp_by_unprivileged_user && mdd->mdd_sync_permission &&
	    permission_needs_sync(attr, la))
		handle->th_sync = 1;

	if (la->la_valid & (LA_MTIME | LA_CTIME))
		CDEBUG(D_INODE, "setting mtime %llu, ctime %llu\n",
		       la->la_mtime, la->la_ctime);

	mdd_write_lock(env, mdd_obj, DT_TGT_CHILD);

	/* LU-10509: setattr of LA_SIZE should be skipped case of DOM,
	 * otherwise following truncate will do nothing and truncated
	 * data may be read again. This is a quick fix until LU-11033
	 * will be resolved.
	 */
	if (la_copy->la_valid & LA_SIZE) {
		struct lu_buf *lov_buf = mdd_buf_get(env, NULL, 0);

		rc = mdd_stripe_get(env, mdd_obj, lov_buf, XATTR_NAME_LOV);
		if (rc) {
			rc = 0;
		} else {
			if (mdd_lmm_dom_size(lov_buf->lb_buf) > 0)
				la_copy->la_valid &= ~LA_SIZE;
			lu_buf_free(lov_buf);
		}
	}

	if (la_copy->la_valid)
		rc = mdd_attr_set_internal(env, mdd_obj, la_copy, handle, 1);
	mdd_write_unlock(env, mdd_obj);

out:
	if (rc == 0)
		rc = mdd_attr_set_changelog(env, obj, handle, &ma->ma_pfid,
					    la_copy->la_valid);

	if (rc == 0 && quota_reserved) {
		struct thandle *sub_th;

		sub_th = thandle_get_sub_by_dt(env, handle, mdd->mdd_bottom);
		if (unlikely(IS_ERR(sub_th))) {
			qi.lqi_space *= -1;
			dt_reserve_or_free_quota(env, mdd->mdd_bottom, &qi);
		} else {
			sub_th->th_reserved_quota = qi;
		}
	} else if (quota_reserved) {
		qi.lqi_space *= -1;
		dt_reserve_or_free_quota(env, mdd->mdd_bottom, &qi);
	}

	if (handle != NULL)
		rc = mdd_trans_stop(env, mdd, rc, handle);

	return rc;
}

static int mdd_xattr_sanity_check(const struct lu_env *env,
				  struct mdd_object *obj,
				  const struct lu_attr *attr,
				  const char *name)
{
	struct lu_ucred *uc     = lu_ucred_assert(env);

	ENTRY;

	if (attr->la_flags & (LUSTRE_IMMUTABLE_FL | LUSTRE_APPEND_FL))
		RETURN(-EPERM);

	if (strncmp(XATTR_USER_PREFIX, name,
		    sizeof(XATTR_USER_PREFIX) - 1) == 0) {
		/* For sticky directories, only the owner and privileged user
		 * can write attributes.
		 */
		if (S_ISDIR(attr->la_mode) && (attr->la_mode & S_ISVTX) &&
		    (uc->uc_fsuid != attr->la_uid) &&
		    !cap_raised(uc->uc_cap, CAP_FOWNER))
			RETURN(-EPERM);
	} else if (strcmp(name, XATTR_NAME_SOM) != 0 &&
		   (uc->uc_fsuid != attr->la_uid) &&
		   !cap_raised(uc->uc_cap, CAP_FOWNER)) {
		RETURN(-EPERM);
	}

	RETURN(0);
}

/*
 * has_prefix() - Check if a string begins with a given prefix.
 * @str: String to check
 * @prefix:  Substring to check at the beginning of @str
 *
 * Return %true/%false whether the condition is verified.
 */
static inline bool has_prefix(const char *str, const char *prefix)
{
	return strncmp(prefix, str, strlen(prefix)) == 0;
}

/**
 * mdd_xattr_changelog_type() - Indicate the kind of changelog to store (if any)
 * for a xattr set/del.
 * @env: execution environment
 * @mdd: pointer to metadata object
 * @xattr_name: Full extended attribute name.
 *
 * Return type of changelog to use, or CL_NONE if no changelog is to be emitted
 */
static enum changelog_rec_type
mdd_xattr_changelog_type(const struct lu_env *env, struct mdd_device *mdd,
			 const char *xattr_name)
{
	/* Layout changes systematically recorded */
	if (strcmp(XATTR_NAME_LOV, xattr_name) == 0 ||
	    strcmp(XATTR_LUSTRE_LOV, xattr_name) == 0 ||
	    allowed_lustre_lov(xattr_name))
		return CL_LAYOUT;

	/* HSM information changes systematically recorded */
	if (strcmp(XATTR_NAME_HSM, xattr_name) == 0)
		return CL_HSM;

	/* Avoid logging SOM xattr for every file */
	if (strcmp(XATTR_NAME_SOM, xattr_name) == 0)
		return CL_NONE;

	if (has_prefix(xattr_name, XATTR_USER_PREFIX) ||
	    has_prefix(xattr_name, XATTR_NAME_POSIX_ACL_ACCESS) ||
	    has_prefix(xattr_name, XATTR_NAME_POSIX_ACL_DEFAULT) ||
	    has_prefix(xattr_name, XATTR_TRUSTED_PREFIX) ||
	    has_prefix(xattr_name, XATTR_SECURITY_PREFIX))
		return CL_SETXATTR;

	return CL_NONE;
}

static int mdd_declare_xattr_set(const struct lu_env *env,
				 struct mdd_device *mdd,
				 struct mdd_object *obj,
				 const struct lu_buf *buf,
				 const char *name,
				 int fl, struct thandle *handle)
{
	enum changelog_rec_type type;
	int rc;

	rc = mdo_declare_xattr_set(env, obj, buf, name, fl, handle);
	if (rc)
		return rc;

	type = mdd_xattr_changelog_type(env, mdd, name);
	if (type < 0)
		return 0; /* no changelog to store */

	return mdd_declare_changelog_store(env, mdd, type, NULL, NULL, handle);
}

/*
 * Compare current and future data of HSM EA and add a changelog if needed.
 * @buf: Future HSM EA content.
 *
 * Caller should have write-locked @obj.
 *
 * Return:
 * * %0 if no changelog is needed or changelog was added properly.
 * * %negatibe errno if there was a problem
 */
static int mdd_hsm_update_locked(const struct lu_env *env,
				 struct md_object *obj,
				 const struct lu_buf *buf,
				 struct thandle *handle,
				 enum changelog_rec_flags *clf_flags)
{
	struct mdd_thread_info *info = mdd_env_info(env);
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	struct lu_buf *current_buf;
	struct md_hsm *current_mh;
	struct md_hsm *new_mh;
	int rc;

	ENTRY;
	OBD_ALLOC_PTR(current_mh);
	if (current_mh == NULL)
		RETURN(-ENOMEM);

	/* Read HSM attrs from disk */
	current_buf = lu_buf_check_and_alloc(&info->mdi_xattr_buf,
			min_t(unsigned int,
			      mdd_obj2mdd_dev(mdd_obj)->mdd_dt_conf.ddp_max_ea_size,
			      XATTR_SIZE_MAX));
	rc = mdo_xattr_get(env, mdd_obj, current_buf, XATTR_NAME_HSM);
	rc = lustre_buf2hsm(current_buf->lb_buf, rc, current_mh);
	if (rc < 0 && rc != -ENODATA)
		GOTO(free, rc);
	else if (rc == -ENODATA)
		current_mh->mh_flags = 0;

	/* Map future HSM xattr */
	OBD_ALLOC_PTR(new_mh);
	if (new_mh == NULL)
		GOTO(free, rc = -ENOMEM);
	lustre_buf2hsm(buf->lb_buf, buf->lb_len, new_mh);

	rc = 0;

	/* Flags differ, set flags for the changelog that will be added */
	if (current_mh->mh_flags != new_mh->mh_flags) {
		hsm_set_cl_event(clf_flags, HE_STATE);
		if (new_mh->mh_flags & HS_DIRTY)
			hsm_set_cl_flags(clf_flags, CLF_HSM_DIRTY);
	}

	OBD_FREE_PTR(new_mh);
	EXIT;
free:
	OBD_FREE_PTR(current_mh);
	return rc;
}

static int mdd_object_pfid_replace(const struct lu_env *env,
				   struct mdd_object *o)
{
	struct mdd_device *mdd = mdo2mdd(&o->mod_obj);
	struct thandle *handle;
	int rc;

	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		RETURN(PTR_ERR(handle));

	handle->th_complex = 1;

	/* it doesn't need to track the PFID update via llog, because LFSCK
	 * will repair it even it goes wrong
	 */
	rc = mdd_declare_xattr_set(env, mdd, o, NULL, XATTR_NAME_FID,
				   0, handle);
	if (rc)
		GOTO(out, rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc != 0)
		GOTO(out, rc);

	rc = mdo_xattr_set(env, o, NULL, XATTR_NAME_FID, 0, handle);
	if (rc)
		GOTO(out, rc);

out:
	mdd_trans_stop(env, mdd, rc, handle);
	return rc;
}


static int mdd_declare_xattr_del(const struct lu_env *env,
				 struct mdd_device *mdd,
				 struct mdd_object *obj,
				 const char *name,
				 struct thandle *handle);

static int mdd_xattr_del(const struct lu_env *env, struct md_object *obj,
			 const char *name);

static int mdd_xattr_merge(const struct lu_env *env, struct md_object *md_obj,
			   struct md_object *md_vic, __u16 merge_flags)
{
	struct mdd_device *mdd = mdo2mdd(md_obj);
	struct mdd_object *obj = md2mdd_obj(md_obj);
	struct mdd_object *vic = md2mdd_obj(md_vic);
	struct lu_buf *buf;
	struct lu_buf *buf_vic;
	struct lov_mds_md *lmm;
	struct thandle *handle;
	struct lu_attr *cattr = MDD_ENV_VAR(env, cattr);
	struct lu_attr *tattr = MDD_ENV_VAR(env, tattr);
	bool is_same_projid;
	int fl = LU_XATTR_MERGE |
		 (merge_flags & CD_MERGE_STALE ? LU_XATTR_MERGE_STALE : 0);
	int rc;
	int retried = 0;

	ENTRY;

	rc = mdd_la_get(env, obj, cattr);
	if (rc)
		RETURN(rc);

	rc = mdd_la_get(env, vic, tattr);
	if (rc)
		RETURN(rc);

	is_same_projid = cattr->la_projid == tattr->la_projid;

	if (lu_fid_cmp(mdd_object_fid(obj), mdd_object_fid(vic)) == 0)
		RETURN(-EPERM);
retry:
	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		RETURN(PTR_ERR(handle));

	buf = &mdd_env_info(env)->mdi_buf[0];
	buf_vic = &mdd_env_info(env)->mdi_buf[1];

	if (!is_same_projid) {
		rc = mdd_declare_attr_set(env, mdd, vic, cattr, handle);
		if (rc)
			GOTO(stop, rc);
	}

	/* get EA of victim file */
	memset(buf_vic, 0, sizeof(*buf_vic));
	rc = mdd_stripe_get(env, vic, buf_vic, XATTR_NAME_LOV);
	if (rc < 0) {
		if (rc == -ENODATA)
			rc = 0;
		GOTO(stop, rc);
	}

	/* parse the layout of victim file */
	lmm = buf_vic->lb_buf;
	if (le32_to_cpu(lmm->lmm_magic) != LOV_MAGIC_COMP_V1)
		GOTO(stop, rc = -EINVAL);

	/* save EA of target file for restore */
	memset(buf, 0, sizeof(*buf));
	rc = mdd_stripe_get(env, obj, buf, XATTR_NAME_LOV);
	if (rc < 0)
		GOTO(stop, rc);

	/* Get rid of the layout from victim object */
	rc = mdd_declare_xattr_del(env, mdd, vic, XATTR_NAME_LOV, handle);
	if (rc)
		GOTO(stop, rc);

	rc = mdd_declare_xattr_set(env, mdd, obj, buf_vic, XATTR_NAME_LOV,
				   fl, handle);
	if (rc)
		GOTO(stop, rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc != 0)
		GOTO(stop, rc);

	rc = mdd_write_lock_two_objects(env, obj, vic);
	if (rc)
		GOTO(stop, rc);

	if (!is_same_projid) {
		cattr->la_valid = LA_PROJID;
		rc = mdd_attr_set_internal(env, vic, cattr, handle, 0);
		if (rc)
			GOTO(out, rc);
	}

	rc = mdo_xattr_set(env, obj, buf_vic, XATTR_NAME_LOV, fl, handle);
	if (rc)
		GOTO(out, rc);

	rc = mdo_xattr_del(env, vic, XATTR_NAME_LOV, handle);
	if (rc)
		GOTO(out_restore, rc);

	(void)mdd_changelog_data_store(env, mdd, CL_LAYOUT, 0, obj, handle,
				       NULL);
	(void)mdd_changelog_data_store(env, mdd, CL_LAYOUT, 0, vic, handle,
				       NULL);

out_restore:
	if (rc) {
		int rc2 = mdo_xattr_set(env, obj, buf, XATTR_NAME_LOV,
					LU_XATTR_REPLACE, handle);
		if (rc2)
			CERROR("%s: failed rollback of "DFID" layout: file state unknown: rc = %d\n",
			       mdd_obj_dev_name(obj),
			       PFID(mdd_object_fid(obj)), rc2);
	}

out:
	mdd_write_unlock_two_objects(env, obj, vic);
stop:
	mdd_trans_stop(env, mdd, rc, handle);
	lu_buf_free(buf);
	lu_buf_free(buf_vic);

	/**
	 * -EAGAIN means transaction execution phase detect the layout
	 * has been changed by others.
	 */
	if (!rc)
		(void) mdd_object_pfid_replace(env, obj);
	else if (rc == -EAGAIN && retried++ < MAX_TRANS_RETRIED)
		GOTO(retry, retried);

	RETURN(rc);
}

/* Data and parity mirrors of an EC layout are joined by a bidirectional link:
 * each component's lcme_mirror_link_id holds the mirror id of its counterpart
 * (resolved by lod_bind_data_parity()).  These helpers read and clear that
 * link in the on-disk (little-endian) layout.
 */
static inline __u16 mdd_lcme_link_id(const struct lov_comp_md_entry_v1 *entry)
{
	return lcme_timestamp_id_unpack(le64_to_cpu(entry->lcme_time_and_id));
}

static inline void mdd_lcme_clear_link_id(struct lov_comp_md_entry_v1 *entry)
{
	__u64 tai = le64_to_cpu(entry->lcme_time_and_id);

	entry->lcme_time_and_id = cpu_to_le64(
		lcme_timestamp_and_id_pack(lcme_timestamp_time_unpack(tai), 0));
	/* Data without its parity mirror uses plain stripe allocation. */
	if (!(le32_to_cpu(entry->lcme_flags) & LCME_FL_PARITY)) {
		entry->lcme_dstripe_count = 0;
		entry->lcme_cstripe_count = 0;
		entry->lcme_ec_version = LCME_EC_NONE;
	}
}

/**
 * mdd_ec_pair_linked() - Checks that @link_id and @mirror_id form an EC pair.
 * @comp_v1: mirrored layout
 * @comp_cnt: number of components in @comp_v1
 * @link_id: mirror id claimed as the parity counterpart of @mirror_id
 * @mirror_id: mirror id of the mirror being split
 *
 * A link that fails this test is stale: an MDS without the link clearing
 * below leaves one behind whenever it splits a mirror, and
 * lod_declare_layout_merge() hands out mirror ids as max + 1, so the id can
 * be reused.  Co-splitting on a stale link would drag an unrelated mirror
 * into the victim, or count a mirror that does not exist and understate
 * lcm_mirror_count in the remaining layout.
 *
 * Return:
 * * %true if @link_id names an EC mirror in @comp_v1 that links to @mirror_id.
 * * %false otherwise
 */
static bool mdd_ec_pair_linked(const struct lov_comp_md_v1 *comp_v1,
			       __u16 comp_cnt, __u16 link_id, __u16 mirror_id)
{
	const struct lov_comp_md_entry_v1 *entry;
	bool found = false;
	int i;

	for (i = 0; i < comp_cnt; i++) {
		entry = &comp_v1->lcm_entries[i];
		if (mirror_id_of(le32_to_cpu(entry->lcme_id)) != link_id)
			continue;
		if (!(le32_to_cpu(entry->lcme_flags) & LCME_FL_PARITY))
			return false;
		if (mdd_lcme_link_id(entry) != mirror_id)
			return false;
		found = true;
	}

	return found;
}

/**
 * mdd_split_ea() - Extract a mirror, and its EC parity mirror, from a layout.
 * @obj: object the layout belongs to, for error reporting
 * @comp_v1: mirrored layout
 * @mirror_id: the mirror with mirror_id to be extracted
 * @buf: store the layout excluding the extracted mirrors, caller free the
 * buffer we allocated in this function [out]
 * @buf_vic: store the extracted layout, caller free the buffer we allocated in
 * this function [out]
 * @has_victim: the extracted layout is handed to a victim file rather than
 * being destroyed
 *
 * A data mirror joined to an EC parity mirror is extracted together with it,
 * so @buf_vic can hold two mirrors.  Splitting a parity mirror directly never
 * drags its data mirror along.  Links naming a mirror that ended up on the
 * other side are cleared in both layouts.  The victim keeps only
 * LCME_INTERNAL_COMP_FLAGS, and its parity mirror is marked
 * LCME_FL_STALE unless the pair was in sync on the source.
 *
 * Return:
 * * %0 on success
 * * %-EINVAL if the split would leave no mirror, or no data mirror, behind,
 * or would move a parity mirror on its own into a victim file
 * * %-ENOMEM if a layout buffer could not be allocated
 */
static int mdd_split_ea(struct mdd_object *obj,
			struct lov_comp_md_v1 *comp_v1, __u16 mirror_id,
			struct lu_buf *buf, struct lu_buf *buf_vic,
			bool has_victim)
{
	struct lov_comp_md_v1 *comp_rem;
	struct lov_comp_md_v1 *comp_vic;
	struct lov_comp_md_entry_v1 *entry;
	struct lov_comp_md_entry_v1 *entry_rem;
	struct lov_comp_md_entry_v1 *entry_vic;
	__u16 mirror_cnt;
	__u16 comp_cnt, vic_comp_cnt = 0;
	__u16 parity_id = 0;
	__u16 mirrors_split = 1;
	__u16 link_id = 0;
	__u32 vic_flag_mask = LCME_INTERNAL_COMP_FLAGS;
	bool target_found = false;
	bool target_is_parity = false;
	bool target_pccro = false;
	bool target_stale = false;
	bool parity_stale = false;
	bool data_remains = false;
	bool vic_parity_stale = false;
	int lmm_size, lmm_size_vic = 0;
	int rc;
	int i, j, k;
	int offset, offset_rem, offset_vic;

	mirror_cnt = le16_to_cpu(comp_v1->lcm_mirror_count) + 1;
	/* comp_v1 should contains more than 1 mirror */
	if (mirror_cnt <= 1)
		return -EINVAL;
	comp_cnt = le16_to_cpu(comp_v1->lcm_entry_count);
	lmm_size = le32_to_cpu(comp_v1->lcm_size);

	/* Locate the target mirror and read its EC pairing. */
	for (i = 0; i < comp_cnt; i++) {
		entry = &comp_v1->lcm_entries[i];
		if (mirror_id_of(le32_to_cpu(entry->lcme_id)) != mirror_id)
			continue;
		target_found = true;
		if (le32_to_cpu(entry->lcme_flags) & LCME_FL_PARITY)
			target_is_parity = true;
		if (le32_to_cpu(entry->lcme_size) >=
		    sizeof(struct lov_foreign_md)) {
			struct lov_foreign_md *lfm;
			__u32 type;

			lfm = (void *)comp_v1 +
			      le32_to_cpu(entry->lcme_offset);
			type = le32_to_cpu(lfm->lfm_type);
			if (le32_to_cpu(lfm->lfm_magic) == LOV_MAGIC_FOREIGN &&
			    (type == LU_FOREIGN_TYPE_PCCRO ||
			     (lov_hsm_type_supported(type) &&
			      le32_to_cpu(lfm->lfm_flags) & HS_PCCRO)))
				target_pccro = true;
		}
		if (!link_id)
			link_id = mdd_lcme_link_id(entry);
	}
	if (!target_found)
		return -EINVAL;

	/* Splitting a data mirror co-splits its paired parity mirror so the
	 * parity is never stranded without data.  Splitting a parity mirror
	 * directly never drags its data mirror along.
	 */
	if (!target_is_parity && link_id &&
	    mdd_ec_pair_linked(comp_v1, comp_cnt, link_id, mirror_id)) {
		parity_id = link_id;
		mirrors_split = 2;
	}

	for (i = 0; i < comp_cnt; i++) {
		struct lov_mds_md *lmm;
		__u16 mid;

		entry = &comp_v1->lcm_entries[i];
		mid = mirror_id_of(le32_to_cpu(entry->lcme_id));
		if (mid == mirror_id || (parity_id && mid == parity_id)) {
			vic_comp_cnt++;
			if (le32_to_cpu(entry->lcme_flags) & LCME_FL_STALE) {
				if (mid == mirror_id)
					target_stale = true;
				else
					parity_stale = true;
			}
			lmm_size_vic += sizeof(*entry);
			lmm_size_vic += le32_to_cpu(entry->lcme_size);
			continue;
		}

		/* a foreign mirror, e.g. for HSM, holds no data in Lustre */
		lmm = (struct lov_mds_md *)((char *)comp_v1 +
					    le32_to_cpu(entry->lcme_offset));
		if (!(le32_to_cpu(entry->lcme_flags) & LCME_FL_PARITY) &&
		    le32_to_cpu(lmm->lmm_magic) != LOV_MAGIC_FOREIGN)
			data_remains = true;
	}

	if (mirrors_split >= mirror_cnt) {
		rc = -EINVAL;
		CERROR("%s: cannot split all %u mirrors of "DFID": rc = %d\n",
		       mdd_obj_dev_name(obj), mirror_cnt,
		       PFID(mdd_object_fid(obj)), rc);
		return rc;
	}

	if (!data_remains) {
		rc = -EINVAL;
		CERROR("%s: cannot split the only data mirror %u of "DFID": rc = %d\n",
		       mdd_obj_dev_name(obj), mirror_id,
		       PFID(mdd_object_fid(obj)), rc);
		return rc;
	}

	/* A file holding only a parity mirror cannot be read, so refuse to
	 * hand one to a victim file even if the client did not.  Destroying
	 * it is still allowed, except from a client old enough to route
	 * 'lfs mirror delete' through a volatile victim.
	 */
	if (has_victim && target_is_parity) {
		rc = -EINVAL;
		CDEBUG(D_LAYOUT,
		       "%s: cannot split parity mirror %u of "DFID" into a file of its own: rc = %d\n",
		       mdd_obj_dev_name(obj), mirror_id,
		       PFID(mdd_object_fid(obj)), rc);
		return rc;
	}

	/* The victim's data mirror is its only copy, so it defines the file
	 * content and must be in-sync: a stale one leaves the victim unusable,
	 * since lod_parse_striping() rejects an all-stale layout with -EPERM
	 * and an in-sync parity mirror as the primary gives -EUCLEAN.  The
	 * parity matches that data only if the pair was fully in-sync on the
	 * source, so mark it stale otherwise and let `lfs mirror resync`
	 * rebuild it.
	 */
	vic_parity_stale = target_stale || parity_stale;

	lu_buf_alloc(buf, lmm_size - lmm_size_vic);
	if (!buf->lb_buf)
		return -ENOMEM;

	lu_buf_alloc(buf_vic, sizeof(*comp_vic) + lmm_size_vic);
	if (!buf_vic->lb_buf) {
		lu_buf_free(buf);
		return -ENOMEM;
	}

	comp_rem = (struct lov_comp_md_v1 *)buf->lb_buf;
	comp_vic = (struct lov_comp_md_v1 *)buf_vic->lb_buf;

	memcpy(comp_rem, comp_v1, sizeof(*comp_v1));
	comp_rem->lcm_mirror_count = cpu_to_le16(mirror_cnt - 1 - mirrors_split);
	comp_rem->lcm_entry_count = cpu_to_le16(comp_cnt - vic_comp_cnt);
	comp_rem->lcm_size = cpu_to_le32(lmm_size - lmm_size_vic);
	if (target_pccro)
		comp_rem->lcm_flags = cpu_to_le16(
			le16_to_cpu(comp_rem->lcm_flags) & ~LCM_FL_PCC_RDONLY);
	if (!comp_rem->lcm_mirror_count)
		comp_rem->lcm_flags = cpu_to_le16(
			le16_to_cpu(comp_rem->lcm_flags) & ~LCM_FL_FLR_MASK);

	memset(comp_vic, 0, sizeof(*comp_v1));
	comp_vic->lcm_magic = cpu_to_le32(LOV_MAGIC_COMP_V1);
	if (parity_id) {
		/* victim has data + parity mirrors: FLR with 2 mirrors */
		comp_vic->lcm_mirror_count = cpu_to_le16(1);
		comp_vic->lcm_flags = cpu_to_le16(LCM_FL_RDONLY);
	} else {
		comp_vic->lcm_mirror_count = 0;
		comp_vic->lcm_flags = 0;
	}
	comp_vic->lcm_entry_count = cpu_to_le16(vic_comp_cnt);
	comp_vic->lcm_size = cpu_to_le32(lmm_size_vic + sizeof(*comp_vic));
	/* The victim inherits the source's objects, which carry the source's
	 * layout version in their filter_fid.  Starting the victim's layout
	 * generation from zero would make every designated-mirror write it
	 * later issues (`lfs mirror resync`) look older than its own objects,
	 * and ofd_verify_layout_version() would reject them with -ESTALE.
	 */
	comp_vic->lcm_layout_gen = comp_v1->lcm_layout_gen;

	offset = sizeof(*comp_v1) + sizeof(*entry) * comp_cnt;
	offset_rem = sizeof(*comp_rem) +
		     sizeof(*entry_rem) * (comp_cnt - vic_comp_cnt);
	offset_vic = sizeof(*comp_vic) + sizeof(*entry_vic) * vic_comp_cnt;
	for (i = j = k = 0; i < comp_cnt; i++) {
		struct lov_mds_md *lmm, *lmm_dst;
		bool vic = false;
		__u16 mid;

		entry = &comp_v1->lcm_entries[i];
		entry_vic = &comp_vic->lcm_entries[j];
		entry_rem = &comp_rem->lcm_entries[k];

		mid = mirror_id_of(le32_to_cpu(entry->lcme_id));
		if (mid == mirror_id || (parity_id && mid == parity_id))
			vic = true;

		/* copy component entry */
		if (vic) {
			memcpy(entry_vic, entry, sizeof(*entry));
			entry_vic->lcme_flags &= cpu_to_le32(vic_flag_mask);
			if (vic_parity_stale && parity_id && mid == parity_id)
				entry_vic->lcme_flags |=
					cpu_to_le32(LCME_FL_STALE);
			entry_vic->lcme_offset = cpu_to_le32(offset_vic);
			/* If the paired mirror stays behind (a direct parity
			 * split, or a data mirror whose link is stale) the
			 * link to it now dangles -- drop it.
			 */
			if (!parity_id)
				mdd_lcme_clear_link_id(entry_vic);
			j++;
		} else {
			__u16 lid;

			memcpy(entry_rem, entry, sizeof(*entry));
			entry_rem->lcme_offset = cpu_to_le32(offset_rem);
			/* Drop links pointing at a mirror that was split out */
			lid = mdd_lcme_link_id(entry_rem);
			if (lid == mirror_id || (parity_id && lid == parity_id))
				mdd_lcme_clear_link_id(entry_rem);
			k++;
		}

		lmm = (struct lov_mds_md *)((char *)comp_v1 + offset);
		if (vic)
			lmm_dst = (struct lov_mds_md *)
					((char *)comp_vic + offset_vic);
		else
			lmm_dst = (struct lov_mds_md *)
					((char *)comp_rem + offset_rem);

		/* copy component entry blob */
		memcpy(lmm_dst, lmm, le32_to_cpu(entry->lcme_size));

		/* blob offset advance */
		offset += le32_to_cpu(entry->lcme_size);
		if (vic)
			offset_vic += le32_to_cpu(entry->lcme_size);
		else
			offset_rem += le32_to_cpu(entry->lcme_size);
	}

	return 0;
}

static int mdd_xattr_split(const struct lu_env *env, struct md_object *md_obj,
			   struct md_rejig_data *mrd)
{
	struct mdd_device *mdd = mdo2mdd(md_obj);
	struct mdd_object *obj = md2mdd_obj(md_obj);
	struct mdd_object *vic = NULL;
	struct lu_buf *buf;
	struct lu_buf *buf_save;
	struct lu_buf *buf_vic;
	struct lov_comp_md_v1 *lcm;
	struct thandle *handle;
	int rc;
	bool drop_dom = false;
	int retried = 0;

	ENTRY;

	/**
	 * NULL @mrd_obj means mirror deleting, and use NULL vic to indicate
	 * mirror deleting
	 */
	if (mrd->mrd_obj)
		vic = md2mdd_obj(mrd->mrd_obj);

retry:
	buf = &mdd_env_info(env)->mdi_buf[0];
	buf_save = &mdd_env_info(env)->mdi_buf[1];
	buf_vic = &mdd_env_info(env)->mdi_buf[2];

	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		RETURN(PTR_ERR(handle));

	/* get EA of mirrored file */
	memset(buf_save, 0, sizeof(*buf));
	rc = mdd_stripe_get(env, obj, buf_save, XATTR_NAME_LOV);
	if (rc < 0)
		GOTO(stop, rc);

	lcm = buf_save->lb_buf;
	if (le32_to_cpu(lcm->lcm_magic) != LOV_MAGIC_COMP_V1)
		GOTO(stop, rc = -EINVAL);

	/**
	 * Extract the mirror with specified mirror id, and store the splitted
	 * mirror layout to the victim buffer.
	 */
	memset(buf, 0, sizeof(*buf));
	memset(buf_vic, 0, sizeof(*buf_vic));
	rc = mdd_split_ea(obj, lcm, mrd->mrd_mirror_id, buf, buf_vic,
			  vic != NULL);
	if (rc < 0)
		GOTO(stop, rc);
	/**
	 * @buf stores layout w/o the specified mirror, @buf_vic stores the
	 * splitted mirror
	 */

	/* All DoM components of a file share the data in its MDT inode. A
	 * victim that keeps a DoM mirror would get none of that data, and the
	 * data can be dropped only when no remaining mirror has DoM.
	 */
	drop_dom = false;
	if (mdd_lmm_has_dom(buf_vic)) {
		if (vic && !mdd_is_volatile_obj(vic)) {
			rc = -EOPNOTSUPP;
			CDEBUG(D_LAYOUT,
			       "%s: cannot split DoM mirror %u of "DFID" to "DFID": rc = %d\n",
			       mdd_obj_dev_name(obj), mrd->mrd_mirror_id,
			       PFID(mdd_object_fid(obj)),
			       PFID(mdd_object_fid(vic)), rc);
			GOTO(stop, rc);
		}
		drop_dom = !mdd_lmm_has_dom(buf);
	}

	if (vic) {
		/**
		 * non delete mirror split
		 *
		 * declare obj set remaining layout in @buf, will set obj's
		 * in-memory layout
		 */
		rc = mdd_declare_xattr_set(env, mdd, obj, buf, XATTR_NAME_LOV,
					   LU_XATTR_SPLIT, handle);
		if (rc)
			GOTO(stop, rc);

		/* declare vic set splitted layout in @buf_vic */
		rc = mdd_declare_xattr_set(env, mdd, vic, buf_vic,
					   XATTR_NAME_LOV, LU_XATTR_SPLIT,
					   handle);
		if (rc)
			GOTO(stop, rc);
	} else {
		/* Declare the split first: it bumps the layout generation,
		 * and lod_save_layout_gen_intrans() rejects a second LOV
		 * declaration on obj once the generation changed.
		 */
		rc = mdd_declare_xattr_set(env, mdd, obj, buf,
					   XATTR_NAME_LOV, LU_XATTR_SPLIT,
					   handle);
		if (rc)
			GOTO(stop, rc);

		/**
		 * declare delete mirror objects in @buf_vic, will change obj's
		 * in-memory layout
		 */
		rc = mdd_declare_xattr_set(env, mdd, obj, buf_vic,
					   XATTR_NAME_LOV, LU_XATTR_PURGE,
					   handle);
		if (rc)
			GOTO(stop, rc);
	}

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		GOTO(stop, rc);

	rc = mdd_write_lock_two_objects(env, obj, vic);
	if (rc)
		GOTO(stop, rc);

	/* set obj's layout in @buf */
	rc = mdo_xattr_set(env, obj, buf, XATTR_NAME_LOV, LU_XATTR_SPLIT,
			   handle);
	if (rc)
		GOTO(unlock, rc);

	if (vic) {
		/* set vic's layout in @buf_vic */
		rc = mdo_xattr_set(env, vic, buf_vic, XATTR_NAME_LOV,
				   LU_XATTR_CREATE, handle);
		if (rc)
			GOTO(out_restore, rc);
	} else {
		/* delete mirror objects */
		rc = mdo_xattr_set(env, obj, buf_vic, XATTR_NAME_LOV,
				   LU_XATTR_PURGE, handle);
		if (rc)
			GOTO(out_restore, rc);
	}

	rc = mdd_changelog_data_store(env, mdd, CL_LAYOUT, 0, obj, handle,
				      NULL);
	if (rc)
		GOTO(out_restore, rc);

	if (vic) {
		rc = mdd_changelog_data_store(env, mdd, CL_LAYOUT, 0, vic,
					      handle, NULL);
		if (rc)
			GOTO(out_restore, rc);
	}

out_restore:
	if (rc) {
		/* restore obj's in-memory and on-disk layout */
		int rc2 = mdo_xattr_set(env, obj, buf_save, XATTR_NAME_LOV,
					LU_XATTR_REPLACE, handle);
		if (rc2)
			CERROR("%s: failed rollback "DFID" layout: file state unknown: rc = %d\n",
			       mdd_obj_dev_name(obj),
			       PFID(mdd_object_fid(obj)), rc);
	}

unlock:
	mdd_write_unlock_two_objects(env, obj, vic);
stop:
	rc = mdd_trans_stop(env, mdd, rc, handle);

	/* Truncate local DOM data if all went well */
	if (!rc && drop_dom)
		mdd_dom_fixup(env, mdd, obj, NULL);

	lu_buf_free(buf_save);
	lu_buf_free(buf);
	lu_buf_free(buf_vic);

	/**
	 * -EAGAIN means transaction execution phase detect the layout
	 * has been changed by others.
	 */
	if (!rc)
		(void) mdd_object_pfid_replace(env, obj);
	else if (rc == -EAGAIN && retried++ < MAX_TRANS_RETRIED)
		GOTO(retry, retried);

	RETURN(rc);
}

static int mdd_layout_merge_allowed(const struct lu_env *env,
				    struct md_object *target,
				    struct md_object *victim)
{
	struct mdd_object *o1 = md2mdd_obj(target);
	int rc = 0;

	/* cannot extend directory's LOVEA */
	if (S_ISDIR(mdd_object_type(o1))) {
		rc = -EISDIR;
		CERROR("%s: Don't extend directory's LOVEA, just set it: rc = %d\n",
		       mdd_obj_dev_name(o1), rc);
		RETURN(rc);
	}

	RETURN(rc);
}

/*
 * The caller should guarantee to update the object ctime
 * after xattr_set if needed.
 */
static int mdd_xattr_set(const struct lu_env *env, struct md_object *obj,
			 const struct lu_buf *buf, const char *name,
			 int fl)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	struct lu_attr *attr = MDD_ENV_VAR(env, cattr);
	struct mdd_device *mdd = mdo2mdd(obj);
	struct thandle *handle;
	enum changelog_rec_type	 cl_type;
	enum changelog_rec_flags clf_flags = 0;
	int retried = 0;
	int rc;

	ENTRY;

retry:
	rc = mdd_la_get(env, mdd_obj, attr);
	if (rc)
		RETURN(rc);

	rc = mdd_xattr_sanity_check(env, mdd_obj, attr, name);
	if (rc)
		RETURN(rc);

	if (strcmp(name, XATTR_LUSTRE_LOV) == 0 &&
	    (fl == LU_XATTR_MERGE || fl == LU_XATTR_SPLIT)) {
		struct md_rejig_data *mrd = buf->lb_buf;
		struct md_object *victim = mrd->mrd_obj;

		if (buf->lb_len != sizeof(*mrd))
			RETURN(-EINVAL);


		if (fl == LU_XATTR_MERGE) {
			rc = mdd_layout_merge_allowed(env, obj, victim);
			if (rc)
				RETURN(rc);
			/* merge layout of victim as a mirror of obj's. */
			rc = mdd_xattr_merge(env, obj, victim,
					     mrd->mrd_merge_flags);
		} else {
			rc = mdd_xattr_split(env, obj, mrd);
		}
		RETURN(rc);
	}

	if (strcmp(name, XATTR_NAME_ACL_ACCESS) == 0 ||
	    strcmp(name, XATTR_NAME_ACL_DEFAULT) == 0) {
		struct posix_acl *acl;

		/* user set empty ACL, this should be treated as removing ACL */
		acl = posix_acl_from_xattr(&init_user_ns, buf->lb_buf,
					   buf->lb_len);
		if (IS_ERR(acl))
			RETURN(PTR_ERR(acl));
		if (acl == NULL) {
			rc = mdd_xattr_del(env, obj, name);
			RETURN(rc);
		}
		posix_acl_release(acl);
	}

	if (!strcmp(name, XATTR_NAME_ACL_ACCESS)) {
		rc = mdd_acl_set(env, mdd_obj, attr, buf, fl);
		RETURN(rc);
	}

	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		RETURN(PTR_ERR(handle));

	rc = mdd_declare_xattr_set(env, mdd, mdd_obj, buf, name, fl, handle);
	if (rc)
		GOTO(stop, rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		GOTO(stop, rc);

	mdd_write_lock(env, mdd_obj, DT_TGT_CHILD);

	if (strcmp(XATTR_NAME_HSM, name) == 0) {
		rc = mdd_hsm_update_locked(env, obj, buf, handle, &clf_flags);
		if (rc)
			GOTO(out_unlock, rc);
	}

	rc = mdo_xattr_set(env, mdd_obj, buf, name, fl, handle);
out_unlock:
	mdd_write_unlock(env, mdd_obj);
	if (rc)
		GOTO(stop, rc);

	cl_type = mdd_xattr_changelog_type(env, mdd, name);
	if (cl_type != CL_NONE)
		rc = mdd_changelog_data_store_xattr(env, mdd, cl_type,
						    clf_flags, mdd_obj, name,
						    handle);

stop:
	rc = mdd_trans_stop(env, mdd, rc, handle);

	/**
	 * -EAGAIN means transaction execution phase detect the layout
	 * has been changed by others.
	 */
	if (rc == -EAGAIN && retried++ < MAX_TRANS_RETRIED)
		GOTO(retry, retried);

	/* the components of a file without mirrors were renumbered as
	 * mirror 1, so update the component id of their objects, as a
	 * merge does
	 */
	if (!rc && S_ISREG(mdd_object_type(mdd_obj)) &&
	    strcmp(name, XATTR_LUSTRE_LOV".extend") == 0)
		(void) mdd_object_pfid_replace(env, mdd_obj);

	RETURN(rc);
}

static int mdd_declare_xattr_del(const struct lu_env *env,
				 struct mdd_device *mdd,
				 struct mdd_object *obj,
				 const char *name,
				 struct thandle *handle)
{
	enum changelog_rec_type type;
	int rc;

	rc = mdo_declare_xattr_del(env, obj, name, handle);
	if (rc)
		return rc;

	type = mdd_xattr_changelog_type(env, mdd, name);
	if (type < 0)
		return 0; /* no changelog to store */

	return mdd_declare_changelog_store(env, mdd, type, NULL, NULL, handle);
}

/*
 * The caller should guarantee to update the object ctime
 * after xattr_set if needed.
 */
static int mdd_xattr_del(const struct lu_env *env, struct md_object *obj,
			 const char *name)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	struct lu_attr *attr = MDD_ENV_VAR(env, cattr);
	struct mdd_device *mdd = mdo2mdd(obj);
	struct thandle *handle;
	int rc;

	ENTRY;

	rc = mdd_la_get(env, mdd_obj, attr);
	if (rc)
		RETURN(rc);

	rc = mdd_xattr_sanity_check(env, mdd_obj, attr, name);
	if (rc)
		RETURN(rc);

	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		RETURN(PTR_ERR(handle));

	rc = mdd_declare_xattr_del(env, mdd, mdd_obj, name, handle);
	if (rc)
		GOTO(stop, rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		GOTO(stop, rc);

	mdd_write_lock(env, mdd_obj, DT_TGT_CHILD);
	rc = mdo_xattr_del(env, mdd_obj, name, handle);
	mdd_write_unlock(env, mdd_obj);
	if (rc)
		GOTO(stop, rc);

	if (mdd_xattr_changelog_type(env, mdd, name) < 0)
		GOTO(stop, rc = 0);

	rc = mdd_changelog_data_store_xattr(env, mdd, CL_SETXATTR, 0, mdd_obj,
					    name, handle);

	EXIT;
stop:
	return mdd_trans_stop(env, mdd, rc, handle);
}

/*
 * read lov/lmv EA of an object
 * return the lov/lmv EA in an allocated lu_buf
 */
int mdd_stripe_get(const struct lu_env *env, struct mdd_object *obj,
		   struct lu_buf *lmm_buf, const char *name)
{
	struct lu_buf *buf = &mdd_env_info(env)->mdi_big_buf;
	int rc;

	ENTRY;

	if (buf->lb_buf == NULL) {
		buf = lu_buf_check_and_alloc(buf, 4096);
		if (buf->lb_buf == NULL)
			RETURN(-ENOMEM);
	}

repeat:
	rc = mdo_xattr_get(env, obj, buf, name);
	if (rc == -ERANGE) {
		/* mdi_big_buf is allocated but too small need to increase it */
		buf = lu_buf_check_and_alloc(&mdd_env_info(env)->mdi_big_buf,
					     buf->lb_len * 2);
		if (buf->lb_buf == NULL)
			RETURN(-ENOMEM);
		goto repeat;
	} else if (rc < 0) {
		RETURN(rc);
	} else if (rc == 0) {
		RETURN(-ENODATA);
	}

	lu_buf_alloc(lmm_buf, rc);
	if (lmm_buf->lb_buf == NULL)
		RETURN(-ENOMEM);

	/*
	 * we don't use lmm_buf directly, because we don't know xattr size, so
	 * by using mdi_big_buf we can avoid calling mdo_xattr_get() twice.
	 */
	memcpy(lmm_buf->lb_buf, buf->lb_buf, rc);

	RETURN(0);
}

static int emit_changelog_after_swap_layout(const struct lu_env *env,
					    struct thandle *handle,
					    struct mdd_object *o,
					    struct lu_buf *hsm_buf)
{
	enum changelog_rec_flags flags = 0;
	enum changelog_rec_type type = CL_LAYOUT;
	enum hsm_states hsm_flags;
	struct hsm_attrs *attrs;

	ENTRY;
	/*
	 * Caller always ran fetch_hsm_xattr() first: that allocates lb_buf
	 * before mdo_xattr_get(), so on success and -ENODATA the buffer is
	 * present (zeroed when no xattr). -ENOMEM aborts the swap before
	 * emit is reached.
	 */
	attrs = hsm_buf->lb_buf;
	hsm_flags = le32_to_cpu(attrs->hsm_flags);
	if ((hsm_flags & HS_RELEASED) && !mdd_is_dead_obj(o)) {
		hsm_set_cl_event(&flags, HE_RELEASE);
		type = CL_HSM;
	}

	return mdd_changelog_data_store(env, mdo2mdd(&o->mod_obj), type,
					flags, o, handle, NULL);
}

/*
 *  check if layout swapping between 2 objects is allowed
 *  the rules are:
 *  - only normal FIDs or non-system IGIFs
 *  - same type of objects
 *  - same owner/group (so quotas stay coherent) unless this is HSM
 *    release, or this is a single-stripe swap (SWAP_LAYOUTS_SINGLE_STRIPE,
 *    e.g. admin migrate_stripe) and the caller holds CAP_FOWNER, in which
 *    case root may swap a stripe between files owned by others
 */
static int mdd_layout_swap_allowed(const struct lu_env *env,
				   struct mdd_object *o1,
				   const struct lu_attr *attr1,
				   struct mdd_object *o2,
				   const struct lu_attr *attr2,
				   enum lustre_swap_layouts_flags flags)
{
	const struct lu_fid *fid1, *fid2;
	struct lu_ucred *uc;

	ENTRY;

	fid1 = mdd_object_fid(o1);
	fid2 = mdd_object_fid(o2);

	if (!fid_is_norm(fid1) &&
	    (!fid_is_igif(fid1) || IS_ERR(mdd_links_get(env, o1))))
		RETURN(-EBADF);

	if (!fid_is_norm(fid2) &&
	    (!fid_is_igif(fid2) || IS_ERR(mdd_links_get(env, o2))))
		RETURN(-EBADF);

	if (mdd_object_type(o1) != mdd_object_type(o2)) {
		if (S_ISDIR(mdd_object_type(o1)))
			RETURN(-ENOTDIR);
		if (S_ISREG(mdd_object_type(o1)))
			RETURN(-EISDIR);
		RETURN(-EBADF);
	}

	/* Do not check uid/gid for release since the orphan is created as root
	 */
	if (flags & SWAP_LAYOUTS_MDS_RELEASE)
		RETURN(0);

	if ((attr1->la_uid != attr2->la_uid) ||
	    (attr1->la_gid != attr2->la_gid)) {
		/* Generic swap_layouts still requires matching uid/gid,
		 * even for root, so quotas stay coherent (see sanity 184b).
		 * The single-stripe FID swap used by admin migrate_stripe
		 * (SWAP_LAYOUTS_SINGLE_STRIPE) allows CAP_FOWNER to bypass
		 * this even between two ordinary, differently-owned files:
		 * mdd_swap_layouts() re-chowns the moved OST object(s) to
		 * their new file's uid/gid/projid, so OST quota accounting
		 * stays coherent without requiring the partner to be an
		 * orphan/volatile object.
		 */
		if (!(flags & SWAP_LAYOUTS_SINGLE_STRIPE))
			RETURN(-EPERM);

		uc = lu_ucred_check(env);
		if (uc == NULL || !cap_raised(uc->uc_cap, CAP_FOWNER))
			RETURN(-EPERM);
	}

	RETURN(0);
}

/* XXX To set the proper lmm_oi & lmm_layout_gen when swap layouts, we have to
 *     look into the layout in MDD layer.
 */
int mdd_lmm_oi(struct lov_mds_md *lmm, struct ost_id *oi, bool set)
{
	struct lov_comp_md_v1	*comp_v1;
	struct lov_mds_md	*v1;
	int			 i, ent_count;
	__u32			 off;

	if (le32_to_cpu(lmm->lmm_magic) == LOV_MAGIC_COMP_V1) {
		comp_v1 = (struct lov_comp_md_v1 *)lmm;
		ent_count = le16_to_cpu(comp_v1->lcm_entry_count);

		if (ent_count == 0)
			return -EINVAL;

		if (set) {
			for (i = 0; i < le32_to_cpu(ent_count); i++) {
				off = le32_to_cpu(comp_v1->lcm_entries[i].
						lcme_offset);
				v1 = (struct lov_mds_md *)((char *)comp_v1 +
						off);
				if (le32_to_cpu(v1->lmm_magic) !=
							LOV_MAGIC_FOREIGN)
					v1->lmm_oi = *oi;
			}
		} else {
			int i = 0;

			off = le32_to_cpu(comp_v1->lcm_entries[i].lcme_offset);
			v1 = (struct lov_mds_md *)((char *)comp_v1 + off);
			if (le32_to_cpu(v1->lmm_magic) != LOV_MAGIC_FOREIGN) {
				*oi = v1->lmm_oi;
			} else {
				if (ent_count == 1)
					return -EINVAL;

				i = 1;
				off = le32_to_cpu(
					comp_v1->lcm_entries[i].lcme_offset);
				v1 = (struct lov_mds_md *)((char *)comp_v1 +
							   off);
				if (le32_to_cpu(v1->lmm_magic) ==
							LOV_MAGIC_FOREIGN)
					return -EINVAL;

				*oi = v1->lmm_oi;
			}
		}
	} else if (le32_to_cpu(lmm->lmm_magic) == LOV_MAGIC_V1 ||
		   le32_to_cpu(lmm->lmm_magic) == LOV_MAGIC_V3) {
		if (set)
			lmm->lmm_oi = *oi;
		else
			*oi = lmm->lmm_oi;
	} else {
		return -EINVAL;
	}
	return 0;
}

static int mdd_lmm_gen(struct lov_mds_md *lmm, __u32 *gen, bool get)
{
	struct lov_comp_md_v1 *comp_v1;

	if (le32_to_cpu(lmm->lmm_magic) == LOV_MAGIC_COMP_V1) {
		comp_v1 = (struct lov_comp_md_v1 *)lmm;
		if (get)
			*gen = le32_to_cpu(comp_v1->lcm_layout_gen);
		else
			comp_v1->lcm_layout_gen = cpu_to_le32(*gen);
	} else if (le32_to_cpu(lmm->lmm_magic) == LOV_MAGIC_V1 ||
		   le32_to_cpu(lmm->lmm_magic) == LOV_MAGIC_V3) {
		__u16 tmp_gen = *gen;

		if (get)
			*gen = le16_to_cpu(lmm->lmm_layout_gen);
		else
			lmm->lmm_layout_gen = cpu_to_le16(tmp_gen);
	} else {
		return -EINVAL;
	}
	return 0;
}

static inline int mdd_get_lmm_gen(struct lov_mds_md *lmm, __u32 *gen)
{
	return mdd_lmm_gen(lmm, gen, true);
}

static inline int mdd_set_lmm_gen(struct lov_mds_md *lmm, __u32 *gen)
{
	return mdd_lmm_gen(lmm, gen, false);
}

int mdd_dom_fixup(const struct lu_env *env, struct mdd_device *mdd,
		  struct mdd_object *mo, struct mdd_object *vo)
{
	struct dt_object *dom, *vlt;
	dt_obj_version_t dv = 0;
	struct thandle *th;
	int rc;

	ENTRY;

	if (vo) {
		vlt = dt_object_locate(mdd_object_child(vo), mdd->mdd_bottom);
		if (!vlt)
			GOTO(out, rc = -ENOENT);
		dv = dt_data_version_get(env, vlt);
		if (!dv)
			GOTO(out, rc = -ENODATA);
	}

	dom = dt_object_locate(mdd_object_child(mo), mdd->mdd_bottom);

	th = dt_trans_create(env, mdd->mdd_bottom);
	if (IS_ERR(th))
		GOTO(out, rc = PTR_ERR(th));

	if (vo) {
		rc = dt_declare_data_version_set(env, dom, th);
		if (rc)
			GOTO(stop, rc);
	} else {
		rc = dt_declare_data_version_del(env, dom, th);
		if (rc)
			GOTO(stop, rc);
		rc = dt_declare_punch(env, dom, 0, OBD_OBJECT_EOF, th);
		if (rc)
			GOTO(stop, rc);
	}

	rc = dt_trans_start_local(env, mdd->mdd_bottom, th);
	if (rc != 0)
		GOTO(stop, rc);

	if (vo) {
		dt_data_version_set(env, dom, dv, th);
	} else {
		dt_data_version_del(env, dom, th);
		rc = dt_punch(env, dom, 0, OBD_OBJECT_EOF, th);
	}

stop:
	dt_trans_stop(env, mdd->mdd_bottom, th);
out:
	/* Ignore failure but report the error */
	if (rc)
		CERROR("%s: can't manage DOM file "DFID" data: rc = %d\n",
		       mdd_obj_dev_name(mo), PFID(mdd_object_fid(mo)), rc);
	return rc;
}

/* Swap Layout HSM object information: every information needed to decide how
 * to update the HSM xattr flag during a layout swap.
 */
struct sl_hsm_object_info {
	struct mdd_object *o;   /* the object whose HSM attribute to check */
	struct lu_buf *hsm_buf; /* buffer initialized with the content of the
				 * HSM xattr.
				 */
	int xattr_flags;        /* 0: do not update HSM xattr
				 * LU_XATTR_REPLACE or LU_XATTR_CREATE: update
				 * the xattr with this flag
				 */
	__u64 dv;		/* dataversion of the object */
};

/* Read the HSM xattr and store its content into \p hsm_buf. */
static int fetch_hsm_xattr(const struct lu_env *env, struct mdd_object *o,
			   struct lu_buf *hsm_buf)
{
	int rc;

	lu_buf_alloc(hsm_buf, sizeof(struct hsm_attrs));
	if (hsm_buf->lb_buf == NULL)
		return -ENOMEM;

	rc = mdo_xattr_get(env, o, hsm_buf, XATTR_NAME_HSM);
	if (rc < 0)
		return rc;

	return 0;
}

/* return true if HSM xattr needs update */
static bool swap_hsm_set_dirty(struct lu_buf *out_buf, struct lu_buf *src_buf)
{
	struct md_hsm src_hsm;

	lustre_buf2hsm(src_buf->lb_buf, src_buf->lb_len, &src_hsm);
	if (!(src_hsm.mh_flags & (HS_ARCHIVED | HS_EXISTS)) ||
	    src_hsm.mh_flags & HS_DIRTY)
		/* do not update HSM attr of non archived or dirty files */
		return false;

	src_hsm.mh_flags |= HS_DIRTY;
	lustre_hsm2buf(out_buf->lb_buf, &src_hsm);

	return true;
}

/* return 1 HSM xattr needs update
 *        0 do not update HSM xattr
 *   -EPERM data version mismatch, no swap
 */
static int swap_hsm_update_version(struct sl_hsm_object_info *out,
				   struct sl_hsm_object_info *src,
				   enum lustre_swap_layouts_flags flags)
{

	struct lu_buf *out_buf = out->hsm_buf;
	struct lu_buf *src_buf = src->hsm_buf;
	__u64 out_dv = out->dv;
	__u64 src_dv = src->dv;
	struct md_hsm src_hsm;

	/* Put lb_len as a second argument since we know that src_buf is a valid
	 * HSM xattr buffer.
	 */
	lustre_buf2hsm(src_buf->lb_buf, src_buf->lb_len, &src_hsm);

	if (!(src_hsm.mh_flags & (HS_ARCHIVED | HS_EXISTS)) ||
	    src_hsm.mh_flags & HS_DIRTY)
		return 0;

	/* Migration with old client, or of a mirrored or EC file with an
	 * unavailable OST, whose data version cannot match the archive
	 * version (LU-20961) -> set the dirty flag
	 */
	if (!(flags & SWAP_LAYOUTS_WITH_DV12) ||
	    src_dv & LL_DATA_VERSION_DEGRADED) {
		src_hsm.mh_flags |= HS_DIRTY;
		goto hsm2buf;
	}

	if (src_hsm.mh_arch_ver != src_dv) {
		CDEBUG(D_HSM,
		       "HSM archive version and previous data version mismatch (arch_ver=%llu, prev_ver=%llu, new_ver=%llu)\n",
		       src_hsm.mh_arch_ver, src_dv, out_dv);
		return -EPERM;
	}

	src_hsm.mh_arch_ver = out_dv;
hsm2buf:
	lustre_hsm2buf(out_buf->lb_buf, &src_hsm);

	return 1;
}

/* Allow HSM xattr swap only with volatile/orphan files.
 * This is used by HSM release/restore.
 */
static inline bool swap_hsm_xattr_allowed(bool fst_has_hsm, bool snd_has_hsm,
					  unsigned long o_fst_flag,
					  unsigned long o_snd_flag)
{
	return (fst_has_hsm && snd_has_hsm &&
		((o_fst_flag | o_snd_flag) & (ORPHAN_OBJ | VOLATILE_OBJ)));
}

/* Read and update the data version of both objects if necessary. If they have
 * to be updated, declare the update.
 * \p xattr_flags will be updated if necessary to be used by mdo_xattr_set
 *
 * \p dv contains the data version of the file before and after the migration.
 *       It can be NULL when swapping layouts in other contexts (HSM or
 *       lfs swap_layout).
 */
static int swap_layouts_prepare_hsm_attr(const struct lu_env *env,
					 struct mdd_device *mdd,
					 struct thandle *handle,
					 struct sl_hsm_object_info *fst,
					 struct sl_hsm_object_info *snd,
					 enum lustre_swap_layouts_flags flags)
{
	unsigned long o_fst_fl;
	unsigned long o_snd_fl;
	int rc2;
	int rc;

	fst->xattr_flags = 0;
	snd->xattr_flags = 0;

	rc = fetch_hsm_xattr(env, fst->o, fst->hsm_buf);
	if (rc != -ENODATA && rc != 0)
		return rc;

	rc2 = fetch_hsm_xattr(env, snd->o, snd->hsm_buf);
	if (rc2 != -ENODATA && rc2 != 0)
		return rc2;

	/* if nothing to swap, not an error */
	if (rc && rc2)
		return 0;

	/* swap if the first object have no HSM xattr */
	if (rc && !rc2) {
		swap(fst, snd);
		swap(rc, rc2);
	}

	o_fst_fl = fst->o->mod_flags;
	o_snd_fl = snd->o->mod_flags;

	if ((o_snd_fl & VOLATILE_OBJ) && rc2) {
		/* migration of fst */
		rc = swap_hsm_update_version(snd, fst, flags);
		if (rc == 0)
			return 0;
		if (rc < 0)
			return rc;

		fst->xattr_flags = LU_XATTR_REPLACE;

	} else if (swap_hsm_xattr_allowed(!rc, !rc2, o_fst_fl, o_snd_fl)) {
		/* HSM release/restore -> HSM xattr swap */
		fst->xattr_flags = LU_XATTR_REPLACE;
		snd->xattr_flags = LU_XATTR_REPLACE;

	} else if (!rc && !rc2) {
		/* swap on 2 archived files is not supported (no rollback) */
		return -EPERM;

	} else if (rc2) {
		/* swap layout with HSM fst and non-HSM snd */
		if (!swap_hsm_set_dirty(snd->hsm_buf, fst->hsm_buf))
			return 0;

		fst->xattr_flags = LU_XATTR_REPLACE;
	}

	if (fst->xattr_flags) {
		rc = mdd_declare_xattr_set(env, mdd, fst->o, snd->hsm_buf,
					   XATTR_NAME_HSM, fst->xattr_flags,
					   handle);
		if (rc < 0)
			return rc;
	}

	if (snd->xattr_flags) {
		rc = mdd_declare_xattr_set(env, mdd, snd->o, fst->hsm_buf,
					   XATTR_NAME_HSM, snd->xattr_flags,
					   handle);
		if (rc < 0)
			return rc;
	}

	return 0;
}

/**
 * Return objects[] for a simple v1/v3 LOV blob.
 * @magic is host-endian with LOV_MAGIC_DEFINED already cleared.
 */
static struct lov_ost_data_v1 *
mdd_lmm_objects(struct lov_mds_md *v1, __u32 magic)
{
	if (magic == LOV_MAGIC_V3)
		return ((struct lov_mds_md_v3 *)v1)->lmm_objects;
	if (magic == LOV_MAGIC_V1)
		return v1->lmm_objects;
	return NULL;
}

/* the component and object slots holding an OST object in a layout */
struct mdd_lmm_slot {
	struct lov_mds_md	*msl_lmm;
	struct lov_ost_data_v1	*msl_objs;
	int			 msl_count;
};

/**
 * Find a lov_ost_data_v1 entry in @lmm whose OST object matches @fid.
 * Walks simple (v1/v3) and composite layouts (COMP_V1 and SEL). Only
 * initialized composite components are searched (uninit ones, including
 * extension components, can claim a large stripe_count).
 * LOV_MAGIC_DEFINED is ignored; LOV_MAGIC_FOREIGN components are skipped.
 *
 * @lmm_len: total size in bytes of the buffer @lmm points into. Used to
 * clamp every stripe_count read from the (untrusted) on-disk/wire layout
 * so a bogus or directory-default (LOV_ALL_STRIPES) stripe_count cannot
 * walk lov_ost_data_v1 slots past the end of the allocation.
 * @slot: set to the header, objects and clamped stripe count of the
 * component the returned object was found in (simple layouts report the
 * top-level header).
 *
 * Returns pointer into the layout buffer on success, ERR_PTR on failure.
 */
static struct lov_ost_data_v1 *
mdd_lmm_find_ost_obj(struct lov_mds_md *lmm, size_t lmm_len,
		     const struct lu_fid *fid, struct mdd_lmm_slot *slot)
{
	struct lov_comp_md_v1 *comp;
	struct lov_mds_md *v1;
	struct lov_ost_data_v1 *objs;
	struct lu_fid obj_fid;
	struct ost_id oi;
	__u32 magic, sub_magic, off;
	int i, j, ent_count, stripe_count, avail_count;
	int rc;

	if (lmm == NULL || fid == NULL || fid_is_zero(fid) ||
	    lmm_len < sizeof(*lmm))
		return ERR_PTR(-EINVAL);

	/* Drop LOV_MAGIC_DEFINED so V1/V3/COMP/SEL match with or without it */
	magic = le32_to_cpu(lmm->lmm_magic) & ~LOV_MAGIC_DEFINED;

	/* SEL is composite with extension components (lcm_magic rewritten
	 * from COMP_V1 when any component has LCME_FL_EXTENSION).
	 */
	if (magic == LOV_MAGIC_COMP_V1 || magic == LOV_MAGIC_SEL) {
		if (lmm_len < sizeof(*comp))
			return ERR_PTR(-EINVAL);
		comp = (struct lov_comp_md_v1 *)lmm;
		ent_count = le16_to_cpu(comp->lcm_entry_count);
		avail_count = (lmm_len - sizeof(*comp)) /
			      sizeof(comp->lcm_entries[0]);
		if (ent_count > avail_count)
			ent_count = avail_count;
		for (i = 0; i < ent_count; i++) {
			size_t v1_avail;

			if (!(le32_to_cpu(comp->lcm_entries[i].lcme_flags) &
			      LCME_FL_INIT))
				continue;
			off = le32_to_cpu(comp->lcm_entries[i].lcme_offset);
			/* Component header itself must fit in the buffer */
			if (off > lmm_len ||
			    lmm_len - off < sizeof(*v1))
				continue;
			v1 = (struct lov_mds_md *)((char *)comp + off);
			v1_avail = lmm_len - off;
			sub_magic = le32_to_cpu(v1->lmm_magic) &
				    ~LOV_MAGIC_DEFINED;
			/* Skip foreign / unknown component blobs */
			objs = mdd_lmm_objects(v1, sub_magic);
			if (objs == NULL)
				continue;
			stripe_count = le16_to_cpu(v1->lmm_stripe_count);
			if ((size_t)((char *)objs - (char *)v1) > v1_avail)
				continue;
			avail_count = (v1_avail - ((char *)objs - (char *)v1)) /
				      sizeof(*objs);
			if (stripe_count > avail_count)
				stripe_count = avail_count;
			for (j = 0; j < stripe_count; j++) {
				if (unlikely(lovea_slot_is_dummy(&objs[j])))
					continue;
				ostid_le_to_cpu(&objs[j].l_ost_oi, &oi);
				rc = ostid_to_fid(&obj_fid, &oi,
						  le32_to_cpu(objs[j].l_ost_idx));
				if (rc)
					continue;
				if (lu_fid_eq(&obj_fid, fid)) {
					slot->msl_lmm = v1;
					slot->msl_objs = objs;
					slot->msl_count = stripe_count;
					return &objs[j];
				}
			}
		}
		return ERR_PTR(-ENOENT);
	}

	objs = mdd_lmm_objects(lmm, magic);
	if (objs == NULL)
		return ERR_PTR(-EINVAL);

	if ((size_t)((char *)objs - (char *)lmm) > lmm_len)
		return ERR_PTR(-EINVAL);

	avail_count = (lmm_len - ((char *)objs - (char *)lmm)) / sizeof(*objs);

	stripe_count = le16_to_cpu(lmm->lmm_stripe_count);
	if (stripe_count > avail_count)
		stripe_count = avail_count;
	for (j = 0; j < stripe_count; j++) {
		if (unlikely(lovea_slot_is_dummy(&objs[j])))
			continue;
		ostid_le_to_cpu(&objs[j].l_ost_oi, &oi);
		rc = ostid_to_fid(&obj_fid, &oi,
				  le32_to_cpu(objs[j].l_ost_idx));
		if (rc)
			continue;
		if (lu_fid_eq(&obj_fid, fid)) {
			slot->msl_lmm = lmm;
			slot->msl_objs = objs;
			slot->msl_count = stripe_count;
			return &objs[j];
		}
	}
	return ERR_PTR(-ENOENT);
}

/**
 * mdd_lmm_slot_overstripe() - Check if a swap overstripes a component
 * @slot: component holding @obj
 * @obj: OST object to be replaced in the component
 * @ost_idx: OST index (little-endian) of the object replacing @obj
 *
 * A swapped-in object may be on an OST that the component already uses,
 * e.g. when replacing an object on an unusable OST of a file striped over
 * every OST (LU-20211), so the component must then be overstriped.  A
 * parity component is left as is, since overstriping changes its raid
 * sets.
 *
 * Return:
 * * %1 if the component must be marked overstriped
 * * %0 if it needs no change
 * * %-EOPNOTSUPP if its pattern cannot be overstriped (e.g. compressed)
 */
static int mdd_lmm_slot_overstripe(const struct mdd_lmm_slot *slot,
				   const struct lov_ost_data_v1 *obj,
				   __le32 ost_idx)
{
	__u32 pattern = le32_to_cpu(slot->msl_lmm->lmm_pattern);
	int j;

	if (pattern & (LOV_PATTERN_OVERSTRIPING | LOV_PATTERN_PARITY))
		return 0;

	for (j = 0; j < slot->msl_count; j++) {
		const struct lov_ost_data_v1 *o = &slot->msl_objs[j];

		if (o != obj && !lovea_slot_is_dummy(o) &&
		    o->l_ost_idx == ost_idx)
			return lov_pattern_supported(pattern |
						     LOV_PATTERN_OVERSTRIPING) ?
			       1 : -EOPNOTSUPP;
	}

	return 0;
}

static void mdd_lmm_slot_pattern_flip(struct mdd_lmm_slot *slot)
{
	slot->msl_lmm->lmm_pattern ^= cpu_to_le32(LOV_PATTERN_OVERSTRIPING);
}

/**
 * mdd_swap_single_stripe - Swap a single OST object between two layouts
 *
 * @fst_lmm: First layout
 * @fst_lmm_len: size in bytes of the buffer @fst_lmm points into
 * @snd_lmm: Second layout
 * @snd_lmm_len: size in bytes of the buffer @snd_lmm points into
 * @fid1: OST object FID to find in first layout
 * @fid2: OST object FID to find in second layout
 * @undo: undo an earlier swap of these objects
 * @marked: components the swap marked overstriped, which an undo clears
 *
 * Identifies objects by FID rather than (comp_id, stripe_index) so a
 * concurrent component delete/recreate cannot redirect the swap.
 *
 * The two components' lmm_stripe_size must match: swapping OST objects
 * between differently-sized stripes would silently corrupt the RAID0
 * byte-to-object mapping (and the glimpsed i_size) for whichever file
 * keeps its own stripe_size after the swap. Object length itself lives
 * on the OST, not in the LOV, so it cannot be checked here; the caller
 * (llapi_fswap_layout_fids()) is responsible for pairing objects of
 * matching length.  A component that gets two objects on one OST is
 * marked overstriped and set in @marked (bit 0 for @fst_lmm, bit 1 for
 * @snd_lmm), so that @undo restores the patterns too.
 */
static int mdd_swap_single_stripe(struct lov_mds_md *fst_lmm,
				  size_t fst_lmm_len,
				  struct lov_mds_md *snd_lmm,
				  size_t snd_lmm_len,
				  const struct lu_fid *fid1,
				  const struct lu_fid *fid2, bool undo,
				  unsigned int *marked)
{
	struct lov_ost_data_v1 *fst_obj, *snd_obj;
	struct mdd_lmm_slot fst_slot, snd_slot;
	struct lov_ost_data_v1 tmp_obj;
	__u32 fst_ssize, snd_ssize;
	int fst_mark = 0, snd_mark = 0;

	ENTRY;

	fst_obj = mdd_lmm_find_ost_obj(fst_lmm, fst_lmm_len, fid1, &fst_slot);
	if (IS_ERR(fst_obj)) {
		CDEBUG(D_LAYOUT, "OST object "DFID" not found in first layout: rc = %ld\n",
		       PFID(fid1), PTR_ERR(fst_obj));
		RETURN(PTR_ERR(fst_obj));
	}

	snd_obj = mdd_lmm_find_ost_obj(snd_lmm, snd_lmm_len, fid2, &snd_slot);
	if (IS_ERR(snd_obj)) {
		CDEBUG(D_LAYOUT, "OST object "DFID" not found in second layout: rc = %ld\n",
		       PFID(fid2), PTR_ERR(snd_obj));
		RETURN(PTR_ERR(snd_obj));
	}

	fst_ssize = le32_to_cpu(fst_slot.msl_lmm->lmm_stripe_size);
	snd_ssize = le32_to_cpu(snd_slot.msl_lmm->lmm_stripe_size);
	if (fst_ssize != snd_ssize) {
		CDEBUG(D_LAYOUT,
		       "stripe_size mismatch swapping "DFID" (%u) and "DFID" (%u)\n",
		       PFID(fid1), fst_ssize, PFID(fid2), snd_ssize);
		RETURN(-EINVAL);
	}

	if (!undo) {
		fst_mark = mdd_lmm_slot_overstripe(&fst_slot, fst_obj,
						   snd_obj->l_ost_idx);
		snd_mark = mdd_lmm_slot_overstripe(&snd_slot, snd_obj,
						   fst_obj->l_ost_idx);
		if (fst_mark < 0 || snd_mark < 0) {
			CDEBUG(D_LAYOUT,
			       "cannot overstripe swapping "DFID" and "DFID"\n",
			       PFID(fid1), PFID(fid2));
			RETURN(-EOPNOTSUPP);
		}
	}

	tmp_obj = *fst_obj;
	*fst_obj = *snd_obj;
	*snd_obj = tmp_obj;
	if (undo) {
		if (*marked & BIT(0))
			mdd_lmm_slot_pattern_flip(&fst_slot);
		if (*marked & BIT(1))
			mdd_lmm_slot_pattern_flip(&snd_slot);
		*marked = 0;
	} else {
		*marked = 0;
		if (fst_mark) {
			mdd_lmm_slot_pattern_flip(&fst_slot);
			*marked |= BIT(0);
		}
		if (snd_mark) {
			mdd_lmm_slot_pattern_flip(&snd_slot);
			*marked |= BIT(1);
		}
	}

	CDEBUG(D_LAYOUT, "swapped OST objects "DFID" and "DFID"\n",
	       PFID(fid1), PFID(fid2));

	RETURN(0);
}

/* does the composite layout in @buf have a parity component with @flags */
static bool mdd_lmm_has_parity(const struct lu_buf *buf, __u32 flags)
{
	const struct lov_comp_md_v1 *lcm = buf->lb_buf;
	int count, i;

	if (!lcm || buf->lb_len < sizeof(*lcm) ||
	    (le32_to_cpu(lcm->lcm_magic) & ~LOV_MAGIC_DEFINED) !=
	    LOV_MAGIC_COMP_V1)
		return false;

	count = le16_to_cpu(lcm->lcm_entry_count);
	if (buf->lb_len < sizeof(*lcm) + count * sizeof(lcm->lcm_entries[0]))
		return false;

	flags |= LCME_FL_PARITY;
	for (i = 0; i < count; i++)
		if ((le32_to_cpu(lcm->lcm_entries[i].lcme_flags) & flags) ==
		    flags)
			return true;

	return false;
}

/**
 * mdd_swap_add_parity() - Add back the parity that a layout swap dropped
 * @env: execution environment
 * @obj: object whose layout was swapped
 * @old: layout that @obj had before the swap
 * @new: layout that @obj has now
 *
 * A client that cannot see the parity swaps in a layout without it, e.g.
 * copied by "lfs migrate" or an HSM restore.  Have LOD protect the new layout
 * with the parity of @old again, stale, where its data components match, and
 * log CL_FLRW so that a resync can rebuild it.  Also log CL_FLRW if the new
 * layout already has stale parity, e.g. of an HSM restore volatile that got
 * the parity from the saved layout, as none was logged for the volatile.
 * The swap itself is done, so a failure here only leaves the file without
 * parity, or without the record.
 */
static void mdd_swap_add_parity(const struct lu_env *env,
				struct mdd_object *obj,
				const struct lu_buf *old,
				const struct lu_buf *new)
{
	struct mdd_device *mdd = mdd_obj2mdd_dev(obj);
	struct md_layout_change mlc = {
		.mlc_opc = MD_LAYOUT_ADD_PARITY,
		.mlc_buf = *old,
	};
	struct thandle *handle;
	const char *missing;
	bool stale;
	int rc;

	/* an orphan or volatile partner is destroyed after the swap */
	if (!S_ISREG(mdd_object_type(obj)) ||
	    obj->mod_flags & (ORPHAN_OBJ | VOLATILE_OBJ))
		return;

	stale = mdd_lmm_has_parity(new, LCME_FL_STALE);
	if (!stale && !mdd_lmm_has_parity(old, 0))
		return;
	missing = stale ? "resync record" : "parity";

	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		GOTO(out, rc = PTR_ERR(handle));

	if (!stale) {
		rc = mdo_declare_layout_change(env, obj, &mlc, handle);
		if (rc)
			GOTO(stop, rc);
	}

	rc = mdd_declare_changelog_store(env, mdd, CL_FLRW, NULL, NULL, handle);
	if (rc)
		GOTO(stop, rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		GOTO(stop, rc);

	if (!stale) {
		mdd_write_lock(env, obj, DT_TGT_CHILD);
		rc = mdo_layout_change(env, obj, &mlc, handle);
		mdd_write_unlock(env, obj);
		if (rc)
			GOTO(stop, rc);
	}

	missing = "resync record";
	rc = mdd_changelog_data_store(env, mdd, CL_FLRW, 0, obj, handle, NULL);
stop:
	rc = mdd_trans_stop(env, mdd, rc, handle);
out:
	if (rc && rc != -EALREADY)
		CWARN("%s: "DFID" has no %s after a layout swap: rc = %d\n",
		      mdd_obj_dev_name(obj), PFID(mdd_object_fid(obj)),
		      missing, rc);
}

/* swap layouts between 2 lustre objects */
static int mdd_swap_layouts(const struct lu_env *env,
			    struct md_object *obj1, struct md_object *obj2,
			    __u64 dv1, __u64 dv2,
			    enum lustre_swap_layouts_flags flags,
			    const struct lu_fid *fid1,
			    const struct lu_fid *fid2)
{
	struct mdd_thread_info *info = mdd_env_info(env);
	struct mdd_object *fst_o = md2mdd_obj(obj1);
	struct mdd_object *snd_o = md2mdd_obj(obj2);
	struct lu_attr *fst_la = MDD_ENV_VAR(env, cattr);
	struct lu_attr *snd_la = MDD_ENV_VAR(env, tattr);
	/* uid/gid/projid to re-push down to the OST object(s) after a
	 * single-stripe swap, so quota accounting follows the file that
	 * now owns the stripe rather than staying with its previous owner.
	 */
	struct lu_attr *fst_chown = MDD_ENV_VAR(env, pattr);
	struct lu_attr *snd_chown = MDD_ENV_VAR(env, tpattr);
	struct mdd_device *mdd = mdo2mdd(obj1);
	struct lov_mds_md *fst_lmm, *snd_lmm;
	struct sl_hsm_object_info fst_info;
	struct sl_hsm_object_info snd_info;
	const struct lu_fid *fst_fid = fid1;
	const struct lu_fid *snd_fid = fid2;
	struct mdd_object *vlt_o = NULL;
	struct mdd_object *dom_o = NULL;
	struct ost_id *saved_oi = NULL;
	struct lu_buf *fst_hsm_buf;
	struct lu_buf *snd_hsm_buf;
	struct lu_buf *fst_buf;
	struct lu_buf *snd_buf;
	struct thandle *handle;
	__u64 domsize_dom;
	__u64 domsize_vlt;
	__u32 saved_gen;
	__u32 saved_snd_gen;
	int retried = 0;
	__u32 fst_gen;
	__u32 snd_gen;
	int steps = 0;
	int fst_fl;
	int rc2 = 0;
	int rc;
	bool snd_lov_committed = false;
	bool fst_chown_committed = false;
	unsigned int marked = 0;

	ENTRY;

	BUILD_BUG_ON(ARRAY_SIZE(info->mdi_buf) < 4);
	BUILD_BUG_ON(sizeof(enum lustre_swap_layouts_flags) != sizeof(__u64));
retry:
	snd_lov_committed = false;
	fst_chown_committed = false;
	fst_buf = &info->mdi_buf[0];
	snd_buf = &info->mdi_buf[1];
	fst_hsm_buf = &info->mdi_buf[2];
	snd_hsm_buf = &info->mdi_buf[3];

	memset(info->mdi_buf, 0, sizeof(info->mdi_buf));

	/* we have to sort the 2 obj, so locking will always
	 * be in the same order, even in case of 2 concurrent swaps
	 */
	rc = lu_fid_cmp(mdd_object_fid(fst_o), mdd_object_fid(snd_o));
	if (rc == 0) /* same fid ? */
		RETURN(-EPERM);

	if (rc < 0) {
		swap(fst_o, snd_o);
		swap(dv1, dv2);
		/*
		 * Parent FIDs are sorted here for lock order. OST object FIDs
		 * must NOT be swapped at this step: the client already bound
		 * msl_fid1/msl_fid2 to the sorted parent order when it swapped
		 * sl_fid1 with the inodes. A second swap would mis-bind them.
		 * The only later OST-FID swap is the null-layout reorder below,
		 * which reorders objects, buffers, and FIDs in tandem when
		 * one side has no LOV (then single-stripe rejects that with
		 * -EINVAL, so those swapped FIDs are never used for lookup).
		 */
	}

	rc = mdd_la_get(env, fst_o, fst_la);
	if (rc != 0)
		RETURN(rc);

	rc = mdd_la_get(env, snd_o, snd_la);
	if (rc != 0)
		RETURN(rc);

	/* check if layout swapping is allowed */
	rc = mdd_layout_swap_allowed(env, fst_o, fst_la, snd_o, snd_la, flags);
	if (rc != 0)
		RETURN(rc);

	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		RETURN(PTR_ERR(handle));

	rc = mdd_stripe_get(env, fst_o, fst_buf, XATTR_NAME_LOV);
	if (rc < 0 && rc != -ENODATA)
		GOTO(stop, rc);

	rc = mdd_stripe_get(env, snd_o, snd_buf, XATTR_NAME_LOV);
	if (rc < 0 && rc != -ENODATA)
		GOTO(stop, rc);

	/* check if file has DoM. DoM file can be migrated only to another
	 * DoM layout with the same DoM component size or to an non-DOM
	 * layout. After migration to OSTs layout, local MDT inode data
	 * should be truncated.
	 * Objects are sorted by FIDs, considering that original file's FID
	 * is always smaller the snd_o is always original file we are migrating
	 * from.
	 */
	domsize_dom = mdd_lmm_dom_size(snd_buf->lb_buf);
	domsize_vlt = mdd_lmm_dom_size(fst_buf->lb_buf);

	/*
	 * Full layout swap with DoM is migration-only (volatile/orphan partner,
	 * matching DoM size). Single-stripe swap only moves one OST object and
	 * never touches the DoM component, so skip these checks (and leave
	 * dom_o NULL so mdd_dom_fixup is not run).
	 */
	if (!(flags & SWAP_LAYOUTS_SINGLE_STRIPE)) {
		if (fst_o->mod_flags & (ORPHAN_OBJ | VOLATILE_OBJ)) {
			vlt_o = domsize_vlt ? fst_o : NULL;
			dom_o = domsize_dom ? snd_o : NULL;
		} else if (snd_o->mod_flags & (ORPHAN_OBJ | VOLATILE_OBJ)) {
			swap(domsize_dom, domsize_vlt);
			vlt_o = domsize_vlt ? snd_o : NULL;
			dom_o = domsize_dom ? fst_o : NULL;
		} else if (domsize_dom > 0 || domsize_vlt > 0) {
			/* 'lfs swap_layouts': neither file may have DoM */
			rc = -EOPNOTSUPP;
			CDEBUG(D_LAYOUT, "cannot swap layouts with DOM component, use migration instead: rc = %d\n",
			       rc);
			GOTO(stop, rc);
		}

		if (domsize_vlt > 0 && domsize_dom == 0) {
			rc = -EOPNOTSUPP;
			CDEBUG(D_LAYOUT,
			       "%s: cannot swap "DFID" layout: OST to DOM migration not supported: rc = %d\n",
			       mdd_obj_dev_name(snd_o),
			       PFID(mdd_object_fid(snd_o)), rc);
			GOTO(stop, rc);
		} else if (domsize_vlt > 0 && domsize_dom != domsize_vlt) {
			rc = -EOPNOTSUPP;
			CDEBUG(D_LAYOUT,
			       "%s: cannot swap "DFID" layout: new layout must have same DoM component size: rc = %d\n",
			       mdd_obj_dev_name(fst_o),
			       PFID(mdd_object_fid(fst_o)), rc);
			GOTO(stop, rc);
		}
	}

	/* swapping 2 non existant layouts is a success, unless this is a
	 * single-stripe swap: exchanging a stripe between two files that
	 * have no layout at all is nonsensical and must be rejected rather
	 * than silently reported as success.
	 */
	if (fst_buf->lb_buf == NULL && snd_buf->lb_buf == NULL) {
		if (flags & SWAP_LAYOUTS_SINGLE_STRIPE) {
			CDEBUG(D_LAYOUT,
			       "%s: cannot do single-stripe swap without layouts\n",
			       mdd_obj_dev_name(fst_o));
			GOTO(stop, rc = -EINVAL);
		}
		GOTO(stop, rc = 0);
	}

	/* to help inode migration between MDT, it is better to
	 * start by the no layout file (if one), so we order the swap
	 */
	if (snd_buf->lb_buf == NULL) {
		swap(fst_o, snd_o);
		swap(fst_buf, snd_buf);
		swap(dv1, dv2);
		swap(fst_fid, snd_fid);
	}

	fst_gen = snd_gen = 0;
	/* lmm and generation layout initialization */
	if (fst_buf->lb_buf != NULL) {
		fst_lmm = fst_buf->lb_buf;
		mdd_get_lmm_gen(fst_lmm, &fst_gen);
		fst_fl  = LU_XATTR_REPLACE;
	} else {
		fst_lmm = NULL;
		fst_gen = 0;
		fst_fl  = LU_XATTR_CREATE;
	}

	snd_lmm = snd_buf->lb_buf;
	mdd_get_lmm_gen(snd_lmm, &snd_gen);

	/* Single-stripe swap needs layouts on both sides; after the
	 * reorder above snd_lmm is always set (or we already returned),
	 * so only fst_lmm can still be missing.
	 */
	if ((flags & SWAP_LAYOUTS_SINGLE_STRIPE) && fst_lmm == NULL) {
		CDEBUG(D_LAYOUT,
		       "%s: cannot do single-stripe swap without layouts\n",
		       mdd_obj_dev_name(fst_o));
		GOTO(stop, rc = -EINVAL);
	}

	saved_gen = fst_gen;
	saved_snd_gen = snd_gen;
	/* increase the generation layout numbers */
	snd_gen++;
	fst_gen++;

	/*
	 * XXX The layout generation is used to generate component IDs for
	 *     the composite file, we have to do some special tweaks to make
	 *     sure the layout generation is always adequate for that job.
	 */

	/* Skip invalid generation number for composite layout */
	if ((snd_gen & LCME_ID_MASK) == 0)
		snd_gen++;
	if ((fst_gen & LCME_ID_MASK) == 0)
		fst_gen++;
	/* Make sure the generation is greater than all the component IDs */
	if (fst_gen < snd_gen)
		fst_gen = snd_gen;
	else if (fst_gen > snd_gen)
		snd_gen = fst_gen;

	/* Handle single-stripe swap */
	if (flags & SWAP_LAYOUTS_SINGLE_STRIPE) {
		if (fst_fid == NULL || snd_fid == NULL ||
		    fid_is_zero(fst_fid) || fid_is_zero(snd_fid)) {
			CDEBUG(D_LAYOUT,
			       "%s: single-stripe swap requires non-zero OST FIDs\n",
			       mdd_obj_dev_name(fst_o));
			GOTO(stop, rc = -EINVAL);
		}
		rc = mdd_swap_single_stripe(fst_lmm, fst_buf->lb_len,
					    snd_lmm, snd_buf->lb_len,
					    fst_fid, snd_fid, false,
					    &marked);
		if (rc)
			GOTO(stop, rc);

		/* Update generation numbers for both layouts */
		mdd_set_lmm_gen(fst_lmm, &snd_gen);
		mdd_set_lmm_gen(snd_lmm, &fst_gen);

		/*
		 * Surgical OST-object replace must not touch HSM xattrs:
		 * only LOV object slots move; archive state stays with the
		 * parent file. Fall through to declare/xattr LOV set only.
		 */
	} else {
		/* Full layout swap - set the file specific informations in lmm */
		if (fst_lmm != NULL) {
			struct ost_id temp_oi;

			saved_oi = &info->mdi_oa.o_oi;
			mdd_get_lmm_oi(fst_lmm, saved_oi);
			mdd_get_lmm_oi(snd_lmm, &temp_oi);
			mdd_set_lmm_gen(fst_lmm, &snd_gen);
			mdd_set_lmm_oi(fst_lmm, &temp_oi);
			mdd_set_lmm_oi(snd_lmm, saved_oi);
		} else {
			if ((snd_lmm->lmm_magic & cpu_to_le32(LOV_MAGIC_MASK)) ==
			    cpu_to_le32(LOV_MAGIC_MAGIC))
				snd_lmm->lmm_magic |= cpu_to_le32(LOV_MAGIC_DEFINED);
			else
				GOTO(stop, rc = -EPROTO);
		}
		mdd_set_lmm_gen(snd_lmm, &fst_gen);
	}

	fst_info.o = fst_o;
	fst_info.hsm_buf = fst_hsm_buf;
	fst_info.dv = dv1;
	fst_info.xattr_flags = 0;

	snd_info.o = snd_o;
	snd_info.hsm_buf = snd_hsm_buf;
	snd_info.dv = dv2;
	snd_info.xattr_flags = 0;

	if (flags & SWAP_LAYOUTS_SINGLE_STRIPE) {
		/*
		 * Surgical OST-object replace must not rewrite HSM xattrs
		 * (archive state stays with the parent). Still fetch HSM
		 * into the buffers: emit_changelog_after_swap_layout()
		 * reads hsm_buf to choose CL_HSM vs CL_LAYOUT.
		 */
		rc = fetch_hsm_xattr(env, fst_o, fst_hsm_buf);
		if (rc != -ENODATA && rc != 0)
			GOTO(stop, rc);
		rc = fetch_hsm_xattr(env, snd_o, snd_hsm_buf);
		if (rc != -ENODATA && rc != 0)
			GOTO(stop, rc);
		rc = 0;
	} else {
		rc = swap_layouts_prepare_hsm_attr(env, mdd, handle,
						   &fst_info, &snd_info,
						   flags);
		if (rc)
			GOTO(stop, rc);
	}

	/* prepare transaction */
	if (flags & SWAP_LAYOUTS_SINGLE_STRIPE) {
		/* For single-stripe swap, each file keeps its own modified layout */
		rc = mdd_declare_xattr_set(env, mdd, fst_o, fst_buf,
					   XATTR_NAME_LOV, fst_fl, handle);
		if (rc != 0)
			GOTO(stop, rc);

		rc = mdd_declare_xattr_set(env, mdd, snd_o, snd_buf,
					   XATTR_NAME_LOV, LU_XATTR_REPLACE,
					   handle);
		if (rc != 0)
			GOTO(stop, rc);

		/* Refresh OST-object ownership on both sides so the moved
		 * stripe is charged to the file it now belongs to (see
		 * mdd_layout_swap_allowed(), CAP_FOWNER single-stripe swap
		 * between differently-owned files).
		 */
		fst_chown->la_valid = LA_UID | LA_GID | LA_PROJID;
		fst_chown->la_uid = fst_la->la_uid;
		fst_chown->la_gid = fst_la->la_gid;
		fst_chown->la_projid = fst_la->la_projid;

		snd_chown->la_valid = LA_UID | LA_GID | LA_PROJID;
		snd_chown->la_uid = snd_la->la_uid;
		snd_chown->la_gid = snd_la->la_gid;
		snd_chown->la_projid = snd_la->la_projid;

		rc = mdo_declare_attr_set(env, fst_o, fst_chown, handle);
		if (rc != 0)
			GOTO(stop, rc);

		rc = mdo_declare_attr_set(env, snd_o, snd_chown, handle);
	} else {
		/* For full layout swap, exchange the layout buffers */
		rc = mdd_declare_xattr_set(env, mdd, fst_o, snd_buf,
					   XATTR_NAME_LOV, fst_fl, handle);
		if (rc != 0)
			GOTO(stop, rc);

		if (fst_buf->lb_buf != NULL)
			rc = mdd_declare_xattr_set(env, mdd, snd_o, fst_buf,
					   XATTR_NAME_LOV, LU_XATTR_REPLACE,
					   handle);
		else
			rc = mdd_declare_xattr_del(env, mdd, snd_o, XATTR_NAME_LOV,
						   handle);
	}
	if (rc != 0)
		GOTO(stop, rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc != 0)
		GOTO(stop, rc);

	rc = mdd_write_lock_two_objects(env, fst_o, snd_o);
	if (rc < 0)
		GOTO(stop, rc);

	if (!mdd_object_exists(fst_o))
		GOTO(unlock, rc = -ENOENT);
	if (!mdd_object_exists(snd_o))
		GOTO(unlock, rc = -ENOENT);

	if (fst_info.xattr_flags) {
		rc = mdo_xattr_set(env, fst_o, snd_info.hsm_buf,
				   XATTR_NAME_HSM, fst_info.xattr_flags,
				   handle);
		if (rc < 0)
			GOTO(unlock, rc);
	}

	if (snd_info.xattr_flags) {
		rc = mdo_xattr_set(env, snd_o, fst_info.hsm_buf,
				   XATTR_NAME_HSM, snd_info.xattr_flags,
				   handle);
		if (rc < 0)
			GOTO(out_restore_hsm_fst, rc);
	}

	if (flags & SWAP_LAYOUTS_SINGLE_STRIPE) {
		/* For single-stripe swap, write each file's own modified layout */
		rc = mdo_xattr_set(env, fst_o, fst_buf, XATTR_NAME_LOV, fst_fl,
				   handle);
		if (rc != 0)
			GOTO(out_restore_hsm, rc);

		rc = mdo_xattr_set(env, snd_o, snd_buf, XATTR_NAME_LOV,
				   LU_XATTR_REPLACE, handle);
		if (rc != 0)
			GOTO(out_restore, rc);
		/* snd_o's layout has now actually been written to disk;
		 * any later failure in this branch must also roll back
		 * this write, not just fst_o's.
		 */
		snd_lov_committed = true;

		/* Push uid/gid/projid down to the (possibly just-swapped-in)
		 * OST object(s) of each file, keeping OST quota accounting
		 * coherent with the MDT inode that now owns the stripe.
		 */
		rc = mdo_attr_set(env, fst_o, fst_chown, handle);
		if (rc != 0)
			GOTO(out_restore, rc);
		fst_chown_committed = true;

		if (unlikely(CFS_FAIL_CHECK(OBD_FAIL_MDS_SWAP_SS_ATTR_SET)))
			GOTO(out_restore, rc = -EIO);

		rc = mdo_attr_set(env, snd_o, snd_chown, handle);
		if (rc != 0)
			GOTO(out_restore, rc);
	} else {
		/* For full layout swap, exchange the buffers */
		rc = mdo_xattr_set(env, fst_o, snd_buf, XATTR_NAME_LOV, fst_fl,
				   handle);
		if (rc != 0)
			GOTO(out_restore_hsm, rc);

		if (unlikely(CFS_FAIL_CHECK(OBD_FAIL_MDS_HSM_SWAP_LAYOUTS))) {
			rc = -EOPNOTSUPP;
		} else {
			if (fst_buf->lb_buf != NULL)
				rc = mdo_xattr_set(env, snd_o, fst_buf,
						   XATTR_NAME_LOV,
						   LU_XATTR_REPLACE, handle);
			else
				rc = mdo_xattr_del(env, snd_o, XATTR_NAME_LOV,
						   handle);
		}
		if (rc != 0)
			GOTO(out_restore, rc);
	}

	/* Issue one changelog record per file */
	rc = emit_changelog_after_swap_layout(env, handle, fst_o, fst_hsm_buf);
	if (rc)
		GOTO(unlock, rc);

	rc = emit_changelog_after_swap_layout(env, handle, snd_o, snd_hsm_buf);
	if (rc)
		GOTO(unlock, rc);
	EXIT;

out_restore:
	if (rc != 0) {
		/* failure on second file, but first was done, so we have
		 * to roll back first.
		 */
		if (fst_buf->lb_buf != NULL) {
			if (flags & SWAP_LAYOUTS_SINGLE_STRIPE) {
				/*
				 * Undo: after the successful swap above, the
				 * object that used to match fst_fid now sits
				 * under snd_fid and vice versa. Look them up
				 * by their current identities (args reversed).
				 */
				rc2 = mdd_swap_single_stripe(fst_lmm,
							     fst_buf->lb_len,
							     snd_lmm,
							     snd_buf->lb_len,
							     snd_fid, fst_fid,
							     true, &marked);
				if (rc2) {
					CERROR("%s: failed to undo single-stripe swap for rollback: rc = %d\n",
					       mdd_obj_dev_name(fst_o), rc2);
					goto do_lbug;
				}
				/* Restore original generation */
				mdd_set_lmm_gen(fst_lmm, &saved_gen);
			} else {
				/* For full swap, restore saved OI and gen */
				mdd_set_lmm_oi(fst_lmm, saved_oi);
				mdd_set_lmm_gen(fst_lmm, &saved_gen);
			}
			rc2 = mdo_xattr_set(env, fst_o, fst_buf, XATTR_NAME_LOV,
					    LU_XATTR_REPLACE, handle);
		} else {
			rc2 = mdo_xattr_del(env, fst_o, XATTR_NAME_LOV, handle);
		}
		if (rc2 < 0)
			goto do_lbug;

		if ((flags & SWAP_LAYOUTS_SINGLE_STRIPE) && snd_lov_committed) {
			/* snd_o's swapped-in layout was already written to
			 * disk, so it must be restored too, or it would be
			 * left pointing at the wrong OST object.
			 */
			mdd_set_lmm_gen(snd_lmm, &saved_snd_gen);
			rc2 = mdo_xattr_set(env, snd_o, snd_buf,
					    XATTR_NAME_LOV, LU_XATTR_REPLACE,
					    handle);
			if (rc2 < 0)
				goto do_lbug;

			if (fst_chown_committed) {
				rc2 = mdo_attr_set(env, snd_o, snd_chown,
						   handle);
				if (rc2 < 0)
					goto do_lbug;
			}
		}

out_restore_hsm:
		if (snd_info.xattr_flags) {
			/* roll back swap HSM */
			steps = 1;
			rc2 = mdo_xattr_set(env, snd_o, snd_hsm_buf,
					    XATTR_NAME_HSM, LU_XATTR_REPLACE,
					    handle);
			if (rc2 < 0)
				goto do_lbug;
		}

out_restore_hsm_fst:
		if (fst_info.xattr_flags) {
			steps = 2;
			rc2 = mdo_xattr_set(env, fst_o, fst_hsm_buf,
					    XATTR_NAME_HSM, LU_XATTR_REPLACE,
					    handle);
		}

do_lbug:
		/* very bad day - a solution to avoid journal commit
		 * is to panic, but it has strong consequences so we
		 * use LASSERT to allow sysdamin to choose to panic
		 * or not
		 */
		LASSERTF(rc2 >= 0,
			 "%s: unable to roll back layout swap of " DFID " and " DFID ", steps: %d: rc = %d/%d\n",
			 mdd_obj_dev_name(fst_o), PFID(mdd_object_fid(snd_o)),
			 PFID(mdd_object_fid(fst_o)), rc, rc2, steps);
	}

unlock:
	mdd_write_unlock_two_objects(env, fst_o, snd_o);

stop:
	rc = mdd_trans_stop(env, mdd, rc, handle);

	/* Truncate local DOM data if all went well, except migration case
	 * with the same DOM component size. In that case a local data is
	 * still in use and shouldn't be deleted.
	 *
	 * Single-stripe never assigns dom_o (only an OST object is moved),
	 * so mdd_dom_fixup is skipped automatically.
	 */
	if (!rc && dom_o)
		mdd_dom_fixup(env, mdd, dom_o, vlt_o);

	/* each object now has the layout of the other */
	if (!rc && flags & SWAP_LAYOUTS_MDS_PARITY &&
	    !(flags & SWAP_LAYOUTS_SINGLE_STRIPE)) {
		mdd_swap_add_parity(env, fst_o, fst_buf, snd_buf);
		mdd_swap_add_parity(env, snd_o, snd_buf, fst_buf);
	}

	lu_buf_free(fst_buf);
	lu_buf_free(snd_buf);
	lu_buf_free(fst_hsm_buf);
	lu_buf_free(snd_hsm_buf);

	if (!rc) {
		/* the objects of an orphan or volatile partner are destroyed
		 * with it, and may be on an OST that is not reachable
		 */
		if (!(fst_o->mod_flags & (ORPHAN_OBJ | VOLATILE_OBJ)))
			(void) mdd_object_pfid_replace(env, fst_o);
		if (!(snd_o->mod_flags & (ORPHAN_OBJ | VOLATILE_OBJ)))
			(void) mdd_object_pfid_replace(env, snd_o);
	} else if (rc == -EAGAIN && retried++ < MAX_TRANS_RETRIED) {
		/**
		 * -EAGAIN means transaction execution phase detect the layout
		 * has been changed by others.
		 */
		GOTO(retry, retried);
	}

	RETURN(rc);
}

static int mdd_declare_layout_change(const struct lu_env *env,
				     struct mdd_device *mdd,
				     struct mdd_object *obj,
				     struct md_layout_change *mlc,
				     struct thandle *handle)
{
	int rc;

	rc = mdo_declare_layout_change(env, obj, mlc, handle);
	if (rc)
		return rc;

	return mdd_declare_changelog_store(env, mdd, CL_LAYOUT, NULL, NULL,
					   handle);
}

/* For PFL, this is used to instantiate necessary component objects. */
static int
mdd_layout_instantiate_component(const struct lu_env *env,
		struct mdd_object *obj, struct md_layout_change *mlc,
		struct thandle *handle)
{
	struct mdd_device *mdd = mdd_obj2mdd_dev(obj);
	int rc;

	ENTRY;

	if (mlc->mlc_opc != MD_LAYOUT_WRITE)
		RETURN(-ENOTSUPP);

	rc = mdd_declare_layout_change(env, mdd, obj, mlc, handle);
	/**
	 * It's possible that another layout write intent has already
	 * instantiated our objects, so a -EALREADY returned, and we need to
	 * do nothing.
	 */
	if (rc)
		RETURN(rc == -EALREADY ? 0 : rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		RETURN(rc);

	mdd_write_lock(env, obj, DT_TGT_CHILD);
	rc = mdo_layout_change(env, obj, mlc, handle);
	mdd_write_unlock(env, obj);
	if (rc)
		RETURN(rc);

	rc = mdd_changelog_data_store(env, mdd, CL_LAYOUT, 0, obj, handle,
				      NULL);
	RETURN(rc);
}

/*
 * Change the FLR layout from RDONLY to WRITE_PENDING.
 *
 * It picks the primary mirror, and bumps the layout version, and set
 * layout version xattr to OST objects in a sync tx. In order to facilitate
 * the handling of phantom writers from evicted clients, the clients carry
 * layout version of the file with write RPC, so that the OSTs can verify
 * if the write RPCs are legitimate, meaning not from evicted clients.
 */
static int
mdd_layout_update_rdonly(const struct lu_env *env, struct mdd_object *obj,
			 struct md_layout_change *mlc, struct thandle *handle)
{
	struct mdd_device *mdd = mdd_obj2mdd_dev(obj);
	struct lu_buf *som_buf = &mdd_env_info(env)->mdi_buf[1];
	struct lustre_som_attrs *som = &mlc->mlc_som;
	int fl = 0;
	int rc;

	ENTRY;

	/* Verify acceptable operations */
	switch (mlc->mlc_opc) {
	case MD_LAYOUT_WRITE:
	case MD_LAYOUT_RESYNC:
		/* these are legal operations - this represents the case that
		 * a few mirrors were missed in the last resync.
		 */
		break;
	case MD_LAYOUT_RESYNC_DONE:
	default:
		RETURN(0);
	}

	som_buf->lb_buf = som;
	som_buf->lb_len = sizeof(*som);
	rc = mdo_xattr_get(env, obj, som_buf, XATTR_NAME_SOM);
	if (rc < 0 && rc != -ENODATA)
		RETURN(rc);

	if (rc > 0) {
		lustre_som_swab(som);
		if (som->lsa_valid & SOM_FL_STRICT)
			fl = LU_XATTR_REPLACE;

		if (mlc->mlc_opc == MD_LAYOUT_WRITE &&
		    mlc->mlc_intent->lai_extent.e_end > som->lsa_size) {
			som->lsa_size = mlc->mlc_intent->lai_extent.e_end + 1;
			fl = LU_XATTR_REPLACE;
		}
	}

	rc = mdd_declare_layout_change(env, mdd, obj, mlc, handle);
	if (rc)
		GOTO(out, rc);

	if (fl) {
		rc = mdd_declare_xattr_set(env, mdd, obj, som_buf,
					   XATTR_NAME_SOM, fl, handle);
		if (rc)
			GOTO(out, rc);
	}

	/* record a changelog for data mover to consume */
	rc = mdd_declare_changelog_store(env, mdd, CL_FLRW, NULL, NULL, handle);
	if (rc)
		GOTO(out, rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		GOTO(out, rc);

	/* it needs a sync tx to make FLR to work properly */
	handle->th_sync = 1;

	mdd_write_lock(env, obj, DT_TGT_CHILD);
	rc = mdo_layout_change(env, obj, mlc, handle);
	if (!rc && fl) {
		/* SOM state transition from STRICT to STALE */
		som->lsa_valid = SOM_FL_STALE;
		lustre_som_swab(som);
		rc = mdo_xattr_set(env, obj, som_buf, XATTR_NAME_SOM,
				   fl, handle);
	}
	mdd_write_unlock(env, obj);
	if (rc)
		GOTO(out, rc);

	rc = mdd_changelog_data_store(env, mdd, CL_FLRW, 0, obj, handle, NULL);

out:
	RETURN(rc);
}

/*
 * Handle mirrored file state transition when it's in WRITE_PENDING.
 *
 * Only MD_LAYOUT_RESYNC, which represents start of resync, is allowed when
 * the file is in WRITE_PENDING state. If everything goes fine, the file's
 * layout version will be increased, and the file's state will be changed to
 * SYNC_PENDING.
 */
static int
mdd_layout_update_write_pending(const struct lu_env *env,
		struct mdd_object *obj, struct md_layout_change *mlc,
		struct thandle *handle)
{
	struct mdd_device *mdd = mdd_obj2mdd_dev(obj);
	struct lu_buf *som_buf = &mdd_env_info(env)->mdi_buf[1];
	struct lustre_som_attrs *som = &mlc->mlc_som;
	int fl = 0;
	int rc;

	ENTRY;

	switch (mlc->mlc_opc) {
	case MD_LAYOUT_RESYNC:
		/* Upon receiving the resync request, it should
		 * instantiate all stale components right away to get ready
		 * for mirror copy. In order to avoid layout version change,
		 * client should avoid sending LAYOUT_WRITE request at the
		 * resync state.
		 */
		break;
	case MD_LAYOUT_WRITE:
		/**
		 * legal race for concurrent write, the file state has been
		 * changed by another client. Or a jump over file size and
		 * write.
		 */
		som_buf->lb_buf = som;
		som_buf->lb_len = sizeof(*som);
		rc = mdo_xattr_get(env, obj, som_buf, XATTR_NAME_SOM);
		if (rc < 0 && rc != -ENODATA)
			RETURN(rc);

		if (rc > 0) {
			lustre_som_swab(som);
			if (mlc->mlc_intent->lai_extent.e_end > som->lsa_size) {
				som->lsa_size =
					mlc->mlc_intent->lai_extent.e_end + 1;
				fl = LU_XATTR_REPLACE;
			}
		}
		break;
	default:
		RETURN(-EBUSY);
	}

	rc = mdd_declare_layout_change(env, mdd, obj, mlc, handle);
	if (rc)
		GOTO(out, rc);

	if (fl) {
		rc = mdd_declare_xattr_set(env, mdd, obj, som_buf,
					   XATTR_NAME_SOM, fl, handle);
		if (rc)
			GOTO(out, rc);
	}

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		GOTO(out, rc);

	/* it needs a sync tx to make FLR to work properly */
	handle->th_sync = 1;

	mdd_write_lock(env, obj, DT_TGT_CHILD);
	rc = mdo_layout_change(env, obj, mlc, handle);
	if (!rc && fl) {
		som->lsa_valid = SOM_FL_STALE;
		lustre_som_swab(som);
		rc = mdo_xattr_set(env, obj, som_buf, XATTR_NAME_SOM,
				   fl, handle);
	}
	mdd_write_unlock(env, obj);

out:
	RETURN(rc);
}

/*
 * Handle the requests when a FLR file's state is in SYNC_PENDING.
 *
 * Only concurrent write and sync complete requests are possible when the
 * file is in SYNC_PENDING. For the latter request, it will pass in the
 * mirrors that have been synchronized, then the stale bit will be cleared
 * to make the file's state turn into RDONLY.
 * For concurrent write reqeust, it just needs to change the file's state
 * to WRITE_PENDING in a sync tx. It doesn't have to change the layout
 * version because the version will be increased in the transition to
 * SYNC_PENDING later so that it can deny the write request from potential
 * evicted SYNC clients.
 */
static int
mdd_object_update_sync_pending(const struct lu_env *env, struct mdd_object *obj,
		struct md_layout_change *mlc, struct thandle *handle)
{
	struct mdd_device *mdd = mdd_obj2mdd_dev(obj);
	struct lu_buf *som_buf = &mdd_env_info(env)->mdi_buf[1];
	int fl = 0;
	int rc;

	ENTRY;

	/* operation validation */
	switch (mlc->mlc_opc) {
	case MD_LAYOUT_RESYNC_DONE:
		/* resync complete. */
	case MD_LAYOUT_WRITE:
		/* concurrent write. */
		break;
	case MD_LAYOUT_RESYNC:
		/* resync again, most likely the previous run failed.
		 * no-op if it's already in SYNC_PENDING state
		 */
		RETURN(0);
	default:
		RETURN(-EBUSY);
	}

	if (mlc->mlc_som.lsa_valid & SOM_FL_STRICT) {
		rc = mdo_xattr_get(env, obj, &LU_BUF_NULL, XATTR_NAME_SOM);
		if (rc < 0 && rc != -ENODATA)
			RETURN(rc);

		fl = rc == -ENODATA ? LU_XATTR_CREATE : LU_XATTR_REPLACE;
		lustre_som_swab(&mlc->mlc_som);
		som_buf->lb_buf = &mlc->mlc_som;
		som_buf->lb_len = sizeof(mlc->mlc_som);
	}

	rc = mdd_declare_layout_change(env, mdd, obj, mlc, handle);
	if (rc)
		GOTO(out, rc);

	/* record a changelog for the completion of resync */
	rc = mdd_declare_changelog_store(env, mdd, CL_RESYNC, NULL, NULL,
					 handle);
	if (rc)
		GOTO(out, rc);

	/* RESYNC_DONE has piggybacked size and blocks */
	if (fl) {
		rc = mdd_declare_xattr_set(env, mdd, obj, som_buf,
					   XATTR_NAME_SOM, fl, handle);
		if (rc)
			GOTO(out, rc);
	}

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		GOTO(out, rc);

	/* it needs a sync tx to make FLR to work properly */
	handle->th_sync = 1;

	mdd_write_lock(env, obj, DT_TGT_CHILD);
	rc = mdo_layout_change(env, obj, mlc, handle);
	mdd_write_unlock(env, obj);
	if (rc)
		GOTO(out, rc);

	if (fl) {
		rc = mdo_xattr_set(env, obj, som_buf, XATTR_NAME_SOM,
				   fl, handle);
		if (rc)
			GOTO(out, rc);
	}

	rc = mdd_changelog_data_store(env, mdd, CL_RESYNC, 0, obj, handle,
				      NULL);
out:
	RETURN(rc);
}

static int
mdd_layout_check(const struct lu_env *env, struct md_object *o,
		       struct md_layout_change *mlc)
{
	return mdo_layout_check(env, md2mdd_obj(o), mlc);
}

/*
 *  Update the layout for PCC-RO.
 */
static int
mdd_layout_update_pccro(const struct lu_env *env, struct md_object *o,
			struct md_layout_change *mlc)
{
	struct mdd_object *obj = md2mdd_obj(o);
	struct mdd_device *mdd = mdd_obj2mdd_dev(obj);
	struct thandle *handle;
	int rc;

	ENTRY;

	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		RETURN(PTR_ERR(handle));

	/* TODO: Set SOM strict correct when the file is PCC-RO cached. */
	rc = mdd_declare_layout_change(env, mdd, obj, mlc, handle);
	/**
	 * It is possible that another layout write intent has already
	 * set/cleared read-only flag on the object, so as to return
	 * -EALREADY, and we need to do nothing in this case.
	 */
	if (rc)
		GOTO(out, rc == -EALREADY ? rc = 0 : rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc != 0)
		GOTO(out, rc);

	mdd_write_lock(env, obj, DT_TGT_CHILD);
	rc = mdo_layout_change(env, obj, mlc, handle);
	mdd_write_unlock(env, obj);
	if (rc != 0)
		GOTO(out, rc);

	rc = mdd_changelog_data_store(env, mdd, CL_LAYOUT, 0, obj, handle,
				      NULL);
out:
	mdd_trans_stop(env, mdd, rc, handle);

	RETURN(rc);
}

/**
 * mdd_layout_change() - Layout change callback for object.
 * @env: execution environment
 * @o: pointer to metadata object
 * @mlc: pointer to md_layout_change struct (kind of layout change)
 *
 * This is used by FLR and PCC-RO as well as dir migration
 * and restriping.
 *
 * Return:
 * * %0 on success
 * * %negative on failure
 */
static int
mdd_layout_change(const struct lu_env *env, struct md_object *o,
		  struct md_layout_change *mlc)
{
	struct mdd_object       *obj = md2mdd_obj(o);
	struct mdd_device	*mdd = mdd_obj2mdd_dev(obj);
	struct lu_buf           *buf = mdd_buf_get(env, NULL, 0);
	struct lov_comp_md_v1   *lcm;
	struct thandle		*handle;
	int flr_state;
	int retried = 0;
	int rc;

	ENTRY;

	if (S_ISDIR(mdd_object_type(obj))) {
		switch (mlc->mlc_opc) {
		case MD_LAYOUT_SHRINK:
			rc = mdd_dir_layout_shrink(env, o, mlc);
			break;
		case MD_LAYOUT_SPLIT:
			rc = mdd_dir_layout_split(env, o, mlc);
			break;
		default:
			LBUG();
		}

		RETURN(rc);
	}

	/* Verify acceptable operations */
	switch (mlc->mlc_opc) {
	case MD_LAYOUT_WRITE: {
		struct layout_intent *intent = mlc->mlc_intent;

		if (intent->lai_opc == LAYOUT_INTENT_PCCRO_SET ||
		    intent->lai_opc == LAYOUT_INTENT_PCCRO_CLEAR)
			RETURN(mdd_layout_update_pccro(env, o, mlc));
		break;
	}
	case MD_LAYOUT_RESYNC:
	case MD_LAYOUT_RESYNC_DONE:
		break;
	case MD_LAYOUT_INSTANTIATE:
		RETURN(mdd_layout_instantiate(env, o, mlc));
	default:
		RETURN(-ENOTSUPP);
	}

	/* kept over retries: a retry finds the objects already swapped */
	mlc->mlc_pfid_replace = false;
retry:
	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		RETURN(PTR_ERR(handle));

	rc = mdd_stripe_get(env, obj, buf, XATTR_NAME_LOV);
	if (rc < 0) {
		if (rc == -ENODATA)
			rc = -EINVAL;
		GOTO(out, rc);
	}

	/* analyze the layout to make sure it's a FLR file */
	lcm = buf->lb_buf;
	if (le32_to_cpu(lcm->lcm_magic) != LOV_MAGIC_COMP_V1)
		GOTO(out, rc = -EINVAL);

	flr_state = le16_to_cpu(lcm->lcm_flags) & LCM_FL_FLR_MASK;
	/* LOD clears PCC-RO when a write or resync changes the layout */
	if (mlc->mlc_opc == MD_LAYOUT_WRITE ||
	    mlc->mlc_opc == MD_LAYOUT_RESYNC ||
	    mlc->mlc_opc == MD_LAYOUT_RESYNC_DONE)
		flr_state &= ~LCM_FL_PCC_RDONLY;

	/* please refer to HLD of FLR for state transition */
	switch (flr_state) {
	case LCM_FL_NONE:
		rc = mdd_layout_instantiate_component(env, obj, mlc, handle);
		break;
	case LCM_FL_WRITE_PENDING:
		rc = mdd_layout_update_write_pending(env, obj, mlc, handle);
		break;
	case LCM_FL_RDONLY:
		rc = mdd_layout_update_rdonly(env, obj, mlc, handle);
		break;
	case LCM_FL_SYNC_PENDING:
		rc = mdd_object_update_sync_pending(env, obj, mlc, handle);
		break;
	default:
		rc = 0;
		break;
	}
	EXIT;

out:
	mdd_trans_stop(env, mdd, rc, handle);
	lu_buf_free(buf);

	/**
	 * -EAGAIN means transaction execution phase detect the layout
	 * has been changed by others.
	 */
	if (rc == -EAGAIN && retried++ < MAX_TRANS_RETRIED)
		GOTO(retry, retried);

	/* in a transaction of its own, which tracks the OST updates */
	if (!rc && mlc->mlc_pfid_replace)
		(void) mdd_object_pfid_replace(env, obj);

	return rc;
}

void mdd_object_make_hint(const struct lu_env *env, struct mdd_object *parent,
			  struct mdd_object *child, const struct lu_attr *attr,
			  const struct md_op_spec *spec,
			  struct dt_allocation_hint *hint)
{
	struct dt_object *np = parent ? mdd_object_child(parent) : NULL;
	struct mdd_device *mdd = mdd_obj2mdd_dev(child);
	struct dt_object *nc = mdd_object_child(child);

	memset(hint, 0, sizeof(*hint));

	/* For striped directory, give striping EA to lod_ah_init, which will
	 * decide the stripe_offset and stripe count by it.
	 */
	if (S_ISDIR(attr->la_mode)) {
		if (unlikely(spec->sp_cr_flags & MDS_OPEN_HAS_EA)) {
			hint->dah_eadata = spec->u.sp_ea.eadata;
			hint->dah_eadata_len = spec->u.sp_ea.eadatalen;
			if (spec->sp_cr_flags & MDS_OPEN_DEFAULT_LMV)
				hint->dah_eadata_is_dmv = 1;
		}
		hint->dah_dmv_imp_inherit = spec->sp_dmv_imp_inherit;
	} else if (S_ISREG(attr->la_mode) &&
		   (spec->sp_cr_flags & MDS_OPEN_APPEND) &&
		   spec->sp_append_layout) {
		hint->dah_append_stripe_count = mdd->mdd_append_stripe_count;
		hint->dah_append_pool = mdd->mdd_append_pool;
	}

	CDEBUG(D_INFO, DFID" eadata %p len %d flags %#lo append %u?%d/%s\n",
	       PFID(mdd_object_fid(child)), hint->dah_eadata,
	       hint->dah_eadata_len, spec ? spec->sp_cr_flags : -1,
	       spec ? spec->sp_append_layout : -1,
	       hint->dah_append_stripe_count, hint->dah_append_pool);
	/* @hint will be initialized by underlying device. */
	nc->do_ops->do_ah_init(env, hint, np, nc, attr->la_mode & S_IFMT);
}

static unsigned int mdd_accmode(const struct lu_env *env,
				const struct lu_attr *la,
				enum mds_open_flags open_flags)
{
	/* The client sets MDS_OPEN_OWNEROVERRIDE on an open without an
	 * intent, after the VFS or NFSD checked the permission.  NFSD
	 * reopens a file this way after creating it, so the owner must be
	 * able to write a file created read-only. (b=5781)
	 *
	 * Skip the mode check only if the owner could change the mode of
	 * the file: with the nodemap file_perms role, and if the file is
	 * not immutable or append-only.
	 */
	if ((open_flags & MDS_OPEN_OWNEROVERRIDE) &&
	    !(la->la_flags & (LUSTRE_IMMUTABLE_FL | LUSTRE_APPEND_FL))) {
		const struct lu_ucred *uc = lu_ucred_check(env);

		if (uc && uc->uc_rbac_file_perms && la->la_uid == uc->uc_fsuid)
			return 0;
	}

	return mds_accmode(open_flags);
}

/**
 * mdd_open_sanity_check() - Check if mdd object is valid(not unlinked)
 *
 * @env: execution environment for this thread
 * @obj: metadata object
 * @attr: common attribute of the object
 * @open_flags: MDS flags passed from client
 * @spec: additional parameters of the open
 *
 * Return:
 * * O on success
 * * negative errno on failure
 */
static int mdd_open_sanity_check(const struct lu_env *env,
				 struct mdd_object *obj,
				 const struct lu_attr *attr,
				 enum mds_open_flags open_flags,
				 const struct md_op_spec *spec)
{
	unsigned int may_mask;
	int rc;

	ENTRY;

	/* EEXIST check, also opening of *open* orphans is allowed so we can
	 * open-by-handle unlinked files
	 */
	if (mdd_is_dead_obj(obj) && !spec->no_create &&
	    likely(!(mdd_is_orphan_obj(obj) && obj->mod_count > 0)))
		RETURN(-ENOENT);

	if (S_ISLNK(attr->la_mode))
		RETURN(-ELOOP);

	if (mds_accmode(open_flags) & MAY_WRITE) {
		if (S_ISDIR(attr->la_mode))
			RETURN(-EISDIR);

		/* Nobody gets write access to an immutable file */
		if ((attr->la_valid & LA_FLAGS) &&
		    (attr->la_flags & LUSTRE_IMMUTABLE_FL))
			RETURN(-EACCES);
	}

	/* the creator may open a new file whatever its mode */
	if (!spec->sp_created) {
		may_mask = mdd_accmode(env, attr, open_flags);
		rc = mdd_permission_internal(env, obj, attr, may_mask);
		if (rc)
			RETURN(rc);
	}

	if (S_ISFIFO(attr->la_mode) || S_ISSOCK(attr->la_mode) ||
	    S_ISBLK(attr->la_mode) || S_ISCHR(attr->la_mode))
		open_flags &= ~MDS_OPEN_TRUNC;

	/* For writing append-only file must open it with append mode. */
	if (attr->la_flags & LUSTRE_APPEND_FL) {
		if ((open_flags & MDS_FMODE_WRITE) &&
		    !(open_flags & MDS_OPEN_APPEND))
			RETURN(-EPERM);
		if (open_flags & MDS_OPEN_TRUNC)
			RETURN(-EPERM);
	}

	RETURN(0);
}

/**
 * mdd_open() - Called when object under metadata is opened
 *
 * @env: execution environment for this thread
 * @obj: metadata object
 * @open_flags: MDS flags passed from client
 * @spec: Additional params passed to open/create
 *
 * Return:
 * * 0 on Success
 * * <0 on Failure
 */
static int mdd_open(const struct lu_env *env, struct md_object *obj,
		    enum mds_open_flags open_flags, struct md_op_spec *spec)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	struct md_device *md_dev = lu2md_dev(mdd2lu_dev(mdo2mdd(obj)));
	struct lu_attr *attr = MDD_ENV_VAR(env, cattr);
	struct mdd_object_user *mou = NULL;
	const struct lu_ucred *uc = lu_ucred(env);
	struct mdd_device *mdd = mdo2mdd(obj);
	enum changelog_rec_type type = CL_OPEN;
	int rc = 0;

	ENTRY;

	mdd_write_lock(env, mdd_obj, DT_TGT_CHILD);

	rc = mdd_la_get(env, mdd_obj, attr);
	if (rc != 0)
		GOTO(out, rc);

	rc = mdd_open_sanity_check(env, mdd_obj, attr, open_flags, spec);
	if ((rc == -EACCES) && (mdd->mdd_cl.mc_current_mask & BIT(CL_DN_OPEN)))
		type = CL_DN_OPEN;
	else if (rc != 0)
		GOTO(out, rc);
	else
		mdd_obj->mod_count++;

	if (!mdd_changelog_enabled(env, mdd, type))
		GOTO(out, rc);

find:
	/* look for existing opener in list under mdd_write_lock */
	mou = mdd_obj_user_find(mdd_obj, uc->uc_uid, uc->uc_gid, open_flags);

	if (!mou) {
		int rc2;

		/* add user to list */
		mou = mdd_obj_user_alloc(open_flags, uc->uc_uid, uc->uc_gid);
		if (IS_ERR(mou)) {
			if (rc == 0)
				rc = PTR_ERR(mou);
			GOTO(out, rc);
		}
		rc2 = mdd_obj_user_add(mdd_obj, mou, type == CL_DN_OPEN);
		if (rc2 != 0) {
			mdd_obj_user_free(mou);
			if (rc2 == -EEXIST)
				GOTO(find, rc2);
		}
	} else {
		if (type == CL_DN_OPEN) {
			if (ktime_before(ktime_get(), mou->mou_deniednext))
				/* same user denied again same access within
				 * time interval: do not record
				 */
				GOTO(out, rc);

			/* this user already denied, but some time ago:
			 * update denied time
			 */
			mou->mou_deniednext =
				ktime_add(ktime_get(),
					  ktime_set(mdd->mdd_cl.mc_deniednext,
						    0));
		} else {
			mou->mou_opencount++;
			/* same user opening file again with same flags:
			 * don't record
			 */
			GOTO(out, rc);
		}
	}

	/* we can't hold object lock over transaction start
	 * and we don't actually need the object to be locked
	 */
	mdd_write_unlock(env, mdd_obj);

	/* FYI, only the bottom 32 bits of open_flags are recorded */
	/* only the low CLF_FLAGMASK bits of la_valid are stored*/
	mdd_changelog(env, type, open_flags & CLF_FLAGMASK, md_dev,
		      mdd_object_fid(mdd_obj));

	GOTO(unlocked, rc);

out:
	mdd_write_unlock(env, mdd_obj);
unlocked:
	return rc;
}

static int mdd_declare_close(const struct lu_env *env, struct mdd_object *obj,
			     struct md_attr *ma, struct thandle *handle)
{
	int rc;

	rc = mdd_orphan_declare_delete(env, obj, handle);
	if (rc)
		return rc;

	return mdo_declare_destroy(env, obj, handle);
}

/* No permission check is needed.  */
static int mdd_close(const struct lu_env *env, struct md_object *obj,
		     struct md_attr *ma, u64 open_flags)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	struct mdd_device *mdd = mdo2mdd(obj);
	struct thandle *handle = NULL;
	int is_orphan = 0;
	int rc;
	bool blocked = false;
	bool last_close_by_uid = false;
	const struct lu_ucred *uc = lu_ucred(env);

	ENTRY;

	if (ma->ma_valid & MA_FLAGS && ma->ma_attr_flags & MDS_KEEP_ORPHAN) {
		mdd_write_lock(env, mdd_obj, DT_TGT_CHILD);
		mdd_obj->mod_count--;
		mdd_write_unlock(env, mdd_obj);

		if (mdd_obj->mod_flags & ORPHAN_OBJ && !mdd_obj->mod_count)
			CDEBUG(D_HA, "Object "DFID" is retained in orphan list\n",
				PFID(mdd_object_fid(mdd_obj)));
		RETURN(0);
	}

	/* mdd_finish_unlink() will always set orphan object as DEAD_OBJ, but
	 * it might fail to add the object to orphan list (w/o ORPHAN_OBJ).
	 */
	/* check without any lock */
	is_orphan = mdd_obj->mod_count == 1 &&
		    (mdd_obj->mod_flags & (ORPHAN_OBJ | DEAD_OBJ)) != 0;

again:
	if (is_orphan) {
		/* mdd_trans_create() maybe failed because of barrier_entry(),
		 * under such case, the orphan MDT-object will be left in the
		 * orphan list, and when the MDT remount next time, the unused
		 * orphans will be destroyed automatically.
		 *
		 * One exception: the former mdd_finish_unlink may failed to
		 * add the orphan MDT-object to the orphan list, then if the
		 * mdd_trans_create() failed because of barrier_entry(), the
		 * MDT-object will become real orphan that is neither in the
		 * namespace nor in the orphan list. Such bad case should be
		 * very rare and will be handled by e2fsck/lfsck.
		 */
		handle = mdd_trans_create(env, mdo2mdd(obj));
		if (IS_ERR(handle)) {
			rc = PTR_ERR(handle);
			if (rc != -EINPROGRESS)
				GOTO(stop, rc);

			handle = NULL;
			blocked = true;
			goto cont;
		}

		rc = mdd_declare_close(env, mdd_obj, ma, handle);
		if (rc)
			GOTO(stop, rc);

		rc = mdd_declare_changelog_store(env, mdd, CL_CLOSE, NULL, NULL,
						 handle);
		if (rc)
			GOTO(stop, rc);

		rc = mdd_trans_start(env, mdo2mdd(obj), handle);
		if (rc)
			GOTO(stop, rc);
	}

cont:
	mdd_write_lock(env, mdd_obj, DT_TGT_CHILD);
	rc = mdd_la_get(env, mdd_obj, &ma->ma_attr);
	if (rc != 0) {
		CERROR("%s: failed to get lu_attr of "DFID": rc = %d\n",
		       lu_dev_name(mdd2lu_dev(mdd)),
		       PFID(mdd_object_fid(mdd_obj)), rc);
		GOTO(out, rc);
	}

	/* check again with lock */
	is_orphan = (mdd_obj->mod_count == 1) &&
		    ((mdd_obj->mod_flags & (ORPHAN_OBJ | DEAD_OBJ)) != 0 ||
		     ma->ma_attr.la_nlink == 0);

	if (is_orphan && !handle && !blocked) {
		mdd_write_unlock(env, mdd_obj);
		goto again;
	}

	mdd_obj->mod_count--; /*release open count */

	/* under mdd write lock */
	/* If recording, see if we need to remove UID from list. uc is not
	 * initialized if the client has been evicted.
	 */
	if (mdd_changelog_enabled(env, mdd, CL_OPEN) && uc) {
		struct mdd_object_user *mou;

		/* look for UID in list */
		/* If mou is NULL, it probably means logging was enabled after
		 * the user had the file open. So the corresponding close
		 * will not be logged.
		 */
		mou = mdd_obj_user_find(mdd_obj, uc->uc_uid, uc->uc_gid,
					open_flags);
		if (mou) {
			mou->mou_opencount--;
			if (mou->mou_opencount == 0) {
				mdd_obj_user_remove(mdd_obj, mou);
				last_close_by_uid = true;
			}
		}
	}

	if (!is_orphan || blocked)
		GOTO(out, rc = 0);

	/* Orphan object */
	/* NB: Object maybe not in orphan list originally, it is rare case for
	 * mdd_finish_unlink() failure, in that case, the object doesn't have
	 * ORPHAN_OBJ flag
	 */
	if ((mdd_obj->mod_flags & ORPHAN_OBJ) != 0) {
		/* remove link to object from orphan index */
		LASSERT(handle != NULL);
		rc = mdd_orphan_delete(env, mdd_obj, handle);
		if (rc != 0) {
			CERROR("%s: unable to delete "DFID" from orphan list: rc = %d\n",
			       lu_dev_name(mdd2lu_dev(mdd)),
			       PFID(mdd_object_fid(mdd_obj)), rc);
			/* If object was not deleted from orphan list, do not
			 * destroy OSS objects, which will be done when next
			 * recovery.
			 */
			GOTO(out, rc);
		}

		CDEBUG(D_HA, "Object "DFID" is deleted from orphan list, OSS objects to be destroyed.\n",
		       PFID(mdd_object_fid(mdd_obj)));
	}

	rc = mdo_destroy(env, mdd_obj, handle);

	if (rc != 0) {
		CERROR("%s: unable to delete "DFID" from orphan list: rc = %d\n",
		       lu_dev_name(mdd2lu_dev(mdd)),
		       PFID(mdd_object_fid(mdd_obj)), rc);
	}
	EXIT;

out:
	mdd_write_unlock(env, mdd_obj);

	if (rc != 0 || blocked ||
	    !mdd_changelog_enabled(env, mdd, CL_CLOSE))
		GOTO(stop, rc);

	/* Record CL_CLOSE in changelog only if file was opened in write mode,
	 * or if CL_OPEN was recorded and it's last close by user.
	 * Changelogs mask may change between open and close operations, but
	 * this is not a big deal if we have a CL_CLOSE entry with no matching
	 * CL_OPEN. Plus Changelogs mask may not change often.
	 */
	if (((!(mdd->mdd_cl.mc_current_mask & BIT(CL_OPEN)) &&
	      (open_flags & (MDS_FMODE_WRITE | MDS_OPEN_APPEND |
			     MDS_OPEN_TRUNC))) ||
	     ((mdd->mdd_cl.mc_current_mask & BIT(CL_OPEN)) &&
	      last_close_by_uid)) &&
	    !(ma->ma_valid & MA_FLAGS && ma->ma_attr_flags & MDS_RECOV_OPEN)) {
		if (handle == NULL) {
			handle = mdd_trans_create(env, mdo2mdd(obj));
			if (IS_ERR(handle))
				GOTO(stop, rc = PTR_ERR(handle));

			rc = mdd_declare_changelog_store(env, mdd, CL_CLOSE,
							 NULL, NULL, handle);
			if (rc)
				GOTO(stop, rc);

			rc = mdd_trans_start(env, mdo2mdd(obj), handle);
			if (rc)
				GOTO(stop, rc);
		}

		/* FYI, only the bottom 32 bits of open_flags are recorded */
		mdd_changelog_data_store(env, mdd, CL_CLOSE, open_flags,
					 mdd_obj, handle, NULL);
	}

stop:
	if (handle != NULL && !IS_ERR(handle))
		rc = mdd_trans_stop(env, mdd, rc, handle);

	return rc;
}

/* Permission check is done when open, no need check again.  */
static int mdd_readpage_sanity_check(const struct lu_env *env,
				     struct mdd_object *obj)
{
	if (!dt_try_as_dir(env, mdd_object_child(obj), true))
		return -ENOTDIR;

	return 0;
}

static int mdd_dir_page_build(const struct lu_env *env, struct dt_object *obj,
			      union lu_page *lp, size_t bytes,
			      const struct dt_it_ops *iops,
			      struct dt_it *it, __u32 attr, void *arg)
{
	struct lu_dirpage *dp = &lp->lp_dir;
	void *area = dp;
	__u64 hash = 0;
	struct lu_dirent *ent;
	struct lu_dirent *last = NULL;
	struct lu_fid fid;
	int first = 1;
	int result;

	if (bytes < sizeof(*dp))
		GOTO(out_err, result = -EOVERFLOW);

	memset(area, 0, sizeof(*dp));
	area += sizeof(*dp);
	bytes -= sizeof(*dp);

	ent = area;
	do {
		int len;
		size_t recsize;

		len = iops->key_size(env, it);

		/* IAM iterator can return record with zero len. */
		if (len == 0)
			GOTO(next, 0);

		hash = iops->store(env, it);
		if (unlikely(first)) {
			first = 0;
			dp->ldp_hash_start = cpu_to_le64(hash);
		}

		/* calculate max space required for lu_dirent */
		recsize = lu_dirent_calc_size(len, attr);

		if (bytes >= recsize &&
		    !CFS_FAIL_CHECK(OBD_FAIL_MDS_DIR_PAGE_WALK)) {
			result = iops->rec(env, it, (struct dt_rec *)ent, attr);
			if (result == -ESTALE)
				GOTO(next, result);
			if (result != 0)
				GOTO(out, result);

			/* OSD might not able to pack all attributes, so
			 * recheck record length had room to store FID
			 */
			recsize = le16_to_cpu(ent->lde_reclen);

			if (le32_to_cpu(ent->lde_attrs) & LUDA_FID) {
				fid_le_to_cpu(&fid, &ent->lde_fid);
				if (fid_is_dot_lustre(&fid))
					GOTO(next, recsize);
			}
		} else {
			result = (last != NULL) ? 0 : -EBADSLT;
			GOTO(out, result);
		}
		last = ent;
		ent = (void *)ent + recsize;
		bytes -= recsize;

next:
		result = iops->next(env, it);
		if (result == -ESTALE)
			GOTO(next, result);
	} while (result == 0);

out:
	dp->ldp_hash_end = cpu_to_le64(hash);
	if (last != NULL) {
		if (last->lde_hash == dp->ldp_hash_end)
			dp->ldp_flags |= cpu_to_le32(LDF_COLLIDE);
		last->lde_reclen = 0; /* end mark */
	}
out_err:
	if (result > 0) {
		/* end of directory */
		dp->ldp_hash_end = cpu_to_le64(MDS_DIR_END_OFF);
		if (last == NULL && fid_is_dot_lustre(&fid))
			/*
			 * .lustre is last in directory and alone in
			 * last directory block
			 */
			dp->ldp_flags = cpu_to_le32(LDF_EMPTY);
	} else if (result < 0) {
		CWARN("%s: build page failed for "DFID": rc = %d\n",
		      lu_dev_name(obj->do_lu.lo_dev),
		      PFID(lu_object_fid(&obj->do_lu)), result);
	}
	return result;
}

int mdd_readpage(const struct lu_env *env, struct md_object *obj,
		 const struct lu_rdpg *rdpg)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);
	int rc;

	ENTRY;

	if (mdd_object_exists(mdd_obj) == 0) {
		rc = -ENOENT;
		CERROR("%s: object "DFID" not found: rc = %d\n",
		       mdd_obj_dev_name(mdd_obj),
		       PFID(mdd_object_fid(mdd_obj)), rc);
		return rc;
	}

	mdd_read_lock(env, mdd_obj, DT_TGT_CHILD);
	rc = mdd_readpage_sanity_check(env, mdd_obj);
	if (rc)
		GOTO(out_unlock, rc);

	if (mdd_is_dead_obj(mdd_obj)) {
		struct lu_dirpage *dp;

		/*
		 * According to POSIX, please do not return any entry to client:
		 * even dot and dotdot should not be returned.
		 */
		CDEBUG(D_INODE, "readdir from dead object: "DFID"\n",
		       PFID(mdd_object_fid(mdd_obj)));

		if (rdpg->rp_count <= 0)
			GOTO(out_unlock, rc = -EFAULT);
		LASSERT(rdpg->rp_folios != NULL);

		dp = (struct lu_dirpage *)rdpg_page_get(rdpg, 0);
		rdpg_page_clear(rdpg, 0, dp);
		dp->ldp_hash_start = cpu_to_le64(rdpg->rp_hash);
		dp->ldp_hash_end   = cpu_to_le64(MDS_DIR_END_OFF);
		dp->ldp_flags = cpu_to_le32(LDF_EMPTY);
		rdpg_page_put(rdpg, 0, dp);
		GOTO(out_unlock, rc = LU_PAGE_SIZE);
	}

	rc = dt_index_walk(env, mdd_object_child(mdd_obj), rdpg,
			   mdd_dir_page_build, NULL);
	if (rc >= 0) {
		struct lu_dirpage *dp;

		dp = (struct lu_dirpage *)rdpg_page_get(rdpg, 0);
		if (rc == 0) {
			/*
			 * No pages were processed, mark this for first page
			 * and send back.
			 */
			rdpg_page_clear(rdpg, 0, dp);
			dp->ldp_hash_end = cpu_to_le64(MDS_DIR_END_OFF);
			dp->ldp_flags = cpu_to_le32(LDF_EMPTY);
			rc = min_t(unsigned int, LU_PAGE_SIZE, rdpg->rp_count);
		}
		dp->ldp_hash_start = cpu_to_le64(rdpg->rp_hash);
		rdpg_page_put(rdpg, 0, dp);
	}

	GOTO(out_unlock, rc);
out_unlock:
	mdd_read_unlock(env, mdd_obj);
	return rc;
}

static int mdd_object_sync(const struct lu_env *env, struct md_object *obj)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);

	if (mdd_object_exists(mdd_obj) == 0) {
		int rc = -ENOENT;

		CERROR("%s: object "DFID" not found: rc = %d\n",
		       mdd_obj_dev_name(mdd_obj),
		       PFID(mdd_object_fid(mdd_obj)), rc);
		return rc;
	}
	return dt_object_sync(env, mdd_object_child(mdd_obj),
			      0, OBD_OBJECT_EOF);
}

static int mdd_object_lock(const struct lu_env *env,
			   struct md_object *obj,
			   struct lustre_handle *lh,
			   struct ldlm_enqueue_info *einfo,
			   union ldlm_policy_data *policy)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);

	return dt_object_lock(env, mdd_object_child(mdd_obj), lh,
			      einfo, policy);
}

static int mdd_object_unlock(const struct lu_env *env,
			     struct md_object *obj,
			     struct ldlm_enqueue_info *einfo,
			     union ldlm_policy_data *policy)
{
	struct mdd_object *mdd_obj = md2mdd_obj(obj);

	return dt_object_unlock(env, mdd_object_child(mdd_obj), einfo, policy);
}

/**
 * mdd_layout_instantiate() - Instantiate layout on @obj from
 * @mlc->mlc_source pattern.
 *
 * Instantiates a fresh layout on a second object: the source is used only
 * as a striping template (new OST objects, not a clone of existing FIDs).
 * Drives layout_change so LOD generates LOVEA and creates stripes.
 */
int mdd_layout_instantiate(const struct lu_env *env, struct md_object *obj,
			   struct md_layout_change *mlc)
{
	struct mdd_object *target_obj = md2mdd_obj(obj);
	struct mdd_object *source_obj;
	struct mdd_device *mdd;
	struct thandle *handle;
	int rc;

	ENTRY;

	if (!mlc->mlc_source)
		RETURN(-EINVAL);

	source_obj = md2mdd_obj(mlc->mlc_source);
	mdd = mdd_obj2mdd_dev(target_obj);

	if (!S_ISREG(mdd_object_type(target_obj)))
		RETURN(-EINVAL);

	if (!S_ISREG(mdd_object_type(source_obj)))
		RETURN(-EINVAL);

	handle = mdd_trans_create(env, mdd);
	if (IS_ERR(handle))
		RETURN(PTR_ERR(handle));

	/* Stripe creation may touch OST objects; track sub-updates. */
	handle->th_complex = 1;

	/* Target is a volatile victim: skip mdd_declare_layout_change()
	 * so we do not reserve unused CL_LAYOUT llog credits.
	 */
	rc = mdo_declare_layout_change(env, target_obj, mlc, handle);
	if (rc)
		GOTO(out_stop, rc);

	rc = mdd_trans_start(env, mdd, handle);
	if (rc)
		GOTO(out_stop, rc);

	mdd_write_lock(env, target_obj, DT_TGT_CHILD);
	rc = mdo_layout_change(env, target_obj, mlc, handle);
	mdd_write_unlock(env, target_obj);

out_stop:
	rc = mdd_trans_stop(env, mdd, rc, handle);
	RETURN(rc);
}

const struct md_object_operations mdd_obj_ops = {
	.moo_permission		= mdd_permission,
	.moo_attr_get		= mdd_attr_get,
	.moo_attr_set		= mdd_attr_set,
	.moo_xattr_get		= mdd_xattr_get,
	.moo_xattr_set		= mdd_xattr_set,
	.moo_xattr_list		= mdd_xattr_list,
	.moo_invalidate		= mdd_invalidate,
	.moo_xattr_del		= mdd_xattr_del,
	.moo_swap_layouts	= mdd_swap_layouts,
	.moo_open		= mdd_open,
	.moo_close		= mdd_close,
	.moo_readpage		= mdd_readpage,
	.moo_readlink		= mdd_readlink,
	.moo_changelog		= mdd_changelog,
	.moo_object_sync	= mdd_object_sync,
	.moo_object_lock	= mdd_object_lock,
	.moo_object_unlock	= mdd_object_unlock,
	.moo_layout_change	= mdd_layout_change,
	.moo_layout_check	= mdd_layout_check,
};

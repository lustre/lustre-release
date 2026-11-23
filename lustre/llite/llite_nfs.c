// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (c) 2003, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2011, 2017, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * NFS export of Lustre Light File System
 *
 * Author: Yury Umanets <umka@clusterfs.com>
 * Author: Huang Hua <huanghua@clusterfs.com>
 */

#define DEBUG_SUBSYSTEM S_LLITE
#include <linux/exportfs.h>

#include <lustre_fid.h>
#include "llite_internal.h"

u32 get_uuid2int(const char *name, int len)
{
	u32 key0 = 0x12a3fe2d, key1 = 0x37abe8f9;

	while (len--) {
		u32 key = key1 + (key0 ^ (*name++ * 7152373));

		if (key & 0x80000000)
			key -= 0x7fffffff;

		key1 = key0;
		key0 = key;
	}
	return (key0 << 1);
}

struct inode *search_inode_for_lustre(struct super_block *sb,
				      const struct lu_fid *fid)
{
	struct ll_sb_info *sbi = ll_s2sbi(sb);
	struct ptlrpc_request *req = NULL;
	struct inode *inode = NULL;
	int eadatalen = 0;
	unsigned long hash = cl_fid_build_ino(fid, ll_need_32bit_api(sbi));
	struct md_op_data *op_data;
	int rc;

	ENTRY;

	CDEBUG(D_INFO, "searching inode for:(%lu,"DFID")\n", hash, PFID(fid));

	inode = ilookup5(sb, hash, ll_test_inode_by_fid, (void *)fid);
	if (inode)
		RETURN(inode);

	rc = ll_get_default_mdsize(sbi, &eadatalen);
	if (rc)
		RETURN(ERR_PTR(rc));

	/*
	 * Because inode is NULL, ll_prep_md_op_data can not
	 * be used here. So we allocate op_data ourselves
	 */
	OBD_ALLOC_PTR(op_data);
	if (!op_data)
		return ERR_PTR(-ENOMEM);

	op_data->op_fid1 = *fid;
	op_data->op_mode = eadatalen;
	op_data->op_valid = OBD_MD_FLEASIZE | OBD_MD_FLDIREA | OBD_MD_MEA |
			    OBD_MD_ENCCTX;

	/* mds_fid2dentry ignores f_type */
	rc = md_getattr(sbi->ll_md_exp, op_data, &req);
	if (rc) {
		OBD_FREE_PTR(op_data);
		/*
		 * Suppress erroneous/confusing messages when NFS
		 * is out of sync and requests old data.
		 */
		CDEBUG(D_INFO, "can't get object attrs, fid "DFID", rc %d\n",
				PFID(fid), rc);
		RETURN(ERR_PTR(rc));
	}
	rc = ll_prep_inode(&inode, &req->rq_pill, sb, NULL);
	/* get the encryption context as a lookup does, so ll_get_name() can
	 * decode the names in an encrypted directory reached by file handle
	 */
	if (!rc && op_data->op_file_encctx_size) {
		int rc2 = ll_set_encflags(inode, op_data->op_file_encctx,
					  op_data->op_file_encctx_size, false);

		if (rc2)
			CDEBUG(D_SEC, "%s: no enc ctx for "DFID": rc = %d\n",
			       sbi->ll_fsname, PFID(fid), rc2);
	}
	OBD_FREE_PTR(op_data);
	ptlrpc_req_put(req);
	if (rc)
		RETURN(ERR_PTR(rc));

	RETURN(inode);
}

static struct dentry *
ll_iget_for_nfs(struct super_block *sb, struct lu_fid *fid, struct lu_fid *parent)
{
	bool is_dot_lustre = fid_is_dot_lustre(fid);
	struct dentry *result;
	struct inode *inode;

	ENTRY;
	if (!fid_is_sane(fid))
		RETURN(ERR_PTR(-ESTALE));

	CDEBUG(D_INFO, "Get dentry for fid: "DFID"\n", PFID(fid));

	if (fid_is_root(fid))
		RETURN(dget(sb->s_root));

	inode = search_inode_for_lustre(sb, fid);
	if (IS_ERR(inode))
		RETURN(ERR_CAST(inode));

	if (is_bad_inode(inode)) {
		/* we didn't find the right inode.. */
		iput(inode);
		RETURN(ERR_PTR(-ESTALE));
	}

	/* Both LU_DOT_LUSTRE_FID and LU_OBF_FID are special fids that
	 * don't match to a real searchable file, so they need special
	 * handling.
	 */
	if (is_dot_lustre || fid_is_obf(fid)) {
		struct qstr dot_name = QSTR_INIT(".lustre",
						 strlen(".lustre"));
		struct dentry *dot, *obf;

		inode_lock(d_inode(sb->s_root));
		dot = d_lookup(sb->s_root, &dot_name);
		if (!dot) {
			struct inode *tmp = inode;

			dot = d_alloc(sb->s_root, &dot_name);
			if (!dot) {
				inode_unlock(d_inode(sb->s_root));
				iput(inode);
				RETURN(ERR_PTR(-ENOMEM));
			}

			/* We are requesting OBF fid then locate inode of
			 * .lustre FID
			 */
			if (!is_dot_lustre) {
				tmp = search_inode_for_lustre(sb,
							      &LU_DOT_LUSTRE_FID);
				if (IS_ERR(tmp)) {
					inode_unlock(d_inode(sb->s_root));
					obf = ERR_CAST(tmp);
					goto free_dot;
				}
			}
			/* Successfully add .lustre dentry to dcache. For future
			 * failures for the obf case we don't need to iput the
			 * .lustre inode.
			 */
			d_add(dot, tmp);
		} else if (is_dot_lustre) {
			/* Cached .lustre dentry already holds the inode. */
			iput(inode);
		}
		inode_unlock(d_inode(sb->s_root));

		if (!is_dot_lustre) {
			struct qstr obf_name = QSTR_INIT("fid", strlen("fid"));

			inode_lock(d_inode(dot));
			obf = d_lookup(dot, &obf_name);
			if (!obf) {
				obf = d_alloc(dot, &obf_name);
				if (!obf) {
					inode_unlock(d_inode(dot));
					obf = ERR_PTR(-ENOMEM);
					goto free_dot;
				}
				d_add(obf, inode);
			} else {
				/* Cached dentry already holds the inode. */
				iput(inode);
			}
			inode_unlock(d_inode(dot));
free_dot:
			if (IS_ERR(obf))
				iput(inode);
			dput(dot);
			result = obf;
		} else {
			result = dot;
		}
		RETURN(result);
	}

	/* N.B. d_obtain_alias() drops inode ref on error */
	result = d_obtain_alias(inode);
	if (IS_ERR(result))
		RETURN(result);

	if ((current->flags & PF_KTHREAD) && !strcmp(current->comm, "nfsd")) {
		struct ll_sb_info *sbi = ll_i2sbi(inode);

		/* knfsd uses this from kernel, disable splice(). LU-19255 */
		if (S_ISREG(inode->i_mode)) {
			inode->i_fop = ll_select_file_operations(sbi, false);
			LASSERT(inode->i_fop->splice_read == NULL);
		}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 5, 0)
		/* If we are called by nfsd kthread set lli_open_thrsh_count
		 * to one. This will force caching the open lock. To be
		 * removed once oldest supported Linux kernel is 5.5
		 */
		{
			struct ll_inode_info *lli = ll_i2info(inode);

			lli->lli_open_thrsh_count = 1;
		}
#endif
	}
	RETURN(result);
}

#ifndef FILEID_INVALID
#define FILEID_INVALID 0xff
#endif
#ifndef FILEID_LUSTRE
#define FILEID_LUSTRE  0x97
#endif

/**
 * ll_encode_fh() - Encode file handle (NFS)
 * @inode: inode of file which is being encoded
 * @fh: file handle buffer
 * @plen: length of file handle (fh) buffer
 * @parent: inode of parent directory
 *
 * Return:
 * The return value is file handle type:
 * * %1 -- contains child file handle;
 * * %2 -- contains child file handle and parent file handle;
 * * %255 -- error.
 */
static int ll_encode_fh(struct inode *inode, u32 *fh, int *plen,
			struct inode *parent)
{
	int fileid_len = sizeof(struct lustre_file_handle) / 4;
	struct lustre_file_handle *lfh = (void *)fh;

	ENTRY;

	CDEBUG(D_INFO, "%s: encoding for ("DFID") maxlen=%d minlen=%d\n",
	       ll_i2sbi(inode)->ll_fsname,
	       PFID(ll_inode2fid(inode)), *plen, fileid_len);

	if (*plen < fileid_len) {
		*plen = fileid_len;
		RETURN(FILEID_INVALID);
	}

	lfh->lfh_child = *ll_inode2fid(inode);
	if (parent)
		lfh->lfh_parent = *ll_inode2fid(parent);
	else
		fid_zero(&lfh->lfh_parent);
	*plen = fileid_len;

	RETURN(FILEID_LUSTRE);
}

static inline int
do_nfs_get_name_filldir(struct ll_getname_data *lgd, const char *name,
			int namelen, loff_t hash, u64 ino, unsigned int type)
{
	struct lu_dirent *lde = lgd->lgd_lde;
	struct lu_fid fid;

	/* a child is never reached through "." or ".." */
	if (name_is_dot_or_dotdot(name, namelen))
		return 0;

	/* lgd_name is NAME_MAX + 1, and for a plain directory namelen is
	 * lde_namelen straight off the wire with nothing bounding it
	 */
	if (namelen > NAME_MAX) {
		CERROR("%s: dirent namelen %d exceeds %d: rc = %d\n",
		       lgd->lgd_sbi->ll_fsname, namelen, NAME_MAX,
		       -EOVERFLOW);
		return 0;
	}

	/* lde_fid is only meaningful when the server set LUDA_FID */
	if (!(le32_to_cpu(lde->lde_attrs) & LUDA_FID)) {
		CDEBUG(D_INODE, DNAME": no LUDA_FID, lde_attrs %#x\n",
		       encode_fn_dname(namelen, name),
		       le32_to_cpu(lde->lde_attrs));
		return 0;
	}

	fid_le_to_cpu(&fid, &lde->lde_fid);
	if (lu_fid_eq(&fid, &lgd->lgd_fid)) {
		memcpy(lgd->lgd_name, name, namelen);
		lgd->lgd_name[namelen] = 0;
		lgd->lgd_found = 1;
	}
	return lgd->lgd_found;
}

static FILLDIR_TYPE
ll_nfs_get_name_filldir(struct dir_context *ctx, const char *name, int namelen,
			loff_t hash, u64 ino, unsigned int type)
{
	struct ll_getname_data *lgd =
		container_of(ctx, struct ll_getname_data, ctx);
	int err;

	err = do_nfs_get_name_filldir(lgd, name, namelen, hash, ino, type);
#ifdef HAVE_FILLDIR_USE_CTX_RETURN_BOOL
	return err == 0;
#else
	return err;
#endif
}

/* a name in a striped directory is linked to the stripe that holds it */
static bool ll_dir_fid_match(struct inode *dir, const struct lu_fid *fid)
{
	struct ll_inode_info *lli = ll_i2info(dir);
	bool match = false;
	int i;

	if (lu_fid_eq(fid, &lli->lli_fid))
		return true;

	down_read(&lli->lli_lsm_sem);
	if (ll_dir_striped_locked(dir)) {
		struct lmv_stripe_md *lsm = &lli->lli_lsm_obj->lso_lsm;

		for (i = 0; i < lsm->lsm_md_stripe_count && !match; i++)
			match = lu_fid_eq(fid, &lsm->lsm_md_oinfo[i].lmo_fid);
	}
	up_read(&lli->lli_lsm_sem);

	return match;
}

/**
 * ll_get_name_copy() - Copy a name from the MDT as the VFS sees it
 * @dir: parent directory
 * @name: buffer of NAME_MAX + 1 bytes for the name
 * @ln: name as stored on the MDT
 * @fid: FID of the entry, for the no-key name of a long encrypted name
 *
 * An encrypted name is decoded as readdir does: to the plaintext name with
 * the key, otherwise to the no-key name that a lookup also accepts.
 *
 * Return:
 * * %0 on success
 * * %-ENAMETOOLONG if the name does not fit in @name
 * * other negative errno on failure
 */
static int ll_get_name_copy(struct inode *dir, char *name,
			    const struct lu_name *ln, struct lu_fid *fid)
{
	struct llcrypt_str dname = LLTR_INIT((char *)ln->ln_name,
					     ln->ln_namelen);
	struct llcrypt_str lltr = LLTR_INIT(NULL, 0);
	int rc = 0;

	if (IS_ENCRYPTED(dir)) {
		rc = llcrypt_fname_alloc_buffer(dir, NAME_MAX, &lltr);
		if (rc < 0)
			return rc;

		rc = ll_fname_disk_to_usr(dir, 0, 0, &dname, &lltr, fid);
		if (rc < 0)
			GOTO(out, rc);
		dname = lltr;
	}

	if (dname.len > NAME_MAX)
		GOTO(out, rc = -ENAMETOOLONG);

	memcpy(name, dname.name, dname.len);
	name[dname.len] = '\0';
out:
	llcrypt_fname_free_buffer(&lltr);

	return rc;
}

/**
 * ll_get_name_check() - Check that @name in @dir is still the entry of @fid
 * @dir: parent directory
 * @name: name to look up, as the VFS sees it
 * @fid: FID that the name should have
 *
 * The cached linkEA of a file may still have a name that another client has
 * unlinked, since the MDT does not revoke the XATTR lock of a file when it
 * unlinks a name of the file.
 *
 * Return:
 * * %0 if @name in @dir is the entry of @fid
 * * %-ENOENT if it is not
 * * other negative errno on failure
 */
static int ll_get_name_check(struct inode *dir, const char *name,
			     const struct lu_fid *fid)
{
	struct ptlrpc_request *req = NULL;
	struct md_op_data *op_data;
	struct mdt_body *body;
	int rc;

	op_data = ll_prep_md_op_data(NULL, dir, NULL, name, strlen(name), 0,
				     LUSTRE_OPC_ANY, NULL);
	if (IS_ERR(op_data))
		return PTR_ERR(op_data);

	/* only the FID: no MDT locks, except for a long no-key name */
	op_data->op_valid = OBD_MD_FLID;
	rc = md_getattr_name(ll_i2mdexp(dir), op_data, &req);
	ll_finish_md_op_data(op_data);
	if (rc)
		return rc;

	body = req_capsule_server_get(&req->rq_pill, &RMF_MDT_BODY);
	if (!body || !(body->mbo_valid & OBD_MD_FLID) ||
	    !lu_fid_eq(&body->mbo_fid1, fid))
		rc = -ENOENT;
	ptlrpc_req_put(req);

	return rc;
}

/**
 * ll_get_name_linkea() - Find the name of @child in @dir from its linkEA
 * @dir: parent directory
 * @name: buffer of NAME_MAX + 1 bytes for the name
 * @child: inode to find the name of
 *
 * Return:
 * * %0 on success
 * * %-ENOENT if @child was unlinked
 * * %-ENODATA if the linkEA has no current name of @child in @dir
 * * other negative errno on failure
 */
static int ll_get_name_linkea(struct inode *dir, char *name,
			      struct inode *child)
{
	struct linkea_data ldata = { NULL };
	struct lu_buf buf = LU_BUF_NULL;
	struct lu_fid parent_fid;
	struct lu_name ln;
	int rc;

	ENTRY;

	rc = ll_linkea_read(child, &ldata, &buf);
	if (rc < 0)
		GOTO(out, rc);

	linkea_first_entry(&ldata);
	while (ldata.ld_lee) {
		rc = ll_linkea_entry_unpack(&ldata, &ln, &parent_fid);
		if (rc < 0)
			GOTO(out, rc);

		if (ll_dir_fid_match(dir, &parent_fid)) {
			rc = ll_get_name_copy(dir, name, &ln,
					      &ll_i2info(child)->lli_fid);
			if (!rc && !S_ISDIR(child->i_mode)) {
				rc = ll_get_name_check(dir, name,
						&ll_i2info(child)->lli_fid);
				if (CFS_FAIL_CHECK(OBD_FAIL_LLITE_NFS_STALE))
					rc = -ENOENT;
			}
			/* another hard link in @dir may still exist */
			if (rc != -ENOENT)
				GOTO(out, rc);
		}
		linkea_next_entry(&ldata);
	}
	rc = -ENODATA;
	EXIT;
out:
	lu_buf_free(&buf);

	return rc;
}

/**
 * ll_get_name() - Find the name of @child in directory @dentry (NFS)
 * @dentry: parent directory
 * @name: buffer of NAME_MAX + 1 bytes for the name
 * @child: dentry to find the name of
 *
 * The name is taken from the linkEA of @child, and for a file checked by a
 * lookup.  Reading a large directory to find the entry takes a long time,
 * and holds up all other threads reconnecting NFS file handles in that
 * directory, so it is only done if no current name of @child in @dentry is
 * found from its linkEA, e.g. all names are stale, or if the linkEA or a
 * lookup gives an error.
 *
 * Return:
 * * %0 on success
 * * negative errno on failure
 */
static int ll_get_name(struct dentry *dentry, char *name, struct dentry *child)
{
	struct inode *dir = dentry->d_inode;
	struct ll_getname_data lgd = {
		.lgd_name = name,
		.lgd_fid = ll_i2info(child->d_inode)->lli_fid,
		.ctx.actor = ll_nfs_get_name_filldir,
		.lgd_found = 0,
	};
	struct md_op_data *op_data;
	u64 pos = 0;
	int rc;

	ENTRY;

	if (!dir || !S_ISDIR(dir->i_mode))
		GOTO(out, rc = -ENOTDIR);

	lgd.lgd_sbi = ll_i2sbi(dir);

	if (!dir->i_fop)
		GOTO(out, rc = -EINVAL);

	/* load the key, if there is one, to return the plaintext name */
	if (IS_ENCRYPTED(dir)) {
		rc = llcrypt_prepare_readdir(dir);
		if (rc && rc != -ENOKEY)
			GOTO(out, rc);
	}

	rc = ll_get_name_linkea(dir, name, child->d_inode);
	/* an unlinked child is not in any directory (no xattr cache), but a
	 * stale cached linkEA of a file gives -ENODATA and reads @dir
	 */
	if (rc == 0 || rc == -ENOENT)
		GOTO(out, rc);

	CDEBUG(D_INODE, "%s: "DFID" not in "DFID" linkEA: rc = %d\n",
	       lgd.lgd_sbi->ll_fsname, PFID(ll_inode2fid(dir)),
	       PFID(&lgd.lgd_fid), rc);

	op_data = ll_prep_md_op_data(NULL, dir, dir, NULL, 0, 0,
				     LUSTRE_OPC_ANY, dir);
	if (IS_ERR(op_data))
		GOTO(out, rc = PTR_ERR(op_data));

	/* readdir only needs the shared lock, and lookups can run with it */
	inode_lock_shared(dir);
	rc = ll_dir_read(dir, &pos, op_data, &lgd.ctx, NULL, &lgd.lgd_lde);
	inode_unlock_shared(dir);
	ll_finish_md_op_data(op_data);
	if (!rc && !lgd.lgd_found)
		rc = -ENOENT;
	EXIT;
out:
	return rc;
}

static struct dentry *ll_fh_to_dentry(struct super_block *sb, struct fid *fid,
				      int fh_len, int fh_type)
{
	struct lustre_file_handle *lfh = (struct lustre_file_handle *)fid;

	if (fh_type != FILEID_LUSTRE)
		RETURN(ERR_PTR(-EPROTO));

	RETURN(ll_iget_for_nfs(sb, &lfh->lfh_child, &lfh->lfh_parent));
}

static struct dentry *ll_fh_to_parent(struct super_block *sb, struct fid *fid,
				      int fh_len, int fh_type)
{
	struct lustre_file_handle *lfh = (struct lustre_file_handle *)fid;

	if (fh_type != FILEID_LUSTRE)
		RETURN(ERR_PTR(-EPROTO));

	RETURN(ll_iget_for_nfs(sb, &lfh->lfh_parent, NULL));
}

int ll_dir_get_parent_fid(struct inode *dir, struct lu_fid *parent_fid)
{
	struct ptlrpc_request	*req = NULL;
	struct ll_sb_info	*sbi;
	struct mdt_body		*body;
	static const char	dotdot[] = "..";
	struct md_op_data	*op_data;
	int			rc;
	int			lmmsize;

	ENTRY;

	LASSERT(dir && S_ISDIR(dir->i_mode));

	sbi = ll_s2sbi(dir->i_sb);

	CDEBUG(D_INFO, "%s: getting parent for ("DFID")\n",
	       sbi->ll_fsname, PFID(ll_inode2fid(dir)));

	rc = ll_get_default_mdsize(sbi, &lmmsize);
	if (rc != 0)
		RETURN(rc);

	op_data = ll_prep_md_op_data(NULL, dir, NULL, dotdot,
				     strlen(dotdot), lmmsize,
				     LUSTRE_OPC_ANY, NULL);
	if (IS_ERR(op_data))
		RETURN(PTR_ERR(op_data));

	rc = md_getattr_name(sbi->ll_md_exp, op_data, &req);
	ll_finish_md_op_data(op_data);
	if (rc != 0) {
		CERROR("%s: failure inode "DFID" get parent: rc = %d\n",
		       sbi->ll_fsname, PFID(ll_inode2fid(dir)), rc);
		RETURN(rc);
	}
	body = req_capsule_server_get(&req->rq_pill, &RMF_MDT_BODY);

	/*
	 * LU-3952: MDT may lost the FID of its parent, we should not crash
	 * the NFS server, ll_iget_for_nfs() will handle the error.
	 */
	if (body->mbo_valid & OBD_MD_FLID) {
		CDEBUG(D_INFO, "parent for "DFID" is "DFID"\n",
		       PFID(ll_inode2fid(dir)), PFID(&body->mbo_fid1));
		*parent_fid = body->mbo_fid1;
	}

	ptlrpc_req_put(req);
	RETURN(0);
}

static struct dentry *ll_get_parent(struct dentry *dchild)
{
	struct lu_fid parent_fid = { 0 };
	int rc;
	struct dentry *dentry;

	ENTRY;

	rc = ll_dir_get_parent_fid(dchild->d_inode, &parent_fid);
	if (rc != 0)
		RETURN(ERR_PTR(rc));

	dentry = ll_iget_for_nfs(dchild->d_inode->i_sb, &parent_fid, NULL);

	RETURN(dentry);
}

const struct export_operations lustre_export_operations = {
	.get_parent = ll_get_parent,
	.encode_fh  = ll_encode_fh,
	.get_name   = ll_get_name,
	.fh_to_dentry = ll_fh_to_dentry,
	.fh_to_parent = ll_fh_to_parent,
};

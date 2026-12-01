// SPDX-License-Identifier: LGPL-2.1+
/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * lustreapi library for striped (DNE) directories
 */

#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/xattr.h>

#include <lustre/lustreapi.h>
#include "lustreapi_internal.h"

/*
 * The MDT finishes a migration only with the stripe count it created for the
 * target.  That can be smaller than asked for, if an MDT is inactive or not
 * accepting new directories, or if an MDS without LU-21256 shrank the count
 * to fit the MDTs.  Return that count if it is smaller than @count, else
 * @count.
 */
__u32 migrate_mdt_fini_count(const char *path, __u32 count)
{
	struct lmv_mds_md_v1 *lmv;
	ssize_t size;

	size = getxattr(path, XATTR_NAME_LMV, NULL, 0);
	if (size < (ssize_t)sizeof(*lmv))
		return count;

	lmv = malloc(size);
	if (!lmv)
		return count;

	size = getxattr(path, XATTR_NAME_LMV, lmv, size);
	if (size >= (ssize_t)sizeof(*lmv) &&
	    __le32_to_cpu(lmv->lmv_magic) == LMV_MAGIC_V1 &&
	    lmv_hash_is_migrating(__le32_to_cpu(lmv->lmv_hash_type))) {
		__u32 offset = __le32_to_cpu(lmv->lmv_migrate_offset);

		if (offset > 0 && offset < count)
			count = offset;
	}
	free(lmv);

	return count;
}

/*
 * The client finishes a directory migration with the stripe count it asked
 * for, and the MDT checks it against the stripes it created, so resolve -N
 * (N stripes per MDT) to a stripe count before migrating (LU-21256).
 */
int migrate_mdt_stripe_count(const char *path, struct lmv_user_md *lmu)
{
	__s32 count = lmu->lum_stripe_count;
	int mdt_count = 0;
	int fd;
	int rc;

	if (lmu->lum_magic != LMV_USER_MAGIC ||
	    (count >= 0 && count <= LMV_MAX_STRIPES_PER_MDT))
		return 0;

	if (count < LMV_OVERSTRIPE_COUNT_MAX) {
		llapi_error(LLAPI_MSG_ERROR, -EFBIG,
			    "%s: %lld stripes per MDT is more than %d",
			    path, -(long long)count, LMV_MAX_STRIPES_PER_MDT);
		return -EFBIG;
	}

	fd = open_parent(path);
	if (fd < 0) {
		rc = -errno;
		llapi_error(LLAPI_MSG_ERROR, rc, "cannot open parent of '%s'",
			    path);
		return rc;
	}
	rc = llapi_lmv_get_uuids(fd, NULL, &mdt_count);
	close(fd);
	if (rc < 0 || mdt_count <= 0) {
		rc = rc < 0 ? rc : -ENODEV;
		llapi_error(LLAPI_MSG_ERROR, rc, "cannot get MDT count of '%s'",
			    path);
		return rc;
	}

	if (count < 0)
		count = -count * mdt_count;
	if (count > LMV_MAX_STRIPES_PER_MDT * mdt_count) {
		llapi_error(LLAPI_MSG_ERROR, -EFBIG,
			    "%s: stripe count %d is more than %d stripes per MDT on %d MDTs",
			    path, count, LMV_MAX_STRIPES_PER_MDT, mdt_count);
		return -EFBIG;
	}

	lmu->lum_stripe_count = count;
	return 0;
}

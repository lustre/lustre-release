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
 * Author: Phil Schwan <phil@clusterfs.com>
 */

#define DEBUG_SUBSYSTEM S_CLASS

#include <linux/random.h>

#include <obd_support.h>
#include <lustre_handles.h>
#include <lustre_lib.h>
#include <obd_class.h>


static struct handle_bucket {
	spinlock_t lock;
	struct hlist_head	head;
} *handle_hash;

/**
 * The hash will keep lock pointers, thus supposed to be of an appropriate size.
 * LDLM_POOL_HOST_L sets the limit of all the ldlm pools for a node on 50 locks
 * per 1MB. Let's have 50 locks per a bucket queue at avg.
 *
 * For clients, it is not clear how much an individual client will consume.
 * Let's consider 10M locks. Even if more, the client side is not so critical.
 */
#if IS_ENABLED(CONFIG_LUSTRE_FS_SERVER)
#define HANDLE_HASH_SIZE	\
	max_t(unsigned long,	\
	      1 << 18,		\
	      roundup_pow_of_two(NUM_CACHEPAGES >> (20 - PAGE_SHIFT)))
#else
#define HANDLE_HASH_SIZE (1 << 18)
#endif
#define HANDLE_HASH_MASK (HANDLE_HASH_SIZE - 1)

/**
 * class_handle_hash() - assign a cookie to a handle and hash it
 * @h: handle to add to the global (per-node) hash table
 * @owner: type tag checked again by class_handle2object()
 *
 * Draw the cookie from get_random_u64(). Zero is reserved for an
 * unassigned handle and is skipped; a collision with a live handle in
 * the same bucket is retried.
 */
void class_handle_hash(struct portals_handle *h, const char *owner)
{
	struct handle_bucket *bucket;
	struct portals_handle *tmp;
	u64 cookie;

	ENTRY;

	LASSERT(h != NULL);
	LASSERT(hlist_unhashed(&h->h_link));

	h->h_owner = owner;
again:
	/* Zero means "unassigned" handle, not bound to any object. */
	do {
		cookie = get_random_u64();
	} while (unlikely(cookie == 0));

	bucket = &handle_hash[cookie & HANDLE_HASH_MASK];
	spin_lock(&bucket->lock);
	/* A random cookie can repeat. It must be unique among live handles. */
	hlist_for_each_entry(tmp, &bucket->head, h_link) {
		if (unlikely(tmp->h_cookie == cookie)) {
			spin_unlock(&bucket->lock);
			goto again;
		}
	}
	h->h_cookie = cookie;
	hlist_add_head_rcu(&h->h_link, &bucket->head);
	spin_unlock(&bucket->lock);

	CDEBUG(D_INFO, "added object %p with handle %#llx to hash\n",
	       h, h->h_cookie);
	EXIT;
}
EXPORT_SYMBOL(class_handle_hash);

static void class_handle_unhash_nolock(struct portals_handle *h)
{
	if (hlist_unhashed(&h->h_link)) {
		CERROR("removing an already-removed handle (%#llx)\n",
		       h->h_cookie);
		return;
	}

	CDEBUG(D_INFO, "removing object %p with handle %#llx from hash\n",
	       h, h->h_cookie);

	hlist_del_init_rcu(&h->h_link);
}

void class_handle_unhash(struct portals_handle *h)
{
	struct handle_bucket *bucket;

	bucket = handle_hash + (h->h_cookie & HANDLE_HASH_MASK);

	spin_lock(&bucket->lock);
	class_handle_unhash_nolock(h);
	spin_unlock(&bucket->lock);
}
EXPORT_SYMBOL(class_handle_unhash);

void *class_handle2object(u64 cookie, const char *owner)
{
	struct handle_bucket *bucket;
	struct portals_handle *h;
	void *retval = NULL;

	ENTRY;

	LASSERT(handle_hash != NULL);

	/*
	 * Be careful when you want to change this code. See the
	 * rcu_read_lock() definition on top this file. - jxiong
	 */
	bucket = handle_hash + (cookie & HANDLE_HASH_MASK);

	rcu_read_lock();
	hlist_for_each_entry_rcu(h, &bucket->head, h_link) {
		if (h->h_cookie != cookie || h->h_owner != owner)
			continue;

		if (refcount_inc_not_zero(&h->h_ref)) {
			CDEBUG(D_INFO, "GET %s %p refcount=%d\n",
			       h->h_owner, h,
			       refcount_read(&h->h_ref));
			retval = h;
		}
		break;
	}
	rcu_read_unlock();

	RETURN(retval);
}
EXPORT_SYMBOL(class_handle2object);

int __init class_handle_init(void)
{
	struct handle_bucket *bucket;

	LASSERT(handle_hash == NULL);

	OBD_ALLOC_PTR_ARRAY_LARGE(handle_hash, HANDLE_HASH_SIZE);
	if (handle_hash == NULL)
		return -ENOMEM;

	for (bucket = handle_hash + HANDLE_HASH_SIZE - 1; bucket >= handle_hash;
	     bucket--) {
		INIT_HLIST_HEAD(&bucket->head);
		spin_lock_init(&bucket->lock);
	}

	return 0;
}

static int cleanup_all_handles(void)
{
	int rc;
	int i;

	for (rc = i = 0; i < HANDLE_HASH_SIZE; i++) {
		struct portals_handle *h;

		spin_lock(&handle_hash[i].lock);
		hlist_for_each_entry_rcu(h, &handle_hash[i].head, h_link) {
			CERROR("force clean handle %#llx addr %p owner %p\n",
			       h->h_cookie, h, h->h_owner);

			class_handle_unhash_nolock(h);
			rc++;
		}
		spin_unlock(&handle_hash[i].lock);
	}

	return rc;
}

void class_handle_cleanup(void)
{
	int count;

	LASSERT(handle_hash != NULL);

	count = cleanup_all_handles();

	OBD_FREE_PTR_ARRAY_LARGE(handle_hash, HANDLE_HASH_SIZE);
	handle_hash = NULL;

	if (count != 0)
		CERROR("handle_count at cleanup: %d\n", count);
}

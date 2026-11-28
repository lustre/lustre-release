// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (c) 2007, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2012, 2016, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * Supplementary groups cache.
 */

#define DEBUG_SUBSYSTEM S_SEC

#include <linux/pid.h>
#include <linux/sched/signal.h>
#include <linux/umh.h>

#include <uapi/linux/lnet/lnet-types.h>
#include <upcall_cache.h>
#include "upcall_cache_internal.h"

static struct upcall_cache_entry *alloc_entry(struct upcall_cache *cache,
					      __u64 key, void *args)
{
	struct upcall_cache_entry *entry;

	OBD_ALLOC(entry, sizeof(*entry));
	if (!entry)
		return NULL;

	UC_CACHE_SET_NEW(entry);
	INIT_LIST_HEAD(&entry->ue_hash);
	entry->ue_key = key;
	atomic_set(&entry->ue_refcount, 0);
	init_waitqueue_head(&entry->ue_waitq);
	entry->ue_acquire_expire = 0;
	entry->ue_expire = 0;
	if (cache->uc_ops->init_entry) {
		cache->uc_ops->init_entry(entry, args);
		/* Once the init_entry failed(allocation failure, it will be
		 * marked as INVALID. Since the entry is not cached yet, so
		 * let's just free it without the cache lock.
		 */
		if (UC_CACHE_IS_INVALID(entry)) {
			free_entry(cache, entry);
			return NULL;
		}
	}
	return entry;
}

static inline int upcall_compare(struct upcall_cache *cache,
				 struct upcall_cache_entry *entry,
				 __u64 key, void *args)
{
	if (entry->ue_key != key)
		return -1;

	if (cache->uc_ops->upcall_compare)
		return cache->uc_ops->upcall_compare(cache, entry, key, args);

	return 0;
}

static inline int downcall_compare(struct upcall_cache *cache,
				   struct upcall_cache_entry *entry,
				   __u64 key, void *args)
{
	if (entry->ue_key != key)
		return -1;

	if (cache->uc_ops->downcall_compare)
		return cache->uc_ops->downcall_compare(cache, entry, key, args);

	return 0;
}

static inline int accept_expired(struct upcall_cache *cache,
				 struct upcall_cache_entry *entry)
{
	if (cache->uc_ops->accept_expired)
		return cache->uc_ops->accept_expired(cache, entry);

	return 0;
}

static inline void write_lock_from_read(rwlock_t *lock, bool *writelock)
{
	if (!*writelock) {
		read_unlock(lock);
		write_lock(lock);
		*writelock = true;
	}
}

/**
 * set_negative_entry() - cache the failed lookup of an entry
 * @cache: the upcall cache
 * @entry: entry that waits for its upcall result
 * @rc: error to return for lookups of this entry
 *
 * Keep @entry in the cache for uc_neg_expire seconds, so that the next
 * lookups of its key fail at once and start no new upcall.
 *
 * Context: Caller holds cache->uc_lock for write.
 * Return: true if the failure is cached
 */
static bool set_negative_entry(struct upcall_cache *cache,
			       struct upcall_cache_entry *entry, int rc)
{
	time64_t expire = READ_ONCE(cache->uc_neg_expire);

	if (!expire || rc == -EREMCHG ||
	    entry->ue_flags != UC_CACHE_ACQUIRING ||
	    list_empty(&entry->ue_hash))
		return false;

	entry->ue_rc = rc;
	entry->ue_expire = ktime_get_seconds() + expire;
	UC_CACHE_SET_VALID(entry);
	CDEBUG(D_OTHER, "%s: cache error %d for key %llu for %llds\n",
	       cache->uc_name, rc, entry->ue_key, expire);

	return true;
}

/* Return value:
 * 0 for suitable entry
 * 1 for unsuitable entry
 * -1 for expired entry
 */
static int check_unlink_entry(struct upcall_cache *cache,
			      struct upcall_cache_entry *entry,
			      bool writelock)
{
	time64_t now = ktime_get_seconds();
	int accept_exp = 0;

	if (UC_CACHE_IS_VALID(entry) && now < entry->ue_expire)
		return 0;

	if (UC_CACHE_IS_ACQUIRING(entry)) {
		/* a downcall fills the entry, wait for it */
		if (entry->ue_flags & UC_CACHE_PARSING ||
		    entry->ue_acquire_expire == 0 ||
		    now < entry->ue_acquire_expire)
			return 0;

		if (writelock) {
			/* the lookups that wait, and the next ones, fail at
			 * once rather than start another upcall
			 */
			if (set_negative_entry(cache, entry, -ETIMEDOUT)) {
				wake_up_all(&entry->ue_waitq);
				return 0;
			}
			UC_CACHE_SET_EXPIRED(entry);
			wake_up(&entry->ue_waitq);
		}
	} else if (!UC_CACHE_IS_INVALID(entry) && writelock) {
		UC_CACHE_SET_EXPIRED(entry);
	}

	/* a cached lookup failure is never used after it expires */
	accept_exp = entry->ue_rc ? 0 : accept_expired(cache, entry);
	if (writelock && !accept_exp) {
		list_del_init(&entry->ue_hash);
		if (!atomic_read(&entry->ue_refcount))
			free_entry(cache, entry);
	}
	return accept_exp ? -1 : 1;
}

int upcall_cache_set_upcall(struct upcall_cache *cache, const char *buffer,
			    size_t count, bool path_only)
{
	char *upcall;
	int rc = 0;

	if (count >= UC_CACHE_UPCALL_MAXPATH)
		return -E2BIG;

	OBD_ALLOC(upcall, count + 1);
	if (upcall == NULL)
		return -ENOMEM;

	/* Remove any extraneous bits from the upcall (e.g. linefeeds) */
	if (sscanf(buffer, "%s", upcall) != 1)
		GOTO(out, rc = -EINVAL);

	/* Accepted values are:
	 * - an absolute path to an executable
	 * - if path_only is false: "none", case insensitive
	 */
	if (upcall[0] != '/') {
		if (!path_only && strcasecmp(upcall, "NONE") == 0)
			snprintf(upcall, count + 1, "NONE");
		else
			GOTO(out, rc = -EINVAL);
	}

	down_write(&cache->uc_upcall_rwsem);
	strscpy(cache->uc_upcall, upcall, count + 1);
	up_write(&cache->uc_upcall_rwsem);

out:
	OBD_FREE(upcall, count + 1);
	return rc;
}
EXPORT_SYMBOL(upcall_cache_set_upcall);

/* a helper process started by upcall_cache_run_helper() */
struct upcall_helper {
	struct list_head	uh_list;
	struct pid		*uh_pid;
	time64_t		uh_start;
	bool			uh_killed;
};

/* runs in the new helper process before exec, so current is the helper */
static int upcall_helper_init(struct subprocess_info *info, struct cred *new)
{
	struct upcall_helper *uh = info->data;

	uh->uh_pid = get_pid(task_pid(current));

	return 0;
}

/**
 * upcall_helper_prune() - forget the helpers that have exited
 * @cache: the upcall cache
 * @max: most helpers allowed to run at once, 0 for no limit
 *
 * If all @max slots are still in use, kill the helpers that no lookup
 * waits for any more.  Otherwise helpers that never exit would keep all
 * slots forever.  Below the limit, slow helpers are left to finish.
 *
 * Context: Caller holds cache->uc_helper_lock.
 */
static void upcall_helper_prune(struct upcall_cache *cache, unsigned int max)
{
	struct upcall_helper *uh, *tmp;
	int killed = 0;
	time64_t old;

	list_for_each_entry_safe(uh, tmp, &cache->uc_helper_list, uh_list) {
		bool alive;

		rcu_read_lock();
		alive = pid_task(uh->uh_pid, PIDTYPE_PID) != NULL;
		rcu_read_unlock();
		if (alive)
			continue;
		list_del(&uh->uh_list);
		put_pid(uh->uh_pid);
		OBD_FREE_PTR(uh);
		cache->uc_helper_count--;
	}

	if (!max || cache->uc_helper_count < max)
		return;

	/* a lookup and its retry each wait uc_acquire_expire for an answer,
	 * which can come from the helper of the first try
	 */
	old = ktime_get_seconds() - cache->uc_acquire_expire *
				    (cache->uc_acquire_replay ? 2 : 1);
	list_for_each_entry(uh, &cache->uc_helper_list, uh_list) {
		if (uh->uh_killed || uh->uh_start >= old)
			continue;
		CDEBUG(D_OTHER, "%s: kill helper %d started at %lld\n",
		       cache->uc_name, pid_nr(uh->uh_pid), uh->uh_start);
		kill_pid(uh->uh_pid, SIGKILL, 1);
		uh->uh_killed = true;
		killed++;
	}
	if (killed)
		CWARN("%s: killed %d upcall helpers running over %llds, all %u slots in use, check the name service: rc = %d\n",
		      cache->uc_name, killed, cache->uc_acquire_expire *
		      (cache->uc_acquire_replay ? 2 : 1), max, -ETIMEDOUT);
}

/* take a helper slot, return false if all slots are in use */
static bool upcall_helper_get_slot(struct upcall_cache *cache)
{
	unsigned int max = READ_ONCE(cache->uc_helper_max);
	bool ok;

	spin_lock(&cache->uc_helper_lock);
	upcall_helper_prune(cache, max);
	ok = !max || cache->uc_helper_count < max;
	if (ok)
		cache->uc_helper_count++;
	spin_unlock(&cache->uc_helper_lock);

	return ok;
}

/**
 * upcall_cache_run_helper() - start the helper process of an upcall
 * @cache: the upcall cache
 * @argv: helper path and arguments, NULL terminated
 * @envp: helper environment, NULL terminated
 *
 * Start the helper and return once it has started, as
 * call_usermodehelper(UMH_WAIT_EXEC) does.  If cache->uc_helper_max
 * helpers are still running, wait up to uc_acquire_expire seconds for
 * one of them to exit or to be killed by upcall_helper_prune().  This
 * bounds the processes and memory that a name service which does not
 * answer can use.  Only the helper process itself is counted, so a
 * helper script must exec the program that does the lookup.
 *
 * Return:
 * * %0 - the helper started
 * * %-ETIMEDOUT - too many helpers running, none started
 * * %-errno - the helper could not be started
 */
int upcall_cache_run_helper(struct upcall_cache *cache, char **argv,
			    char **envp)
{
	time64_t deadline = ktime_get_seconds() + cache->uc_acquire_expire;
	struct subprocess_info *info;
	struct upcall_helper *uh;
	long delay = 1;
	int rc;

	if (!READ_ONCE(cache->uc_helper_max))
		return call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC);

	OBD_ALLOC_PTR(uh);
	if (!uh)
		return -ENOMEM;

	/* no notice when a helper exits, so check again with backoff */
	while (!upcall_helper_get_slot(cache)) {
		if (ktime_get_seconds() >= deadline) {
			OBD_FREE_PTR(uh);
			return -ETIMEDOUT;
		}
		schedule_timeout_idle(delay);
		delay = min_t(long, delay * 2, cfs_time_seconds(1));
	}

	info = call_usermodehelper_setup(argv[0], argv, envp, GFP_NOFS,
					 upcall_helper_init, NULL, uh);
	if (!info)
		GOTO(out_slot, rc = -ENOMEM);

	uh->uh_start = ktime_get_seconds();
	rc = call_usermodehelper_exec(info, UMH_WAIT_EXEC);
	if (rc < 0)
		GOTO(out_slot, rc);

	spin_lock(&cache->uc_helper_lock);
	list_add_tail(&uh->uh_list, &cache->uc_helper_list);
	spin_unlock(&cache->uc_helper_lock);

	return 0;

out_slot:
	spin_lock(&cache->uc_helper_lock);
	cache->uc_helper_count--;
	spin_unlock(&cache->uc_helper_lock);
	put_pid(uh->uh_pid);
	OBD_FREE_PTR(uh);

	return rc;
}
EXPORT_SYMBOL(upcall_cache_run_helper);

static inline int refresh_entry(struct upcall_cache *cache,
				struct upcall_cache_entry *entry, __u32 fsgid)
{
	LASSERT(cache->uc_ops->do_upcall);
	return cache->uc_ops->do_upcall(cache, entry);
}

struct upcall_cache_entry *upcall_cache_get_entry(struct upcall_cache *cache,
						  __u64 key, void *args)
{
	struct upcall_cache_entry *entry = NULL, *new = NULL, *next;
	struct upcall_cache_entry *best_exp;
	gid_t fsgid = (__u32)__kgid_val(INVALID_GID);
	struct group_info *ginfo = NULL;
	bool failedacquiring = false;
	unsigned long deadline = 0;
	struct list_head *head;
	wait_queue_entry_t wait;
	bool writelock;
	int rc = 0, rc2, found;

	ENTRY;

	LASSERT(cache);

	head = &cache->uc_hashtable[UC_CACHE_HASH_INDEX(key,
							cache->uc_hashsize)];
find_again:
	found = 0;
	if (new) {
		write_lock(&cache->uc_lock);
		writelock = true;
	} else {
		read_lock(&cache->uc_lock);
		writelock = false;
	}
find_with_lock:
	best_exp = NULL;
	list_for_each_entry_safe(entry, next, head, ue_hash) {
		/* check invalid & expired items */
		rc2 = check_unlink_entry(cache, entry, writelock);
		if (rc2 == -1) {
			/* look for most recent expired entry */
			if (upcall_compare(cache, entry, key, args) == 0 &&
			    (!best_exp ||
			     entry->ue_expire > best_exp->ue_expire))
				best_exp = entry;
		}
		if (rc2)
			continue;
		if (upcall_compare(cache, entry, key, args) == 0) {
			found = 1;
			break;
		}
	}

	if (!found) {
		if (best_exp) {
			if (!writelock) {
				/* We found an expired but potentially usable
				 * entry while holding the read lock, so convert
				 * it to a write lock and find again, to check
				 * that entry was not modified/freed in between.
				 */
				write_lock_from_read(&cache->uc_lock,
						     &writelock);
				goto find_with_lock;
			}
			/* let's use that expired entry */
			entry = best_exp;
			get_entry(entry);
			goto out;
		}
		if (!new) {
			if (writelock)
				write_unlock(&cache->uc_lock);
			else
				read_unlock(&cache->uc_lock);
			new = alloc_entry(cache, key, args);
			if (!new) {
				CERROR("%s: fail to alloc entry: rc = %d\n",
				       cache->uc_name, -ENOMEM);
				RETURN(ERR_PTR(-ENOMEM));
			}
			goto find_again;
		} else {
			list_add(&new->ue_hash, head);
			entry = new;
		}
	} else {
		if (new) {
			free_entry(cache, new);
			new = NULL;
		} else if (!writelock) {
			/* We found an entry while holding the read lock, so
			 * convert it to a write lock and find again, to check
			 * that entry was not modified/freed in between.
			 */
			write_lock_from_read(&cache->uc_lock, &writelock);
			found = 0;
			goto find_with_lock;
		}
		if (best_exp) {
			list_del_init(&best_exp->ue_hash);
			if (!atomic_read(&best_exp->ue_refcount))
				free_entry(cache, best_exp);
		}
		list_move(&entry->ue_hash, head);
	}
	/* now we hold a write lock */
	get_entry(entry);

	/* special processing of supp groups for identity upcall */
	if (strcmp(cache->uc_upcall, IDENTITY_UPCALL_INTERNAL) == 0) {
		write_unlock(&cache->uc_lock);
		rc = upcall_cache_get_entry_internal(cache, entry, args,
						     &fsgid, &ginfo);
		write_lock(&cache->uc_lock);
		if (rc) {
			if (entry == new)
				UC_CACHE_SET_INVALID(entry);
			put_entry(cache, entry);
			GOTO(out, entry = ERR_PTR(rc));
		}
	}

	/* acquire for new one */
	if (UC_CACHE_IS_NEW(entry)) {
		/* a wait for a helper slot counts in the acquire time */
		time64_t start = ktime_get_seconds();

		deadline = jiffies + cfs_time_seconds(cache->uc_acquire_expire);
		UC_CACHE_CLEAR_NEW(entry);
		if (strcmp(cache->uc_upcall, IDENTITY_UPCALL_INTERNAL) == 0) {
			refresh_entry_internal(cache, entry, fsgid, &ginfo);
		} else {
			UC_CACHE_SET_ACQUIRING(entry);
			write_unlock(&cache->uc_lock);
			rc = refresh_entry(cache, entry, fsgid);
			write_lock(&cache->uc_lock);
		}
		entry->ue_acquire_expire = start + cache->uc_acquire_expire;
		/* a helper of an earlier try can answer while this one
		 * waits for a slot: use that answer
		 */
		if (rc < 0 && (!UC_CACHE_IS_ACQUIRING(entry) ||
			       entry->ue_flags & UC_CACHE_PARSING))
			rc = 0;
		if (rc < 0) {
			if (!set_negative_entry(cache, entry, rc)) {
				UC_CACHE_CLEAR_ACQUIRING(entry);
				UC_CACHE_SET_INVALID(entry);
			}
			wake_up(&entry->ue_waitq);
			if (unlikely(rc == -EREMCHG)) {
				put_entry(cache, entry);
				GOTO(out, entry = ERR_PTR(rc));
			}
		}
	}
	/* someone (and only one) is doing upcall upon this item,
	 * wait it to complete */
	if (UC_CACHE_IS_ACQUIRING(entry)) {
		long expiry = MAX_SCHEDULE_TIMEOUT;
		long left;

		if (entry == new)
			expiry = max_t(long, deadline - jiffies, 1);

		init_wait(&wait);
		add_wait_queue(&entry->ue_waitq, &wait);
		set_current_state(TASK_INTERRUPTIBLE);
		write_unlock(&cache->uc_lock);

		left = schedule_timeout(expiry);

		write_lock(&cache->uc_lock);
		remove_wait_queue(&entry->ue_waitq, &wait);
		if (UC_CACHE_IS_ACQUIRING(entry)) {
			/* we're interrupted or upcall failed in the middle */
			rc = left > 0 ? -EINTR : -ETIMEDOUT;
			/* if we waited uc_acquire_expire, we can try again
			 * with same data, but only if acquire is replayable
			 */
			if (left <= 0 && !cache->uc_acquire_replay)
				failedacquiring = true;
			if (!failedacquiring) {
				failedacquiring = true;
				new = NULL;
				CDEBUG(D_OTHER,
				       "retry acquire for key %llu (got %d)\n",
				       entry->ue_key, rc);
				/* the retry must not find this entry again */
				if (left <= 0 && !UC_CACHE_IS_EXPIRED(entry)) {
					UC_CACHE_SET_EXPIRED(entry);
					list_del_init(&entry->ue_hash);
					wake_up_all(&entry->ue_waitq);
				}
				put_entry(cache, entry);
				write_unlock(&cache->uc_lock);
				goto find_again;
			}
			if (rc == -ETIMEDOUT)
				set_negative_entry(cache, entry, rc);
			wake_up_all(&entry->ue_waitq);
			CERROR("%s: acquire for key %lld after %llu: rc = %d\n",
			       cache->uc_name, entry->ue_key,
			       cache->uc_acquire_expire, rc);
			put_entry(cache, entry);
			GOTO(out, entry = ERR_PTR(rc));
		}
	}

	/* invalid means error, don't need to try again */
	if (UC_CACHE_IS_INVALID(entry)) {
		put_entry(cache, entry);
		GOTO(out, entry = ERR_PTR(-EIDRM));
	}

	/* check expired
	 * We can't refresh the existing one because some
	 * memory might be shared by multiple processes.
	 */
	if (check_unlink_entry(cache, entry, writelock)) {
		/* if expired, try again. but if this entry is
		 * created by me but too quickly turn to expired
		 * without any error, should at least give a
		 * chance to use it once.
		 */
		if (entry != new) {
			/* as stated above, we already hold a write lock */
			put_entry(cache, entry);
			write_unlock(&cache->uc_lock);
			new = NULL;
			goto find_again;
		}
	}

	/* a failed lookup cached by set_negative_entry() */
	if (entry->ue_rc) {
		rc = entry->ue_rc;
		put_entry(cache, entry);
		GOTO(out, entry = ERR_PTR(rc));
	}

	/* Now we know it's good */
out:
	if (writelock)
		write_unlock(&cache->uc_lock);
	else
		read_unlock(&cache->uc_lock);
	if (ginfo)
		groups_free(ginfo);
	if (IS_ERR(entry))
		CDEBUG(D_OTHER, "no entry found: rc = %ld\n", PTR_ERR(entry));
	else
		CDEBUG(D_OTHER, "found entry %p flags 0x%x\n",
		       entry, entry->ue_flags);
	RETURN(entry);
}
EXPORT_SYMBOL(upcall_cache_get_entry);

void upcall_cache_get_entry_raw(struct upcall_cache_entry *entry)
{
	get_entry(entry);
}
EXPORT_SYMBOL(upcall_cache_get_entry_raw);

void upcall_cache_update_entry(struct upcall_cache *cache,
			       struct upcall_cache_entry *entry,
			       time64_t expire, int state)
{
	write_lock(&cache->uc_lock);
	entry->ue_expire = expire;
	if (!state)
		UC_CACHE_SET_VALID(entry);
	else
		entry->ue_flags |= state;
	write_unlock(&cache->uc_lock);
}
EXPORT_SYMBOL(upcall_cache_update_entry);

void upcall_cache_put_entry(struct upcall_cache *cache,
			    struct upcall_cache_entry *entry)
{
	ENTRY;

	if (!entry) {
		EXIT;
		return;
	}

	LASSERT(atomic_read(&entry->ue_refcount) > 0);
	write_lock(&cache->uc_lock);
	put_entry(cache, entry);
	write_unlock(&cache->uc_lock);
	EXIT;
}
EXPORT_SYMBOL(upcall_cache_put_entry);

int upcall_cache_downcall(struct upcall_cache *cache, __s32 err, __u64 key,
			  void *args)
{
	struct upcall_cache_entry *entry = NULL;
	struct list_head *head;
	int found = 0, rc = 0;
	bool writelock = false;
	bool cached = false;

	ENTRY;

	LASSERT(cache);

	head = &cache->uc_hashtable[UC_CACHE_HASH_INDEX(key,
							cache->uc_hashsize)];

	read_lock(&cache->uc_lock);
	list_for_each_entry(entry, head, ue_hash) {
		if (downcall_compare(cache, entry, key, args) == 0) {
			found = 1;
			get_entry(entry);
			break;
		}
	}

	if (!found) {
		CDEBUG(D_OTHER, "%s: upcall for key %llu not expected\n",
		       cache->uc_name, key);
		/* haven't found, it's possible */
		read_unlock(&cache->uc_lock);
		RETURN(-EINVAL);
	}

	/* all the paths below can change the entry */
	write_lock_from_read(&cache->uc_lock, &writelock);

	/* another downcall fills the entry, keep its answer */
	if (entry->ue_flags & UC_CACHE_PARSING) {
		CDEBUG(D_OTHER, "%s: entry %p (key %llu) is being filled\n",
		       cache->uc_name, entry, entry->ue_key);
		GOTO(out_put, rc = err);
	}

	if (err) {
		CDEBUG(D_OTHER, "%s: upcall for key %llu returned %d\n",
		       cache->uc_name, entry->ue_key, err);
		/* keep a failure already cached, e.g. for a helper retry.
		 * Return -EIDRM to lookups as before; the helper error must
		 * not be -EREMCHG, which callers take as "no upcall".
		 */
		if (entry->ue_rc && UC_CACHE_IS_VALID(entry))
			cached = true;
		else
			cached = set_negative_entry(cache, entry, -EIDRM);
		GOTO(out, rc = err);
	}

	if (!UC_CACHE_IS_ACQUIRING(entry)) {
		if (!entry->ue_rc || !UC_CACHE_IS_VALID(entry) ||
		    ktime_get_seconds() >= entry->ue_expire) {
			CDEBUG(D_RPCTRACE,
			       "%s: found uptodate entry %p (key %llu)\n",
			       cache->uc_name, entry, entry->ue_key);
			GOTO(out, rc = 0);
		}
		/* An answer that came after the lookup gave up replaces the
		 * cached failure.
		 */
		CDEBUG(D_OTHER, "%s: late answer for key %llu, was %d\n",
		       cache->uc_name, entry->ue_key, entry->ue_rc);
		entry->ue_rc = 0;
		entry->ue_expire = 0;
		entry->ue_acquire_expire = ktime_get_seconds() +
					   cache->uc_acquire_expire;
		UC_CACHE_SET_ACQUIRING(entry);
	}

	if (UC_CACHE_IS_INVALID(entry) || UC_CACHE_IS_EXPIRED(entry)) {
		CERROR("%s: found a stale entry %p (key %llu) in ioctl\n",
		       cache->uc_name, entry, entry->ue_key);
		GOTO(out, rc = -EINVAL);
	}

	/* lookups wait, and other downcalls stay out, while it is filled */
	entry->ue_flags |= UC_CACHE_PARSING;
	write_unlock(&cache->uc_lock);
	if (cache->uc_ops->parse_downcall)
		rc = cache->uc_ops->parse_downcall(cache, entry, args);
	write_lock(&cache->uc_lock);
	entry->ue_flags &= ~UC_CACHE_PARSING;
	if (rc) {
		cached = set_negative_entry(cache, entry, rc);
		GOTO(out, rc);
	}
	/* flushed meanwhile, the answer goes with the entry */
	if (UC_CACHE_IS_INVALID(entry) || UC_CACHE_IS_EXPIRED(entry))
		GOTO(out, rc = -EINVAL);

	if (!entry->ue_expire)
		entry->ue_expire = ktime_get_seconds() + cache->uc_entry_expire;
	UC_CACHE_SET_VALID(entry);
	CDEBUG(D_OTHER, "%s: created upcall cache entry %p for key %llu\n",
	       cache->uc_name, entry, entry->ue_key);
out:
	if (rc && !cached) {
		UC_CACHE_SET_INVALID(entry);
		list_del_init(&entry->ue_hash);
	}
	UC_CACHE_CLEAR_ACQUIRING(entry);
	wake_up(&entry->ue_waitq);
out_put:
	put_entry(cache, entry);
	write_unlock(&cache->uc_lock);

	RETURN(rc);
}
EXPORT_SYMBOL(upcall_cache_downcall);

void upcall_cache_flush(struct upcall_cache *cache, int force)
{
	struct upcall_cache_entry *entry, *next;
	int i;

	ENTRY;

	write_lock(&cache->uc_lock);
	for (i = 0; i < cache->uc_hashsize; i++) {
		list_for_each_entry_safe(entry, next,
					 &cache->uc_hashtable[i], ue_hash) {
			if (!force && atomic_read(&entry->ue_refcount)) {
				UC_CACHE_SET_EXPIRED(entry);
				continue;
			}
			LASSERT(!atomic_read(&entry->ue_refcount));
			free_entry(cache, entry);
		}
	}
	write_unlock(&cache->uc_lock);
	EXIT;
}
EXPORT_SYMBOL(upcall_cache_flush);

static void upcall_cache_flush_entry(struct upcall_cache *cache, __u64 key,
				     void *args, enum upcall_cache_state state)
{
	struct list_head *head;
	struct upcall_cache_entry *entry;
	int found = 0;

	ENTRY;

	head = &cache->uc_hashtable[UC_CACHE_HASH_INDEX(key,
							cache->uc_hashsize)];

	write_lock(&cache->uc_lock);
	list_for_each_entry(entry, head, ue_hash) {
		if (upcall_compare(cache, entry, key, args) == 0) {
			found = 1;
			break;
		}
	}

	if (found) {
		CWARN("%s: flush entry %p: key %llu, ref %d, fl %x, cur %lld, ex %lld/%lld\n",
		      cache->uc_name, entry, entry->ue_key,
		      atomic_read(&entry->ue_refcount), entry->ue_flags,
		      ktime_get_real_seconds(), entry->ue_acquire_expire,
		      entry->ue_expire);
		get_entry(entry);
		entry->ue_flags |= state;
		put_entry(cache, entry);
	}
	write_unlock(&cache->uc_lock);
	EXIT;
}

void upcall_cache_flush_one(struct upcall_cache *cache, __u64 key, void *args)
{
	upcall_cache_flush_entry(cache, key, args, UC_CACHE_EXPIRED);
}
EXPORT_SYMBOL(upcall_cache_flush_one);

void upcall_cache_invalidate_one(struct upcall_cache *cache, __u64 key,
				 void *args)
{
	upcall_cache_flush_entry(cache, key, args, UC_CACHE_INVALID);
}
EXPORT_SYMBOL(upcall_cache_invalidate_one);

void upcall_cache_invalidate_all(struct upcall_cache *cache)
{
	struct upcall_cache_entry *entry, *next;
	int i;

	ENTRY;

	write_lock(&cache->uc_lock);
	for (i = 0; i < cache->uc_hashsize; i++) {
		list_for_each_entry_safe(entry, next,
					 &cache->uc_hashtable[i], ue_hash) {
			get_entry(entry);
			UC_CACHE_SET_INVALID(entry);
			put_entry(cache, entry);
		}
	}
	write_unlock(&cache->uc_lock);
	EXIT;
}
EXPORT_SYMBOL(upcall_cache_invalidate_all);

struct upcall_cache *upcall_cache_init(const char *name, const char *upcall,
				       int hashsz, time64_t entry_expire,
				       time64_t acquire_expire, bool replayable,
				       struct upcall_cache_ops *ops)
{
	struct upcall_cache *cache;
	int i;

	ENTRY;

	OBD_ALLOC(cache, sizeof(*cache));
	if (!cache)
		RETURN(ERR_PTR(-ENOMEM));

	rwlock_init(&cache->uc_lock);
	init_rwsem(&cache->uc_upcall_rwsem);
	spin_lock_init(&cache->uc_helper_lock);
	INIT_LIST_HEAD(&cache->uc_helper_list);
	cache->uc_hashsize = hashsz;
	OBD_ALLOC(cache->uc_hashtable,
		     sizeof(*cache->uc_hashtable) * cache->uc_hashsize);
	if (!cache->uc_hashtable)
		RETURN(ERR_PTR(-ENOMEM));
	for (i = 0; i < cache->uc_hashsize; i++)
		INIT_LIST_HEAD(&cache->uc_hashtable[i]);
	strscpy(cache->uc_name, name, sizeof(cache->uc_name));
	/* upcall pathname proc tunable */
	strscpy(cache->uc_upcall, upcall, sizeof(cache->uc_upcall));
	cache->uc_entry_expire = entry_expire;
	cache->uc_acquire_expire = acquire_expire;
	cache->uc_acquire_replay = replayable;
	cache->uc_ops = ops;

	RETURN(cache);
}
EXPORT_SYMBOL(upcall_cache_init);

void upcall_cache_cleanup(struct upcall_cache *cache)
{
	struct upcall_helper *uh, *tmp;

	if (!cache)
		return;
	upcall_cache_flush_all(cache);
	list_for_each_entry_safe(uh, tmp, &cache->uc_helper_list, uh_list) {
		list_del(&uh->uh_list);
		put_pid(uh->uh_pid);
		OBD_FREE_PTR(uh);
	}
	OBD_FREE(cache->uc_hashtable,
		    sizeof(*cache->uc_hashtable) * cache->uc_hashsize);
	OBD_FREE(cache, sizeof(*cache));
}
EXPORT_SYMBOL(upcall_cache_cleanup);

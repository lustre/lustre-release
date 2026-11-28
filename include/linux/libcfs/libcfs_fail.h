/* SPDX-License-Identifier: GPL-2.0 */

/*
 * Copyright (c) 2007, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2011, 2014, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 */

#ifndef _LIBCFS_FAIL_H
#define _LIBCFS_FAIL_H

#include <linux/types.h>
#include <linux/string.h>
#include <linux/libcfs/libcfs.h>
#include <linux/libcfs/libcfs_debug.h>
#include <linux/libcfs/libcfs_private.h>

extern unsigned long cfs_fail_loc;
extern u64 cfs_fail_val;
extern int cfs_fail_err;

extern wait_queue_head_t cfs_race_waitq;
extern int cfs_race_state;

int __cfs_fail_check_set(u64 id, u64 value, int set);
void cfs_fail_print_named(const char *file, const char *func, int line,
			  u64 id, u64 value, bool quiet);
int __cfs_fail_timeout_set(const char *file, const char *func, int line,
			   u64 id, u64 value, int ms, int set);

enum {
	CFS_FAIL_LOC_NOSET = 0,
	CFS_FAIL_LOC_ORSET = 1,
	CFS_FAIL_LOC_RESET = 2,
	CFS_FAIL_LOC_VALUE = 3
};

/*
 * Failure ranges:
 *	"0x0100 - 0x3fff" for Lustre
 *	"0xe000 - 0xefff" for LNet
 *	"0xf000 - 0xffff" for LNDs
 *	"0x0000000100000000 - 0x7fffffff00000000" for CFS_FAIL_NAMED()
 *
 * New failure locations should use CFS_FAIL_NAMED() and set fail_loc by
 * name, instead of adding a numbered OBD_FAIL_* define.  The numbered
 * values are kept unchanged for interop testing with older versions.
 */

/* Failure injection control */
#define CFS_FAIL_MASK_SYS    0x0000FF00
#define CFS_FAIL_MASK_NAMED  0x7FFFFFFF00000000ULL /* name hash, 64-bit */
#define CFS_FAIL_MASK_LOC   (0x000000FF | CFS_FAIL_MASK_SYS | \
			     CFS_FAIL_MASK_NAMED)
#define CFS_FAIL_NAME_MAX    64
/* CFS_FAIL_NAMED() value until computed, it matches no location */
#define CFS_FAIL_NAMED_NONE  CFS_FAIL_MASK_LOC

#define CFS_FAILED_BIT       30
/* CFS_FAILED is 0x40000000 */
#define CFS_FAILED          BIT(CFS_FAILED_BIT)

#define CFS_FAIL_ONCE_BIT    31
/* CFS_FAIL_ONCE is 0x80000000 */
#define CFS_FAIL_ONCE       BIT(CFS_FAIL_ONCE_BIT)

/* The following flags aren't made to be combined */
#define CFS_FAIL_SKIP        0x20000000 /* skip N times then fail */
#define CFS_FAIL_SOME        0x10000000 /* only fail N times */
#define CFS_FAIL_RAND        0x08000000 /* fail 1/N of the times */
#define CFS_FAIL_USR1        0x04000000 /* user flag */

/* CFS_FAULT may be combined with any one of the above flags. */
#define CFS_FAULT	     0x02000000 /* match any CFS_FAULT_CHECK */

u64 cfs_fail_name_id(const char *name, size_t len);
void cfs_fail_loc_name_set(const char *name);

static inline u64 cfs_fail_named_cached(u64 *cache, const char *name)
{
	u64 id = READ_ONCE(*cache);

	if (likely(id))
		return id;
	if (cfs_fail_loc) {
		id = cfs_fail_name_id(name, strlen(name));
		WRITE_ONCE(*cache, id);
	}

	/* ID 0 would match a fail_loc that has only flags set */
	return id ?: CFS_FAIL_NAMED_NONE;
}

/**
 * CFS_FAIL_NAMED() - fail_loc ID of a named failure location
 * @name: location name, a bare token such as LIBCFS_FAIL_LOC_READ
 *
 * Usable as the @id of every CFS_FAIL_* and CFS_RACE* macro, as the
 * @value of CFS_FAIL_CHECK_VALUE(), or as the new fail_loc @value of the
 * _RESET macros.  The @value of the _ORSET macros holds flags, not a
 * location.  Tests set it with "lctl set_param fail_loc=NAME[,once]".
 * The ID is a hash of the name, so it needs no central list, and is the
 * same on every node and in every build.  It is computed the first time
 * the site runs with fail_loc set, then cached there.  It is not a
 * constant expression, so it cannot be used in a static initializer or a
 * case label.  It is CFS_FAIL_NAMED_NONE until computed, so a copy kept
 * for longer than the current operation may never match.  The ID is above
 * 32 bits, so keep it in a u64, as are cfs_fail_val and the fail ID
 * arguments and fields of the Lustre target code.
 *
 * Return: the fail_loc ID for @name, or CFS_FAIL_NAMED_NONE if not
 * computed yet
 */
#define CFS_FAIL_NAMED(name)						\
({									\
	static u64 cfs_fail_named_id;					\
									\
	BUILD_BUG_ON(sizeof(#name) > CFS_FAIL_NAME_MAX + 9 + 1);	\
	cfs_fail_named_cached(&cfs_fail_named_id, #name);		\
})

static inline bool CFS_FAIL_PRECHECK(u64 id)
{
	return unlikely(cfs_fail_loc != 0 &&
	      ((cfs_fail_loc & CFS_FAIL_MASK_LOC) == (id & CFS_FAIL_MASK_LOC) ||
	       (cfs_fail_loc & id & CFS_FAULT)));
}

#define UNLIKELY_CHECK_SET(id, value, set, quiet)			\
	(unlikely(cfs_fail_check_set_loc(__FILE__, __func__, __LINE__,	\
					 id, value, set, quiet)))

static inline int cfs_fail_check_set_loc(const char *file, const char *func,
					 int line, u64 id, u64 value,
					 int set, int quiet)
{
	int ret = 0;

	if (CFS_FAIL_PRECHECK(id)) {
		/* set failed_once before the CFS_FAILED flag is set below */
		unsigned long failed_once = cfs_fail_loc & CFS_FAILED;

		ret = __cfs_fail_check_set(id, value, set);
		if (ret && (id & CFS_FAIL_MASK_NAMED))
			cfs_fail_print_named(file, func, line, id, value,
					     quiet && failed_once);
		else if (ret)
			CDEBUG_LIMIT_LOC(file, func, line,
					 (quiet && failed_once) ?
						D_INFO : D_CONSOLE,
					 "*** cfs_fail_loc=%llx, val=%llu***\n",
					 id, value);
	}

	return ret;
}

/* Helper function to check if fail_val targets a specific index.
 * Supports three modes:
 *   0            - target all indices
 *   1..0xffff    - target single index (index == fail_val - 1)
 *   0x10000+     - bitmask mode: bits 0-15 are a bitmask of target indices
 *
 * Returns true if the given index should fail, false otherwise.
 */
static inline bool cfs_fail_index(u64 fail_val, unsigned int index)
{
	if (fail_val == 0)
		return true; /* fail all */
	if (fail_val > 0xffff)
		return (index < 16) && (fail_val & BIT(index)); /* bitmask mode */

	return index == (fail_val - 1); /* single index mode */
}

/* Build the fail_val for CFS_FAIL_CHECK_VALUE() that selects item @sub of
 * index @index, for example one of the stripes that an overstriped file has
 * on one OST.  Unlike cfs_fail_index(), it returns a fail_val rather than
 * testing one: fail_val is (index << 16 | sub) with no +1 offset, so 0 is
 * index 0 item 0, and fail_val -1 matches every item.
 */
static inline unsigned int cfs_fail_val_index_sub(unsigned int index,
						  unsigned int sub)
{
	return (index & 0xffff) << 16 | (sub & 0xffff);
}

/*
 * If id hit cfs_fail_loc, return 1, otherwise return 0
 */
#define CFS_FAIL_CHECK(id) \
	UNLIKELY_CHECK_SET(id, cfs_fail_val, CFS_FAIL_LOC_NOSET, 0)
#define CFS_FAIL_CHECK_QUIET(id) \
	UNLIKELY_CHECK_SET(id, cfs_fail_val, CFS_FAIL_LOC_NOSET, 1)

/*
 * If id hit cfs_fail_loc and cfs_fail_val == (-1 or value) return 1,
 * otherwise return 0
 */
#define CFS_FAIL_CHECK_VALUE(id, value) \
	UNLIKELY_CHECK_SET(id, value, CFS_FAIL_LOC_VALUE, 0)
#define CFS_FAIL_CHECK_VALUE_QUIET(id, value) \
	UNLIKELY_CHECK_SET(id, value, CFS_FAIL_LOC_VALUE, 1)

/*
 * If id hit cfs_fail_loc, cfs_fail_loc |= value and return 1,
 * otherwise return 0
 */
#define CFS_FAIL_CHECK_ORSET(id, value) \
	UNLIKELY_CHECK_SET(id, value, CFS_FAIL_LOC_ORSET, 0)
#define CFS_FAIL_CHECK_ORSET_QUIET(id, value) \
	UNLIKELY_CHECK_SET(id, value, CFS_FAIL_LOC_ORSET, 1)

/*
 * If id hit cfs_fail_loc, cfs_fail_loc = value and return 1,
 * otherwise return 0
 */
#define CFS_FAIL_CHECK_RESET(id, value) \
	UNLIKELY_CHECK_SET(id, value, CFS_FAIL_LOC_RESET, 0)
#define CFS_FAIL_CHECK_RESET_QUIET(id, value) \
	UNLIKELY_CHECK_SET(id, value, CFS_FAIL_LOC_RESET, 1)

#define UNLIKELY_TIMEOUT_SET(id, value, ms, set) \
	(unlikely(cfs_fail_timeout_set_loc(__FILE__, __func__, __LINE__, \
					   id, value, ms, set)))

static inline int cfs_fail_timeout_set_loc(const char *file, const char *func,
					   int line, u64 id, u64 value,
					   int ms, int set)
{
	if (CFS_FAIL_PRECHECK(id))
		return __cfs_fail_timeout_set(file, func, line, id, value, ms,
					      set);
	return 0;
}

/* If id hit cfs_fail_loc, sleep for seconds or milliseconds */
#define CFS_FAIL_TIMEOUT(id, secs) \
	UNLIKELY_TIMEOUT_SET(id, cfs_fail_val, (secs)*1000, CFS_FAIL_LOC_NOSET)
#define CFS_FAIL_TIMEOUT_MS(id, ms) \
	UNLIKELY_TIMEOUT_SET(id, cfs_fail_val, ms, CFS_FAIL_LOC_NOSET)

/*
 * If id hit cfs_fail_loc, cfs_fail_loc |= value and
 * sleep seconds or milliseconds
 */
#define CFS_FAIL_TIMEOUT_ORSET(id, value, secs) \
	UNLIKELY_TIMEOUT_SET(id, value, (secs) * 1000, CFS_FAIL_LOC_ORSET)

#define CFS_FAIL_TIMEOUT_RESET(id, value, secs) \
	UNLIKELY_TIMEOUT_SET(id, value, (secs) * 1000, CFS_FAIL_LOC_RESET)

#define CFS_FAIL_TIMEOUT_MS_ORSET(id, value, ms) \
	UNLIKELY_TIMEOUT_SET(id, value, ms, CFS_FAIL_LOC_ORSET)
#define CFS_FAULT_CHECK(id)			\
	CFS_FAIL_CHECK(CFS_FAULT | (id))

/*
 * The idea here is to synchronise two threads to force a race. The
 * first thread that calls this with a matching fail_loc is put to
 * sleep. The next thread that calls with the same fail_loc wakes up
 * the first and continues.
 */
static inline void cfs_race_loc(const char *file, const char *func, int line,
				u64 id)
{
	if (CFS_FAIL_PRECHECK(id)) {
		if (unlikely(__cfs_fail_check_set(id, 0, CFS_FAIL_LOC_NOSET))) {
			int rc;
			cfs_race_state = 0;
			CDEBUG_LIMIT_LOC(file, func, line, D_ERROR,
					 "cfs_race id %llx sleeping\n", id);
			/*
			 * XXX: don't wait forever as there is no guarantee
			 * that this branch is executed first. for testing
			 * purposes this construction works good enough
			 */
			rc = wait_event_interruptible_timeout(cfs_race_waitq,
						      cfs_race_state != 0,
						      cfs_time_seconds(5));
			CDEBUG_LIMIT_LOC(file, func, line, D_ERROR,
					 "cfs_fail_race id %llx awake: rc=%d\n",
					 id, rc);
		} else {
			CDEBUG_LIMIT_LOC(file, func, line, D_ERROR,
					 "cfs_fail_race id %llx waking\n", id);
			cfs_race_state = 1;
			wake_up(&cfs_race_waitq);
		}
	}
}
#define CFS_RACE(id) cfs_race_loc(__FILE__, __func__, __LINE__, id)

/**
 * Wait on race.
 *
 * The first thread that calls this with a matching fail_loc is put to sleep,
 * but subseqent callers of this won't sleep. Until another thread that calls
 * cfs_race_wakeup(), the first thread will be woken up and continue.
 */
static inline void cfs_race_wait_loc(const char *file, const char *func,
				     int line, u64 id)
{
	if (CFS_FAIL_PRECHECK(id)) {
		if (unlikely(__cfs_fail_check_set(id, 0, CFS_FAIL_LOC_NOSET))) {
			int rc;

			cfs_race_state = 0;
			CDEBUG_LIMIT_LOC(file, func, line, D_ERROR,
					 "cfs_race id %llx sleeping\n", id);
			rc = wait_event_interruptible(cfs_race_waitq,
						      cfs_race_state != 0);
			CDEBUG_LIMIT_LOC(file, func, line, D_ERROR,
					 "cfs_fail_race id %llx awake: rc=%d\n",
					 id, rc);
		}
	}
}
#define CFS_RACE_WAIT(id) cfs_race_wait_loc(__FILE__, __func__, __LINE__, id)

/**
 * Wake up the thread that is waiting on the matching fail_loc.
 */
static inline void cfs_race_wakeup_loc(const char *file, const char *func,
				       int line, u64 id)
{
	if (CFS_FAIL_PRECHECK(id)) {
		if (likely(!__cfs_fail_check_set(id, 0, CFS_FAIL_LOC_NOSET))) {
			CDEBUG_LIMIT_LOC(file, func, line, D_ERROR,
					 "cfs_fail_race id %llx waking\n", id);
			cfs_race_state = 1;
			wake_up(&cfs_race_waitq);
		}
	}
}
#define CFS_RACE_WAKEUP(id) cfs_race_wakeup_loc(__FILE__, __func__, __LINE__,id)

#endif /* _LIBCFS_FAIL_H */

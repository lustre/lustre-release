// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (c) 2007, 2010, Oracle and/or its affiliates. All rights reserved.
 * Use is subject to license terms.
 *
 * Copyright (c) 2012, 2015, Intel Corporation.
 */

/*
 * This file is part of Lustre, http://www.lustre.org/
 */

#define DEBUG_SUBSYSTEM S_LNET

#include <linux/types.h>
#include <linux/slab.h>
#include <linux/module.h>
#include <linux/random.h>
#include <linux/ctype.h>
#include <linux/string.h>
#include <linux/libcfs/libcfs.h>
#include <linux/libcfs/libcfs_fail.h>

unsigned long cfs_fail_loc;
EXPORT_SYMBOL(cfs_fail_loc);

u64 cfs_fail_val;
EXPORT_SYMBOL(cfs_fail_val);

int cfs_fail_err;
EXPORT_SYMBOL(cfs_fail_err);

/* name last written to fail_loc, or "" if none, for cfs_fail_print_named() */
static char cfs_fail_loc_name[CFS_FAIL_NAME_MAX + 10];

DECLARE_WAIT_QUEUE_HEAD(cfs_race_waitq);
EXPORT_SYMBOL(cfs_race_waitq);

int cfs_race_state;
EXPORT_SYMBOL(cfs_race_state);

/**
 * cfs_fail_name_id() - convert a failure location name to its fail_loc ID
 * @name: location name, with or without an OBD_FAIL_ or CFS_FAIL_ prefix
 * @len: length of @name
 *
 * The ID is the 32-bit FNV-1a hash of the upper-case name without its
 * prefix, masked to 31 bits and shifted into CFS_FAIL_MASK_NAMED, so it
 * never matches a numbered location or a flag in the low 32 bits.  Bit 63
 * stays clear so tests can handle the ID as a positive shell number.
 * fail_loc_id() in test-framework.sh and check_fail_names.sh compute the
 * same value, so keep them in sync.
 *
 * Return: the fail_loc ID, or 0 if @name is empty, too long, or has a
 * character other than A-Z, a-z, 0-9 and '_'
 */
u64 cfs_fail_name_id(const char *name, size_t len)
{
	u32 hash = 0x811c9dc5;
	size_t i;

	if (len > 9 && (!strncasecmp(name, "OBD_FAIL_", 9) ||
			!strncasecmp(name, "CFS_FAIL_", 9))) {
		name += 9;
		len -= 9;
	}
	if (len == 0 || len > CFS_FAIL_NAME_MAX)
		return 0;

	for (i = 0; i < len; i++) {
		char c = name[i];

		if (!isascii(c) || (!isalnum(c) && c != '_'))
			return 0;
		hash ^= (u8)toupper(c);
		hash *= 0x01000193;
	}

	hash &= 0x7fffffff;

	return (u64)(hash ?: 1) << 32;
}
EXPORT_SYMBOL(cfs_fail_name_id);

/**
 * cfs_fail_loc_name_set() - save the name written to fail_loc
 * @name: location name, or NULL if fail_loc was set by number
 *
 * Called before the new fail_loc is set, so that the console message of a
 * location that fails right away already finds its name.
 */
void cfs_fail_loc_name_set(const char *name)
{
	strscpy(cfs_fail_loc_name, name ?: "", sizeof(cfs_fail_loc_name));
}

/**
 * cfs_fail_print_named() - print the console message of a named location
 * @file: source file of the failure location
 * @func: function of the failure location
 * @line: line of the failure location
 * @id: fail_loc ID of the location, from CFS_FAIL_NAMED()
 * @value: value of the check, as in cfs_fail_check_set_loc()
 * @quiet: print to the debug log only
 *
 * The name is deliberately copied without a lock, so a racing write to
 * fail_loc can leave a mix of two names in the copy.  The name is only
 * printed if its hash still gives @id, so a wrong or partly written name
 * is never shown.
 */
void cfs_fail_print_named(const char *file, const char *func, int line,
			  u64 id, u64 value, bool quiet)
{
	char name[sizeof(cfs_fail_loc_name)];

	memcpy(name, cfs_fail_loc_name, sizeof(name));
	name[sizeof(name) - 1] = '\0';
	if (cfs_fail_name_id(name, strlen(name)) != (id & CFS_FAIL_MASK_NAMED))
		name[0] = '\0';

	CDEBUG_LIMIT_LOC(file, func, line, quiet ? D_INFO : D_CONSOLE,
			 "*** cfs_fail_loc=%llx%s%s%s, val=%llu***\n", id,
			 name[0] ? " (" : "", name, name[0] ? ")" : "", value);
}
EXPORT_SYMBOL(cfs_fail_print_named);

int __cfs_fail_check_set(u64 id, u64 value, int set)
{
	static atomic_t cfs_fail_count = ATOMIC_INIT(0);

	LASSERT(!(id & CFS_FAIL_ONCE));

	if ((cfs_fail_loc & (CFS_FAILED | CFS_FAIL_ONCE)) ==
	    (CFS_FAILED | CFS_FAIL_ONCE)) {
		atomic_set(&cfs_fail_count, 0); /* paranoia */
		return 0;
	}

	/* Fail 1/cfs_fail_val times */
	if (cfs_fail_loc & CFS_FAIL_RAND) {
		if (cfs_fail_val < 2 || cfs_fail_val > U32_MAX ||
		    get_random_u32_below(cfs_fail_val) > 0)
			return 0;
	}

	/* Skip the first cfs_fail_val, then fail */
	if (cfs_fail_loc & CFS_FAIL_SKIP) {
		if (atomic_inc_return(&cfs_fail_count) <= cfs_fail_val)
			return 0;
	}

	/* check cfs_fail_val... */
	if (set == CFS_FAIL_LOC_VALUE) {
		if (cfs_fail_val != -1 && cfs_fail_val != value)
			return 0;
	}

	/* Fail cfs_fail_val times, overridden by FAIL_ONCE */
	if (cfs_fail_loc & CFS_FAIL_SOME &&
	    (!(cfs_fail_loc & CFS_FAIL_ONCE) || cfs_fail_val <= 1)) {
		int count = atomic_inc_return(&cfs_fail_count);

		if (count >= cfs_fail_val) {
			set_bit(CFS_FAIL_ONCE_BIT, &cfs_fail_loc);
			atomic_set(&cfs_fail_count, 0);
			/* we are lost race to increase  */
			if (count > cfs_fail_val)
				return 0;
		}
	}

	/* Take into account the current call for FAIL_ONCE for ORSET only,
	 * as RESET is a new fail_loc, it does not change the current call
	 */
	if ((set == CFS_FAIL_LOC_ORSET) && (value & CFS_FAIL_ONCE))
		set_bit(CFS_FAIL_ONCE_BIT, &cfs_fail_loc);
	/* Lost race to set CFS_FAILED_BIT. */
	if (test_and_set_bit(CFS_FAILED_BIT, &cfs_fail_loc)) {
		/* If CFS_FAIL_ONCE is valid, only one process can fail,
		 * otherwise multi-process can fail at the same time.
		 */
		if (cfs_fail_loc & CFS_FAIL_ONCE)
			return 0;
	}

	switch (set) {
	case CFS_FAIL_LOC_NOSET:
	case CFS_FAIL_LOC_VALUE:
		break;
	case CFS_FAIL_LOC_ORSET:
		cfs_fail_loc |= value & ~(CFS_FAILED | CFS_FAIL_ONCE);
		break;
	case CFS_FAIL_LOC_RESET:
		cfs_fail_loc = value;
		atomic_set(&cfs_fail_count, 0);
		break;
	default:
		LASSERTF(0, "called with bad set %u\n", set);
		break;
	}

	return 1;
}
EXPORT_SYMBOL(__cfs_fail_check_set);

int __cfs_fail_timeout_set(const char *file, const char *func, const int line,
			   u64 id, u64 value, int ms, int set)
{
	ktime_t till = ktime_add_ms(ktime_get(), ms);
	int ret;

	ret = __cfs_fail_check_set(id, value, set);
	if (ret && likely(ms > 0)) {
		CDEBUG_LIMIT_LOC(file, func, line, D_ERROR,
				 "cfs_fail_timeout id %llx sleeping for %dms\n",
				 id, ms);
		while (ktime_before(ktime_get(), till)) {
			schedule_timeout_uninterruptible(cfs_time_seconds(1)
							 / 10);
			set_current_state(TASK_RUNNING);
			if (!cfs_fail_loc) {
				CDEBUG_LIMIT_LOC(file, func, line, D_ERROR,
					      "cfs_fail_timeout interrupted\n");
				break;
			}
		}
		if (cfs_fail_loc)
			CDEBUG_LIMIT_LOC(file, func, line, D_ERROR,
					"cfs_fail_timeout id %llx awake\n", id);
	}
	return ret;
}
EXPORT_SYMBOL(__cfs_fail_timeout_set);

// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (c) 2026, The Lustre Collective.
 */

/*
 * The LFU Object Stream of a real target, llapi_scan_open() on a device,
 * which need not be unmounted: a scan in service skips what it cannot trust
 * and counts it, so the counts are part of what is checked.
 *
 * It does have to be quiescent, though, which is a weaker thing than
 * unmounted.  test0 reads the target several times and asserts one object
 * count and one digest across all of them, so anything creating or
 * unlinking on the target while it runs will fail it -- correctly, but for
 * a reason that is not the scanner's.  conf-sanity 300 runs this after
 * stopall and so never meets it.
 *
 * Author: Hiroshi Nishida <hnishida@thelustrecollective.com>
 */

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <lustre/lustreapi.h>

#include "llapi_test_utils.h"

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(a) ((sizeof(a)) / (sizeof((a)[0])))
#endif

static char *device;

/*
 * An order-independent digest of a record: the FID, zero for an object
 * without one, the inode number on the target and the attributes the inode
 * holds itself.
 */
static __u64 obj_digest(const struct lu_fid *fid, __u64 ino, __u32 mode,
			__u32 uid, __u32 gid, __u32 nlink, __s64 mtime)
{
	__u64 h = fid->f_seq * 0x9e3779b97f4a7c15ULL;

	h ^= ino * 0xd6e8feb86659fd93ULL;

	h ^= ((__u64)fid->f_oid << 32 | fid->f_ver) * 0xc2b2ae3d27d4eb4fULL;
	h ^= ((__u64)mode << 32 | uid) * 0x165667b19e3779f9ULL;
	h ^= ((__u64)gid << 32 | nlink) * 0x27d4eb2f165667c5ULL;
	h ^= (__u64)mtime * 0x94d049bb133111ebULL;
	return h ^ (h >> 31);
}

struct lfu_tally {
	__u64	lt_count;
	__u64	lt_digest;	/* sum of obj_digest() */
	__u64	lt_scanned;
	__u64	lt_slots;
};

#define LFU_CS		4096U
#define LFU_SLOTS	3U

static __u64 lfu_buf[LFU_SLOTS * LFU_CS / sizeof(__u64)];

#define LFU_BIG_CS	65536U
#define LFU_BIG_SLOTS	16U

static __u64 lfu_big_buf[LFU_BIG_SLOTS * LFU_BIG_CS / sizeof(__u64)];

/* Read every chunk of a reply's valid slots into @t. */
static void lfu_tally_bulk(struct lfu_tally *t, __u32 slots)
{
	size_t len = (size_t)slots * LFU_CS;
	size_t off = 0;

	while (off < len) {
		struct llapi_scan_chunk ch;
		struct llapi_scan_inode li;
		__u32 i;
		int rc;

		rc = llapi_scan_chunk_parse((char *)lfu_buf + off, len - off,
					    LFU_CS, &ch);
		ASSERTF(rc == 0, "chunk at %zu: %s", off, strerror(-rc));
		ASSERTF(ch.lc_which == LFU_CHUNK_INODES ||
			ch.lc_which == LFU_CHUNK_EMPTY,
			"chunk at %zu carries union member %u", off,
			ch.lc_which);
		for (i = 0; i < ch.lc_count; i++) {
			rc = llapi_scan_chunk_inode(&ch, i, &li);
			ASSERTF(rc == 0, "record %u at %zu: %s", i, off,
				strerror(-rc));
			ASSERTF(li.li_ino != 0, "record "DFID" has no ino",
				PFID(&li.li_fid));
			t->lt_count++;
			t->lt_digest += obj_digest(&li.li_fid, li.li_ino,
						   li.li_mode, li.li_uid,
						   li.li_gid, li.li_nlink,
						   li.li_mtime);
		}
		t->lt_scanned += ch.lc_scanned;
		t->lt_slots += ch.lc_slots;
		off += (size_t)ch.lc_slots * LFU_CS;
	}
}

static struct llapi_scan *lfu_open_shard(__u32 index, __u32 count)
{
	struct llapi_scan_open_param lp = {
		.lsop_size = sizeof(lp),
		.lsop_source = LFU_SOURCE_DEVICE,
		.lsop_features = LFU_FEATURE_BIT(LFU_FEATURE_JUMBO_CHUNKS) |
				LFU_FEATURE_BIT(LFU_FEATURE_PARTIAL_RECORDS),
		.lsop_chunk_size = LFU_CS,
		.lsop_shard_index = index,
		.lsop_shard_count = count,
	};
	struct llapi_scan *lfu;
	int rc;

	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == 0, "llapi_scan_open(%s, shard %u/%u): %s", device,
		index, count, strerror(-rc));
	return lfu;
}

/*
 * Read @lfu from @cursor to its end, or for @max_reads reads if not 0.
 * The cursor to go on from is left in @reply.
 */
static void lfu_read_all(struct llapi_scan *lfu, struct lfu_tally *t,
			 struct llapi_scan_reply *reply, unsigned int max_reads)
{
	unsigned char cursor[LLAPI_SCAN_CURSOR_MAX];
	__u32 cursor_len = reply->lsr_cursor_len;
	unsigned int reads = 0;
	int rc;

	memcpy(cursor, reply->lsr_cursor, cursor_len);
	do {
		rc = llapi_scan_read(lfu, cursor_len ? cursor : NULL,
				     cursor_len, lfu_buf, LFU_SLOTS, reply);
		ASSERTF(rc == 0, "llapi_scan_read: %s", strerror(-rc));
		ASSERTF(reply->lsr_slots <= LFU_SLOTS, "%u slots",
			reply->lsr_slots);
		ASSERTF(reply->lsr_eof || reply->lsr_slots > 0,
			"a read that is not the last sent nothing");
		ASSERTF(reply->lsr_cursor_len > 0, "no cursor");
		lfu_tally_bulk(t, reply->lsr_slots);
		memcpy(cursor, reply->lsr_cursor, reply->lsr_cursor_len);
		cursor_len = reply->lsr_cursor_len;
		reads++;
	} while (!reply->lsr_eof && (max_reads == 0 || reads < max_reads));
}

#define T0_DESC "a target's objects, read whole, resumed or in shards"
static void test0(void)
{
	struct llapi_scan_open_param lp = {
		.lsop_size = sizeof(lp),
		.lsop_source = LFU_SOURCE_DEVICE,
		/* a large linkea or layout needs more than a 4 KiB slot */
		.lsop_features = LFU_FEATURE_BIT(LFU_FEATURE_JUMBO_CHUNKS),
		.lsop_chunk_size = LFU_CS,
	};
	struct llapi_scan_reply reply = { .lsr_size = sizeof(reply) };
	struct llapi_scan_summary sum = { .lss_size = sizeof(sum) };
	struct lfu_tally want = { 0 };
	struct lfu_tally part = { 0 };
	struct llapi_scan_info info = { .lsi_size = sizeof(info) };
	struct llapi_scan *lfu;
	unsigned char junk[LLAPI_SCAN_CURSOR_MAX];
	__u32 i;
	int rc;

	/* whole, in reads of 3 slots of 4 KiB: many reads, many chunks */
	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == 0, "llapi_scan_open(%s): %s", device, strerror(-rc));
	rc = llapi_scan_info(lfu, &info);
	ASSERTF(rc == 0 && info.lsi_chunk_size == LFU_CS &&
		info.lsi_source == LFU_SOURCE_DEVICE &&
		(info.lsi_kind == LFU_KIND_MDT_INODES ||
		 info.lsi_kind == LFU_KIND_OST_OBJECTS) &&
		(info.lsi_eas & LFU_EA_BIT(LFU_EA_LMA)) &&
		info.lsi_attrs == LFU_ATTR_BIT(LFU_ATTR_INO + 1) - 1,
		"info: kind %u attrs %#x eas %#x", info.lsi_kind,
		info.lsi_attrs, info.lsi_eas);
	ASSERTF(info.lsi_features ==
		LFU_FEATURE_BIT(LFU_FEATURE_JUMBO_CHUNKS),
		"features %#llx granted, not the one asked for",
		(unsigned long long)info.lsi_features);
	lfu_read_all(lfu, &want, &reply, 0);
	ASSERTF(want.lt_count > 0, "no object on %s", device);
	ASSERTF(reply.lsr_summary.lss_emitted == want.lt_count &&
		reply.lsr_summary.lss_slots == want.lt_slots &&
		reply.lsr_summary.lss_scanned == want.lt_scanned,
		"summary: emitted %llu slots %llu scanned %llu",
		(unsigned long long)reply.lsr_summary.lss_emitted,
		(unsigned long long)reply.lsr_summary.lss_slots,
		(unsigned long long)reply.lsr_summary.lss_scanned);

	/* a read past the end is the end again */
	rc = llapi_scan_read(lfu, reply.lsr_cursor, reply.lsr_cursor_len,
			     lfu_buf, LFU_SLOTS, &reply);
	ASSERTF(rc == 0 && reply.lsr_eof && reply.lsr_slots == 0,
		"read at the end: rc %d eof %u slots %u", rc, reply.lsr_eof,
		reply.lsr_slots);

	/* a cursor this stream did not write */
	memset(junk, 0x5a, sizeof(junk));
	rc = llapi_scan_read(lfu, junk, sizeof(junk), lfu_buf, LFU_SLOTS,
			     &reply);
	ASSERTF(rc == -ESTALE, "junk cursor: %d", rc);
	/* a failed read leaves the cursor it was given, to retry from */
	ASSERTF(reply.lsr_cursor_len == sizeof(junk) && reply.lsr_slots == 0 &&
		memcmp(reply.lsr_cursor, junk, sizeof(junk)) == 0,
		"failed read: cursor %u bytes, %u slots", reply.lsr_cursor_len,
		reply.lsr_slots);
	rc = llapi_scan_read(lfu, junk, 7, lfu_buf, LFU_SLOTS, &reply);
	ASSERTF(rc == -ESTALE, "short cursor: %d", rc);

	rc = llapi_scan_close(lfu, &sum);
	ASSERTF(rc == 0 && sum.lss_emitted == want.lt_count &&
		sum.lss_size == sizeof(sum),
		"close: rc %d emitted %llu", rc,
		(unsigned long long)sum.lss_emitted);

	/* resumed on a new stream from a cursor the first one gave */
	lfu = lfu_open_shard(0, 1);
	memset(&reply, 0, sizeof(reply));
	reply.lsr_size = sizeof(reply);
	lfu_read_all(lfu, &part, &reply, 1);
	llapi_scan_close(lfu, NULL);
	/* a target that fits in one read has nothing to resume */
	if (!reply.lsr_eof) {
		lfu = lfu_open_shard(0, 1);
		lfu_read_all(lfu, &part, &reply, 0);
		llapi_scan_close(lfu, NULL);
	}
	ASSERTF(part.lt_count == want.lt_count &&
		part.lt_digest == want.lt_digest,
		"resumed: %llu objects; whole: %llu",
		(unsigned long long)part.lt_count,
		(unsigned long long)want.lt_count);

	/* three shards make the whole, and refuse each other's cursors */
	memset(&part, 0, sizeof(part));
	for (i = 0; i < 3; i++) {
		struct llapi_scan_reply r = { .lsr_size = sizeof(r) };

		lfu = lfu_open_shard(i, 3);
		lfu_read_all(lfu, &part, &r, 0);
		if (i > 0) {
			rc = llapi_scan_read(lfu, reply.lsr_cursor,
					     reply.lsr_cursor_len, lfu_buf,
					     LFU_SLOTS, &r);
			ASSERTF(rc == -ESTALE, "shard %u took another's cursor",
				i);
		}
		llapi_scan_close(lfu, NULL);
	}
	ASSERTF(part.lt_count == want.lt_count &&
		part.lt_digest == want.lt_digest,
		"3 shards: %llu objects; whole: %llu",
		(unsigned long long)part.lt_count,
		(unsigned long long)want.lt_count);
}

/* a filter that passes everything, and counts its calls in @data */
static int lfu_filter_count_cb(const struct llapi_scan_inode *li, void *data)
{
	(*(__u64 *)data)++;
	return 0;
}

#define T1_DESC "the filter sees each object once, however the reads fall"
static void test1(void)
{
	struct llapi_scan_open_param lp = {
		.lsop_size = sizeof(lp),
		.lsop_source = LFU_SOURCE_DEVICE,
		/* a large linkea or layout needs more than a 4 KiB slot */
		.lsop_features = LFU_FEATURE_BIT(LFU_FEATURE_JUMBO_CHUNKS),
		.lsop_chunk_size = LFU_CS,
	};
	struct llapi_scan_reply reply = { .lsr_size = sizeof(reply) };
	struct llapi_scan_summary sum = { .lss_size = sizeof(sum) };
	struct lfu_tally t = { 0 };
	struct llapi_scan *lfu;
	__u64 calls_small = 0;
	__u64 calls = 0;
	int rc;

	/* in reads of 3 slots, so that many reads stop mid-target */
	lp.lsop_filter = lfu_filter_count_cb;
	lp.lsop_data = &calls_small;
	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == 0, "filtered open: %s", strerror(-rc));
	lfu_read_all(lfu, &t, &reply, 0);
	llapi_scan_close(lfu, &sum);
	ASSERTF(calls_small >= sum.lss_emitted && sum.lss_emitted > 0,
		"filter called %llu times for %llu objects sent",
		(unsigned long long)calls_small,
		(unsigned long long)sum.lss_emitted);

	/* and in large reads of 64 KiB slots */
	lp.lsop_chunk_size = LFU_BIG_CS;
	lp.lsop_data = &calls;
	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == 0, "filtered open: %s", strerror(-rc));
	memset(&reply, 0, sizeof(reply));
	reply.lsr_size = sizeof(reply);
	do {
		unsigned char cursor[LLAPI_SCAN_CURSOR_MAX];
		__u32 len = reply.lsr_cursor_len;

		memcpy(cursor, reply.lsr_cursor, len);
		rc = llapi_scan_read(lfu, len ? cursor : NULL, len, lfu_big_buf,
				     LFU_BIG_SLOTS, &reply);
		ASSERTF(rc == 0, "large read: %s", strerror(-rc));
	} while (!reply.lsr_eof);
	llapi_scan_close(lfu, NULL);
	ASSERTF(calls == calls_small,
		"filter called %llu times in large reads, %llu in small",
		(unsigned long long)calls, (unsigned long long)calls_small);
}

#define T2_DESC "a record carries the EAs selected, and no others"
static void test2(void)
{
	struct llapi_scan_open_param lp = {
		.lsop_size = sizeof(lp),
		.lsop_source = LFU_SOURCE_DEVICE,
		.lsop_features = LFU_FEATURE_BIT(LFU_FEATURE_JUMBO_CHUNKS),
		.lsop_chunk_size = LFU_CS,
		.lsop_eas = LFU_EA_BIT(LFU_EA_LINK),
	};
	struct llapi_scan_reply reply = { .lsr_size = sizeof(reply) };
	struct llapi_scan_info info = { .lsi_size = sizeof(info) };
	struct llapi_scan_chunk ch;
	struct llapi_scan_inode li;
	struct llapi_scan *lfu;
	__u32 i;
	__u32 e;
	int rc;

	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == 0, "open for the linkea: %s", strerror(-rc));
	rc = llapi_scan_info(lfu, &info);
	ASSERTF(rc == 0 && (info.lsi_eas & ~LFU_EA_BIT(LFU_EA_LINK)) == 0,
		"EAs %#x carried for the linkea alone", info.lsi_eas);
	rc = llapi_scan_read(lfu, NULL, 0, lfu_buf, LFU_SLOTS, &reply);
	ASSERTF(rc == 0 && reply.lsr_slots > 0, "read: %d", rc);
	rc = llapi_scan_chunk_parse(lfu_buf, reply.lsr_slots * LFU_CS, LFU_CS,
				    &ch);
	ASSERTF(rc == 0, "parse: %s", strerror(-rc));
	for (i = 0; i < ch.lc_count; i++) {
		rc = llapi_scan_chunk_inode(&ch, i, &li);
		ASSERTF(rc == 0, "record %u: %s", i, strerror(-rc));
		for (e = 0; e < LFU_EA_DATA_MAX; e++)
			ASSERTF(e == LFU_EA_LINK || li.li_ea[e].ld_buf == NULL,
				"record "DFID" carries EA %u",
				PFID(&li.li_fid), e);
	}
	llapi_scan_close(lfu, NULL);
}

#define T3_DESC "the objects a namespace never shows are held back by default"
static void test3(void)
{
	struct llapi_scan_open_param lp = {
		.lsop_size = sizeof(lp),
		.lsop_source = LFU_SOURCE_DEVICE,
		/* a large linkea or layout needs more than a 4 KiB slot */
		.lsop_features = LFU_FEATURE_BIT(LFU_FEATURE_JUMBO_CHUNKS),
		.lsop_chunk_size = LFU_CS,
	};
	struct llapi_scan_reply reply = { .lsr_size = sizeof(reply) };
	struct lfu_tally visible = { 0 };
	struct lfu_tally all = { 0 };
	struct llapi_scan *lfu;
	int rc;

	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == 0, "default open: %s", strerror(-rc));
	lfu_read_all(lfu, &visible, &reply, 0);
	llapi_scan_close(lfu, NULL);

	lp.lsop_flags = LLAPI_SCAN_OPEN_F_INTERNAL;
	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == 0, "open with LLAPI_SCAN_OPEN_F_INTERNAL: %s",
		strerror(-rc));
	memset(&reply, 0, sizeof(reply));
	reply.lsr_size = sizeof(reply);
	lfu_read_all(lfu, &all, &reply, 0);
	llapi_scan_close(lfu, NULL);

	/* a Lustre target always has objects of its own */
	ASSERTF(all.lt_count > visible.lt_count,
		"%llu objects with the target's own, %llu visible",
		(unsigned long long)all.lt_count,
		(unsigned long long)visible.lt_count);
}

#define T4_DESC "llapi_scan_open() refuses what it cannot do"
static void test4(void)
{
	struct llapi_scan_open_param lp = {
		.lsop_size = sizeof(lp),
		.lsop_source = LFU_SOURCE_DEVICE,
		/* a large linkea or layout needs more than a 4 KiB slot */
		.lsop_features = LFU_FEATURE_BIT(LFU_FEATURE_JUMBO_CHUNKS),
		.lsop_chunk_size = LFU_CS,
	};
	struct llapi_scan *lfu;
	int rc;

	lp.lsop_fsname = "nosuchfs";
	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == -EXDEV, "another filesystem's target: %d", rc);
	lp.lsop_fsname = NULL;
	lp.lsop_chunk_size = 5000;
	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == -EINVAL, "chunk size 5000: %d", rc);
	lp.lsop_chunk_size = LFU_CS;
	lp.lsop_shard_index = 3;
	lp.lsop_shard_count = 3;
	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == -EINVAL, "shard 3 of 3: %d", rc);
	lp.lsop_shard_index = 0;
	lp.lsop_shard_count = 0;
	lp.lsop_thread_count = 2;
	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == -EINVAL, "two threads: %d", rc);
	lp.lsop_thread_count = 0;
	lp.lsop_flags = 0x80000000U;
	rc = llapi_scan_open(device, &lp, &lfu);
	ASSERTF(rc == -EINVAL, "an unknown flag: %d", rc);
}

static int find_device_quiet(struct find_param *param)
{
	int saved = dup(STDOUT_FILENO);
	int null = open("/dev/null", O_WRONLY);
	int rc;

	ASSERTF(saved >= 0 && null >= 0, "cannot redirect stdout: %s",
		strerror(errno));
	fflush(stdout);
	dup2(null, STDOUT_FILENO);
	rc = llapi_find_device(device, param);
	fflush(stdout);
	dup2(saved, STDOUT_FILENO);
	close(saved);
	close(null);

	return rc;
}

#define T5_DESC "llapi_find_device() refuses what a scan cannot answer"
static void test5(void)
{
	struct find_param *param;
	int dummy;
	int rc;

	param = llapi_find_param_alloc();
	ASSERTF(param, "llapi_find_param_alloc() failed");

	/* the refusals lfs makes before calling: the library's own copy */
	llapi_msg_set_level(LLAPI_MSG_OFF);
	param->fp_xattr_match_info = (void *)&dummy;
	rc = find_device_quiet(param);
	param->fp_xattr_match_info = NULL;
	ASSERTF(rc == -ENOTSUP, "--xattr returned %d, expected -ENOTSUP", rc);

	param->fp_format_printf_str = "%p\n";
	param->fp_print_fid = 1;
	rc = find_device_quiet(param);
	param->fp_format_printf_str = NULL;
	ASSERTF(rc == -EINVAL,
		"--print-fid with -printf returned %d, expected -EINVAL", rc);

	/* a mount that would name nothing, refused before any open */
	param->fp_fid2path_mnt = "/nonexistent";
	rc = find_device_quiet(param);
	param->fp_fid2path_mnt = NULL;
	ASSERTF(rc == -EINVAL,
		"--fid2path with --print-fid returned %d, expected -EINVAL",
		rc);

	param->fp_max_depth = 2;
	rc = find_device_quiet(param);
	param->fp_max_depth = 0;
	ASSERTF(rc == -ENOTSUP, "maxdepth 2 returned %d, expected -ENOTSUP",
		rc);

	param->fp_thread_count = 2;
	rc = find_device_quiet(param);
	param->fp_thread_count = 0;
	ASSERTF(rc == -ENOTSUP, "2 threads returned %d, expected -ENOTSUP",
		rc);

	llapi_msg_set_level(LLAPI_MSG_ERROR);

	/* fp_max_depth 0, as allocated, means no limit.  By FID, which an
	 * OST answers without a mount too.
	 */
	param->fp_print_fid = 1;
	rc = find_device_quiet(param);
	ASSERTF(rc == 0, "llapi_find_device(%s) failed: %s", device,
		strerror(-rc));

	llapi_find_param_free(param);
}

static struct test_tbl_entry test_tbl[] = {
	TEST_REGISTER(0),
	TEST_REGISTER(1),
	TEST_REGISTER(2),
	TEST_REGISTER(3),
	TEST_REGISTER(4),
	TEST_REGISTER(5),
	TEST_REGISTER_END
};

static void usage(char *prog)
{
	fprintf(stderr,
		"Usage: %s [-e <test>] [-o <test>] -d <device>\n"
		"       -d  the target to scan, read-only\n"
		"       -e  tests to skip\n"
		"       -o  tests to run\n",
		prog);
	exit(EXIT_FAILURE);
}

int main(int argc, char *argv[])
{
	int c;

	while ((c = getopt(argc, argv, "d:e:o:")) != -1) {
		switch (c) {
		case 'd':
			device = optarg;
			break;
		case 'e':
			set_tests_to_skip(optarg, test_tbl);
			break;
		case 'o':
			set_tests_to_run(optarg, test_tbl);
			break;
		default:
			usage(argv[0]);
		}
	}

	if (!device)
		usage(argv[0]);

	/*
	 * As run_tests() does for the mountpoint suites.  This one calls
	 * run_test_tbl() directly -- its subject is a device, not a Lustre
	 * directory -- so without this the scans run at liblustreapi's
	 * default of LLAPI_MSG_MAX where its siblings run quiet, and test5,
	 * which turns messages off and puts them back, restores a level
	 * nothing had set.
	 */
	llapi_msg_set_level(LLAPI_MSG_ERROR);

	return run_test_tbl(test_tbl);
}

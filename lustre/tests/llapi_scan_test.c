// SPDX-License-Identifier: GPL-2.0

/*
 * Tests for the LFU Object Stream of a namespace walk: llapi_scan_open() on
 * a directory.
 *
 * These exercise what only a real filesystem can settle: that the stream
 * sends every object of the walk exactly once, with its path, whatever the
 * number of walk threads; that the filter is called before an object is
 * sent and drops what it rejects; and that the cursor of a walk only goes
 * forward.  What the walk should find comes from nftw() and stat().
 */

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <fnmatch.h>
#include <getopt.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <lustre/lustreapi.h>

#include "llapi_test_utils.h"

static char lustre_dir[PATH_MAX - 5];

static void usage(char *prog)
{
	printf("Usage: %s -d LUSTRE_DIR [-s SKIP[,SKIP...]] [-t ONLY[,ONLY...]]\n",
	       prog);
	exit(0);
}

/* The tree every test scans: 2 directories and 3 files below testdir. */
#define TREE_DIRS	3	/* testdir, testdir/sub, testdir/sub/deep */
#define TREE_FILES	3
#define TREE_OBJECTS	(TREE_DIRS + TREE_FILES)

/* bounded well below PATH_MAX so a subpath cannot truncate */
static char testdir[PATH_MAX / 2];

static void build_path(char *buf, size_t bufsize, const char *name)
{
	int rc;

	rc = snprintf(buf, bufsize, "%s/%s", lustre_dir, name);
	ASSERTF(rc > 0 && (size_t)rc < bufsize, "invalid path for '%s'", name);
}

static void create_file(const char *dir, const char *name)
{
	char path[PATH_MAX];
	int fd;
	int rc;

	rc = snprintf(path, sizeof(path), "%s/%s", dir, name);
	ASSERTF(rc > 0 && (size_t)rc < sizeof(path), "path too long: %s/%s",
		dir, name);
	fd = creat(path, 0600);
	ASSERTF(fd >= 0, "creat(%s) failed: %s", path, strerror(errno));
	close(fd);
}

static int unlink_cb(const char *path, const struct stat *sb, int type,
		     struct FTW *ftw)
{
	int rc = remove(path);

	ASSERTF(rc == 0 || errno == ENOENT, "cannot remove %s: %s", path,
		strerror(errno));
	return 0;
}

static void make_tree(void)
{
	char path[PATH_MAX];
	int rc;

	build_path(testdir, sizeof(testdir), "llapi_scan_test");

	rc = nftw(testdir, unlink_cb, 8, FTW_DEPTH | FTW_PHYS);
	ASSERTF(rc == 0 || errno == ENOENT, "cannot clean %s: %s", testdir,
		strerror(errno));

	rc = mkdir(testdir, 0700);
	ASSERTF(rc == 0, "mkdir(%s) failed: %s", testdir, strerror(errno));

	rc = snprintf(path, sizeof(path), "%s/sub", testdir);
	ASSERTF(rc > 0 && (size_t)rc < sizeof(path), "path too long");
	rc = mkdir(path, 0700);
	ASSERTF(rc == 0, "mkdir(%s) failed: %s", path, strerror(errno));

	create_file(testdir, "one.txt");
	create_file(testdir, "two.dat");
	create_file(path, "three.txt");

	rc = snprintf(path, sizeof(path), "%s/sub/deep", testdir);
	ASSERTF(rc > 0 && (size_t)rc < sizeof(path), "path too long");
	rc = mkdir(path, 0700);
	ASSERTF(rc == 0, "mkdir(%s) failed: %s", path, strerror(errno));
}

#define LFU_TEST_FILES	300
#define LFU_CS		4096U
#define LFU_SLOTS	2U

static __u64 lfu_buf[LFU_SLOTS * LFU_CS / sizeof(__u64)];

struct lfu_digest {
	pthread_mutex_t	ld_lock;
	__u64		ld_count;
	__u64		ld_sum;
	bool		ld_root_seen;	/* a record with the path "" */
	unsigned int	ld_filtered;
	void		*ld_data;	/* what the filter was given */
	bool		ld_drop;	/* drop_filter() drops from now on */
	unsigned int	ld_dir_lovs;	/* directories with a layout */
	bool		ld_sub_lov;	/* "sub" was one of them */
};

/* order-independent: a sum of each object's hash */
static __u64 obj_hash(const struct lu_fid *fid, __u32 mode, __u32 nlink,
		      const char *path, size_t len)
{
	__u64 h = 1469598103934665603ULL;
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ (unsigned char)path[i]) * 1099511628211ULL;
	h ^= fid->f_seq * 0x9e3779b97f4a7c15ULL;
	h ^= ((__u64)fid->f_oid << 32 | fid->f_ver) * 0xc2b2ae3d27d4eb4fULL;
	h ^= ((__u64)mode << 32 | nlink) * 0x165667b19e3779f9ULL;
	return h ^ (h >> 29);
}

/* what the tree holds, found by walking it with nftw() and stat() */
static struct lfu_digest want = { .ld_lock = PTHREAD_MUTEX_INITIALIZER };

static int walk_cb(const char *fpath, const struct stat *sb, int type,
		   struct FTW *ftw)
{
	const char *path = fpath + strlen(testdir);
	struct lu_fid fid;
	int rc;

	while (*path == '/')
		path++;
	rc = llapi_path2fid(fpath, &fid);
	ASSERTF(rc == 0, "llapi_path2fid(%s): %s", fpath, strerror(-rc));
	want.ld_count++;
	want.ld_sum += obj_hash(&fid, sb->st_mode, sb->st_nlink, path,
				strlen(path));
	return 0;
}

/* the tree, with a directory of many files for many reads, and @want */
static void make_walk_tree(void)
{
	char path[PATH_MAX];
	unsigned int i;
	int rc;

	make_tree();
	/* only a directory's own default layout is sent, not the root's */
	rc = snprintf(path, sizeof(path), "%s/sub", testdir);
	ASSERTF(rc > 0 && (size_t)rc < sizeof(path), "path too long");
	rc = llapi_file_create(path, 0, -1, 1, LOV_PATTERN_RAID0);
	ASSERTF(rc == 0, "setstripe %s: %s", path, strerror(-rc));
	rc = snprintf(path, sizeof(path), "%s/many", testdir);
	ASSERTF(rc > 0 && (size_t)rc < sizeof(path), "path too long");
	rc = mkdir(path, 0700);
	ASSERTF(rc == 0, "mkdir(%s): %s", path, strerror(errno));
	for (i = 0; i < LFU_TEST_FILES; i++) {
		char name[32];

		snprintf(name, sizeof(name), "f%03u", i);
		create_file(path, name);
	}

	memset(&want, 0, sizeof(want));
	rc = nftw(testdir, walk_cb, 8, FTW_PHYS);
	ASSERTF(rc == 0, "nftw(%s): %s", testdir, strerror(errno));
	ASSERTF(want.ld_count == TREE_OBJECTS + 1 + LFU_TEST_FILES,
		"nftw found %llu objects", (unsigned long long)want.ld_count);
}

static void digest_init(struct lfu_digest *d)
{
	memset(d, 0, sizeof(*d));
	pthread_mutex_init(&d->ld_lock, NULL);
}

/* drop the *.dat files, and note what the filter was handed */
static int dat_filter(const struct llapi_scan_inode *li, void *data)
{
	const struct llapi_scan_data *p = &li->li_ea[LFU_EA_PATH];
	struct lfu_digest *d = data;
	char path[PATH_MAX];

	d->ld_data = data;
	if (p->ld_buf == NULL || p->ld_len >= sizeof(path))
		return 0;
	memcpy(path, p->ld_buf, p->ld_len);
	path[p->ld_len] = '\0';
	if (fnmatch("*.dat", path, 0) == 0) {
		__atomic_add_fetch(&d->ld_filtered, 1, __ATOMIC_RELAXED);
		return 1;
	}
	return 0;
}

/* keep objects until told to drop them, then drop them, slowly */
static int drop_filter(const struct llapi_scan_inode *li, void *data)
{
	struct lfu_digest *d = data;

	usleep(1000);
	if (!__atomic_load_n(&d->ld_drop, __ATOMIC_ACQUIRE))
		return 0;
	__atomic_add_fetch(&d->ld_filtered, 1, __ATOMIC_RELAXED);
	return 1;
}

static void lfu_digest_bulk(struct lfu_digest *d, __u32 slots)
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
		for (i = 0; i < ch.lc_count; i++) {
			const struct llapi_scan_data *p;

			rc = llapi_scan_chunk_inode(&ch, i, &li);
			ASSERTF(rc == 0, "record %u: %s", i, strerror(-rc));
			p = &li.li_ea[LFU_EA_PATH];
			ASSERTF(p->ld_buf != NULL, "record "DFID" has no path",
				PFID(&li.li_fid));
			ASSERTF(p->ld_len == 0 ||
				((const char *)p->ld_buf)[0] != '/',
				"path '%.*s' is not relative", (int)p->ld_len,
				(const char *)p->ld_buf);
			if (p->ld_len == 0)
				d->ld_root_seen = true;
			ASSERTF(li.li_valid & LFU_ATTR_BIT(LFU_ATTR_MODE),
				"record "DFID" has no mode", PFID(&li.li_fid));
			if (S_ISDIR(li.li_mode) &&
			    li.li_ea[LFU_EA_LOV].ld_buf != NULL) {
				d->ld_dir_lovs++;
				if (p->ld_len == 3 &&
				    memcmp(p->ld_buf, "sub", 3) == 0)
					d->ld_sub_lov = true;
			}
			d->ld_count++;
			d->ld_sum += obj_hash(&li.li_fid, li.li_mode,
					      li.li_nlink, p->ld_buf,
					      p->ld_len);
		}
		off += (size_t)ch.lc_slots * LFU_CS;
	}
}

#define LFU_NS_PARAM(source) {						\
	.lsop_size = sizeof(struct llapi_scan_open_param),		\
	.lsop_source = (source),					\
	.lsop_features = LFU_FEATURE_BIT(LFU_FEATURE_JUMBO_CHUNKS) |	\
			LFU_FEATURE_BIT(LFU_FEATURE_PARTIAL_RECORDS),	\
	.lsop_chunk_size = LFU_CS,					\
}

static struct llapi_scan *lfu_open_lp(const struct llapi_scan_open_param *lp)
{
	struct llapi_scan *lfu;
	int rc;

	rc = llapi_scan_open(testdir, lp, &lfu);
	ASSERTF(rc == 0, "llapi_scan_open(%s): %s", testdir, strerror(-rc));
	return lfu;
}

static struct llapi_scan *lfu_open_ns(__u32 threads, llapi_scan_filter_t filter,
				      void *data, __u32 source)
{
	struct llapi_scan_open_param lp = LFU_NS_PARAM(source);

	lp.lsop_thread_count = threads;
	lp.lsop_filter = filter;
	lp.lsop_data = data;
	return lfu_open_lp(&lp);
}

/* Read @lfu to its end; return the number of reads. */
static unsigned int lfu_read_ns(struct llapi_scan *lfu, struct lfu_digest *d)
{
	struct llapi_scan_reply r = { .lsr_size = sizeof(r) };
	unsigned int reads = 0;
	int rc;

	do {
		rc = llapi_scan_read(lfu, r.lsr_cursor, r.lsr_cursor_len,
				     lfu_buf, LFU_SLOTS, &r);
		ASSERTF(rc == 0, "llapi_scan_read: %s", strerror(-rc));
		lfu_digest_bulk(d, r.lsr_slots);
		reads++;
	} while (!r.lsr_eof);
	ASSERTF(r.lsr_summary.lss_emitted == d->ld_count,
		"summary: %llu emitted, %llu read",
		(unsigned long long)r.lsr_summary.lss_emitted,
		(unsigned long long)d->ld_count);
	/* what the filter dropped is in the eof summary, as scanned too */
	ASSERTF(r.lsr_summary.lss_filtered == d->ld_filtered &&
		r.lsr_summary.lss_scanned == r.lsr_summary.lss_emitted +
		r.lsr_summary.lss_errors + d->ld_filtered,
		"summary: %llu scanned, %llu errors, %llu filtered of %u",
		(unsigned long long)r.lsr_summary.lss_scanned,
		(unsigned long long)r.lsr_summary.lss_errors,
		(unsigned long long)r.lsr_summary.lss_filtered,
		d->ld_filtered);
	return reads;
}

#define T0_DESC "llapi_scan_read() sends every object of a walk, with its path"
static void test0(void)
{
	struct llapi_scan_info info = { .lsi_size = sizeof(info) };
	struct lfu_digest got;
	struct llapi_scan *lfu;
	unsigned int reads;
	int rc;

	make_walk_tree();
	digest_init(&got);

	/* LFU_SOURCE_ANY walks a directory */
	lfu = lfu_open_ns(0, NULL, NULL, LFU_SOURCE_ANY);
	rc = llapi_scan_info(lfu, &info);
	ASSERTF(rc == 0 && info.lsi_source == LFU_SOURCE_NAMESPACE &&
		info.lsi_kind == LFU_KIND_MDT_INODES &&
		(info.lsi_eas & LFU_EA_BIT(LFU_EA_PATH)) &&
		(info.lsi_attrs & LFU_ATTR_BIT(LFU_ATTR_MODE)),
		"info: source %u attrs %#x eas %#x", info.lsi_source,
		info.lsi_attrs, info.lsi_eas);
	reads = lfu_read_ns(lfu, &got);
	llapi_scan_close(lfu, NULL);
	ASSERTF(got.ld_count == want.ld_count && got.ld_sum == want.ld_sum,
		"stream: %llu objects (%#llx); nftw: %llu (%#llx)",
		(unsigned long long)got.ld_count,
		(unsigned long long)got.ld_sum,
		(unsigned long long)want.ld_count,
		(unsigned long long)want.ld_sum);
	ASSERTF(got.ld_root_seen, "no record for the start point");
	ASSERTF(reads > 2, "%u reads: too few to test", reads);
	ASSERTF(got.ld_dir_lovs == 1 && got.ld_sub_lov,
		"%u directories sent a layout, expected only sub",
		got.ld_dir_lovs);
}

#define T1_DESC "four walk threads send the same objects as one"
static void test1(void)
{
	struct lfu_digest got;
	struct llapi_scan *lfu;

	make_walk_tree();
	digest_init(&got);
	lfu = lfu_open_ns(4, NULL, NULL, LFU_SOURCE_NAMESPACE);
	lfu_read_ns(lfu, &got);
	llapi_scan_close(lfu, NULL);
	ASSERTF(got.ld_count == want.ld_count && got.ld_sum == want.ld_sum,
		"4 threads: %llu objects; nftw: %llu",
		(unsigned long long)got.ld_count,
		(unsigned long long)want.ld_count);
}

#define T2_DESC "the filter is given lsop_data, and what it drops is not sent"
static void test2(void)
{
	struct llapi_scan_summary sum = { .lss_size = sizeof(sum) };
	struct lfu_digest got;
	struct llapi_scan *lfu;
	int rc;

	make_walk_tree();
	digest_init(&got);
	lfu = lfu_open_ns(0, dat_filter, &got, LFU_SOURCE_NAMESPACE);
	lfu_read_ns(lfu, &got);
	rc = llapi_scan_close(lfu, &sum);
	ASSERTF(rc == 0 && sum.lss_filtered == got.ld_filtered,
		"close: rc %d, %llu filtered", rc,
		(unsigned long long)sum.lss_filtered);
	ASSERTF(got.ld_data == &got, "filter given %p, not lsop_data %p",
		got.ld_data, (void *)&got);
	ASSERTF(got.ld_filtered == 1 &&
		got.ld_count == want.ld_count - 1,
		"filtered %u, sent %llu of %llu", got.ld_filtered,
		(unsigned long long)got.ld_count,
		(unsigned long long)want.ld_count);
}

#define T3_DESC "a selection without a FID still names its objects by one"
static void test3(void)
{
	struct llapi_scan_open_param lp = LFU_NS_PARAM(LFU_SOURCE_NAMESPACE);
	struct llapi_scan_info info = { .lsi_size = sizeof(info) };
	struct lfu_digest got;
	struct llapi_scan *lfu;
	int rc;

	make_walk_tree();
	digest_init(&got);
	lp.lsop_attrs = LFU_ATTR_BIT(LFU_ATTR_MODE);
	lp.lsop_eas = LFU_EA_BIT(LFU_EA_PATH);
	lfu = lfu_open_lp(&lp);
	rc = llapi_scan_info(lfu, &info);
	ASSERTF(rc == 0 && info.lsi_eas == LFU_EA_BIT(LFU_EA_PATH),
		"info: eas %#x for the path alone", info.lsi_eas);
	lfu_read_ns(lfu, &got);
	llapi_scan_close(lfu, NULL);
	ASSERTF(got.ld_count == want.ld_count,
		"mode and path: %llu objects; nftw: %llu",
		(unsigned long long)got.ld_count,
		(unsigned long long)want.ld_count);
}

#define T4_DESC "a walk goes forward only, and can be closed mid-walk"
static void test4(void)
{
	struct llapi_scan_reply first = { .lsr_size = sizeof(first) };
	struct llapi_scan_reply r;
	struct lfu_digest got;
	struct llapi_scan *lfu;
	unsigned int dropped;
	int rc;

	make_walk_tree();
	lfu = lfu_open_ns(0, NULL, NULL, LFU_SOURCE_NAMESPACE);
	rc = llapi_scan_read(lfu, NULL, 0, lfu_buf, LFU_SLOTS, &first);
	ASSERTF(rc == 0 && !first.lsr_eof && first.lsr_slots == LFU_SLOTS,
		"first read: rc %d eof %u slots %u", rc, first.lsr_eof,
		first.lsr_slots);
	r = first;
	rc = llapi_scan_read(lfu, r.lsr_cursor, r.lsr_cursor_len, lfu_buf,
			     LFU_SLOTS, &r);
	ASSERTF(rc == 0, "second read: %s", strerror(-rc));
	/* a cursor from before is stale, and so is the start */
	rc = llapi_scan_read(lfu, first.lsr_cursor, first.lsr_cursor_len,
			     lfu_buf, LFU_SLOTS, &r);
	ASSERTF(rc == -ESTALE, "an old cursor: %d", rc);
	rc = llapi_scan_read(lfu, NULL, 0, lfu_buf, LFU_SLOTS, &r);
	ASSERTF(rc == -ESTALE, "the start again: %d", rc);
	rc = llapi_scan_close(lfu, NULL);
	ASSERTF(rc == 0, "close mid-walk: %s", strerror(-rc));

	/* also while the filter drops every object left (LU-20730) */
	digest_init(&got);
	lfu = lfu_open_ns(4, drop_filter, &got, LFU_SOURCE_NAMESPACE);
	r = (struct llapi_scan_reply){ .lsr_size = sizeof(r) };
	rc = llapi_scan_read(lfu, NULL, 0, lfu_buf, LFU_SLOTS, &r);
	ASSERTF(rc == 0 && !r.lsr_eof, "first read: rc %d eof %u", rc,
		r.lsr_eof);
	__atomic_store_n(&got.ld_drop, true, __ATOMIC_RELEASE);
	usleep(10000);
	dropped = __atomic_load_n(&got.ld_filtered, __ATOMIC_ACQUIRE);
	rc = llapi_scan_close(lfu, NULL);
	ASSERTF(rc == 0, "close while filtering: %s", strerror(-rc));
	dropped = __atomic_load_n(&got.ld_filtered, __ATOMIC_ACQUIRE) - dropped;
	ASSERTF(dropped < 16, "the walk dropped %u objects after the close",
		dropped);
}

#define T5_DESC "a walk has one shard, and needs partial records"
static void test5(void)
{
	struct llapi_scan_open_param lp = LFU_NS_PARAM(LFU_SOURCE_NAMESPACE);
	struct llapi_scan *lfu;
	int rc;

	make_tree();
	lp.lsop_shard_count = 2;
	rc = llapi_scan_open(testdir, &lp, &lfu);
	ASSERTF(rc == -EINVAL, "two shards of a walk: %d", rc);
	/* it cannot fill every scalar, so the reader has to read li_valid */
	lp.lsop_shard_count = 0;
	lp.lsop_features = 0;
	rc = llapi_scan_open(testdir, &lp, &lfu);
	ASSERTF(rc == -EINVAL, "a walk without partial records: %d", rc);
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

static void process_args(int argc, char *argv[])
{
	int c;

	while ((c = getopt(argc, argv, "d:s:t:")) != -1) {
		switch (c) {
		case 'd':
			if (snprintf(lustre_dir, sizeof(lustre_dir), "%s",
				     optarg) >= sizeof(lustre_dir))
				DIE("Error: test directory name too long\n");
			break;
		case 's':
			set_tests_to_skip(optarg, test_tbl);
			break;
		case 't':
			set_tests_to_run(optarg, test_tbl);
			break;
		case '?':
		default:
			fprintf(stderr, "Unknown option '%c'\n", optopt);
			usage(argv[0]);
		}
	}
}

int main(int argc, char *argv[])
{
	process_args(argc, argv);

	return run_tests(lustre_dir, test_tbl);
}

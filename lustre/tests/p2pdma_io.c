// SPDX-License-Identifier: GPL-2.0

/*
 * This file is part of Lustre, http://www.lustre.org/
 *
 * Direct I/O to and from PCI peer-to-peer DMA memory.
 *
 * The buffer is mapped from a device's p2pmem/allocate file in sysfs,
 * which an NVMe CMB, a GPU driver or an emulated device provides.
 * Writes fill it with a pattern that encodes each word's file offset;
 * reads check that pattern.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define P2P_SYSFS	"/sys/bus/pci/devices"

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(a)	(sizeof(a) / sizeof((a)[0]))
#endif
#ifndef fallthrough
#define fallthrough	__attribute__((__fallthrough__))
#endif

enum {
	RC_OK		= 0,
	RC_IO		= 1,	/* an I/O failed, or was short */
	RC_DATA		= 2,	/* data read back is wrong */
	RC_SETUP	= 3,	/* bad arguments, no P2P memory */
	RC_EXPECT	= 4,	/* -E given and the I/O did not fail so */
};

static const char *prog;

static void usage(void)
{
	fprintf(stderr,
"usage: %s [options] -w|-r FILE\n"
"       %s -l\n"
"  -l          list the P2P memory devices and exit\n"
"  -d BDF      P2P memory of this PCI device (default: the first published)\n"
"  -w          write FILE from P2P memory, with O_DIRECT\n"
"  -r          read FILE into P2P memory, with O_DIRECT, and check it\n"
"  -s SIZE     bytes per I/O, a multiple of the page size (default 1M;\n"
"              K, M, G suffixes)\n"
"  -c COUNT    I/Os, one after another in the file (default 1)\n"
"  -o OFFSET   file offset of the first I/O, page aligned (default 0)\n"
"  -M          ordinary memory, not P2P (for reference copies)\n"
"  -S SEED     pattern seed (default 1)\n"
"  -E ERRNO    expect every I/O to fail with ERRNO (number or name)\n"
"  -q          quiet\n"
"exit: 0 ok, 1 I/O error, 2 bad data, 3 setup error, 4 not the expected\n"
"failure\n", prog, prog);
	exit(RC_SETUP);
}

static unsigned long long parse_size(const char *s)
{
	unsigned long long v;
	char *end;

	errno = 0;
	v = strtoull(s, &end, 0);
	if (errno || end == s)
		goto bad;
	switch (toupper(*end)) {
	case 'G':
		v <<= 10;
		fallthrough;
	case 'M':
		v <<= 10;
		fallthrough;
	case 'K':
		v <<= 10;
		end++;
		break;
	}
	if (*end == '\0')
		return v;
bad:
	fprintf(stderr, "%s: bad size '%s'\n", prog, s);
	exit(RC_SETUP);
}

static const struct {
	const char *name;
	int num;
} errnames[] = {
	{ "EIO", EIO }, { "EINVAL", EINVAL }, { "EFAULT", EFAULT },
	{ "EREMOTEIO", EREMOTEIO }, { "EOPNOTSUPP", EOPNOTSUPP },
	{ "ENOMEM", ENOMEM }, { "ENOTSUPP", 524 },
};

static int parse_errno(const char *s)
{
	char *end;
	long v;
	int i;

	for (i = 0; i < (int)ARRAY_SIZE(errnames); i++)
		if (strcmp(s, errnames[i].name) == 0)
			return errnames[i].num;
	v = strtol(s, &end, 0);
	if (end == s || *end || v <= 0) {
		fprintf(stderr, "%s: bad errno '%s'\n", prog, s);
		exit(RC_SETUP);
	}
	return v;
}

static int read_sysfs(const char *bdf, const char *attr, char *buf, int len)
{
	char path[PATH_MAX];
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), P2P_SYSFS "/%s/p2pmem/%s", bdf, attr);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -errno;
	n = read(fd, buf, len - 1);
	close(fd);
	if (n < 0)
		return -errno;
	buf[n] = '\0';
	return 0;
}

/* Every device with P2P memory; the first published one in *first. */
static int list_devices(bool print, char *first, size_t len)
{
	char pub[32], size[32] = "", avail[32] = "";
	struct dirent *de;
	int found = 0;
	DIR *d;

	d = opendir(P2P_SYSFS);
	if (!d)
		return 0;
	while ((de = readdir(d))) {
		if (de->d_name[0] == '.' ||
		    read_sysfs(de->d_name, "published", pub, sizeof(pub)))
			continue;
		read_sysfs(de->d_name, "size", size, sizeof(size));
		read_sysfs(de->d_name, "available", avail, sizeof(avail));
		if (print)
			printf("%s published=%d size=%llu available=%llu\n",
			       de->d_name, atoi(pub), strtoull(size, NULL, 0),
			       strtoull(avail, NULL, 0));
		if (atoi(pub) == 1 && !found++ && first)
			snprintf(first, len, "%s", de->d_name);
	}
	closedir(d);
	return found;
}

static void *map_p2p(const char *bdf, size_t len)
{
	char path[PATH_MAX];
	void *p;
	int fd;

	snprintf(path, sizeof(path), P2P_SYSFS "/%s/p2pmem/allocate", bdf);
	fd = open(path, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "%s: open %s: %s\n", prog, path,
			strerror(errno));
		exit(RC_SETUP);
	}
	p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		fprintf(stderr, "%s: mmap %zu bytes of %s: %s\n", prog, len,
			path, strerror(errno));
		exit(RC_SETUP);
	}
	close(fd);
	return p;
}

static void *map_anon(size_t len)
{
	void *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED) {
		fprintf(stderr, "%s: mmap %zu bytes: %s\n", prog, len,
			strerror(errno));
		exit(RC_SETUP);
	}
	return p;
}

static inline uint64_t pattern(uint64_t seed, uint64_t off)
{
	return (seed << 48) ^ off ^ 0x5a5a000000000000ULL;
}

/* Fill or check len bytes of buf, which holds file offset off on. */
static long fill_or_check(uint64_t *buf, uint64_t seed, off_t off,
			  size_t len, bool check, bool quiet)
{
	size_t n = len / sizeof(*buf);
	long bad = 0;
	size_t j;

	for (j = 0; j < n; j++, off += sizeof(*buf)) {
		uint64_t want = pattern(seed, off);

		if (!check) {
			buf[j] = want;
			continue;
		}
		if (buf[j] == want)
			continue;
		if (!quiet && bad < 8)
			fprintf(stderr, "%s: offset %jd: got %#018" PRIx64
				" want %#018" PRIx64 "\n", prog,
				(intmax_t)off, buf[j], want);
		bad++;
	}
	return bad;
}

int main(int argc, char **argv)
{
	unsigned long long size = 1 << 20, count = 1, seed = 1, i;
	bool do_write = false, do_read = false, mem_only = false;
	bool quiet = false, list = false;
	char bdf[NAME_MAX + 1] = "";
	int expect = 0, fd, c, rc = RC_OK;
	long pagesize = sysconf(_SC_PAGESIZE);
	off_t off0 = 0;
	const char *file;
	void *buf;

	prog = strrchr(argv[0], '/') ? strrchr(argv[0], '/') + 1 : argv[0];
	while ((c = getopt(argc, argv, "lc:d:E:Mo:qrs:S:w")) != -1) {
		switch (c) {
		case 'l':
			list = true;
			break;
		case 'c':
			count = parse_size(optarg);
			break;
		case 'd':
			snprintf(bdf, sizeof(bdf), "%s", optarg);
			break;
		case 'E':
			expect = parse_errno(optarg);
			break;
		case 'M':
			mem_only = true;
			break;
		case 'o':
			off0 = parse_size(optarg);
			break;
		case 'q':
			quiet = true;
			break;
		case 'r':
			do_read = true;
			break;
		case 's':
			size = parse_size(optarg);
			break;
		case 'S':
			seed = parse_size(optarg);
			break;
		case 'w':
			do_write = true;
			break;
		default:
			usage();
		}
	}
	if (list)
		return list_devices(true, NULL, 0) ? RC_OK : RC_SETUP;
	if (optind != argc - 1 || do_write == do_read || !count || !size ||
	    size % pagesize || off0 % pagesize)
		usage();
	file = argv[optind];

	if (mem_only) {
		buf = map_anon(size);
	} else {
		if (!bdf[0] && !list_devices(false, bdf, sizeof(bdf))) {
			fprintf(stderr, "%s: no published P2P memory in "
				P2P_SYSFS "/*/p2pmem\n", prog);
			return RC_SETUP;
		}
		buf = map_p2p(bdf, size);
	}

	fd = open(file, (do_write ? O_WRONLY | O_CREAT : O_RDONLY) | O_DIRECT,
		  0644);
	if (fd < 0) {
		fprintf(stderr, "%s: open %s: %s\n", prog, file,
			strerror(errno));
		return RC_SETUP;
	}

	for (i = 0; i < count && rc == RC_OK; i++) {
		off_t off = off0 + i * size;
		ssize_t n;
		long bad;

		if (do_write) {
			fill_or_check(buf, seed, off, size, false, quiet);
			n = pwrite(fd, buf, size, off);
		} else {
			memset(buf, 0xa5, size);
			n = pread(fd, buf, size, off);
		}
		if (n < 0 && expect) {
			if (errno == expect)
				continue;
			fprintf(stderr, "%s: %s at %jd: %s, expected %s\n",
				prog, do_write ? "write" : "read",
				(intmax_t)off, strerror(errno),
				strerror(expect));
			rc = RC_EXPECT;
			break;
		}
		if (expect) {
			fprintf(stderr,
				"%s: %s at %jd returned %zd, expected failure with %s\n",
				prog, do_write ? "write" : "read",
				(intmax_t)off, n, strerror(expect));
			rc = RC_EXPECT;
			break;
		}
		if (n != (ssize_t)size) {
			fprintf(stderr, "%s: %s at %jd: %s\n", prog,
				do_write ? "write" : "read", (intmax_t)off,
				n < 0 ? strerror(errno) : "short transfer");
			if (n >= 0)
				fprintf(stderr, "%s: %zd of %llu bytes\n",
					prog, n, size);
			rc = RC_IO;
			break;
		}
		if (do_read) {
			bad = fill_or_check(buf, seed, off, n, true, quiet);
			if (bad) {
				fprintf(stderr,
					"%s: read at %jd: %ld bad words of %zd\n",
					prog, (intmax_t)off, bad, n / 8);
				rc = RC_DATA;
			}
		}
	}
	if (close(fd) && rc == RC_OK) {
		fprintf(stderr, "%s: close: %s\n", prog, strerror(errno));
		rc = RC_IO;
	}
	if (!quiet && rc == RC_OK)
		printf("%s: %llu %s of %llu bytes from %s %s%s\n", prog,
		       count, do_write ? "writes" : "reads", size,
		       mem_only ? "ordinary memory" : bdf,
		       expect ? "failed as expected with " : "ok",
		       expect ? strerror(expect) : "");
	return rc;
}

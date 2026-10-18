// SPDX-License-Identifier: GPL-2.0

/*
 * Copy the data of a Lustre file, given by FID, to a file given by path.
 * This is the usermode helper that the kernel runs to copy a file into
 * PCC with direct I/O and multiple threads during attach, since DIO cannot
 * be done from kernel buffers.  The destination file must already exist.
 * With DIO, an encrypted file is copied as ciphertext, as PCC keeps it.
 */

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <libcfs/util/string.h>
#include <lustre/lustreapi.h>
#include "lustreapi_internal.h"

#define IOSIZE_ALIGN	(1UL << 20)	/* 1 MiB */
#define IOSIZE_MAX	(1UL << 30)	/* 1 GiB */
#define THREADS_MAX	256

static void usage(FILE *out)
{
	fprintf(out, "Usage: %s [OPTION]...\n"
		"Copy data from a file on Lustre (specified by FID) to a file specified by path\n"
		"\n"
		"  -d, --direct-io            use direct I/O\n"
		"  -F, --src-fid FID          FID of the source file on Lustre\n"
		"  -h, --help                 display this help and exit\n"
		"  -i, --dst-ino MAJ:MIN:INO  check the destination device and inode\n"
		"  -l, --lustre-path PATH     Lustre mountpoint of the source file\n"
		"  -n, --mount-name NAME      check that PATH is client mount NAME\n"
		"  -p, --dst-path PATH        existing destination file\n"
		"  -s, --iosize BYTES         I/O size, a multiple of 1 MiB\n"
		"  -t, --threads NUM          number of copy threads (default 1, max %u)\n",
		program_invocation_short_name, THREADS_MAX);
}

/* the helper run by the kernel has no stderr, so log errors to syslog */
static void __printf(1, 2) errlog(const char *fmt, ...)
{
	va_list args;

	va_start(args, fmt);
	vsyslog(LOG_ERR, fmt, args);
	va_end(args);
}

/* the destination device and inode given with --dst-ino */
struct dst_ino {
	unsigned int	di_major;
	unsigned int	di_minor;
	uintmax_t	di_ino;
};

/*
 * Check that fd is the destination file the kernel created, in case
 * dst_path resolves to another file in this mount namespace.
 */
static int dst_ino_check(int fd, const char *dst_path,
			 const struct dst_ino *di)
{
	struct stat st;
	int rc;

	if (!di->di_ino)
		return 0;

	if (fstat(fd, &st) < 0) {
		rc = -errno;
		errlog("cannot stat '%s': %s\n", dst_path, strerror(-rc));
		return rc;
	}
	if (major(st.st_dev) != di->di_major ||
	    minor(st.st_dev) != di->di_minor ||
	    (uintmax_t)st.st_ino != di->di_ino) {
		errlog("'%s' is %u:%u:%ju, not %u:%u:%ju\n", dst_path,
		       major(st.st_dev), minor(st.st_dev),
		       (uintmax_t)st.st_ino, di->di_major, di->di_minor,
		       di->di_ino);
		return -ESTALE;
	}

	return 0;
}

struct copy_chunk {
	pthread_t	cc_thread;
	const char	*cc_dst_path;
	const struct dst_ino *cc_dst_ino;
	int		cc_open_flags;
	int		cc_src_fd;
	int		cc_dst_fd;
	size_t		cc_iosize;
	off_t		cc_offset;
	off_t		cc_end;
	off_t		cc_copied;
	int		cc_rc;
};

/*
 * DIO to the destination fails with -EINVAL for an unaligned tail on some
 * filesystems (e.g. ext4).  Clear O_DIRECT on this thread's file
 * descriptor and retry with buffered I/O.
 */
static int clear_odirect(int fd)
{
	int flags = fcntl(fd, F_GETFL);

	if (flags < 0)
		return -errno;
	if (!(flags & O_DIRECT))
		return -EINVAL;
	if (fcntl(fd, F_SETFL, flags & ~O_DIRECT) < 0)
		return -errno;

	return 0;
}

static void *copy_chunk_thread(void *arg)
{
	struct copy_chunk *cc = arg;
	off_t offset = cc->cc_offset;
	void *buf = NULL;
	int rc;

	/* each thread has its own file description for clear_odirect() */
	cc->cc_dst_fd = open(cc->cc_dst_path,
			     O_WRONLY | O_LARGEFILE | cc->cc_open_flags);
	if (cc->cc_dst_fd < 0) {
		cc->cc_rc = -errno;
		errlog("cannot open '%s': %s\n", cc->cc_dst_path,
		       strerror(-cc->cc_rc));
		return NULL;
	}
	cc->cc_rc = dst_ino_check(cc->cc_dst_fd, cc->cc_dst_path,
				  cc->cc_dst_ino);
	if (cc->cc_rc)
		goto out_close;

	rc = posix_memalign(&buf, sysconf(_SC_PAGESIZE), cc->cc_iosize);
	if (rc) {
		cc->cc_rc = -rc;
		errlog("cannot allocate %zu byte buffer: %s\n",
		       cc->cc_iosize, strerror(rc));
		goto out_close;
	}

	while (offset < cc->cc_end) {
		size_t count = cc->cc_iosize;
		bool retried = false;
		ssize_t rsz;
		ssize_t done;

		if (cc->cc_end - offset < count)
			count = cc->cc_end - offset;

		rsz = pread(cc->cc_src_fd, buf, count, offset);
		if (rsz < 0) {
			rc = -errno;
			errlog("read at offset %jd failed: %s\n",
			       (intmax_t)offset, strerror(-rc));
			break;
		}
		if (rsz == 0) /* EOF */
			break;

		for (done = 0; done < rsz; ) {
			ssize_t wsz;

			wsz = pwrite(cc->cc_dst_fd, buf + done, rsz - done,
				     offset + done);
			if (wsz < 0 && errno == EINVAL && !retried &&
			    clear_odirect(cc->cc_dst_fd) == 0) {
				retried = true;
				continue;
			}
			if (wsz < 0) {
				rc = -errno;
				errlog("write at offset %jd failed: %s\n",
				       (intmax_t)(offset + done),
				       strerror(-rc));
				goto out;
			}
			done += wsz;
		}

		offset += rsz;
		cc->cc_copied += rsz;
	}
out:
	cc->cc_rc = rc;
	free(buf);
out_close:
	if (close(cc->cc_dst_fd) < 0 && !cc->cc_rc)
		cc->cc_rc = -errno;

	return NULL;
}

static int fid_path_copy(const char *lustre_path, const struct lu_fid *fid,
			 const char *dst_path, const struct dst_ino *di,
			 size_t iosize, int open_flags, unsigned int threads)
{
	struct copy_chunk *chunks;
	unsigned int started;
	unsigned int i;
	struct stat st;
	off_t chunk_size;
	off_t copied = 0;
	int dst_fd;
	int src_fd;
	int rc = 0;

	/*
	 * DIO with O_CIPHERTEXT reads the ciphertext of an encrypted file
	 * whether the key is loaded or not.
	 */
	src_fd = llapi_open_by_fid(lustre_path, fid, O_RDONLY | open_flags |
				   (open_flags & O_DIRECT ? O_CIPHERTEXT : 0));
	if (src_fd < 0) {
		rc = src_fd;
		errlog("cannot open '%s' FID "DFID": %s\n", lustre_path,
		       PFID(fid), strerror(-rc));
		return rc;
	}

	if (fstat(src_fd, &st) < 0) {
		rc = -errno;
		errlog("cannot stat '%s' FID "DFID": %s\n", lustre_path,
		       PFID(fid), strerror(-rc));
		goto out_src;
	}

	/* check the destination before starting threads, without blocking */
	dst_fd = open(dst_path, O_WRONLY | O_LARGEFILE | O_NONBLOCK | O_NOCTTY);
	if (dst_fd < 0) {
		rc = -errno;
		errlog("cannot open '%s': %s\n", dst_path, strerror(-rc));
		goto out_src;
	}
	rc = dst_ino_check(dst_fd, dst_path, di);
	if (rc)
		goto out_dst;

	/*
	 * Give each thread at least two I/Os, since synchronization costs
	 * about as much as one I/O, and split the file into iosize-aligned
	 * chunks, one per thread.
	 */
	if (threads > st.st_size / (iosize * 2))
		threads = st.st_size / (iosize * 2);
	if (threads == 0)
		threads = 1;
	chunk_size = (st.st_size + threads - 1) / threads;
	chunk_size = (chunk_size + iosize - 1) / iosize * iosize;

	chunks = calloc(threads, sizeof(*chunks));
	if (!chunks) {
		rc = -ENOMEM;
		goto out_dst;
	}

	for (started = 0; started < threads; started++) {
		struct copy_chunk *cc = &chunks[started];

		cc->cc_src_fd = src_fd;
		cc->cc_dst_path = dst_path;
		cc->cc_dst_ino = di;
		cc->cc_open_flags = open_flags;
		cc->cc_iosize = iosize;
		cc->cc_offset = started * chunk_size;
		cc->cc_end = cc->cc_offset + chunk_size;
		rc = pthread_create(&cc->cc_thread, NULL, copy_chunk_thread,
				    cc);
		if (rc) {
			rc = -rc;
			errlog("cannot create thread %u: %s\n", started,
			       strerror(-rc));
			break;
		}
	}

	for (i = 0; i < started; i++) {
		pthread_join(chunks[i].cc_thread, NULL);
		if (chunks[i].cc_rc && !rc)
			rc = chunks[i].cc_rc;
		copied += chunks[i].cc_copied;
	}
	free(chunks);

	/* a ciphertext read reaches the end of the last encryption unit */
	if (!rc && copied != st.st_size &&
	    copied != ((st.st_size + LUSTRE_ENCRYPTION_UNIT_SIZE - 1) &
		       LUSTRE_ENCRYPTION_MASK)) {
		errlog("incomplete copy of "DFID": %jd of %jd bytes\n",
		       PFID(fid), (intmax_t)copied, (intmax_t)st.st_size);
		rc = -EIO;
	}
	/*
	 * The destination may be an old PCC copy that is larger, e.g. on
	 * re-attach after "lfs pcc detach -k" and truncate, see LU-13023.
	 */
	if (!rc && ftruncate(dst_fd, copied) < 0) {
		rc = -errno;
		errlog("cannot truncate '%s' to %jd bytes: %s\n", dst_path,
		       (intmax_t)copied, strerror(-rc));
	}
out_dst:
	if (close(dst_fd) < 0 && !rc)
		rc = -errno;
out_src:
	close(src_fd);

	return rc;
}

int main(int argc, char *argv[])
{
	static struct option options[] = {
	{ .val = 'd', .name = "direct-io",	.has_arg = no_argument },
	{ .val = 'F', .name = "src-fid",	.has_arg = required_argument },
	{ .val = 'h', .name = "help",		.has_arg = no_argument },
	{ .val = 'i', .name = "dst-ino",	.has_arg = required_argument },
	{ .val = 'l', .name = "lustre-path",	.has_arg = required_argument },
	{ .val = 'n', .name = "mount-name",	.has_arg = required_argument },
	{ .val = 'p', .name = "dst-path",	.has_arg = required_argument },
	{ .val = 's', .name = "iosize",		.has_arg = required_argument },
	{ .val = 't', .name = "threads",	.has_arg = required_argument },
	{ .name = NULL } };
	unsigned long threads = 1;
	unsigned long iosize = 0;
	char *lustre_path = NULL;
	char *mount_name = NULL;
	char *dst_path = NULL;
	char *fidstr = NULL;
	struct dst_ino di = { 0 };
	int open_flags = 0;
	struct lu_fid fid;
	char *end;
	int rc;
	int fd;
	int c;

	/*
	 * The kernel runs the helper with no open file descriptors.  Open
	 * /dev/null as stdin, stdout and stderr so that no file opened for
	 * the copy is used as one of them.
	 */
	while ((fd = open("/dev/null", O_RDWR)) >= 0 && fd <= STDERR_FILENO)
		;
	if (fd > STDERR_FILENO)
		close(fd);
	openlog(program_invocation_short_name, LOG_PERROR | LOG_PID, LOG_USER);

	while ((c = getopt_long(argc, argv, "dF:hi:l:n:p:s:t:", options,
				NULL)) != -1) {
		switch (c) {
		case 'd':
			open_flags = O_DIRECT;
			break;
		case 'F':
			fidstr = optarg;
			break;
		case 'h':
			usage(stdout);
			return EXIT_SUCCESS;
		case 'i': {
			char extra;

			if (sscanf(optarg, "%u:%u:%ju%c", &di.di_major,
				   &di.di_minor, &di.di_ino, &extra) != 3 ||
			    !di.di_ino) {
				errlog("dst-ino '%s' must be MAJOR:MINOR:INODE\n",
				       optarg);
				return EXIT_FAILURE;
			}
			break;
		}
		case 'l':
			lustre_path = optarg;
			break;
		case 'n':
			mount_name = optarg;
			break;
		case 'p':
			dst_path = optarg;
			break;
		case 's':
			errno = 0;
			iosize = strtoul(optarg, &end, 0);
			if (errno || *end != '\0' || iosize == 0 ||
			    iosize % IOSIZE_ALIGN || iosize > IOSIZE_MAX) {
				errlog("iosize '%s' must be a multiple of 1 MiB up to %lu MiB\n",
				       optarg, IOSIZE_MAX >> 20);
				return EXIT_FAILURE;
			}
			break;
		case 't':
			errno = 0;
			threads = strtoul(optarg, &end, 0);
			if (errno || *end != '\0' || threads < 1 ||
			    threads > THREADS_MAX) {
				errlog("threads '%s' must be 1 to %u\n",
				       optarg, THREADS_MAX);
				return EXIT_FAILURE;
			}
			break;
		default:
			usage(stderr);
			return EXIT_FAILURE;
		}
	}

	if (!fidstr || !dst_path || !lustre_path || !iosize ||
	    optind != argc) {
		errlog("--src-fid, --lustre-path, --dst-path and --iosize are required\n");
		usage(stderr);
		return EXIT_FAILURE;
	}

	rc = llapi_fid_parse(fidstr, &fid, NULL);
	if (rc < 0) {
		errlog("invalid FID '%s'\n", fidstr);
		return EXIT_FAILURE;
	}

	/*
	 * FIDs are only unique within one filesystem, so check that
	 * lustre_path is the client mount the kernel copies for, e.g. that
	 * it was not resolved in another mount namespace when added.
	 */
	if (mount_name) {
		char name[128];

		rc = llapi_getname(lustre_path, name, sizeof(name));
		if (rc < 0) {
			errlog("cannot get the mount name of '%s': %s\n",
			       lustre_path, strerror(-rc));
			return EXIT_FAILURE;
		}
		if (strcmp(name, mount_name) != 0) {
			errlog("'%s' is client mount %s, not %s\n",
			       lustre_path, name, mount_name);
			return EXIT_FAILURE;
		}
	}

	rc = fid_path_copy(lustre_path, &fid, dst_path, &di, iosize,
			   open_flags, threads);

	return rc ? EXIT_FAILURE : EXIT_SUCCESS;
}

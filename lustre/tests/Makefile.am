# Lustre test Makefile
AM_CFLAGS := -fPIC -D_GNU_SOURCE \
	     -D_LARGEFILE64_SOURCE=1 -D_FILE_OFFSET_BITS=64

DIST_SUBDIRS = mpi
DIST_SUBDIRS += iabf

noinst_DATA =
noinst_DATA += disk2_7-ldiskfs.tar.bz2 disk2_7-zfs.tar.bz2
noinst_DATA += disk2_9-zfs.tar.bz2 disk2_9-ldiskfs.tar.bz2
noinst_DATA += disk2_10-ldiskfs.tar.bz2 disk2_12-ldiskfs.tar.bz2
noinst_DATA += disk2_15-ldiskfs.tar.bz2 disk2_15-zfs.tar.bz2
noinst_DATA += ldiskfs_mdt1_2_11.tar.bz2 ldiskfs_mdt2_2_11.tar.bz2
noinst_DATA += ldiskfs_ost1_2_11.tar.bz2 ldiskfs_ost2_2_11.tar.bz2
noinst_DATA += zfs_mdt1_2_11.tar.bz2 zfs_mdt2_2_11.tar.bz2
noinst_DATA += zfs_ost1_2_11.tar.bz2 zfs_ost2_2_11.tar.bz2
noinst_SCRIPTS = leak_finder.pl llmount.sh llmountcleanup.sh functions.sh
noinst_SCRIPTS += test-framework.sh runvmstat runiozone runtests sanity.sh
noinst_SCRIPTS += ltsh.sh sanity-ltsh.sh
noinst_SCRIPTS += acceptance-small.sh conf-sanity.sh conf-sanity-framework.sh
noinst_SCRIPTS += t32-lib.sh
noinst_SCRIPTS += insanity.sh oos.sh oos2.sh dne_sanity.sh sanity-compr.sh
noinst_SCRIPTS += recovery-small.sh replay-dual.sh sanity-quota.sh
noinst_SCRIPTS += replay-ost-single.sh replay-single.sh run-llog.sh sanityn.sh
noinst_SCRIPTS += large-scale.sh racer.sh replay-vbr.sh
noinst_SCRIPTS += performance-sanity.sh sanity-benchmark.sh
noinst_SCRIPTS += lockorder.sh socketclient socketserver runmultiop_bg_pause
noinst_SCRIPTS += sanity-sec.sh sanity-selinux.sh recovery-scale-lib.sh
noinst_SCRIPTS += recovery-mds-scale.sh recovery-oss-scale.sh
noinst_SCRIPTS += sanity-krb5.sh krb5_login.sh setup_kerberos.sh
noinst_SCRIPTS += run_dd.sh run_tar.sh run_iozone.sh
noinst_SCRIPTS += run_dbench.sh run_IOR.sh recovery-double-scale.sh
noinst_SCRIPTS += recovery-random-scale.sh parallel-scale.sh
noinst_SCRIPTS += lustre-rsync-test.sh ost-pools.sh rpc.sh yaml.sh
noinst_SCRIPTS += lcov-merge.sh
noinst_SCRIPTS += lnet-selftest.sh obdfilter-survey.sh mmp.sh
noinst_SCRIPTS += sgpdd-survey.sh maloo_upload.sh auster setup-nfs.sh
noinst_SCRIPTS += mds-survey.sh parallel-scale-nfs.sh large-lun.sh
noinst_SCRIPTS += parallel-scale-nfsv3.sh parallel-scale-nfsv4.sh rundbench
noinst_SCRIPTS += setup-cifs.sh parallel-scale-cifs.sh
noinst_SCRIPTS += sanity-scrub.sh scrub-performance.sh ha.sh pjdfstest.sh
noinst_SCRIPTS += sanity-lfsck.sh lfsck-performance.sh
noinst_SCRIPTS += sanity-hsm.sh sanity-lsnapshot.sh sanity-pfl.sh sanity-flr.sh
noinst_SCRIPTS += sanity-dom.sh sanity-pcc.sh dom-performance.sh sanity-lnet.sh
noinst_SCRIPTS += sanity-ec.sh
nobase_noinst_SCRIPTS = cfg/local.sh
nobase_noinst_SCRIPTS += test-groups/regression test-groups/regression-mpi
nobase_noinst_SCRIPTS += acl/make-tree acl/run cfg/ncli.sh
nobase_noinst_SCRIPTS += racer/*.sh
nobase_noinst_DATA = acl/*.test
nobase_noinst_DATA += clientapi/simple_test.c
nobase_noinst_DATA += except/*.ex
nobase_noinst_DATA += *.d/*.ltsh
noinst_DATA += README-ltsh.md ltsh.awk
nobase_noinst_DATA += lcov-merge.sh.in

EXTRA_DIST = $(noinst_SCRIPTS) $(noinst_DATA) \
             $(nobase_noinst_SCRIPTS) $(nobase_noinst_DATA)

THETESTS = openunlink truncate directio writeme utime
THETESTS += tchmod fsx test_brw sendfile
THETESTS += createmany chownmany statmany multifstat createtest
THETESTS += opendirunlink opendevunlink unlinkmany checkstat
THETESTS += statone runas openfile smalliomany
THETESTS += small_write multiop ll_sparseness_verify
THETESTS += ll_sparseness_write mrename ll_dirstripe_verify
THETESTS += openfilleddirunlink rename_many memhog euid_access
THETESTS += rw_seq_cst_vs_drop_caches
THETESTS += mmap_sanity writemany reads flocks_test flock_deadlock
THETESTS += write_time_limit rwv lgetxattr_size_check checkfiemap
THETESTS += listxattr_size_check check_fhandle_syscalls badarea_io
THETESTS += dirent_ino
THETESTS += llapi_layout_test orphan_linkea_check llapi_hsm_test
THETESTS += group_lock_test llapi_fid_test sendfile_grouplock mmap_cat
THETESTS += sorted_readdir llapi_fid2mdtidx_test
THETESTS += swap_lock_test swap_single_stripe lockahead_test mirror_io mmap_mknod_test
THETESTS += pcc_mmap_race
THETESTS += create_foreign_file parse_foreign_file
THETESTS += create_foreign_dir parse_foreign_dir
THETESTS += check_fallocate splice-test lseek_test expand_truncate_test
THETESTS += foreign_symlink_striping lov_getstripe_old io_scope io_uring_probe
THETESTS += fadvise_dontneed_helper llapi_root_test llapi_pool_test aheadmany
THETESTS += llapi_scan_test llapi_scan_device_test llapi_lfu_test
THETESTS += monitor_lustrefs test_parity_read lod_rr_test
THETESTS += dio_mprotect_race p2pdma_io

if LIBAIO
THETESTS += aiocp
endif


if TESTS

SUBDIRS = iabf

if MPITESTS
SUBDIRS += mpi
endif

bin_PROGRAMS = mcreate statx
testdir = $(libdir)/lustre/tests
test_SCRIPTS = $(noinst_SCRIPTS)
test_PROGRAMS = $(THETESTS)
nobase_test_SCRIPTS = $(nobase_noinst_SCRIPTS)
test_DATA = $(noinst_DATA)
nobase_test_DATA = $(nobase_noinst_DATA)

LIBLUSTREAPI = $(top_builddir)/lustre/utils/liblustreapi.la

if NO_STRINGOP_OVERFLOW
badarea_io_CFLAGS=-Wno-stringop-overflow
endif # NO_STRINGOP_OVERFLOW

mmap_sanity_SOURCES = mmap_sanity.c llapi_test_utils.c llapi_test_utils.h
mmap_sanity_LDADD = $(LIBLUSTREAPI) $(PTHREAD_LIBS)
multiop_LDADD = $(LIBLUSTREAPI) $(PTHREAD_LIBS)
llapi_layout_test_SOURCES = llapi_layout_test.c llapi_test_utils.c llapi_test_utils.h
llapi_layout_test_LDADD = $(LIBLUSTREAPI)
llapi_hsm_test_SOURCES = llapi_hsm_test.c llapi_test_utils.c llapi_test_utils.h
llapi_hsm_test_LDADD = $(LIBLUSTREAPI)
llapi_pool_test_SOURCES = llapi_pool_test.c llapi_test_utils.c llapi_test_utils.h
llapi_pool_test_LDADD = $(LIBLUSTREAPI)
llapi_scan_test_SOURCES = llapi_scan_test.c llapi_test_utils.c llapi_test_utils.h
llapi_scan_test_LDADD = $(LIBLUSTREAPI) -lpthread
llapi_scan_device_test_SOURCES = llapi_scan_device_test.c llapi_test_utils.c \
				 llapi_test_utils.h
llapi_scan_device_test_LDADD = $(LIBLUSTREAPI) -lpthread
# linked with the codec library, so that its writer, not exported, is tested too
llapi_lfu_test_SOURCES = llapi_lfu_test.c llapi_test_utils.c llapi_test_utils.h
llapi_lfu_test_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/lustre/utils
llapi_lfu_test_LDADD = $(top_builddir)/lustre/utils/liblfu_codec.la \
		       $(LIBLUSTREAPI)
group_lock_test_LDADD = $(LIBLUSTREAPI)
llapi_fid_test_LDADD = $(LIBLUSTREAPI)
llapi_fid2mdtidx_test_LDADD = $(LIBLUSTREAPI)
llapi_root_test_LDADD = $(LIBLUSTREAPI) -lpthread
pcc_mmap_race_LDADD = $(PTHREAD_LIBS)
rw_seq_cst_vs_drop_caches_LDADD = $(PTHREAD_LIBS)
dio_mprotect_race_LDADD = $(PTHREAD_LIBS)
sendfile_grouplock_LDADD = $(LIBLUSTREAPI)
swap_lock_test_LDADD = $(LIBLUSTREAPI)
swap_single_stripe_LDADD = $(LIBLUSTREAPI)
statmany_LDADD = $(LIBLUSTREAPI)
statone_LDADD = $(LIBLUSTREAPI)
rwv_LDADD = $(LIBLUSTREAPI)
lockahead_test_LDADD = $(LIBLUSTREAPI)
mirror_io_LDADD = $(LIBLUSTREAPI)
io_scope_LDADD = $(LIBLUSTREAPI)
ll_dirstripe_verify_LDADD = $(LIBLUSTREAPI)
lov_getstripe_old_LDADD = $(LIBLUSTREAPI)
flocks_test_LDADD = $(LIBLUSTREAPI) $(PTHREAD_LIBS)
createmany_LDADD=$(LIBLUSTREAPI)
create_foreign_dir_LDADD = $(LIBLUSTREAPI)
check_fallocate_LDADD = $(LIBLUSTREAPI)
lseek_test_LDADD = $(LIBLUSTREAPI)
fsx_LDADD = $(LIBLUSTREAPI)
test_parity_read_LDADD = $(LIBLUSTREAPI)
checkfiemap_LDADD = -lpthread
if LIBAIO
aiocp_LDADD= -laio
endif
statx_LDADD = $(SELINUX)
endif # TESTS

lcov-merge.sh: lcov-merge.sh.in
	sed "s:@BUILD_SRC@:$$(realpath $$(pwd)/../..):g" $< > $@
	chmod a+x $@

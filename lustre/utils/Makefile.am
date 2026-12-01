# Administration utilities Makefile

AM_CFLAGS  := -fPIC -D_GNU_SOURCE \
	      -D_LARGEFILE64_SOURCE=1 -D_FILE_OFFSET_BITS=64 -DLUSTRE_UTILS=1 $(UTILS_CFLAGS)
AM_LDFLAGS := $(UTILS_LDFLAGS)

if UTILS

SUBDIRS = . erasurecode

if SELINUX_POLICY
SUBDIRS += selinux
endif

if GSS
SUBDIRS += gss
GSSSRC = gss/err_util.c gss/err_util.h
GSSLIB = -lm
if GSS_SSK
GSSSRC += gss/sk_utils.c gss/sk_utils.h
GSSLIB += -lkeyutils -lcrypto -lssl
endif
if GSS_KEYRING
GSSLIB += -lkeyutils
endif
else
GSSSRC =
GSSLIB =
endif


# mount only finds helpers in /sbin
rootsbin_PROGRAMS = mount.lustre
bin_SCRIPTS   = llstat llobdstat lljobstat plot-llstat
bin_PROGRAMS  = lfs
sbin_SCRIPTS  = ldlm_debug_upcall
sbin_PROGRAMS = lctl l_getidentity llverdev llverfs lustre_rsync \
		ll_decode_linkea llsom_sync l_foreign_symlink ll_fid_path_copy
noinst_PROGRAMS =

if TESTS
sbin_PROGRAMS += wirecheck wiretest
endif # TESTS

if SERVER
sbin_PROGRAMS += mkfs.lustre tunefs.lustre lr_reader lshowmount \
		 ll_decode_filter_fid llog_reader l_tunedisk \
		 ofd_access_log_reader check_iam
if TESTS
# only the symlink is installed; a build tree binary is needed because a
# symlink to the libtool wrapper execs the hard-coded lt-mount.lustre
noinst_PROGRAMS += mount.lustre_tgt
endif # TESTS
endif
if LIBPTHREAD
sbin_PROGRAMS += lhsmtool_posix
endif

if SELINUX
if GETSEPOL
sbin_PROGRAMS += l_getsepol
endif
endif
endif # UTILS

lib_LIBRARIES =
noinst_LIBRARIES =
if LDISKFS_ENABLED
libiam_a_SOURCES = libiam.c
lib_LIBRARIES += libiam.a
endif

pkglib_LTLIBRARIES =
lib_LTLIBRARIES = liblustreapi.la
noinst_LTLIBRARIES = liblfu_codec.la

lctl_SOURCES = lctl.c debug.c lustre_cfg.c lustre_param.c
lctl_SOURCES += lctl_thread.c lctl_thread.h obd.c obdctl.h portals.c
if SERVER
lctl_SOURCES += lustre_lfsck.c lsnapshot.c
endif
lctl_CFLAGS := $(AM_CFLAGS) $(LIBNL3_CFLAGS) -I $(top_builddir)/lnet/utils
lctl_LDADD := liblustreapi.la $(PTHREAD_LIBS) $(LIBNL3_LIBS) -lyaml
lctl_LDADD += $(top_builddir)/lnet/utils/lnetconfig/liblnetconfig.la

lfs_SOURCES = lfs.c lfs_project.c lfs_project.h callvpe.c callvpe.h \
	      lfs_find_parse.c lfs_find_parse.h
lfs_CFLAGS := -fPIC $(AM_CFLAGS) -I $(top_builddir)/lnet/utils
lfs_LDADD := liblustreapi.la -lz -lm
lfs_LDADD += $(top_builddir)/lnet/utils/lnetconfig/liblnetconfig.la
lfs_DEPENDENCIES := liblustreapi.la

lustre_rsync_SOURCES = lustre_rsync.c lustre_rsync.h callvpe.c callvpe.h
lustre_rsync_LDADD :=  liblustreapi.la $(PTHREAD_LIBS)
lustre_rsync_DEPENDENCIES := liblustreapi.la

ll_fid_path_copy_SOURCES = ll_fid_path_copy.c
ll_fid_path_copy_LDADD := liblustreapi.la $(PTHREAD_LIBS)
ll_fid_path_copy_DEPENDENCIES := liblustreapi.la

llsom_sync_LDADD := liblustreapi.la
llsom_sync_DEPENDENCIES := liblustreapi.la

lshowmount_SOURCES = lshowmount.c nidlist.c nidlist.h
lshowmount_LDADD :=  liblustreapi.la

if EXT2FS_DEVEL
EXT2FSLIB = -lext2fs
E2PLIB = -le2p
else
E2PLIB =
EXT2FSLIB =
endif

llverfs_LDADD := $(EXT2FSLIB) $(E2PLIB)

liblustreapi_la_SOURCES = libhsm_scanner.c \
			  libhsm_scanner.h \
			  liblustreapi.c \
			  liblustreapi_chlg.c \
			  liblustreapi_dne.c \
			  liblustreapi_fid.c \
			  liblustreapi_heat.c \
			  liblustreapi_hsm.c \
			  liblustreapi_io_scope.c \
			  liblustreapi_ioctl.c \
			  liblustreapi_json.c \
			  liblustreapi_kernelconn.c \
			  liblustreapi_ladvise.c \
			  liblustreapi_layout.c \
			  liblustreapi_lease.c \
			  liblustreapi_lfu_ns.c \
			  liblustreapi_lfu_stream.c \
			  lustreapi_lfu.h \
			  liblustreapi_lseek.c \
			  liblustreapi_mirror.c \
			  liblustreapi_nodemap.c \
			  liblustreapi_param.c \
			  liblustreapi_pcc.c \
			  liblustreapi_pool.c \
			  liblustreapi_pfind.c \
			  liblustreapi_project.c \
			  liblustreapi_root.c \
			  liblustreapi_scan.c \
			  liblustreapi_scan_device.c \
			  liblustreapi_scan_names.c \
			  lustreapi_scan_backend.h \
			  liblustreapi_swap.c \
			  liblustreapi_util.c \
			  erasurecode/ec_base.c \
			  erasurecode/ec_base_aliases.c \
			  lustreapi_internal.h
liblustreapi_la_CFLAGS = -fPIC -D_GNU_SOURCE $(LIBNL3_CFLAGS) \
			 -I $(top_builddir)/lnet/utils \
			 -D_LARGEFILE64_SOURCE=1 -D_FILE_OFFSET_BITS=64 \
			 -DLUSTRE_UTILS=1
liblustreapi_la_LDFLAGS = $(LIBREADLINE) -version-info 1:0:0 \
			  -Wl,--version-script=liblustreapi.map
liblustreapi_la_LIBADD = liblfu_codec.la \
			 $(top_builddir)/lib/libcfs/libcfs.la \
			 $(top_builddir)/lnet/utils/lnetconfig/liblnetconfig.la \
			 $(LIBNL3_LIBS) -lpthread

# The LFU codec is a library of its own so that llapi_lfu_test can link
# the writer, which liblustreapi.map does not export.
liblfu_codec_la_SOURCES = liblustreapi_lfu.c lustreapi_lfu.h
liblfu_codec_la_CFLAGS = $(liblustreapi_la_CFLAGS)

#
# a device scan's backend.  With plugins -- the default -- it is a
# shared object beside mount_osd_ldiskfs.so, dlopen'ed on the first scan, so
# that this library never links libext2fs and a client build carries no trace
# of it.  Without them there is nowhere to dlopen from, and a build that has
# ldiskfs links the backend in, as mount.lustre does with its own.
#
if PLUGINS
liblustreapi_la_CFLAGS += -DPLUGIN_DIR=\"${pkglibdir}\"
liblustreapi_la_LIBADD += -ldl
else
if UTILS
if LDISKFS_ENABLED
# Compiled in, not linked in: adding a plain .a to a libtool library's
# LIBADD leaves its objects out of the static liblustreapi.a, and every
# program that links that archive is then short the backend.
liblustreapi_la_SOURCES += libscan_ldiskfs.c
liblustreapi_la_CFLAGS += -DHAVE_LDISKFS_SCAN
liblustreapi_la_LIBADD += -lext2fs
endif # LDISKFS_ENABLED
endif # UTILS
endif # PLUGINS

pkgconfigdir = $(libdir)/pkgconfig
pkgconfig_DATA = lustre.pc

if UTILS
LIB_TARGETS =
if PLUGINS
if LDISKFS_ENABLED
LIB_TARGETS += mount_osd_ldiskfs.so
LIB_TARGETS += scan_osd_ldiskfs.so
endif
if ZFS_ENABLED
LIB_TARGETS += mount_osd_zfs.so
endif
if SERVER
LIB_TARGETS += mount_osd_wbcfs.so
endif
endif # PLUGINS

install-exec-hook:
	@$(NORMAL_INSTALL)
	$(mkinstalldirs) $(DESTDIR)$(libdir)
	$(mkinstalldirs) $(DESTDIR)$(libdir)/lustre
	for p in $(LIB_TARGETS); do \
	  if test -f $$p; then \
	    f="`echo $$p | sed -e 's|^.*/||'`"; \
	    echo " $(INSTALL_DATA) $$p $(DESTDIR)$(libdir)/lustre/$$f"; \
	    $(INSTALL_DATA) $$p $(DESTDIR)$(libdir)/lustre/$$f; \
	  else :; fi; \
	done

if SERVER
# mount.lustre is a rootsbin_PROGRAMS, which automake installs during
# install-data-am, so the symlink to it belongs in the data hook
install-data-hook:
	@$(NORMAL_INSTALL)
	ln -sf mount.lustre $(DESTDIR)$(rootsbindir)/mount.lustre_tgt

uninstall-hook:
	@$(NORMAL_UNINSTALL)
	rm -f $(DESTDIR)$(rootsbindir)/mount.lustre_tgt
endif # SERVER
endif # UTILS

llog_reader_SOURCES = llog_reader.c
llog_reader_LDADD := liblustreapi.la
llog_reader_DEPENDENCIES := liblustreapi.la

check_iam_SOURCES = check_iam.c
check_iam_LDADD := liblustreapi.la
check_iam_DEPENDENCIES := liblustreapi.la

lr_reader_SOURCES = lr_reader.c

ofd_access_log_reader_SOURCES = \
	lstddef.h \
	ofd_access_batch.c \
	ofd_access_batch.h \
	ofd_access_log_reader.c
ofd_access_log_reader_LDADD := -lpthread liblustreapi.la
ofd_access_log_reader_DEPENDENCIES := liblustreapi.la

if UTILS

PLUGIN_LIB =
if PLUGINS
MNTMODLDFLAGS := -rdynamic
MNTMODLIBS := -ldl
MNTMODCFLAGS := -DPLUGIN_DIR=\"${pkglibdir}\"
else
MNTMODLIBS :=
endif # PLUGINS

if ZFS_ENABLED
noinst_LIBRARIES += libmount_utils_zfs.a

libmount_utils_zfs_a_SOURCES = libmount_utils_zfs.c
libmount_utils_zfs_a_CPPFLAGS := -DHAVE_IOCTL_IN_UNISTD_H $(ZFS_LIBZFS_INCLUDE)

if PLUGINS
lib_LTLIBRARIES += libmount_utils_zfs.la
libmount_utils_zfs.la : libmount_utils_zfs.a
	$(CC) $(LDFLAGS) $(MNTMODLDFLAGS) -shared -Wl,--export-dynamic -pthread \
			 $(ZFS_LIBZFS_LDFLAGS) -o mount_osd_zfs.so \
			 `$(AR) -t libmount_utils_zfs.a` \
			 $(MNTMODLIBS) $(ZFS_LIBZFS_LIBS)
else
MNTMODLDFLAGS := $(ZFS_LIBZFS_LDFLAGS)
MNTMODLIBS += $(ZFS_LIBZFS_LIBS)
PLUGIN_LIB += libmount_utils_zfs.a
endif # PLUGINS
endif # ZFS_ENABLED

if LDISKFS_ENABLED
if PLUGINS
noinst_LIBRARIES += libscan_ldiskfs.a

libscan_ldiskfs_a_SOURCES = libscan_ldiskfs.c
libscan_ldiskfs_a_CPPFLAGS :=

lib_LTLIBRARIES += libscan_ldiskfs.la
libscan_ldiskfs.la : libscan_ldiskfs.a
	$(CC) $(LDFLAGS) $(MNTMODLDFLAGS) -shared -Wl,--export-dynamic \
			 -o scan_osd_ldiskfs.so \
			 `$(AR) -t libscan_ldiskfs.a` \
			 -lext2fs
endif # PLUGINS
endif # LDISKFS_ENABLED

if LDISKFS_ENABLED
noinst_LIBRARIES += libmount_utils_ldiskfs.a

libmount_utils_ldiskfs_a_SOURCES = libmount_utils_ldiskfs.c
libmount_utils_ldiskfs_a_CPPFLAGS :=

if PLUGINS
lib_LTLIBRARIES += libmount_utils_ldiskfs.la
libmount_utils_ldiskfs.la : libmount_utils_ldiskfs.a
	$(CC) $(LDFLAGS) $(MNTMODLDFLAGS) -shared -Wl,--export-dynamic \
			 -o mount_osd_ldiskfs.so \
			 `$(AR) -t libmount_utils_ldiskfs.a` \
			 $(MNTMODLIBS) -lext2fs
else
MNTMODLIBS += -lext2fs
PLUGIN_LIB += libmount_utils_ldiskfs.a
endif # PLUGINS
endif # LDISKFS_ENABLED

if SERVER
noinst_LIBRARIES += libmount_utils_wbcfs.a

libmount_utils_wbcfs_a_SOURCES = libmount_utils_wbcfs.c
libmount_utils_wbcfs_a_CPPFLAGS :=

if PLUGINS
lib_LTLIBRARIES += libmount_utils_wbcfs.la
libmount_utils_wbcfs.la : libmount_utils_wbcfs.a
	$(CC) $(LDFLAGS) $(MNTMODLDFLAGS) -shared -Wl,--export-dynamic \
			 -o mount_osd_wbcfs.so \
			 `$(AR) -t libmount_utils_wbcfs.a` \
			 $(MNTMODLIBS)
else
PLUGIN_LIB += libmount_utils_wbcfs.a
endif # PLUGINS
endif # SERVER

mount_lustre_SOURCES = mount_lustre.c mount_utils.c mount_utils.h $(GSSSRC) \
			lustre_param.c
mount_lustre_CPPFLAGS := ${MNTMODCFLAGS}
mount_lustre_LDFLAGS  := ${MNTMODLDFLAGS}
mount_lustre_LDADD    := $(SELINUX) $(LDLIBMOUNT) $(PLUGIN_LIB) $(GSSLIB)
mount_lustre_LDADD    += $(top_builddir)/lib/libcfs/libcfs.la $(MNTMODLIBS)
mount_lustre_LDADD    += liblustreapi.la

mount_lustre_tgt_SOURCES  = $(mount_lustre_SOURCES)
mount_lustre_tgt_CPPFLAGS = $(mount_lustre_CPPFLAGS)
mount_lustre_tgt_LDFLAGS  = $(mount_lustre_LDFLAGS)
mount_lustre_tgt_LDADD    = $(mount_lustre_LDADD)

mkfs_lustre_SOURCES = mkfs_lustre.c mount_utils.c mount_utils.h $(GSSSRC)
mkfs_lustre_CPPFLAGS := -UTUNEFS ${MNTMODCFLAGS}
mkfs_lustre_LDFLAGS  := ${MNTMODLDFLAGS}
mkfs_lustre_LDADD    := $(mount_lustre_LDADD)

tunefs_lustre_SOURCES = mkfs_lustre.c mount_utils.c mount_utils.h $(GSSSRC)
tunefs_lustre_CPPFLAGS := -DTUNEFS ${MNTMODCFLAGS}
tunefs_lustre_LDFLAGS  := ${MNTMODLDFLAGS}
tunefs_lustre_LDADD    := $(mkfs_lustre_LDADD)

l_tunedisk_SOURCES = l_tunedisk.c mount_utils.c mount_utils.h $(GSSSRC)
l_tunedisk_CPPFLAGS := ${MNTMODCFLAGS}
l_tunedisk_LDFLAGS  := ${MNTMODLDFLAGS}
l_tunedisk_LDADD    := $(mount_lustre_LDADD)

l_foreign_symlink_SOURCES = l_foreign_symlink.c
l_foreign_symlink_LDADD := $(top_builddir)/lib/libcfs/libcfs.la
l_foreign_symlink_DEPENDENCIES := $(top_builddir)/lib/libcfs/libcfs.la

l_getidentity_SOURCES = l_getidentity.c
l_getidentity_LDADD := $(top_builddir)/lib/libcfs/libcfs.la
l_getidentity_LDFLAGS = -ldl
l_getidentity_DEPENDENCIES := $(top_builddir)/lib/libcfs/libcfs.la

lhsmtool_posix_SOURCES = lhsmtool_posix.c pid_file.c pid_file.h
lhsmtool_posix_LDADD := liblustreapi.la $(PTHREAD_LIBS) \
		$(top_builddir)/lnet/utils/lnetconfig/liblnetconfig.la

l_getsepol_SOURCES = l_getsepol.c
l_getsepol_LDADD := liblustreapi.la -lcrypto $(SELINUX)
l_getsepol_DEPENDENCIES := liblustreapi.la

wirecheck_SOURCES = wirecheck.c
wirecheck_CPPFLAGS := -DCC="\"$(CC)\"" -I$(top_srcdir)/lustre/include

wiretest_SOURCES = wiretest.c
wiretest_CPPFLAGS := -I$(top_srcdir)/lustre/include

endif # UTILS

EXTRA_DIST = llstat llobdstat lljobstat plot-llstat ldlm_debug_upcall liblustreapi.map

# NOTE: this should only be run on i386.
newwiretest: wirehdr.c wirecheck
	cp wirehdr.c wiretest.c
	LANG=C ./wirecheck >> wiretest.c
	cp ../ptlrpc/wirehdr.c ../ptlrpc/wiretest.c
	LANG=C ./wirecheck >> ../ptlrpc/wiretest.c

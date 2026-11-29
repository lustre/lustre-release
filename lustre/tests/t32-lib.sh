#!/usr/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Upgrade tests of conf-sanity test_32: t32_newtarball() makes a disk image
# tarball of the running version, and t32_test() upgrades a filesystem from
# one.  Sourced by conf-sanity.sh, for the conf-sanity.d/test_32*.ltsh files.
#

T32_QID=60000
T32_BLIMIT=40960 # Kbytes
T32_ILIMIT=4
T32_PRJID=1000
T32_PROLIMIT=$((T32_BLIMIT/10))
T32_POOLLIMIT=$((T32_BLIMIT/2))
# FLR-EC layout of ec_dir-v1 in the images.  It has to fit on two OSTs, so
# its four data stripes are all on OST0001: the parity is then computed
# from four stripes, not copied from the data as for 1+1.
T32_EC_V1="-S 1M -C 4 -o 1,1,1,1 --ec 4+1"

#
# t32_newtarball() - make a disk image tarball of this version for test_32
#
# Make it in the current directory, named disk<VERSION>-<fstype>.tar.bz2.
# Run it on a single-node cluster with the settings that it checks first.
#
t32_newtarball() {
	local version
	local dst=.
	local src=/etc/rc.d
	local tmp=$TMP/t32_image_create
	local remote_dir
	local striped_dir
	local pushd_dir
	local pfl_dir
	local pfl_file
	local dom_dir
	local dom_file
	local flr_dir
	local flr_file
	local pj_quota_dir
	local pj_quota_file_old
	local target_dir

	[[ "$FSNAME" == "t32fs" && ( -n "$MDSDEV" || -n "$MDSDEV1" ) &&
	   -n "$OSTDEV1" ]] && (( $OSTCOUNT >= 2 )) ||
		error   "Needs FSNAME=t32fs MDSCOUNT=2 "		\
			"MDSDEV1=<nonexistent_file> "			\
			"MDSDEV2=<nonexistent_file> "			\
			"(or MDSDEV, in the case of b1_8) "		\
			"OSTCOUNT=2 OSTDEV1=<nonexistent_file> "	\
			"OSTDEV2=<nonexistent_file> (or more of each)"

	mkdir $tmp || error "Found stale $tmp"

	mkdir $tmp/src || return 1
	tar cf - -C $src . | tar xf - -C $tmp/src

	# format ost with comma-separated NIDs to verify LU-4460
	local failnid="$(h2nettype 1.2.3.4),$(h2nettype 4.3.2.1)"
	MGSNID="$MGSNID,$MGSNID" OSTOPT="--failnode=$failnid" formatall

	setupall

	(( "$MDS1_VERSION" >= $(version_code 2.3.50) )) ||
		$LFS quotacheck -ug /mnt/$FSNAME
	$LFS setquota -u $T32_QID -b 0 -B $T32_BLIMIT -i 0 -I $T32_ILIMIT \
		/mnt/$FSNAME

	if (( $MDSCOUNT >= 2 )); then
		remote_dir=/mnt/$FSNAME/remote_dir
		$LFS mkdir -i 1 $remote_dir
		tar cf - -C $tmp/src . | tar xf - -C $remote_dir

		target_dir=$remote_dir
		if (( $MDS1_VERSION >= $(version_code 2.7.0) )); then
			striped_dir=/mnt/$FSNAME/striped_dir_old
			$LFS mkdir -i 1 -c 2 $striped_dir
			tar cf - -C $tmp/src . | tar xf - -C $striped_dir
		fi
	else
		tar cf - -C $tmp/src . | tar xf - -C /mnt/$FSNAME
		target_dir=/mnt/$FSNAME
	fi

	# add project quota #
	[[ $mds1_FSTYPE == "ldiskfs" &&
		$MDS1_VERSION -gt $(version_code 2.9.55) ]] ||
	[[ $mds1_FSTYPE == "zfs" &&
		$MDS1_VERSION -gt $(version_code 2.10.53) ]] && {
		pj_quota_dir=$target_dir/project_quota_dir
		pj_quota_file_old=$pj_quota_dir/pj_quota_file_old

		enable_project_quota
		set_mdt_qtype ugp ||
			error "enable mdt quota failed"

		set_ost_qtype ugp ||
			error "enable ost quota failed"

		mkdir -p $pj_quota_dir
		$LFS setquota -p $T32_PRJID -b 0 -B $T32_PROLIMIT -i 0 \
			-I $T32_ILIMIT $pj_quota_dir ||
			error "setquota -p $T32_PRJID failed"

		$LFS setstripe $pj_quota_file_old -c 1 ||
			error "setstripe $pj_quota_file_old failed"

		chown $T32_QID:$T32_QID $pj_quota_file_old ||
			error "chown $pj_quota_file_old failed"

		change_project -p $T32_PRJID $pj_quota_file_old

		mkdir -p $tmp/src/project_quota_dir
		cp $pj_quota_file_old $tmp/src/project_quota_dir/
	}

	#####################

	# PFL file #
	if (( $MDS1_VERSION >= $(version_code 2.9.51) )); then
		pfl_dir=$target_dir/pfl_dir
		pfl_file=$pfl_dir/pfl_file
		mkdir -p $pfl_dir
		$LFS setstripe -E 2M -c1 -o0 -E -1 -S2M -c1 -o1 $pfl_dir ||
			error "Create PFL file failed"

		dd if=/dev/urandom of=$pfl_file bs=1M count=3
		mkdir -p $tmp/src/pfl_dir
		cp $pfl_file $tmp/src/pfl_dir/
	fi

	############
	# DoM / FLR file #
	if (( $MDS1_VERSION >= $(version_code 2.10.56) )); then
		dom_dir=$target_dir/dom_dir
		dom_file=$dom_dir/dom_file
		flr_dir=$target_dir/flr_dir
		flr_file=$flr_dir/flr_file

		mkdir -p $dom_dir
		$LFS setstripe -E 1M -L mdt -E -1 -S 4M $dom_dir
		dd if=/dev/urandom of=$dom_file bs=1M count=2 ||
			error "create $dom_file failed"
		mkdir -p $tmp/src/dom_dir
		cp $dom_file $tmp/src/dom_dir
	# FLR #
		mkdir -p $flr_dir
		$LFS mirror create -N2 $flr_file
		dd if=/dev/urandom of=$flr_file bs=1k count=1 ||
			error "create $flr_file failed"
		mkdir -p $tmp/src/flr_dir
		cp $flr_file $tmp/src/flr_dir
	fi
	############

	############
	# OST pool quota #
	if (( $MDS1_VERSION >= $(version_code 2.13.56) )); then
		local qpool=testpool
		local pool_name=$FSNAME.$qpool
		local pool_dir=$target_dir/pool_dir
		local pool_list=$pool_dir/pool_list
		local pool_file=$pool_dir/pool_file

		$LCTL pool_new $pool_name || error "pool_new $pool_name failed"
		$LCTL pool_add $pool_name \
			$FSNAME-OST[0-$(printf %x $((OSTCOUNT - 1)))] ||
			error "pool_add $pool_name failed"

		mkdir_on_mdt0 $pool_dir || error "mkdir $pool_dir failed"
		chmod 0777 $pool_dir || error "chmod $pool_dir failed"
		$LFS setstripe -E 1M -c 1 --pool $qpool -E eof -c 2 $pool_dir ||
			error "setstripe $pool_dir failed"
		touch $pool_file || error "touch $pool_file failed"
		chown $T32_QID:$T32_QID $pool_file ||
			error "chown $pool_file failed"

		$LCTL pool_list $pool_name > $pool_list ||
			error "create $pool_list failed"

		set_ost_qtype ugp ||
			error "enable ost quota failed"

		$LFS setquota -u $T32_QID -B $T32_POOLLIMIT --pool $qpool \
			$pool_dir || error "set user quota on $pool_dir failed"

		mkdir -p $tmp/src/pool_dir
		cp -t $tmp/src/pool_dir $pool_file $pool_list
	fi
	############

	############
	# fscrypt file data #
	if (( MDS1_VERSION >= $(version_code v2_13_54-184-ga71586d4ee8d) )) &&
		which fscrypt; then
		local fscrypt_data_pass=$target_dir/fscrypt_data_pass
		local fscrypt_data_dir=$target_dir/fscrypt_data_dir
		local fscrypt_data_file=$fscrypt_data_dir/fscrypt_data_file
		local fscrypt_data_dom=$fscrypt_data_dir/fscrypt_data_dom
		local my_pass="mypass"

		yes | fscrypt setup --force --verbose ||
			error "fscrypt global setup failed"
		sed -i 's/\(.*\)policy_version\(.*\):\(.*\)\"[0-9]*\"\(.*\)/\1policy_version\2:\3"2"\4/' \
			/etc/fscrypt.conf
		yes | fscrypt setup --verbose /mnt/$FSNAME ||
			error "fscrypt setup /mnt/$FSNAME failed"

		mkdir_on_mdt0 $fscrypt_data_dir ||
			error "mkdir $fscrypt_data_dir failed"

		echo -e 'mypass\nmypass' |
			fscrypt encrypt --verbose --source=custom_passphrase \
			--name=protector $fscrypt_data_dir ||
			error "fscrypt encrypt $fscrypt_data_dir failed"

		echo "$my_pass" > $fscrypt_data_pass ||
			error "save $fscrypt_data_pass failed"

		dd if=/dev/urandom of=$fscrypt_data_file bs=128k count=1 ||
			error "write $fscrypt_data_file failed"

		$LFS setstripe -E 64K -L mdt -E eof -c 1 $fscrypt_data_dom ||
			error "setstripe $fscrypt_data_dom failed"
		dd if=/dev/urandom of=$fscrypt_data_dom bs=128k count=1 ||
			error "write $fscrypt_data_dom failed"

		ls -R $fscrypt_data_dir ||
			error "ls -R $fscrypt_data_dir failed"
		local filecount=$(find $fscrypt_data_dir -type f | wc -l)
		(( filecount == 2 )) || error "found $filecount files"

		mkdir -p $tmp/src/fscrypt_data_dir
		cp -t $tmp/src/fscrypt_data_dir \
			$fscrypt_data_file $fscrypt_data_dom
		cp $fscrypt_data_pass $tmp/src
	fi
	############

	############
	# fscrypt file name #
	if (( MDS1_VERSION >= $(version_code v2_14_56-97-g4231fab66eab) )) &&
		which fscrypt; then
		local fscrypt_name_pass=$target_dir/fscrypt_name_pass
		local fscrypt_name_dir=$target_dir/fscrypt_name_dir
		local fscrypt_name_file=$fscrypt_name_dir/fscrypt_name_file
		local fscrypt_name_dom=$fscrypt_name_dir/fscrypt_name_dom

		[[ -s $fscrypt_data_pass ]] &&
			my_pass=$(cat $fscrypt_data_pass) ||
			my_pass="mypass"

		mkdir_on_mdt0 $fscrypt_name_dir ||
			error "mkdir $fscrypt_name_dir failed"

		$LCTL set_param -P llite.*.enable_filename_encryption=1 ||
			error "enable filename encryption failed"

		wait_update_facet --verbose client \
			"$LCTL get_param -n llite.*.enable_filename_encryption \
			| head -n1" 1 30 ||
			error "enable_filename_encryption not set on client"

		echo -e 'mypass\nmypass' |
			fscrypt encrypt --verbose --source=custom_passphrase \
			--name=protector2 $fscrypt_name_dir ||
			error "fscrypt encrypt $fscrypt_name_dir failed"

		echo "$my_pass" > $fscrypt_name_pass ||
			error "save $fscrypt_name_pass failed"

		dd if=/dev/urandom of=$fscrypt_name_file bs=128k count=1 ||
			error "write $fscrypt_name_file failed"

		$LFS setstripe -E 64K -L mdt -E eof -c 1 $fscrypt_name_dom ||
			error "setstripe $fscrypt_name_dom failed"
		dd if=/dev/urandom of=$fscrypt_name_dom bs=128k count=1 ||
			error "write $fscrypt_name_dom failed"

		ls -R $fscrypt_name_dir ||
			error "ls -R $fscrypt_name_dir failed"
		local filecount=$(find $fscrypt_name_dir -type f | wc -l)
		(( filecount == 2 )) || error "found $filecount files"

		mkdir -p $tmp/src/fscrypt_name_dir
		cp -t $tmp/src/fscrypt_name_dir \
			$fscrypt_name_file $fscrypt_name_dom
		cp $fscrypt_name_pass $tmp/src
	fi
	############

	local large_xattr_dir=/mnt/$FSNAME/large_xattr_test_dir
	local xattr_file=$large_xattr_dir/large_xattr_file

	mkdir $large_xattr_dir
	touch $xattr_file
	setfattr -n user.fooattr -v $(printf "%c" {1..4096} ) $xattr_file ||
		rm -f $xattr_file

	tar cf - -C $tmp/src . | tar xf - -C /mnt/$FSNAME

	############
	# FLR-EC file, checked by t32_verify_ec() #
	# After the tar above, which would write it again with stale parity.
	# Add other EC layouts in new ec_dir-vN directories.
	if (( MDS1_VERSION >=
	      $(version_code v2_17_61-126-g843178515c) )); then
		local ec_dir=$target_dir/ec_dir-v1
		local ec_file=$ec_dir/ec_file
		local ec_data=$tmp/ec_data
		local i

		$LCTL set_param llite.$FSNAME-*.enable_erasure_coding=1 ||
			error "enable erasure coding failed"
		mkdir -p $ec_dir || error "mkdir $ec_dir failed"
		# a default layout does not keep the OST list
		LFS_EC_OK=yes $LFS setstripe $T32_EC_V1 $ec_dir ||
			error "setstripe $T32_EC_V1 $ec_dir failed"
		LFS_EC_OK=yes $LFS setstripe $T32_EC_V1 $ec_file ||
			error "setstripe $T32_EC_V1 $ec_file failed"
		# bytes 1-251 repeated, so that each stripe has other data at
		# the same offset, and the image stays small
		printf "$(printf '\\x%02x' {1..251})" > $ec_data
		for ((i = 0; i < 16; i++)); do
			cat $ec_data $ec_data > $ec_data.2 &&
				mv $ec_data.2 $ec_data
		done
		# two raid sets, and 1.5 stripes of a third
		head -c $((19 * 512 * 1024)) $ec_data > $ec_file ||
			error "write $ec_file failed"
		rm -f $ec_data
		$LFS mirror resync $ec_file || error "resync $ec_file failed"
		$LFS mirror verify $ec_file || error "verify $ec_file failed"

		mkdir -p $tmp/src/ec_dir-v1
		cp $ec_file $tmp/src/ec_dir-v1
	fi
	############

	stopall

	mkdir $tmp/img || return 1

	setupall

	if [[ -n $fscrypt_data_pass ]]; then
		local unlock_status=$(fscrypt status $fscrypt_data_dir |
				      awk '/Unlocked:/{print $2}')
		[[ $unlock_status == Yes ]] ||
			cat $fscrypt_data_pass |
			fscrypt unlock --verbose $fscrypt_data_dir ||
				error "unlock $fscrypt_data_dir failed"
	fi

	if [[ -n $fscrypt_name_pass ]]; then
		local unlock_status=$(fscrypt status $fscrypt_name_dir |
				      awk '/Unlocked:/{print $2}')
		[[ $unlock_status == Yes ]] ||
			cat $fscrypt_name_pass |
			fscrypt unlock --verbose $fscrypt_name_dir ||
				error "unlock $fscrypt_name_dir failed"
	fi

	pushd_dir=/mnt/$FSNAME
	if [[ $MDSCOUNT -ge 2 ]]; then
		pushd_dir=$remote_dir
		if [[ "$MDS1_VERSION" -ge $(version_code 2.7.0) ]]; then
			pushd $striped_dir
			BLOCKSIZE=1024 ls -Rni --time-style=+%s >$tmp/img/list2
			popd
		fi
	fi

	pushd $pushd_dir
	BLOCKSIZE=1024 ls -Rni --time-style=+%s >$tmp/img/list
	find ! -name .lustre -type f -exec sha1sum {} \; |
		sort -k 2 >$tmp/img/sha1sums
	popd
	$LCTL get_param -n version | head -n 1 |
		sed -e 's/^lustre: *//' >$tmp/img/commit

	[[ "$MDS1_VERSION" -ge $(version_code 2.3.50) ]] ||
		$LFS quotaon -ug /mnt/$FSNAME
	$LFS quota -u $T32_QID -v /mnt/$FSNAME
	$LFS quota -v -u $T32_QID /mnt/$FSNAME |
		awk 'BEGIN { num='1' } { if ($1 == "'/mnt/$FSNAME'") \
		{ if (NF == 1) { getline } else { num++ } ; print $num;} }' \
		| tr -d "*" > $tmp/img/bspace
	$LFS quota -v -u $T32_QID /mnt/$FSNAME |
		awk 'BEGIN { num='5' } { if ($1 == "'/mnt/$FSNAME'") \
		{ if (NF == 1) { getline } else { num++ } ; print $num;} }' \
		| tr -d "*" > $tmp/img/ispace
	echo $T32_BLIMIT > $tmp/img/blimit
	echo $T32_ILIMIT > $tmp/img/ilimit

	# OST pool quota #
	if (( $MDS1_VERSION >= $(version_code 2.13.56) )); then
		$LFS quota -v -u $T32_QID --pool $qpool $pool_dir
		DIR=$pool_dir getquota -u $T32_QID global curspace $qpool \
			> $tmp/img/bspace_pool
		echo $T32_POOLLIMIT > $tmp/img/blimit_pool
	fi

	# fscrypt file data #
	if [[ -n $fscrypt_data_pass ]]; then
		unlock_status=$(fscrypt status $fscrypt_data_dir |
				awk '/Unlocked:/{print $2}')

		if [[ $unlock_status == Yes ]]; then
			fscrypt lock --verbose $fscrypt_data_dir ||
				error "fscrypt lock $fscrypt_data_dir failed"
		fi

		ls -l $fscrypt_data_dir ||
			error "ls -l $fscrypt_data_dir failed"
		ls $fscrypt_data_file || error "ls $fscrypt_data_file failed"
		ls $fscrypt_data_dom || error "ls $fscrypt_data_dom failed"
	fi

	# fscrypt file name #
	if [[ -n $fscrypt_name_pass ]]; then
		unlock_status=$(fscrypt status $fscrypt_name_dir |
				awk '/Unlocked:/{print $2}')

		if [[ $unlock_status == Yes ]]; then
			fscrypt lock --verbose $fscrypt_name_dir ||
				error "fscrypt lock $fscrypt_name_dir failed"
		fi

		ls -l $fscrypt_name_dir ||
			error "ls -l $fscrypt_name_dir failed"
		! ls $fscrypt_name_file ||
			error "ls $fscrypt_name_file should fail"
		! ls $fscrypt_name_dom ||
			error "ls $fscrypt_name_dom should fail"
	fi

	$MULTIOP /mnt/$FSNAME/orph_file Ouw_c&
	pid=$!
	sync
	stop_mdt_no_force 1
	debugfs -R "ls /PENDING" ${MDSDEV1:-$MDSDEV}
	start_mdt 1
	kill -s USR1 $pid
	wait $pid

	#################
	stopall

	pushd $tmp/src
	find -type f -exec sha1sum {} \; | sort -k 2 >$tmp/sha1sums.src
	popd

	if ! diff -u $tmp/sha1sums.src $tmp/img/sha1sums; then
		echo "Data verification failed"
	fi

	uname -r >$tmp/img/kernel
	uname -m >$tmp/img/arch

	for ((num=1; num <= $MDSCOUNT; num++)); do
		local devname=$(mdsdevname $num)
		local facet=mds$num
		local image_name

		[[ num -eq 1 ]] && image_name=mdt || image_name=mdt$num
		[[ $(facet_fstype $facet) != zfs ]] ||
			devname=$(mdsvdevname $num)
		dd conv=sparse bs=4k if=$devname of=$tmp/img/$image_name
	done

	for ((num=1; num <= $OSTCOUNT; num++)); do
		local devname=$(ostdevname $num)
		local facet=oss$num
		local image_name

		[[ num -eq 1 ]] && image_name=ost || image_name=ost$num
		[[ $(facet_fstype $facet) != zfs ]] ||
			devname=$(ostvdevname $num)
		dd conv=sparse bs=4k if=$devname of=$tmp/img/$image_name
	done

	version=$(sed -e 's/\(^[0-9]\+\.[0-9]\+\)\(.*$\)/\1/' $tmp/img/commit |
			  sed -e 's/\./_/g')	# E.g., "1.8.7" -> "1_8"
	dst=$(cd $dst; pwd)
	pushd $tmp/img
	tar cjvf $dst/disk$version-"$mds1_FSTYPE".tar.bz2 -S *
	popd

	rm -r $tmp
}

T32_INDEX_FILE=$TMP/t32_index
rm -f $T32_INDEX_FILE

#
# The list of applicable tarballs is returned via the caller's
# variable "tarballs".  A caller passing its $SLOW as $1 gets only one
# tarball when that is "no" or T32INDEX is set: each such call takes the
# next image, starting at T32INDEX or the build version.
#
t32_check() {
	local slow=$1
	local imgs
	local idx

	[ "$CLIENTONLY" ] && skip "Client-only testing"

	check_versions || skip "do not upgrade with mismatched client/server"

	local node=$(facet_active_host $SINGLEMDS)
	local r="do_node $node"

	! $r which "$TUNEFS" && skip_env "tunefs.lustre required on $node"

	local IMGTYPE="$mds1_FSTYPE"

	[[ -n "$T32IMAGE" ]] && tarballs=$T32IMAGE ||
		tarballs=$($r find $RLUSTRE/tests -maxdepth 1 \
			   -name \'disk*-$IMGTYPE.tar.bz2\')

	[ -z "$tarballs" ] && skip "No applicable tarballs found"

	if [[ -n "$slow" && -z "$T32IMAGE" &&
	      ( "$slow" == "no" || -n "$T32INDEX" ) ]]; then
		# subtests run in subshells, so the counter is kept in a file
		[[ -s $T32_INDEX_FILE ]] ||
			echo ${T32INDEX:-$MDS1_VERSION} > $T32_INDEX_FILE
		idx=$(< $T32_INDEX_FILE)
		echo $((idx + 1)) > $T32_INDEX_FILE
		imgs=($(echo "$tarballs" | tr ' ' '\n' | sort -V))
		tarballs=${imgs[idx % ${#imgs[@]}]}
		echo "MDS1_VERSION=$MDS1_VERSION T32INDEX=$idx:" \
		     "image $((idx % ${#imgs[@]} + 1))/${#imgs[@]}"
	fi
}

t32_test_cleanup() {
	local tmp=$TMP/t32
	local facet=$SINGLEMDS
	local rc=$?
	local mnt

	echo "== cleanup with rc=$rc =="
	if $shall_cleanup_lustre; then
		umount $tmp/mnt/lustre || rc=$?
	fi
	for mnt in $tgt_mounts; do
		$r $UMOUNT $mnt || rc=$?
	done

	$r rm -rf $tmp
	rm -rf $tmp
	if [[ "$mds1_FSTYPE" == zfs ]]; then
		local i

		# pools t32fs-mdtN and t32fs-ostN, N counted from 1
		for ((i = 1; i <= ${#mdt_devs[@]}; i++)); do
			destroy_zpool $facet t32fs-mdt$i
		done
		for ((i = 1; i <= ${#ost_devs[@]}; i++)); do
			destroy_zpool $facet t32fs-ost$i
		done
	fi
	combined_mgs_mds || start_mgs || rc=$?
	return $rc
}

t32_bits_per_long() {
	#
	# Yes, this is not meant to be perfect.
	#
	case $1 in
		ppc64|x86_64)
			echo -n 64;;
		i*86)
			echo -n 32;;
	esac
}

t32_reload_modules() {
	local node=$1
	local all_removed=false
	local i=0

	[ "$mds1_FSTYPE" == zfs ] && do_rpc_nodes $node "service zed stop"

	while ((i < 20)); do
		echo "Unloading modules on $node: Attempt $i"
		do_rpc_nodes $node $LUSTRE_RMMOD "$mds1_FSTYPE" &&
			all_removed=true
		do_rpc_nodes $node check_mem_leak || return 1
		if $all_removed; then
			do_rpc_nodes $node load_modules
			return 0
		fi
		if [ "$mds1_FSTYPE" == zfs ]; then
			do_rpc_nodes $node "$ZPOOL status -v"
		fi
		sleep 5
		i=$((i + 1))
	done
	echo "Unloading modules on $node: Given up"
	return 1
}

t32_wait_til_devices_gone() {
	local node=$1
	local devices
	local loops
	local i=0

	echo wait for devices to go
	while ((i < 20)); do
		devices=$(do_rpc_nodes $node $LCTL device_list | wc -l)
		loops=$(do_rpc_nodes $node losetup -a | grep -c t32)
		((devices == 0 && loops == 0)) && return 0
		sleep 5
		i=$((i + 1))
	done
	echo "waiting for dev on $node: dev $devices loop $loops given up"
	do_rpc_nodes $node "losetup -a"
	do_rpc_nodes $node "$LCTL device_list"
	return 1
}

t32_verify_quota() {
	local facet=$1
	local fsname=$2
	local mnt=$3
	local qval
	local cmd

	# LU-2435: if the underlying zfs doesn't support userobj_accounting,
	# lustre will estimate the object count usage. This fails quota
	# verification in 32b. The object quota usage should be accurate after
	# zfs-0.7.0 is released.
	[ "$mds1_FSTYPE" == zfs ] && {
		local zfs_version=$(do_facet $facet cat /sys/module/zfs/version)

		[ $(version_code $zfs_version) -lt $(version_code 0.7.0) ] && {
			echo "Skip quota verify for zfs: $zfs_version"
			return 0
		}
	}

	$LFS quota -u $T32_QID -v $mnt

	qval=$($LFS quota -v -u $T32_QID $mnt |
		awk 'BEGIN { num='1' } { if ($1 == "'$mnt'") \
		{ if (NF == 1) { getline } else { num++ } ; print $num;} }' \
		| tr -d "*")
	[ $qval -eq $img_bspace ] || {
		echo "bspace, act:$qval, exp:$img_bspace"
		return 1
	}

	qval=$($LFS quota -v -u $T32_QID $mnt |
		awk 'BEGIN { num='5' } { if ($1 == "'$mnt'") \
		{ if (NF == 1) { getline } else { num++ } ; print $num;} }' \
		| tr -d "*")
	[ $qval -eq $img_ispace ] || {
		echo "ispace, act:$qval, exp:$img_ispace"
		return 1
	}

	qval=$($LFS quota -v -u $T32_QID $mnt |
		awk 'BEGIN { num='3' } { if ($1 == "'$mnt'") \
		{ if (NF == 1) { getline } else { num++ } ; print $num;} }' \
		| tr -d "*")
	[ $qval -eq $img_blimit ] || {
		echo "blimit, act:$qval, exp:$img_blimit"
		return 1
	}

	qval=$($LFS quota -v -u $T32_QID $mnt |
		awk 'BEGIN { num='7' } { if ($1 == "'$mnt'") \
		{ if (NF == 1) { getline } else { num++ } ; print $num;} }' \
		| tr -d "*")
	[ $qval -eq $img_ilimit ] || {
		echo "ilimit, act:$qval, exp:$img_ilimit"
		return 1
	}

	set_persistent_param_and_check $facet \
		"osd-$mds1_FSTYPE.$fsname-MDT0000.quota_slave.enabled" \
		"$fsname.quota.mdt" ug

	set_persistent_param_and_check $facet \
		"osd-$mds1_FSTYPE.$fsname-OST0000.quota_slave.enabled" \
		"$fsname.quota.ost" ug

	chmod 0777 $mnt
	runas -u $T32_QID -g $T32_QID $DD of=$mnt/t32_qf_new \
		count=$((img_blimit / 1024)) oflag=sync && {
		echo "Write succeed, but expect -EDQUOT"
		return 1
	}
	rm -f $mnt/t32_qf_new

	runas -u $T32_QID -g $T32_QID createmany -m $mnt/t32_qf_ \
		$img_ilimit && {
		echo "Create succeed, but expect -EDQUOT"
		return 1
	}
	unlinkmany $mnt/t32_qf_ $img_ilimit

	# OST pool quota #
	if (( $(version_code $img_commit) >= $(version_code 2.13.56) )) &&
		[[ "$pool_quota_upgrade" == "yes" ]]; then
		$mdt2_is_available || pool_dir=$mnt/pool_dir
		local pool_file_new=$pool_dir/pool_file_new

		local qpool=$($LFS getstripe -p $pool_dir)
		[[ -n "$qpool" ]] || {
			echo "no OST pool on $pool_dir"
			return 1
		}

		do_facet mgs "$LCTL pool_list $fsname.$qpool" || {
			echo "$LCTL pool_list $fsname.$qpool failed"
			return 1
		}

		$LFS quota -v -u $T32_QID --pool $qpool $pool_dir || {
			echo "$LFS quota $pool_dir failed"
			return 1
		}

		qval=$(DIR=$pool_dir getquota -u $T32_QID \
		       global curspace $qpool)
		[[ $qval == $img_bspace_pool ]] || {
			echo "bspace_pool, act:$qval, exp:$img_bspace_pool"
			return 1
		}

		qval=$(DIR=$pool_dir getquota -u $T32_QID \
		       global bhardlimit $qpool)
		[[ $qval == $img_blimit_pool ]] || {
			echo "blimit_pool, act:$qval, exp:$img_blimit_pool"
			return 1
		}

		touch $pool_file_new || {
			echo "touch $pool_file_new failed"
			return 1
		}

		chown $T32_QID:$T32_QID $pool_file_new || {
			echo "chown $pool_file_new failed"
			return 1
		}

		runas -u $T32_QID -g $T32_QID $DD of=$pool_file_new \
			count=$((img_blimit_pool / 1024)) oflag=sync && {
			echo "Write $pool_file_new succeed, but expect -EDQUOT"
			return 1
		}
		rm -f $pool_file_new
	fi

	return 0
}

# osd-zfs reports a directory's size from the ZAP's logical extent, which the
# size recorded in the image predates (LU-15842), so drop that column before
# comparing.  t32_check() only restores images matching mds1_FSTYPE, so an
# ldiskfs run compares ldiskfs against ldiskfs and keeps checking it.  Rebuild
# every record so the two sides stay comparable if ls repads the size field.
t32_normalize_list() {
	[[ $mds1_FSTYPE == zfs ]] || { cat; return; }

	awk '{ if ($2 ~ /^d/) $6 = "DIRSIZE"; $1 = $1; print }'
}

get_project_quota() {
	local spec=$4
	local uuid=$3
	local mnt=$5

	sync_all_data > /dev/null 2>&1 || true

	[ "$uuid" != "global" ] || uuid=$mnt

	$LFS quota -v "$1" "$2" $mnt |
		awk 'BEGIN { num='$spec' } { if ($1 == "'$uuid'") \
		{ if (NF == 1) { getline } else { num++ } ; print $num;} }' \
		| tr -d "*"
}

#
# t32_ec_data_stripes() - list the data stripes of a file
# @file: file to look at
#
# Print "OST:stripe" for each data stripe, with the OST index and the
# index of the stripe in its component, leaving out the pairs that another
# stripe of the file also has, such as a parity stripe.
#
t32_ec_data_stripes() {
	local file=$1

	$LFS getstripe -v $file | awk '
		/lcme_flags:/ { parity = ($2 ~ /parity/) }
		/l_ost_idx:/ {
			sub(":", "", $2); sub(",", "", $5)
			n[$5 ":" $2]++
			if (!parity)
				data[$5 ":" $2] = 1
		}
		END { for (s in data) if (n[s] == 1) print s }' | sort -n
}

#
# t32_check_ec_file() - check an EC file on the upgraded filesystem
# @file: file with an EC parity mirror
# @sum: expected sha1sum of its data
#
# Check that the file has a parity mirror that is in sync and matches its
# data, and that it reads back the same data while BRW reads of each of
# its data stripes fail in turn, so that the read has to rebuild the data
# from parity.  All targets of the upgraded filesystem are on the node
# of $r.
#
# Return: 0 if the file passes, 1 after error_noexit()
#
t32_check_ec_file() {
	local file=$1
	local sum=$2
	local flags=$($LFS getstripe -v $file |
		      awk '/lcme_flags:/ { print $2 }')
	local resend
	local read
	local fired
	local ost
	local stripe
	local s
	local rc=0

	[[ $flags =~ parity && ! $flags =~ stale ]] || {
		$LFS getstripe -v $file
		error_noexit "$file: no parity, or stale: $flags"
		return 1
	}
	$LFS mirror verify $file || {
		error_noexit "$file: mirror verify failed"
		return 1
	}

	cancel_lru_locks osc
	read=$(sha1sum < $file)
	[[ ${read%% *} == $sum ]] || {
		error_noexit "$file: read ${read%% *}, expected $sum"
		return 1
	}

	(( OST1_VERSION >= $(version_code 2.17.62.63) )) || {
		echo "$file: need OST >= 2.17.62.63 for stripe read faults"
		return 0
	}

	# only resend once, so that the -EIO reaches the EC read code
	resend=$($LCTL get_param -n osc.$fsname-OST*.resend_count | head -n1)
	$LCTL set_param -n osc.$fsname-OST*.resend_count=1
	for s in $(t32_ec_data_stripes $file); do
		ost=${s%:*}
		stripe=${s#*:}
		#define OBD_FAIL_OST_BRW_READ_STRIPE 0x22a
		$r $LCTL set_param -n fail_loc=0x22a \
			fail_val=$((ost << 16 | stripe))
		cancel_lru_locks osc
		read=$(sha1sum < $file)
		fired=$($r $LCTL get_param -n fail_loc)
		$r $LCTL set_param -n fail_loc=0 fail_val=0
		[[ ${read%% *} == $sum ]] || {
			error_noexit "$file: no OST$ost stripe $stripe:" \
				     "read ${read%% *}, expected $sum"
			rc=1
			break
		}
		# CFS_FAILED is set once the fault has failed a read
		(( fired & 0x40000000 )) || {
			error_noexit "$file: OST$ost stripe $stripe not read"
			rc=1
			break
		}
	done
	$LCTL set_param -n osc.$fsname-OST*.resend_count=$resend

	return $rc
}

#
# t32_lfsck_layout() - run LFSCK layout on the upgraded filesystem
# @mnt: client mount point of the upgraded filesystem
#
# Run it with orphan handling on all MDTs and wait for it to finish.
#
# Return: 0 and print the number of files in lost+found if it completed
# on all MDTs, 1 otherwise
#
t32_lfsck_layout() {
	local mnt=$1
	local query
	local completed

	$r $LCTL lfsck_start -M $fsname-MDT0000 -t layout -A -r -o >&2 ||
		return 1
	query=$($r $LCTL lfsck_query -M $fsname-MDT0000 -t layout -w)
	grep -v ': 0$' <<< "$query" >&2
	completed=$(awk '/^layout_mdts_completed:/ { print $2 }' <<< "$query")
	(( completed == mdt_count )) || return 1
	find $mnt/.lustre/lost+found -mindepth 2 | wc -l
}

#
# t32_enable_flr_ec() - let the client negotiate FLR-EC with the image MDTs
#
# Turn on FLR-EC on the MDS and in the client module, as the test framework
# does when it loads the modules.  The client module parameter is
# enable_flr_ec, or llite_enable_flr_ec in older versions.
t32_enable_flr_ec() {
	local param

	set_mdt_flr_ec $SINGLEMDS
	for param in enable_flr_ec llite_enable_flr_ec; do
		param=/sys/module/lustre/parameters/$param
		[[ ! -w $param ]] || echo 1 > $param
	done
}

# t32_verify_ec() - check FLR-EC on the upgraded filesystem (LU-19490)
# @mnt: client mount point of the upgraded filesystem
# @dir: directory in it that holds the files from the image
#
# Check the EC files in the image, which images made by 2.18 or later
# have in $dir/ec_dir-vN, one directory for each EC layout.  With
# ec_upgrade=yes, also add parity to files the old version wrote and create
# new EC files, check those, write to one and resync it, run LFSCK and
# check all of them again.  LFSCK must not put any of their objects in
# lost+found.
#
# Return: 0 on success, 1 after error_noexit()
#
t32_verify_ec() {
	local mnt=$1
	local dir=$2
	# remove with the LFS_EC_OK check in lfs
	local -x LFS_EC_OK=yes
	local ec_new=$mnt/t32_ec_new
	local files=()
	local sums=()
	local ec_dir
	local nimg
	local lost
	local before
	local file
	local sum
	local i

	$LCTL set_param llite.$fsname-*.enable_erasure_coding=1 || {
		error_noexit "enable erasure coding failed"
		return 1
	}

	# EC files that the old version wrote, before any written here
	for ec_dir in $dir/ec_dir-v*; do
		[[ -d $ec_dir ]] || continue
		echo "== check EC files from the image in ${ec_dir##*/} =="
		for file in $ec_dir/*; do
			sum=$($r cat $tmp/sha1sums |
			      awk -v f=./${ec_dir##*/}/${file##*/} \
				  '$2 == f { print $1 }')
			[[ -n $sum ]] || {
				error_noexit "$file: no sha1sum in the image"
				return 1
			}
			t32_check_ec_file $file $sum || return 1
			files+=($file)
			sums+=($sum)
		done

		# new files take the default EC layout of the directory
		file=$ec_dir/t32_ec_new
		dd if=/dev/urandom of=$file bs=1M count=6 conv=fsync || {
			error_noexit "write $file failed"
			return 1
		}
		$LFS mirror resync $file || {
			error_noexit "resync $file failed"
			return 1
		}
		sum=$(sha1sum < $file)
		t32_check_ec_file $file ${sum%% *} || return 1
		rm -f $file
	done
	nimg=${#files[@]}

	if [[ $ec_upgrade != no ]]; then
		echo "== LFSCK layout before adding EC =="
		before=$(t32_lfsck_layout $mnt) || {
			error_noexit "LFSCK layout before EC failed"
			return 1
		}

		echo "== add EC parity to files from the image =="
		# files with one stripe have room for 1+1 parity on the
		# other OST
		for file in $dir/rc.local $dir/init.d/*; do
			[[ -f $file && -s $file &&
			   $($LFS getstripe -c $file) == 1 ]] || continue
			sum=$(sha1sum < $file)
			$LFS mirror extend --ec 1+1 $file || {
				$LFS getstripe -v $file
				error_noexit "$file: mirror extend --ec failed"
				return 1
			}
			files+=($file)
			sums+=(${sum%% *})
		done
		(( ${#files[@]} > 0 )) || {
			error_noexit "no files in $dir to add EC to"
			return 1
		}

		echo "== create EC files on the old targets =="
		mkdir $ec_new || {
			error_noexit "mkdir $ec_new failed"
			return 1
		}
		file=$ec_new/file
		$LFS setstripe $T32_EC_V1 $file || {
			error_noexit "setstripe $T32_EC_V1 $file failed"
			return 1
		}
		dd if=/dev/urandom of=$file bs=1M count=6 conv=fsync || {
			error_noexit "write $file failed"
			return 1
		}
		$LFS mirror resync $file || {
			error_noexit "resync $file failed"
			return 1
		}
		sum=$(sha1sum < $file)
		t32_check_ec_file $file ${sum%% *} || return 1

		# a write makes the parity stale until it is resynced
		dd if=/dev/urandom of=$file bs=1M seek=1 count=1 \
			conv=notrunc,fsync || {
			error_noexit "overwrite $file failed"
			return 1
		}
		$LFS getstripe -v $file | grep -q stale || {
			$LFS getstripe -v $file
			error_noexit "$file: parity not stale after a write"
			return 1
		}
		$LFS mirror resync $file || {
			error_noexit "resync $file after a write failed"
			return 1
		}
		sum=$(sha1sum < $file)
		files+=($file)
		sums+=(${sum%% *})
	fi

	# the files of the image were checked above
	for ((i = nimg; i < ${#files[@]}; i++)); do
		t32_check_ec_file ${files[i]} ${sums[i]} || return 1
	done

	[[ $ec_upgrade != no ]] || return 0

	# layout LFSCK skips EC layouts and counts their objects as repaired
	# orphans, so only check that it left them alone
	echo "== LFSCK layout with EC files =="
	lost=$(t32_lfsck_layout $mnt) || {
		error_noexit "LFSCK layout with EC failed"
		return 1
	}
	(( lost == before )) || {
		find $mnt/.lustre/lost+found -mindepth 2 -ls
		error_noexit "LFSCK put $((lost - before)) files in lost+found"
		return 1
	}

	for ((i = 0; i < ${#files[@]}; i++)); do
		t32_check_ec_file ${files[i]} ${sums[i]} || return 1
	done

	rm -rf $ec_new
}

t32_test() {
	local tarball=$1
	local writeconf=$2
	local dne_upgrade=${dne_upgrade:-"no"}
	local dom_upgrade=${dom_upgrade:-"no"}
	local project_upgrade=${project_upgrade:-"no"}
	local ff_convert=${ff_convert:-"no"}
	local pfl_upgrade=${pfl_upgrade:-"no"}
	local project_quota_upgrade=${project_quota_upgrade:-"no"}
	local dom_new_upgrade=${dom_new_upgrade:-"no"}
	local flr_upgrade=${flr_upgrade:-"no"}
	local pool_quota_upgrade=${pool_quota_upgrade:-"no"}
	local fscrypt_data_upgrade=${fscrypt_data_upgrade:-"no"}
	local fscrypt_name_upgrade=${fscrypt_name_upgrade:-"no"}
	local ec_upgrade=${ec_upgrade:-"no"}
	local shall_cleanup_lustre=false
	# mount points of the targets to unmount at cleanup, in mount order
	local tgt_mounts=" "
	local mdt2_is_available=false
	local node=$(facet_active_host $SINGLEMDS)
	local r="do_node $node"
	local tmp=$TMP/t32
	local img_commit
	local img_kernel
	local img_arch
	local img_bspace
	local img_bspace_pool
	local img_ispace
	local img_blimit
	local img_blimit_pool
	local img_ilimit
	local fsname=t32fs
	local nid
	local mopts
	local uuid
	local nrpcs_orig
	local nrpcs
	local list
	# devices of the image targets, by index: files mdt, mdt2, mdt3, ...
	# and ost, ost2, ... on ldiskfs, datasets of t32fs-mdt1, ... on ZFS
	local mdt_devs=($tmp/mdt)
	local ost_devs=($tmp/ost)
	# MDTs, with the one that dne_upgrade adds to an image of one MDT
	local mdt_count
	local mnts
	local dev
	local tgt
	local i
	local stripe_index
	local stripe_count
	local dir
	local pfl_file=$tmp/mnt/lustre/remote_dir/pfl_dir/pfl_file
	local flr_file=$tmp/mnt/lustre/remote_dir/flr_dir/flr_file
	local dom_file=$tmp/mnt/lustre/remote_dir/dom_dir/dom_file
	local quota_dir=$tmp/mnt/lustre/remote_dir/project_quota_dir
	local pool_dir=$tmp/mnt/lustre/remote_dir/pool_dir
	local fscrypt_data_dir=$tmp/mnt/lustre/remote_dir/fscrypt_data_dir
	local fscrypt_data_pass=$tmp/mnt/lustre/remote_dir/fscrypt_data_pass
	local fscrypt_name_dir=$tmp/mnt/lustre/remote_dir/fscrypt_name_dir
	local fscrypt_name_pass=$tmp/mnt/lustre/remote_dir/fscrypt_name_pass

	combined_mgs_mds || stop_mgs || error "Unable to stop MGS"
	trap 'trap - RETURN; t32_test_cleanup' RETURN

	load_modules
	nid=$($r $LCTL list_nids | head -1)

	mkdir -p $tmp/mnt/lustre || error "mkdir $tmp/mnt/lustre failed"
	$r mkdir -p $tmp || error "mkdir $tmp on $node failed"
	$r tar xjvf $tarball -S -C $tmp || {
		error_noexit "Unpacking the disk image tarball"
		return 1
	}
	img_commit=$($r cat $tmp/commit)
	img_kernel=$($r cat $tmp/kernel)
	img_arch=$($r cat $tmp/arch)
	img_bspace=$($r cat $tmp/bspace)
	img_ispace=$($r cat $tmp/ispace)

	if (( $(version_code $img_commit) >= $(version_code 2.13.56) )); then
		img_bspace_pool=$($r cat $tmp/bspace_pool)
		img_blimit_pool=$($r cat $tmp/blimit_pool)
	else
		pool_quota_upgrade="no"
	fi

	# older images did not have "blimit" and "ilimit" files
	# use old values for T32_BLIMIT and T32_ILIMIT
	$r test -f $tmp/blimit && img_blimit=$($r cat $tmp/blimit) ||
		img_blimit=20480
	$r test -f $tmp/ilimit && img_ilimit=$($r cat $tmp/ilimit) ||
		img_ilimit=2

	echo "Upgrading from $(basename $tarball), created with:"
	echo "  Commit: $img_commit"
	echo "  Kernel: $img_kernel"
	echo "    Arch: $img_arch"
	echo "OST version: $(lustre_build_version ost1)"

	# The conversion can be made only when both of the following
	# conditions are satisfied:
	# - ost device img version < 2.3.64
	# - ost server version >= 2.5
	[ $(version_code $img_commit) -ge $(version_code 2.3.64) -o \
		"$OST1_VERSION" -lt $(version_code 2.5.0) ] &&
			ff_convert="no"

	for ((i = 2; ; i++)); do
		$r test -f $tmp/mdt$i || break
		mdt_devs+=($tmp/mdt$i)
	done
	for ((i = 2; ; i++)); do
		$r test -f $tmp/ost$i || break
		ost_devs+=($tmp/ost$i)
	done
	mdt_count=${#mdt_devs[@]}
	(( mdt_count == 1 )) || mdt2_is_available=true
	echo "Image has $mdt_count MDTs and ${#ost_devs[@]} OSTs"
	if [[ $ec_upgrade != no ]] && (( ${#ost_devs[@]} < 2 )); then
		echo "skip $(basename $tarball): EC needs two OSTs"
		return 0
	fi
	[[ $ec_upgrade == no ]] || T32_EC_TESTED=true

	# mdt1 also for the MDT that dne_upgrade adds
	mnts=$tmp/mnt/mdt1
	for ((i = 0; i < mdt_count; i++)); do
		mnts+=" $tmp/mnt/mdt$i"
	done
	for ((i = 0; i < ${#ost_devs[@]}; i++)); do
		mnts+=" $tmp/mnt/ost$i"
	done
	$r mkdir -p $mnts

	if [[ "$mds1_FSTYPE" == zfs ]]; then
		echo "== fstype is zfs =="
		for ((i = 0; i < mdt_count; i++)); do
			mdt_devs[i]=t32fs-mdt$((i + 1))/mdt$((i + 1))
		done
		for ((i = 0; i < ${#ost_devs[@]}; i++)); do
			ost_devs[i]=t32fs-ost$((i + 1))/ost$((i + 1))
		done

		# import pool first
		for dev in ${mdt_devs[@]} ${ost_devs[@]}; do
			$r "modprobe zfs;
				$ZPOOL list -H ${dev%/*} >/dev/null 2>&1 ||
				$ZPOOL import -f -d $tmp ${dev%/*}"
		done

		# upgrade zpool to latest supported features, including
		# dnode quota accounting in 0.7.0
		$r "$ZPOOL upgrade -a"

		wait_update_facet $SINGLEMDS "$ZPOOL list |
			awk '/^t32fs-mdt1/ { print \\\$1 }'" "t32fs-mdt1" || {
				error_noexit "import zfs pool failed"
				return 1
			}
	elif [ "$project_upgrade" != "no" ]; then
		echo "== project upgrade =="
		for dev in ${mdt_devs[@]} ${ost_devs[@]}; do
			$r tune2fs -O project $dev || {
				error_noexit "enable project on $dev failed"
				return 1
			}
		done
	fi

	$r $LCTL set_param debug="$PTLDEBUG"

	for dev in ${mdt_devs[@]}; do
		$r $TUNEFS --dryrun $dev || {
			$r losetup -a
			error_noexit "tunefs.lustre before mounting $dev"
			return 1
		}
	done

	if [ "$writeconf" ]; then
		echo "== writeconf mdt tunefs and quota =="
		mopts=writeconf
		if [ "$mds1_FSTYPE" == ldiskfs ]; then
			mopts="loop,$mopts"
			for dev in ${mdt_devs[@]}; do
				$r $TUNEFS --quota $dev || {
					$r losetup -a
					error_noexit "Enable $dev quota feature"
					return 1
				}
				[[ $project_quota_upgrade != no ]] || continue

				echo "== enable $dev project quota =="
				$r $TUNE2FS -O project $dev || {
					$r losetup -a
					error_noexit "tune2fs $dev failed"
					return 1
				}
			done
		fi
	else
		echo "== replace nids =="
		if [ -n "$($LCTL list_nids | grep -v '\(tcp\|lo\)[[:digit:]]*$')" ]; then
			[[ "$MGS_VERSION" -ge $(version_code 2.3.59) ]] ||
			skip "LU-2200: Cannot run over IB w/o lctl replace_nids "
				"(Need MGS version at least 2.3.59)"
		fi

		local osthost=$(facet_active_host ost1)
		local ostnid=$(do_node $osthost $LCTL list_nids | head -1)

		mopts=nosvc
		if [ "$mds1_FSTYPE" == ldiskfs ]; then
			mopts="loop,$mopts"
		fi
		$r $MOUNT_TGT -o $mopts ${mdt_devs[0]} $tmp/mnt/mdt0
		for ((i = 0; i < ${#ost_devs[@]}; i++)); do
			tgt=$fsname-OST$(printf %04x $i)
			$r $LCTL replace_nids $tgt $ostnid || {
				$r $LCTL dl
				error_noexit "replace_nids $tgt $ostnid failed"
				return 1
			}
		done
		for ((i = 0; i < mdt_count; i++)); do
			tgt=$fsname-MDT$(printf %04x $i)
			$r $LCTL replace_nids $tgt $nid || {
				$r $LCTL dl
				error_noexit "replace_nids $tgt $nid failed"
				return 1
			}
		done
		$r $UMOUNT $tmp/mnt/mdt0

		mopts=exclude=$fsname-OST0000
		if [ "$mds1_FSTYPE" == ldiskfs ]; then
			mopts="loop,$mopts"
		fi
	fi

	t32_wait_til_devices_gone $node

	if [ "$writeconf" ]; then
		# writeconf forces targets to re-register with the MGS. Ensure
		# registration is allowed.
		$r $LCTL set_param allow_register=unlimited &>/dev/null || true
	fi

	$r $MOUNT_TGT -o $mopts ${mdt_devs[0]} $tmp/mnt/mdt0 || {
		$r losetup -a
		error_noexit "Mounting the MDT"
		return 1
	}
	tgt_mounts+="$tmp/mnt/mdt0 "

	if $mdt2_is_available; then
		echo "== mount the other $((mdt_count - 1)) MDTs =="
		mopts=mgsnode=$nid,$mopts
		for ((i = 1; i < mdt_count; i++)); do
			dev=${mdt_devs[i]}
			$r $MOUNT_TGT -o $mopts $dev $tmp/mnt/mdt$i || {
				$r losetup -a
				error_noexit "Mounting $dev"
				return 1
			}
			tgt_mounts+="$tmp/mnt/mdt$i "
		done

		$r $LCTL set_param -n mdt.${fsname}*.enable_remote_dir=1 || {
			error_noexit "enable remote dir create failed"
			return 1
		}

	elif [ "$dne_upgrade" != "no" ]; then
		local fs2mdsdev=$(mdsdevname 1_2)
		local fs2mdsvdev=$(mdsvdevname 1_2)

		echo "== mkfs new MDT on ${fs2mdsdev} =="
		if [ "$mds1_FSTYPE" == ldiskfs ]; then
			mkfsoptions="--mkfsoptions=\\\"-J size=8\\\""
		fi

		add $SINGLEMDS $(mds2failover_HOST="" \
			mkfs_opts mds2 $fs2mdsdev $fsname) --reformat \
			$mkfsoptions $fs2mdsdev $fs2mdsvdev > /dev/null || {
			error_noexit "Mkfs new MDT failed"
			return 1
		}

		[[ "$mds1_FSTYPE" != zfs ]] || import_zpool mds1

		$r $TUNEFS --dryrun $fs2mdsdev || {
			error_noexit "tunefs.lustre before mounting the MDT"
			return 1
		}

		echo "== mount new MDT....$fs2mdsdev =="
		# this is a brand-new target that must register with the MGS
		$r $LCTL set_param allow_register=unlimited &>/dev/null || true
		$r $MOUNT_TGT -o $mopts $fs2mdsdev $tmp/mnt/mdt1 || {
			error_noexit "mount mdt1 failed"
			return 1
		}
		tgt_mounts+="$tmp/mnt/mdt1 "
		mdt_count=2

		$r $LCTL set_param -n mdt.${fsname}*.enable_remote_dir=1 ||
			error_noexit "enable remote dir create failed"
	fi

	uuid=$($r $LCTL get_param -n mdt.$fsname-MDT0000.uuid) || {
		error_noexit "Getting MDT UUID"
		return 1
	}
	if [ "$uuid" != $fsname-MDT0000_UUID ]; then
		error_noexit "Unexpected MDT UUID: \"$uuid\""
		return 1
	fi

	for dev in ${ost_devs[@]}; do
		$r $TUNEFS --dryrun $dev || {
			error_noexit "tunefs.lustre before mounting $dev"
			return 1
		}
	done

	if [ "$writeconf" ]; then
		echo "== writeconf and ost quota tunefs =="
		mopts=mgsnode=$nid,$writeconf
		if [ "$ost1_FSTYPE" == ldiskfs ]; then
			mopts="loop,$mopts"
			for dev in ${ost_devs[@]}; do
				$r $TUNEFS --quota $dev || {
					$r losetup -a
					error_noexit "Enable $dev quota feature"
					return 1
				}
				[[ $project_quota_upgrade != no ]] || continue

				echo "== enable $dev project quota =="
				$r $TUNE2FS -O project $dev || {
					$r losetup -a
					error_noexit "tune2fs $dev failed"
					return 1
				}
			done
		fi
	else
		mopts=mgsnode=$nid
		if [ "$mds1_FSTYPE" == ldiskfs ]; then
			mopts="loop,$mopts"
		fi
	fi

	for ((i = 0; i < ${#ost_devs[@]}; i++)); do
		dev=${ost_devs[i]}
		$r $MOUNT_TGT -onomgs -o$mopts $dev $tmp/mnt/ost$i || {
			error_noexit "Mounting $dev"
			return 1
		}
		tgt_mounts+="$tmp/mnt/ost$i "

		tgt=$fsname-OST$(printf %04x $i)
		uuid=$($r $LCTL get_param -n obdfilter.$tgt.uuid) || {
			error_noexit "Getting $tgt UUID"
			return 1
		}
		if [[ $uuid != ${tgt}_UUID ]]; then
			error_noexit "Unexpected $tgt UUID: \"$uuid\""
			return 1
		fi
	done

	if [[ $PERM_CMD =~ "set_param" ]]; then
		echo "== perm cmd = '$PERM_CMD' =="
		$r $PERM_CMD osc.$fsname-OST0000*.import=connection=$nid || {
			error_noexit "Setting OST \"failover.node\""
			return 1
		}
		$r $PERM_CMD mdc.$fsname-MDT0000*.import=connection=$nid || {
			error_noexit "Setting MDT \"failover.node\""
			return 1
		}
		$r $PERM_CMD osc.$fsname-OST0000-*.max_dirty_mb=15 || {
			error_noexit "Setting \"max_dirty_mb\""
			return 1
		}
		$r $PERM_CMD mdc.$fsname-MDT0000-*.max_rpcs_in_flight=9 || {
			error_noexit "Setting \"max_rpcs_in_flight\""
			return 1
		}
		$r $PERM_CMD lov.$fsname-MDT0000-*.stripesize=4M || {
			error_noexit "Setting \"lov.stripesize\""
			return 1
		}
		$r $PERM_CMD mdd.$fsname-MDT0000-*.atime_diff=70 || {
			error_noexit "Setting \"mdd.atime_diff\""
			return 1
		}
	else
		echo "== perm cmd = '$PERM_CMD' =="
		$r $PERM_CMD $fsname-OST0000.failover.node=$nid || {
			error_noexit "Setting OST \"failover.node\""
			return 1
		}

		$r $PERM_CMD $fsname-MDT0000.failover.node=$nid || {
			error_noexit "Setting MDT \"failover.node\""
			return 1
		}

		$r $PERM_CMD $fsname-OST0000.osc.max_dirty_mb=15 || {
			error_noexit "Setting \"max_dirty_mb\""
			return 1
		}
		$r $PERM_CMD $fsname-MDT0000.mdc.max_rpcs_in_flight=9 || {
			error_noexit "Setting \"max_rpcs_in_flight\""
			return 1
		}
		$r $PERM_CMD $fsname-MDT0000.lov.stripesize=4M || {
			error_noexit "Setting \"lov.stripesize\""
			return 1
		}
		$r $PERM_CMD $fsname-MDT0000.mdd.atime_diff=70 || {
			error_noexit "Setting \"mdd.atime_diff\""
			return 1
		}
	fi

	$r $LCTL pool_new $fsname.interop || {
		error_noexit "Setting \"interop\""
		return 1
	}

	# the MDTs were not mounted by mount_facet(), and the client modules
	# may not have been loaded by the test framework (LU-19490)
	t32_enable_flr_ec

	if [ "$ff_convert" != "no" -a "$ost1_FSTYPE" == ldiskfs ]; then
		echo "== ff convert ($ff_convert) =="
		$r $LCTL lfsck_start -M $fsname-OST0000 || {
			error_noexit "Start OI scrub on OST0"
			return 1
		}

		# The oi_scrub should be on ost1, but for test_32(),
		# all on the SINGLEMDS.
		wait_update_facet $SINGLEMDS "$LCTL get_param -n \
			osd-ldiskfs.$fsname-OST0000.oi_scrub |
			awk '/^status/ { print \\\$2 }'" "completed" 30 || {
			error_noexit "Failed to get the expected 'completed'"
			return 1
		}

		local UPDATED=$($r $LCTL get_param -n \
				osd-ldiskfs.$fsname-OST0000.oi_scrub |
				awk '/^updated/ { print $2 }')
		[ $UPDATED -ge 1 ] || {
			error_noexit "Only $UPDATED objects have been converted"
			return 1
		}
	fi

	for ((i = 1; i < mdt_count; i++)); do
		tgt=$fsname-MDT$(printf %04x $i)
		echo "== dne upgrade ($dne_upgrade) or $tgt available =="
		if [[ $PERM_CMD =~ "set_param" ]]; then
			$r $PERM_CMD mdc.$tgt*.import=connection=$nid || {
				error_noexit "Setting $tgt \"failover.node\""
				return 1
			}

			$r $PERM_CMD mdc.$tgt-*.max_rpcs_in_flight=9 || {
				error_noexit "Setting $tgt max_rpcs_in_flight"
				return 1
			}
			$r $PERM_CMD lov.$tgt-*.stripesize=4M || {
				error_noexit "Setting $tgt \"lov.stripesize\""
				return 1
			}
		else
			$r $PERM_CMD $tgt.failover.node=$nid || {
				error_noexit "Setting $tgt \"failover.node\""
				return 1
			}
			$r $PERM_CMD $tgt.mdc.max_rpcs_in_flight=9 || {
				error_noexit "Setting $tgt max_rpcs_in_flight"
				return 1
			}
			$r $PERM_CMD $tgt.lov.stripesize=4M || {
				error_noexit "Setting $tgt \"lov.stripesize\""
				return 1
			}
		fi
	done

	if [ "$writeconf" ]; then
		echo "== writeconf and client mount =="
		$MOUNT_CMD $nid:/$fsname -o user_xattr $tmp/mnt/lustre || {
			error_noexit "Mounting the client"
			return 1
		}

		shall_cleanup_lustre=true
		$r $LCTL set_param debug="$PTLDEBUG"

		# OST pool quota #
		$mdt2_is_available || pool_dir=$tmp/mnt/lustre/pool_dir
		local pool_list=$pool_dir/pool_list
		if (( $(version_code $img_commit) >=
		      $(version_code 2.13.56) )) &&
		   [[ "$pool_quota_upgrade" == "yes" ]] &&
		   [[ -s $pool_list ]]; then
			local pool_name=$(head -1 $pool_list | awk '{print $2}')

			# all $fsname targets are on the mds1 facet
			FSNAME=$fsname pool_add ${pool_name##$fsname.} 1 || {
				error_noexit "create $pool_name failed"
				return 1
			}

			FSNAME=$fsname pool_add_targets ${pool_name##$fsname.} \
				0 $((${#ost_devs[@]} - 1)) 1 1 || {
				error_noexit "add $pool_name failed"
				return 1
			}

			$r $LCTL pool_list $pool_name || {
				error_noexit "list $pool_name failed"
				return 1
			}
		fi

		t32_verify_quota $SINGLEMDS $fsname $tmp/mnt/lustre || {
			error_noexit "verify quota failed"
			return 1
		}

		# fscrypt file data #
		if ! $mdt2_is_available; then
			fscrypt_data_dir=$tmp/mnt/lustre/fscrypt_data_dir
			fscrypt_data_pass=$tmp/mnt/lustre/fscrypt_data_pass
		fi
		if (( MDS1_VERSION >=
		      $(version_code v2_13_54-184-ga71586d4ee8d) )) &&
			which fscrypt && [[ -s $fscrypt_data_pass ]]; then

			yes | fscrypt setup --force --verbose ||
				error "fscrypt global setup failed"
			sed -i 's/\(.*\)policy_version\(.*\):\(.*\)\"[0-9]*\"\(.*\)/\1policy_version\2:\3"2"\4/' \
				/etc/fscrypt.conf

			local unlock_status=$(fscrypt status $fscrypt_data_dir |
					      awk '/Unlocked:/{print $2}')

			if [[ $unlock_status == No ]]; then
				local lockedfiles=( $(find $fscrypt_data_dir/ \
						      -maxdepth 1 -type f) )

				for ((i = 0; i < ${#lockedfiles[@]}; i++)); do
					! md5sum ${lockedfiles[i]} ||
						error "read ${lockedfiles[i]} should fail without key"
				done

				! touch $fscrypt_data_dir/nokey ||
					error "touch $fscrypt_data_dir/nokey should fail without key"

				cat $fscrypt_data_pass |
				fscrypt unlock --verbose $fscrypt_data_dir ||
					error "unlock $fscrypt_data_dir failed"

				for ((i = 0; i < ${#lockedfiles[@]}; i++)); do
					md5sum ${lockedfiles[i]} ||
						error "read ${lockedfiles[i]} failed"
				done
			fi
		fi

		# fscrypt file name #
		if ! $mdt2_is_available; then
			fscrypt_name_dir=$tmp/mnt/lustre/fscrypt_name_dir
			fscrypt_name_pass=$tmp/mnt/lustre/fscrypt_name_pass
		fi
		if (( MDS1_VERSION >=
		      $(version_code v2_14_56-97-g4231fab66eab) )) &&
			which fscrypt && [[ -s $fscrypt_name_pass ]]; then

			local unlock_status=$(fscrypt status $fscrypt_name_dir |
					      awk '/Unlocked:/{print $2}')

			if [[ $unlock_status == No ]]; then
				ls -l $fscrypt_name_dir ||
					error "ls $fscrypt_name_dir failed"
				! ls $fscrypt_name_dir/fscrypt_name_file ||
					error "ls $fscrypt_name_dir/fscrypt_name_file should fail"
				! ls $fscrypt_name_dir/fscrypt_name_dom ||
					error "ls $fscrypt_name_dir/fscrypt_name_dom should fail"

				cat $fscrypt_name_pass |
				fscrypt unlock --verbose $fscrypt_name_dir ||
					error "unlock $fscrypt_name_dir failed"

				ls $fscrypt_name_dir/fscrypt_name_file ||
					error "ls $fscrypt_name_dir/fscrypt_name_file failed"
				ls $fscrypt_name_dir/fscrypt_name_dom ||
					error "ls $fscrypt_name_dir/fscrypt_name_dom failed"
			fi
		fi

		if $r test -f $tmp/list; then
			echo "== list verification =="
			#
			# There is not a Test Framework API to copy files to or
			# from a remote node.
			#
			# LU-2393 - do both sorts on same node to ensure locale
			# is identical
			local list_file=$tmp/list

			if $mdt2_is_available; then
				if [[ -d $tmp/mnt/lustre/striped_dir_old ]] &&
				   $r test -f $tmp/list2; then
					list_file=$tmp/list2
					pushd $tmp/mnt/lustre/striped_dir_old
				else
					pushd $tmp/mnt/lustre/remote_dir
				fi
			else
				pushd $tmp/mnt/lustre
			fi
			$r cat $list_file | t32_normalize_list |
				sort -k 6 >$tmp/list.orig
			BLOCKSIZE=1024 ls -Rni --time-style=+%s |
				t32_normalize_list | sort -k 6 |
				sed 's/\. / /' >$tmp/list || {
				error_noexit "ls"
				return 1
			}
			popd
			#
			# 32-bit and 64-bit clients use different algorithms to
			# convert FIDs into inode numbers.  Hence, remove the
			# inode numbers from the lists, if the original list was
			# created on an architecture with different number of
			# bits per "long".
			#
			if [ $(t32_bits_per_long $(uname -m)) != \
				$(t32_bits_per_long $img_arch) ]; then
				echo "Different number of bits per \"long\"" \
				     "from the disk image"
				for list in list.orig list; do
					sed -i -e 's/^[0-9]\+[ \t]\+//' \
						  $tmp/$list
				done
			fi
			if ! diff -ub $tmp/list.orig $tmp/list; then
				error_noexit "list verification failed"
				return 1
			fi
		else
			echo "== list verification skipped =="
		fi

		#non-dom upgrade to dom
		if [ "$dom_upgrade" != "no" ]; then
			echo "== dom upgrade =="
			$LFS setstripe -E 1M -L mdt -E EOF $tmp/mnt/lustre/dom || {
				error_noexit "Verify DoM creation"
				return 1
			}
			[ $($LFS getstripe -L $tmp/mnt/lustre/dom) == "mdt" ] || {
				error_noexit "Verify a DoM file"
				return 1
			}
			dd if=/dev/urandom of=$tmp/mnt/lustre/dom bs=4096 \
				count=1 conv=fsync || {
				error_noexit "Cannot write to DoM file"
				return 1
			}
			[ $(stat -c%s $tmp/mnt/lustre/dom) == 4096 ] || {
				error_noexit "DoM: bad size after write"
				return 1
			}
			rm $tmp/mnt/lustre/dom

			set_persistent_param_and_check mds \
			   "lod.*MDT0000*.dom_stripesize" \
			   "$fsname-MDT0000.lod.dom_stripesize" 0 || {
				error_noexit "Changing \"dom_stripesize\""
				return 1
			}
		fi

		#dom upgrade
		#$LFS setstripe -E 1M -L mdt -E -1 -S 4M $dom_file
		if [ "$dom_new_upgrade" != "no" ]; then
			if ! $mdt2_is_available; then
				dom_file=$tmp/mnt/lustre/dom_dir/dom_file
			fi
			echo "== check DoM file can be accessed =="
			[ $($LFS getstripe -I1 -L $dom_file) == "mdt" ] || {
				error_noexit "Verify a DoM file"
				return 1
			}
			[ $(stat -c%s $dom_file) == $((2 * 1024 * 1024)) ] || {
				error_noexit "DoM: bad size after write"
				return 1
			}
		fi

		if [ "$flr_upgrade" != "no" ]; then
			if ! $mdt2_is_available; then
				flr_file=$tmp/mnt/lustre/flr_dir/flr_file
			fi
			local mirror_count=$($LFS getstripe -N $flr_file)
			echo "== check FLR file =="
			[ $mirror_count == 2 ] || {
				error_noexit "FLR mirror count wrong"
				return 1
			}
		fi

		if [ "$dne_upgrade" != "no" ]; then
			echo "== dne upgrade striped_dir  =="
			$LFS mkdir -i 1 -c2 $tmp/mnt/lustre/striped_dir || {
				error_noexit "set striped dir failed"
				return 1
			}
			$LFS setdirstripe -D -c2 $tmp/mnt/lustre/striped_dir

			pushd $tmp/mnt/lustre
			tar -c --exclude=./striped_dir \
				--exclude=./striped_dir_old \
				--exclude=./remote_dir -f - .|
				tar -xvf - -C striped_dir 1>/dev/null || {
				error_noexit "cp to striped dir failed"
				return 1
			}
			popd
		fi

		if [ "$pfl_upgrade" != "no" ]; then
			local comp_size
			local comp_cnt
			local stripe_size
			local stripe_cnt
			local comp_id

			echo "== check PFL file =="
			if ! $mdt2_is_available; then
				pfl_file=$tmp/mnt/lustre/pfl_dir/pfl_file
			fi
			comp_cnt=$($LFS getstripe --component-count $pfl_file)
			[ $comp_cnt == 2 ] || {
				error_noexit "wrong comp_cnt $comp_cnt"
				return 1
			}

			comp_size=$($LFS getstripe -I1 -E $pfl_file)
			[ $comp_size == 2097152 ] || {
				error_noexit "wrong component size $comp_size"
				return 1
			}

			comp_id=$($LFS getstripe -I1 -i $pfl_file)
			[ $comp_id == 0 ] || {
				error_noexit "wrong comp id $comp_id"
				return 1
			}

			comp_id=$($LFS getstripe -I2 -i $pfl_file)
			[ $comp_id -eq 1 ] || {
				error_noexit "wrong comp id $comp_id"
				return 1
			}

			stripe_size=$($LFS getstripe -I1 -S $pfl_file)
			[ $stripe_size -eq 1048576 ] || {
				error_noexit "wrong stripe size $stripe_size"
				return 1
			}

			stripe_size=$($LFS getstripe -I2 -S $pfl_file)
			[ $comp_size -eq 2097152 ] || {
				error_noexit "wrong component size $comp_size"
				return 1
			}
		fi

		local large_xattr_dir=$tmp/mnt/lustre/large_xattr_test_dir

		if [[ -d $large_xattr_dir ]]; then
			echo "== check Large EA =="
			local xattr_file=$large_xattr_dir/large_xattr_file

			xattr_val=$(getfattr --only-values\
				-n user.fooattr $xattr_file) || {
				error_noexit "Large EA cannot be read"
				return 1
			}

			[[ $xattr_val == $(printf "%c" {1..4096}) ]] || {
				error_noexit "Wrong large EA value"
				return 1;
			}
		fi

		if [ "$project_quota_upgrade" != "no" ]; then
			if ! $mdt2_is_available; then
				quota_dir=$tmp/mnt/lustre/project_quota_dir
			fi
			local hardlimit

			echo "== check Project Quota =="
			hardlimit=$(get_project_quota -p $T32_PRJID global 3 \
							${tmp}/mnt/lustre)
			[ $hardlimit == $T32_PROLIMIT ] || {
				error_noexit "wrong hardlimit $hardlimit"
				return 1
			}
		fi

		# OST pool #
		$mdt2_is_available || pool_dir=$tmp/mnt/lustre/pool_dir
		local pool_list=$pool_dir/pool_list
		local pool_file=$pool_dir/pool_file
		if (( $(version_code $img_commit) >=
		      $(version_code 2.13.56) )) &&
		   [[ "$pool_quota_upgrade" == "yes" ]] &&
		   [[ -s $pool_list ]]; then
			local pool_name=$(head -1 $pool_list | awk '{print $2}')
			local act_pool_list=$tmp/pool_list

			$r "$LCTL pool_list $pool_name" > $act_pool_list || {
				rm -f $act_pool_list
				error_noexit "pool_list $pool_name failed"
				return 1
			}

			cmp --verbose $pool_list $act_pool_list || {
				rm -f $act_pool_list
				error_noexit "OST pool list, act:$act_pool_list, exp:$pool_list"
				return 1
			}
			rm -f $act_pool_list

			local exp_qpool=${pool_name##$fsname.}
			local act_qpool=$($LFS getstripe -p $pool_file)
			[[ -n "$act_qpool" ]] || {
				error_noexit "no OST pool on $pool_file"
				return 1
			}

			[[ "$act_qpool" == "$exp_qpool" ]] || {
				error_noexit "OST pool name, act:$act_qpool, exp:$exp_qpool"
				return 1
			}
		fi

		# FLR-EC #
		if (( MDS1_VERSION >=
		      $(version_code v2_17_61-126-g843178515c) )); then
			local img_dir=$tmp/mnt/lustre

			! $mdt2_is_available || img_dir+=/remote_dir
			t32_verify_ec $tmp/mnt/lustre $img_dir || return 1
		fi

		# If it is upgrade from DNE (2.5), then rename the remote dir,
		# which is created in 2.5 to striped dir.
		if $mdt2_is_available && [[ "$dne_upgrade" != "no" ]]; then
			echo "== rename remote_dir =="
			stripe_index=$($LFS getdirstripe -i	\
				       $tmp/mnt/lustre/remote_dir)

			[[ $stripe_index -eq 1 ]] || {
				error_noexit "get index \"$stripe_index\"" \
					     "from remote dir failed"
				return 1
			}
			mv $tmp/mnt/lustre/remote_dir	\
				$tmp/mnt/lustre/striped_dir/ || {
				error_noexit "mv remote dir failed"
				return 1
			}
		fi

		# If it is upgraded from DNE (2.7), then move the striped dir
		# which was created in 2.7 to the new striped dir.
		if $mdt2_is_available && [[ "$dne_upgrade" != "no" ]] &&
			echo "== rename striped dir =="
			[[ -d $tmp/mnt/lustre/striped_dir_old ]]; then
			stripe_count=$($LFS getdirstripe -c	\
				       $tmp/mnt/lustre/striped_dir_old)
			[[ $stripe_count -eq 2 ]] || {
				error_noexit "get count $stripe_count" \
					     "from striped dir failed"
				return 1
			}
			mv $tmp/mnt/lustre/striped_dir_old	\
				$tmp/mnt/lustre/striped_dir/ || {
				error_noexit "mv striped dir failed"
				return 1
			}
		fi

		sync; sleep 5; sync
		$r $LCTL set_param -n osd*.*.force_sync=1
		dd if=/dev/zero of=$tmp/mnt/lustre/tmp_file bs=10k count=10 || {
			error_noexit "dd failed"
			return 1
		}
		rm -rf $tmp/mnt/lustre/tmp_file || {
			error_noexit "rm failed"
			return 1
		}

		if $r test -f $tmp/sha1sums; then
			echo "== checking sha1sums =="
			# LU-2393 - do both sorts on same node to ensure locale
			# is identical
			$r cat $tmp/sha1sums | sort -k 2 >$tmp/sha1sums.orig
			which fscrypt ||
				sed -i '/fscrypt_.*_dir/d' $tmp/sha1sums.orig
			if [[ "$dne_upgrade" != "no" ]]; then
				if [[ -d $tmp/mnt/lustre/striped_dir/remote_dir ]]; then
					pushd $tmp/mnt/lustre/striped_dir/remote_dir
				else
					pushd $tmp/mnt/lustre/striped_dir
				fi
			elif [[ "$pfl_upgrade" != "no" ]] ||
				[[ "$flr_upgrade" != "no" ]] ||
				[[ "$dom_new_upgrade" != "no" ]] ||
				[[ "$project_quota_upgrade" != "no" ]] ||
				[[ -d $tmp/mnt/lustre/remote_dir ]]; then
				pushd $tmp/mnt/lustre/remote_dir
			else
				pushd $tmp/mnt/lustre
			fi

			find ! -path "*remote_dir*" ! -path "*striped_dir*" \
			     ! -name .lustre -type f -exec sha1sum {} \; |
				sort -k 2 >$tmp/sha1sums || {
				popd
				error_noexit "sha1sum"
				return 1
			}
			local save=$PWD

			popd
			if ! diff -ub $tmp/sha1sums.orig $tmp/sha1sums; then
				echo "==** find $save files start **=="
				find $save -type f -ls
				echo "==** find $save files finish **=="
				error_noexit "sha1sum verification failed"
				return 1
			fi

			# if upgrade from DNE(2.5), then check remote directory
			# if upgrade from DNE(2.7), then check striped directory
			if $mdt2_is_available &&
			   [[ "$dne_upgrade" != "no" ]]; then
				echo "== mdt2 upgrade sha1sum check =="
				local new_dir="$tmp/mnt/lustre/striped_dir"
				local striped_dir_old="$new_dir/striped_dir_old"

				local dir_list="$new_dir/remote_dir"
				[[ ! -d $triped_dir_old ]] ||
					dir_list+=" $striped_dir_old"

				for dir in $dir_list; do
					echo "== dir = $dir =="
					pushd $dir
					find ! -name .lustre -type f \
						-exec sha1sum {} \; |
						sort -k 2 >$tmp/sha1sums || {
							ls -alR
							popd
							error_noexit "sha1sum"
							return 1
						}
					popd
					if ! diff -ub $tmp/sha1sums.orig \
						$tmp/sha1sums; then
						ls -alR $dir
						error_noexit "sha1sum $dir" \
							     "failed"
						return 1
					fi
				done
			fi
		else
			echo "== sha1sum verification skipped =="
		fi

		# PFL write test after sha1sum check
		if [ "$pfl_upgrade" != "no" ]; then
			local rw_len=$((3 * 1034 * 1024))

			if ! $mdt2_is_available; then
				pfl_file=$tmp/mnt/lustre/pfl_dir/pfl_file
			fi
			small_write $pfl_file $rw_len || {
				error_noexit "PFL RW Failed"
				return 1
			}
		fi

		if [ "$dne_upgrade" != "no" ]; then
			rm -rf $tmp/mnt/lustre/striped_dir || {
				error_noexit "remove remote dir failed"
				return 1
			}
		fi

		# migrate files/dirs to remote MDT, then move them back
		if (( MDS1_VERSION >= $(version_code 2.7.50) )) &&
			[[ $dne_upgrade != "no" ]]; then
			# migrating .fscrypt fails with ENOTEMPTY (LU-20750)
			local find_dir_excludes='-mindepth 1 ( -name .lustre '
			find_dir_excludes+='-o -name .fscrypt ) -prune -o'

			$r $LCTL set_param -n	\
				mdt.${fsname}*.enable_remote_dir=1 2>/dev/null

			echo "== test migration =="
			pushd $tmp/mnt/lustre
			for dir in $(find . $find_dir_excludes \
				     -type d -print); do
				mdt_index=$($LFS getdirstripe -i $dir)
				stripe_cnt=$($LFS getdirstripe -c $dir)
				if [ $mdt_index = 0 -a $stripe_cnt -le 1 ]; then
					$LFS migrate -m 1 $dir || {
					popd
					error_noexit "migrate MDT1 failed"
					return 1
				}
				fi
			done

			for dir in $(find . $find_dir_excludes \
				     -type d -print); do
				mdt_index=$($LFS getdirstripe -i $dir)
				stripe_cnt=$($LFS getdirstripe -c $dir)
				if [ $mdt_index = 1 -a $stripe_cnt -le 1 ]; then
					$LFS migrate -m 0 $dir || {
					popd
					error_noexit "migrate MDT0 failed"
					return 1
				}
				fi
			done
			popd
		fi

		#
		# When adding new data verification tests, please check for
		# the presence of the required reference files first, like
		# the "sha1sums" and "list" tests above, to avoid the need to
		# regenerate every image for each test addition.
		#

		nrpcs_orig=$($LCTL get_param \
				-n mdc.*MDT0000*.max_rpcs_in_flight) || {
			error_noexit "Getting \"max_rpcs_in_flight\""
			return 1
		}
		nrpcs=$((nrpcs_orig + 5))

		set_persistent_param_and_check client \
		   "mdc.$fsname-MDT0000*.max_rpcs_in_flight" \
		   "$fsname-MDT0000.mdc.max_rpcs_in_flight" $nrpcs || {
			error_noexit "Changing \"max_rpcs_in_flight\""
			return 1
		}

		umount $tmp/mnt/lustre || {
			error_noexit "Unmounting the client"
			return 1
		}
		shall_cleanup_lustre=false
	else
		$MOUNT_CMD $nid:/$fsname $tmp/mnt/lustre || {
			error_noexit "Mounting the client"
			return 1
		}

		if [ "$mds1_FSTYPE" == ldiskfs -a \
		    "$project_upgrade" != "no" ]; then
			! $LFS project -d -p 1 $tmp/mnt/lustre/* &&
				error_noexit "set project failed" &&
					return 1
		fi

		wait_update_facet mds1 "pgrep orph_.*-MDD | wc -l" "0" ||
			error "MDD orphan cleanup thread not quit"

		umount $tmp/mnt/lustre || {
			error_noexit "Unmounting the client"
			return 1
		}

		# MDT0000 last, then the OSTs
		for ((i = mdt_count - 1; i >= 0; i--)); do
			$r $UMOUNT $tmp/mnt/mdt$i || {
				error_noexit "Unmounting MDT$i"
				return 1
			}
			tgt_mounts=${tgt_mounts/" $tmp/mnt/mdt$i "/" "}
			# not the pool of an MDT that dne_upgrade added
			[[ $mds1_FSTYPE != zfs ]] ||
				(( i >= ${#mdt_devs[@]} )) ||
				$r "$ZPOOL export ${mdt_devs[i]%/*}"
		done

		for ((i = 0; i < ${#ost_devs[@]}; i++)); do
			$r $UMOUNT $tmp/mnt/ost$i || {
				error_noexit "Unmounting OST$i"
				return 1
			}
			tgt_mounts=${tgt_mounts/" $tmp/mnt/ost$i "/" "}
			[[ $ost1_FSTYPE != zfs ]] ||
				$r "$ZPOOL export ${ost_devs[i]%/*}"
		done

		t32_reload_modules $node || {
			error_noexit "Reloading modules"
			return 1
		}

		if [[ "$mds1_FSTYPE" == zfs ]]; then
			local poolname=t32fs-mdt1
			$r "modprobe zfs;
			    $ZPOOL list -H $poolname >/dev/null 2>&1 ||
				$ZPOOL import -f -d $tmp $poolname"

			# upgrade zpool to latest supported features,
			# including dnode quota accounting in 0.7.0
			$r "$ZPOOL upgrade $poolname"
		fi

		# mount a second time to make sure we didnt leave upgrade flag on
		$r $TUNEFS --dryrun ${mdt_devs[0]} || {
			$r losetup -a
			error_noexit "tunefs.lustre before remounting the MDT"
			return 1
		}

		mopts=exclude=$fsname-OST0000
		if [ "$mds1_FSTYPE" == ldiskfs ]; then
			mopts="loop,$mopts"
		fi
		$r $MOUNT_TGT -o $mopts ${mdt_devs[0]} $tmp/mnt/mdt0 || {
			error_noexit "Remounting the MDT"
			return 1
		}
		tgt_mounts+="$tmp/mnt/mdt0 "
	fi
}

#!/usr/bin/bash
#
# Run select tests by setting ONLY, or as arguments to the script.
# Skip specific tests by setting EXCEPT.
#
set -e

ONLY=${ONLY:-"$*"}

LUSTRE=${LUSTRE:-$(dirname $0)/..}
. $LUSTRE/tests/test-framework.sh
init_test_env "$@"
init_logging

ALWAYS_EXCEPT="$SANITY_QUOTA_EXCEPT "
# Bug number for skipped test:
ALWAYS_EXCEPT+=""
# UPDATE THE COMMENT ABOVE WITH BUG NUMBERS WHEN CHANGING ALWAYS_EXCEPT!

# Test duration:                   30 min
[ "$SLOW" = "no" ] && EXCEPT_SLOW="61"

if [ "$mds1_FSTYPE" = zfs ]; then
	# bug number:                        LU-2887
	# Test duration:                     21      9 min"
	[ "$SLOW" = "no" ] && EXCEPT_SLOW+=" 12a     9"
fi

build_test_filter

DIRECTIO=${DIRECTIO:-$LUSTRE/tests/directio}
ORIG_PWD=${PWD}
TSTID=${TSTID:-"$(id -u $TSTUSR)"}
TSTGID=${TSTGID:-"$(id -g $TSTUSR)"}
TSTID2=${TSTID2:-"$(id -u $TSTUSR2)"}
TSTGID2=${TSTGID2:-"$(id -g $TSTUSR2)"}
TSTPRJID=${TSTPRJID:-1000}
TSTPRJID2=${TSTPRJID2:-1001}
BLK_SZ=1024
MAX_DQ_TIME=604800
MAX_IQ_TIME=604800
QTYPE="ugp"
VERSION_WITH_QP="2.13.53"
mds_supports_qp() {
	[ $MDS1_VERSION -lt $(version_code $VERSION_WITH_QP) ] &&
		skip "Needs MDS version $VERSION_WITH_QP or later."
}

require_dsh_mds || exit 0
require_dsh_ost || exit 0

# Does e2fsprogs support quota feature?
if [ "$mds1_FSTYPE" == ldiskfs ] &&
	do_facet $SINGLEMDS "! $DEBUGFS -c -R supported_features |
		grep -q 'quota'"; then
	skip_env "e2fsprogs doesn't support quota"
fi

QUOTALOG=${TESTSUITELOG:-$TMP/$(basename $0 .sh).log}

[ "$QUOTALOG" ] && rm -f $QUOTALOG || true

DIR=${DIR:-$MOUNT}
DIR2=${DIR2:-$MOUNT2}

QUOTA_AUTO_OLD=$QUOTA_AUTO
export QUOTA_AUTO=0

check_and_setup_lustre

ENABLE_PROJECT_QUOTAS=${ENABLE_PROJECT_QUOTAS:-true}
is_project_quota_supported || echo "project quota not supported/enabled"

SHOW_QUOTA_USER="$LFS quota -v -u $TSTUSR $DIR"
SHOW_QUOTA_USERID="$LFS quota -v -u $TSTID $DIR"
SHOW_QUOTA_GROUP="$LFS quota -v -g $TSTUSR $DIR"
SHOW_QUOTA_GROUPID="$LFS quota -v -g $TSTID $DIR"
SHOW_QUOTA_PROJID="eval is_project_quota_supported && $LFS quota -v -p $TSTPRJID $DIR"
SHOW_QUOTA_INFO_USER="$LFS quota -t -u $DIR"
SHOW_QUOTA_INFO_GROUP="$LFS quota -t -g $DIR"
SHOW_QUOTA_INFO_PROJID="eval is_project_quota_supported && $LFS quota -t -p $DIR"

lustre_fail() {
	local fail_node=$1
	local fail_loc=$2
	local fail_val=${3:-0}
	local nodes=

	case $fail_node in
	mds_ost|mdt_ost|mds_oss) nodes="$(tgts_nodes)";;
	mds|mdt) nodes="$(mdts_nodes)";;
	ost) nodes="$(osts_nodes)";;
	esac

	do_nodes $nodes "lctl set_param fail_val=$fail_val fail_loc=$fail_loc"
}

RUNAS="runas -u $TSTID -g $TSTID"
RUNAS2="runas -u $TSTID2 -g $TSTID2"
RUNAS3="runas -u $TSTID -g $TSTGID"

FAIL_ON_ERROR=false

# clear quota limits for a user or a group
# usage: resetquota -u username
#        resetquota -g groupname
#	 resetquota -p projid

resetquota_one() {
	$LFS setquota "$1" "$2" -b 0 -B 0 -i 0 -I 0 $MOUNT ||
		error "clear quota for [type:$1 name:$2] failed"
}

resetquota() {
	(( "$#" == 2 )) || error "resetquota: wrong number of arguments: '$*'"
	[[ "$1" == "-u" || "$1" == "-g" || "$1" == "-p" ]] ||
		error "resetquota: wrong quota type '$1' passed"

	resetquota_one "$1" "$2"
}

quota_scan() {
	local local_ugp=$1
	local local_id=$2
	local count

	if [ "$local_ugp" == "a" -o "$local_ugp" == "u" ]; then
		$LFS quota -v -u $local_id $DIR
		count=$($LFS find --user $local_id $DIR | wc -l)
		log "Files for user ($local_id), count=$count:"
		($LFS find --user $local_id $DIR | head -n 4 |
			xargs stat 2>/dev/null)
	fi

	if [ "$local_ugp" == "a" -o "$local_ugp" == "g" ]; then
		$LFS quota -v -g $local_id $DIR
		count=$($LFS find --group $local_id $DIR | wc -l)
		log "Files for group ($local_id), count=$count:"
		($LFS find --group $local_id $DIR | head -n 4 |
			xargs stat 2>/dev/null)
	fi

	is_project_quota_supported || return 0
	if [ "$local_ugp" == "a" -o "$local_ugp" == "p" ]; then
		$LFS quota -v -p $TSTPRJID $DIR
		count=$($LFS find --projid $TSTPRJID $DIR | wc -l)
		log "Files for project ($TSTPRJID), count=$count:"
		($LFS find --projid $TSTPRJID $DIR | head -n 4 |
			xargs stat 2>/dev/null)
	fi
}

quota_error() {
	quota_scan $1 $2
	shift 2
	error "$*"
}

quota_log() {
	quota_scan $1 $2
	shift 2
	log "$*"
}

wait_reintegration() {
	local ntype=$1
	local qtype=$2
	local max=$3
	local result="glb[1],slv[1],reint[0]"
	local varsvc
	local cmd
	local tgts

	if [ $ntype == "mdt" ]; then
		tgts=$(get_facets MDS)
	else
		tgts=$(get_facets OST)
	fi

	local tgts_up=$(facets_up $tgts)

	for tgt in ${tgts_up//,/ }; do
		varsvc=${tgt}_svc
		cmd="$LCTL get_param -n "
		cmd=${cmd}osd-$(facet_fstype $tgt).${!varsvc}
		cmd=${cmd}.quota_slave.info

		# reintegration starts after recovery completion
		wait_recovery_complete $tgt
		wait_update_facet $tgt "$cmd | grep $qtype |
			awk '{ print \\\$3 }'" "$result" $max || return 1
	done
	return 0
}

wait_mdt_reint() {
	local qtype=$1
	local max=${2:-90}

	if [[ "$qtype" =~ "u" ]]; then
		wait_reintegration "mdt" "user" $max || return 1
	fi

	if [[ "$qtype" =~ "g" ]]; then
		wait_reintegration "mdt" "group" $max || return 1
	fi

	if [[ "$qtype" =~ "p" ]]; then
		! is_project_quota_supported && return 0
		wait_reintegration "mdt" "project" $max || return 1
	fi
	return 0
}

wait_ost_reint() {
	local qtype=$1
	local max=${2:-90}

	if [[ "$qtype" =~ "u" ]]; then
		wait_reintegration "ost" "user" $max || return 1
	fi

	if [[ "$qtype" =~ "g" ]]; then
		wait_reintegration "ost" "group" $max || return 1
	fi

	if [[ "$qtype" =~ "p" ]]; then
		! is_project_quota_supported && return 0
		wait_reintegration "ost" "project" $max || return 1
	fi
	return 0
}

wait_grace_time() {
	local qtype=$1
	local flavour=$2
	local pool=${3:-}
	local lqa=${4:-}
	local extrasleep=${5:-5}
	local qarg
	local parg
	local larg

	case $qtype in
		u|g|U|G) qarg=$TSTUSR ;;
		p|P) qarg=$TSTPRJID ;;
		*) error "get_grace_time: Invalid quota type: $qtype"
	esac

	if [ $pool ]; then
		parg="--pool "$pool
		echo "Quota info for $pool:"
		$LFS quota -$qtype $qarg $parg $DIR
	fi

	if [ $lqa ]; then
		larg="--lqa $lqa"
		qarg=""
		echo "Quota info for lqa:$lqa"
		$LFS quota -$qtype $larg $DIR
	fi

	case $flavour in
		block)
			time=$(lfs quota -$qtype $qarg $parg $larg $DIR|
				   awk 'NR == 3{ print $5 }')
			;;
		file)
			time=$(lfs quota -$qtype $qarg $larg $DIR|
				   awk 'NR == 3{ print $9 }')
			;;
		*)
			error "Unknown quota type: $flavour"
			;;
	esac

	local sleep_seconds=0
	local orig_time=$time

	echo "Grace time is $time"
	# from lfs.c:__sec2str()
	# const char spec[] = "smhdw";
	# {1, 60, 60*60, 24*60*60, 7*24*60*60};
	[[ $time == *w* ]] && w_time=${time%w*} &&
		let sleep_seconds+=$((w_time*7*24*60*60));
	time=${time#*w}
	[[ $time == *d* ]] && d_time=${time%d*} &&
		let sleep_seconds+=$((d_time*24*60*60));
	time=${time#*d}
	[[ $time == *h* ]] && h_time=${time%h*} &&
		let sleep_seconds+=$((h_time*60*60));
	time=${time#*h}
	[[ $time == *m* ]] && m_time=${time%m*} &&
		let sleep_seconds+=$((m_time*60));
	time=${time#*m}
	[[ $time == *s* ]] && s_time=${time%s*} &&
		let sleep_seconds+=$s_time

	echo "Sleep through grace ..."
	[ "$orig_time" == "-" ] &&
	    error "Grace timeout was not set or quota not exceeded"
	if [ "$orig_time" == "expired" -o "$orig_time" == "none" ]; then
	    echo "...Grace timeout already expired"
	else
		let sleep_seconds+=$extrasleep
		echo "...sleep $sleep_seconds seconds"
		sleep $sleep_seconds
	fi
}

setup_quota_test() {
	echo "Creating test directory"
	mkdir_on_mdt0 $DIR/$tdir || return 1
	chmod 0777 $DIR/$tdir || return 2
	# always clear fail_loc in case of fail_loc isn't cleared
	# properly when previous test failed
	lustre_fail mds_ost 0
	stack_trap cleanup_quota_test EXIT
}

cleanup_quota_test() {
	echo "Delete files..."
	rm -rf $DIR/$tdir
	[ -d $DIR/${tdir}_dom ] && rm -rf $DIR/${tdir}_dom
	echo "Wait for unlink objects finished..."
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true
	reset_quota_settings
}

quota_show_check() {
	local bf=$1
	local ugp=$2
	local qid=$3
	local usage

	$LFS quota -v -$ugp $qid $DIR

	if [ "$bf" == "a" -o "$bf" == "b" ]; then
		usage=$(getquota -$ugp $qid global curspace)
		if [ -z $usage ]; then
			quota_error $ugp $qid \
				"Query block quota failed ($ugp:$qid)."
		else
			[ $usage -ne 0 ] && quota_log $ugp $qid \
				"Block quota isn't 0 ($ugp:$qid:$usage)."
		fi
	fi

	if [ "$bf" == "a" -o "$bf" == "f" ]; then
		usage=$(getquota -$ugp $qid global curinodes)
		if [ -z $usage ]; then
			quota_error $ugp $qid \
				"Query file quota failed ($ugp:$qid)."
		else
			[ $usage -ne 0 ] && quota_log $ugp $qid \
				"File quota isn't 0 ($ugp:$qid:$usage)."
		fi
	fi
}

project_quota_enabled () {
	local rc=0
	local zfeat="feature@project_quota"

	for facet in $(seq -f mds%g $MDSCOUNT) $(seq -f ost%g $OSTCOUNT); do
		local facet_fstype=${facet:0:3}1_FSTYPE
		local devname

		if [ "${!facet_fstype}" = "zfs" ]; then
			devname=$(zpool_name ${facet})
			do_facet ${facet} $ZPOOL get -H "$zfeat" $devname |
				grep -wq active || rc=1
		else
			[ ${facet:0:3} == "mds" ] &&
				devname=$(mdsdevname ${facet:3}) ||
				devname=$(ostdevname ${facet:3})
			do_facet ${facet} $DEBUGFS -R features $devname |
				grep -q project || rc=1
		fi
	done
	[ $rc -eq 0 ] && PQ_CLEANUP=false || PQ_CLEANUP=true
	return $rc
}

project_quota_enabled || enable_project_quota

reset_quota_settings() {
	resetquota_one -u $TSTUSR
	[[ $(id -u $TSTUSR) == $TSTID ]] || resetquota_one -u $TSTID
	resetquota_one -g $TSTUSR
	[[ $(id -g $TSTUSR) == $TSTID ]] || resetquota_one -g $TSTID
	resetquota_one -u $TSTUSR2
	[[ $(id -u $TSTUSR2) == $TSTID2 ]] || resetquota_one -u $TSTID2
	resetquota_one -g $TSTUSR2
	[[ $(id -g $TSTUSR2) == $TSTID2 ]] || resetquota_one -g $TSTID2
	is_project_quota_supported && resetquota_one -p $TSTPRJID

	$LFS setquota -U -b 0 -B 0 -i 0 -I 0 $MOUNT ||
		error "failed to reset default user quota"
	$LFS setquota -G -b 0 -B 0 -i 0 -I 0 $MOUNT ||
		error "failed to reset default group quota"
	is_project_quota_supported &&
		$LFS setquota -P -b 0 -B 0 -i 0 -I 0 $MOUNT ||
			error "failed to reset default project quota"
}

get_quota_on_qsd() {
	local facet
	local device
	local spec
	local qid
	local qtype
	local output
	local slave=${6:-quota_slave}

	facet=$1
	device=$2
	case "$3" in
		usr) qtype="limit_user";;
		grp) qtype="limit_group";;
		prj) qtype="limit_project";;
		*)	   error "unknown quota parameter $3";;
	esac

	qid=$4
	case "$5" in
		hardlimit) spec=4;;
		softlimit) spec=6;;
		*)	   error "unknown quota parameter $5";;
	esac

	do_facet $facet $LCTL get_param osd-*.*-${device}.${slave}.$qtype |
		awk '($3 == '$qid') {getline; print $'$spec'; exit;}' | tr -d ,
}

wait_quota_synced() {
	local value
	local facet=$1
	local device=$2
	local qtype=$3
	local qid=$4
	local limit_type=$5
	local limit_val=$6
	local interval=0
	local slave=${7:-quota_slave}

	value=$(get_quota_on_qsd $facet $device $qtype $qid $limit_type $slave)
	while [[ $value != $limit_val ]]; do
		(( interval != 0 )) ||
			do_facet $facet $LCTL set_param \
				osd-*.*-${device}.${slave}.force_reint=1

		echo $value
		(( interval <= 20 )) ||
			error "quota ($value) don't update on QSD, $limit_val"

		interval=$((interval + 1))
		sleep 1

		value=$(get_quota_on_qsd $facet $device $qtype $qid $limit_type $slave)
	done
}

# make sure the system is clean
check_system_is_clean() {
	local used

	lfs quota -v -u $TSTUSR $MOUNT
	for cur in "curspace" "curinodes";
	do
		used=$(getquota -u $TSTUSR global $cur)
		[ $used -ne 0 ] && quota_error u $TSTUSR \
			"Used ${cur:3}($used) for user $TSTUSR isn't 0."

		used=$(getquota -u $TSTUSR2 global $cur)
		[ $used -ne 0 ] && quota_error u $TSTUSR2 \
			"Used ${cur:3}($used) for user $TSTUSR2 isn't 0."

		used=$(getquota -g $TSTUSR global $cur)
		[ $used -ne 0 ] && quota_error g $TSTUSR \
			"Used ${cur:3}($used) for group $TSTUSR isn't 0."

		used=$(getquota -g $TSTUSR2 global $cur)
		[ $used -ne 0 ] && quota_error g $TSTUSR2 \
			"Used ${cur:3}($used) for group $TSTUSR2 isn't 0."

		if is_project_quota_supported; then
			used=$(getquota -p $TSTPRJID global $cur)
			[ $used -ne 0 ] && quota_error p $TSTPRJID \
				"Used ${cur:3}($used) for project $TSTPRJID isn't 0"
			used=$(getquota -p $TSTPRJID2 global $cur)
			[ $used -ne 0 ] && quota_error p $TSTPRJID \
				"Used ${cur:3}($used) for project $TSTPRJID isn't 0"
		fi
	done
	return 0
}

# enable quota debug
quota_init() {
	do_nodes $(nodes_list) "$LCTL set_param -n debug=+quota+trace"
}
quota_init
reset_quota_settings

check_runas_id_ret $TSTUSR $TSTUSR $RUNAS ||
	error "Please create user $TSTUSR($TSTID) and group $TSTUSR($TSTID)"
check_runas_id_ret $TSTUSR2 $TSTUSR2 $RUNAS2 ||
	error "Please create user $TSTUSR2($TSTID2) and group $TSTUSR2($TSTID2)"
check_system_is_clean

test_quota_performance() {
	local TESTFILE="$DIR/$tdir/$tfile-0"
	local size=$1 # in MB
	local stime=$(date +%s)
	$RUNAS $DD of=$TESTFILE count=$size conv=fsync ||
		quota_error u $TSTUSR "write failure"
	local etime=$(date +%s)
	delta=$((etime - stime))
	if [ $delta -gt 0 ]; then
		rate=$((size * 1024 / delta))
		if [ "$mds1_FSTYPE" = zfs ]; then
			# LU-2872 - see LU-2887 for fix
			[ $rate -gt 64 ] ||
				error "SLOW IO for $TSTUSR (user): $rate KB/sec"
		else
			[ $rate -gt 1024 ] ||
				error "SLOW IO for $TSTUSR (user): $rate KB/sec"
		fi
	fi
	rm -f $TESTFILE
}

set_max_dirty_mb() {
	local mdmb=$1 # MB
	local mdmb_param="osc.*.max_dirty_mb"
	local old_mdmb=($($LCTL get_param -n $mdmb_param))

	echo "old_mdmb $old_mdmb mdmb $mdmb"
	stack_trap "$LCTL set_param $mdmb_param=$old_mdmb" EXIT
	$LCTL set_param $mdmb_param=$mdmb ||
		error "set max_dirty_mb to $mdmb failed"
}

# test basic quota performance b=21696
test_0() {
	local MB=100 # MB
	[ "$SLOW" = "no" ] && MB=10

	local free_space=$(lfs_df | grep "summary" | awk '{print $4}')
	[ $free_space -le $((MB * 1024)) ] &&
		skip "not enough space ${free_space} KB, " \
			"required $((MB * 1024)) KB"
	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype "none" || error "disable ost quota failed"
	test_quota_performance $MB

	set_ost_qtype $QTYPE || error "enable ost quota failed"
	$LFS setquota -u $TSTUSR -b 0 -B 10G -i 0 -I 0 $DIR ||
		error "set quota failed"
	test_quota_performance $MB
}
run_test 0 "Test basic quota performance"

# usage: test_1_check_write tfile user|group|project
test_1_check_write() {
	local testfile="$1"
	local qtype="$2"
	local limit=$3
	local short_qtype=${qtype:0:1}

	log "Write..."
	$RUNAS $DD of=$testfile count=$((limit/2)) ||
		quota_error $short_qtype $TSTUSR \
			"$qtype write failure, but expect success"
	log "Write out of block quota ..."
	# this time maybe cache write, ignore it's failure
	$RUNAS $DD of=$testfile count=$((limit/2)) seek=$((limit/2)) || true
	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks osc
	sync; sync_all_data || true
	# sync means client wrote all it's cache, but id doesn't
	# guarantee that slave received new edquot through glimpse.
	# so wait a little to be sure slave got it.
	sleep 5

	# The second write above can stop below the hard limit, so keep
	# writing 1MB past the limit until a write is refused, then check
	# that the file does not go over the limit (LU-20517).
	local blocks
	local count=1

	while $RUNAS $DD of=$testfile count=1 seek=$((limit + count - 1)); do
		((count++))
		((count < limit / 2)) ||
			quota_error $short_qtype $TSTUSR \
				"$qtype write success, but expect EDQUOT"
	done

	# On ZFS the blocks only change when the txg commits, so flush the
	# client cache and sync the backends first.
	cancel_lru_locks osc
	sync; sync_all_data || true

	# stat reports 512-byte blocks, so the file must not be over limit MB
	blocks=$(stat -c %b $testfile)
	((blocks / 2048 <= limit)) ||
		quota_error $short_qtype $TSTUSR \
			"$qtype file is over the limit"

	return 0
}

check_write_fallocate() {
	local testfile="$1"
	local qtype="$2"
	local limit=$3
	local short_qtype=${qtype:0:1}

	count=$((limit/2))
	log "Write ${count}MiB Using Fallocate"
	$RUNAS fallocate -l${count}MiB $testfile ||
		quota_error $short_qtype $TSTUSR "Write ${count}MiB fail"

	cancel_lru_locks osc
	sync; sync_all_data || true
	sleep 2

	count=$((limit + 1))
	log "Write ${count}MiB Using Fallocate"
	$RUNAS fallocate -l${count}MiB $testfile &&
		quota_error $short_qtype $TSTUSR \
		"Write success, expect EDQUOT" || true
}

# test block hardlimit
test_1a() {
	local limit=10 # MB
	local testfile="$DIR/$tdir/$tfile-0"

	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	$LFS setstripe $testfile -i 0 -c 1 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	wait_quota_synced ost1 OST0000 usr $TSTID hardlimit $((limit*1024))

	test_1_check_write $testfile "user" $limit

	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true
	used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && quota_error u $TSTUSR \
		"user quota isn't released after deletion"
	resetquota -u $TSTUSR

	# test for group
	log "--------------------------------------"
	log "Group quota (block hardlimit:$limit MB)"
	$LFS setquota -g $TSTUSR -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set group quota failed"

	testfile="$DIR/$tdir/$tfile-1"
	# make sure the system is clean
	used=$(getquota -g $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space ($used) for group $TSTUSR isn't 0"

	$LFS setstripe $testfile -i 0 -c 1 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	wait_quota_synced ost1 OST0000 grp $TSTID hardlimit $((limit*1024))

	test_1_check_write $testfile "group" $limit
	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true
	used=$(getquota -g $TSTUSR global curspace)
	[ $used -ne 0 ] && quota_error g $TSTUSR \
				"Group quota isn't released after deletion"
	resetquota -g $TSTUSR

	if ! is_project_quota_supported; then
		echo "Project quota is not supported"
		return 0
	fi

	testfile="$DIR/$tdir/$tfile-2"
	# make sure the system is clean
	used=$(getquota -p $TSTPRJID global curspace)
	[ $used -ne 0 ] &&
		error "used space($used) for project $TSTPRJID isn't 0"

	# test for Project
	log "--------------------------------------"
	log "Project quota (block hardlimit:$limit mb)"
	$LFS setquota -p $TSTPRJID -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set project quota failed"

	$LFS setstripe $testfile -i 0 -c 1 || error "setstripe $testfile failed"
	chown $TSTUSR:$TSTUSR $testfile || error "chown $testfile failed"
	change_project -p $TSTPRJID $testfile

	wait_quota_synced ost1 OST0000 prj $TSTPRJID hardlimit $((limit*1024))

	test_1_check_write $testfile "project" $limit

	# cleanup
	cleanup_quota_test

	used=$(getquota -p $TSTPRJID global curspace)
	[ $used -ne 0 ] && quota_error p $TSTPRJID \
		"project quota isn't released after deletion"

	resetquota -p $TSTPRJID
	resetquota -p $TSTPRJID2
}
run_test 1a "Block hard limit (normal use and out of quota)"

test_1b() {
	(( MDS1_VERSION >= $(version_code 2.15.55) )) ||
		skip "Need MDS version at least 2.15.55"

	local limit=10 # MB
	local global_limit=20 # MB
	local testfile="$DIR/$tdir/$tfile-0"
	local qpool="qpool1"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	wait_quota_synced ost1 OST0000 usr $TSTID hardlimit \
							$((global_limit*1024))

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 $(($OSTCOUNT - 1)) ||
		error "pool_add_targets failed"

	# check qmt_pool_add dmesg error
	local msg_rgx="QMT0000: can't add to $FSNAME-OST0000.*pool.*$qpool"
	local dmesg_err
	dmesg_err=$(do_facet mds1 dmesg | grep "$msg_rgx" | tail -1)
	[[ -z "$dmesg_err" ]] || error "found qmt_pool_add error: $dmesg_err"

	$LFS setquota -u $TSTUSR -B ${limit}M --pool $qpool $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	echo "used $used"
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	used=$(getquota -u $TSTUSR global bhardlimit $qpool)

	$LFS setstripe $testfile -i 0 -c 1 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	test_1_check_write $testfile "user" $limit

	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true
	used=$(getquota -u $TSTUSR global curspace $qpool)
	[ $used -ne 0 ] && quota_error u $TSTUSR \
		"user quota isn't released after deletion"
	resetquota -u $TSTUSR

	# test for group
	log "--------------------------------------"
	log "Group quota (block hardlimit:$global_limit MB)"
	$LFS setquota -g $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set group quota failed"

	$LFS setquota -g $TSTUSR -b 0 -B ${limit}M --pool $qpool $DIR ||
		error "set group quota failed"

	wait_quota_synced ost1 OST0000 grp $TSTID hardlimit \
							$((global_limit*1024))

	testfile="$DIR/$tdir/$tfile-1"
	# make sure the system is clean
	used=$(getquota -g $TSTUSR global curspace $qpool)
	[ $used -ne 0 ] && error "Used space ($used) for group $TSTUSR isn't 0"

	$LFS setstripe $testfile -i 0 -c 1 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	test_1_check_write $testfile "group" $limit

	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true
	used=$(getquota -g $TSTUSR global curspace $qpool)
	[ $used -ne 0 ] && quota_error g $TSTUSR \
				"Group quota isn't released after deletion"
	resetquota -g $TSTUSR

	if ! is_project_quota_supported; then
		echo "Project quota is not supported"
		return 0
	fi

	testfile="$DIR/$tdir/$tfile-2"
	# make sure the system is clean
	used=$(getquota -p $TSTPRJID global curspace $qpool)
	[ $used -ne 0 ] &&
		error "used space($used) for project $TSTPRJID isn't 0"

	# test for Project
	log "--------------------------------------"
	log "Project quota (block hardlimit:$global_limit mb)"
	$LFS setquota -p $TSTPRJID -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set project quota failed"

	$LFS setquota -p $TSTPRJID -b 0 -B ${limit}M --pool $qpool $DIR ||
		error "set project quota failed"

	wait_quota_synced ost1 OST0000 prj $TSTPRJID hardlimit \
							$((global_limit*1024))

	$LFS setstripe $testfile -i 0 -c 1 || error "setstripe $testfile failed"
	chown $TSTUSR:$TSTUSR $testfile || error "chown $testfile failed"
	change_project -p $TSTPRJID $testfile

	test_1_check_write $testfile "project" $limit

	# cleanup
	cleanup_quota_test

	used=$(getquota -p $TSTPRJID global curspace)
	[ $used -eq 0 ] || quota_error p $TSTPRJID \
		"project quota isn't released after deletion"
}
run_test 1b "Quota pools: Block hard limit (normal use and out of quota)"

test_1c() {
	local global_limit=20 # MB
	local testfile="$DIR/$tdir/$tfile-0"
	local qpool1="qpool1"
	local qpool2="qpool2"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	wait_quota_synced ost1 OST0000 usr $TSTID hardlimit \
							$((global_limit*1024))

	pool_add $qpool1 || error "pool_add failed"
	pool_add_targets $qpool1 0 $(($OSTCOUNT - 1)) ||
		error "pool_add_targets failed"

	pool_add $qpool2 || error "pool_add failed"
	pool_add_targets $qpool2 0 $(($OSTCOUNT - 1)) ||
		error "pool_add_targets failed"

	# create pools without hard limit
	# initially such case raised several bugs
	$LFS setquota -u $TSTUSR -B 0M --pool $qpool1 $DIR ||
		error "set user quota failed"

	$LFS setquota -u $TSTUSR -B 0M --pool $qpool2 $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	echo "used $used"
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	used=$(getquota -u $TSTUSR global bhardlimit $qpool)

	$LFS setstripe $testfile -i 0 -c 1 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	test_1_check_write $testfile "user" $global_limit

	used=$(getquota -u $TSTUSR global curspace $qpool1)
	echo "qpool1 used $used"
	used=$(getquota -u $TSTUSR global curspace $qpool2)
	echo "qpool2 used $used"

	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	used=$(getquota -u $TSTUSR global curspace $qpool1)
	[ $used -eq 0 ] || quota_error u $TSTUSR \
		"user quota isn't released after deletion"
}
run_test 1c "Quota pools: check 3 pools with hardlimit only for global"

test_1d() {
	local limit1=10 # MB
	local limit2=12 # MB
	local global_limit=20 # MB
	local testfile="$DIR/$tdir/$tfile-0"
	local qpool1="qpool1"
	local qpool2="qpool2"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool1 || error "pool_add failed"
	pool_add_targets $qpool1 0 $(($OSTCOUNT - 1)) ||
		error "pool_add_targets failed"

	pool_add $qpool2 || error "pool_add failed"
	pool_add_targets $qpool2 0 $(($OSTCOUNT - 1)) ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit1}M --pool $qpool1 $DIR ||
		error "set user quota failed"

	$LFS setquota -u $TSTUSR -B ${limit2}M --pool $qpool2 $DIR ||
	error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	echo "used $used"
	[ $used -ne 0 ] && error "used space($used) for user $TSTUSR isn't 0."

	used=$(getquota -u $TSTUSR global bhardlimit $qpool)

	test_1_check_write $testfile "user" $limit1

	used=$(getquota -u $TSTUSR global curspace $qpool1)
	echo "qpool1 used $used"
	used=$(getquota -u $TSTUSR global curspace $qpool2)
	echo "qpool2 used $used"

	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	used=$(getquota -u $TSTUSR global curspace $qpool1)
	[ $used -eq 0 ] || quota_error u $TSTUSR \
		"user quota isn't released after deletion"
}
run_test 1d "Quota pools: check block hardlimit on different pools"

test_1e() {
	local limit1=10 # MB
	local global_limit=53000000 # MB
	local testfile="$DIR/$tdir/$tfile-0"
	local testfile2="$DIR/$tdir/$tfile-1"
	local qpool1="qpool1"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# global_limit is much greater than limit1 to get
	# different qunit's on osts. Since 1st qunit shrinking
	# on OST1(that belongs to qpool1), this qunit should
	# be sent to OST1.
	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool1 || error "pool_add failed"
	pool_add_targets $qpool1 1 1 ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit1}M --pool $qpool1 $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	$LFS setstripe $testfile -c 1 -i 1 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	test_1_check_write $testfile "user" $limit1

	$LFS setstripe $testfile2 -c 1 -i 0 ||
		error "setstripe $testfile2 failed"
	chown $TSTUSR.$TSTUSR $testfile2 || error "chown $testfile2 failed"
	# Now write to file with a stripe on OST0, that doesn't belong to qpool1
	log "Write..."
	$RUNAS $DD of=$testfile2 count=20 ||
		quota_error u $TSTUSR \
			"$qtype write failure, but expect success"

	rm -f $testfile
	rm -f $testfile2
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	used=$(getquota -u $TSTUSR global curspace $qpool1)
	[ $used -eq 0 ] || quota_error u $TSTUSR \
		"user quota isn't released after deletion"
}
run_test 1e "Quota pools: global pool high block limit vs quota pool with small"

test_1f() {
	local global_limit=200 # MB
	local limit1=10 # MB
	local TESTDIR="$DIR/$tdir/"
	local testfile="$TESTDIR/$tfile-0"
	local qpool1="qpool1"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool1 || error "pool_add failed"
	pool_add_targets $qpool1 0 0 ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit1}M --pool $qpool1 $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	$LFS setstripe $TESTDIR -c 1 -i 0 || error "setstripe $TESTDIR failed"

	test_1_check_write $testfile "user" $limit1

	pool_remove_target $qpool1 0
	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	pool_add_targets $qpool1 0 0 || error "pool_add_targets failed"
	# qunit for appropriate element in lgd array should be set
	# correctly(4096). Earlier it was not changed continuing to be 1024.
	# This caused write to hung when it hit limit1 - qunit shrinking to 1024
	# for qpool1 lqe didn't cause changing qunit for OST0 in gld array
	# as it already was 1024. As flag "need_update" for this qunit was
	# not set, new qunit wasn't sent to OST0. Thus revoke was not set
	# for "qpool1" lqe and it couldn't set EDQUOT despite granted
	# became > 10M. QMT returned EINPROGRESS in a loop.
	# Check that it doesn't hung anymore.
	test_1_check_write $testfile "user" $limit1
}
run_test 1f "Quota pools: correct qunit after removing/adding OST"

test_1g() {
	local limit=20 # MB
	local global_limit=40 # MB
	local testfile="$DIR/$tdir/$tfile-0"
	local qpool="qpool1"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"
	set_max_dirty_mb 1

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 $(($OSTCOUNT - 1)) ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit}M --pool $qpool $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	echo "used $used"
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	$LFS setstripe $testfile -C 200 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	log "Write..."
	$RUNAS $DD of=$testfile count=$((limit/2)) ||
		quota_error u $TSTUSR \
			"$qtype write failure, but expect success"
	log "Write out of block quota ..."
	# this time maybe cache write,  ignore it's failure
	$RUNAS $DD of=$testfile count=$((limit/2)) seek=$((limit/2)) || true
	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks osc
	sync; sync_all_data || true
	sleep 5

	# The write above can stop below the pool limit, so keep writing
	# past the limit until a write is refused (LU-13917).
	local count=1

	# Direct I/O keeps cached writes from bypassing quota enforcement.
	while $RUNAS $DD of=$testfile count=1 oflag=direct,sync \
		seek=$((limit + count - 1)); do
		((++count < limit / 2)) ||
			quota_error u $TSTUSR \
				"user write success, but expect EDQUOT"
	done

	cancel_lru_locks osc
	sync; sync_all_data || true

	local blocks=$(stat -c %b $testfile)

	((blocks / 2048 <= limit)) ||
		quota_error u $TSTUSR "user file is over the limit"

	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	used=$(getquota -u $TSTUSR global curspace $qpool)
	[ $used -ne 0 ] && quota_error u $TSTUSR \
		"user quota isn't released after deletion"
	return 0
}
run_test 1g "Quota pools: Block hard limit with wide striping"

test_1h() {
	local limit=10 # MB
	local testdir="$DIR/$tdir"
	local testfile="$DIR/$tdir/$tfile-0"

	check_fallocate_or_skip ost1 alloc
	check_set_fallocate_or_skip

	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	$LFS setstripe $testfile -i 0 -c 1 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	wait_quota_synced ost1 OST0000 usr $TSTID hardlimit $((limit*1024))

	check_write_fallocate $testfile "user" $limit

	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true
	used=$(getquota -u $TSTUSR global curspace)
	[ $used -eq 0 ] || quota_error u $TSTUSR \
		"user quota isn't released after deletion"

	(( $OST1_VERSION >= $(version_code 2.16.61.1) )) || {
		echo "Skip fallocate quota check, need OST 2.16.61.1 (LU-19018)"
		return 0
	}

	$LFS setstripe -i 0 -c 1 $testdir || error "setstripe $testdir failed"

	$RUNAS fallocate -l$((count + 2))MiB $testfile &&
		quota_error u $TSTUSR "Write success, expect EDQUOT"
	$LFS quota -u $TSTID

	$LFS setquota -u $TSTUSR -b 0 -B 0 -i 0 -I 0 $DIR ||
		error "reset user quota failed"
	$LFS setquota -g $TSTUSR -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set group quota failed"

	wait_quota_synced ost1 OST0000 grp $TSTID hardlimit $((limit*1024))

	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	$RUNAS fallocate -l$((count + 2))MiB $testfile &&
		quota_error g $TSTUSR "Write success, expect EDQUOT"
	$LFS quota -g $TSTID

	! is_project_quota_supported &&
		echo "Skip project quota is not supported" && return 0

	$LFS setquota -g $TSTUSR -b 0 -B 0 -i 0 -I 0 $DIR ||
		error "reset group quota failed"

	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	$LFS setquota -p $TSTPRJID -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set project quota failed"

	wait_quota_synced ost1 OST0000 prj $TSTPRJID hardlimit $((limit*1024))

	# make sure the system is clean
	used=$(getquota -p $TSTPRJID global curinodes)
	[ $used -ne 0 ] &&
		error "Used inodes($used) for project $TSTPRJID isn't 0"

	change_project -sp $TSTPRJID $DIR/$tdir

	$RUNAS fallocate -l$((count + 2))MiB $testfile &&
		quota_error p $TSTUSR "Write success, expect EDQUOT"
	$LFS quota -p $TSTPRJID $DIR
}
run_test 1h "Block hard limit test using fallocate"

test_1i() {
	local global_limit=200  # 200M
	local limit1=10  # 10M
	local TESTDIR="$DIR/$tdir/"
	local testfile="$TESTDIR/$tfile-0"
	local testfile1="$TESTDIR/$tfile-1"
	local testfile2="$TESTDIR/$tfile-2"
	local qpool1="qpool1"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool1 || error "pool_add failed"
	pool_add_targets $qpool1 0 0 ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit1}M --pool $qpool1 $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	$LFS setstripe $TESTDIR -c 1 -i 0 || error "setstripe $TESTDIR failed"

	# hit pool limit
	test_1_check_write $testfile "user" $limit1
	$LFS setquota -u $TSTUSR -B 0 --pool $qpool1 $DIR ||
		error "set user quota failed"

	$LFS quota -v -u $TSTUSR --pool $qpool1 $DIR
	$RUNAS $DD of=$testfile1 count=$((limit1/2)) ||
		quota_error u $TSTUSR "write failure, but expect success"

	rm -f $testfile
	rm -f $testfile1
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	$LFS setquota -u $TSTUSR -B ${limit1}M --pool $qpool1 $DIR ||
		error "set user quota failed"
	test_1_check_write $testfile "user" $limit1
	local tmp_limit=$(($limit1*2))
	# increase pool limit
	$LFS setquota -u $TSTUSR -B ${tmp_limit}M --pool $qpool1 $DIR ||
		error "set user quota failed"
	# now write shouldn't fail
	$RUNAS $DD of=$testfile1 count=$((limit1/3)) ||
		quota_error u $TSTUSR "write failure, but expect success"
	# decrease pool limit
	$LFS setquota -u $TSTUSR -B ${limit1}M --pool $qpool1 $DIR ||
		error "set user quota failed"
	$RUNAS $DD of=$testfile2 count=$((limit1/3))
	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks osc
	sync; sync_all_data || true
	$RUNAS $DD of=$testfile2 seek=$((limit1/3)) count=1 &&
		quota_error u $TSTUSR "write success, but expect failure"
	return 0
}
run_test 1i "Quota pools: different limit and usage relations"

test_1j() {
	local blim=40 # MB
	local blim2=$((blim*2)) # MB
	local ilim=2048
	local ilim2=$((ilim*2))
	local testdir="$DIR/$tdir/test_dir"
	local testdir1="$DIR/$tdir/test_dir1"
	local testdir2="$DIR/$tdir/test_dir2"
	local testf="$DIR/$tdir/$tfile-0"
	local testf1="$DIR/$tdir/$tfile-1"
	local testf2="$DIR/$tdir/$tfile-2"
	local client_ip=$(host_nids_address $HOSTNAME $NETTYPE)
	local client_nid=$(h2nettype $client_ip)
	local nm=test_1j

	(( $OST1_VERSION >= $(version_code 2.15.63.108) )) ||
		skip "need OST >= v2_15_63-108-gbdf2744ad5 for root project quota"

	is_project_quota_supported ||
		skip "skip project quota unsupported"

	setup_quota_test || error "setup quota failed with $?"

	# enable quota
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for Project
	log "--------------------------------------"
	log "Project quota (hardlimit: $blim mb, $ilim files)"
	$LFS setquota -p $TSTPRJID -b 0 -B ${blim}M -i 0 -I ${ilim} $DIR ||
		error "set project quota failed"

	$LFS setquota -p $TSTPRJID2 -b 0 -B ${blim2}M -i 0 -I ${ilim2} $DIR ||
		error "set project quota failed"

	$LFS mkdir -i 0 -c 1 $testdir || error "failed to create $testdir"
	(( $MDSCOUNT > 1 )) && {
		$LFS mkdir -i 1 -c 1 $testdir1 ||
				error "failed to create $testdir1"
	} || {
		$LFS mkdir -i 0 -c 1 $testdir1 ||
				error "failed to create $testdir1"
	}
	(( $MDSCOUNT > 2 )) && {
		$LFS mkdir -i 2 -c 1 $testdir2 ||
				error "failed to create $testdir2"
	} || {
		$LFS mkdir -i 0 -c 1 $testdir2 ||
				error "failed to create $testdir2"
	}
	change_project -sp $TSTPRJID $testdir
	change_project -sp $TSTPRJID $testdir1
	change_project -sp $TSTPRJID2 $testdir2

	$LFS setstripe $testf -c 1 -i 0 || error "setstripe $testf failed"
	$LFS setstripe $testf1 -c 1 -i 1 || error "setstripe $testf1 failed"
	$LFS setstripe $testf2 -c 1 -i 0 || error "setstripe $testf2 failed"
	change_project -p $TSTPRJID $testf
	change_project -p $TSTPRJID $testf1
	change_project -p $TSTPRJID2 $testf2

	$LFS quota -pv $TSTPRJID $DIR
	$LFS quota -pv $TSTPRJID2 $DIR

	runas -u 0 -g 0 createmany -m ${testdir}/tfile1- $ilim || true
	runas -u 0 -g 0 createmany -m ${testdir}/tfile2- ${ilim/2} || true

	runas -u 0 -g 0 $DD of=$testf count=$blim oflag=direct || true
	runas -u 0 -g 0 $DD of=$testf count=$((blim/2)) \
		seek=$blim oflag=direct || true

	local procf=osd-$mds1_FSTYPE.$FSNAME-*.quota_slave.root_prj_enable
	for ((m = 1; m <= $MDSCOUNT; m++)); do
		do_facet mds$m $LCTL set_param $procf=1
		stack_trap "do_facet mds$m $LCTL set_param $procf=0"
	done

	procf=osd-$ost1_FSTYPE.$FSNAME-*.quota_slave.root_prj_enable
	do_facet ost1 $LCTL set_param $procf=1 ||
		error "enable root quotas for project failed"
	stack_trap "do_facet ost1 $LCTL set_param $procf=0"
	do_facet ost2 $LCTL set_param $procf=1 ||
		error "enable root quotas for project failed"
	stack_trap "do_facet ost2 $LCTL set_param $procf=0"
	lctl get_param osd-*.*.quota_slave.root_prj_enable

	$LFS quota -pv $TSTPRJID $DIR
	$LFS quota -pv $TSTPRJID2 $DIR

	# check that after enabling root_prj_enable,
	# root gets EDQUOT as earlier hit the limit
	(( $MDS1_VERSION >= $(version_code 2.16.57) )) && {
		runas -u 0 -g 0 createmany -m ${testdir1}/tfile- $ilim && {
			$LFS quota -pv $TSTPRJID $DIR
			$LFS quota -pv $TSTPRJID2 $DIR

			quota_error "project" $TSTPRJID "root create success"
		}
	}

	runas -u 0 -g 0 $DD of=$testf1 count=$blim oflag=direct || true
	runas -u 0 -g 0 $DD of=$testf1 count=$((blim/2)) \
		seek=$blim oflag=direct &&
		quota_error "project" $TSTPRJID "root write to project success"

	# check that ROOT still can write to the directories
	# with different PRJID with larger limit
	runas -u 0 -g 0 createmany -m ${testdir2}/tfile1- $ilim || true
	runas -u 0 -g 0 createmany -m ${testdir2}/tfile2- ${ilim/2} ||
		quota_error "project" $TSTPRJID2 "root create to project failed"

	runas -u 0 -g 0 $DD of=$testf2 count=$blim oflag=direct || true
	runas -u 0 -g 0 $DD of=$testf2 count=$((blim/2)) \
		seek=$blim oflag=direct ||
		quota_error "project" $TSTPRJID2 "root write to project failed"

	for ((m = 1; m <= $MDSCOUNT; m++)); do
		do_facet mds$m $LCTL set_param $procf=0
	done

	do_facet ost1 $LCTL set_param $procf=0 ||
		error "disable root quotas for project failed"
	do_facet ost2 $LCTL set_param $procf=0 ||
		error "disable root quotas for project failed"

	if (( $OST1_VERSION >= $(version_code 2.16.50) )); then
		local cmd="do_facet mgs $LCTL get_param -n "
		local adm=$($cmd nodemap.default.admin_nodemap)
		local trs=$($cmd nodemap.default.trusted_nodemap)
		local act=$($cmd nodemap.active)

		do_facet mgs $LCTL nodemap_modify --name default \
			--property admin --value 1
		stack_trap "do_facet mgs $LCTL nodemap_modify --name default \
			--property admin --value $adm"
		do_facet mgs $LCTL nodemap_modify --name default \
			--property trusted --value 1
		stack_trap "do_facet mgs $LCTL nodemap_modify --name default \
			--property trusted --value $trs"
		do_facet mgs $LCTL nodemap_add $nm
		stack_trap "do_facet mgs $LCTL nodemap_del $nm || true"
		do_facet mgs $LCTL nodemap_add_range 	\
			--name $nm --range $client_nid
		do_facet mgs $LCTL nodemap_modify --name $nm \
			--property admin --value 1
		do_facet mgs $LCTL nodemap_modify --name $nm \
			--property trusted --value 1
		# do not set ignore_root_prjquota rbac role
		do_facet mgs $LCTL nodemap_modify --name $nm --property rbac \
			--value file_perms,dne_ops,quota_ops,byfid_ops,chlg_ops
		do_facet mgs $LCTL nodemap_activate 1
		stack_trap "do_facet mgs $LCTL nodemap_activate $act"
		wait_nm_sync active
		wait_nm_sync default admin_nodemap
		wait_nm_sync default trusted_nodemap
		wait_nm_sync $nm admin_nodemap
		wait_nm_sync $nm trusted_nodemap
		wait_nm_sync $nm rbac

		(( $MDS1_VERSION >= $(version_code 2.16.57) )) && {
			runas -u 0 -g 0 createmany -m ${testdir}/tfile3- $ilim &&
			quota_error "project" $TSTPRJID "root should fail"
		}

		runas -u 0 -g 0 $DD of=$testf count=$((limit/2)) \
			seek=$limit oflag=direct &&
			quota_error "project" $TSTPRJID "root write should fail"

		do_facet mgs $LCTL nodemap_activate 0
		wait_nm_sync active
	fi

	(( $MDS1_VERSION >= $(version_code 2.16.57) )) && {
		runas -u 0 -g 0 createmany -m ${testdir}/tfile4- $ilim ||
			quota_error "project" $TSTPRJID "root create failed"
	}

	runas -u 0 -g 0 $DD of=$testf count=$blim seek=$blim oflag=direct ||
		quota_error "project" $TSTPRJID "root write to project failed"

	# cleanup
	cleanup_quota_test

	used=$(getquota -p $TSTPRJID global curspace)
	(( $used == 0 )) || quota_error p $TSTPRJID \
		"project quota isn't released after deletion"
}
run_test 1j "Enable project quota enforcement for root"

LQA_NEW="do_facet mds1 $LCTL lqa new --fsname $FSNAME"
LQA_ADD="do_facet mds1 $LCTL lqa add --fsname $FSNAME"
LQA_REMOVE="do_facet mds1 $LCTL lqa remove --fsname $FSNAME"
LQA_DESTROY="do_facet mds1 $LCTL lqa destroy --fsname $FSNAME"
LQA_LIST="do_facet mds1 $LCTL lqa list --fsname $FSNAME"

# Use this to create a range for an LQA that is suitable for TSTUSR as well
# as for TSTPRJID.
lqa_get_range () {
	local min=$TSTID
	local max=$TSTID

	# Cover TSTID and TSTPRJID with ±100 slack. Do not use min/2:
	# TSTPRJID defaults to 1000, so /2 includes RUNAS_ID/sanityusr (500)
	# and sanityusr1 (501), which can occupy the 20MB LQA hardlimit.
	((TSTID < TSTPRJID)) || min=$TSTPRJID
	((TSTID > TSTPRJID)) || max=$TSTPRJID
	((min > 100)) && min=$((min - 100))
	max=$((max + 100))
	echo "range_min $min, range_max $max"
	eval "$1=$min"
	eval "$2=$max"
}

test_1k() {
	local lqa="lqa1"
	local glbl_limit=1024 # MB
	local hard=20 # MB
	local range_min
	local range_max
	local tfile1="$DIR/$tdir/$tfile-0"

	(( $MDS1_VERSION >= $(version_code 2.17.50) )) ||
		skip "need MDS >= 2.17.50 to support lfs lqa commands"

	setup_quota_test || error "setup quota failed with $?"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	lqa_get_range "range_min" "range_max"

	$LQA_NEW --name $lqa || error "cannot create $lqa"
	stack_trap "$LQA_DESTROY --name $lqa"

	$LQA_ADD --name $lqa --range $range_min-$range_max ||
		error "cannot add range $range_min-$range_max to $lqa"

	# Set quota to the user to notify slaves with the limits. It is required
	# until LQAs start notifying slaves with new limits for all IDs from the
	# range automatically.
	$LFS setquota -u $TSTID -B ${glbl_limit}M $DIR ||
		error "set hard block limit to user $TSTID failed"
	wait_quota_synced ost1 OST0000 usr $TSTID hardlimit $((glbl_limit*1024))

	$LFS setquota -U --lqa $lqa -B ${hard}M $DIR ||
		error "set user quota failed for lqa:$lqa"
	$LFS quota -U --lqa $lqa $DIR
	$LFS quota -a -u -s $range_min -e $range_max $DIR || true

	$LFS setstripe $tfile1 -i 0 -c 1 || error "1: setstripe $tfile1 failed"
	chown $TSTUSR.$TSTUSR $tfile1 || error "1: chown $tfile1 failed"

	test_1_check_write $tfile1 "user" $hard

	rm -f $tfile1
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	$LFS setquota -U --lqa $lqa -B 0 -b 0 $DIR ||
		error "set user quota failed for lqa:$lqa"

	$LFS setquota -g $TSTID -B ${glbl_limit}M $DIR ||
		error "set hard block limit to group $TSTID failed"
	wait_quota_synced ost1 OST0000 grp $TSTID hardlimit $((glbl_limit*1024))

	$LFS setquota -G --lqa $lqa -B ${hard}M $DIR ||
		error "set grp quota failed for lqa:$lqa"
	$LFS quota -G --lqa $lqa $DIR
	$LFS quota -a -g -s $range_min -e $range_max $DIR || true
	$LFS setstripe $tfile1 -i 0 -c 1 || error "2: setstripe $tfile1 failed"
	chown $TSTUSR.$TSTUSR $tfile1 || error "2: chown $tfile1 failed"

	test_1_check_write $tfile1 "group" $hard

	is_project_quota_supported || skip "Project quota is not supported"

	rm -f $tfile1
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	$LFS setquota -G --lqa $lqa -B 0 -b 0 $DIR ||
		error "set group quota failed for lqa:$lqa"

	$LFS setquota -p $TSTPRJID -B ${glbl_limit}M $DIR ||
		error "set hard block limit to project $TSTPRJID failed"
	wait_quota_synced ost1 OST0000 prj $TSTPRJID hardlimit \
		$((glbl_limit*1024))

	$LFS setquota -P --lqa $lqa -B ${hard}M $DIR ||
		error "set project quota failed for lqa:$lqa"
	$LFS quota -P --lqa $lqa $DIR
	$LFS quota -a -p -s $range_min -e $range_max $DIR || true

	$LFS setstripe $tfile1 -i 0 -c 1 || error "3: setstripe $tfile1 failed"
	chown $TSTUSR:$TSTUSR $tfile1 || error "3: chown $tfile1 failed"
	change_project -p $TSTPRJID $tfile1

	test_1_check_write $tfile1 "project" $hard
}
run_test 1k "LQA: Block hard limit (normal use and out of quota)"

test_1l() {
	local tfile2=$MOUNT2/$tdir/$tfile.2
	local tfile1=$DIR/$tdir/$tfile.1
	local qdisk=30 # MB

	(( $MDS1_VERSION >= $(version_code 2.17.50.132) )) ||
		skip "need MDS 2.17.50.132 for LU-19791"
	is_project_quota_supported ||
		skip "skip project quota unsupported"

	mount_client $MOUNT2 || error "mount client2 failed"
	stack_trap "umount_client $MOUNT2"
	setup_quota_test || error "setup quota failed with $?"

	$LFS setstripe -c 1 -i 0 $DIR/$tdir || error "setstripe failed"
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	change_project -sp $TSTPRJID $DIR/$tdir ||
		error "change_project failed"

	# Enable root_prj_enable on MDT0 and OST0
	local procf=osd-$mds1_FSTYPE.$FSNAME-MDT0000.quota_slave.root_prj_enable
	do_facet mds1 $LCTL set_param $procf=1 ||
		error "enable root quota for project failed on mds1"
	stack_trap "do_facet mds1 $LCTL set_param $procf=0"

	procf=osd-$ost1_FSTYPE.$FSNAME-OST0000.quota_slave.root_prj_enable
	do_facet ost1 $LCTL set_param $procf=1 ||
		error "enable root quota for project failed on ost1"
	stack_trap "do_facet ost1 $LCTL set_param $procf=0"

	# Set project quota limit
	$LFS setquota -p $TSTPRJID -b 0 -B ${qdisk}M -i 0 -I 0 $DIR ||
		error "set project quota failed"

	# Fill quota from client 1 using direct IO to guarantee EDQUOT
	$DD of=$tfile1 count=$((qdisk + 10)) oflag=direct &&
		error "succeeded, expect EDQUOT"

	# This write() should return success since pages go to cache
	dd if=/dev/urandom of=$tfile2 bs=1M count=1 ||
		skip "buffered write $tfile2 failed: $?"
	local oldsum=($(md5sum $tfile2))

	# Re-read file to verify data persisted
	cancel_lru_locks osc
	local newsum=($(md5sum $tfile2))
	[[ "$newsum" == "$oldsum" ]] || {
		echo "source file: $oldsum"
		echo "copied file: $newsum"
		cmp -bl $tfile1 $tfile2 | head -1024
		error "old and new files differ"
	}
}
run_test 1l "Async writes should not be rejected by quota with root_prj_enable"

test_1m() {
	local tfile2=$MOUNT2/$tdir/$tfile
	local tfile=$DIR/$tdir/$tfile
	local used
	local fd
	local i

	(( $OST1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need OST >= 2.17.62 for LU-21323"

	check_fallocate_or_skip ost1 alloc # Probe for feature support
	check_set_fallocate_or_skip
	mount_client $MOUNT2 || error "mount client2 failed"
	stack_trap "umount_client $MOUNT2"
	setup_quota_test || error "setup quota failed with $?"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	$LFS setstripe -c 1 -i 0 $DIR/$tdir || error "setstripe failed"
	$RUNAS dd if=/dev/zero of=$tfile bs=1M count=1 oflag=sync ||
		error "dd failed"
	cancel_lru_locks osc

	# the space written above must be charged to the creator
	used=$(getquota -u $TSTUSR global curspace)
	[ "$used" -ge 1000 ] || error "1MiB not charged to $TSTUSR: $used KB"

	# Open the file on this mount so that the inode attributes are cached.
	# The chown will be done from the second mount and does not update the
	# attributes cached in this mount.
	exec {fd}<>$tfile || error "open $tfile failed"
	stack_trap "exec $fd<&-" EXIT

	chown $TSTID2:$TSTID2 $tfile2 || error "chown $tfile2 failed"

	# Wait the new owner to be synced to the OST
	for i in $(seq 1 60); do
		used=$(getquota -u $TSTUSR global curspace)
		[ -n "$used" ] && [ "$used" -eq 0 ] && break
		sleep 1
	done
	[ -n "$used" ] && [ "$used" -eq 0 ] ||
		error "chown not propagated to the OST: $used KB still used"

	# fallocate through the stale fd: opening the /proc/<pid>/fd path jumps
	# to the same cached inode without revalidating its attributes, so the
	# OST_FALLOCATE RPC still carries the old owner ids
	fallocate -l 21MiB /proc/$BASHPID/fd/$fd || error "fallocate failed"
	exec {fd}<&-

	used=$(getquota -u $TSTUSR global curspace)
	[ "$used" -lt 5000 ] || quota_error u $TSTUSR \
		"stale fallocate charged the old owner: $used KB"

	used=$(getquota -u $TSTUSR2 global curspace)
	[ "$used" -ge 20000 ] || quota_error u $TSTUSR2 \
		"new owner not charged: $used KB"
}
run_test 1m "fallocate via stale fd should charge quota on new owner"

# test inode hardlimit
test_2() {
	local testfile="$DIR/$tdir/$tfile-0"
	local least_qunit=$(do_facet mds1 $LCTL get_param -n \
		qmt.$FSNAME-QMT0000.md-0x0.info |
		sed -e 's/least qunit/least_qunit/' |
		awk '/least_qunit/{ print $2 }')
	local limit

	[ "$SLOW" = "no" ] && limit=$((least_qunit * 2)) ||
		limit=$((least_qunit * 1024))
	echo "least_qunit: '$least_qunit', limit: '$limit'"

	local free_inodes=$(mdt_free_inodes 0)
	echo "$free_inodes free inodes on master MDT"
	[ $free_inodes -lt $limit ] &&
		skip "not enough free inodes $free_inodes required $limit"

	setup_quota_test || error "setup quota failed with $?"

	# enable mdt quota
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"

	# test for user
	log "User quota (inode hardlimit:$limit files)"
	$LFS setquota -u $TSTUSR -b 0 -B 0 -i 0 -I $limit $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curinodes)
	[ $used -ne 0 ] && error "Used inodes($used) for user $TSTUSR isn't 0."

	log "Create $((limit - least_qunit)) files ..."
	$RUNAS createmany -m ${testfile} $((limit - least_qunit)) ||
		quota_error u $TSTUSR "user create failure, but expect success"
	# it is ok, if it fails on the last qunit
	$RUNAS createmany -m ${testfile}_yyy $least_qunit || true
	log "Create out of file quota ..."
	$RUNAS touch ${testfile}_xxx &&
		quota_error u $TSTUSR "user create success, but expect EDQUOT"

	# cleanup
	unlinkmany ${testfile} $((limit - least_qunit)) ||
		error "unlinkmany $testfile failed"
	# if 2nd createmany got EDQUOT, not all of nodes would be created
	unlinkmany ${testfile}_yyy $least_qunit || true
	rm -f ${testfile}_xxx
	wait_delete_completed

	used=$(getquota -u $TSTUSR global curinodes)
	[ $used -ne 0 ] && quota_error u $TSTUSR \
		"user quota isn't released after deletion"
	resetquota -u $TSTUSR

	# test for group
	log "--------------------------------------"
	log "Group quota (inode hardlimit:$limit files)"
	$LFS setquota -g $TSTUSR -b 0 -B 0 -i 0 -I $limit $DIR ||
		error "set group quota failed"

	testfile=$DIR/$tdir/$tfile-1
	# make sure the system is clean
	used=$(getquota -g $TSTUSR global curinodes)
	[ $used -ne 0 ] && error "Used inodes($used) for group $TSTUSR isn't 0."

	log "Create $limit files ..."
	$RUNAS createmany -m ${testfile} $((limit - least_qunit)) ||
		quota_error g $TSTUSR "group create failure, but expect success"
	$RUNAS createmany -m ${testfile}_yyy $least_qunit ||
	log "Create out of file quota ..."
	$RUNAS touch ${testfile}_xxx &&
		quota_error g $TSTUSR "group create success, but expect EDQUOT"

	# cleanup
	unlinkmany ${testfile} $((limit - least_qunit)) ||
		error "unlinkmany $testfile failed"
	unlinkmany ${testfile}_yyy $least_qunit || true
	rm -f ${testfile}_xxx
	wait_delete_completed

	used=$(getquota -g $TSTUSR global curinodes)
	[ $used -ne 0 ] && quota_error g $TSTUSR \
		"user quota isn't released after deletion"

	resetquota -g $TSTUSR
	! is_project_quota_supported &&
		echo "Skip project quota is not supported" && return 0

	# test for project
	log "--------------------------------------"
	log "Project quota (inode hardlimit:$limit files)"
	$LFS setquota -p $TSTPRJID -b 0 -B 0 -i 0 -I $limit $DIR ||
		error "set project quota failed"

	testfile=$DIR/$tdir/$tfile-1
	# make sure the system is clean
	used=$(getquota -p $TSTPRJID global curinodes)
	[ $used -ne 0 ] &&
		error "Used inodes($used) for project $TSTPRJID isn't 0"

	change_project -sp $TSTPRJID $DIR/$tdir
	log "Create $limit files ..."
	$RUNAS createmany -m ${testfile} $((limit-least_qunit)) ||
		quota_error p $TSTPRJID \
			"project create fail, but expect success"
	$RUNAS createmany -m ${testfile}_yyy $least_qunit || true
	log "Create out of file quota ..."
	$RUNAS touch ${testfile}_xxx && quota_error p $TSTPRJID \
		"project create success, but expect EDQUOT"
	change_project -C $DIR/$tdir

	cleanup_quota_test
	used=$(getquota -p $TSTPRJID global curinodes)
	[ $used -eq 0 ] || quota_error p $TSTPRJID \
		"project quota isn't released after deletion"

}
run_test 2 "File hard limit (normal use and out of quota)"

test_block_soft() {
	local testfile=$1
	local grace=$2
	local limit=$3
	local OFFSET=0
	local qtype=$4
	local pool=$5
	local lqa=$6
	local soft_limit=$(do_facet $SINGLEMDS $LCTL get_param -n \
		qmt.$FSNAME-QMT0000.dt-0x0.soft_least_qunit)

	setup_quota_test

	$LFS setstripe $testfile -c 1 -i 0
	chown $TSTUSR.$TSTUSR $testfile
	[[ $qtype == [pP] ]] && is_project_quota_supported &&
		change_project -p $TSTPRJID $testfile

	echo "Write up to soft limit"
	$RUNAS $DD of=$testfile count=$limit ||
		quota_error a $TSTUSR "write failure, but expect success"
	OFFSET=$((limit * 1024))
	cancel_lru_locks osc

	echo "Write to exceed soft limit"
	$RUNAS $DD of=$testfile bs=1K count=10 seek=$OFFSET ||
		quota_error a $TSTUSR "write failure, but expect success"
	OFFSET=$((OFFSET + 1024)) # make sure we don't write to same block
	cancel_lru_locks osc

	echo "mmap write when over soft limit"
	$RUNAS $MULTIOP $testfile.mmap OT40960SMW ||
		quota_error a $TSTUSR "mmap write failure, but expect success"
	cancel_lru_locks osc

	$SHOW_QUOTA_USER
	$SHOW_QUOTA_GROUP
	$SHOW_QUOTA_PROJID
	$SHOW_QUOTA_INFO_USER
	$SHOW_QUOTA_INFO_GROUP
	$SHOW_QUOTA_INFO_PROJID

	echo "Write before timer goes off"
	$RUNAS $DD of=$testfile bs=1K count=10 seek=$OFFSET ||
		quota_error a $TSTUSR "write failure, but expect success"
	OFFSET=$((OFFSET + 1024))
	cancel_lru_locks osc

	wait_grace_time "$qtype" "block" "$pool" "$lqa"

	$SHOW_QUOTA_USER
	$SHOW_QUOTA_GROUP
	$SHOW_QUOTA_PROJID
	$SHOW_QUOTA_INFO_USER
	$SHOW_QUOTA_INFO_GROUP
	$SHOW_QUOTA_INFO_PROJID

	log "Write after timer goes off"
	# maybe cache write, ignore.
	# write up to soft least quint to consume all
	# possible slave granted space.
	$RUNAS $DD of=$testfile bs=1K count=$soft_limit seek=$OFFSET || true
	OFFSET=$((OFFSET + soft_limit))
	cancel_lru_locks osc
	log "Write after cancel lru locks"
	$RUNAS $DD of=$testfile bs=1K count=10 seek=$OFFSET &&
		quota_error a $TSTUSR "write success, but expect EDQUOT"

	$SHOW_QUOTA_USER
	$SHOW_QUOTA_GROUP
	$SHOW_QUOTA_PROJID
	$SHOW_QUOTA_INFO_USER
	$SHOW_QUOTA_INFO_GROUP
	$SHOW_QUOTA_INFO_PROJID

	echo "Unlink file to stop timer"
	rm -f $testfile
	wait_delete_completed
	sync_all_data || true

	$SHOW_QUOTA_USER
	$SHOW_QUOTA_GROUP
	$SHOW_QUOTA_PROJID
	$SHOW_QUOTA_INFO_USER
	$SHOW_QUOTA_INFO_GROUP
	$SHOW_QUOTA_INFO_PROJID

	$LFS setstripe $testfile -c 1 -i 0
	chown $TSTUSR.$TSTUSR $testfile
	[[ $qtype == [pP] ]] && change_project -p $TSTPRJID $testfile

	echo "Write ..."
	$RUNAS $DD of=$testfile count=$limit ||
		quota_error a $TSTUSR "write failure, but expect success"
	# cleanup
	cleanup_quota_test
}

# block soft limit
test_3a() {
	local grace=20 # seconds
	if [ $(facet_fstype $SINGLEMDS) = "zfs" ]; then
	    grace=60
	fi
	local testfile=$DIR/$tdir/$tfile-0

	# get minimum soft qunit size
	local limit=$(( $(do_facet $SINGLEMDS $LCTL get_param -n \
		qmt.$FSNAME-QMT0000.dt-0x0.soft_least_qunit) / 1024 ))

	set_ost_qtype $QTYPE || error "enable ost quota failed"
	set_max_dirty_mb 1

	echo "User quota (soft limit:$limit MB  grace:$grace seconds)"
	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	$LFS setquota -t -u --block-grace $grace --inode-grace \
		$MAX_IQ_TIME $DIR || error "set user grace time failed"
	$LFS setquota -u $TSTUSR -b ${limit}M -B 0 -i 0 -I 0 $DIR ||
		error "set user quota failed"

	test_block_soft $testfile $grace $limit "u"

	if [[ $SLOW == yes ]]; then
		echo "Group quota (soft limit:$limit MB  grace:$grace seconds)"
		testfile=$DIR/$tdir/$tfile-1
		# make sure the system is clean
		used=$(getquota -g $TSTUSR global curspace)
		[ $used -ne 0 ] &&
			error "Used space($used) for group $TSTUSR isn't 0."

		$LFS setquota -t -g --block-grace $grace --inode-grace \
			$MAX_IQ_TIME $DIR || error "set group grace time failed"
		$LFS setquota -g $TSTUSR -b ${limit}M -B 0 -i 0 -I 0 $DIR ||
			error "set group quota failed"

		test_block_soft $testfile $grace $limit "g"
	fi

	if is_project_quota_supported; then
		echo "Project quota (soft limit:$limit MB  grace:$grace sec)"
		testfile=$DIR/$tdir/$tfile-2
		# make sure the system is clean
		used=$(getquota -p $TSTPRJID global curspace)
		[ $used -ne 0 ] && error \
			"Used space($used) for project $TSTPRJID isn't 0."

		$LFS setquota -t -p --block-grace $grace --inode-grace \
			$MAX_IQ_TIME $DIR ||
				error "set project grace time failed"
		$LFS setquota -p $TSTPRJID -b ${limit}M -B 0 -i 0 -I 0 \
			$DIR || error "set project quota failed"

		test_block_soft $testfile $grace $limit "p"
		resetquota -p $TSTPRJID
		$LFS setquota -t -p --block-grace $MAX_DQ_TIME --inode-grace \
			$MAX_IQ_TIME $DIR ||
				error "restore project grace time failed"
	fi

	# cleanup
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore user grace time failed"
	$LFS setquota -t -g --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore group grace time failed"
}
run_test 3a "Block soft limit (start timer, timer goes off, stop timer)"

test_3b() {
	local grace=20 # seconds
	local qpool="qpool1"
	if [ $(facet_fstype $SINGLEMDS) = "zfs" ]; then
		grace=60
	fi
	local testfile=$DIR/$tdir/$tfile-0

	mds_supports_qp
	# get minimum soft qunit size
	local limit=$(( $(do_facet $SINGLEMDS $LCTL get_param -n \
		qmt.$FSNAME-QMT0000.dt-0x0.soft_least_qunit) / 1024 ))
	local glbl_limit=$((2*limit))
	local glbl_grace=$((2*grace))
	echo "limit $limit glbl_limit $glbl_limit"
	echo "grace $grace glbl_grace $glbl_grace"

	set_ost_qtype $QTYPE || error "enable ost quota failed"
	set_max_dirty_mb 1

	echo "User quota in $qpool(soft limit:$limit MB  grace:$grace seconds)"
	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 1 ||
		error "pool_add_targets failed"

	$LFS setquota -t -u --block-grace $glbl_grace --inode-grace \
		$MAX_IQ_TIME $DIR || error "set user grace time failed"
	$LFS setquota -t -u --block-grace $grace \
		--pool $qpool $DIR || error "set user grace time failed"

	$LFS setquota -u $TSTUSR -b ${glbl_limit}M -B 0 -i 0 -I 0 $DIR ||
		error "set user quota failed"
	$LFS setquota -u $TSTUSR -b ${limit}M -B 0 --pool $qpool $DIR ||
		error "set user quota failed"

	test_block_soft $testfile $grace $limit "u" $qpool

	if [[ $SLOW == yes ]]; then
		echo "Group quota in $qpool(soft:$limit MB  grace:$grace sec)"
		testfile=$DIR/$tdir/$tfile-1
		# make sure the system is clean
		used=$(getquota -g $TSTUSR global curspace)
		[ $used -ne 0 ] &&
			error "Used space($used) for group $TSTUSR isn't 0."

		$LFS setquota -t -g --block-grace $glbl_grace --inode-grace \
			$MAX_IQ_TIME $DIR || error "set group grace time failed"
		$LFS setquota -t -g --block-grace $grace \
			--pool $qpool $DIR ||
				error "set group grace time failed"

		$LFS setquota -g $TSTUSR -b ${glbl_limit}M -B 0 -i 0 -I 0 \
			$DIR || error "set group quota failed"
		$LFS setquota -g $TSTUSR -b ${limit}M -B 0 --pool $qpool $DIR ||
			error "set group quota failed"

		test_block_soft $testfile $grace $limit "g" $qpool
	fi

	if is_project_quota_supported; then
		echo "Project quota in $qpool(soft:$limit MB  grace:$grace sec)"
		testfile=$DIR/$tdir/$tfile-2
		# make sure the system is clean
		used=$(getquota -p $TSTPRJID global curspace)
		[ $used -ne 0 ] && error \
			"Used space($used) for project $TSTPRJID isn't 0."

		$LFS setquota -t -p --block-grace $glbl_grace --inode-grace \
			$MAX_IQ_TIME $DIR ||
				error "set project grace time failed"
		$LFS setquota -t -p --block-grace $grace \
			--pool $qpool $DIR ||
				error "set project grace time failed"

		$LFS setquota -p $TSTPRJID -b ${glbl_limit}M -B 0 -i 0 -I 0 \
			$DIR || error "set project quota failed"
		$LFS setquota -p $TSTPRJID -b ${limit}M -B 0 \
			--pool $qpool $DIR || error "set project quota failed"

		test_block_soft $testfile $grace $limit "p" $qpool
		resetquota -p $TSTPRJID
		$LFS setquota -t -p --block-grace $MAX_DQ_TIME --inode-grace \
			$MAX_IQ_TIME $DIR ||
				error "restore project grace time failed"
		$LFS setquota -t -p --block-grace $MAX_DQ_TIME --pool $qpool \
			$DIR ||	error "set project grace time failed"
	fi

	# cleanup
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore user grace time failed"
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME \
		--pool $qpool $DIR || error "restore user grace time failed"
	$LFS setquota -t -g --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore group grace time failed"
	$LFS setquota -t -g --block-grace $MAX_DQ_TIME \
		--pool $qpool $DIR || error "restore group grace time failed"
}
run_test 3b "Quota pools: Block soft limit (start timer, expires, stop timer)"

test_3c() {
	local grace=20 # seconds
	local qpool="qpool1"
	local qpool2="qpool2"
	if [ $(facet_fstype $SINGLEMDS) = "zfs" ]; then
		grace=60
	fi
	local testfile=$DIR/$tdir/$tfile-0

	mds_supports_qp
	# get minimum soft qunit size
	local limit=$(( $(do_facet $SINGLEMDS $LCTL get_param -n \
		qmt.$FSNAME-QMT0000.dt-0x0.soft_least_qunit) / 1024 ))
	local limit2=$((limit+4))
	local glbl_limit=$((limit+8))
	local grace1=$((grace+10))
	local grace2=$grace
	local glbl_grace=$((grace+20))
	echo "limit $limit limit2 $limit2 glbl_limit $glbl_limit"
	echo "grace1 $grace1 grace2 $grace2 glbl_grace $glbl_grace"

	set_ost_qtype $QTYPE || error "enable ost quota failed"
	set_max_dirty_mb 1

	echo "User quota in qpool2(soft:$limit2 MB grace:$grace2 seconds)"
	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 1 ||
		error "pool_add_targets failed"

	pool_add $qpool2 || error "pool_add failed"
	pool_add_targets $qpool2 0 1 ||
		error "pool_add_targets failed"

	$LFS setquota -t -u --block-grace $glbl_grace --inode-grace \
		$MAX_IQ_TIME $DIR || error "set user grace time failed"
	$LFS setquota -t -u --block-grace $grace1 \
		--pool $qpool $DIR || error "set user grace time failed"
	$LFS setquota -t -u --block-grace $grace2 \
		--pool $qpool2 $DIR || error "set user grace time failed"

	$LFS setquota -u $TSTUSR -b ${glbl_limit}M -B 0 -i 0 -I 0 $DIR ||
		error "set user quota failed"
	$LFS setquota -u $TSTUSR -b ${limit}M -B 0 --pool $qpool $DIR ||
		error "set user quota failed"
	# qpool has minimum soft limit, but its grace is greater than
	# the grace period of qpool2. Thus write shouldn't fail when
	# hit qpool soft limit - only when reaches up qpool2 limit
	# after grace2 seconds.
	$LFS setquota -u $TSTUSR -b ${limit2}M -B 0 --pool $qpool2 $DIR ||
		error "set user quota failed"

	test_block_soft $testfile $grace2 $limit2 "u" $qpool2

	# cleanup
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore user grace time failed"
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME \
		--pool $qpool $DIR || error "restore user grace time failed"
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME \
		--pool $qpool2 $DIR || error "restore user grace time failed"
}
run_test 3c "Quota pools: check block soft limit on different pools"

test_3d() {
	local grace=20 # seconds
	local lqa="lqa1"
	local range_min
	local range_max
	local testfile=$DIR/$tdir/$tfile-0

	(( MDS1_VERSION >= $(version_code 2.17.61.2) )) ||
		skip "need MDS >= 2.17.61.2 to set grace timeout for LQA"

	# get minimum soft qunit size
	local limit=$(( $(do_facet $SINGLEMDS $LCTL get_param -n \
		qmt.$FSNAME-QMT0000.dt-0x0.soft_least_qunit) / 1024 ))
	[ "$mds1_FSTYPE" = zfs ] && grace=60
	local glbl_limit=$((2*limit))
	local glbl_grace=$((2*grace))
	echo "limit $limit glbl_limit $glbl_limit"
	echo "grace $grace glbl_grace $glbl_grace"

	set_ost_qtype $QTYPE || error "enable ost quota failed"
	set_max_dirty_mb 1

	echo "User quota in $lqa(soft limit:$limit MB  grace:$grace seconds)"
	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	$LQA_NEW --name $lqa || error "cannot create $lqa"
	stack_trap "$LQA_DESTROY --name $lqa"
	lqa_get_range "range_min" "range_max"
	$LQA_ADD --name $lqa --range $range_min-$range_max ||
		error "cannot add range $range_min-$range_max to $lqa"

	$LFS setquota -t -u --block-grace $glbl_grace --inode-grace \
		$MAX_IQ_TIME $DIR || error "set user grace time failed"
	$LFS setquota -t -u --block-grace $grace --lqa $lqa $DIR ||
		error "LQA:$lqa: set user grace time failed"

	$LFS setquota -u $TSTUSR -b ${glbl_limit}M -B 0 -i 0 -I 0 $DIR ||
		error "set user quota failed"
	$LFS setquota -U -b ${limit}M -B 0 --lqa $lqa $DIR ||
		error "LQA:$lqa: set user quota failed"

	$LFS quota -U --lqa $lqa $DIR

	test_block_soft $testfile $grace $limit "U" "" $lqa

	$LFS setquota -U -b 0 -B 0 --lqa $lqa $DIR ||
		error "LQA:$lqa: cleanup user quota failed"

	echo "Group quota in $lqa(soft limit:$limit MB  grace:$grace seconds)"
	testfile=$DIR/$tdir/$tfile-1
	# make sure the system is clean
	used=$(getquota -g $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for group $TSTUSR isn't 0."

	$LFS setquota -t -g --block-grace $glbl_grace --inode-grace \
		$MAX_IQ_TIME $DIR || error "set group grace time failed"
	$LFS setquota -t -g --block-grace $grace --lqa $lqa $DIR ||
		error "LQA:$lqa: set group grace time failed"

	$LFS setquota -g $TSTUSR -b ${glbl_limit}M -B 0 -i 0 -I 0 $DIR ||
		error "set group quota failed"
	$LFS setquota -G -b ${limit}M -B 0 --lqa $lqa $DIR ||
		error "LQA:$lqa: set group quota failed"

	test_block_soft $testfile $grace $limit "G" "" $lqa

	$LFS setquota -G -b 0 -B 0 --lqa $lqa $DIR ||
		error "LQA:$lqa: cleanup group quota failed"

	if is_project_quota_supported; then
		echo "Project quota in $lqa(soft:$limit MB  grace:$grace sec)"
		testfile=$DIR/$tdir/$tfile-2
		# make sure the system is clean
		used=$(getquota -p $TSTPRJID global curspace)
		[ $used -ne 0 ] && error \
			"Used space($used) for project $TSTPRJID isn't 0."

		$LFS setquota -t -p --block-grace $glbl_grace --inode-grace \
			$MAX_IQ_TIME $DIR ||
				error "set project grace time failed"
		$LFS setquota -t -p --block-grace $grace --lqa $lqa $DIR ||
			error "LQA:$lqa: set project grace time failed"

		$LFS setquota -p $TSTPRJID -b ${glbl_limit}M -B 0 -i 0 -I 0 \
			$DIR || error "set project quota failed"
		$LFS setquota -P -b ${limit}M -B 0 --lqa $lqa $DIR ||
			error "LQA:$lqa: set project quota failed"

		test_block_soft $testfile $grace $limit "P" "" $lqa
		$LFS setquota -t -p --block-grace $MAX_DQ_TIME --inode-grace \
			$MAX_IQ_TIME $DIR ||
				error "restore project grace time failed"
	fi

	# cleanup
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore user grace time failed"
	$LFS setquota -t -g --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore group grace time failed"
}
run_test 3d "LQA: Block soft limit (start timer, expires, stop timer)"

test_file_soft() {
	local TESTFILE=$1
	local LIMIT=$2
	local grace=$3
	local qtype=$4
	local lqa=$5
	local SOFT_LIMIT=$(do_facet $SINGLEMDS $LCTL get_param -n \
		qmt.$FSNAME-QMT0000.md-0x0.soft_least_qunit)

	setup_quota_test
	$LFS setstripe -c 1 -i 0 $DIR/$tdir || error "setstripe failed"
	is_project_quota_supported && change_project -sp $TSTPRJID $DIR/$tdir

	echo "Create files to exceed soft limit"
	$RUNAS createmany -m ${TESTFILE}_ $((LIMIT + 1)) ||
		quota_error a $TSTUSR "create failure, but expect success"
	local trigger_time=$(date +%s)

	do_facet mds1 $LCTL set_param -n osd*.*MDT0000.force_sync=1

	local cur_time=$(date +%s)
	[ $(($cur_time - $trigger_time)) -ge $grace ] &&
		error "Passed grace time $grace, $trigger_time, $cur_time"
	echo "========= Passed grace time $grace, $trigger_time, $cur_time"

	echo "Create file before timer goes off"
	$RUNAS touch ${TESTFILE}_before ||
		quota_error a $TSTUSR "failed create before timer expired," \
			"but expect success. $trigger_time, $cur_time"
	do_facet mds1 $LCTL set_param -n osd*.*MDT0000.force_sync=1

	wait_grace_time $qtype "file" "" "$lqa"

	$SHOW_QUOTA_USER
	$SHOW_QUOTA_GROUP
	$SHOW_QUOTA_PROJID
	$SHOW_QUOTA_INFO_USER
	$SHOW_QUOTA_INFO_GROUP
	$SHOW_QUOTA_INFO_PROJID

	echo "Create file after timer goes off"
	# exceed least soft limit is possible
	$RUNAS createmany -m ${TESTFILE}_after_3 $((SOFT_LIMIT + 1)) &&
		quota_error a $TSTUSR "create after timer expired," \
			"but expect EDQUOT"
	do_facet mds1 $LCTL set_param -n osd*.*MDT0000.force_sync=1

	$SHOW_QUOTA_USER
	$SHOW_QUOTA_GROUP
	$SHOW_QUOTA_PROJID
	$SHOW_QUOTA_INFO_USER
	$SHOW_QUOTA_INFO_GROUP
	$SHOW_QUOTA_INFO_PROJID

	echo "Unlink files to stop timer"
	find $(dirname $TESTFILE) -name "$(basename ${TESTFILE})*" | xargs rm -f
	wait_delete_completed

	echo "Create file"
	$RUNAS touch ${TESTFILE}_xxx ||
		quota_error a $TSTUSR "touch after timer stop failure," \
			"but expect success"
	do_facet mds1 $LCTL set_param -n osd*.*MDT0000.force_sync=1

	# cleanup
	cleanup_quota_test
}

# file soft limit
test_4a() {
	local LIMIT=$(do_facet $SINGLEMDS $LCTL get_param -n \
		qmt.$FSNAME-QMT0000.md-0x0.soft_least_qunit)
	local TESTFILE=$DIR/$tdir/$tfile-0
	local GRACE=12

	[ "$mds1_FSTYPE" = zfs ] && GRACE=20
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"

	echo "User quota (soft limit:$LIMIT files  grace:$GRACE seconds)"
	# make sure the system is clean
	local USED=$(getquota -u $TSTUSR global curinodes)
	[ $USED -ne 0 ] && error "Used space($USED) for user $TSTUSR isn't 0."

	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace \
		$GRACE $DIR || error "set user grace time failed"
	$LFS setquota -u $TSTUSR -b 0 -B 0 -i $LIMIT -I 0 $DIR ||
		error "set user quota failed"

	test_file_soft $TESTFILE $LIMIT $GRACE "u"

	echo "Group quota (soft limit:$LIMIT files  grace:$GRACE seconds)"
	# make sure the system is clean
	USED=$(getquota -g $TSTUSR global curinodes)
	[ $USED -ne 0 ] && error "Used space($USED) for group $TSTUSR isn't 0."

	$LFS setquota -t -g --block-grace $MAX_DQ_TIME --inode-grace \
		$GRACE $DIR || error "set group grace time failed"
	$LFS setquota -g $TSTUSR -b 0 -B 0 -i $LIMIT -I 0 $DIR ||
		error "set group quota failed"
	TESTFILE=$DIR/$tdir/$tfile-1

	test_file_soft $TESTFILE $LIMIT $GRACE "g"

	if is_project_quota_supported; then
		echo "Project quota (soft limit:$LIMIT files grace:$GRACE sec)"
		# make sure the system is clean
		USED=$(getquota -p $TSTPRJID global curinodes)
		[ $USED -ne 0 ] && error \
			"Used space($USED) for project $TSTPRJID isn't 0."

		$LFS setquota -t -p --block-grace $MAX_DQ_TIME --inode-grace \
			$GRACE $DIR || error "set project grace time failed"
		$LFS setquota -p $TSTPRJID -b 0 -B 0 -i $LIMIT -I 0 $DIR ||
			error "set project quota failed"

		TESTFILE=$DIR/$tdir/$tfile-1
		# one less than limit, because of parent directory included.
		test_file_soft $TESTFILE $((LIMIT-1)) $GRACE "p"
		resetquota -p $TSTPRJID
		$LFS setquota -t -p --block-grace $MAX_DQ_TIME --inode-grace \
			$MAX_IQ_TIME $DIR ||
				error "restore project grace time failed"
	fi

	# cleanup
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore user grace time failed"
	$LFS setquota -t -g --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore group grace time failed"
}
run_test 4a "File soft limit (start timer, timer goes off, stop timer)"

test_4b() {
	local GR_STR1="1w3d"
	local GR_STR2="1000s"
	local GR_STR3="5s"
	local GR_STR4="1w2d3h4m5s"
	local GR_STR5="5c"
	local GR_STR6="18446744073709551615"
	local GR_STR7="-1"

	wait_delete_completed

	# test of valid grace strings handling
	echo "Valid grace strings test"
	$LFS setquota -t -u --block-grace $GR_STR1 --inode-grace \
		$GR_STR2 $DIR || error "set user grace time failed"
	$LFS quota -u -t $DIR | grep "Block grace time: $GR_STR1"
	$LFS setquota -t -g --block-grace $GR_STR3 --inode-grace \
		$GR_STR4 $DIR || error "set group grace time quota failed"
	$LFS quota -g -t $DIR | grep "Inode grace time: $GR_STR4"

	# test of invalid grace strings handling
	echo "  Invalid grace strings test"
	! $LFS setquota -t -u --block-grace $GR_STR4 --inode-grace $GR_STR5 $DIR
	! $LFS setquota -t -g --block-grace $GR_STR4 --inode-grace $GR_STR6 $DIR
	! $LFS setquota -t -g --block-grace $GR_STR4 --inode-grace \
		$GR_STR7 $DIR

	# cleanup
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore user grace time failed"
	$LFS setquota -t -g --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore group grace time failed"
}
run_test 4b "Grace time strings handling"

test_4c() {
	local limit=$(do_facet $SINGLEMDS $LCTL get_param -n \
		qmt.$FSNAME-QMT0000.md-0x0.soft_least_qunit)
	local testf=$DIR/$tdir/$tfile-0
	local lqa="lqa1"
	local range_min
	local range_max
	local grace=12

	(( MDS1_VERSION >= $(version_code 2.17.61.2) )) ||
		skip "need MDS >= 2.17.61.2 to set grace timeout for LQA"

	[ "$mds1_FSTYPE" = zfs ] && grace=20
	local glbl_limit=$((2*limit))
	local glbl_grace=$((2*grace))
	echo "limit $limit glbl_limit $glbl_limit"
	echo "grace $grace glbl_grace $glbl_grace"

	set_mdt_qtype $QTYPE || error "enable mdt quota failed"

	echo "User quota (soft limit:$limit files  grace:$grace seconds)"
	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curinodes)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	$LQA_NEW --name $lqa || error "cannot create $lqa"
	stack_trap "$LQA_DESTROY --name $lqa"
	lqa_get_range "range_min" "range_max"
	$LQA_ADD --name $lqa --range $range_min-$range_max ||
		error "cannot add range $range_min-$range_max to $lqa"

	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace \
		$glbl_grace $DIR || error "set user grace time failed"
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace $grace \
		--lqa $lqa $DIR || error "LQA:$lqa: set user grace time failed"

	$LFS setquota -u $TSTUSR -b 0 -B 0 -i $glbl_limit -I 0 $DIR ||
		error "set user quota failed"
	$LFS setquota -U -i $limit -I 0 --lqa $lqa $DIR ||
		error "LQA:$lqa: set user quota failed"

	test_file_soft $testf $limit $grace "U" $lqa
	$LFS setquota -U -i 0 -I 0 --lqa $lqa $DIR ||
		error "LQA:$lqa: cleanup user quota failed"

	echo "Group quota (soft limit:$limit files  grace:$grace seconds)"
	# make sure the system is clean
	used=$(getquota -g $TSTUSR global curinodes)
	[ $used -ne 0 ] && error "Used space($used) for group $TSTUSR isn't 0."

	$LFS setquota -t -g --block-grace $MAX_DQ_TIME --inode-grace \
		$glbl_grace $DIR || error "set group grace time failed"
	$LFS setquota -t -g --block-grace $MAX_DQ_TIME --inode-grace $grace \
		--lqa $lqa $DIR || error "LQA:$lqa: set group grace time failed"

	$LFS setquota -g $TSTUSR -b 0 -B 0 -i $glbl_limit -I 0 $DIR ||
		error "set group quota failed"
	$LFS setquota -G -i $limit -I 0 --lqa $lqa $DIR ||
		error "LQA:$lqa: set group quota failed"

	testf=$DIR/$tdir/$tfile-1

	test_file_soft $testf $limit $grace "G" $lqa
	$LFS setquota -G -i 0 -I 0 --lqa $lqa $DIR ||
		error "LQA:$lqa: cleanup group quota failed"

	if is_project_quota_supported; then
		echo "Project quota (soft limit:$limit files grace:$grace sec)"
		# make sure the system is clean
		used=$(getquota -p $TSTPRJID global curinodes)
		[ $used -ne 0 ] && error \
			"Used space($used) for project $TSTPRJID isn't 0."

		$LFS setquota -t -p --block-grace $MAX_DQ_TIME --inode-grace \
			$glbl_grace $DIR || error "set proj grace time failed"
		$LFS setquota -t -p --block-grace $MAX_DQ_TIME --inode-grace \
			$grace --lqa $lqa $DIR ||
				error "LQA:$lqa: set proj grace time failed"

		$LFS setquota -p $TSTPRJID -b 0 -B 0 -i $glbl_limit -I 0 $DIR ||
			error "set project quota failed"
		$LFS setquota -P -i $limit -I 0 --lqa $lqa $DIR ||
			error "LQA:$lqa: set proj quota failed"

		testf=$DIR/$tdir/$tfile-1
		# one less than limit, because of parent directory included.
		test_file_soft $testf $((limit-1)) $grace "P" $lqa
		resetquota -p $TSTPRJID
		$LFS setquota -t -p --block-grace $MAX_DQ_TIME --inode-grace \
			$MAX_IQ_TIME $DIR ||
				error "restore project grace time failed"
	fi

	# cleanup
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore user grace time failed"
	$LFS setquota -t -g --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore group grace time failed"
}
run_test 4c "LQA: File soft limit (start timer, timer goes off, stop timer)"

# chown & chgrp (chown & chgrp successfully even out of block/file quota)
test_5() {
	local blimit=10 # MB
	local ilimit=1024 # inodes

	setup_quota_test || error "setup quota failed with $?"

	set_mdt_qtype $QTYPE || error "enable mdt quota failed"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	echo "Set quota limit (0 ${blimit}M 0 $ilimit) for $TSTUSR.$TSTUSR"
	$LFS setquota -u $TSTUSR -b 0 -B ${blimit}M -i 0 -I $ilimit $DIR ||
		error "set user quota failed"
	$LFS setquota -g $TSTUSR -b 0 -B ${blimit}M -i 0 -I $ilimit $DIR ||
		error "set group quota failed"
	if is_project_quota_supported; then
		$LFS setquota -p $TSTPRJID -b 0 -B ${blimit}M -i 0 \
			-I $ilimit $DIR || error "set project quota failed"
	fi

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curinodes)
	(( $used == 0 )) || error "Used inode($used) for user $TSTUSR isn't 0."
	used=$(getquota -g $TSTUSR global curinodes)
	(( $used == 0 )) || error "Used inode($used) for group $TSTUSR isn't 0."
	used=$(getquota -u $TSTUSR global curspace)
	(( $used == 0 )) || error "Used block($used) for user $TSTUSR isn't 0."
	used=$(getquota -g $TSTUSR global curspace)
	(( $used == 0 )) || error "Used block($used) for group $TSTUSR isn't 0."
	if is_project_quota_supported; then
		used=$(getquota -p $TSTPRJID global curinodes)
		(( $used == 0 )) ||
			error "Used inode($used) for project $TSTPRJID isn't 0."
		used=$(getquota -p $TSTPRJID global curspace)
		(( $used == 0 )) ||
			error "Used block($used) for project $TSTPRJID isn't 0."
	fi

	echo "Create more than $ilimit files and more than $blimit MB ..."
	createmany -m $DIR/$tdir/$tfile-0_ $((ilimit + 1)) ||
		error "create failure, expect success"
	if is_project_quota_supported; then
		touch $DIR/$tdir/$tfile-0_1
		change_project -p $TSTPRJID $DIR/$tdir/$tfile-0_1
	fi
	$DD of=$DIR/$tdir/$tfile-0_1 count=$((blimit+1)) ||
		error "write failure, expect success"

	echo "Chown files to $TSTUSR.$TSTUSR ..."
	chown $TSTUSR:$TSTUSR $DIR/$tdir/$tfile-0_* ||
		quota_error a $TSTUSR "chown failure, expect success"

	# cleanup
	unlinkmany $DIR/$tdir/$tfile-0_ $((ilimit + 1)) ||
		error "unlinkmany $DIR/$tdir/$tfile-0_ failed"
}
run_test 5 "Chown & chgrp successfully even out of block/file quota"

# test dropping acquire request on master
test_6() {
	local limit=3 # MB

	# Clear dmesg so watchdog is not triggered by previous
	# test output
	do_facet ost1 dmesg -c > /dev/null

	setup_quota_test || error "setup quota failed with $?"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	(( $used == 0 )) || error "Used space($used) for user $TSTUSR isn't 0."

	# make sure no granted quota on ost
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	resetquota -u $TSTUSR

	# create file for $TSTUSR
	local testfile=$DIR/$tdir/$tfile-$TSTUSR
	$LFS setstripe $testfile -c 1 -i 0 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	# create file for $TSTUSR2
	local testfile2=$DIR/$tdir/$tfile-$TSTUSR2
	$LFS setstripe $testfile2 -c 1 -i 0 ||
		error "setstripe $testfile2 failed"
	chown $TSTUSR2.$TSTUSR2 $testfile2 || error "chown $testfile2 failed"

	# cache per-ID lock for $TSTUSR on slave
	$LFS setquota -u $TSTUSR -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set quota failed"
	$RUNAS $DD of=$testfile count=1 ||
		error "write $testfile failure, expect success"
	$RUNAS2 $DD of=$testfile2 count=1 ||
		error "write $testfile2 failure, expect success"

	if at_is_enabled; then
		at_max_saved=$(at_max_get ost1)
		at_max_set $TIMEOUT ost1
		stack_trap "at_max_set $at_max_saved ost1"

		# write to enforced ID ($TSTUSR) to exceed limit to make sure
		# DQACQ is sent, which makes at_max to take effect
		$RUNAS $DD of=$testfile count=$limit seek=1 oflag=sync \
								conv=notrunc
		rm -f $testfile
		wait_delete_completed
		$LFS setstripe $testfile -c 1 -i 0 ||
			error "setstripe $testfile failed"
		chown $TSTUSR.$TSTUSR $testfile ||
			error "chown $testfile failed"
	fi

	sync; sync
	sync_all_data || true

	#define QUOTA_DQACQ 601
	#define OBD_FAIL_PTLRPC_DROP_REQ_OPC 0x513
	lustre_fail mds 0x513 601

	local qs_timeout=$(do_facet ost1 $LCTL get_param -n \
			   osd-*.$FSNAME-OST0000.quota_slave.timeout)
	echo "old quota_slave timeout "$qs_timeout
	do_facet ost1 $LCTL set_param \
			osd-*.$FSNAME-OST*.quota_slave.timeout=$((TIMEOUT / 2))
	stack_trap "do_facet ost1 $LCTL set_param \
			osd-*.$FSNAME-OST*.quota_slave.timeout=$qs_timeout"

	# write to un-enforced ID ($TSTUSR2) should succeed
	$RUNAS2 $DD of=$testfile2 count=$limit seek=1 oflag=sync conv=notrunc ||
		error "write failure, expect success"

	# write to enforced ID ($TSTUSR) in background, exceeding limit
	# to make sure DQACQ is sent
	$RUNAS $DD of=$testfile count=$limit seek=1 oflag=sync conv=notrunc &
	DDPID=$!

	# watchdog timer uses a factor of 2
	echo "Sleep for $((TIMEOUT * 2 + 1)) seconds ..."
	sleep $((TIMEOUT * 2 + 1))

	(( $at_max_saved == 0 )) || at_max_set $at_max_saved ost1

	# write should be blocked and never finished
	if ! ps -p $DDPID  > /dev/null 2>&1; then
		lustre_fail mds 0 0
		error "write finished incorrectly!"
	fi

	lustre_fail mds 0 0

	# no watchdog is triggered
	do_facet ost1 dmesg > $TMP/lustre-log-${TESTNAME}.log
	watchdog=$(awk '/[Ss]ervice thread pid/ && /was inactive/ \
			{ print; }' $TMP/lustre-log-${TESTNAME}.log)
	[[ -z "$watchdog" ]] || error "$watchdog"

	rm -f $TMP/lustre-log-${TESTNAME}.log

	# write should continue then fail with EDQUOT
	local count=0
	while true; do
		ps -p ${DDPID} > /dev/null 2>&1 || break
		((count++ < 240 )) ||
			quota_error u $TSTUSR "dd not finished in $count secs"
		if ((count % 30 == 0)); then
			local c_size=$(stat -c %s $testfile)

			echo "Waiting $count secs. size=$c_size"
			$SHOW_QUOTA_USER
		fi
		sleep 1
	done
}
run_test 6 "Test dropping acquire request on master"

# quota reintegration (global index)
test_7a() {
	local testfile=$DIR/$tdir/$tfile
	local limit=20 # MB

	[[ "$SLOW" == "yes" ]] || limit=5

	setup_quota_test || error "setup quota failed with $?"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	(( $used == 0 )) || error "Used space($used) for user $TSTUSR isn't 0"

	# make sure no granted quota on ost1
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	resetquota -u $TSTUSR
	set_ost_qtype "none" || error "disable ost quota failed"

	local ostname=$(ostname_from_index 0)
	used=$(getquota -u $TSTUSR $ostname bhardlimit)
	(( $used == 0 )) ||
		error "limit($used) on $ostname for user $TSTUSR isn't 0"

	# create test file
	$LFS setstripe $testfile -c 1 -i 0 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	echo "Stop ost1..."
	stop ost1

	echo "Enable quota & set quota limit for $TSTUSR"
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	$LFS setquota -u $TSTUSR -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set quota failed"

	echo "Start ost1..."
	start ost1 $(ostdevname 1) $OST_MOUNT_OPTS || error "start ost1 failed"
	quota_init

	wait_ost_reint $QTYPE || error "reintegration failed"

	# hardlimit should have been fetched by slave during global
	# reintegration, write will exceed quota
	$RUNAS $DD of=$testfile count=$((limit + 1)) oflag=sync &&
		quota_error u $TSTUSR "write success, but expect EDQUOT"

	rm -f $testfile
	wait_delete_completed
	sync_all_data || true
	sleep 3

	echo "Stop ost1..."
	stop ost1

	$LFS setquota -u $TSTUSR -b 0 -B 0 -i 0 -I 0 $DIR ||
		error "clear quota failed"

	echo "Start ost1..."
	start ost1 $(ostdevname 1) $OST_MOUNT_OPTS || error "start ost1 failed"
	quota_init

	wait_ost_reint $QTYPE || error "reintegration failed"

	# hardlimit should be cleared on slave during reintegration
	$RUNAS $DD of=$testfile count=$((limit + 1)) oflag=sync ||
		quota_error u $TSTUSR "write error, but expect success"
}
run_test 7a "Quota reintegration (global index)"

# quota reintegration (slave index)
test_7b() {
	local limit=100000 # MB
	local testfile=$DIR/$tdir/$tfile

	setup_quota_test || error "setup quota failed with $?"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	(( $used == 0 )) || error "Used space($used) for user $TSTUSR isn't 0"

	# make sure no granted quota on ost1
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	resetquota -u $TSTUSR
	set_ost_qtype "none" || error "disable ost quota failed"

	local ostname=$(ostname_from_index 0)
	used=$(getquota -u $TSTUSR $ostname bhardlimit)
	(( $used == 0 )) ||
		error "limit($used) on $ostname for user $TSTUSR isn't 0"

	# create test file
	$LFS setstripe $testfile -c 1 -i 0 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	# consume some space to make sure the granted space will not
	# be released during reconciliation
	$RUNAS $DD of=$testfile count=1 oflag=sync ||
		error "consume space failure, expect success"

	# define OBD_FAIL_QUOTA_EDQUOT 0xa02
	lustre_fail mds 0xa02

	set_ost_qtype $QTYPE || error "enable ost quota failed"
	$LFS setquota -u $TSTUSR -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set quota failed"

	# ignore the write error
	$RUNAS $DD of=$testfile count=1 seek=1 oflag=sync conv=notrunc

	local old_used=$(getquota -u $TSTUSR $ostname bhardlimit)

	lustre_fail mds 0

	echo "Restart ost to trigger reintegration..."
	stop ost1
	start ost1 $(ostdevname 1) $OST_MOUNT_OPTS || error "start ost1 failed"
	quota_init

	wait_ost_reint $QTYPE || error "reintegration failed"

	used=$(getquota -u $TSTUSR $ostname bhardlimit)
	(( $used > $old_used )) || error "limit on $ostname $used <= $old_used"

	cleanup_quota_test
	$SHOW_QUOTA_USER
}
run_test 7b "Quota reintegration (slave index)"

# quota reintegration (restart mds during reintegration)
test_7c() {
	local limit=20 # MB
	local testfile=$DIR/$tdir/$tfile

	[[ "$SLOW" == "yes" ]] || limit=5

	setup_quota_test || error "setup quota failed with $?"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	(( $used == 0 )) || error "Used space($used) for user $TSTUSR isn't 0"

	set_ost_qtype "none" || error "disable ost quota failed"
	$LFS setquota -u $TSTUSR -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set quota failed"

	# define OBD_FAIL_QUOTA_DELAY_REINT 0xa03
	lustre_fail ost 0xa03

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	# trigger reintegration
	local procf="osd-$ost1_FSTYPE.$FSNAME-OST*."
	procf=${procf}quota_slave.force_reint
	do_facet ost1 $LCTL set_param $procf=1 ||
		error "force reintegration failed"

	echo "Stop mds..."
	stop mds1

	lustre_fail ost 0

	echo "Start mds..."
	start mds1 $(mdsdevname 1) $MDS_MOUNT_OPTS
	quota_init

	# wait longer than usual to make sure the reintegration
	# is triggered by quota wb thread.
	wait_ost_reint $QTYPE 200 || error "reintegration failed"

	# hardlimit should have been fetched by slave during global
	# reintegration, write will exceed quota
	$RUNAS $DD of=$testfile count=$((limit + 1)) oflag=sync &&
		quota_error u $TSTUSR "write success, but expect EDQUOT"
	return 0
}
run_test 7c "Quota reintegration (restart mds during reintegration)"

# Quota reintegration (Transfer index in multiple bulks)
test_7d(){
	local testfile=$DIR/$tdir/$tfile
	local testfile1="$DIR/$tdir/$tfile"-1
	local limit=20 # MB

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype "none" || error "disable ost quota failed"
	$LFS setquota -u $TSTUSR -B ${limit}M $DIR ||
		error "set quota for $TSTUSR failed"
	$LFS setquota -u $TSTUSR2 -B ${limit}M $DIR ||
		error "set quota for $TSTUSR2 failed"

	#define OBD_FAIL_OBD_IDX_READ_BREAK 0x608
	lustre_fail mds 0x608 0

	# enable quota to tirgger reintegration
	set_ost_qtype "u" || error "enable ost quota failed"
	wait_ost_reint "u" || error "reintegration failed"

	lustre_fail mds 0

	# hardlimit should have been fetched by slave during global
	# reintegration, write will exceed quota
	$RUNAS $DD of=$testfile count=$((limit + 1)) oflag=sync &&
		quota_error u $TSTUSR "$TSTUSR write success, expect EDQUOT"

	$RUNAS2 $DD of=$testfile1 count=$((limit + 1)) oflag=sync &&
		quota_error u $TSTUSR2 "$TSTUSR2 write success, expect EDQUOT"
	return 0
}
run_test 7d "Quota reintegration (Transfer index in multiple bulks)"

# quota reintegration (inode limits)
test_7e() {
	(( "$MDSCOUNT" >= "2" )) || skip "needs >= 2 MDTs"

	# LU-2435: skip this quota test if underlying zfs version has not
	# supported native dnode accounting
	[[ "$mds1_FSTYPE" == zfs ]] && {
		local F="feature@userobj_accounting"
		local pool=$(zpool_name mds1)
		local feature=$(do_facet mds1 $ZPOOL get -H $F $pool)

		[[ "$feature" =~ " active " ]] ||
			skip "requires zpool with active userobj_accounting"
	}

	local ilimit=$((1024 * 2)) # inodes
	local testfile=$DIR/${tdir}-1/$tfile

	setup_quota_test || error "setup quota failed with $?"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curinodes)
	(( $used == 0 )) || error "Used inode($used) for user $TSTUSR isn't 0"

	# make sure no granted quota on mdt1
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"
	resetquota -u $TSTUSR
	set_mdt_qtype "none" || error "disable mdt quota failed"

	local mdtname=$(mdtname_from_index $((MDSCOUNT - 1)))

	used=$(getquota -u $TSTUSR $mdtname ihardlimit)
	(( $used == 0 )) ||
		error "limit($used) on $mdtname for user $TSTUSR isn't 0"

	local facet=mds${MDSCOUNT}
	echo "Stop $facet..."
	stop $facet

	echo "Enable quota & set quota limit for $TSTUSR"
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"
	$LFS setquota -u $TSTUSR -b 0 -B 0 -i 0 -I $ilimit $DIR ||
		error "set quota failed"

	echo "Start $facet..."
	start $facet $(mdsdevname $MDSCOUNT) $MDS_MOUNT_OPTS
	quota_init

	wait_mdt_reint $QTYPE || error "reintegration failed"

	echo "create remote dir"
	$LFS mkdir -i $((MDSCOUNT - 1)) $DIR/${tdir}-1 ||
		error "create remote dir failed"
	chmod 0777 $DIR/${tdir}-1

	# hardlimit should have been fetched by slave during global
	# reintegration, create will exceed quota
	$RUNAS createmany -m $testfile $((ilimit + 1)) &&
		quota_error u $TSTUSR "create succeeded, expect EDQUOT"

	$RUNAS unlinkmany $testfile $ilimit || error "unlink files failed"
	wait_delete_completed
	sync_all_data || true

	echo "Stop $facet..."
	stop $facet

	$LFS setquota -u $TSTUSR -b 0 -B 0 -i 0 -I 0 $DIR ||
		error "clear quota failed"

	echo "Start $facet..."
	start $facet $(mdsdevname $MDSCOUNT) $MDS_MOUNT_OPTS
	quota_init

	wait_mdt_reint $QTYPE || error "reintegration failed"

	# hardlimit should be cleared on slave during reintegration
	$RUNAS createmany -m $testfile $((ilimit + 1)) ||
		quota_error u $TSTUSR "create failed, expect success"

	$RUNAS unlinkmany $testfile $((ilimit + 1)) || error "unlink failed"
	rmdir $DIR/${tdir}-1 || error "unlink remote dir failed"
}
run_test 7e "Quota reintegration (inode limits)"

# quota reintegration automatically
test_7f() {
	(( $OST1_VERSION >= $(version_code v2_17_50-30-gf33ac875ca) )) ||
		skip "need OST >= 2.17.50.39 for quota reint timeout"

	local blk_limit=1048576
	local testfile="$DIR/$tdir/$tfile-0"

	setup_quota_test || error "setup quota failed with $?"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	$LFS setquota -u $TSTID -b 0 -B $blk_limit $DIR ||
		error "failed to set quota for $TSTUSR"

	wait_quota_synced "ost1" "OST0000" "usr" $TSTID "hardlimit" "$blk_limit"

	$LFS quota -v -u $TSTID $DIR

	#define OBD_FAIL_QUOTA_DROP_VER_UPDATE  0xA11
	do_facet ost1 $LCTL set_param fail_loc=0xa11

	$LFS setquota -u $TSTID2 -b 0 -B $blk_limit $DIR ||
		error "failed to set quota for $TSTUSR2"

	sleep 5

	value=$(get_quota_on_qsd ost1 OST0000 usr $TSTID2 hardlimit)
	(( value == 0)) || error "hardlimit for $TSTID2 is not 0 ($value)"

	# trigger quota request from OST1
	$LFS setstripe $testfile -i 0 -c 1 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	$RUNAS $DD of=$testfile count=$(( blk_limit / 1024 )) oflag=direct

	value=$(get_quota_on_qsd ost1 OST0000 usr $TSTID2 hardlimit)
	(( value == blk_limit)) ||
		error "Quota for $TSTID2 is not synced ($value)"
}
run_test 7f "Quota reintegration automatically"

# run dbench with quota enabled
test_8() {
	local BLK_LIMIT="100g" #100G
	local FILE_LIMIT=1000000

	setup_quota_test || error "setup quota failed with $?"

	set_mdt_qtype $QTYPE || error "enable mdt quota failed"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	echo "Set enough high limit for user: $TSTUSR"
	$LFS setquota -u $TSTUSR -b 0 -B $BLK_LIMIT -i 0 -I $FILE_LIMIT $DIR ||
		error "set user quota failed"
	echo "Set enough high limit for group: $TSTUSR"
	$LFS setquota -g $TSTUSR -b 0 -B $BLK_LIMIT -i 0 -I $FILE_LIMIT $DIR ||
		error "set group quota failed"
	if is_project_quota_supported; then
		change_project -sp $TSTPRJID $DIR/$tdir
		echo "Set enough high limit for project: $TSTPRJID"
		$LFS setquota -p $TSTPRJID -b 0 \
			-B $BLK_LIMIT -i 0 -I $FILE_LIMIT $DIR ||
			error "set project quota failed"
	fi

	local duration=""
	[ "$SLOW" = "no" ] && duration=" -t 30"
	$RUNAS -G0 bash rundbench -D $DIR/$tdir 3 $duration ||
		quota_error a $TSTUSR "dbench failed!"

	is_project_quota_supported && change_project -C $DIR/$tdir
	return 0
}
run_test 8 "Run dbench with quota enabled"

# this check is just for test_9
OST0_MIN=4900000 #4.67G

check_whether_skip () {
	local OST0_SIZE=$($LFS df $DIR | awk '/\[OST:0\]/ {print $4}')
	log "OST0_SIZE: $OST0_SIZE  required: $OST0_MIN"
	if [ $OST0_SIZE -lt $OST0_MIN ]; then
		echo "WARN: OST0 has less than $OST0_MIN free, skip this test."
		return 0
	else
		return 1
	fi
}

# run for fixing bug10707, it needs a big room. test for 64bit
test_9() {
	local filesize=$((1024 * 9 / 2)) # 4.5G

	check_whether_skip && return 0

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype "ug" || error "enable ost quota failed"

	local TESTFILE="$DIR/$tdir/$tfile-0"
	local BLK_LIMIT=100G #100G
	local FILE_LIMIT=1000000

	echo "Set block limit $BLK_LIMIT bytes to $TSTUSR.$TSTUSR"

	log "Set enough high limit(block:$BLK_LIMIT; file: $FILE_LIMIT)" \
		"for user: $TSTUSR"
	$LFS setquota -u $TSTUSR -b 0 -B $BLK_LIMIT -i 0 -I $FILE_LIMIT $DIR ||
		error "set user quota failed"

	log "Set enough high limit(block:$BLK_LIMIT; file: $FILE_LIMIT)" \
		"for group: $TSTUSR"
	$LFS setquota -g $TSTUSR -b 0 -B $BLK_LIMIT -i 0 -I $FILE_LIMIT $DIR ||
		error "set group quota failed"

	quota_show_check a u $TSTUSR
	quota_show_check a g $TSTUSR

	echo "Create test file"
	$LFS setstripe $TESTFILE -c 1 -i 0 || error "setstripe $TESTFILE failed"
	chown $TSTUSR.$TSTUSR $TESTFILE || error "chown $TESTFILE failed"

	log "Write the big file of 4.5G ..."
	$RUNAS $DD of=$TESTFILE count=$filesize ||
		quota_error a $TSTUSR "write 4.5G file failure, expect success"

	$SHOW_QUOTA_USER
	$SHOW_QUOTA_GROUP

	cleanup_quota_test

	$SHOW_QUOTA_USER
	$SHOW_QUOTA_GROUP
}
run_test 9 "Block limit larger than 4GB (b10707)"

test_10() {
	local TESTFILE=$DIR/$tdir/$tfile

	setup_quota_test || error "setup quota failed with $?"

	# set limit to root user should fail
	$LFS setquota -u root -b 100G -B 500G -i 1K -I 1M $DIR &&
		error "set limit for root user successfully, expect failure"
	$LFS setquota -g root -b 1T -B 10T -i 5K -I 100M $DIR &&
		error "set limit for root group successfully, expect failure"
	$LFS setquota -p 0 -b 1T -B 10T -i 5K -I 100M $DIR &&
		error "set limit for project 0 successfully, expect failure"

	# root user can overrun quota
	set_ost_qtype "ug" || error "enable ost quota failed"

	$LFS setquota -u $TSTUSR -b 0 -B 2M -i 0 -I 0 $DIR ||
		error "set quota failed"
	quota_show_check b u $TSTUSR

	$LFS setstripe $TESTFILE -c 1 || error "setstripe $TESTFILE failed"
	chown $TSTUSR.$TSTUSR $TESTFILE || error "chown $TESTFILE failed"

	runas -u 0 -g 0 $DD of=$TESTFILE count=3 oflag=sync ||
		error "write failure, expect success"
}
run_test 10 "Test quota for root user"

test_11() {
	local TESTFILE=$DIR/$tdir/$tfile
	setup_quota_test || error "setup quota failed with $?"

	set_mdt_qtype "ug" || error "enable mdt quota failed"
	$LFS setquota -u $TSTUSR -b 0 -B 0 -i 0 -I 1 $DIR ||
		error "set quota failed"

	touch "$TESTFILE"-0 || error "touch $TESTFILE-0 failed"
	touch "$TESTFILE"-1 || error "touch $TESTFILE-0 failed"

	chown $TSTUSR.$TSTUSR "$TESTFILE"-0 || error "chown $TESTFILE-0 failed"
	chown $TSTUSR.$TSTUSR "$TESTFILE"-1 || error "chown $TESTFILE-1 failed"

	$SHOW_QUOTA_USER
	local USED=$(getquota -u $TSTUSR global curinodes)
	[ $USED -ge 2 ] || error "Used inodes($USED) is less than 2"
}
run_test 11 "Chown/chgrp ignores quota"

test_12a() {
	[ "$OSTCOUNT" -lt "2" ] && skip "needs >= 2 OSTs"

	local blimit=22 # MB
	local blk_cnt=$((blimit - OSTCOUNT - 2))
	local TESTFILE0="$DIR/$tdir/$tfile"-0
	local TESTFILE1="$DIR/$tdir/$tfile"-1

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype "u" || error "enable ost quota failed"
	quota_show_check b u $TSTUSR

	$LFS setquota -u $TSTUSR -b 0 -B ${blimit}M -i 0 -I 0 $DIR ||
		error "set quota failed"

	$LFS setstripe $TESTFILE0 -c 1 -i 0 || error "setstripe $TESTFILE0 failed"
	$LFS setstripe $TESTFILE1 -c 1 -i 1 || error "setstripe $TESTFILE1 failed"
	chown $TSTUSR.$TSTUSR $TESTFILE0 || error "chown $TESTFILE0 failed"
	chown $TSTUSR.$TSTUSR $TESTFILE1 || error "chown $TESTFILE1 failed"

	echo "Write to ost0..."
	$RUNAS $DD of=$TESTFILE0 count=$blk_cnt oflag=sync ||
		quota_error a $TSTUSR "dd failed"

	echo "Write to ost1..."
	$RUNAS $DD of=$TESTFILE1 count=$blk_cnt oflag=sync &&
		quota_error a $TSTUSR "dd succeed, expect EDQUOT"

	echo "Free space from ost0..."
	rm -f $TESTFILE0
	wait_delete_completed
	sync_all_data || true

	echo "Write to ost1 after space freed from ost0..."
	$RUNAS $DD of=$TESTFILE1 count=$blk_cnt oflag=sync ||
		quota_error a $TSTUSR "rebalancing failed"
}
run_test 12a "Block quota rebalancing"

test_12b() {
	[ "$MDSCOUNT" -lt "2" ] && skip "needs >= 2 MDTs"

	local ilimit=$((1024 * 2)) # inodes
	local TESTFILE0=$DIR/$tdir/$tfile
	local TESTFILE1=$DIR/${tdir}-1/$tfile

	setup_quota_test || error "setup quota failed with $?"

	$LFS mkdir -i 1 $DIR/${tdir}-1 || error "create remote dir failed"
	chmod 0777 $DIR/${tdir}-1

	set_mdt_qtype "u" || error "enable mdt quota failed"
	quota_show_check f u $TSTUSR

	$LFS setquota -u $TSTUSR -b 0 -B 0 -i 0 -I $ilimit $DIR ||
		error "set quota failed"

	echo "Create $ilimit files on mdt0..."
	local mdt0_created=$($RUNAS createmany -m $TESTFILE0 $ilimit |
		awk '/total:/ {print $2}')
	echo "mdt0 created $mdt0_created"

	echo "Create files on mdt1..."
	$RUNAS createmany -m $TESTFILE1 1 &&
		quota_error a $TSTUSR "create succeeded, expect EDQUOT"

	echo "Free space from mdt0..."
	$RUNAS unlinkmany $TESTFILE0 $mdt0_created ||
		error "unlink mdt0 files failed"
	wait_delete_completed
	sync_all_data || true

	echo "Create files on mdt1 after space freed from mdt0..."
	$RUNAS createmany -m $TESTFILE1 $((ilimit / 2)) ||
		quota_error a $TSTUSR "rebalancing failed"

	$RUNAS unlinkmany $TESTFILE1 $((ilimit / 2)) ||
		error "unlink mdt1 files failed"
	rmdir $DIR/${tdir}-1 || error "unlink remote dir failed"
}
run_test 12b "Inode quota rebalancing"

test_13(){
	local testfile=$DIR/$tdir/$tfile
	# the name of lwp on ost1 name is MDT0000-lwp-OST0000
	local procf="ldlm.namespaces.*MDT0000-lwp-OST0000.lru_size"

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype "u" || error "enable ost quota failed"
	quota_show_check b u $TSTUSR

	$LFS setquota -u $TSTUSR -b 0 -B 10M -i 0 -I 0 $DIR ||
		error "set quota failed"
	$LFS setstripe $testfile -c 1 -i 0 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	# clear the locks in cache first
	do_facet ost1 $LCTL set_param -n $procf=clear
	local init_nlock=$(do_facet ost1 $LCTL get_param -n $procf)

	# write to acquire the per-ID lock
	$RUNAS $DD of=$testfile count=1 oflag=sync ||
		quota_error a $TSTUSR "dd failed"

	local nlock=$(do_facet ost1 $LCTL get_param -n $procf)
	(( $nlock == $init_nlock + 1 )) ||
		error "lock count($nlock) != $init_lock + 1"

	# clear quota doesn't trigger per-ID lock cancellation
	resetquota -u $TSTUSR
	nlock=$(do_facet ost1 $LCTL get_param -n $procf)
	(( $nlock == $init_nlock + 1 )) ||
		error "per-ID lock is lost on quota clear"

	# clear the per-ID lock
	do_facet ost1 $LCTL set_param -n $procf=clear
	nlock=$(do_facet ost1 $LCTL get_param -n $procf)
	(( $nlock == $init_nlock )) || error "per-ID lock isn't cleared"

	# spare quota should be released
	local ostname=$(ostname_from_index 0)
	local limit=$(getquota -u $TSTUSR $ostname bhardlimit)
	local space=$(getquota -u $TSTUSR $ostname curspace)
	(( $limit <= $space )) ||
		error "spare quota isn't released, limit:$limit, space:$space"
}
run_test 13 "Cancel per-ID lock in the LRU list"

test_14()
{
	(( $MDS1_VERSION >= $(version_code 2.15.54.67) )) ||
		skip "Need MDS >= v2_15_54-67-gdfe7d for qmt_site_recalc_cb fix"

	local qpool="qpool1"
	local tfile1="$DIR/$tdir/$tfile-0"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"
	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	$LFS setquota -u $TSTUSR -b 0 -B 100M -i 0 -I 0 $DIR ||
		error "set user quota failed"
	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 ||
		error "pool_add_targets failed"
	$LFS setstripe -p $qpool $DIR/$tdir || error "cannot set stripe"
	$LFS setquota -u $TSTUSR -B 30M --pool $qpool $DIR ||
		error "set user quota failed"

	# don't care about returned value
	$RUNAS $DD of=$tfile1 count=10 oflag=direct

	echo "Stop ost1..."
	stop ost1
	$LFS setquota -u $TSTUSR -b 0 -B 0 -i 0 -I 0 $DIR ||
		error "set user quota failed"

	# no panic after removing OST0000 from the pool
	pool_remove_target $qpool 0
	start ost1 $(ostdevname 1) $OST_MOUNT_OPTS || error "start ost1 failed"
}
run_test 14 "check panic in qmt_site_recalc_cb"

test_15(){
	local LIMIT=$((24 * 1024 * 1024 * 1024 * 1024)) # 24 TB

	wait_delete_completed
	sync_all_data || true

	# test for user
	$LFS setquota -u $TSTUSR -b 0 -B $LIMIT -i 0 -I 0 $DIR ||
		error "set user quota failed"
	local TOTAL_LIMIT=$(getquota -u $TSTUSR global bhardlimit)
	[ $TOTAL_LIMIT -eq $LIMIT ] ||
		error "(user) limit:$TOTAL_LIMIT, expect:$LIMIT, failed!"
	resetquota -u $TSTUSR

	# test for group
	$LFS setquota -g $TSTUSR -b 0 -B $LIMIT -i 0 -I 0 $DIR ||
		error "set group quota failed"
	TOTAL_LIMIT=$(getquota -g $TSTUSR global bhardlimit)
	[ $TOTAL_LIMIT -eq $LIMIT ] ||
		error "(group) limits:$TOTAL_LIMIT, expect:$LIMIT, failed!"
	resetquota -g $TSTUSR
}
run_test 15 "Set over 4T block quota"

test_16a()
{
	(( $CLIENT_VERSION < $(version_code 2.14.55) )) &&
		skip "Not supported Lustre client before 2.14.55"

	setup_quota_test || error "setup quota failed with $?"

	$LFS setquota -u $TSTUSR -B 500M -I 10K $MOUNT ||
		error "failed to set quota for user $TSTUSR"
	$LFS setquota -g $TSTUSR -B 500M -I 10K $MOUNT ||
		error "failed to set quota for group $TSTUSR"

	$RUNAS $DD of=$DIR/$tdir/$tfile count=50 ||
		quota_error u $TSTUSR "write failure"

	$LFS quota -u $TSTUSR $MOUNT ||
		quota_error u $TSTUSR "failed to get quota"

	local OSC=$($LCTL dl | grep OST0000-osc-[^M] | awk '{print $4}')

	$LCTL --device %$OSC deactivate
	stack_trap "$LCTL --device %$OSC activate"

	$LFS quota -v -u $TSTUSR $MOUNT ||
		quota_error u $TSTUSR "failed to get quota after deactivate OSC"
	$LFS quota -v -g $TSTUSR $MOUNT ||
		quota_error g $TSTUSR "failed to get quota after deactivate OSC"

	(( $MDSCOUNT > 1 )) || return 0

	local MDC=$($LCTL dl | grep MDT0001-mdc-[^M] | awk '{print $4}')

	$LCTL --device %$MDC deactivate
	stack_trap "$LCTL --device %$MDC activate"

	$LFS quota -v -u $TSTUSR $MOUNT ||
		quota_error u $TSTUSR "failed to get quota after deactivate MDC"
	$LFS quota -v -g $TSTUSR $MOUNT ||
		quota_error g $TSTUSR "failed to get quota after deactivate OSC"
}
run_test 16a "lfs quota should skip the inactive MDT/OST"

cleanup_16b()
{
	stopall
	formatall
	setupall
}

test_16b()
{
	(( $CLIENT_VERSION < $(version_code 2.14.55) )) &&
		skip "Not supported Lustre client before 2.14.55"

	(( $MDSCOUNT >= 3 )) || skip "needs >= 3 MDTs"

	stopall
	if ! combined_mgs_mds ; then
		format_mgs
		start_mgs
	fi

	add mds1 $(mkfs_opts mds1 $(mdsdevname 1)) --index=0 --reformat \
		$(mdsdevname 1) $(mdsvdevname 1)
	add mds2 $(mkfs_opts mds2 $(mdsdevname 2)) --index=1 --reformat \
		$(mdsdevname 2) $(mdsvdevname 2)
	add mds3 $(mkfs_opts mds3 $(mdsdevname 3)) --index=100 --reformat \
		$(mdsdevname 3) $(mdsvdevname 3)

	add ost1 $(mkfs_opts ost1 $(ostdevname 1)) --index=0 --reformat \
		$(ostdevname 1) $(ostvdevname 1)
	add ost2 $(mkfs_opts ost2 $(ostdevname 2)) --index=100 --reformat \
		$(ostdevname 2) $(ostvdevname 2)

	stack_trap cleanup_16b

	start mds1 $(mdsdevname 1) $MDS_MOUNT_OPTS || error "MDT1 start failed"
	start mds2 $(mdsdevname 2) $MDS_MOUNT_OPTS || error "MDT2 start failed"
	start mds3 $(mdsdevname 3) $MDS_MOUNT_OPTS || error "MDT3 start failed"
	start ost1 $(ostdevname 1) $OST_MOUNT_OPTS || error "OST1 start failed"
	start ost2 $(ostdevname 2) $OST_MOUNT_OPTS || error "OST2 start failed"

	mount_client $MOUNT || error "Unable to mount client"

	setup_quota_test || error "setup quota failed with $?"

	$LFS setquota -u $TSTUSR -B 100M -I 10K $MOUNT ||
		error "failed to set quota for user $TSTUSR"
	$LFS setquota -g $TSTUSR -B 100M -I 10K $MOUNT ||
		error "failed to set quota for group $TSTUSR"

	$RUNAS $DD of=$DIR/$tdir/$tfile count=10 ||
		quota_error u $TSTUSR "write failure"

	cnt=$($LFS quota -v -u $TSTUSR $MOUNT | grep -ce "^$FSNAME-[MD|OS]T*")
	[ $cnt -le 5 ] || quota_error u $TSTUSR "failed to get user quota"
	cnt=$($LFS quota -v -g $TSTUSR $MOUNT | grep -ce "^$FSNAME-[MD|OS]T*")
	[ $cnt -le 5 ] || quota_error g $TSTUSR "failed to get group quota"
}
run_test 16b "lfs quota should skip the nonexistent MDT/OST"

set_mds_osc_state_16c()
{
	local facet
	local index
	local osc
	local state

	state=$1

	for index in $(seq $MDSCOUNT); do
		facet=mds$index
		osc=$(get_osc_import_name $facet ost1)
		do_facet $facet $LCTL --device %$osc $state || return 1
	done
}

cleanup_16c()
{
	local ostdev

	$cleanup_done_16c && return 0

	ostdev=$(ostdevname 1)
	facet_up ost1 ||
		start ost1 $ostdev $OST_MOUNT_OPTS || return 1
	set_mds_osc_state_16c activate || return 1
	# The remounted client cannot connect until recovery has evicted the
	# stale export from the previous mount.
	wait_recovery_complete ost1 || return 1
	mount_client $MOUNT || return 1

	cleanup_done_16c=true
}

test_16c()
{
	local testfile
	local full_space
	local partial_space

	testfile=$DIR/$tdir/$tfile

	(( $CLIENT_VERSION >= $(version_code 2.17.57.44) )) ||
		skip "need client >= 2.17.57.44 for partial OST usage"
	(( $OSTCOUNT > 1 )) || skip "needs >= 2 OSTs"
	[[ $PARALLEL != "yes" ]] || skip "skip parallel run"

	setup_quota_test || error "setup quota failed with $?"

	$LFS setquota -u $TSTUSR -B 500M -I 10K $MOUNT ||
		error "failed to set quota for user $TSTUSR"

	# Leave OST0000 empty and put all test data on OST0001.
	$LFS setstripe -c 1 -i 1 $testfile ||
		error "failed to create $testfile on OST0001"
	chown $TSTUSR.$TSTUSR $testfile ||
		error "failed to change ownership of $testfile"
	$RUNAS $DD of=$testfile count=50 oflag=sync ||
		quota_error u $TSTUSR "write on OST0001 failed"

	full_space=$($LFS quota -u $TSTUSR --space -q $MOUNT) ||
		quota_error u $TSTUSR "failed to get complete space usage"
	full_space=${full_space%%$'\n'*}
	full_space=$(tr -d '[:space:]' <<<$full_space)
	[[ $full_space =~ ^[0-9]+$ ]] ||
		error "invalid complete space usage '$full_space'"
	(( full_space > 0 )) || error "complete space usage is zero"

	cleanup_done_16c=false
	stack_trap "cleanup_16c || true" EXIT
	set_mds_osc_state_16c deactivate ||
		error "failed to deactivate OST0000 on the MDTs"
	stop ost1 || error "failed to stop OST0000"

	# Recreate the client import while OST0000 is unavailable.  Locally
	# deactivating the OSC would also clear ltd_activate and would not
	# exercise the -ENETDOWN path in lov_quotactl().
	remount_client $MOUNT

	wait_osc_import_state client ost1 "\(DISCONN\|IDLE\)" ||
		error "client did not detect stopped OST0000"

	# An incomplete query returns an error, but still prints the subtotal.
	partial_space=$($LFS quota -u $TSTUSR --space -q $MOUNT 2>/dev/null ||
			true)
	partial_space=${partial_space%%$'\n'*}
	[[ $partial_space == \[*\] ]] ||
		error "space usage '$partial_space' is not marked incomplete"
	partial_space=$(tr -d '[][:space:]' <<<$partial_space)
	[[ $partial_space =~ ^[0-9]+$ ]] ||
		error "invalid partial space usage '$partial_space'"
	(( partial_space >= full_space )) ||
		error "partial usage $partial_space misses active OST usage " \
		      "$full_space"

	cleanup_16c || error "failed to restore OST0000"
	wait_osc_import_state mds ost1 FULL ||
		error "MDTs did not reconnect to OST0000"
	wait_osc_import_ready client ost1 ||
		error "client import for OST0000 is not ready"
}
run_test 16c "lfs quota should preserve usage with an unavailable OST"

test_17sub() {
	local err_code=$1
	local BLKS=1    # 1M less than limit
	local TESTFILE=$DIR/$tdir/$tfile

	setup_quota_test || error "setup quota failed with $?"

	# make sure the system is clean
	local USED=$(getquota -u $TSTUSR global curspace)
	[ $USED -ne 0 ] && error "Used space($USED) for user $TSTUSR isn't 0."

	set_ost_qtype "ug" || error "enable ost quota failed"
	# make sure no granted quota on ost
	resetquota -u $TSTUSR
	$LFS setquota -u $TSTUSR -b 0 -B 10M -i 0 -I 0 $DIR ||
		error "set quota failed"

	quota_show_check b u $TSTUSR

	#define OBD_FAIL_QUOTA_RECOVERABLE_ERR 0xa04
	lustre_fail mds 0xa04 $err_code

	# write in background
	$RUNAS $DD of=$TESTFILE count=$BLKS oflag=direct &
	local DDPID=$!

	sleep 2
	# write should be blocked and never finished
	if ! ps -p $DDPID  > /dev/null 2>&1; then
		lustre_fail mds 0 0
		quota_error u $TSTUSR "write finished incorrectly!"
	fi

	lustre_fail mds 0 0

	local count=0
	local timeout=30
	while [ true ]; do
		if ! ps -p ${DDPID} > /dev/null 2>&1; then break; fi
		count=$((count+1))
		if [ $count -gt $timeout ]; then
			quota_error u $TSTUSR "dd is not finished!"
		fi
		sleep 1
	done

	sync; sync_all_data || true

	USED=$(getquota -u $TSTUSR global curspace)
	[ $USED -ge $((BLKS * 1024)) ] || quota_error u $TSTUSR \
		"Used space(${USED}K) is less than ${BLKS}M"

	cleanup_quota_test
}

# DQACQ return recoverable error
test_17() {
	echo "DQACQ return -ENOLCK"
	#define ENOLCK  37
	test_17sub 37 || error "Handle -ENOLCK failed"

	echo "DQACQ return -EAGAIN"
	#define EAGAIN  11
	test_17sub 11 || error "Handle -EAGAIN failed"

	echo "DQACQ return -ETIMEDOUT"
	#define ETIMEDOUT 110
	test_17sub 110 || error "Handle -ETIMEDOUT failed"

	echo "DQACQ return -ENOTCONN"
	#define ENOTCONN 107
	test_17sub 107 || error "Handle -ENOTCONN failed"
}

run_test 17 "DQACQ return recoverable error"

test_18_sub () {
	local io_type=$1
	local blimit=200 # MB
	local TESTFILE="$DIR/$tdir/$tfile"

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype "u" || error "enable ost quota failed"
	log "User quota (limit: $blimit)"
	$LFS setquota -u $TSTUSR -b 0 -B ${blimit}M -i 0 -I 0 $MOUNT ||
		error "set quota failed"
	quota_show_check b u $TSTUSR

	$LFS setstripe $TESTFILE -i 0 -c 1 || error "setstripe $TESTFILE failed"
	chown $TSTUSR.$TSTUSR $TESTFILE || error "chown $TESTFILE failed"

	local timeout=$($LCTL get_param -n timeout)

	if [ $io_type = "directio" ]; then
		log "Write 100M (directio) ..."
		$RUNAS $DD of=$TESTFILE count=100 oflag=direct &
	else
		log "Write 100M (buffered) ..."
		$RUNAS $DD of=$TESTFILE count=100 &
	fi
	local DDPID=$!

	replay_barrier $SINGLEMDS
	log "Fail mds for $((2 * timeout)) seconds"
	fail $SINGLEMDS $((2 * timeout))

	local count=0
	if at_is_enabled; then
		timeout=$(at_max_get mds)
	else
		timeout=$($LCTL get_param -n timeout)
	fi

	while [ true ]; do
		if ! ps -p ${DDPID} > /dev/null 2>&1; then break; fi
		if [ $((++count % (2 * timeout) )) -eq 0 ]; then
			log "it took $count second"
		fi
		sleep 1
	done

	log "(dd_pid=$DDPID, time=$count, timeout=$timeout)"
	sync
	cancel_lru_locks mdc
	cancel_lru_locks osc
	$SHOW_QUOTA_USER

	local testfile_size=$(stat -c %s $TESTFILE)
	if [ $testfile_size -ne $((BLK_SZ * 1024 * 100)) ] ; then
		quota_error u $TSTUSR "expect $((BLK_SZ * 1024 * 100))," \
			"got ${testfile_size}. Verifying file failed!"
	fi
	cleanup_quota_test
}

# test when mds does failover, the ost still could work well
# this test shouldn't trigger watchdog b=14840
test_18() {
	# Clear dmesg so watchdog is not triggered by previous
	# test output
	do_facet ost1 dmesg -c > /dev/null

	test_18_sub normal
	test_18_sub directio

	# check if watchdog is triggered
	do_facet ost1 dmesg > $TMP/lustre-log-${TESTNAME}.log
	local watchdog=$(awk '/[Ss]ervice thread pid/ && /was inactive/ \
			{ print; }' $TMP/lustre-log-${TESTNAME}.log)
	[ -z "$watchdog" ] || error "$watchdog"
	rm -f $TMP/lustre-log-${TESTNAME}.log
}
run_test 18 "MDS failover while writing, no watchdog triggered (b14840)"

test_19() {
	local blimit=5 # MB
	local TESTFILE=$DIR/$tdir/$tfile

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# bind file to a single OST
	$LFS setstripe -i 0 -c 1 $TESTFILE || error "setstripe $TESTFILE failed"
	chown $TSTUSR.$TSTUSR $TESTFILE || error "chown $TESTFILE failed"

	echo "Set user quota (limit: ${blimit}M)"
	$LFS setquota -u $TSTUSR -b 0 -B ${blimit}M -i 0 -I 0 $MOUNT ||
		error "set user quota failed"
	quota_show_check b u $TSTUSR
	echo "Update quota limits"
	$LFS setquota -u $TSTUSR -b 0 -B ${blimit}M -i 0 -I 0 $MOUNT ||
		error "set group quota failed"
	quota_show_check b u $TSTUSR

	wait_quota_synced "ost1" "OST0000" "usr" $TSTID "hardlimit" "5120"

	# first wirte might be cached
	$RUNAS $DD of=$TESTFILE count=$((blimit + 1))
	cancel_lru_locks osc
	$SHOW_QUOTA_USER
	$RUNAS $DD of=$TESTFILE count=$((blimit + 1)) seek=$((blimit + 1)) &&
		quota_error u $TSTUSR "Write success, expect failure"
	$SHOW_QUOTA_USER
}
run_test 19 "Updating admin limits doesn't zero operational limits(b14790)"

test_20() { # b15754
	local LSTR=(2g 1t 4k 3m) # limits strings
	# limits values
	local LVAL=($((2*1024*1024)) $((1*1024*1024*1024)) $((4*1024)) \
		    $((3*1024*1024)))

	resetquota -u $TSTUSR

	$LFS setquota -u $TSTUSR --block-softlimit ${LSTR[0]} \
		$MOUNT || error "could not set quota limits"
	$LFS setquota -u $TSTUSR --block-hardlimit ${LSTR[1]} \
				--inode-softlimit ${LSTR[2]} \
				--inode-hardlimit ${LSTR[3]} \
				$MOUNT || error "could not set quota limits"

	[ "$(getquota -u $TSTUSR global bsoftlimit)" = "${LVAL[0]}" ] ||
		error "bsoftlimit was not set properly"
	[ "$(getquota -u $TSTUSR global bhardlimit)" = "${LVAL[1]}" ] ||
		error "bhardlimit was not set properly"
	[ "$(getquota -u $TSTUSR global isoftlimit)" = "${LVAL[2]}" ] ||
		error "isoftlimit was not set properly"
	[ "$(getquota -u $TSTUSR global ihardlimit)" = "${LVAL[3]}" ] ||
		error "ihardlimit was not set properly"

	resetquota -u $TSTUSR
}
run_test 20 "Test if setquota specifiers work properly (b15754)"

test_21_sub() {
	local testfile=$1
	local blk_number=$2
	local seconds=$3

	local time=$(($(date +%s) + seconds))
	while [ $(date +%s) -lt $time ]; do
		$RUNAS $DD of=$testfile count=$blk_number > /dev/null 2>&1
	done
}

# run for fixing bug16053, setquota shouldn't fail when writing and
# deleting are happening
test_21() {
	local TESTFILE="$DIR/$tdir/$tfile"
	local BLIMIT=10 # 10G
	local ILIMIT=1000000

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype $QTYPE || error "Enable ost quota failed"

	log "Set limit(block:${BLIMIT}G; file:$ILIMIT) for user: $TSTUSR"
	$LFS setquota -u $TSTUSR -b 0 -B ${BLIMIT}G -i 0 -I $ILIMIT $MOUNT ||
		error "set user quota failed"
	log "Set limit(block:${BLIMIT}G; file:$ILIMIT) for group: $TSTUSR"
	$LFS setquota -g $TSTUSR -b 0 -B $BLIMIT -i 0 -I $ILIMIT $MOUNT ||
		error "set group quota failed"
	if is_project_quota_supported; then
		log "Set limit(block:${BLIMIT}G; file:$LIMIT) for " \
			"project: $TSTPRJID"
		$LFS setquota -p $TSTPRJID -b 0 -B $BLIMIT -i 0 -I $ILIMIT \
			 $MOUNT || error "set project quota failed"
	fi

	# repeat writing on a 1M file
	test_21_sub ${TESTFILE}_1 1 30 &
	local DDPID1=$!
	# repeat writing on a 128M file
	test_21_sub ${TESTFILE}_2 128 30 &
	local DDPID2=$!

	local time=$(($(date +%s) + 30))
	local i=1
	while [ $(date +%s) -lt $time ]; do
		log "Set quota for $i times"
		$LFS setquota -u $TSTUSR -b 0 -B "$((BLIMIT + i))G" -i 0 \
			-I $((ILIMIT + i)) $MOUNT ||
				error "Set user quota failed"
		$LFS setquota -g $TSTUSR -b 0 -B "$((BLIMIT + i))G" -i 0 \
			-I $((ILIMIT + i)) $MOUNT ||
				error "Set group quota failed"
		if is_project_quota_supported; then
			$LFS setquota -p $TSTPRJID -b 0 -B \
			"$((BLIMIT + i))G"  -i 0 -I $((ILIMIT + i)) $MOUNT ||
				error "Set project quota failed"
		fi
		i=$((i+1))
		sleep 1
	done

	local count=0
	while [ true ]; do
		if ! ps -p ${DDPID1} > /dev/null 2>&1; then break; fi
		count=$((count+1))
		if [ $count -gt 60 ]; then
			quota_error a $TSTUSR "dd should be finished!"
		fi
		sleep 1
	done
	echo "(dd_pid=$DDPID1, time=$count)successful"

	count=0
	while [ true ]; do
		if ! ps -p ${DDPID2} > /dev/null 2>&1; then break; fi
		count=$((count+1))
		if [ $count -gt 60 ]; then
			quota_error a $TSTUSR "dd should be finished!"
		fi
		sleep 1
	done
	echo "(dd_pid=$DDPID2, time=$count)successful"
}
run_test 21 "Setquota while writing & deleting (b16053)"

# enable/disable quota enforcement permanently
test_22() {
	echo "Set both mdt & ost quota type as ug"
	local qtype="ug"
	is_project_quota_supported && qtype=$QTYPE
	set_mdt_qtype $qtype || error "enable mdt quota failed"
	set_ost_qtype $qtype || error "enable ost quota failed"

	echo "Restart..."
	stopall || error "failed to stopall (1)"
	mount
	setupall

	echo "Verify if quota is enabled"
	local qtype1=$(mdt_quota_type)
	[ $qtype1 != $qtype ] && error "mdt quota setting is lost"
	qtype=$(ost_quota_type)
	[ $qtype1 != $qtype ] && error "ost quota setting is lost"

	echo "Set both mdt & ost quota type as none"
	set_mdt_qtype "none" || error "disable mdt quota failed"
	set_ost_qtype "none" || error "disable ost quota failed"

	echo "Restart..."
	stopall || error "failed to stopall (2)"
	mount
	setupall
	quota_init

	echo "Verify if quota is disabled"
	qtype=$(mdt_quota_type)
	[ $qtype != "none" ] && error "mdt quota setting is lost"
	qtype=$(ost_quota_type)
	[ $qtype != "none" ] && error "ost quota setting is lost"

	return 0
}
run_test 22 "enable/disable quota by 'lctl conf_param/set_param -P'"

test_23_sub() {
	local testfile="$DIR/$tdir/$tfile"
	local limit=$1

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype $QTYPE || error "Enable ost quota failed"

	# test for user
	log "User quota (limit: $limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B "$limit"M -i 0 -I 0 $DIR ||
		error "set quota failed"
	quota_show_check b u $TSTUSR

	$LFS setstripe $testfile -c 1 -i 0 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	log "Step1: trigger EDQUOT with O_DIRECT"
	log "Write half of file"
	$RUNAS $DD of=$testfile count=$((limit/2)) oflag=direct ||
		quota_error u $TSTUSR "(1) Write failure, expect success." \
			"limit=$limit"
	log "Write out of block quota ..."
	$RUNAS $DD of=$testfile count=$((limit/2 + 1)) seek=$((limit/2)) \
		oflag=direct conv=notrunc &&
		quota_error u $TSTUSR "(2) Write success, expect EDQUOT." \
			"limit=$limit"
	log "Step1: done"

	log "Step2: rewrite should succeed"
	$RUNAS $DD of=$testfile count=1 oflag=direct conv=notrunc||
		quota_error u $TSTUSR "(3) Write failure, expect success." \
			"limit=$limit"
	log "Step2: done"

	cleanup_quota_test

	local ostname=$(ostname_from_index 0)
	local OST0_QUOTA_USED=$(getquota -u $TSTUSR $ostname curspace)
	(( $OST0_QUOTA_USED == 0 )) || {
		$SHOW_QUOTA_USER
		quota_error u $TSTUSR "quota isn't released"
	}
	$SHOW_QUOTA_USER
}

test_23() {
	[ "$ost1_FSTYPE" == zfs ] &&
		skip "Overwrite in place is not guaranteed to be " \
		"space neutral on ZFS"

	local OST0_MIN=$((6 * 1024)) # 6MB, extra space for meta blocks.
	check_whether_skip && return 0
	log "run for 4MB test file"
	test_23_sub 4

	OST0_MIN=$((60 * 1024)) # 60MB, extra space for meta blocks.
	check_whether_skip && return 0
	log "run for 40MB test file"
	test_23_sub 40
}
run_test 23 "Quota should be honored with directIO (b16125)"

test_24() {
	local blimit=5 # MB
	local TESTFILE="$DIR/$tdir/$tfile"

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# bind file to a single OST
	$LFS setstripe -c 1 $TESTFILE || error "setstripe $TESTFILE failed"
	chown $TSTUSR.$TSTUSR $TESTFILE || error "chown $TESTFILE failed"

	echo "Set user quota (limit: ${blimit}M)"
	$LFS setquota -u $TSTUSR -b 0 -B "$blimit"M -i 0 -I 0 $MOUNT ||
		error "set quota failed"

	# overrun quota by root user
	runas -u 0 -g 0 $DD of=$TESTFILE count=$((blimit + 1)) ||
		error "write failure, expect success"
	cancel_lru_locks osc
	sync_all_data || true

	$SHOW_QUOTA_USER | grep '*' || error "no matching *"
}
run_test 24 "lfs draws an asterix when limit is reached (b16646)"

test_25()
{
	(( $MDS1_VERSION >= $(version_code 2.15.55.145) )) ||
		skip "need MDS >= v2_15_55-145-g513b1cdbc for index version fix"

	local limit=10  # 10M
	local testfile="$DIR/$tdir/$tfile-0"
	local qpool="qpool1"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	$LFS setquota -u $TSTUSR -b 0 -B 50T -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 $((OSTCOUNT - 1)) ||
		error "pool_add_targets failed"

	# increase ost index version to +200
	for i in {1..200}; do
		$LFS setquota -u $TSTUSR -B ${i}G --pool $qpool $DIR ||
			error "set user quota failed"
	done
	$LFS setquota -u $TSTUSR -b 0 -B 0 --pool $qpool $DIR ||
		error "set user quota failed"

	$LFS setquota -u $TSTUSR -B ${limit}M $DIR ||
		error "set user quota failed"

	local used=$(getquota -u $TSTUSR global curspace)
	(( used == 0)) || error "Used space($used) for user $TSTUSR isn't 0."

	$LFS setstripe $testfile -c 1 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	test_1_check_write $testfile "user" $limit
	return 0
}
run_test 25 "check indexes versions"

test_27a() { # b19612
	$LFS quota $TSTUSR $DIR &&
		error "lfs succeeded with no type, but should have failed"
	$LFS setquota $TSTUSR $DIR &&
		error "lfs succeeded with no type, but should have failed"
	return 0
}
run_test 27a "lfs quota/setquota should handle wrong arguments (b19612)"

test_27b() { # b20200
	$LFS setquota -u $TSTID -b 1000 -B 1000 -i 1000 -I 1000 $DIR ||
		error "lfs setquota failed with uid argument"
	$LFS setquota -g $TSTID -b 1000 -B 1000 -i 1000 -I 1000 $DIR ||
		error "lfs stequota failed with gid argument"
	if is_project_quota_supported; then
		$LFS setquota -p $TSTPRJID -b 1000 -B 1000 -i 1000 -I \
			1000 $DIR || error \
				"lfs stequota failed with projid argument"
	fi
	$SHOW_QUOTA_USERID || error "lfs quota failed with uid argument"
	$SHOW_QUOTA_GROUPID || error "lfs quota failed with gid argument"
	if is_project_quota_supported; then
		$SHOW_QUOTA_PROJID ||
			error "lfs quota failed with projid argument"
		resetquota_one -p $TSTPRJID
	fi
	resetquota -u $TSTID
	resetquota -g $TSTID
	return 0
}
run_test 27b "lfs quota/setquota should handle user/group/project ID (b20200)"

test_27c() {
	local limit

	$LFS setquota -u $TSTID -b 30M -B 3T $DIR ||
		error "lfs setquota failed"

	limit=$($LFS quota -u $TSTID -v -h $DIR | grep $DIR | awk '{print $3}')
	[ $limit != "30M" ] && error "softlimit $limit isn't human-readable"
	limit=$($LFS quota -u $TSTID -v -h $DIR | grep $DIR | awk '{print $4}')
	[ $limit != "3T" ] && error "hardlimit $limit isn't human-readable"

	$LFS setquota -u $TSTID -b 1500M -B 18500G $DIR ||
		error "lfs setquota for $TSTID failed"

	limit=$($LFS quota -u $TSTID -v -h $DIR | grep $DIR | awk '{print $3}')
	[ $limit != "1.465G" ] && error "wrong softlimit $limit"
	limit=$($LFS quota -u $TSTID -v -h $DIR | grep $DIR | awk '{print $4}')
	[ $limit != "18.07T" ] && error "wrong hardlimit $limit"

	$LFS quota -u $TSTID -v -h $DIR | grep -q "Total allocated" ||
		error "total allocated inode/block limit not printed"

	resetquota -u $TSTUSR
}
run_test 27c "lfs quota should support human-readable output"

test_27d() {
	local softlimit=1.5
	local hardlimit=2.3
	local limit

	$LFS setquota -u $TSTID -b ${softlimit}p -B ${hardlimit}P $DIR ||
		error "set fraction block limit failed"
	limit=$($LFS quota -u $TSTID -h $DIR | grep $DIR | awk '{print $3}')
	[ $limit == ${softlimit}P ] || error "get fraction softlimit failed"
	limit=$($LFS quota -u $TSTID -h $DIR | grep $DIR | awk '{print $4}')
	[ $limit == ${hardlimit}P ] || error "get fraction hardlimit failed"

	resetquota -u $TSTUSR
}
run_test 27d "lfs setquota should support fraction block limit"

test_27e() {
	local badname_dot="name.abc"
	# a dash is valid in a pool name, but not in a lqa name
	local badname_dash="name-abc"
	# 16-char string, exceeds LOV_MAXPOOLNAME=LQA_NAME_MAX=15
	local badname_long="abcdefghijklmnop"

	$LFS setquota -u $TSTUSR -B 100M --pool "$badname_dot" $DIR &&
		error "setquota should reject pool name '$badname_dot'"
	$LFS setquota -u $TSTUSR -B 100M --pool "$badname_long" $DIR &&
		error "setquota should reject pool name longer than 15 chars"

	$LFS setquota -t -u --block-grace $MAX_DQ_TIME \
		--pool "$badname_dot" $DIR &&
		error "setquota -t should reject pool name '$badname_dot'"
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME \
		--pool "$badname_long" $DIR &&
		error "setquota -t should reject pool name longer than 15 chars"

	$LFS setquota -U -B 100M --lqa "$badname_dot" $DIR &&
		error "setquota should reject lqa name '$badname_dot'"
	$LFS setquota -U -B 100M --lqa "$badname_dash" $DIR &&
		error "setquota should reject lqa name '$badname_dash'"
	$LFS setquota -U -B 100M --lqa "$badname_long" $DIR &&
		error "setquota should reject lqa name longer than 15 chars"

	$LFS setquota -t -u --block-grace $MAX_DQ_TIME \
		--lqa "$badname_dot" $DIR &&
		error "setquota -t should reject lqa name '$badname_dot'"
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME \
		--lqa "$badname_dash" $DIR &&
		error "setquota -t should reject lqa name '$badname_dash'"
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME \
		--lqa "$badname_long" $DIR &&
		error "setquota -t should reject lqa name longer than 15 chars"

	return 0
}
run_test 27e "lfs setquota should reject invalid pool/lqa name"

test_27f() {
	local badname_dot="name.abc"
	# a dash is valid in a pool name, but not in a lqa name
	local badname_dash="name-abc"
	# 16-char string, exceeds LOV_MAXPOOLNAME=LQA_NAME_MAX=15
	local badname_long="abcdefghijklmnop"

	$LFS quota -u $TSTUSR --pool "$badname_dot" $DIR &&
		error "quota should reject pool name '$badname_dot'"
	$LFS quota -u $TSTUSR --pool "$badname_long" $DIR &&
		error "quota should reject pool name longer than 15 chars"

	$LFS quota -U --lqa "$badname_dot" $DIR &&
		error "quota should reject lqa name '$badname_dot'"
	$LFS quota -U --lqa "$badname_dash" $DIR &&
		error "quota should reject lqa name '$badname_dash'"
	$LFS quota -U --lqa "$badname_long" $DIR &&
		error "quota should reject lqa name longer than 15 chars"

	return 0
}
run_test 27f "lfs quota should reject invalid pool/lqa name"

test_27g() {
	local qpool="qpool-1"

	mds_supports_qp

	pool_add $qpool || error "pool_add failed"

	$LFS setquota -u $TSTUSR -B 10M --pool "$qpool" $DIR ||
		error "setquota should accept pool name '$qpool'"
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --pool "$qpool" $DIR ||
		error "setquota -t should accept pool name '$qpool'"
	$LFS quota -u $TSTUSR --pool "$qpool" $DIR ||
		error "quota should accept pool name '$qpool'"
	$LFS quota -t -u --pool "$qpool" $DIR ||
		error "quota -t should accept pool name '$qpool'"
}
run_test 27g "lfs setquota/quota should accept valid pool name"

test_30()
{
	(( $MDS1_VERSION >= $(version_code 2.15.51.29) )) ||
		skip "need MDS >= v2_15_51-29-gd4978678b4 for grace time fix"

	local LIMIT=4 # MB
	local TESTFILE="$DIR/$tdir/$tfile"
	local GRACE=10

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype "u" || error "enable ost quota failed"

	$LFS setstripe $TESTFILE -i 0 -c 1 || error "setstripe $TESTFILE failed"
	chown $TSTUSR.$TSTUSR $TESTFILE || error "chown $TESTFILE failed"

	$LFS setquota -t -u --block-grace $GRACE --inode-grace \
		$MAX_IQ_TIME $DIR || error "set grace time failed"
	$LFS setquota -u $TSTUSR -b ${LIMIT}M -B 0 -i 0 -I 0 $DIR ||
		error "set quota failed"
	$RUNAS $DD of=$TESTFILE count=$((LIMIT * 2)) || true
	cancel_lru_locks osc
	sleep $GRACE
	$LFS setquota -u $TSTUSR -B 0 $DIR || error "clear quota failed"
	# over-quota flag has not yet settled since we do not trigger async
	# events based on grace time period expiration
	$SHOW_QUOTA_USER
	$RUNAS $DD of=$TESTFILE conv=notrunc oflag=append count=4 || true
	cancel_lru_locks osc
	# now over-quota flag should be settled and further writes should fail
	$SHOW_QUOTA_USER
	$RUNAS $DD of=$TESTFILE conv=notrunc oflag=append count=4 &&
		error "grace times were reset"
	$LFS setquota -t -u --block-grace $MAX_DQ_TIME --inode-grace \
		$MAX_IQ_TIME $DIR || error "restore grace time failed"
}
run_test 30 "Hard limit updates should not reset grace times"

# basic usage tracking for user & group
test_33() {
	local INODES=10 # files
	local BLK_CNT=2 # MB each
	local TOTAL_BLKS=$((INODES * BLK_CNT * 1024))

	setup_quota_test || error "setup quota failed with $?"

	# make sure the system is clean
	local USED=$(getquota -u $TSTID global curspace)
	[ $USED -ne 0 ] &&
		error "Used space ($USED) for user $TSTID isn't 0."
	USED=$(getquota -g $TSTID global curspace)
	[ $USED -ne 0 ] &&
		error "Used space ($USED) for group $TSTID isn't 0."
	if is_project_quota_supported; then
		USED=$(getquota -p $TSTPRJID global curspace)
		[ $USED -ne 0 ] && error \
			"Used space ($USED) for project $TSTPRJID isn't 0."
	fi

	echo "Write files..."
	for i in $(seq 0 $INODES); do
		$RUNAS $DD of=$DIR/$tdir/$tfile-$i count=$BLK_CNT 2>/dev/null ||
			error "write failed"
			is_project_quota_supported &&
				change_project -p $TSTPRJID $DIR/$tdir/$tfile-$i
		echo "Iteration $i/$INODES completed"
	done
	cancel_lru_locks osc

	echo "Wait for setattr on objects finished..."
	wait_delete_completed

	sync; sync_all_data || true

	echo "Verify disk usage after write"
	USED=$(getquota -u $TSTID global curspace)
	[ $USED -lt $TOTAL_BLKS ] &&
		error "Used space for user $TSTID:$USED, expected:$TOTAL_BLKS"
	USED=$(getquota -g $TSTID global curspace)
	[ $USED -lt $TOTAL_BLKS ] &&
		error "Used space for group $TSTID:$USED, expected:$TOTAL_BLKS"
	if is_project_quota_supported; then
		USED=$(getquota -p $TSTPRJID global curspace)
		[ $USED -lt $TOTAL_BLKS ] && error \
			"Used space for project $TSTPRJID:$USED, expected:$TOTAL_BLKS"
	fi

	echo "Verify inode usage after write"
	USED=$(getquota -u $TSTID global curinodes)
	[ $USED -lt $INODES ] &&
		error "Used inode for user $TSTID is $USED, expected $INODES"
	USED=$(getquota -g $TSTID global curinodes)
	[ $USED -lt $INODES ] &&
		error "Used inode for group $TSTID is $USED, expected $INODES"
	if is_project_quota_supported; then
		USED=$(getquota -p $TSTPRJID global curinodes)
		[ $USED -lt $INODES ] && error \
			"Used inode for project $TSTPRJID is $USED, expected $INODES"
	fi

	cleanup_quota_test

	echo "Verify disk usage after delete"
	USED=$(getquota -u $TSTID global curspace)
	[ $USED -eq 0 ] || error "Used space for user $TSTID isn't 0. $USED"
	USED=$(getquota -u $TSTID global curinodes)
	[ $USED -eq 0 ] || error "Used inodes for user $TSTID isn't 0. $USED"
	USED=$(getquota -g $TSTID global curspace)
	[ $USED -eq 0 ] || error "Used space for group $TSTID isn't 0. $USED"
	USED=$(getquota -g $TSTID global curinodes)
	[ $USED -eq 0 ] || error "Used inodes for group $TSTID isn't 0. $USED"
	if is_project_quota_supported; then
		USED=$(getquota -p $TSTPRJID global curspace)
		[ $USED -eq 0 ] ||
			error "Used space for project $TSTPRJID isn't 0. $USED"
		USED=$(getquota -p $TSTPRJID global curinodes)
		[ $USED -eq 0 ] ||
			error "Used inodes for project $TSTPRJID isn't 0. $USED"
	fi
}
run_test 33 "Basic usage tracking for user & group & project"

# usage transfer test for user & group & project
test_34() {
	local BLK_CNT=2 # MB
	local project_supported="no"

	is_project_quota_supported && project_supported="yes"
	setup_quota_test || error "setup quota failed with $?"

	# make sure the system is clean
	local USED=$(getquota -u $TSTID global curspace)
	[ $USED -ne 0 ] && error "Used space ($USED) for user $TSTID isn't 0."
	USED=$(getquota -g $TSTID global curspace)
	[ $USED -ne 0 ] && error "Used space ($USED) for group $TSTID isn't 0."

	local USED=$(getquota -u $TSTID2 global curspace)
	[ $USED -ne 0 ] && error "Used space ($USED) for user $TSTID2 isn't 0."
	if [ $project_supported == "yes" ]; then
		USED=$(getquota -p $TSTPRJID global curspace)
		[ $USED -ne 0 ] && error \
			"Used space ($USED) for Project $TSTPRJID isn't 0."
	fi

	echo "Write file..."
	$DD of=$DIR/$tdir/$tfile count=$BLK_CNT 2>/dev/null ||
		error "write failed"
	cancel_lru_locks osc
	sync; sync_all_data || true

	echo "chown the file to user $TSTID"
	chown $TSTID $DIR/$tdir/$tfile || error "chown failed"

	echo "Wait for setattr on objects finished..."
	wait_delete_completed

	BLK_CNT=$((BLK_CNT * 1024))

	echo "Verify disk usage for user $TSTID"
	USED=$(getquota -u $TSTID global curspace)
	[ $USED -lt $BLK_CNT ] &&
		error "Used space for user $TSTID is ${USED}, expected $BLK_CNT"
	USED=$(getquota -u $TSTID global curinodes)
	[ $USED -ne 1 ] &&
		error "Used inodes for user $TSTID is $USED, expected 1"

	echo "chgrp the file to group $TSTID"
	chgrp $TSTID $DIR/$tdir/$tfile || error "chgrp failed"

	echo "Wait for setattr on objects finished..."
	wait_delete_completed

	echo "Verify disk usage for group $TSTID"
	USED=$(getquota -g $TSTID global curspace)
	[ $USED -ge $BLK_CNT ] ||
		error "Used space for group $TSTID is $USED, expected $BLK_CNT"
	USED=$(getquota -g $TSTID global curinodes)
	[ $USED -eq 1 ] ||
		error "Used inodes for group $TSTID is $USED, expected 1"

	# chown won't change the ost object group. LU-4345 */
	echo "chown the file to user $TSTID2"
	chown $TSTID2 $DIR/$tdir/$tfile || error "chown to $TSTID2 failed"

	echo "Wait for setattr on objects finished..."
	wait_delete_completed

	echo "change_project project id to $TSTPRJID"
	[ $project_supported == "yes" ] &&
		change_project -p $TSTPRJID $DIR/$tdir/$tfile
	echo "Wait for setattr on objects finished..."
	wait_delete_completed

	echo "Verify disk usage for user $TSTID2/$TSTID and group $TSTID"
	USED=$(getquota -u $TSTID2 global curspace)
	[ $USED -lt $BLK_CNT ] &&
		error "Used space for user $TSTID2 is $USED, expected $BLK_CNT"
	USED=$(getquota -u $TSTID global curspace)
	[ $USED -ne 0 ] &&
		error "Used space for user $TSTID is $USED, expected 0"
	USED=$(getquota -g $TSTID global curspace)
	[ $USED -lt $BLK_CNT ] &&
		error "Used space for group $TSTID is $USED, expected $BLK_CNT"
	if [ $project_supported == "yes" ]; then
		USED=$(getquota -p $TSTPRJID global curspace)
		[ $USED -lt $BLK_CNT ] && error \
			"Used space for group $TSTPRJID is $USED, expected $BLK_CNT"
	fi
	return 0
}
run_test 34 "Usage transfer for user & group & project"

# usage is still accessible across restart
test_35() {
	local BLK_CNT=2 # MB

	setup_quota_test || error "setup quota failed with $?"

	echo "Write file..."
	$RUNAS $DD of=$DIR/$tdir/$tfile count=$BLK_CNT 2>/dev/null ||
		error "write failed"
	is_project_quota_supported &&
		change_project -p $TSTPRJID $DIR/$tdir/$tfile
	cancel_lru_locks

	echo "Wait for setattr on objects finished..."
	wait_delete_completed

	sync; sync_all_data || true

	echo "Save disk usage before restart"
	local ORIG_USR_SPACE=$(getquota -u $TSTID global curspace)
	[ $ORIG_USR_SPACE -eq 0 ] &&
		error "Used space for user $TSTID is 0, expected ${BLK_CNT}M"
	local ORIG_USR_INODES=$(getquota -u $TSTID global curinodes)
	[ $ORIG_USR_INODES -eq 0 ] &&
		error "Used inodes for user $TSTID is 0, expected 1"
	echo "User $TSTID: ${ORIG_USR_SPACE}KB $ORIG_USR_INODES inodes"
	local ORIG_GRP_SPACE=$(getquota -g $TSTID global curspace)
	[ $ORIG_GRP_SPACE -eq 0 ] &&
		error "Used space for group $TSTID is 0, expected ${BLK_CNT}M"
	local ORIG_GRP_INODES=$(getquota -g $TSTID global curinodes)
	[ $ORIG_GRP_INODES -eq 0 ] &&
		error "Used inodes for group $TSTID is 0, expected 1"
	echo "Group $TSTID: ${ORIG_GRP_SPACE}KB $ORIG_GRP_INODES inodes"

	if is_project_quota_supported; then
		local ORIG_PRJ_SPACE=$(getquota -p $TSTPRJID global curspace)
		[ $ORIG_PRJ_SPACE -eq 0 ] && error \
			"Used space for project $TSTPRJID is 0, expected ${BLK_CNT}M"
		local ORIG_PRJ_INODES=$(getquota -p $TSTPRJID global curinodes)
		[ $ORIG_PRJ_INODES -eq 0 ] && error \
			"Used inodes for project $TSTPRJID is 0, expected 1"
		echo "Project $TSTPRJID: ${ORIG_PRJ_SPACE}KB $ORIG_PRJ_INODES inodes"
	fi

	log "Restart..."
	stopall
	setupall
	wait_recovery_complete
	quota_init

	echo "Verify disk usage after restart"
	local USED=$(getquota -u $TSTID global curspace)
	(( $USED == $ORIG_USR_SPACE )) || {
		ls -al $DIR/$tdir/$tfile
		$LFS quota -v -u $TSTID $DIR
		error "Used space for user $TSTID changed from " \
			"$ORIG_USR_SPACE to $USED"
	}
	USED=$(getquota -u $TSTID global curinodes)
	[ $USED -eq $ORIG_USR_INODES ] ||
		error "Used inodes for user $TSTID changed from " \
			"$ORIG_USR_INODES to $USED"
	USED=$(getquota -g $TSTID global curspace)
	[ $USED -eq $ORIG_GRP_SPACE ] ||
		error "Used space for group $TSTID changed from " \
			"$ORIG_GRP_SPACE to $USED"
	USED=$(getquota -g $TSTID global curinodes)
	[ $USED -eq $ORIG_GRP_INODES ] ||
		error "Used inodes for group $TSTID changed from " \
			"$ORIG_GRP_INODES to $USED"
	if [[ $project_supported == "yes" ]]; then
		USED=$(getquota -p $TSTPRJID global curinodes)
		(( $USED == $ORIG_PRJ_INODES )) ||
			error "Used inodes for project $TSTPRJID " \
				"changed from $ORIG_PRJ_INODES to $USED"
		USED=$(getquota -p $TSTPRJID global curspace)
		[ $USED -eq $ORIG_PRJ_SPACE ] ||
			error "Used space for project $TSTPRJID "\
				"changed from $ORIG_PRJ_SPACE to $USED"
	fi

	# check if the vfs_dq_init() is called before writing
	echo "Append to the same file..."
	$RUNAS $DD of=$DIR/$tdir/$tfile count=$BLK_CNT seek=1 2>/dev/null ||
		error "write failed"
	cancel_lru_locks osc
	sync; sync_all_data || true

	echo "Verify space usage is increased"
	USED=$(getquota -u $TSTID global curspace)
	[ $USED -gt $ORIG_USR_SPACE ] ||
		error "Used space for user $TSTID isn't increased" \
			"orig:$ORIG_USR_SPACE, now:$USED"
	USED=$(getquota -g $TSTID global curspace)
	[ $USED -gt $ORIG_GRP_SPACE ] ||
		error "Used space for group $TSTID isn't increased" \
			"orig:$ORIG_GRP_SPACE, now:$USED"
	if [[ $project_supported == "yes" ]]; then
		USED=$(getquota -p $TSTPRJID global curspace)
		(( $USED > $ORIG_PRJ_SPACE )) ||
			error "Used space for project $TSTPRJID isn't " \
				"increased orig:$ORIG_PRJ_SPACE, now:$USED"
	fi
}
run_test 35 "Usage is still accessible across reboot"

# chown/chgrp to the file created with MDS_OPEN_DELAY_CREATE
# LU-5006
test_37() {
	[ "$MDS1_VERSION" -lt $(version_code 2.6.93) ] &&
		skip "Old server doesn't have LU-5006 fix."

	setup_quota_test || error "setup quota failed with $?"

	# make sure the system is clean
	local USED=$(getquota -u $TSTID global curspace)
	[ $USED -ne 0 ] &&
		error "Used space ($USED) for user $TSTID isn't 0."

	# create file with MDS_OPEN_DELAY_CREATE flag
	$LFS setstripe -c 1 -i 0 $DIR/$tdir/$tfile ||
		error "Create file failed"
	# write to file
	$DD of=$DIR/$tdir/$tfile count=1 conv=notrunc \
		oflag=sync || error "Write file failed"
	# chown to the file
	chown $TSTID $DIR/$tdir/$tfile || error "Chown to file failed"

	# wait for setattr on objects finished..."
	wait_delete_completed

	USED=$(getquota -u $TSTID global curspace)
	[ $USED -ne 0 ] || quota_error u $TSTUSR "Used space is 0"
}
run_test 37 "Quota accounted properly for file created by 'lfs setstripe'"

# LU-8801
test_38() {
	[ "$MDS1_VERSION" -lt $(version_code 2.8.60) ] &&
		skip "Old server doesn't have LU-8801 fix."

	[ "$UID" != 0 ] && skip_env "must run as root" && return

	setup_quota_test || error "setup quota failed with $?"

	# make sure the system is clean
	local USED=$(getquota -u $TSTID global curspace)
	[ $USED -ne 0 ] &&
		error "Used space ($USED) for user $TSTID isn't 0."
	USED=$(getquota -u $TSTID2 global curspace)
	[ $USED -ne 0 ] &&
		error "Used space ($USED) for user $TSTID2 isn't 0."

	local TESTFILE="$DIR/$tdir/$tfile"
	local file_cnt=10000

	# Generate id entries in accounting file
	echo "Create $file_cnt files..."
	for i in `seq $file_cnt`; do
		touch $TESTFILE-$i
		chown $((file_cnt - i)):$((file_cnt - i)) $TESTFILE-$i ||
			error "failed to chown $TESTFILE-$i"
	done
	cancel_lru_locks osc
	sync; sync_all_data || true

	local procf="osd-$mds1_FSTYPE.$FSNAME-MDT0000"
	procf=${procf}.quota_slave.acct_user
	local acct_cnt

	acct_cnt=$(do_facet mds1 $LCTL get_param $procf | grep "id:" | \
		   awk '{if ($3 < 10000) {print $3}}' | wc -l)
	echo "Found $acct_cnt id entries"

	[ $file_cnt -eq $acct_cnt ] || {
		do_facet mds1 $LCTL get_param $procf
		error "skipped id entries"
	}
}
run_test 38 "Quota accounting iterator doesn't skip id entries"

test_39() {
	local TESTFILE="$DIR/$tdir/project"
	! is_project_quota_supported &&
		skip "Project quota is not supported"

	setup_quota_test || error "setup quota failed with $?"

	touch $TESTFILE
	projectid=($(lfs project $TESTFILE))
	(( projectid == 0 )) ||
		error "Project id should be 0, not $projectid"
	change_project -p 1024 $TESTFILE
	projectid=($(lfs project $TESTFILE))
	(( projectid == 1024 )) ||
		error "Project id should be 1024, not $projectid"

	stopall || error "failed to stopall (1)"
	mount
	setupall
	projectid=($(lfs project $TESTFILE))
	(( projectid == 1024 )) ||
		error "Project id should be 1024, not $projectid"
}
run_test 39 "Project ID interface works correctly"

test_40a() {
	! is_project_quota_supported &&
		skip "Project quota is not supported"
	local dir1="$DIR/$tdir/dir1"
	local dir2="$DIR/$tdir/dir2"

	setup_quota_test || error "setup quota failed with $?"

	mkdir -p $dir1 $dir2
	change_project -sp 1 $dir1 && touch $dir1/1
	change_project -sp 2 $dir2

	ln $dir1/1 $dir2/1_link &&
		error "Hard link across different project quota should fail"
	return 0
}
run_test 40a "Hard link across different project ID"

test_40b() {
	! is_project_quota_supported &&
		skip "Project quota is not supported"
	local dir1="$DIR/$tdir/dir1"
	local dir2="$DIR/$tdir/dir2"

	setup_quota_test || error "setup quota failed with $?"
	mkdir -p $dir1 $dir2
	change_project -sp 1 $dir1 && touch $dir1/1
	change_project -sp 2 $dir2

	mv $dir1/1 $dir2/2 || error "mv failed $?"
	local projid=$(lfs project $dir2/2 | awk '{print $1}')
	[ "$projid" -eq 2 ] || error "project id expected 2 not $projid"
}
run_test 40b "Mv across different project ID"

test_40c() {
	[ "$MDSCOUNT" -lt "2" ] && skip "needs >= 2 MDTs"
		! is_project_quota_supported &&
			skip "Project quota is not supported"

	setup_quota_test || error "setup quota failed with $?"
	local dir="$DIR/$tdir/dir"

	mkdir -p $dir && change_project -sp 1 $dir
	$LFS mkdir -i 1 $dir/remote_dir || error "create remote dir failed"
	local projid=$(lfs project -d $dir/remote_dir | awk '{print $1}')
	[ "$projid" != "1" ] && error "projid id expected 1 not $projid"
	touch $dir/remote_dir/file
	#verify inherit works file for remote dir.
	local projid=$(lfs project -d $dir/remote_dir/file | awk '{print $1}')
	[ "$projid" != "1" ] &&
		error "file under remote dir expected 1 not $projid"

	#Agent inode should be ignored for project quota
	local used=$(getquota -p 1 global curinodes)
	[ $used -eq 3 ] ||
		error "file count expected 3 got $used"
}
run_test 40c "Remote child Dir inherit project quota properly"

test_40d() {
	[ "$MDSCOUNT" -lt "2" ] && skip_env "needs >= 2 MDTs"
	is_project_quota_supported || skip "Project quota is not supported"

	setup_quota_test || error "setup quota failed with $?"
	local dir="$DIR/$tdir/dir"

	mkdir -p $dir
	$LFS setdirstripe -D -c 2 -i -1 $dir || error "setdirstripe failed"
	change_project -sp $TSTPRJID $dir ||
		error "change project on $dir failed"
	for i in $(seq 5); do
		mkdir -p $dir/d$i/d$i ||
			error "mkdir $dir/d$i/d$i failed"
		local projid=$($LFS project -d $dir/d$i/d$i |
			       awk '{print $1}')
		[ "$projid" == "$TSTPRJID" ] ||
			error "projid id expected $TSTPRJID not $projid"
		touch $dir/d$i/d$i/file
		#verify inherit works file for stripe dir.
		local projid=$($LFS project -d $dir/d$i/d$i/file | awk '{print $1}')
		[ "$projid" == "$TSTPRJID" ] ||
			error "file under remote dir expected 1 not $projid"
	done

	# account should be 1 + (2 + 1) *10 + 1 * 5
	local used=$(getquota -p $TSTPRJID global curinodes)
	[ $used -eq 36 ] ||
		error "file count expected 36 got $used"
}
run_test 40d "Stripe Directory inherit project quota properly"

test_41() {
	is_project_quota_supported ||
		skip "Project quota is not supported"
	setup_quota_test || error "setup quota failed with $?"
	local dir="$DIR/$tdir/dir"
	local file="$dir/$tfile"
	local blimit=102400
	local ilimit=4096
	local projid=$((testnum * 1000))

	quota_init

	# enable mdt/ost quota
	set_mdt_qtype ugp || error "enable mdt quota failed"
	set_ost_qtype ugp || error "enable ost quota failed"

	local statfs_prj_orig=$($LCTL get_param -n llite.*.statfs_project)
	(( statfs_prj_orig == 1 )) ||
		$LCTL set_param llite.*.statfs_project=1
	stack_trap "$LCTL set_param llite.*.statfs_project=$statfs_prj_orig"

	test_mkdir -p $dir && change_project -sp $projid $dir
	$LFS setquota -p $projid -b 0 -B ${blimit}K -i 0 -I $ilimit $dir ||
		error "set project quota failed"
	touch $file || error "touch $file failed"
	$LFS project $file
	local file_proj=($($LFS project $file))
	[[ ${file_proj[0]} == $projid ]] || error "project not set on $file"

	sync; sync_all_data
	sleep_maxage

	# check if df output works as expected
	echo "== global statfs: $MOUNT =="
	df -kP $MOUNT; df -iP $MOUNT; $LFS quota -p $projid $dir
	echo
	echo "== project statfs (prjid=$projid): $dir =="
	df -kP $dir; df -iP $dir
	local bused=$(getquota -p $projid global curspace)
	local iused=$(getquota -p $projid global curinodes)
	local expected="$ilimit$iused"

	wait_update $HOSTNAME "df -iP $dir |
		awk \\\"/$FSNAME/\\\"'{print \\\$2 \\\$3}'" "$expected" ||
		error "failed to get correct statfs for project quota"

	expected=$(df -kP $dir | awk "/$FSNAME/"' {print $2}')
	(( expected == blimit )) ||
		error "blimit mismatch: $expected != $blimit"

	# zfs block size is 4K, while quota is printed in 1K, df result may be
	# larger than quota result, but it's no more than 3K
	expected=$(df -kP $dir | awk "/$FSNAME/"' {print $3}')
	(( expected - bused < 4)) || error "bused mismatch: $expected != $bused"

	# check if df output on regular file works as expected
	echo "== project statfs on file (prjid=$projid): $file =="
	df -kP $file; df -iP $file; $LFS quota -p $projid $dir
	local bused=$(getquota -p $projid global curspace)
	local iused=$(getquota -p $projid global curinodes)
	local expected="$ilimit$iused"

	wait_update $HOSTNAME "df -iP $dir |
		awk \\\"/$FSNAME/\\\"'{print \\\$2 \\\$3}'" "$expected" ||
		error "failed to get correct statfs for project quota"

	# disable statfs_project and check again
	$LCTL set_param llite.*.statfs_project=0

	expected=$({ df -kP $MOUNT; df -iP $MOUNT; } | \
		awk '/'$FSNAME'/ { printf "%d %d ", $2,$3 }')

	wait_update $HOSTNAME "{ df -kP $dir; df -iP $dir; } |
		awk '/$FSNAME/ { printf \\\"%d %d \\\", \\\$2,\\\$3 }'" \
			"$expected" ||
		error "failed to get correct statfs when statfs_project=0"
}
run_test 41 "df should return projid-specific values"

test_lfs_quota()
{
	local qdtype=$1
	local qtype=$2
	local bsl
	local bhl
	local isl
	local ihl

	eval $($LFS quota $qtype 2147483647 $MOUNT |
	    awk 'NR = 2 {printf("bsl=%d;bhl=%d;isl=%d;ihl=%d;", \
				$3, $4, $7, $8)}')

	(( $bsl != 0 || $bhl != 0 || $isl != 0 || $ihl != 0 )) &&
		skip "qid 2147483647 is already used"

	$LFS setquota $qdtype -b 100M -B 200M $MOUNT ||
		error "fail to set default quota"

	eval $($LFS quota $qtype 2147483647 $MOUNT |
	    awk 'NR = 2 {printf("bsl=%d;bhl=%d;isl=%d;ihl=%d;", \
				$3, $4, $7, $8)}')

	[ $bsl -ne 102400 -o $bhl -ne 204800 ] &&
		error "fail to include default block quota"

	$LFS setquota $qdtype -i 10K -I 20K $MOUNT ||
		error "fail to set default quota"

	eval $($LFS quota $qtype 2147483647 $MOUNT |
	    awk 'NR = 2 {printf("bsl=%d;bhl=%d;isl=%d;ihl=%d;", \
				$3, $4, $7, $8)}')

	[ $isl -ne 10240 -o $ihl -ne 20480 ] &&
		error "fail to include default file quota"
}

test_42()
{
	setup_quota_test || error "setup quota failed with $?"
	quota_init

	test_lfs_quota "-U" "-u"
	test_lfs_quota "-G" "-g"
	is_project_quota_supported && test_lfs_quota "-P" "-p"

	cleanup_quota_test
}
run_test 42 "lfs quota should include default quota info"

# Count the IDs in a range of project IDs which have a given hard limit
# in the global index copy of a quota slave.
# usage: count_prj_limits_on_qsd facet dev base count limit
#   facet: facet of the quota slave, e.g. ost1
#   dev:   target name of the quota slave, e.g. OST0000
#   base:  first project ID of the range
#   count: number of project IDs in the range
#   limit: hard limit to match, in kbytes
# Prints the number of matching IDs.
count_prj_limits_on_qsd() {
	local facet=$1
	local dev=$2
	local base=$3
	local count=$4
	local limit=$5

	do_facet $facet $LCTL get_param -n \
		osd-*.*-${dev}.quota_slave.limit_project |
		awk -v lo=$base -v hi=$((base + count)) -v lim=$limit '
		/id:/ { id = $NF + 0; next }
		/hard:/ {
			h = $0; sub(/.*hard: */, "", h); sub(/,.*/, "", h)
			if (id >= lo && id < hi && h + 0 == lim) n++
		}
		END { print n + 0 }'
}

# Wait until a quota slave has the expected number of IDs with a limit.
# usage: wait_prj_limits_on_qsd facet dev base count limit expect deadline
#   facet, dev, base, count, limit: as for count_prj_limits_on_qsd()
#   expect:   number of matching IDs to wait for
#   deadline: value of $SECONDS after which to give up
# Returns 0 when the count is reached, 1 on timeout.
wait_prj_limits_on_qsd() {
	local facet=$1
	local dev=$2
	local base=$3
	local count=$4
	local limit=$5
	local expect=$6
	local deadline=$7
	local n

	while true; do
		n=$(count_prj_limits_on_qsd $facet $dev $base $count $limit)
		(( n == expect )) && return 0
		(( SECONDS < deadline )) || break
		sleep 1
	done
	echo "$dev: $n IDs with limit $limit, expected $expect"
	return 1
}

test_47() {
	is_project_quota_supported || skip "project quota is not supported"
	(( OST1_VERSION >= $(version_code 2.17.61.120) )) ||
		skip "need OST >= 2.17.61.120 for sorted deferred updates"

	local base=60000
	local count=500
	local limit=1048576
	local par=8
	# must stay well below QSD_WB_INTERVAL (60s), after which the slave
	# reintegrates and would hide a stalled deferred update list
	local wait=30
	local deadline
	local dev
	local i

	setup_quota_test || error "setup quota failed with $?"
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	quota_init

	stack_trap "seq $base $((base + count - 1)) |
		xargs -P $par -I{} $LFS setquota -p {} --delete $MOUNT"

	# set limits from several processes at once, so that the glimpses
	# reach the quota slaves out of order and get deferred
	seq $base $((base + count - 1)) |
		xargs -P $par -I{} $LFS setquota -p {} -B $limit -I 0 $MOUNT ||
		error "set project quota failed"

	deadline=$((SECONDS + wait))
	for ((i = 1; i <= OSTCOUNT; i++)); do
		dev=$(printf "OST%04x" $((i - 1)))
		wait_prj_limits_on_qsd ost$i $dev $base $count $limit \
			$count $deadline ||
			error "$dev: new limits not on quota slave"
	done

	seq $base $((base + count - 1)) |
		xargs -P $par -I{} $LFS setquota -p {} --delete $MOUNT ||
		error "delete project quota failed"

	deadline=$((SECONDS + wait))
	for ((i = 1; i <= OSTCOUNT; i++)); do
		dev=$(printf "OST%04x" $((i - 1)))
		wait_prj_limits_on_qsd ost$i $dev $base $count $limit \
			0 $deadline ||
			error "$dev: deleted limits still on quota slave"
	done

	cleanup_quota_test
}
run_test 47 "parallel setquota limits reach all quota slaves"

test_delete_qid()
{
	local qslv_file=$1
	local qtype_file=$2
	local qtype=$3
	local qid=$4
	local osd="osd-$ost1_FSTYPE"
	local qmt=$FSNAME-QMT0000
	local qtype_param=qmt.$qmt.dt-0x0.$qtype_file

	rm -f $DIR/$tdir/$tfile
	touch $DIR/$tdir/$tfile
	chmod a+rw $DIR/$tdir/$tfile
	[[ $qtype_file =~ prj ]] && change_project -sp $qid $DIR/$tdir/$tfile

	local idx=$($LFS getstripe -i $DIR/$tdir/$tfile)
	local ost=$(ostname_from_index $idx)
	local facet=ost$((idx + 1))

	$LFS setquota $qtype $qid -B 300M $MOUNT || error "set quota failed"
	$RUNAS $DD of=$DIR/$tdir/$tfile count=1 || error "failed to dd"

	echo "checking $qid exists on $SINGLEMDS and $facet"
	wait_update_facet_cond $SINGLEMDS "$LCTL get_param $qtype_param |
				      grep -E 'id: *$qid'" "=~" "$qid" || {
		do_facet $SINGLEMDS "$LCTL get_param $qtype_param"
		$LFS quota -a $qtype $DIR
		error "QMT: $SINGLEMDS no qid $qid is found"
	}
	wait_update_facet_cond $facet "$LCTL get_param $osd.$ost.$qslv_file |
				      grep -E 'id: *$qid'" "=~" "$qid" || {
		do_facet $facet "$LCTL get_param $qtype_param"
		$LFS quota -a $qtype $DIR
		error "QSD: $facet no qid $qid is found on $ost"
	}

	echo "checking $qid removed on $SINGLEMDS and $facet"
	$LFS setquota $qtype $qid --delete $MOUNT
	wait_update_facet $SINGLEMDS "$LCTL get_param $qtype_param |
				      grep -E 'id: *$qid'" "" || {
		do_facet $SINGLEMDS "$LCTL get_param $qtype_param"
		$LFS quota -a $qtype $DIR
		error "QMT: $SINGLEMDS qid $qid is not deleted"
	}
	wait_update_facet $facet "$LCTL get_param $osd.$ost.$qslv_file |
				  grep -E 'id: *$qid'" "" || {
		do_facet $facet "$LCTL get_param $qtype_param"
		$LFS quota -a $qtype $DIR
		error "QSD: $facet qid $qid is not deleted"
	}

	echo "checking $qid recreated on $SINGLEMDS and $facet"
	$LFS setquota $qtype $qid -B 500M $MOUNT || error "set new quota failed"
	$RUNAS $DD of=$DIR/$tdir/$tfile count=2 || error "failed to dd again"
	wait_update_facet_cond $SINGLEMDS "$LCTL get_param $qtype_param |
					   grep -E 'id: *$qid'" "=~" "$qid" || {
		do_facet $SINGLEMDS "$LCTL get_param $qtype_param"
		$LFS quota -a $qtype $DIR
		error "QMT: $SINGLEMDS qid $pid is not recreated"
	}
	wait_update_facet_cond $facet "$LCTL get_param $osd.$ost.$qslv_file |
				       grep -E 'id: *$qid'" "=~" "$qid" || {
		do_facet $facet "$LCTL get_param $qtype_param"
		$LFS quota -a $qtype $DIR
		error "QSD: $facet qid $qid is not recreated"
	}
}

test_48()
{
	setup_quota_test || error "setup quota failed with $?"
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	quota_init

	test_delete_qid "quota_slave.limit_user" "glb-usr" "-u" $TSTID
	test_delete_qid "quota_slave.limit_group" "glb-grp" "-g" $TSTID
	is_project_quota_supported &&
	    test_delete_qid "quota_slave.limit_project" "glb-prj" "-p" "10000"

	cleanup_quota_test
}
run_test 48 "lfs quota --delete should delete quota project ID"

test_get_allquota() {
	local file_cnt=$1
	local start_qid=$2
	local end_qid=$3
	local u_blimit=$4
	local u_ilimit=$5
	local g_blimit=$6
	local g_ilimit=$7
	local TFILE="$DIR/$tdir/$tfile-0"

	local u_blimits
	local u_ilimits
	local g_blimits
	local g_ilimits
	local u_busage
	local u_busage2
	local g_busage
	local g_busage2
	local u_iusage
	local u_iusage2
	local g_iusage
	local g_iusage2
	local start
	local total

	local qid_cnt=$file_cnt

	[ $end_qid -ne 0 ] && qid_cnt=$((end_qid - start_qid + 1))
	[ $end_qid -ge $file_cnt ] &&
		qid_cnt=$((qid_cnt - end_qid + file_cnt))
	[ $qid_cnt -le 0 ] && error "quota ID count is wrong"

	cancel_lru_locks osc
	sync; sync_all_data || true
	sleep 5

	cnt=$($LFS quota -a -s $start_qid -e $end_qid -u $MOUNT | wc -l)
	[ $cnt -ge $((qid_cnt + 2)) ] || error "failed to get all usr quota"
	cnt=$($LFS quota -a -s $start_qid -e $end_qid -g $MOUNT | wc -l)
	[ $cnt -ge $((qid_cnt + 2)) ] || error "failed to get all grp quota"

	eval $($LFS quota -a -s $start_qid -e $end_qid -u $MOUNT |
	    awk 'NR > 2 {printf("u_blimits[%d]=%d;u_ilimits[%d]=%d; \
		 u_busage[%d]=%d;u_iusage[%d]=%d;", \
		 NR, $5, NR, $9, NR, $3, NR, $7)}')
	eval $($LFS quota -a -s $start_qid -e $end_qid -g $MOUNT |
	    awk 'NR > 2 {printf("g_blimits[%d]=%d;g_ilimits[%d]=%d; \
		 g_busage[%d]=%d;g_iusage[%d]=%d;", \
		 NR, $5, NR, $9, NR, $3, NR, $7)}')

	for i in $(seq $qid_cnt); do
		[ $i -le 2 ] && continue

		[ ${u_ilimits[$i]} -eq $u_ilimit ] ||
		error "file limit for user ID $((start_qid + i - 3)) is wrong"
		[ ${u_blimits[$i]} -eq $u_blimit ] ||
		error "block limit for user ID $((start_qid + i - 3)) is wrong"
		[ ${g_ilimits[$i]} -eq $g_ilimit ] ||
		error "file limit for group ID $((start_qid + i - 3)) is wrong"
		[ ${g_blimits[$i]} -eq $g_blimit ] ||
		error "block limit for group ID $((start_qid + i - 3)) is wrong"
	done

	echo "Create $qid_cnt files..."
	createmany -W 4096 -U $start_qid -G $start_qid -o ${TFILE} $qid_cnt ||
			error "failed to create many files"

	cancel_lru_locks osc
	sync; sync_all_data || true
	sleep 5

	start=$SECONDS
	$LFS quota -a -s $start_qid -e $end_qid -u $MOUNT | head -n 50
	total=$((SECONDS - start))
	(( end - start > 0 )) &&
		echo "time=$total, rate=$((qid_cnt / total))/s" ||
		echo "time=0, rate=$qid_cnt/0"

	start=$SECONDS
	$LFS quota -a -s $start_qid -e $end_qid -g $MOUNT | head -n 50
	total=$((SECONDS - start))
	(( end - start > 0 )) &&
		echo "time=$total, rate=$((qid_cnt / total))/s" ||
		echo "time=0, rate=$qid_cnt/0"

	cnt=$($LFS quota -a -s $start_qid -e $end_qid -u $MOUNT | wc -l)
	[ $cnt -ge $((qid_cnt + 2)) ] || error "failed to get all usr quota"
	cnt=$($LFS quota -a -s $start_qid -e $end_qid -g $MOUNT | wc -l)
	[ $cnt -ge $((qid_cnt + 2)) ] || error "failed to get all grp quota"

	eval $($LFS quota -a -s $start_qid -e $end_qid -u $MOUNT |
	    awk 'NR > 2 {printf("u_blimits[%d]=%d;u_ilimits[%d]=%d; \
		 u_busage2[%d]=%d;u_iusage2[%d]=%d;", \
		 NR, $5, NR, $9, NR, $3, NR, $7)}')
	eval $($LFS quota -a -s $start_qid -e $end_qid  -g $MOUNT |
	    awk 'NR > 2 {printf("g_blimits[%d]=%d;g_ilimits[%d]=%d; \
		 g_busage2[%d]=%d;g_iusage2[%d]=%d;", \
		 NR, $5, NR, $9, NR, $3, NR, $7)}')

	sz=$((sz / 1024))
	for i in $(seq $qid_cnt); do
		[ $i -le 2 ] && continue

		[ ${u_ilimits[$i]} -eq $u_ilimit ] ||
		error "file limit for user ID $((start_qid + i - 3)) is wrong"
		[ ${u_blimits[$i]} -eq $u_blimit ] ||
		error "block limit for user ID $((start_qid + i - 3)) is wrong"
		[ ${g_ilimits[$i]} -eq $g_ilimit ] ||
		error "file limit for group ID $((start_qid + i - 3)) is wrong"
		[ ${g_blimits[$i]} -eq $g_blimit ] ||
		error "block limit for group ID $((start_qid + i - 3)) is wrong"
		[ ${u_iusage2[$i]} -eq $((u_iusage[$i] + 1)) ] ||
		error "file usage for user ID $((start_qid + i - 3)) is wrong" \
			"${u_iusage[$i]}, ${u_iusage2[$i]}"
		[ ${u_busage2[$i]} -ge $((u_busage[$i] + 4)) ] ||
		error "block usage for user ID $((start_qid + i - 3)) wrong" \
			"${u_busage[$i]}, ${u_busage2[$i]}"
		[ ${g_iusage2[$i]} -eq $((g_iusage[$i] + 1)) ] ||
		error "file usage for group ID $((start_qid + i - 3)) wrong" \
			"${g_iusage[$i]}, ${g_iusage2[$i]}"
		[ ${g_busage2[$i]} -ge $((g_busage[$i] + 4)) ] ||
		error "block usage for group ID $((start_qid + i - 3)) wrong" \
			"${g_busage[$i]}, ${g_busage2[$i]}"
	done

	unlinkmany ${TFILE} $qid_cnt
}

test_49a()
{
	(( MDS1_VERSION >= $(version_code 2.15.60) )) ||
		skip "Need MDS version at least 2.15.60"

	local u_blimit=102400
	local u_ilimit=10240
	local g_blimit=204800
	local g_ilimit=20480
	local step=1000

	setup_quota_test || error "setup quota failed with $?"
	stack_trap cleanup_quota_test EXIT

	[ "$SLOW" = "yes" ] && total_file_cnt=20000 || total_file_cnt=1000
	total_file_cnt=${NUM_QIDS:-$total_file_cnt}

	local start=$SECONDS

	echo "setquota for users and groups"
	#define OBD_FAIL_QUOTA_NOSYNC		0xA09
	stack_trap "do_facet mds1 $LCTL set_param fail_loc=0"
	do_facet mds1 $LCTL set_param fail_loc=0xa09
	seq $total_file_cnt | xargs -P 8 -I{} sh -c "
		$LFS setquota -u {} -B $u_blimit -I $u_ilimit $MOUNT &&
		$LFS setquota -g {} -B $g_blimit -I $g_ilimit $MOUNT" ||
			error "failed to setquota"
	echo "lfs setquota: $total_file_cnt / $((SECONDS - start)) seconds"
	do_facet mds1 $LCTL set_param fail_loc=0

	start=$SECONDS
	$LFS quota -a -u $MOUNT | head -n 100
	echo "get all usr quota: $total_file_cnt / $((SECONDS - start)) seconds"

	start=$SECONDS
	$LFS quota -a -g $MOUNT | tail -n 100
	echo "get all grp quota: $total_file_cnt / $((SECONDS - start)) seconds"

	for ((count = 10; count < total_file_cnt; count += step)); do
		test_get_allquota $total_file_cnt $count $((count + step)) \
			$u_blimit $u_ilimit $g_blimit $g_ilimit

		count=$((count + step))
	done;

	do_facet mds1 $LCTL set_param fail_loc=0xa09
	seq $total_file_cnt | xargs -P 8 -I{} sh -c "
		$LFS setquota -u {} --delete $MOUNT &&
		$LFS setquota -g {} --delete $MOUNT" ||
			error "failed to delete quota"
	do_facet mds1 $LCTL set_param fail_loc=0
}
run_test 49a "lfs quota -a prints the quota usage for all quota IDs"

test_49b() {
	local root_name

	(( MDS1_VERSION >= $(version_code v2_15_61-145-g3edc718) )) ||
		skip "Need MDS version >= 2.15.61 for lfs quota all support"

	root_name=$($LFS quota -a -u --show-root --busage $DIR |
			awk '/root/ {print $1}')
	# check username is not merged with the usage
	[[ $root_name == "root" ]] || error "root name is insane: $root_name"
}
run_test 49b "lfs quota -a --blocks has a delimiter"

test_49c() {
	(( CLIENT_VERSION >= $(version_code 2.17.57) )) ||
		skip "Need client version >= 2.17.57 for long option fix"

	local nodir=$DIR/nonexistent

	$LFS quota --user $TSTUSR $DIR ||
		error "'quota --user $TSTUSR $DIR' failed"
	$LFS quota --group $TSTUSR $DIR ||
		error "'quota --group $TSTUSR $DIR' failed"
	$LFS quota --default-usr $DIR ||
		error "'quota --default-usr $DIR' failed"
	$LFS quota --default-usr $nodir &&
		error "'quota --default-usr $nodir' should have failed"
	$LFS quota --default-grp $DIR ||
		error "'quota --default-grp $DIR' failed"
	$LFS quota --default-grp $nodir &&
		error "'quota --default-grp $nodir' should have failed"

	if is_project_quota_supported; then
		$LFS quota --projid $TSTPRJID $DIR ||
			error "'quota --projid $TSTPRJID $DIR' failed"
		$LFS quota --default-prj $DIR ||
			error "'quota --default-prj $DIR' failed"
		$LFS quota --default-prj $nodir &&
			error "'quota --default-prj $nodir' should have failed"
	fi

	(( MDS1_VERSION >= $(version_code v2_15_61-145-g3edc718) )) ||
		skip "Need MDS >= 2.15.61 for 'lfs quota --all'"

	$LFS quota --all -u $DIR || error "'quota --all -u $DIR' failed"
	$LFS quota --all -g $DIR || error "'quota --all -g $DIR' failed"

	if is_project_quota_supported; then
		$LFS quota --all -p $DIR || error "'quota --all -p $DIR' failed"
	fi

	return 0
}
run_test 49c "lfs quota long options don't consume an extra argument"

test_49d() {
	(( CLIENT_VERSION >= $(version_code 2.17.57) )) ||
		skip "Need client version >= 2.17.57 for 'lfs quota -d' fix"

	local out

	out=$($LFS quota -d "," -u $TSTUSR $DIR) ||
		error "'quota -d , -u $TSTUSR' failed"
	[[ "$out" =~ "," ]] || error "no ',' delimiter for -d: '$out'"

	out=$($LFS quota --delimiter="," -u $TSTUSR $DIR) ||
		error "'quota --delimiter=, -u $TSTUSR' failed"
	[[ "$out" =~ "," ]] || error "no ',' delimiter for --delimiter: '$out'"
}
run_test 49d "lfs quota -d and --delimiter both work"

test_50() {
	! is_project_quota_supported &&
		skip "Project quota is not supported"

	setup_quota_test || error "setup quota failed with $?"
	local dir1="$DIR/$tdir/dir1"
	local dir2="$DIR/$tdir/dir2"

	mkdir -p $dir1 && change_project -sp 1 $dir1
	mkdir -p $dir2 && change_project -sp 2 $dir2
	for num in $(seq 1 10); do
		touch $dir1/file_$num $dir2/file_$num
		ln -s $dir1/file_$num $dir1/file_$num"_link"
		ln -s $dir2/file_$num $dir2/file_$num"_link"
	done

	count=$($LFS find --projid 1 $DIR | wc -l)
	[ "$count" != 21 ] && error "expected 21 but got $count"

	# 1(projid 0 dir) + 1(projid 2 dir) + 20(projid 2 files)
	count=$($LFS find ! --projid 1 $DIR/$tdir | wc -l)
	[ $count -eq 22 ] || error "expected 22 but got $count"
}
run_test 50 "Test if lfs find --projid works"

test_51() {
	! is_project_quota_supported &&
		skip "Project quota is not supported"
	setup_quota_test || error "setup quota failed with $?"
	local dir="$DIR/$tdir/dir"

	mkdir $dir && change_project -sp 1 $dir
	local used=$(getquota -p 1 global curinodes)
	[ $used != "1" ] && error "expected 1 got $used"

	touch $dir/1
	touch $dir/2
	cp $dir/2 $dir/3
	used=$(getquota -p 1 global curinodes)
	[ $used != "4" ] && error "expected 4 got $used"

	$DD of=$DIR/$tdir/6 count=1
	#try cp to dir
	cp $DIR/$tdir/6 $dir/6
	used=$(getquota -p 1 global curinodes)
	[ $used != "5" ] && error "expected 5 got $used"

	#try mv to dir
	mv $DIR/$tdir/6 $dir/7
	used=$(getquota -p 1 global curinodes)
	[ $used -eq 6 ] || error "expected 6 got $used"
}
run_test 51 "Test project accounting with mv/cp"

test_52() {
	! is_project_quota_supported &&
		skip "Project quota is not supported"

	(( MDS1_VERSION >= $(version_code 2.14.55) )) ||
		skip "Need MDS version at least 2.14.55"

	setup_quota_test || error "setup quota failed with $?"

	local dir1=$DIR/$tdir/t52_dir1
	local dir2=$DIR/$tdir/t52_dir2

	mkdir $dir1 || error "failed to mkdir $dir1"
	mkdir $dir2 || error "failed to mkdir $dir2"

	$LFS project -sp 1000 $dir1 || error "fail to set project on $dir1"
	$LFS project -sp 1001 $dir2 || error "fail to set project on $dir2"

	$DD of=$dir1/$tfile count=100 ||
		error "failed to create and write $dir1/$tfile"

	cancel_lru_locks osc
	sync; sync_all_data || true

	local attrs=($(lsattr -p $dir1/$tfile))
	(( ${attrs[0]} == 1000 )) ||
		error "project ID on $dir1/$tfile is not inherited"

	$LFS quota -p 1000 $DIR
	$LFS quota -p 1001 $DIR

	local prev_used=$(getquota -p 1000 global curspace)
	local prev_used2=$(getquota -p 1001 global curspace)

	mrename $dir1 $dir2/tdir || log "rename directory return $?"

	local inum_before=$(ls -i $dir1/$tfile | awk '{print $1}')
	mrename $dir1/$tfile $dir2/$tfile || error "failed to rename file"
	local inum_after=$(ls -i $dir2/$tfile | awk '{print $1}')

	attrs=($(lsattr -p $dir2/$tfile))
	(( ${attrs[0]} == 1001 )) ||
		error "project ID is not updated after rename"

	(( $inum_before == $inum_after )) ||
		error "inode is changed after rename: $inum_before, $inum_after"

	sync_all_data || true

	$LFS quota -p 1000 $DIR
	$LFS quota -p 1001 $DIR

	local new_used=$(getquota -p 1000 global curspace)
	local new_used2=$(getquota -p 1001 global curspace)

	(( $prev_used >= $new_used + 102400 )) ||
		error "quota is not deducted from old project ID"
	(( $prev_used2 <= $new_used2 - 102400 )) ||
		error "quota is not added for the new project ID"
}
run_test 52 "Rename normal file across project ID"

test_53() {
	! is_project_quota_supported &&
		skip "Project quota is not supported"
	setup_quota_test || error "setup quota failed with $?"
	local dir="$DIR/$tdir/dir"
	mkdir $dir && change_project -s $dir
	[[ $($LFS project -d $dir) =~ " P " ]] ||
		error "inherit attribute should be set"

	change_project -C $dir
	[[ $($LFS project -d $dir) =~ " - " ]] ||
		error "inherit attribute should be cleared"
}
run_test 53 "Project inherit attribute could be cleared"

test_54() {
	! is_project_quota_supported &&
		skip "Project quota is not supported"
	setup_quota_test || error "setup quota failed with $?"
	local testfile="$DIR/$tdir/$tfile-0"

	#set project ID/inherit attribute
	change_project -sp $TSTPRJID $DIR/$tdir
	$RUNAS createmany -m ${testfile} 100 ||
		error "create many files failed"

	local proj_count=$(lfs project -r $DIR/$tdir | wc -l)
	# one more count for directory itself */
	((proj_count++))

	#check project
	local proj_count1=$(lfs project -rcp $TSTPRJID $DIR/$tdir | wc -l)
	[ $proj_count1 -eq 0 ] || error "c1: expected 0 got $proj_count1"

	proj_count1=$(lfs project -rcp $((TSTPRJID+1)) $DIR/$tdir | wc -l)
	[ $proj_count1 -eq $proj_count ] ||
			error "c2: expected $proj_count got $proj_count1"

	#clear project but with kept projid
	change_project -rCk $DIR/$tdir
	proj_count1=$(lfs project -rcp $TSTPRJID $DIR/$tdir | wc -l)
	[ $proj_count1 -eq 1 ] ||
			error "c3: expected 1 got $proj_count1"

	#verify projid untouched.
	proj_count1=$(lfs project -r $DIR/$tdir | grep -c $TSTPRJID)
	((proj_count1++))
	[ $proj_count1 -eq $proj_count ] ||
			error "c4: expected $proj_count got $proj_count1"

	# test -0 option
	lfs project $DIR/$tdir -cr -0 | xargs -0 lfs project -s
	proj_count1=$(lfs project -rcp $TSTPRJID $DIR/$tdir | wc -l)
	[ $proj_count1 -eq 0 ] || error "c5: expected 0 got $proj_count1"

	#this time clear all
	change_project -rC $DIR/$tdir
	proj_count1=$(lfs project -r $DIR/$tdir | grep -c $TSTPRJID)
	[ $proj_count1 -eq 0 ] ||
			error "c6: expected 0 got $proj_count1"
	#cleanup
	unlinkmany ${testfile} 100 ||
		error "unlink many files failed"
}
run_test 54 "basic lfs project interface test"

test_55() {
	[ "$MDS1_VERSION" -lt $(version_code 2.10.58) ] &&
		skip "Not supported before 2.10.58."
	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype $QTYPE || error "enable ost quota failed"
	quota_init

	#add second group to TSTUSR
	usermod -G $TSTUSR,$TSTUSR2 $TSTUSR

	#prepare test file
	$RUNAS $DD of=$DIR/$tdir/$tfile bs=1024 count=100000 ||
		error "failed to dd"

	cancel_lru_locks osc
	sync; sync_all_data || true

	$LFS setquota -g $TSTUSR2 -b 0 -B 50M $DIR ||
		error "failed to setquota on group $TSTUSR2"
	wait_quota_synced "mds1" "MDT0000" "grp" $TSTID2 "hardlimit" \
		$((50 * 1024)) "quota_slave_dt"

	$LFS quota -v -g $TSTUSR2 $DIR

	runas -u $TSTUSR -g $TSTUSR2 chgrp $TSTUSR2 $DIR/$tdir/$tfile &&
		error "chgrp should failed with -EDQUOT"

	USED=$(getquota -g $TSTUSR2 global curspace)
	echo "$USED"

	$LFS setquota -g $TSTUSR2 -b 0 -B 300M $DIR ||
		error "failed to setquota on group $TSTUSR2"
	wait_quota_synced "mds1" "MDT0000" "grp" $TSTID2 "hardlimit" \
		$((300 * 1024)) "quota_slave_dt"

	$LFS quota -v -g $TSTUSR2 $DIR

	runas -u $TSTUSR -g $TSTUSR2 chgrp $TSTUSR2 $DIR/$tdir/$tfile ||
		error "chgrp should succeed"

	$LFS quota -v -g $TSTUSR2 $DIR
}
run_test 55 "Chgrp should be affected by group quota"

test_56() {
	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype $QTYPE || error "enable ost quota failed"
	quota_init

	$LFS setquota -t -u -b 10 -i 10 $DIR ||
		erro "failed to set grace time for usr quota"
	grace_time=$($LFS quota -t -u $DIR | grep "Block grace time:" |
		     awk '{print $4 $8}')
	if [ "x$grace_time" != "x10s;10s" ]; then
		$LFS quota -t -u $DIR
		error "expected grace time: 10s;10s, got:$grace_time"
	fi
}
run_test 56 "lfs quota -t should work well"

test_57() {
	setup_quota_test || error "setup quota failed with $?"

	local dir="$DIR/$tdir/dir"
	mkdir -p $dir
	mkfifo $dir/pipe
	#command can process further if it hit some errors
	$LFS project -sp 1 $dir/pipe
	touch $dir/aaa $dir/bbb
	mkdir $dir/subdir -p
	touch $dir/subdir/aaa $dir/subdir/bbb
	#create one invalid link file
	ln -s $dir/not_exist_file $dir/ccc
	local cnt=$(lfs project -r $dir 2>/dev/null | wc -l)
	[ $cnt -eq 7 ] || error "expected 7 got $cnt"
}
run_test 57 "lfs project could tolerate errors"

# LU-16988
test_mirror()
{
	local projid=$1
	local testfile=$2
	local mirrorfile=$3

	# create mirror
	$LFS mirror extend -N2 $mirrorfile || error "failed to create mirror"

	local mirrors=$($LFS getstripe -N $testfile)
	[[ $mirrors == 3 ]] || error "mirror count $mirrors is wrong"

	cancel_lru_locks osc
	cancel_lru_locks mdc
	sync; sync_all_data || true

	local prev_usage=$(getquota -p $projid global curspace)

	$RUNAS $DD of=$testfile count=50 conv=nocreat oflag=direct ||
			quota_error p $projid "write failed, expect succeed"

	cancel_lru_locks osc
	cancel_lru_locks mdc
	sync; sync_all_data || true

	$RUNAS $LFS mirror resync $testfile || error "failed to resync mirror"

	local usage=$(getquota -p $projid global curspace)
	(( usage >= prev_usage + 150*1024 )) ||
				error "project quota $usage is wrong"

	$RUNAS $DD of=$testfile count=30 conv=nocreat seek=50 oflag=direct ||
			quota_error p $projid "write failed, expect succeed"

	$RUNAS $LFS mirror resync $testfile &&
			error "resync mirror succeed, expect EDQUOT"

	$LFS mirror delete --mirror-id 2 $testfile ||
			error "failed to delete the second mirror"
	$LFS mirror delete --mirror-id 3 $testfile ||
			error "failed to delete the third mirror"
}

test_58() {
	(( $MDS1_VERSION >= $(version_code 2.15.56) )) ||
		skip "need MDS 2.15.56 or later"

	is_project_quota_supported || skip "Project quota is not supported"

	local testdir="$DIR/$tdir"
	local testfile="$DIR/$tdir/$tfile"
	local projid=1000
	local projid2=1001

	setup_quota_test || error "setup quota failed with $?"

	USED=$(getquota -p $projid global curspace)
	[ $USED -ne 0 ] && error "Used space ($USED) for proj $projid isn't 0"

	USED=$(getquota -p $projid2 global curspace)
	[ $USED -ne 0 ] && error "Used space ($USED) for proj $projid2 isn't 0"

	chown $TSTUSR.$TSTUSR $testdir || error "chown $testdir failed"
	quota_init
	set_ost_qtype ugp || error "enable ost quota failed"

	$LFS project -sp $projid $testdir || error "failed to set project ID"
	$LFS setquota -p $projid -B 200M $DIR ||
				error "failed to to set prj $projid quota"

	$RUNAS touch $testfile

	local id=$(lfs project -d $testfile | awk '{print $1}')
	[ "$id" != "$projid" ] && error "projid $projid is not inherited $id"

	echo "test by mirror created with normal file"
	test_mirror $projid $testfile $testfile

	$TRUNCATE $testfile 0
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	$LFS project -sp $projid2 $testdir ||
				error "failed to set directory project ID"
	$LFS project -p $projid2 $testfile ||
				error "failed to set file project ID"
	$LFS setquota -p $projid -b 0 -B 0 $DIR ||
				error "failed to to reset prj quota"
	$LFS setquota -p $projid2 -B 200M $DIR ||
				error "failed to to set prj $projid2 quota"

	local fid=$($LFS path2fid $testfile)

	echo "test by mirror created with FID"
	test_mirror $projid2 $testfile $MOUNT/.lustre/fid/$fid
}
run_test 58 "project ID should be kept for new mirrors created by FID"

test_59() {
	[ "$mds1_FSTYPE" != ldiskfs ] &&
		skip "ldiskfs only test"
	disable_project_quota
	setup_quota_test || error "setup quota failed with $?"
	quota_init

	local testfile="$DIR/$tdir/$tfile-0"
	#make sure it did not crash kernel
	touch $testfile && lfs project -sp 1 $testfile

	enable_project_quota
}
run_test 59 "lfs project dosen't crash kernel with project disabled"

test_60() {
	[ $MDS1_VERSION -lt $(version_code 2.11.53) ] &&
		skip "Needs MDS version 2.11.53 or later."
	setup_quota_test || error "setup quota failed with $?"

	local testfile=$DIR/$tdir/$tfile
	local limit=100

	set_mdt_qtype "ug" || error "enable mdt quota failed"

	$LFS setquota -g $TSTUSR -b 0 -B 0 -i 0 -I $limit $DIR ||
		error "set quota failed"
	quota_show_check a g $TSTUSR

	chown $TSTUSR.$TSTUSR $DIR/$tdir || error "chown $DIR/$tdir failed"
	chmod g+s $DIR/$tdir || error "chmod g+s failed"
	$RUNAS createmany -m ${testfile} $((limit-1)) ||
		error "create many files failed"

	$RUNAS touch $DIR/$tdir/foo && error "regular user should fail"

	# root user can overrun quota
	runas -u 0 -g 0 touch $DIR/$tdir/foo ||
		error "root user should succeed"
}
run_test 60 "Test quota for root with setgid"

# test default quota
test_default_quota() {
	[ "$MDS1_VERSION" -lt $(version_code 2.11.51) ] &&
		skip "Not supported before 2.11.51."

	local qtype=$1
	local qres_type=$2
	local qid=$TSTUSR
	local qprjid=$TSTPRJID
	local qdtype="-U"
	local qs="-b"
	local qh="-B"
	local LIMIT=20480 #20M disk space
	local TESTFILE="$DIR/$tdir/$tfile-0"
	local $qpool_cmd

	[ $qtype == "-p" ] && ! is_project_quota_supported &&
		echo "Project quota is not supported" && return 0

	[ $qtype == "-u" ] && qdtype="-U"
	[ $qtype == "-g" ] && qdtype="-G"
	[ $qtype == "-p" ] && {
		qdtype="-P"
		qid=$qprjid
	}

	[ $qres_type == "meta" ] && {
		LIMIT=10240 #10K inodes
		qs="-i"
		qh="-I"
	}
	[ ! -z "$3" ] && {
		qpool_cmd="--pool $3"
		# pool quotas don't work properly without global limit
		$LFS setquota $qtype $qid -B1T -b1T $DIR ||
			error "set global limit failed"
	}

	setup_quota_test || error "setup quota failed with $?"

	quota_init

	# enable mdt/ost quota
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	log "set to use default quota"
	$LFS setquota $qtype $qid -d $qpool_cmd $DIR ||
		error "set $qid to use default quota failed"

	log "set default quota"
	$LFS setquota $qdtype $qpool_cmd $qs ${LIMIT} $qh ${LIMIT} $DIR ||
		error "set $qid default quota failed"

	log "get default quota"
	$LFS quota $qdtype $DIR || error "get default quota failed"

	if [ $qres_type == "data" ]; then
		local SLIMIT=$($LFS quota $qpool_cmd $qdtype $DIR | \
				grep "$MOUNT" | awk '{print $2}')
		[ $SLIMIT -eq $LIMIT ] ||
			error "the returned default quota is wrong"
	else
		local SLIMIT=$($LFS quota $qdtype $DIR | grep "$MOUNT" | \
							awk '{print $5}')
		[ $SLIMIT -eq $LIMIT ] ||
			error "the returned default quota is wrong"
	fi

	# make sure the system is clean
	local USED=$(getquota $qtype $qid global curspace)
	[ $USED -ne 0 ] && error "Used space for $qid isn't 0."

	$LFS setstripe $TESTFILE -c 1 $qpool_cmd ||
			error "setstripe $TESTFILE failed"
	chown $TSTUSR.$TSTUSR $TESTFILE || error "chown $TESTFILE failed"

	[ $qtype == "-p" ] && change_project -sp $TSTPRJID $DIR/$tdir

	log "Test not out of quota"
	if [ $qres_type == "data" ]; then
		$RUNAS $DD of=$TESTFILE count=$((LIMIT/2 >> 10)) oflag=sync ||
			quota_error $qtype $qid "write failed, expect succeed"
	else
		$RUNAS createmany -m $TESTFILE $((LIMIT/2)) ||
			quota_error $qtype $qid "create failed, expect succeed"

		unlinkmany $TESTFILE $((LIMIT/2))
	fi

	log "Test out of quota"
	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks osc
	cancel_lru_locks mdc
	sync; sync_all_data || true
	if [ $qres_type == "data" ]; then
		$RUNAS $DD of=$TESTFILE count=$((LIMIT*2 >> 10)) oflag=sync &&
			quota_error $qtype $qid "write succeed, expect EDQUOT"
	else
		$RUNAS createmany -m $TESTFILE $((LIMIT*2)) &&
			quota_error $qtype $qid "create succeed, expect EDQUOT"

		unlinkmany $TESTFILE $((LIMIT*2))
	fi

	rm -f $TESTFILE
	$LFS setstripe $TESTFILE -c 1 $qpool_cmd ||
			error "setstripe $TESTFILE failed"
	chown $TSTUSR.$TSTUSR $TESTFILE || error "chown $TESTFILE failed"

	log "Increase default quota"

	# LU-4505: sleep 5 seconds to enable quota acquire
	sleep 5

	# increase default quota
	$LFS setquota $qdtype $qpool_cmd $qs $((LIMIT*3)) \
		$qh $((LIMIT*3)) $DIR || error "set default quota failed"

	cancel_lru_locks osc
	cancel_lru_locks mdc
	sync; sync_all_data || true
	wait_delete_completed || error "wait_delete_completed failed"
	if [ $qres_type == "data" ]; then
		$RUNAS $DD of=$TESTFILE count=$((LIMIT*2 >> 10)) oflag=sync ||
			quota_error $qtype $qid "write failed, expect succeed"
	else
		$RUNAS createmany -m $TESTFILE $((LIMIT*2)) ||
			quota_error $qtype $qid "create failed, expect succeed"

		unlinkmany $TESTFILE $((LIMIT*2))
	fi

	log "Set quota to override default quota"
	$LFS setquota $qtype $qid $qpool_cmd $qs ${LIMIT} $qh ${LIMIT} $DIR ||
		error "set $qid quota failed"

	cancel_lru_locks osc
	cancel_lru_locks mdc
	sync; sync_all_data || true
	if [ $qres_type == "data" ]; then
		$RUNAS $DD of=$TESTFILE count=$((LIMIT*2 >> 10)) oflag=sync &&
			quota_error $qtype $qid "write succeed, expect EQUOT"
	else
		$RUNAS createmany -m $TESTFILE $((LIMIT*2)) &&
			quota_error $qtype $qid "create succeed, expect EQUOT"

		unlinkmany $TESTFILE $((LIMIT*2))
	fi

	log "Set to use default quota again"

	# LU-4505: sleep 5 seconds to enable quota acquire
	sleep 5

	$LFS setquota $qtype $qid -d $qpool_cmd $DIR ||
		error "set $qid to use default quota failed"

	cancel_lru_locks osc
	cancel_lru_locks mdc
	sync; sync_all_data || true
	if [ $qres_type == "data" ]; then
		$RUNAS $DD of=$TESTFILE count=$((LIMIT*2 >> 10)) oflag=sync ||
			quota_error $qtype $qid "write failed, expect succeed"
	else
		$RUNAS createmany -m $TESTFILE $((LIMIT*2)) ||
			quota_error $qtype $qid "create failed, expect succeed"

		unlinkmany $TESTFILE $((LIMIT*2))
	fi

	log "Cleanup"
	rm -f $TESTFILE
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true

	$LFS setquota $qdtype $qpool_cmd $qs 0 $qh 0 $DIR ||
		error "reset default quota failed"
	$LFS setquota $qtype $qid $qpool_cmd $qs 0 $qh 0 $DIR ||
		error "reset quota failed"
	cleanup_quota_test
}

test_61() {
	test_default_quota "-u" "data"
	test_default_quota "-u" "meta"
	test_default_quota "-g" "data"
	test_default_quota "-g" "meta"
	test_default_quota "-p" "data"
	test_default_quota "-p" "meta"
}
run_test 61 "default quota tests"

test_62() {
	! is_project_quota_supported &&
		skip "Project quota is not supported"
	[[ "$(chattr -h 2>&1)" =~ "project" ||
	   "$(chattr -h 2>&1)" =~ "pRVf" ]] ||
		skip "chattr did not support project quota"
	setup_quota_test || error "setup quota failed with $?"
	local testdir=$DIR/$tdir/

	$RUNAS mkdir -p $testdir || error "failed to mkdir"
	change_project -s $testdir
	[[ $($LFS project -d $testdir) =~ "P" ]] ||
		error "inherit attribute should be set"
	# chattr used FS_IOC_SETFLAGS ioctl
	$RUNAS chattr -P $testdir &&
		error "regular user clear inherit should fail"
	[[ $($LFS project -d $testdir) =~ "P" ]] ||
		error "inherit attribute should still be set"
	chattr -P $testdir || error "root failed to clear inherit"
	[[ $($LFS project -d $testdir) =~ "P" ]] &&
		error "inherit attribute should be cleared"
	return 0
}
run_test 62 "Project inherit should be only changed by root"

wait_quota_released() {
	local qtype=$1
	local qid=$2
	local max=$3
	# two default ZFS transaction group commit intervals of 5s
	local end=$((SECONDS + 2 * 5))
	local facets=${4:-$(get_facets MDS OST)}
	local granted
	local facet
	local tgt
	local val

	while (( SECONDS < end )); do
		granted=0
		for facet in ${facets//,/ }; do
			[[ $facet == mds* ]] && tgt=--mdt || tgt=--ost
			val=$($LFS quota -q $tgt $(facet_index $facet) \
			      --bhardlimit -$qtype $qid $DIR)
			[[ $val =~ ^[0-9]+$ ]] || quota_error $qtype $qid \
				"bad grant '$val' on $facet"
			granted=$((granted + val))
		done
		(( granted <= max )) && return 0
		sleep 1
	done

	quota_error $qtype $qid "granted $granted > $max after cleanup"
}

wait_quota_release_zfs() {
	[[ $mds1_FSTYPE == zfs || $ost1_FSTYPE == zfs ]] || return 0
	wait_quota_released "$@"
}

test_dom() {
	[ "$MDS1_VERSION" -lt $(version_code 2.11.55) ] &&
		skip "Not supported before 2.11.55"

	local qtype=$1
	local qid=$TSTUSR
	local dd_failed=false
	local tdir_dom=${tdir}_dom
	local LIMIT=20480 #20M

	[ $qtype == "p" ] && ! is_project_quota_supported &&
		echo "Project quota is not supported" && return 0

	[ $qtype == "p" ] && qid=$TSTPRJID

	setup_quota_test || error "setup quota failed with $?"

	quota_init

	# enable mdt/ost quota
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# make sure the system is clean
	local USED=$(getquota -$qtype $qid global curspace)
	[ $USED -ne 0 ] && error "Used space for $qid isn't 0."

	chown $TSTUSR.$TSTUSR $DIR/$tdir || error "chown $tdir failed"
	$LFS setstripe -c 1 -i 0 $DIR/$tdir ||
		error "setstripe $tdir failed"

	mkdir_on_mdt0 $DIR/$tdir_dom || error "mkdir $tdir_dom failed"
	$LFS setstripe -E 1M -L mdt $DIR/$tdir_dom ||
		error "setstripe $tdir_dom failed"
	chown $TSTUSR.$TSTUSR $DIR/$tdir_dom || error "chown $tdir_dom failed"

	[ $qtype == "p" ] && {
		change_project -sp $TSTPRJID $DIR/$tdir
		change_project -sp $TSTPRJID $DIR/$tdir_dom
	}

	$LFS setquota -$qtype $qid -b $LIMIT -B $LIMIT $DIR ||
		error "set $qid quota failed"

	for ((i = 0; i < $((LIMIT/2048)); i++)); do
		$RUNAS3 $DD of=$DIR/$tdir_dom/$tfile-$i count=1 oflag=sync ||
								dd_failed=true
	done

	$dd_failed && quota_error $qtype $qid "write failed, expect succeed"

	for ((i = $((LIMIT/2048)); i < $((LIMIT/1024 + 10)); i++)); do
		$RUNAS3 $DD of=$DIR/$tdir_dom/$tfile-$i count=1 oflag=sync ||
								dd_failed=true
	done

	$dd_failed || quota_error $qtype $qid "write succeed, expect EDQUOT"

	rm -f $DIR/$tdir_dom/*

	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks osc
	cancel_lru_locks mdc
	sync; sync_all_data || true
	wait_delete_completed
	wait_quota_release_zfs $qtype $qid $((LIMIT/2 - 1024)) mds1,ost1

	dd_failed=false

	$RUNAS3 $DD of=$DIR/$tdir/file count=$((LIMIT/2048)) oflag=sync ||
		quota_error $qtype $qid "write failed, expect succeed"

	for ((i = 0; i < $((LIMIT/2048 + 10)); i++)); do
		$RUNAS3 $DD of=$DIR/$tdir_dom/$tfile-$i count=1 oflag=sync ||
								dd_failed=true
	done

	$dd_failed || quota_error $qtype $TSTID "write succeed, expect EDQUOT"

	rm -f $DIR/$tdir/*
	rm -f $DIR/$tdir_dom/*

	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks osc
	cancel_lru_locks mdc
	sync; sync_all_data || true
	wait_delete_completed
	wait_quota_release_zfs $qtype $qid $((LIMIT/2 - 1024)) mds1,ost1

	dd_failed=false

	for ((i = 0; i < $((LIMIT/2048)); i++)); do
		$RUNAS3 $DD of=$DIR/$tdir_dom/$tfile-$i count=1 oflag=sync ||
								dd_failed=true
	done

	$dd_failed && quota_error $qtype $qid "write failed, expect succeed"

	$RUNAS3 $DD of=$DIR/$tdir/file count=$((LIMIT/2048 + 10)) oflag=sync &&
		quota_error $qtype $qid "write succeed, expect EDQUOT"

	rm -fr $DIR/$tdir
	rm -fr $DIR/$tdir_dom
	wait_delete_completed

	resetquota -$qtype $qid
}

test_63() {
	test_dom "u"
	test_dom "g"
	test_dom "p"
}
run_test 63 "quota on DoM tests"

test_64() {
	! is_project_quota_supported &&
		skip "Project quota is not supported"
	setup_quota_test || error "setup quota failed with $?"
	local dir1="$DIR/$tdir/"

	touch $dir1/file
	ln -s $dir1/file $dir1/file_link
	ln -s bad $dir1/bad_link
	ln -s self_link $dir1/self_link
	mkfifo $dir1/fifo

	$LFS project -p $((TSTPRJID-1)) $dir1/bad_link ||
		error "set project on bad link should succeed"
	$LFS project -p $((TSTPRJID-1)) $dir1/self_link ||
		error "set project on recursive link should succeed"

	$LFS project -srp $TSTPRJID $dir1 ||
		error "set project should succeed"

	used=$(getquota -p $TSTPRJID global curinodes)
	(( $used == 6 )) || error "expected 6 got $used"
	$LFS project -rC $dir1 ||
		error "clear project should succeed"

	used=$(getquota -p $TSTPRJID global curinodes)
	(( $used == 0 )) || error "expected 0 got $used"
}
run_test 64 "lfs project on non-dir/files should succeed"

test_65() {
	local SIZE=10 # MB
	local TESTFILE="$DIR/$tdir/$tfile-0"

	setup_quota_test || error "setup quota failed with $?"
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	quota_init

	echo "Write..."
	$RUNAS $DD of=$TESTFILE count=$SIZE ||
		error "failed to write"
	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks osc
	sync; sync_all_data || true

	local quota_u=$($LFS quota -u $TSTUSR $DIR)
	local quota_g=$($LFS quota -g $TSTUSR $DIR)
	local quota_all=$($RUNAS $LFS quota $DIR)

	[ "$(echo "$quota_all" | head -n3)" == "$quota_u" ] ||
	{
		echo "quota_u:"
		echo "$quota_u"
		echo "quota_all (only first 3 lines compared):"
		echo "$quota_all"

		error "usr quota not match"
	}
	[ "$(echo "$quota_all" | tail -n3)" == "$quota_g" ] ||
	{
		echo "quota_g:"
		echo "$quota_g"
		echo "quota_all (only last 3 lines compared):"
		echo "$quota_all"

		error "grp quota not match"
	}
}
run_test 65 "Check lfs quota result"

test_66() {
	! is_project_quota_supported &&
		skip "Project quota is not supported"
	[ "$MDS1_VERSION" -lt $(version_code 2.12.4) ] &&
		skip "Not supported before 2.12.4"
	setup_quota_test || error "setup quota failed with $?"
	local old=$(do_facet mds1 $LCTL get_param -n \
		    mdt.*.enable_chprojid_gid | head -1)
	local testdir=$DIR/$tdir/foo

	do_facet mds1 $LCTL set_param mdt.*.enable_chprojid_gid=0
	stack_trap "do_facet mds1 $LCTL \
		set_param mdt.*.enable_chprojid_gid=$old" EXIT

	mkdir_on_mdt0 $testdir || error "failed to mkdir"
	chown -R $TSTID:$TSTID $testdir
	change_project -sp $TSTPRJID $testdir
	$RUNAS mkdir $testdir/foo || error "failed to mkdir foo"

	$RUNAS lfs project -p 0 $testdir/foo &&
		error "nonroot user should fail to set projid"

	$RUNAS lfs project -C $testdir/foo &&
		error "nonroot user should fail to clear projid"

	change_project -C $testdir/foo || error "failed to clear project"

	do_facet mds1 $LCTL set_param mdt.*.enable_chprojid_gid=-1
	$RUNAS lfs project -p $TSTPRJID $testdir/foo || error \
	"failed to set projid with normal user when enable_chprojid_gid=-1"

	$RUNAS lfs project -rC $testdir/ || error \
"failed to clear project state with normal user when enable_chprojid_gid=-1"

	touch $testdir/bar || error "failed touch $testdir/bar"
	$RUNAS lfs project -p $TSTPRJID $testdir/bar && error \
	"normal user should not be able to set projid on root owned file"

	change_project -p $TSTPRJID $testdir/bar || error \
		"root should be able to change its own file's projid"
}
run_test 66 "nonroot user can not change project state in default"

test_67_write() {
	local file="$1"
	local qtype="$2"
	local size=$3
	local _runas=""
	local short_qtype=${qtype:0:1}

	echo "file "$file
	echo "0 $0 1 $1 2 $2 3 $3 4 $4"
	case "$4" in
		$TSTUSR)  _runas=$RUNAS;;
		$TSTUSR2) _runas=$RUNAS2;;
		*)          error "unknown quota parameter $4";;
	esac

	log "Write..."
	date
	$_runas $DD of=$file count=$size ||
		quota_error $short_qtype $TSTUSR \
			"$qtype write failure, but expect success"
	date
	cancel_lru_locks osc
	date
	sync; sync_all_data || true
	date
}

getgranted() {
	local pool=$1
	local ptype=$2
	local userid=$3
	local qtype=$4
	local param=qmt.$FSNAME-QMT0000.$ptype-$pool.glb-$qtype

	do_facet mds1 $LCTL get_param $param |
		grep -A2 $userid | awk -F'[, ]*' 'NR==2{print $9}'
}

test_67() {
	local limit=20 # MB
	local testfile="$DIR/$tdir/$tfile-0"
	local testfile2="$DIR/$tdir/$tfile-1"
	local testfile3="$DIR/$tdir/$tfile-2"
	local qpool="qpool1"
	local used
	local granted
	local granted_mb

	mds_supports_qp
	[ "$ost1_FSTYPE" == zfs ] &&
		skip "ZFS grants some block space together with inode"

	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	granted=$(getgranted "0x0" "dt" $TSTID "usr")
	echo "granted 0x0 before write $granted"

	# trigger reintegration
	local procf="osd-$(facet_fstype ost1).$FSNAME-OST*."
	procf=${procf}quota_slave.force_reint
	do_facet ost1 $LCTL set_param $procf=1 ||
		error "force reintegration failed"
	wait_ost_reint "u" || error "reintegration failed"
	granted=$(getgranted "0x0" "dt" $TSTID "usr")
	[ $granted -ne 0 ] &&
		error "Granted($granted) for $TSTUSR in $qpool isn't 0."

	$LFS setstripe $testfile -c 1 -i 0 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	# write 10 MB to testfile
	test_67_write "$testfile" "user" 10 "$TSTUSR"

	# create qpool and add OST1
	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 1 1 || error "pool_add_targets failed"
	# as $TSTUSR hasn't limits, lqe may absent. But it should be
	# created after the 1st direct qmt_get.
	used=$(getquota -u $TSTUSR global bhardlimit $qpool)

	# check granted - should be 0, as testfile is located only on OST0
	granted=$(getgranted "0x0" "dt" $TSTID "usr")
	echo "global granted $granted"
	granted=$(getgranted $qpool "dt" $TSTID "usr")
	echo "$qpool granted $granted"
	[ $granted -ne 0 ] &&
		error "Granted($granted) for $TSTUSR in $qpool isn't 0."

	# add OST0 to qpool and check granted space
	pool_add_targets $qpool 0 1 ||
		error "pool_add_targets failed"
	granted_mb=$(($(getgranted $qpool "dt" $TSTID "usr")/1024))
	echo "Granted $granted_mb MB"
	#should be 10M + qunit for each OST
	[ $granted_mb -ge 10 -a $granted_mb -lt $limit ] ||
		error "Granted($granted_mb) for $TSTUSR in $qpool is wrong."

	$LFS setstripe $testfile2 -c 1 -i 1 ||
		error "setstripe $testfile2 failed"
	chown $TSTUSR2.$TSTUSR2 $testfile2 || error "chown $testfile2 failed"
	# Write from another user and check that qpool1
	# shows correct granted, despite $TSTUSR2 hasn't limits in qpool1.
	test_67_write "$testfile2" "user" 10 "$TSTUSR2"
	used=$(getquota -u $TSTUSR2 global curspace $qpool)
	granted=$(getgranted $qpool "dt" $TSTID2 "usr")
	[ $granted -ne 0 ] &&
		error "Granted($granted) for $TSTUSR2 in $qpool isn't 0."

	# Granted space for $TSTUSR2 in qpool1 should appear only
	# when global lqe for this user becomes enforced.
	$LFS setquota -u $TSTUSR2 -B ${limit}M $DIR ||
		error "set user quota failed"
	granted_mb=$(($(getgranted $qpool "dt" $TSTID2 "usr")/1024))
	echo "granted_mb $granted_mb"
	[ $granted_mb -ge 10 -a $granted_mb -lt $limit ] ||
		error "Granted($granted) for $TSTUSR in $qpool is wrong."

	$LFS setstripe $testfile3 -c 1 -i 0 ||
		error "setstripe $testfile3 failed"
	chown $TSTUSR2.$TSTUSR2 $testfile3 || error "chown $testfile3 failed"
	test_67_write "$testfile3" "user" 10 "$TSTUSR2"
	granted_mb=$(($(getgranted $qpool "dt" $TSTID2 "usr")/1024))
	echo "$testfile3 granted_mb $granted_mb"
	[ $granted_mb -eq $limit ] ||
		error "Granted($granted_mb) for $TSTUSR2 is not equal to 20M"

	# remove OST1 from the qpool1 and check granted space
	# should be 0 for TSTUSR and 10M for TSTUSR2
	pool_remove_target $qpool 0
	granted_mb=$(($(getgranted $qpool "dt" $TSTID "usr")/1024))
	[ $granted_mb -eq 0 ] ||
		error "Granted($granted_mb) for $TSTUSR in $qpool != 0."
	granted_mb=$(($(getgranted $qpool "dt" $TSTID2 "usr")/1024))
	[ $granted_mb -eq 10 ] ||
		error "Granted($granted_mb) for $TSTUSR2 is not equal to 10M"

	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true
	used=$(getquota -u $TSTUSR global curspace)
	[ $used -eq 0 ] || quota_error u $TSTUSR \
		"user quota isn't released after deletion"
}
run_test 67 "quota pools recalculation"

get_slave_nr() {
	local pool=$1
	local qtype=$2
	local nr=$3

	wait_update_facet "--quiet" mds1 \
		"$LCTL get_param -n qmt.$FSNAME-QMT0000.dt-$pool.info \
			>/dev/null 2>&1 || echo foo" "">/dev/null ||
		error "mds1: failed to create quota pool $pool"

	wait_update_facet mds1 \
		"$LCTL get_param -n qmt.$FSNAME-QMT0000.dt-$pool.info | \
			awk '/usr/ {getline; print \\\$2}'" "$nr" || return 1
}

test_68()
{
	local qpool="qpool1"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# check slave number for glbal pool
	get_slave_nr "0x0" "usr" $((OSTCOUNT + MDSCOUNT)) ||
		error "Slave_nr for global pool != ($OSTCOUNT + $MDSCOUNT)"

	# create qpool and add OST1
	pool_add $qpool || error "pool_add failed"
	get_slave_nr $qpool "usr" 0 || error "Slave number for $qpool != 0"

	# add OST1 to qpool
	pool_add_targets $qpool 1 1 || error "pool_add_targets failed"
	get_slave_nr $qpool "usr" 1 || error "Slave number for $qpool != 1"

	# add OST0 to qpool
	pool_add_targets $qpool 0 1 || error "pool_add_targets failed"
	get_slave_nr $qpool "usr" 2 || error "Slave number for $qpool != 2"

	# remove OST0
	pool_remove_target $qpool 0
	get_slave_nr $qpool "usr" 1 || error "Slave number for $qpool != 1"

	# remove OST1
	pool_remove_target $qpool 1
	get_slave_nr $qpool "usr" 0 || error "Slave number for $qpool != 0"

	# Check again that all is fine with global pool
	get_slave_nr "0x0" "usr" $((OSTCOUNT + MDSCOUNT)) ||
		error "Slave_nr for global pool != ($OSTCOUNT + $MDSCOUNT)"
}
run_test 68 "slave number in quota pool changed after each add/remove OST"

test_69()
{
	local global_limit=200 # MB
	local limit=10 # MB
	local testfile="$DIR/$tdir/$tfile-0"
	local dom0="$DIR/$tdir/dom0"
	local qpool="qpool1"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"

	# Save DOM only at MDT0
	$LFS setdirstripe -c 1 -i 0 $dom0 || error "cannot create $dom0"
	$LFS setstripe -E 1M $dom0 -L mdt || error "setstripe to $dom0 failed"
	chmod 0777 $dom0
	$LFS setstripe -c 1 -i 0 "$DIR/$tdir/"

	# create qpool and add OST0
	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 0 || error "pool_add_targets failed"

	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	log "User quota (block hardlimit:$limit MB)"
	$LFS setquota -u $TSTUSR -B ${limit}M --pool $qpool $DIR ||
		error "set user quota failed"

	$RUNAS $DD of="$dom0/f1" bs=1K count=512 oflag=sync ||
		quota_error u $TSTUSR "write failed"

	$RUNAS $DD of="$dom0/f1" bs=1K count=512 seek=512 oflag=sync ||
		quota_error u $TSTUSR "write failed"

	$RUNAS $DD of=$testfile count=$limit || true

	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks osc
	sync; sync_all_data || true

	# MDT0 shouldn't get EDQUOT with glimpse.
	$RUNAS $DD of=$testfile count=$limit seek=$limit &&
		quota_error u $TSTUSR \
			"user write success, but expect EDQUOT"

	# Now all members of qpool1 should get EDQUOT. Expect success
	# when write to DOM on MDT0, as it belongs to global pool.
	$RUNAS $DD of="$dom0/f1" bs=1K count=512 oflag=sync ||
		quota_error u $TSTUSR "write failed"

	$RUNAS $DD of="$dom0/f1" bs=1K count=512 seek=512 oflag=sync ||
		quota_error u $TSTUSR "write failed"
}
run_test 69 "EDQUOT at one of pools shouldn't affect DOM"

test_70a()
{
	local qpool="qpool1"
	local limit=20 # MB
	local err=0
	local bhard

	[[ CLIENT_VERSION -lt $(version_code $VERSION_WITH_QP) ]] &&
		skip "Needs a client >= $VERSION_WITH_QP"

	setup_quota_test || error "setup quota failed with $?"

	# MDS returns EFAULT for unsupported quotactl command
	[[ $MDS1_VERSION -lt $(version_code $VERSION_WITH_QP) ]] && err=14

	# create qpool and add OST0
	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 0 || error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit}M --pool $qpool $DIR
	rc=$?
	[ $rc -eq $err ] || error "setquota res $rc != $err"

	# If MDS supports QP, check that limit was set properly.
	if [[ $MDS1_VERSION -ge $(version_code $VERSION_WITH_QP) ]]; then
		bhard=$(getquota -u $TSTUSR global bhardlimit $qpool)
		echo "hard limit $bhard limit $limit"
		[ $bhard -ne $((limit*1024)) ] &&
			error "bhard:$bhard for $qpool!=$((limit*1024))"
	fi

	$LFS quota -u $TSTUSR --pool $qpool $DIR
	rc=$?
	[ $rc -eq $err ] || error "quota res $rc != $err"
}
run_test 70a "check lfs setquota/quota with a pool option"

test_70b()
{
	local glbl_hard=200 # 200M
	local glbl_soft=100 # 100M
	local pool_hard=10 # 10M
	local qpool="qpool1"

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 1 || error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -b ${glbl_soft}M -B ${glbl_hard}M $DIR ||
		error "set user quota failed"
	$LFS setquota -u $TSTUSR -B ${pool_hard}M --pool $qpool $DIR ||
		error "set user quota failed"

	local tmp=$(getquota -u $TSTUSR global bhardlimit $qpool)
	[ $tmp -eq $((pool_hard * 1024)) ] ||
		error "wrong block hard limit $tmp for $qpool"
	local tmp=$(getquota -u $TSTUSR global bsoftlimit $qpool)
	# soft limit hasn't been set and should be zero
	[ $tmp -eq 0 ] || error "wrong soft block limit $tmp for $qpool"
}
run_test 70b "lfs setquota pool works properly"

test_71a()
{
	local limit=10 # MB
	local global_limit=100 # MB
	local testfile="$DIR/$tdir/$tfile-0"
	local qpool="qpool1"
	local qpool2="qpool2"

	[ "$ost1_FSTYPE" == zfs ] &&
		skip "ZFS grants some block space together with inode"
	[[ $OSTCOUNT -lt 2 ]] && skip "need >= 2 OSTs"
	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 1 ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit}M --pool $qpool $DIR ||
		error "set user quota failed"

	pool_add $qpool2 || error "pool_add failed"
	pool_add_targets $qpool2 1 1 ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit}M --pool $qpool2 $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)

	echo "used $used"
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	# create 1st component 1-10M
	$LFS setstripe -E 10M -S 1M -c 1 -i 0 $testfile
	#create 2nd component 10-30M
	$LFS setstripe --component-add -E 30M -c 1 -i 1 $testfile
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	# сheck normal use and out of quota with PFL
	# 1st element is in qppol1(OST0), 2nd in qpool2(OST2).
	test_1_check_write $testfile "user" $((limit*2))
	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data || true
	used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && quota_error u $TSTUSR \
		"user quota isn't released after deletion"

	# create 1st component 1-10M
	$LFS setstripe -E 10M -S 1M -c 1 -i 0 $testfile
	# create 2nd component 10-30M
	$LFS setstripe --component-add -E 30M -c 1 -i 1 $testfile
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	# write to the 2nd component
	$RUNAS $DD of=$testfile count=$limit seek=10 ||
		quota_error u $TSTUSR \
			"write failure, but expect success"
	# this time maybe cache write,  ignore it's failure
	$RUNAS $DD of=$testfile count=$((2*limit)) seek=10 || true
	cancel_lru_locks osc
	sync; sync_all_data || true
	# write over limit in qpool2(2nd component 10-30M)
	$RUNAS $DD of=$testfile count=1 seek=$((10 + 2*limit)) &&
		quota_error u $TSTUSR "user write success, but expect EDQUOT"
	# write to the 1st component - OST0 is empty
	$RUNAS $DD of=$testfile count=$limit seek=0 ||
		quota_error u $TSTUSR "write failed"
}
run_test 71a "Check PFL with quota pools"

test_71b()
{
	local global_limit=1000 # MB
	local limit1=160 # MB
	local limit2=10 # MB
	local testfile="$DIR/$tdir/$tfile-0"
	local qpool="qpool1"
	local qpool2="qpool2"

	[ "$ost1_FSTYPE" == zfs ] &&
		skip "ZFS grants some block space together with inode"
	[[ $OSTCOUNT -lt 2 ]] && skip "need >= 2 OSTs" && return
	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 1 ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit1}M --pool $qpool $DIR ||
		error "set user quota failed"

	pool_add $qpool2 || error "pool_add failed"
	pool_add_targets $qpool2 1 1 ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit2}M --pool $qpool2 $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)

	echo "used $used"
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	# First component is on OST0, 2nd on OST1
	$LFS setstripe -E 128M -i 0 -z 64M -E -1 -i 1 -z 64M $testfile
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"

	# fill the 1st component on OST0
	$RUNAS $DD of=$testfile count=128 ||
		quota_error u $TSTUSR "write failed"
	# write to the 2nd cmpnt on OST1
	$RUNAS $DD of=$testfile count=$((limit2/2)) seek=128 ||
		quota_error u $TSTUSR "write failed"
	# this time maybe cache write,  ignore it's failure
	$RUNAS $DD of=$testfile count=$((limit2/2)) seek=$((128 + limit2/2)) ||
		true
	cancel_lru_locks osc
	sync; sync_all_data || true
	# write over limit in qpool2
	$RUNAS $DD of=$testfile count=2 seek=$((128 + limit2)) &&
		quota_error u $TSTUSR "user write success, but expect EDQUOT"
	return 0
}
run_test 71b "Check SEL with quota pools"

test_72()
{
	local limit=10 # MB
	local global_limit=50 # MB
	local testfile="$DIR/$tdir/$tfile-0"
	local qpool="qpool1"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 1 1 || error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit}M --pool $qpool $DIR ||
		error "set user quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	echo "used $used"
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR isn't 0."

	used=$(getquota -u $TSTUSR global bhardlimit $qpool)

	$LFS setstripe $testfile -c 1 -i 1 || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"
	test_1_check_write $testfile "user" $limit
	used=$(getquota -u $TSTUSR global bhardlimit $qpool)
	echo "used $used"
	[ $used -ge $limit ] || error "used($used) is less than limit($limit)"
	# check that lfs quota -v -u --pool prints only OST that
	# was added in a pool
	lfs quota -v -u $TSTUSR --pool $qpool $DIR | grep -v "OST0001" |
		grep "OST\|MDT" && error "$qpool consists wrong targets"
	return 0
}
run_test 72 "lfs quota --pool prints only pool's OSTs"

test_73a()
{
	(( $MDS1_VERSION >= $(version_code 2.14.51.158) )) ||
		skip "need MDS >= v2_14_51-158-g25a70a88 for default pool quota"

	local qpool="qpool1"

	mds_supports_qp

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 $((OSTCOUNT - 1)) ||
		error "pool_add_targets failed"

	test_default_quota "-u" "data" $qpool
}
run_test 73a "default limits at OST Pool Quotas"

test_73b()
{
	(( $MDS1_VERSION >= $(version_code 2.14.52.91) )) ||
		skip "need MDS >= v2_14_52-91-g188112fc8 for nested lqe fix"

	local TESTFILE1="$DIR/$tdir/$tfile-1"
	local limit=20 #20M
	local qpool="qpool1"

	mds_supports_qp

	setup_quota_test || error "setup quota failed with $?"
	quota_init
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# pool quotas don't work properly without global limit
	$LFS setquota -u $TSTUSR -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set global limit failed"

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 $((OSTCOUNT - 1)) ||
		error "pool_add_targets failed"

	log "set default quota for $qpool"
	$LFS setquota -U --pool $qpool -b ${limit}M -B ${limit}M $DIR ||
		error "set default quota failed"

	log "Write from user that hasn't lqe"
	# Check that it doesn't cause a panic or a deadlock
	# due to nested lqe lookups that rewrite 1st lqe in qti_lqes array.
	# Have to use RUNAS_ID as resetquota creates lqes in
	# the beginning for TSTUSR/TSTUSR2 when sets limits to 0.
	runas -u $RUNAS_ID -g $RUNAS_GID $DD of=$TESTFILE1 count=10

	cancel_lru_locks osc
	sync; sync_all_data || true
}
run_test 73b "default OST Pool Quotas limit for new user"

test_74()
{
	(( $MDS1_VERSION >= $(version_code 2.14.52.6) )) ||
		skip "need MDS >= v2_14_52-6-g8c19365416 for pool per-user fix"

	local global_limit=200 # 200M
	local limit=10 # 10M
	local limit2=50 # 50M
	local qpool="qpool1"
	local qpool2="qpool2"
	local tmp=0

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 1 ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit}M --pool $qpool $DIR ||
		error "set user quota failed"

	pool_add $qpool2 || error "pool_add failed"
	pool_add_targets $qpool2 1 1 ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -B ${limit2}M --pool $qpool2 $DIR ||
		error "set user quota failed"

	tmp=$(getquota -u $TSTUSR global bhardlimit)
	[ $tmp -eq $((global_limit * 1024)) ] ||
		error "wrong global limit $global_limit"

	tmp=$(getquota -u $TSTUSR global bhardlimit $qpool)
	[ $tmp -eq $((limit * 1024)) ] || error "wrong limit $tmp for $qpool"

	tmp=$(getquota -u $TSTUSR global bhardlimit $qpool2)
	[ $tmp -eq $((limit2 * 1024)) ] || error "wrong limit $tmp for $qpool2"

	# check limits in pools
	$LFS quota -u $TSTUSR --pool $DIR
	tmp=$($LFS quota -u $TSTUSR --pool $DIR | \
	      grep -A4 $qpool | awk 'NR == 2{print $4}')
	echo "pool limit for $qpool $tmp"
	[ $tmp -eq $((limit * 1024)) ] || error "wrong limit:$tmp for $qpool"
	tmp=$($LFS quota -u $TSTUSR --pool $DIR | \
	      grep -A4 $qpool2 | awk 'NR == 2{print $4}')
	echo "pool limit for $qpool2 $tmp"
	[ $tmp -eq $((limit2 * 1024)) ] || error "wrong limit:$tmp for $qpool2"
}
run_test 74 "check quota pools per user"

function cleanup_quota_test_75()
{
	do_facet mgs $LCTL nodemap_modify --name default \
		--property admin --value $1
	do_facet mgs $LCTL nodemap_modify --name default \
		--property trusted --value $2
	do_facet mgs $LCTL nodemap_modify --name default \
		--property deny_unknown --value $3
	do_facet mgs $LCTL nodemap_modify --name default \
		--property squash_uid --value $4
	do_facet mgs $LCTL nodemap_modify --name default \
		--property squash_gid --value $5

	wait_nm_sync default admin_nodemap
	wait_nm_sync default trusted_nodemap

	do_facet mgs $LCTL nodemap_activate $6
	wait_nm_sync active $6
	return 0
}

stack_trap_nodemap_cleanup_75()
{
	local cmd="do_facet mgs $LCTL get_param -n "
	local adm=$($cmd nodemap.default.admin_nodemap)
	local trs=$($cmd nodemap.default.trusted_nodemap)
	local deny=$($cmd nodemap.default.deny_unknown)
	local uid=$($cmd nodemap.default.squash_uid)
	local gid=$($cmd nodemap.default.squash_gid)
	local act=$($cmd nodemap.active)

	stack_trap "cleanup_quota_test_75 $adm $trs $deny $uid $gid $act"
}

test_dom_75() {
	local dd_failed=false
	local LIMIT=20480 #20M
	local qid=$TSTID

	wait_quota_release_zfs u $qid $((LIMIT/2 - 1024)) mds1,ost1

	for ((i = 0; i < $((LIMIT/2048-1)); i++)); do
		$DD of=$DIR/$tdir_dom/$tfile-$i count=1 \
			conv=fsync || dd_failed=true
	done

	$dd_failed && quota_error u $qid "write failed, expect succeed (1)"

	for ((i = $((LIMIT/2048-1)); i < $((LIMIT/1024 + 10)); i++)); do
		$DD of=$DIR/$tdir_dom/$tfile-$i count=1 \
			conv=fsync || dd_failed=true
	done

	$dd_failed || quota_error u $qid "write succeed, expect EDQUOT (1)"

	rm -f $DIR/$tdir_dom/*

	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks
	sync; sync_all_data || true
	wait_delete_completed
	wait_quota_release_zfs u $qid $((LIMIT/2 - 1024)) mds1,ost1

	dd_failed=false

	$DD of=$DIR/$tdir/file count=$((LIMIT/2048-1)) conv=fsync ||
		quota_error u $qid "write failed, expect succeed (2)"

	for ((i = 0; i < $((LIMIT/2048 + 10)); i++)); do
		$DD of=$DIR/$tdir_dom/$tfile-$i count=1 \
			conv=fsync || dd_failed=true
	done

	$dd_failed || quota_error u $TSTID "write succeed, expect EDQUOT (2)"

	rm -f $DIR/$tdir/*
	rm -f $DIR/$tdir_dom/*

	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks
	sync; sync_all_data || true
	wait_delete_completed
	wait_quota_release_zfs u $qid $((LIMIT/2 - 1024)) mds1,ost1

	dd_failed=false

	for ((i = 0; i < $((LIMIT/2048-1)); i++)); do
		$DD of=$DIR/$tdir_dom/$tfile-$i count=1 \
			conv=fsync || dd_failed=true
	done

	$dd_failed && quota_error u $qid "write failed, expect succeed (3)"

	$DD of=$DIR/$tdir/file count=$((LIMIT/2048 + 10)) oflag=direct &&
		quota_error u $qid "write succeed, expect EDQUOT (3)"
	true
}

test_75()
{
	(( $MDS1_VERSION >= $(version_code 2.14.52.68) )) ||
		skip "need MDS >= v2_14_52-68-ga4fbe7341b for squash root fix"

	local soft_limit=10 # MB
	local hard_limit=20 # MB
	local limit=$soft_limit
	local testfile="$DIR/$tdir/$tfile-0"
	local grace=20 # seconds
	local tdir_dom=${tdir}_dom

	if [ $(facet_fstype $SINGLEMDS) = "zfs" ]; then
	    grace=60
	fi

	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"

	local used=$(getquota -u $TSTID global curspace)
	$LFS setquota -t -u --block-grace $grace --inode-grace \
		$MAX_IQ_TIME $DIR || error "set user grace time failed"
	$LFS setquota -u $TSTUSR -b $((soft_limit+used/1024))M \
			-B $((hard_limit+used/1024))M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	chmod 777 $DIR/$tdir || error "chmod 777 $DIR/$tdir failed"
	$LFS setstripe -c 1 -i 0 $DIR/$tdir || error "setstripe $tdir failed"
	mkdir_on_mdt0 $DIR/$tdir_dom || error "mkdir $tdir_dom failed"
	chmod 777 $DIR/$tdir_dom
	$LFS setstripe -E 1M -L mdt $DIR/$tdir_dom ||
		error "setstripe $tdir_dom failed"

	stack_trap_nodemap_cleanup_75
	do_facet mgs $LCTL nodemap_activate 1
	wait_nm_sync active
	do_facet mgs $LCTL nodemap_modify --name default \
		--property admin --value 0
	do_facet mgs $LCTL nodemap_modify --name default \
		--property trusted --value 0
	do_facet mgs $LCTL nodemap_modify --name default \
		--property deny_unknown --value 0
	do_facet mgs $LCTL nodemap_modify --name default \
		--property squash_uid --value $TSTID
	do_facet mgs $LCTL nodemap_modify --name default \
		--property squash_gid --value $TSTID
	cancel_lru_locks mdc
	wait_nm_sync default admin_nodemap
	wait_nm_sync default trusted_nodemap
	wait_nm_sync default squash_uid

	# mmap write when over soft limit
	limit=$soft_limit
	$DD of=$testfile count=${limit} || quota_error a $TSTUSR \
			"root write failure, but expect success (1)"
	OFFSET=$((limit * 1024))
	cancel_lru_locks osc

	echo "Write to exceed soft limit"
	$DD of=$testfile bs=1K count=10 seek=$OFFSET ||
	      quota_error a $TSTUSR "root write failure, but expect success (2)"
	OFFSET=$((OFFSET + 1024)) # make sure we don't write to same block
	cancel_lru_locks osc

	echo "mmap write when over soft limit"
	$MULTIOP $testfile.mmap OT40960SMW ||
		quota_error a $TSTUSR "mmap write failure, but expect success"
	cancel_lru_locks osc
	rm -f $testfile*
	wait_delete_completed || error "wait_delete_completed failed (1)"
	sync_all_data || true

	# test for user hard limit
	limit=$hard_limit
	log "Write..."
	$DD of=$testfile count=$((limit/2)) ||
		quota_error u $TSTID \
			"root write failure, but expect success (3)"

	log "Write out of block quota ..."
	# possibly a cache write, ignore failure
	$DD of=$testfile count=$((limit/2)) seek=$((limit/2)) || true
	# flush cache, ensure noquota flag is set on client
	cancel_lru_locks osc
	sync; sync_all_data || true
	# sync forced cache flush, but did not guarantee that slave
	# got new edquot through glimpse, so wait to make sure
	sleep 5
	$DD of=$testfile count=1 seek=$limit conv=fsync &&
		quota_error u $TSTID \
			"user write success, but expect EDQUOT"
	rm -f $testfile
	wait_delete_completed || error "wait_delete_completed failed (2)"
	sync_all_data || true
	[ $(getquota -u $TSTUSR global curspace) -eq $used ] ||
		quota_error u $TSTID "user quota not released after deletion"

	test_dom_75
}
run_test 75 "nodemap squashed root respects quota enforcement"

test_76() {
	(( $MDS1_VERSION >= $(version_code 2.14.52.109) )) ||
		skip "need MDS >= v2_14_52-109-g3ffa5d680f for bad PRJID fix"
	! is_project_quota_supported &&
		skip "skip project quota unsupported"

	setup_quota_test || error "setup quota failed with $?"
	quota_init

	local testfile="$DIR/$tdir/$tfile-0"

	touch $testfile
	$LFS project -p 4294967295 $testfile &&
		error "set project ID should fail"
	return 0
}
run_test 76 "project ID 4294967295 should be not allowed"

test_77()
{
	(( $MDS1_VERSION >= $(version_code 2.14.54.33) )) ||
		skip "need MDS >= v2_14_54-33-g29e00cecc6 for readonly fix"

	mount_client $MOUNT2 "ro"
	lfs setquota -u $TSTUSR -b 100M -B 100M -i 10K -I 10K $MOUNT2 &&
		error "lfs setquota should fail in read-only Lustre mount"
	umount $MOUNT2
}
run_test 77 "lfs setquota should fail in Lustre mount with 'ro'"

test_78A()
{
	(( $OST1_VERSION >= $(version_code 2.14.55.173) )) ||
		skip "need OST >= v2_14_55-173-g789038c97a for fallocate fix"
	check_fallocate_or_skip ost1 alloc # Probe for feature support
	check_set_fallocate_or_skip

	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	mkdir -p $DIR/$tdir || error "failed to create $tdir"
	chown $TSTUSR $DIR/$tdir || error "failed to chown $tdir"

	# setup quota limit
	$LFS setquota -u $TSTUSR -b25M -B25M $DIR/$tdir ||
		error "lfs setquota failed"

	# call fallocate
	runas -u $TSTUSR -g $TSTUSR fallocate -l 204800 $DIR/$tdir/$tfile

	kbytes=$(lfs quota -u $TSTUSR $DIR |
		awk -v pattern=$DIR 'match($0, pattern) {printf $2}')
	echo "kbytes returned:$kbytes"

	# For file size of 204800. We should be having roughly 200 kbytes
	# returned. Anything alarmingly low (50 taken as arbitrary value)
	# would bail out this TC. Also this also avoids $kbytes of 0
	# to be used in calculation below.
	(( $kbytes > 50 )) ||
		error "fallocate did not use quota. kbytes returned:$kbytes"

	local expect_lo=$(($kbytes * 95 / 100)) # 5% below
	local expect_hi=$(($kbytes * 105 / 100)) # 5% above

	# Verify kbytes is 200 (204800/1024). With a permited  5% drift
	(( $kbytes >= $expect_lo && $kbytes <= $expect_hi )) ||
		error "fallocate did not use quota correctly"
}
run_test 78A "Check fallocate increase quota usage"

test_78a()
{
	(( $CLIENT_VERSION >= $(version_code 2.15.0.37) )) ||
		skip "need client >= v2_15_50-37-g5fc934eb for falloc proj fix"
	(( $OST1_VERSION >= $(version_code 2.15.0.37) )) ||
		skip "need OST >= v2_15_50-37-g5fc934ebbb for falloc proj fix"
	check_fallocate_or_skip ost1 alloc # Probe for feature support
	check_set_fallocate_or_skip

	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	mkdir -p $DIR/$tdir || error "failed to create $tdir"

	local projectid=5200 # Random project id to test

	change_project -sp $projectid $DIR/$tdir

	# setup quota limit
	$LFS setquota -p $projectid -b25M -B25M $DIR/$tdir ||
		error "lfs setquota project failed"

	# call fallocate
	fallocate -l 204800 $DIR/$tdir/$tfile

	# Get curspace (kbytes) for $projectid
	local kbytes=$(getquota -p $projectid global curspace)

	echo "kbytes returned:$kbytes"

	# For file size of 204800. We should be having roughly 200 kbytes
	# returned. Anything alarmingly low (50 taken as arbitrary value)
	# would bail out this TC. Also this also avoids $kbytes of 0
	# to be used in calculation below.
	(( $kbytes > 50 )) ||
		error "fallocate did not use projectid. kbytes returned:$kbytes"

	local expect_lo=$(($kbytes * 95 / 100)) # 5% below
	local expect_hi=$(($kbytes * 105 / 100)) # 5% above

	# Verify kbytes is 200 (204800/1024). With a permited  5% drift
	(( $kbytes >= $expect_lo && $kbytes <= $expect_hi )) ||
		error "fallocate did not use quota projectid correctly"
}
run_test 78a "Check fallocate increase projectid usage"

# Preallocate an unaligned 30 MiB as $TSTUSR under a project block quota
# while fail_loc $1 makes osd_fallocate_preallocate() restart, then check
# the size, the blocks and the project usage the restarts leave behind.
# With $2 set, first write one block in each MiB, so that ldiskfs maps the
# range in many steps.
falloc_restart_check()
{
	local fail_loc=$1
	local split=$2
	local limit=45 # MB
	local size=$((30 * 1024 * 1024 + 1))
	local testfile="$DIR/$tdir/$tfile"
	local cfs_failed=0x40000000
	local projid=5201
	local blocks
	local used
	local pid
	local fl
	local i

	[[ "$ost1_FSTYPE" == "ldiskfs" ]] ||
		skip "fallocate restart is ldiskfs only"
	is_project_quota_supported || skip "project quota is not supported"
	check_set_fallocate_or_skip

	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype $QTYPE || error "enable ost quota failed"

	stack_trap "resetquota -p $projid"
	$LFS setquota -p $projid -b 0 -B ${limit}M -i 0 -I 0 $DIR ||
		error "set project quota failed"

	$LFS setstripe -i 0 -c 1 $DIR/$tdir || error "setstripe failed"
	change_project -sp $projid $DIR/$tdir

	wait_quota_synced ost1 OST0000 prj $projid hardlimit $((limit * 1024))

	if [[ -n "$split" ]]; then
		for ((i = 0; i < size >> 20; i++)); do
			$RUNAS dd if=/dev/zero of=$testfile bs=4k count=1 \
				seek=$((i * 256)) oflag=direct conv=notrunc \
				status=none || error "write at $i MiB failed"
		done
	fi

	stack_trap "lustre_fail ost 0"
	lustre_fail ost $fail_loc

	# a restart that makes no progress blocks fallocate forever
	$RUNAS fallocate -l $size $testfile &
	pid=$!
	if ! wait_for_function --quiet "! kill -0 $pid" 120 2; then
		lustre_fail ost 0
		error "fallocate still running after 120s, restart loop on OST"
	fi
	wait $pid || quota_error u $TSTUSR "fallocate with restarts failed"

	fl=$(do_facet ost1 "$LCTL get_param -n fail_loc")
	(( (fl & cfs_failed) != 0 )) ||
		error "fallocate took no restart, fail_loc=$fl"

	(( $(stat -c %s $testfile) == size )) ||
		error "size $(stat -c %s $testfile) after restart, want $size"

	blocks=$(stat -c %b $testfile)
	(( blocks * 512 >= size )) ||
		error "preallocated $((blocks * 512)) bytes, want $size"

	used=$(getquota -p $projid global curspace)
	(( used >= size / 1024 && used <= size / 1024 * 105 / 100 )) ||
		error "project usage $used KB, want $((size / 1024)) KB"

	$LFS quota -u $TSTID $DIR
	$LFS quota -p $projid $DIR
}

test_78b()
{
	(( $OST1_VERSION >= $(version_code 2.17.58.39) )) ||
		skip "need OST >= 2.17.58.39 for fallocate restart offset"

	#define OBD_FAIL_OSD_FALLOCATE_RESTART 0x2304
	falloc_restart_check 0x80002304
}
run_test 78b "fallocate restart preallocates the whole requested range"

test_78c()
{
	(( $OST1_VERSION >= $(version_code 2.17.62.63) )) ||
		skip "need OST >= 2.17.62.63 to end fallocate at the last block"

	# restart after each extent, as if the transaction can never grow
	#define OBD_FAIL_OSD_FALLOCATE_EXTEND 0x2308
	falloc_restart_check 0x2308 split
}
run_test 78c "fallocate ends when each extent restarts the transaction"

test_79()
{
	(( $MDS1_VERSION >= $(version_code 2.14.56.37) )) ||
		skip "need MDS >= v2_14_56-37-gc9901b68b4 for pool panic fix"

	local qpool="qpool1"
	local cmd="$LCTL get_param -n qmt.$FSNAME-QMT0000.dt-$qpool.info"
	local stopf=$TMP/$tfile

	do_facet mds1 "touch $stopf" || error "can't create $stopf"
	do_facet mds1 "ls $stopf" || error "can't find $stopf"
	stack_trap "do_facet mds1 'rm -f $stopf'"
	do_facet mds1 "while [ -e $stopf ]; do $cmd &>/dev/null; done"&
	local pid=$!
	pool_add $qpool || error "pool_add failed"
	do_facet mds1 "rm $stopf"
	wait $pid
	return 0
}
run_test 79 "access to non-existed dt-pool/info doesn't cause a panic"

test_80()
{
	(( $MDS1_VERSION >= $(version_code 2.14.56.51) )) ||
		skip "need MDS >= v2_14_56-51-g61ec1e0f2c for EDQUOT failover"

	local dir1="$DIR/$tdir/dir1"
	local dir2="$DIR/$tdir/dir2"
	local TESTFILE0="$dir1/$tfile-0"
	local TESTFILE1="$dir1/$tfile-1"
	local TESTFILE2="$dir1/$tfile-2"
	local TESTFILE3="$dir2/$tfile-0"
	local global_limit=100 # 100M
	local limit=10 # 10M
	local qpool="qpool1"

	[ "$OSTCOUNT" -lt "2" ] && skip "needs >= 2 OSTs"
	mds_supports_qp
	[ "$ost1_FSTYPE" == zfs ] &&
		skip "ZFS grants some block space together with inode"
	setup_quota_test || error "setup quota failed with $?"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# make sure the system is clean
	local used=$(getquota -u $TSTUSR global curspace)
	[ $used -ne 0 ] && error "Used space($used) for user $TSTUSR is not 0."

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 1 ||
		error "pool_add_targets failed"

	$LFS setquota -u $TSTUSR -b 0 -B ${global_limit}M -i 0 -I 0 $DIR ||
		error "set user quota failed"

	$LFS setquota -u $TSTUSR -B ${global_limit}M --pool $qpool $DIR ||
		error "set user quota failed"
	$LFS setquota -u $TSTUSR -B ${limit}M --pool $qpool $DIR ||
		error "set user quota failed"

	mkdir -p $dir1 || error "failed to mkdir"
	chown $TSTUSR.$TSTUSR $dir1 || error "chown $dir1 failed"
	mkdir -p $dir2 || error "failed to mkdir"
	chown $TSTUSR.$TSTUSR $dir2 || error "chown $dir2 failed"

	$LFS setstripe $dir1 -i 1 -c 1|| error "setstripe $testfile failed"
	$LFS setstripe $dir2 -i 0 -c 1|| error "setstripe $testfile failed"
	lfs getstripe $dir1
	lfs getstripe $dir2
	sleep 3

	$LFS quota -v -u $TSTUSR $DIR
	#define OBD_FAIL_QUOTA_PREACQ            0xA06
	do_facet mds1 $LCTL set_param fail_loc=0xa06
	$RUNAS $DD of=$TESTFILE3 count=3 ||
		quota_error u $TSTUSR "write failed"
	# Don't care about the result - it is a valid behvaiour
	# as we write up to the QP limit(10MB). In rare cases,
	# when it fails, test might not reproduce the problem.
	$RUNAS $DD of=$TESTFILE2 count=7
	$RUNAS $DD of=$TESTFILE1 count=1 oflag=direct
	sync
	sleep 3
	$LFS quota -v -u --pool $qpool $TSTUSR $DIR

	rm -f $TESTFILE2
	stop ost2
	do_facet mds1 $LCTL set_param fail_loc=0
	start ost2 $(ostdevname 2) $OST_MOUNT_OPTS || error "start ost2 failed"
	$LFS quota -v -u $TSTUSR --pool $qpool $DIR
	# OST1 needs some time to update quota usage after removing TESTFILE2
	sleep 4
	$LFS quota -v -u $TSTUSR --pool $qpool $DIR
	# Reproduces a case when dt-qpool1 edquot is switched from 1 to 0,
	# but it doesn't send un update to OST. Finally, we have edquot:0
	# for the pool at QMT and edquot:1 at OST. Write to TESTFILE0 would
	# fail only during 5 seconds after setting edquot(see
	# qsd_acquire_local).
	$RUNAS $DD of=$TESTFILE0 count=2 oflag=direct ||
		quota_error u $TSTUSR "write failure, but expect success"
}
run_test 80 "check for EDQUOT after OST failover"

test_81()
{
	(( $MDS1_VERSION >= $(version_code 2.14.56.52) )) ||
		skip "need MDS >= v2_14_56-52-g862f0baa7c for qmt_pool_free fix"

	local global_limit=20  # 100M
	local testfile="$DIR/$tdir/$tfile-0"
	local qpool="qpool1"

	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	# test for user
	log "User quota (block hardlimit:$global_limit MB)"
	$LFS setquota -u $TSTUSR -B 1G $DIR || error "set user quota failed"

	pool_add $qpool || error "pool_add failed"
	#define OBD_FAIL_QUOTA_RECALC	0xA07
	do_facet mds1 $LCTL set_param fail_loc=0x80000A07 fail_val=10
	# added OST casues to start pool recalculation
	pool_add_targets $qpool 0 0 1
	stop mds1 -f || error "MDS umount failed"

	#start mds1 back to destroy created pool
	start mds1 $(mdsdevname 1) $MDS_MOUNT_OPTS
	clients_up || true
}
run_test 81 "Race qmt_start_pool_recalc with qmt_pool_free"

test_82()
{
	(( $MDS1_VERSION >= $(version_code 2.15.50.72) )) ||
		skip "need MDS >= v2_15_50-72-g61481796ac for over 8 QIDs fix"

	is_project_quota_supported || skip "skip project quota unsupported"

	setup_quota_test || error "setup quota failed with $?"
	quota_init

	local parent_dir="$DIR/$tdir.parent"
	local child_dir="$parent_dir/child"

	mkdir -p $child_dir
	stack_trap "chown -R 0:0 $parent_dir"

	chown $TSTUSR:$TSTUSR $parent_dir ||
		error "failed to chown on $parent_dir"
	chown $TSTUSR2:$TSTUSRS2 $child_dir ||
		error "failed to chown on $parent_dir"

	$LFS project -p 1000 $parent_dir ||
		error "failed to set project id on $parent_dir"
	$LFS project -p 1001 $child_dir ||
		error "failed to set project id on $child_dir"

	rmdir $child_dir || error "cannot remove child dir, test failed"
}
run_test 82 "verify more than 8 qids for single operation"

test_grace_with_default_quota()
{
	local qtype=$1
	local qdtype=$2
	local bgrace
	local igrace
	local bgrace2
	local igrace2
	echo "ttt1"
	$LFS setquota $qdtype -b 0 -B 0 -i 0 -I 0 $DIR ||
		error "clear default quota [$qdtype] failed"
	echo "ttt2"
	$LFS setquota -t $qtype --block-grace 1w --inode-grace 1w $DIR ||
		error "reset quota [$qdtype] grace failed"
	echo "ttt3"

	eval $($LFS quota -t $qtype $DIR | awk -F "[; ]" \
			'{printf("bgrace=%s;igrace=%s;", $4, $9)}')
	echo "ttt4"

	$LFS setquota $qdtype -B 10G -i 10k $DIR
	echo "ttt5"

	eval $($LFS quota -t $qtype $DIR | awk -F "[; ]" \
			'{printf("bgrace2=%s;igrace2=%s;", $4, $9)}')

	[ "$bgrace" == "$bgrace2" ] ||
			error "set default quota shouldn't affect block grace"
	[ "$igrace" == "$igrace2" ] ||
			error "set default quota shouldn't affect inode grace"

}

test_83()
{
	(( $MDS1_VERSION >= $(version_code 2.15.51.29) )) ||
		skip "need MDS >= v2_15_51-29-gd4978678b4 for grace time fix"

	setup_quota_test || error "setup quota failed with $?"
	test_grace_with_default_quota "-u" "-U"
	test_grace_with_default_quota "-g" "-G"

	is_project_quota_supported || return 0
	test_grace_with_default_quota "-p" "-P"
}
run_test 83 "Setting default quota shouldn't affect grace time"

test_84()
{
	(( $MDS1_VERSION >= $(version_code 2.15.53.115) )) ||
		skip "need MDS >= v2_15_53-115-ga2fd4d3aee for insane quota fix"
	(( $OST1_VERSION >= $(version_code 2.15.53.115) )) ||
		skip "need OSS >= v2_15_53-115-ga2fd4d3aee for insane quota fix"

	local dir1="$DIR/$tdir/dir1"
	local testfile1="$dir1/$tfile-1"
	local waited=0
	local grant=0
	local grant2=0
	local qp="qpool1"

	mds_supports_qp

	setup_quota_test || error "setup quota failed with $?"
	quota_init
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	pool_add $qp || error "pool_add failed"
	pool_add_targets $qp 0 $(($OSTCOUNT - 1)) ||
		error "pool_add_targets failed"

	$LFS setquota -g $TSTUSR -B 10G $DIR ||
		error "failed to set group quota for $TSTUSR"
	$LFS setquota -g $TSTUSR -B 5G --pool $qp $DIR ||
                error "set user quota failed"
	$LFS quota -gv $TSTUSR $DIR

	wait_quota_synced "ost1" "OST0000" "grp" $TSTID "hardlimit" "10485760"

	mkdir -p $dir1 || error "failed to mkdir"
	chown $TSTUSR.$TSTUSR $dir1 || error "chown $dir1 failed"

	$LFS setstripe -c 1 -i 0 $testfile1
	$LFS getstripe $testfile1
	chown $TSTUSR.$TSTUSR $testfile1

	$RUNAS $DD of=$testfile1 count=60 conv=nocreat oflag=direct ||
		quota_error g $TSTUSR "write failed"

	sync_all_data || true
	sleep 3
	$LFS quota -gv $TSTUSR $DIR
	$LFS quota -gv --pool $qp $TSTUSR $DIR

	# the grant quota should be larger than 0
	waited=0
	local ostname=$(ostname_from_index 0)
	while (( $waited < 60 )); do
		grant=$(getquota -g $TSTUSR $ostname bhardlimit $qp)
		grant2=$(getquota -g $TSTUSR $ostname bhardlimit)
		(( ${grant} > 0 && ${grant2} > 0 )) && break

		do_facet ost1 $LCTL set_param \
				osd-*.$ostname.quota_slave.force_reint=1
		sleep 1
		waited=$((waited + 1))
	done

	(( $waited >= 60)) && {
		$LFS quota -gv $TSTUSR $DIR
		$LFS quota -gv --pool $qp $TSTUSR $DIR
	}

	(( ${grant} > 0 )) || error "pool grant is not increased after dd"
	(( ${grant2} > 0 )) || error "grant is not increased after dd"

#define OBD_FAIL_QUOTA_GRANT 0xA08
	lustre_fail mds 0xa08
	lustre_fail ost 0xa08
	sleep 1

	# clear quota limits to trigger updating grant quota
	$LFS setquota -g $TSTUSR -b 0 -B 0 $DIR ||
		error "failed to clear the group quota for $TSTUSR"
	$LFS quota -gv $TSTUSR $DIR
	$LFS quota -gv --pool $qp $TSTUSR $DIR

	# the grant quota should be set as insane value
	waited=0
	while (( $waited < 60 )); do
		grant=$(getquota -g $TSTUSR $ostname bhardlimit $qp)
		grant2=$(getquota -g $TSTUSR $ostname bhardlimit)
		(( ${#grant} == 20 && ${#grant2} == 20 )) && break

		sleep 1
		waited=$((waited + 1))
	done

	(( $waited >= 60)) && {
		$LFS quota -gv $TSTUSR $DIR
		$LFS quota -gv --pool $qp $TSTUSR $DIR
	}

	(( ${#grant} == 20 )) || error "pool grant is not set as insane value"
	(( ${#grant2} == 20 )) || error "grant is not set as insane value"

	lustre_fail mds_ost 0
	sleep 1

	# reset the quota
	$LFS setquota -g $TSTUSR -r $DIR ||
		error "failed to reset group quota for $TSTUSR"

	sleep 3
	$LFS quota -gv $TSTUSR $DIR
	$LFS quota -gv --pool $qp $TSTUSR $DIR

	# the grant quota should be reset
	grant=$(getquota -g $TSTUSR $ostname bhardlimit)
	(( ${#grant} == 20 )) && error "grant is not cleared"
	grant=$(getquota -g $TSTUSR $ostname bhardlimit $qp)
	(( ${#grant} == 20 )) && error "pool grant is not cleared"

	$LFS quota -gv $TSTUSR --pool $qp $DIR
	$LFS quota -gv --pool $qp $TSTUSR $DIR
	local hlimit=$(getquota -g $TSTUSR global bhardlimit $qp)
	 [ $hlimit -eq 5242880 ] || error "pool limit is changed"

	# test whether the quota still works
	$LFS setquota -g $TSTUSR -B 100M $DIR ||
		error "failed to set group quota for $TSTUSR"
	$LFS quota -gv $TSTUSR $DIR
	wait_quota_synced ost1 OST0000 grp $TSTID hardlimit 102400

	$RUNAS $DD of=$testfile1 count=200 conv=nocreat oflag=direct &&
		quota_error g $TSTUSR "dd succeed, expect EDQUOT"

	$LFS setquota -g $TSTUSR -B 300M $DIR ||
		error "failed to set group quota for $TSTUSR"
	$LFS quota -gv $TSTUSR $DIR
	wait_quota_synced ost1 OST0000 grp $TSTID hardlimit 307200

	$RUNAS $DD of=$testfile1 count=200 conv=nocreat oflag=direct ||
		quota_error g $TSTUSR "dd failed, expect succeed"
}
run_test 84 "Reset quota should fix the insane granted quota"

test_85()
{
	(( $MDS1_VERSION >= $(version_code 2.15.55.5) )) ||
		skip "need MDS >= v2_15_55-5-g6c0b4329d0 for least_qunit fix"
	(( $OST1_VERSION >= $(version_code 2.15.55.5) )) ||
		skip "need OSS >= v2_15_55-5-g6c0b4329d0 for least_qunit fix"

	local limit=3 # 3M
	local qpool="qpool1"
	local qpool2="qpool2"
	local tfile1="$DIR/$tdir/$tfile-0"

	(( OSTCOUNT >= 2 )) || skip "needs >= 2 OSTs"
	mds_supports_qp
	setup_quota_test || error "setup quota failed with $?"

	# enable ost quota
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	$LFS setquota -u $TSTUSR -b 0 -B 50T -i 0 -I 0 $DIR ||
		error "set user quota failed"

	pool_add $qpool || error "pool_add failed"
	pool_add_targets $qpool 0 1 ||
		error "pool_add_targets failed"

	pool_add $qpool2 || error "pool_add failed"
	pool_add_targets $qpool2 0 1 ||
		error "pool_add_targets failed"

	$LFS setstripe -p $qpool $DIR/$tdir || error "cannot set stripe"
	$LFS setquota -u $TSTUSR -B 30M --pool $qpool $DIR ||
		error "set user quota failed"
	$LFS setquota -u $TSTUSR -B ${limit}M --pool $qpool $DIR ||
		error "set user quota failed"

	# don't care about returned value. Just check we don't hung on write.
	$RUNAS $DD of=$tfile1 count=10
	return 0
}
run_test 85 "do not hung at write with the least_qunit"

test_preacquired_quota()
{
	local test_dir=$1
	local qtype=$2
	local qtype_name=$3
	local qid=$4

	[[ "$qtype" == "-p" ]] && change_project -sp $qid $DIR/$tdir

	$LFS setquota $qtype $qid -i 100K -I 100K $DIR ||
		error "failed to set file [$qtype] quota"

	$RUNAS createmany -m $test_dir/tfile- 5000 ||
		error "failed to create files, expect succeed"

	wait_zfs_commit $SINGLEMDS
	$LFS setquota $qtype $qid -i 2K -I 2K $DIR ||
		error "failed to decrease file [$qtype] quota"

	wait_quota_synced "mds1" "MDT0000" $qtype_name $qid "hardlimit" "2048"

	# make sure the lqe->lqe_edquot is set
	$RUNAS createmany -m $test_dir/tfile2- 10
	sleep 5

	$RUNAS createmany -m $test_dir/tfile3- 30 &&
		error "succeed to create files, expect failed"

	rm -f $test_dir/tfile*
	$LFS setquota $qtype $qid -i 0 -I 0 $DIR ||
		error "failed to reset file user quota"
}

test_86()
{
	(( $MDS1_VERSION >= $(version_code 2.15.57.41) )) ||
		skip "need MDS >= 2.15.57.41 for quota over limit release fix"

	local test_dir="$DIR/$tdir/test_dir"

	setup_quota_test || error "setup quota failed with $?"
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"

	$LFS setdirstripe -c 1 -i 0 $test_dir || error "setdirstripe failed"
	chmod 777 $test_dir

	test_preacquired_quota "$test_dir" "-u" "usr" "$TSTID"
	test_preacquired_quota "$test_dir" "-g" "grp" "$TSTID"

	is_project_quota_supported || return 0
	test_preacquired_quota "$test_dir" "-p" "prj" "1000"
}
run_test 86 "Pre-acquired quota should be released if quota is over limit"

cleanup_lqes()
{
	for ((i = $1; i < $2; i++)); do
		$LFS setquota -B0 -b0 -I0 -i0 -u $i $MOUNT ||
			error "Can't cleanup user $i"
		$LFS setquota -B0 -b0 -I0 -i0 -g $i $MOUNT ||
			error "Can't cleanup group $i"
		is_project_quota_supported &&
			$LFS setquota -B0 -b0 -I0 -i0 -p $i $MOUNT ||
				error "Can't cleanup project $i"
	done
	# The only way to remove lqes from the hash table
	stop mds1 -f || error "MDS umount failed"
	start mds1 $(mdsdevname 1) $MDS_MOUNT_OPTS
	quota_init
	clients_up || true
}

test_87()
{
	(( $MDS1_VERSION >= $(version_code 2.16.50) )) ||
		skip "need MDS >= 2.16.50 to add default value in lfs quota -a"

	local blimit=102400
	local ilimit=10240
	local d_blimit=409600
	local d_ilimit=40960
	local u_blimits
	local u_ilimits
	local g_blimits
	local g_ilimits
	local p_blimits
	local p_ilimits

	setup_quota_test || error "setup quota failed with $?"

	echo "test user quota for 'lfs quota -a' to print default quota"
	$LFS setquota -U -b $d_blimit -B $d_blimit $MOUNT ||
		error "failed to set USR default block quota setting"
	$LFS setquota -U -i $d_ilimit -I $d_ilimit $MOUNT ||
		error "failed to set USR default file quota setting"
	$LFS setquota -G -b $d_blimit -B $d_blimit $MOUNT ||
		error "failed to set GRP default block quota setting"
	$LFS setquota -G -i $d_ilimit -I $d_ilimit $MOUNT ||
		error "failed to set GRP default file quota setting"

	is_project_quota_supported && {
		$LFS setquota -P -b $d_blimit -B $d_blimit $MOUNT ||
			error "failed to set PRJ default block quota setting"
		$LFS setquota -P -i $d_ilimit -I $d_ilimit $MOUNT ||
			error "failed to set PRJ default file quota setting"
	}

	#define OBD_FAIL_QUOTA_NOSYNC		0xA09
	do_facet mds1 $LCTL set_param fail_loc=0xa09
	stack_trap "cleanup_lqes 100 200"

	for ((i = 100; i < 150; i++)); do
		$LFS setquota -u $i -b $blimit -B $blimit $MOUNT ||
			error "failed to set USR $i block quota setting"
		$LFS setquota -u $i -i $ilimit -I $ilimit $MOUNT ||
			error "failed to set USR $i file quota setting"

		$LFS setquota -g $i -b $blimit -B $blimit $MOUNT ||
			error "failed to set GRP $i block quota setting"
		$LFS setquota -g $i -i $ilimit -I $ilimit $MOUNT ||
			error "failed to set GRP $i file quota setting"

		is_project_quota_supported && {
			$LFS setquota -p $i -b $blimit -B $blimit $MOUNT ||
				error "failed to set PRJ $i block quota setting"
			$LFS setquota -p $i -i $ilimit -I $ilimit $MOUNT ||
				error "failed to set PRJ $i file quota setting"
		}
	done

	for ((i = 150; i < 200; i++)); do
		$LFS setquota -u $i -D $MOUNT ||
			error "failed to set USR $i to use default quota"
		$LFS setquota -g $i -D $MOUNT ||
			error "failed to set GRP $i to use default quota"
		is_project_quota_supported && {
			$LFS setquota -p $i -D $MOUNT ||
			error "failed to set PRJ $i to use default quota"
		}
	done

	do_facet mds1 $LCTL set_param fail_loc=0
	sync; sync_all_data || true
	sleep 5

	eval $($LFS quota -q -a -s 100 -e 199 -u $MOUNT |
	    awk '{printf("u_blimits[%d]=%d;u_ilimits[%d]=%d;", \
		NR, $5, NR, $9)}')
	eval $($LFS quota -q -a -s 100 -e 199 -g $MOUNT |
	    awk '{printf("g_blimits[%d]=%d;g_ilimits[%d]=%d;", \
		 NR, $5, NR, $9)}')
	is_project_quota_supported &&
		eval $($LFS quota -q -a -s 100 -e 199 -p $MOUNT |
		    awk '{printf("p_blimits[%d]=%d;p_ilimits[%d]=%d;", \
		 		NR, $5, NR, $9)}')

	for i in $(seq 50); do
		[ ${u_ilimits[$i]} -eq $ilimit ] ||
		error "file limit for USR ID $((100 + i - 1)) is wrong"
		[ ${u_blimits[$i]} -eq $blimit ] ||
		error "block limit for USR ID $((100 + i - 1)) is wrong"

		[ ${g_ilimits[$i]} -eq $ilimit ] ||
		error "file limit for GRP ID $((100 + i - 1)) is wrong"
		[ ${g_blimits[$i]} -eq $blimit ] ||
		error "block limit for GRP ID $((100 + i - 1)) is wrong"

		is_project_quota_supported && {
			[ ${p_ilimits[$i]} -eq $ilimit ] ||
			error "file limit for PRJ ID $((100 + i - 1)) is wrong"
			[ ${p_blimits[$i]} -eq $blimit ] ||
			error "block limit for PRJ ID $((100 + i - 1)) is wrong"
		}
	done

	for i in $(seq 50); do
		[ ${u_ilimits[$((i + 50))]} -eq $d_ilimit ] ||
		error "file limit for USR ID $((150 + i - 1)) is wrong"
		[ ${u_blimits[$((i + 50))]} -eq $d_blimit ] ||
		error "block limit for USR ID $((150 + i - 1)) is wrong"

		[ ${g_ilimits[$((i + 50))]} -eq $d_ilimit ] ||
		error "file limit for GRP ID $((150 + i - 1)) is wrong"
		[ ${g_blimits[$((i + 50))]} -eq $d_blimit ] ||
		error "block limit for GRP ID $((150 + i - 1)) is wrong"

		is_project_quota_supported && {
			[ ${p_ilimits[$((i + 50))]} -eq $d_ilimit ] ||
			error "file limit for PRJ ID $((150 + i - 1)) is wrong"
			[ ${p_blimits[$((i + 50))]} -eq $d_blimit ] ||
			error "block limit for PRJ ID $((150 + i - 1)) is wrong"
		}
	done
}
run_test 87 "lfs quota -a should print default quota setting"

# interop quota
test_88()
{
	(($PAGE_SIZE > 4096)) || skip "require client with >4k pages"
	setup_quota_test || error "setup quota failed with $?"

	set_ost_qtype $QTYPE || error "enable ost quota failed"

	$LFS setquota -u $TSTUSR -B 100M -i 0 $MOUNT ||
		error "enable quota -B 100M failed."

	local tfile
	local result

	local repeat=$(seq 10)
	local arr=(1075761 1075770 1075800 1076000 1080000 1093000 2010000 \
		   2080000 2095000 4096000)
	[[ "$SLOW" = "no" ]] && repeat=1

	for r in $repeat; do
		for bs in ${arr[@]}; do
			tfile=$DIR/$tdir/dd_largefile.${bs}
			${RUNAS} dd if=/dev/urandom of=${tfile} bs=${bs} \
				count=100 status=progress
			rm -f ${tfile}
		done
	done

	return 0
}
run_test 88 "Writing over quota should not hang"

test_89()
{
	local cmd="do_facet mgs $LCTL get_param -n "

	(( $MDS1_VERSION >= $(version_code 2.16.53) )) ||
		skip "need MDS >= 2.16.53 to show default quota with squash_uid"

	local act=$($cmd nodemap.active)
	do_facet mgs $LCTL nodemap_activate 1
	wait_nm_sync active
	stack_trap "do_facet mgs $LCTL nodemap_activate $act; \
		    wait_nm_sync active"

	local adm=$($cmd nodemap.default.admin_nodemap)
	do_facet mgs "$LCTL nodemap_modify --name default \
		--property admin --value 0"
	wait_nm_sync default admin_nodemap
	stack_trap "do_facet mgs $LCTL nodemap_modify --name default \
		--property admin --value $adm"

	local suid=$($cmd nodemap.default.squash_uid)
	do_facet mgs "$LCTL nodemap_modify --name default \
		--property squash_uid --value $TSTID"
	wait_nm_sync default squash_uid
	stack_trap "do_facet mgs $LCTL nodemap_modify --name default \
		--property squash_uid --value $suid"

	$LFS setquota -P -B100M $MOUNT &&
		error "Set default quotas with squashed uid"
	is_project_quota_supported &&
		$LFS quota -P $MOUNT ||
			error "Can't get default prj quota for squashed uid"
	$LFS quota -U $MOUNT ||
		error "Can't get default usr quota for squashed uid"
	$LFS quota -G $MOUNT ||
		error "Can't get default grp quota for squashed uid"
}
run_test 89 "Show default quota with squash_uid"

check_quota_no_mount()
{
	local opts="$1"
	local id="$2"

	echo "cmd: $LFS quota $opts $id"
	local expected=$($LFS quota $opts $id $MOUNT)
	local actual=$($LFS quota $opts $id)

	[[ "$actual" == "$expected" ]] ||
		error "quota info not $expected, found: $actual"
}

check_quota_two_mounts()
{
	local opts="$1"
	local id="$2"

	local cmd="$LFS quota -q $opts $id $MOUNT $MOUNT2"
	echo "cmd: $cmd"
#	remove the header for comparison
	local actual
	local full=$($cmd)
	local head=$($LFS quota -q $opts $id $MOUNT)
	local tail=$($LFS quota -q $opts $id $MOUNT2)

	actual=$(echo "$full" | head -n$(echo "$head" | wc -l))
	[[ "$actual" == "$head" ]] ||
	# re-fetch head if it failed
	[[ "$actual" == "$($LFS quota -q $opts $id $MOUNT)" ]] ||
		error "quota info from $MOUNT not '$head', found '$actual'"

	actual=$(echo "$full" | tail -n$(echo "$tail" | wc -l))
	[[ "$actual" == "$tail" ]] ||
	# re-fetch tail if it failed
	[[ "$actual" == "$($LFS quota -q $opts $id $MOUNT2)" ]] ||
		error "quota info from $MOUNT2 not '$tail', found '$actual'"
}

test_90a()
{
	(( MDS1_VERSION >= $(version_code 2.15.60) )) ||
		skip "Need MDS version at least 2.15.60"

	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data

	check_quota_no_mount
	check_quota_no_mount -u $TSTUSR
	check_quota_no_mount "-a -u"
	check_quota_no_mount "-t -u"
	check_quota_no_mount -U
	check_quota_no_mount -g $TSTUSR
	check_quota_no_mount "-a -g"
	check_quota_no_mount "-t -g"
	check_quota_no_mount -G

	! is_project_quota_supported &&
		skip "Project quota is not supported"
	check_quota_no_mount -p 100
	check_quota_no_mount "-a -p"
	check_quota_no_mount "-t -p"
	check_quota_no_mount -P
}
run_test 90a "lfs quota should work without mount point"

test_90b()
{
	(( MDS1_VERSION >= $(version_code 2.15.60) )) ||
		skip "Need MDS version at least 2.15.60"

	wait_delete_completed || error "wait_delete_completed failed"
	sync_all_data

	mount_client $MOUNT2
	stack_trap "umount $MOUNT2"

	check_quota_two_mounts -u $TSTUSR
	check_quota_two_mounts "-a -u"
	check_quota_two_mounts "-t -u"
	check_quota_two_mounts -U
	check_quota_two_mounts -g $TSTUSR
	check_quota_two_mounts "-a -g"
	check_quota_two_mounts "-t -g"
	check_quota_two_mounts -G

	! is_project_quota_supported &&
		skip "Project quota is not supported"
	check_quota_two_mounts -p 1000
	check_quota_two_mounts "-a -p"
	check_quota_two_mounts "-t -p"
	check_quota_two_mounts -P
}
run_test 90b "lfs quota should work with multiple mount points"

test_91()
{
	(( $MDS1_VERSION >= $(version_code 2.16.50.52) )) ||
		skip "need MDS >= 2.16.50.52 to handle the absence OST in qmt_map_lge_idx"
	(( OSTCOUNT >= 2 )) || skip_env "needs >= 2 OSTs"
	[[ "$mds1_FSTYPE" == ldiskfs ]] || skip_env "ldiskfs only test"
	local mds_dev=$(mdsdevname 1)
	local idx_dir="quota_master/dt-0x0"
	local tstid=$(id -u $TSTUSR)
	local idx_list
	local idx

	setup_quota_test || error "setup quota failed with $?"

	# errexit applies in EXIT traps, so a failed restore would skip cleanup
	stack_trap "set_ost_qtype $(ost_quota_type) || true" EXIT
	set_ost_qtype u || error "enable ost quota failed"

	pool_add qpool1 1
	stack_trap "destroy_pool qpool1" EXIT
	pool_add_targets qpool1 0 1 1 1
	$LFS setquota -u $TSTUSR -B50M $DIR || error "can't set quota"
	wait_quota_synced ost1 OST0000 usr $tstid hardlimit $((50*1024))
	wait_quota_synced ost2 OST0001 usr $tstid hardlimit $((50*1024))
	stack_trap "facet_up mds1 || start mds1 $mds_dev $MDS_MOUNT_OPTS" EXIT
	echo "stop mds1"
	stop mds1 -f || error "Can't stop mds1"
	# a short outage leaves the stale FULL import, evicting the client
	wait_clients_import_state ${CLIENTS:-$HOSTNAME} mds1 \
		"\(DISCONN\|CONNECTING\|IDLE\)"

	# group and project indexes left by earlier subtests also put the
	# OSTs into the slave array at QMT start, unlike a formatted MDT
	for idx in {0x20000,0x1020000,0x2020000}-OST000{0,1}_UUID; do
		do_facet mds1 "$DEBUGFS -w -R 'rm $idx_dir/$idx' $mds_dev"
	done
	idx_list=$(do_facet mds1 "$DEBUGFS -c -R 'ls -l $idx_dir' $mds_dev")
	echo "$idx_list"
	[[ ! "$idx_list" =~ OST000[01]_UUID ]] ||
		error "OST index files remain in $idx_dir"

	echo "start mds1"
	start mds1 $mds_dev $MDS_MOUNT_OPTS || error "Cannot start mds1"
	wait_clients_import_state ${CLIENTS:-$HOSTNAME} mds1 FULL

	$RUNAS $DD of=$DIR/$tdir/f1 bs=1M count=50 || true
}
run_test 91 "new quota index files in quota_master"

test_92()
{
	local qpool="qpool1"
	pool_add $qpool || error "pool_add failed"

	# with the fix it returns EINVAL instead of ENOENT
	$LFS setquota -u $TSTUSR -B 100M -I 0 --pool $qpool $MOUNT
	(( $? == 22 )) || error "inode hard limit should be prohibited with PQ"
	$LFS setquota -u $TSTUSR -B 100M -i 0 --pool $qpool $MOUNT
	(( $? == 22 )) || error "inode soft limit should be prohibited with PQ"
	$LFS setquota -u $TSTUSR -B 100M -I 0 -i 10M --pool $qpool $MOUNT
	(( $? == 22 )) || error "inode limits should be prohibited with PQ"
}
run_test 92 "Cannot set inode limit with Quota Pools"

test_93()
{
	(( OST1_VERSION >= $(version_code v2_16_53-39-g47ce8c5341) )) ||
		skip "Need OST >= 2.16.53.39 for projid update"

	local testfile="$DIR/$tdir/$tfile"
	local cnt=30
	local usage

	setup_quota_test || error "setup quota failed with $?"

	$LFS setstripe $testfile -i 0 -c 1 || error "setstripe $testfile failed"
	$DD of=$testfile count=$cnt || error "failed to write $testfile"

	cancel_lru_locks osc
	sync; sync_all_data || true
	sleep 5

	local ostname=$(ostname_from_index 0)
	usage=$(getquota -p $TSTPRJID $ostname curspace)
	(( usage == 0 )) || error "usage for $TSTPRJID should be 0"

	#define OBD_FAIL_OUT_DROP_PROJID_SET	0x170c
	do_facet ost1 $LCTL set_param fail_loc=0x8000170C
	change_project -p $TSTPRJID $testfile

	cancel_lru_locks osc
	sync; sync_all_data || true
	sleep 5

	usage=$(getquota -p $TSTPRJID $ostname curspace)
	(( usage == 0 )) || error "usage for $TSTPRJID should still be 0"

	$DD of=$testfile conv=notrunc oflag=append count=5 ||
		error "failed to append $testfile"

	cancel_lru_locks osc
	sync; sync_all_data || true
	sleep 5

	usage=$(getquota -p $TSTPRJID global curspace)
	(( usage > cnt * 1024 * 9 / 10 )) ||
		error "usage for $TSTPRJID is incorrect: $usage"
}
run_test 93 "update projid while client write to OST"

test_94()
{
	local off=100000
	local lim=70000
	local squash=100
	local idcount=5
	local nm="tenant"
	local ip=$(host_nids_address $HOSTNAME $NETTYPE)
	local nid=$(h2nettype $ip)
	local lineno=0
	local act

	(( $MDS1_VERSION >= $(version_code 2.16.55.1) )) ||
		skip "need MDS >= v2_16_55-1-g9cd60bd to respect nodemap offset"

	for ((i = off; i < off + idcount; i++)); do
		$LFS setquota -u $i -B$i $MOUNT ||
			error "Set quota for usr id $i failed"
		$LFS setquota -g $i -B$i $MOUNT ||
			error "Set quota for grp id $i failed"
		is_project_quota_supported && $LFS setquota -p $i -B$i \
			$MOUNT || error "Set quota for prj id $i failed"
	done
	stack_trap "cleanup_lqes $off $((off + idcount))"
	for ((i = 2 * off; i < 2 * off + idcount; i++)); do
		$LFS setquota -u $i -B$i $MOUNT ||
			error "Set quota for usr id $i failed"
		$LFS setquota -g $i -B$i $MOUNT ||
			error "Set quota for grp id $i failed"
		is_project_quota_supported && $LFS setquota -p $i -B$i \
			$MOUNT || error "Set quota for prj id $i failed"
	done
	stack_trap "cleanup_lqes $((2 * off)) $((2 * off + idcount))"

	$LFS setquota -u $((off + squash)) -B$off $MOUNT ||
		error "Set quota for usr id $i failed"
	stack_trap "$LFS setquota -u $((off + squash)) -B0 $MOUNT"
	$LFS setquota -g $((off + squash)) -B$off $MOUNT ||
		error "Set quota for usr id $i failed"
	stack_trap "$LFS setquota -g $((off + squash)) -B0 $MOUNT"
	$LFS setquota -p $((off + squash)) -B$off $MOUNT ||
		error "Set quota for usr id $i failed"
	stack_trap "$LFS setquota -p $((off + squash)) -B0 $MOUNT"

        act=$(do_facet mgs $LCTL get_param -n nodemap.active)
	do_facet mgs $LCTL nodemap_activate 1
	stack_trap "do_facet mgs $LCTL nodemap_activate $act; \
		    wait_nm_sync active"

	do_facet mgs $LCTL nodemap_add $nm ||
		error "unable to add $nm as nodemap"
	stack_trap "do_facet mgs $LCTL nodemap_del $nm"

	do_facet mgs $LCTL nodemap_add_range --name $nm --range $nid ||
		error "Add range $nid to $nm failed"

	do_facet mgs "$LCTL nodemap_modify --name $nm \
		--property squash_uid --value $squash"
	do_facet mgs "$LCTL nodemap_modify --name $nm \
		--property squash_gid --value $squash"
	do_facet mgs "$LCTL nodemap_modify --name $nm \
		--property squash_projid --value $squash"
	do_facet mgs $LCTL nodemap_add_offset --name $nm \
		--offset $off --limit $lim ||
			error "cannot set offset $off-$((lim + off - 1))"
	do_facet mgs $LCTL nodemap_modify --name $nm \
		--property admin --value 1
	do_facet mgs $LCTL nodemap_modify --name $nm \
		--property trusted --value 1
	wait_nm_sync $nm trusted_nodemap

	$LFS quota -u -a -n --show-root $MOUNT | head -n 10
	while IFS= read -r line; do
		(( lineno++ >= 2 )) || continue
		read -r qid qval <<< "$line"
		((qid <= lim)) ||
			error "Access to foreign quota uid range $qid"
		# squash id is not sequential plus it might have QIDs set in
		# prevous tests. So check limits only for the first idcount QIDs
		# that have been set in a current test.
		if ((lineno - 2 <= idcount)); then
			local exp=$((off + lineno -3))
			((qval == exp)) ||
				error "Quota uid $qid is $qval expect $exp"
		fi
	done < <($LFS quota -u -a --show-root --bhardlimit $MOUNT)

	$LFS quota -g -a -n --show-root $MOUNT | head -n 10
	lineno=0
	while IFS= read -r line; do
		(( lineno++ >= 2 )) || continue
		read -r qid qval <<< "$line"
		((qid <= lim)) ||
			error "Access to foreign quota gid range $qid"
		if ((lineno - 2 <= idcount)); then
			local exp=$((off + lineno -3))
			((qval == exp)) ||
				error "Quota gid $qid is $qval expect $exp"
		fi
	done < <($LFS quota -g -a --show-root --bhardlimit $MOUNT)

	is_project_quota_supported && {
		$LFS quota -p -a -n --show-root $MOUNT | head -n 10
		lineno=0
		while IFS= read -r line; do
			(( lineno++ >= 2 )) || continue
			read -r qid qval <<< "$line"
			((qid <= lim)) ||
				error "Access to foreign quota prjid range $qid"
			if ((lineno - 2 <= idcount)); then
				local exp=$((off + lineno -3))
				((qval == exp)) ||
					error "Quota prj $qid lim $qval != $exp"
			fi
		done < <($LFS quota -p -a --show-root --bhardlimit $MOUNT)
	}

	do_facet mgs $LCTL nodemap_modify --name $nm \
		--property trusted --value 0
	wait_nm_sync $nm trusted_nodemap

	# When trusted=0 it could return only ROOT and squash id records for
	# user and group. And only squash id for project.
	$LFS quota -u -a --show-root $MOUNT | head -n 10
	lineno=0
	while IFS= read -r line; do
		(( lineno++ >= 2 )) || continue
		read -r qid qval <<< "$line"
		numid=$(id -u "$qid" 2>/dev/null || echo "$qid")
		((numid == 0 || numid == squash)) ||
			error "Access to untrusted quota uid $qid"
		((qval == off)) ||
			error "Quota uid $qid is now $qval expect $((off))"
		((lineno <= 4)) ||
			error "Quota uid $qid val $qval not expected"
	done < <($LFS quota -u -a --show-root --bhardlimit $MOUNT)

	$LFS quota -g -a --show-root $MOUNT | head -n 10
	lineno=0
	while IFS= read -r line; do
		(( lineno++ >= 2 )) || continue
		read -r qid qval <<< "$line"
		numid=$(getent group $qid | cut -d: -f3)
		((numid == 0 || numid == squash)) ||
			error "Access to untrusted quota gid $qid"
		((qval == off)) ||
			error "Quota gid $qid is now $qval expect $((off))"
		((lineno <= 4)) ||
			error "Quota gid $qid val $qval not expected"
	done < <($LFS quota -g -a --show-root --bhardlimit $MOUNT)

	is_project_quota_supported && {
		$LFS quota -p -a -n --show-root $MOUNT | head -n 10
		lineno=0
		while IFS= read -r line; do
			(( lineno++ >= 2 )) || continue
			read -r qid qval <<< "$line"
			((qid == squash)) ||
				error "Quota prj $qid val $qval not expected"
			((qval == off)) ||
				error "Quota prj $qid lim is $qval expect $off"
			((lineno <= 3)) ||
				error "Quota prj $qid val $qval not expected"
		done < <($LFS quota -p -a -n --show-root --bhardlimit $MOUNT)
	}

	return 0
}
run_test 94 "lfs quota all respects nodemap offset"

test_95a() {
	local cmd="do_facet mgs $LCTL get_param -n "
	local squash=100
	local off=100000
	local lim=70000
	local nm="nm0"
	local ip=$(host_nids_address $HOSTNAME $NETTYPE)
	local nid=$(h2nettype $ip)

	(( $MDS1_VERSION >= $(version_code 2_16_52-39-gb162043239) )) ||
		skip "need MDS >= 2.16.52.39 to have idmap fix for root"

	$LFS setquota -u $off -B1025 $DIR ||
		error "Can't setquota for uid $off"
	stack_trap "$LFS setquota -u $off -B0 $DIR"
	$LFS setquota -g $off -B1026 $DIR ||
		error "Can't setquota for gid $off"
	stack_trap "$LFS setquota -g $off -B0 $DIR"
	$LFS setquota -p $((off + squash)) -B1027 $DIR ||
		error "Can't setquota for project $((off + squash))"
	stack_trap "$LFS setquota -p $((off + squash)) -B0 $DIR"

	local act=$($cmd nodemap.active)
	do_facet mgs $LCTL nodemap_activate 1
	wait_nm_sync active
	stack_trap "do_facet mgs $LCTL nodemap_activate $act; \
		    wait_nm_sync active"

	do_facet mgs $LCTL nodemap_add $nm ||
		error "unable to add $nm as nodemap"
	stack_trap "do_facet mgs $LCTL nodemap_del $nm"

	do_facet mgs $LCTL nodemap_add_range --name $nm --range $nid ||
		error "Add range $nid to $nm failed"

	do_facet mgs "$LCTL nodemap_modify --name $nm \
		--property squash_uid --value $squash"

	do_facet mgs "$LCTL nodemap_modify --name $nm \
		--property squash_gid --value $squash"

	do_facet mgs "$LCTL nodemap_modify --name $nm \
		--property squash_projid --value $squash"

	do_facet mgs $LCTL nodemap_add_offset --name $nm \
		--offset $off --limit $lim ||
			error "cannot set offset $off-$((lim + off - 1))"

	do_facet mgs $LCTL nodemap_modify --name $nm \
		--property trusted --value 0
	do_facet mgs $LCTL nodemap_modify --name $nm --property admin --value 1
	wait_nm_sync $nm trusted_nodemap
	wait_nm_sync $nm admin_nodemap

	$LFS quota -u 0 $DIR
	(( $($LFS quota -q -u 0 --bhardlimit $DIR) == 1025 )) ||
		error "Wrong user limit for squashed root"

	$LFS quota -g 0 $DIR
	(( $($LFS quota -q -g 0 --bhardlimit $DIR) == 1026 )) ||
		error "Wrong group limit for squashed root"

	$LFS quota -p 0 $DIR
	(( $($LFS quota -q -p 0 --bhardlimit $DIR) == 1027 )) ||
		error "Wrong proj limit for squashed root"
}
run_test 95a "Correct limits for squashed root"

test_95b()
{
	local cmd="do_facet mgs $LCTL get_param -n "
	local trusted
	local projid
	local act
	local size

	is_project_quota_supported || skip "project is not supported"
	setup_quota_test || error "setup quota failed with $?"

	trusted=$($cmd nodemap.default.trusted_nodemap)
	do_facet mgs "$LCTL nodemap_modify --name default \
		--property trusted --value 0"
	stack_trap "do_facet mgs $LCTL nodemap_modify --name default \
		--property trusted --value $trusted"

	projid=$($cmd nodemap.default.squash_projid)
	do_facet mgs "$LCTL nodemap_modify --name default \
		--property squash_projid --value $TSTPRJID"
	stack_trap "do_facet mgs $LCTL nodemap_modify --name default \
		--property squash_projid --value $projid"

	$LFS setquota -p $TSTPRJID -B10M $MOUNT ||
		error "Set default quotas with squashed uid"

	$LFS project -p 0 -sr $DIR
	stack_trap "$LFS project -C -r $DIR"
	$LFS project $DIR

	act=$($cmd nodemap.active)
	do_facet mgs $LCTL nodemap_activate 1
	wait_nm_sync active
	stack_trap "do_facet mgs $LCTL nodemap_activate $act; \
		    wait_nm_sync active"

	size=$(df -h --output=size $DIR | awk 'NR > 1 {print $1}')
	echo "size :$size"
	[[ $size == "10M" ]] || error "Wrong df size:$size, expect:10M"
}
run_test 95b "df respects squashed project id"

test_delete_big_file() {
	local equot_expected=$1
	local testdir=$DIR/$tdir
	local tfile1=$DIR/$tdir/dd.out.0
	local tfile2=$DIR/$tdir/dd.out.1
	local limit=3 # GB

	chown $TSTID:$TSTID $testdir || error "failed to chown $testdir"
	$LFS project -sp $TSTPRJID $testdir ||
		error "fail to set project on $testdir"

	$LFS setquota -p $TSTPRJID -B ${limit}G $DIR ||
		error "failed to set quota limits for $TSTPRJID"
	$LFS quota -p $TSTPRJID -h $DIR

	$LFS setstripe $tfile1 -i 0 -c 1 || error "setstripe $tfile1 failed"
	chown $TSTID:$TSTID $tfile1 || error "fail to chown $tfile1"
	wait_quota_synced ost1 OST0000 prj $TSTPRJID hardlimit \
		$((limit*1024*1024))

	$RUNAS fallocate -l2GiB $tfile1 || error "fail to write 2GiB"
	$RUNAS $DD of=$tfile1 seek=2048 count=1500 oflag=sync &&
		error "DD should fail on first write"

	$LFS quota -p $TSTPRJID -h $DIR

	rm -f $tfile1
	wait_delete_completed

	$LFS quota -p $TSTPRJID -h $DIR
	$LFS setstripe $tfile2 -i 1 -c 1 || error "setstripe $tfile2 failed"
	chown $TSTID:$TSTID $tfile2 || error "fail to chown $tfile2"
	wait_quota_synced ost2 OST0001 prj $TSTPRJID hardlimit \
		$((limit*1024*1024))

	$RUNAS fallocate -l2GiB $tfile2 || {
		(( equot_expected == 0 )) && error "fail to write 2GiB"
	}

	(( equot_expected == 0 )) && {
		$RUNAS $DD of=$tfile2 seek=2048 count=512 oflag=sync ||
			error "write should succeed after deleting big files"
	}

	$LFS quota -p $TSTPRJID -h $DIR

	rm -f $tfile2
	sleep 10
	$LFS quota -p $TSTPRJID -h $DIR
}

test_96() {
	local smallost

	(( $MDS1_VERSION >= $(version_code 2_16_57) )) ||
		skip "need OST >= 2.16.57 to run this test"

	[ "$ost1_FSTYPE" == zfs ] &&
		skip "the test in only needed to run on LDiskFS"

	(( OSTCOUNT >= 2 )) || skip "needs >= 2 OSTs"

	is_project_quota_supported || skip "project is not supported"

	smallost=($($LFS df -o $DIR | awk "/OST00/ { print \$4 }" | sort -n))

	if (( smallost < 3657728 )); then
		skip "OST is too small, skip the test"
	fi

	setup_quota_test || error "setup quota failed with $?"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	do_facet ost1 $LCTL set_param fail_loc=0
	do_facet ost2 $LCTL set_param fail_loc=0
	test_delete_big_file 0
}
run_test 96 "quota grant should be released when big files are deleted"

test_97a()
{
	local lqa="lqa1"
	local longstr="0123456789123456789"
	local badname_asterisk="lqa2*"
	local badname_dot="lqa3.abc"

	(( $MDS1_VERSION >= $(version_code 2.17.50) )) ||
		skip "need MDS >= 2.17.50 to support lctl lqa commands"

	$LQA_NEW && error "lqa new succeeded with no lqa"
#define LQA_NAME_MAX 15 /* Maximum lqa name length */
	$LQA_NEW --name $longstr && error "lqa max name length is 16"
	if (( $MDS1_VERSION >= $(version_code v2_17_52-81-g323f949a15) )); then
		stack_trap "$LQA_DESTROY --name '$badname_asterisk' || true"
		stack_trap "$LQA_DESTROY --name '$badname_dot' || true"
		$LQA_NEW --name "$badname_asterisk" &&
			error "Name $badname_asterisk contains an asterisk"
		$LQA_NEW --name "$badname_dot" &&
			error "Name $badname_dot contains a dot"
	fi
	$LQA_NEW --name $lqa || error "cannot create $lqa"
	stack_trap "$LQA_DESTROY --name $lqa || true"

	$LQA_ADD && error "lqa add succeeded with no --name"
	$LQA_ADD --name $lqa && error "lqa add succeeded wit no range"
	$LQA_ADD --name $lqa --range -10 && error "lqa add wrong format 1"
	$LQA_ADD --name $lqa --range 10-9 && error "lqa add wrong format 2"
	$LQA_ADD --name $lqa --range 10--9 && error "lqa add wrong format 3"
	$LQA_ADD --name $lqa --range 10 || error "lqa failed to add [10]"
	$LQA_ADD --name $lqa --range 11-20 || error "lqa failed to add [10-20]"

	$LQA_LIST || error "lqa list failed with no --name"
	$LQA_LIST --name $lqa || error "lqa list failed to show $lqa ranges"

	$LQA_REMOVE && error "lqa remove succeeded with no --name"
	$LQA_REMOVE --name $lqa && error "lqa remove succeeded with no --range"
	$LQA_REMOVE --name $lqa --range -10 && error "lqa remove wrong format 1"
	$LQA_REMOVE --name $lqa --range 10-9 &&
		error "lqa remove wrong format 2"
	$LQA_REMOVE --name $lqa --range 10--9 &&
		error "lqa remove wrong format 3"
	$LQA_REMOVE --name $lqa --range 10 || error "lqa failed to remove 10"
	$LQA_REMOVE --name $lqa --range 11-20 ||
		error "lqa failed to remove 10-20"

	$LQA_DESTROY && error "lqa destroy succeeded with no --name"
	$LQA_DESTROY --name $lqa || error "cannot destroy $lqa"
}
run_test 97a "LQA control commands"

test_97b()
{
	local lqa="lqa1"
	local lqa2="lqa2"
	local max_id=4294967295
	local max_iter=50
	local base=1000

	(( $MDS1_VERSION >= $(version_code 2.17.50) )) ||
		skip "need MDS >= 2.17.50 to support lctl lqa commands"

	$LQA_NEW --name $lqa || error "cannot create $lqa"
	stack_trap "$LQA_DESTROY --name $lqa"
	$LQA_NEW --name $lqa && error "$lqa should already exist"
	$LQA_NEW --name $lqa2 || error "cannot create $lqa2"
	stack_trap "$LQA_DESTROY --name $lqa2"
	$LQA_LIST | grep -q $lqa || error "lqa $lqa doesnt' exist"
	$LQA_LIST | grep -q $lqa2 || error "lqa $lqa2 doesnt' exist"

	# PQ could have the same name as LQA
	pool_add $lqa || error "faled to create pool $lqa"
	destroy_pool $lqa || error "failed to destroy pool $lqa"

	$LQA_ADD --name $lqa --range 10-19 ||
		error "cannot add range 10-19 to $lqa"
	$LQA_LIST --name $lqa | grep -q "10-19" ||
		error "range 10-19 doesn't exist in $lqa"
	$LQA_ADD --name $lqa2 --range 10-19 ||
		error "cannot add range 10-19 to $lqa2"
	$LQA_LIST --name $lqa2 | grep -q "10-19" ||
		error "range 10-20 doesn't exist in $lqa2"
	$LQA_ADD --name $lqa --range 15-31 && error "ranges intersect in $lqa"
	$LQA_ADD --name $lqa --range 20-29 ||
		error "cannot add range 20-29 to $lqa"
	$LQA_ADD --name $lqa --range 30 ||
		error "cannot add range 30-30 to $lqa"
	$LQA_REMOVE --name $lqa --range 10-19 ||
		error "cannot remove range 10-19 from $lqa"
	$LQA_REMOVE --name $lqa --range 10-19 &&
		error "range 10-19 has been alread removed from $lqa"
	$LQA_LIST --name $lqa || grep -q "20-29" ||
		"range 20-29 doesn't exist in $lqa"
	$LQA_REMOVE --name $lqa --range 20-29 ||
		error "cannot remove range 20-29 from $lqa"
	$LQA_LIST --name $lqa || grep -q "30-30" ||
		"range 30-30 doesn't exist in $lqa"

	$LQA_DESTROY --name $lqa || error "cannot destroy $lqa"
	$LQA_DESTROY --name $lqa2 || error "cannot destroy $lqa2"
	$LQA_NEW --name $lqa || error "cannot recreate $lqa"
	$LQA_NEW --name $lqa2 || error "cannot recreate $lqa2"
	$LQA_LIST --name $lqa | (($(wc -l) == 1)) ||
		echo "$lqa is not empty after recreating"

	[[ "$SLOW" = "yes" ]] && max_iter=500
	local start=$SECONDS
	do_facet mds1 "for ((i = 1; i <= $max_iter; i++)); do $LCTL lqa add \
		       --fsname $FSNAME --name $lqa \
		       --range \\\$(($max_id - i * $base)); done" ||
		       error "cannot add $max_iter ranges in a cycle"
	local end=$SECONDS
	log "adding $max_iter LQA ranges took $((end - start))s"

	local num=$($LQA_LIST --name $lqa | grep -oE '[0-9]+-[0-9]+' | wc -l)
	echo "num $num"
	((num == max_iter)) || error "$lqa ranges num $num != $max_iter"
	$LQA_ADD --name $lqa --range $((max_id + 10)) &&
		error "range id > UINT_MAX"
	start=$SECONDS
	do_facet mds1 "for i in {1..$max_iter}; do $LCTL lqa remove \
		       --fsname $FSNAME --name $lqa \
		       --range \\\$(($max_id - i * $base)); done" ||
		       error "cannot remove $max_iter ranges in a cycle"
	end=$SECONDS
	log "Removing $max_iter LQA ranges took $((end - start))s"
}
run_test 97b "Check LQA internals"

test_97c ()
{
	local lqa="lqa1"
	local bhard=8000 # KB
	local bsoft=7000 # KB
	local ihard=4000
	local isoft=3000
	local bgrace=33s
	local igrace=55s
	local grace_str="Block grace time: $bgrace; Inode grace time: $igrace"
	local lqa_grace=false
	local limit

	(( $MDS1_VERSION >= $(version_code 2.17.50) )) ||
		skip "need MDS >= 2.17.50 to support lfs lqa commands"

	$LQA_NEW --name $lqa || error "cannot create $lqa"
	stack_trap "$LQA_DESTROY --name $lqa"

	$LQA_ADD --name $lqa --range 10-19 ||
		error "cannot add range 10-19 to $lqa"
	$LFS setquota -u $TSTID --lqa $lqa -B ${bhard} -b ${bsoft} -I ${ihard} \
		-i ${isoft} $DIR && error "QID can't be set for lqa:$lqa"
	$LFS setquota -U --lqa $lqa -B ${bhard} -b ${bsoft} -I ${ihard} \
		-i ${isoft} $DIR || error "set user quota failed for lqa:$lqa"
	if (( MDS1_VERSION >= $(version_code 2.17.61.2) )); then
		lqa_grace=true
		$LFS setquota -u -t -b $bgrace -i $igrace --lqa $lqa $DIR ||
			error "set user grace periods failed for lqa:$lqa"
	fi
	$LFS quota -U --lqa $lqa $DIR

	echo "Verifying the title"
	$LFS quota -U --lqa $lqa | grep -q "^Disk usr quotas for LQA:$lqa$" ||
		error "lfs quota title for lqa is wrong"

	if $lqa_grace; then
		echo "Verifying LQA user grace periods"
		$LFS quota -u -t --lqa $lqa | grep -q "$grace_str" ||
			error "(0) grace periods are wrong for lqa:$lqa"
		$LFS quota -U --lqa $lqa -t | grep -q "$grace_str" ||
			error "(1) grace periods are wrong for lqa:$lqa"
	fi

	echo "Verifying initial LQA quota limits"
	limit=$($LFS quota -U --lqa $lqa -Bq)
	((limit == bhard)) || error "bhard limit $limit != $bhard for lqa:$lqa"
	limit=$($LFS quota -U --lqa $lqa -bq)
	((limit == bsoft)) || error "bsoft limit $limit != $bhard for lqa:$lqa"
	limit=$($LFS quota -U --lqa $lqa --ihardlimit -q)
	((limit == ihard)) || error "ihard limit $limit != $bhard for lqa:$lqa"
	limit=$($LFS quota -U --lqa $lqa --isoftlimit -q)
	((limit == isoft)) || error "isoft limit $limit != $bhard for lqa:$lqa"

	# Restart MDS to test LQA quota limits consistency
	echo "Restarting MDS to test LQA quota limits consistency"
	stop mds1 || error "Failed to stop MDS"

	start mds1 $(mdsdevname 1) $MDS_MOUNT_OPTS ||
		error "Failed to start MDS"
	wait_recovery_complete mds1 || error "MDS recovery failed"

	echo "Verifying LQA quota limits consistency after MDS restart"
	$LFS quota -U --lqa $lqa $DIR

	# Check that LFS quota settings haven't been changed after MDS restart
	if $lqa_grace; then
		$LFS quota -U -t --lqa $lqa | grep -q "$grace_str" ||
			error "wrong grace periods after restart for lqa:$lqa"
	fi
	limit=$($LFS quota -U --lqa $lqa -Bq)
	((limit == bhard)) ||
		error "bhard limit $limit != $bhard after restart for lqa:$lqa"
	limit=$($LFS quota -U --lqa $lqa -bq)
	((limit == bsoft)) ||
		error "bsoft limit $limit != $bsoft after restart for lqa:$lqa"
	limit=$($LFS quota -U --lqa $lqa --ihardlimit -q)
	((limit == ihard)) ||
		error "ihard limit $limit != $ihard after restart for lqa:$lqa"
	limit=$($LFS quota -U --lqa $lqa --isoftlimit -q)
	((limit == isoft)) ||
		error "isoft limit $limit != $isoft after restart for lqa:$lqa"

	echo "SUCCESS: LQA quota limits are consistent after MDS restart"
}
run_test 97c "LQA lfs quota commands and MDS restart consistency"

test_97d() {
	local lqa="lqa1"
	local lqa2="lqa2"

	(( $MDS1_VERSION >= $(version_code 2.17.50) )) ||
		skip "need MDS >= 2.17.50 to support lctl lqa commands"

	setup_quota_test || error "setup quota failed with $?"

	# Create LQA tenants using standard commands
	echo "Creating LQA tenants"
	$LQA_NEW --name $lqa || error "Failed to create LQA tenant $lqa"
	stack_trap "$LQA_DESTROY --name $lqa" EXIT
	$LQA_NEW --name $lqa2 || error "Failed to create LQA tenant $lqa2"
	stack_trap "$LQA_DESTROY --name $lqa2" EXIT

	# Add ranges using standard commands
	echo "Adding ranges to LQA tenants"
	$LQA_ADD --name $lqa --range 1000-2000 ||
		error "Failed to add range 1000-2000 to $lqa"
	$LQA_ADD --name $lqa2 --range 2200-2800 ||
		error "Failed to add range 2200-2800 to $lqa2"

	# Verify LQA tenants exist and have ranges
	echo "Verifying LQA ranges were added correctly"
	$LQA_LIST --name $lqa | grep -q "1000-2000" ||
		error "Range 1000-2000 not found in $lqa"
	$LQA_LIST --name $lqa2 | grep -q "2200-2800" ||
		error "Range 2200-2800 not found in $lqa2"

	# Display current ranges for verification
	echo "Current ranges in $lqa:"
	$LQA_LIST --name $lqa
	echo "Current ranges in $lqa2:"
	$LQA_LIST --name $lqa2

	# Restart MDS to test LQA range persistence
	echo "Restarting MDS to test LQA range persistence"
	stop mds1 || error "Failed to stop MDS"

	start mds1 $(mdsdevname 1) $MDS_MOUNT_OPTS ||
		error "Failed to start MDS"
	wait_recovery_complete mds1 || error "MDS recovery failed"
	# Check if LQA ranges survived MDS restart (automatic recreation)
	echo "Checking if LQA ranges survived MDS restart"

	# Tenants should be automatically recreated from disk with their ranges
	echo "Verifying automatic tenant recreation and range loading"
	echo "Current ranges in $lqa after restart:"
	$LQA_LIST --name $lqa
	echo "Current ranges in $lqa2 after restart:"
	$LQA_LIST --name $lqa2

	# Check if ranges were automatically restored from disk
	local restored_ranges1=$($LQA_LIST --name $lqa 2>/dev/null |
				  grep -v "LQA:" | wc -l)
	local restored_ranges2=$($LQA_LIST --name $lqa2 2>/dev/null |
				  grep -v "LQA:" | wc -l)

	# Test passes if ranges were automatically restored from disk
	[[ $restored_ranges1 -gt 0 && $restored_ranges2 -gt 0 ]] ||
		error "LQA ranges were not automatically restored"

	echo "SUCCESS: LQA disk persistence working"
}
run_test 97d "LQA disk persistence using standard commands"

test_97e() {
	local lqa1="lqa1"
	local lqa2="lqa2"
	local glbl_bhard=1024 # MB
	local glbl_soft=900 # MB
	local glbl_ihard=100000
	local glbl_isoft=90000
	local bhard=$((20 * 1024)) # KB
	local bhard2=$((bhard * 2)) # KB
	local bsoft=$((19 * 1024)) # KB
	local bsoft2=$((bsoft - 1024)) # KB
	local ihard=1555
	local ihard2=$((ihard * 2))
	local isoft=1333
	local isoft2=$((isoft + 20))
	local range_min=$((TSTPRJID/2))
	local range_max=$((TSTPRJID+100))
	local dir="$DIR/$tdir"
	local itotal
	local size

	is_project_quota_supported ||
		skip "skip project quota unsupported"

	(( $MDS1_VERSION >= $(version_code 2.17.61) )) ||
		skip "need MDS >= 2.17.61 to support LQA limits in statfs"

	setup_quota_test || error "setup quota failed with $?"

	df -h $dir
	df -i $dir

	echo "range_min $range_min, range_max $range_max"
	$LQA_NEW --name $lqa1 || error "cannot create $lqa1"
	stack_trap "$LQA_DESTROY --name $lqa1"
	$LQA_ADD --name $lqa1 --range $range_min-$range_max ||
		error "cannot add range $range_min-$range_max to $lqa1"

	$LQA_NEW --name $lqa2 || error "cannot create $lqa2"
	stack_trap "$LQA_DESTROY --name $lqa2"
	$LQA_ADD --name $lqa2 --range $range_min-$range_max ||
		error "cannot add range $range_min-$range_max to $lqa2"

	$LFS setquota -p $TSTPRJID -B ${glbl_bhard}M -b ${glbl_soft}M \
		-I $glbl_ihard -i $glbl_isoft $DIR ||
			error "set limits to project:$TSTPRJID failed"

	$LFS setquota -P --lqa $lqa1 -B ${bhard}K -b ${bsoft}K -I $ihard \
		-i $isoft $DIR || error "1: set prj quota failed for lqa:$lqa1"
	$LFS setquota -P --lqa $lqa2 -B ${bhard2}K -b ${bsoft2}K -I $ihard2 \
		-i $isoft2 $DIR || error "2: set prj quota failed for lqa:$lqa2"

	change_project -p $TSTPRJID -s $dir
	df -h $dir
	df -i $dir

	read size itotal <<< $(df $dir --output=size,itotal | \
		awk 'NR>1 {print $1, $2}')
	# lqa1 has minimum isoft limit, lqa2 has minimum bsoft limit
	echo "size $size itotal $itotal"
	((size == bsoft2)) || error "1: size:$size != bsoft:$bsoft"
	((itotal == isoft)) || error "1: itotal:$itotal != isoft:$isoft"
	# Set TSTPRJID soft limit lower than lqa1
	local min_isoft=$((isoft - 20))
	$LFS setquota -p $TSTPRJID -i $min_isoft $DIR ||
		error "set hard block limit to group $TSTID failed"
	local max_age=$($LCTL get_param -n llite.*.statfs_max_age)
	sleep $((max_age + 2))
	read size itotal <<< $(df $dir --output=size,itotal | \
		awk 'NR>1 {print $1, $2}')
	# Now min isoft belongs to TSTPRJID while min bsoft is still to lqa2
	echo "size $size itotal $itotal"
	((size == bsoft2)) || error "2: size:$size != bsoft:$bsoft"
	((itotal == min_isoft)) || error "2: itotal:$itotal != isoft:$min_isoft"
}
run_test 97e "df respects LQA project limits"

test_97f() {
	local bhard=$((20 * 1024)) # KB
	local bsoft=$((19 * 1024)) # KB
	local ihard=1555
	local isoft=1333
	local dir="$DIR/$tdir"
	local itotal
	local size

	is_project_quota_supported ||
		skip "skip project quota unsupported"

	(( MDS1_VERSION < $(version_code 2.17.57) )) ||
		skip "need MDS < 2.17.57 to check statfs interop"

	setup_quota_test || error "setup quota failed with $?"

	$LFS setquota -p $TSTPRJID -B ${bhard}K -b ${bsoft}K \
		-I $ihard -i $isoft $DIR ||
			error "set limits to project:$TSTPRJID failed"

	change_project -p $TSTPRJID -s $dir
	df -h $dir
	df -i $dir

	read size itotal <<< $(df $dir --output=size,itotal | \
		awk 'NR>1 {print $1, $2}')
	echo "size $size itotal $itotal"
	((size == bsoft)) || error "1: size:$size != bsoft:$bsoft"
	((itotal == isoft)) || error "1: itotal:$itotal != isoft:$isoft"
}
run_test 97f "statfs quotas from the client works with old MDS"

test_97g() {
	local rstart=$((TSTPRJID-10))
	local rend=$((TSTPRJID+10))
	local testdir=$DIR/$tdir
	local ilimit=10000
	local lqa_ilimit=1100
	local lqa="lqa1"

	(( $MDS1_VERSION >= $(version_code 2.17.58) )) ||
		skip "need MDS >= 2.17.58 to notify slaves with LQA limits"

	setup_quota_test || error "setup quota failed with $?"
	set_mdt_qtype $QTYPE || error "enable mdt quota failed"

	$LQA_NEW --name $lqa || error "cannot create $lqa"
	stack_trap "$LQA_DESTROY --name $lqa"
	$LQA_ADD --name $lqa --range $rstart-$rend ||
		error "lqa:$lqa failed to add range $rstart:$rend"

	$LFS setquota -p $TSTPRJID -I $ilimit $DIR ||
		error "failed to set prj:$TSTPRJID quota limits"

	change_project -sp $((TSTPRJID)) $testdir

	$LFS setquota -P --lqa $lqa -I$lqa_ilimit $DIR ||
		error "lqa:$lqa: failed to set inode quota limits"

	$RUNAS createmany -m ${testdir}/tfile1- $((lqa_ilimit+1000)) &&
		error "succeeded to create $((lqa_ilimit+1000)) files"
	return 0
}
run_test 97g "new LQA limits should affect all lqes in the system"

test_97h()
{
	local lqa="lqa1"

	(( $MDS1_VERSION >= $(version_code 2.17.56) )) ||
		skip "need MDS >= 2.17.56 to reject invalid lqa ranges"

	$LQA_NEW --name $lqa || error "cannot create $lqa"
	stack_trap "$LQA_DESTROY --name $lqa || true"

	$LQA_ADD --name $lqa --range 10a &&
		error "lqa add succeeded with invalid range 10a"
	$LQA_ADD --name $lqa --range 10-11b &&
		error "lqa add succeeded with invalid range 10-11b"
	$LQA_ADD --name $lqa --range 10- &&
		error "lqa add succeeded with invalid range 10-"

	$LQA_REMOVE --name $lqa --range 10a &&
		error "lqa remove succeeded with invalid range 10a"
	$LQA_REMOVE --name $lqa --range 10-11b &&
		error "lqa remove succeeded with invalid range 10-11b"
	$LQA_REMOVE --name $lqa --range 10- &&
		error "lqa remove succeeded with invalid range 10-"

	$LQA_DESTROY --name $lqa || error "cannot destroy $lqa"
}
run_test 97h "LQA add/remove should reject invalid ranges"

test_97i()
{
	local mds_dev=$(mdsdevname 1)
	local lqa="lqa1"
	local res

	(( $MDS1_VERSION >= $(version_code 2.17.59) )) ||
		skip "need MDS >= 2.17.59 to save lqa-md ranges"
	[[ "$mds1_FSTYPE" == ldiskfs ]] || skip_env "ldiskfs only test"

	$LQA_NEW --name $lqa || error "cannot create $lqa"
	stack_trap "$LQA_DESTROY --name $lqa"
	$LQA_ADD --name $lqa --range $TSTID ||
		error "lqa:$lqa failed to add range $TSTID"

	for res in dt md; do
		do_facet mds1 "sync; $DEBUGFS -c -R \
			'ls -l quota_master/lqa-$res-$lqa' $mds_dev" |
			grep -w ranges || error "no ranges in lqa-$res-$lqa"
	done
}
run_test 97i "LQA ranges are saved for both lqa-dt and lqa-md pools"

test_98() {
	(( $MDSCOUNT >= 2 )) || skip "needs >= 2 MDTs"

	local testdir="$DIR/$tdir"

	# Use the current round-robin index and map it into the
	# range of configured MDT indices [0..MDSCOUNT-1].
	local rr_idx=$($LCTL get_param -n lmv.*.qos_rr_index | head -1)
	local idx=$((rr_idx % MDSCOUNT))
	local expected_mdt=$(((rr_idx+1) % MDSCOUNT))

	wait_clients_import_state $HOSTNAME mds$((idx+1)) FULL
	wait_clients_import_state $HOSTNAME mds$((expected_mdt+1)) FULL

	local old_rr=$($LCTL get_param -n lmv.*.qos_threshold_rr | head -1)
	stack_trap "$LCTL set_param lmv.*.qos_threshold_rr=$old_rr"

	#define OBD_FAIL_QUOTA_EDQUOT            0xA02
	# fail_val selects which MDTs to fail:
	#   0            - fail all MDTs
	#   1..0xffff    - fail single MDT at index (fail_val - 1)
	#   0x10000+     - bitmask mode: bits 0-15 are MDT indices to fail
	# We use mode 2 (single MDT) with fail_val = idx+1 to target specific MDT
	stack_trap "do_facet mds$((idx+1)) $LCTL set_param fail_loc=0 fail_val=0"
	do_facet mds$((idx+1)) $LCTL set_param \
		fail_val=$((idx+1)) fail_loc=0xA02 ||
		error "Failed to set fail_loc on mds$((idx+1))"

	$LCTL set_param lmv.*.qos_threshold_rr=100 ||
		error "Failed to set qos_threshold_rr"

	local set_qos_rr=$($LCTL get_param -n lmv.*.qos_threshold_rr | head -1)
	[[ "$set_qos_rr" == "100%" ]] ||
		error "qos_threshold_rr expected 100%, got $set_qos_rr"

	local old_qos_maxage=$($LCTL get_param -n lmv.*.qos_maxage)
	$LCTL set_param lmv.*.qos_maxage=10 ||
		error "Failed to set qos_maxage"
	stack_trap "$LCTL set_param -n lmv.*.qos_maxage=$old_qos_maxage"

	local set_qos_maxage=$($LCTL get_param -n lmv.*.qos_maxage | head -1)
	(( set_qos_maxage == 10 )) ||
		error "qos_maxage not set correctly: expected 10, got $set_qos_maxage"
	# import can be used only after (qos_maxage >> 1)s after setup
	sleep 5

	echo "First MDT: $idx, expected retry MDT: $expected_mdt"

	mkdir "$testdir" || error "mkdir failed - retry mechanism not working"

	[[ -d "$testdir" ]] || error "Directory not created after retry"

	local stripe_index=$($LFS getdirstripe -i $testdir)

	(( stripe_index != idx )) ||
		error "Created on MDT$stripe_index, should not be MDT$idx"

	echo "Directory successfully created on MDT$stripe_index after retry"
}
run_test 98 "Verify MDT retry on -EDQUOT during mkdir"

test_99() {
	(( MDS1_VERSION >= $(version_code 2.17.59) )) ||
		skip "need MDS >= 2.17.59 to not LBUG on quota indx insert fail"
	#define OBD_FAIL_DT_INSERT 0x2015
	do_facet mds1 $LCTL set_param fail_loc=0x2015 fail_err=-28
	stack_trap "do_facet mds1 $LCTL set_param fail_loc=0 fail_err=0"
	$LFS setquota -u $TSTUSR -B111M -I3367 $DIR &&
		error "setquota should fail with -ENOSPC"
	do_facet mds1 $LCTL set_param fail_loc=0 fail_err=0
	resetquota_one -u $TSTUSR
}
run_test 99 "Do not panic on -ENOSPC"

test_100() {
	local limit=20 # MB
	local testfile=$DIR/$tdir/$tfile

	setup_quota_test || error "setup quota failed with $?"
	set_ost_qtype $QTYPE || error "enable ost quota failed"

	$LFS setstripe -c 1 -i 0 $testfile || error "setstripe $testfile failed"
	chown $TSTUSR.$TSTUSR $testfile || error "chown $testfile failed"
	$LFS setquota -u $TSTUSR -b 0 -B ${limit}M $DIR ||
		error "set quota failed"

	# a recoverable DQACQ error makes the slave defer its next adjust
	#define OBD_FAIL_QUOTA_RECOVERABLE_ERR 0xa04
	do_facet mds1 $LCTL set_param fail_val=115 fail_loc=0x80000a04
	$RUNAS $DD of=$testfile count=$((limit / 2)) oflag=sync ||
		quota_error u $TSTUSR "write failed"
	do_facet mds1 $LCTL set_param fail_val=0 fail_loc=0
	$LFS quota -v -u $TSTUSR $DIR

	rm -f $testfile
	sync_all_data || true
	wait_delete_completed
	wait_quota_released u $TSTUSR $((limit * 1024 / 2 - 1024)) ost1
}
run_test 100 "release quota after a deferred adjust"

# test inode quota with MDT directory migration
test_300() {
	(( $MDS1_VERSION >= $(version_code 2.17.53) )) ||
		skip "Need MDS version at least 2.17.53"
	(( $MDSCOUNT >= 2 )) || skip_env "needs >= 2 MDTs"
	[[ $PARALLEL != "yes" ]] || skip "skip parallel run"

	local least_qunit
	least_qunit=$(do_facet mds1 $LCTL get_param -n \
		qmt.$FSNAME-QMT0000.md-0x0.info |
		awk '/least.qunit/ { print $NF }')

	# 500 inodes quota, fill 80% = 400 files
	local quota_limit=$least_qunit
	local fill_target=$((least_qunit * 80 / 100))

	setup_quota_test || error "setup quota failed with $?"

	# Enable MDT user quota
	set_mdt_qtype u || error "enable mdt user quota failed"

	# Set inode quota for test user
	$LFS setquota -u $TSTUSR -b 0 -B 0 -i 0 -I $quota_limit $DIR ||
		error "set user inode quota failed"

	# Verify quota is set
	local set_limit
	set_limit=$($LFS quota -u $TSTUSR --ihardlimit -q $DIR)
	(( $set_limit == $quota_limit )) ||
		error "quota limit mismatch: expected $quota_limit, got $set_limit"

	# Verify clean state
	local used
	sync_all_data
	used=$($LFS quota -u $TSTUSR --inodes -q $DIR)
	(( $used == 0 )) ||
		error "Used inodes($used) for user $TSTUSR isn't 0 before test"

	# Create files as test user, 80% of quota (400 files)
	log "Creating $fill_target files as $TSTUSR ..."
	$RUNAS createmany -m $DIR/$tdir/$tfile-92_ $fill_target ||
		error "create failure at ~80% of inode quota"

	# Verify we reached ~80% of quota
	sync_all_data
	used=$($LFS quota -u $TSTUSR --inodes -q $DIR)
	echo "Current inode usage: $used / $quota_limit"
	(( $used >= $(( fill_target * 90 / 100 )) )) ||
		error "Expected at least $((fill_target * 90 / 100)) inodes, got $used"
	(( $used <= $quota_limit )) ||
		error "Exceeded quota: $used > $quota_limit"

	# Migrate directory from MDT0 to MDT1 as root
	log "Migrating directory from MDT0 to MDT1 ..."
	$LFS migrate -m 1 $DIR/$tdir || error "migrate fails"

	# Verify migration completed successfully
	local tgt_mdt
	tgt_mdt=$($LFS getdirstripe -m $DIR/$tdir)
	echo "Target directory is on MDT: $tgt_mdt"
	(( $tgt_mdt == 1 )) ||
		error "Migration failed: directory still on MDT $tgt_mdt, expected MDT1"

	# Verify files still exist and are accessible
	local file_count
	file_count=$($LFS find -type f $DIR/$tdir 2>/dev/null | wc -l)
	echo "Files after migration: $file_count"
	(( $file_count >= $fill_target )) ||
		error "File count mismatch after migration: $file_count < $fill_target"

	# Verify quota is updated on new MDT
	sync_all_data
	used=$($LFS quota -u $TSTUSR --inodes -q $DIR)
	echo "Inode usage after migration: $used / $quota_limit"
	(( $used == $fill_target )) ||
		error "Quota usage mismatch after migration: $used != $fill_target"

	log "Migration completed successfully"
}
run_test 300 "inode quota with MDT directory migration at 80% limit"

quota_fini()
{
	do_nodes $(nodes_list) "$LCTL set_param -n debug=-quota-trace"
	if $PQ_CLEANUP; then
		disable_project_quota
	fi
}
reset_quota_settings
quota_fini

cd $ORIG_PWD
complete_test $SECONDS
check_and_cleanup_lustre
export QUOTA_AUTO=$QUOTA_AUTO_OLD
exit_status

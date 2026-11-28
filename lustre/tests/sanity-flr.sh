#!/usr/bin/bash
#
# Run select tests by setting ONLY, or as arguments to the script.
# Skip specific tests by setting EXCEPT.
set -e
set +o posix


ONLY=${ONLY:-"$*"}

LUSTRE=${LUSTRE:-$(dirname $0)/..}
. $LUSTRE/tests/test-framework.sh
init_test_env "$@"
init_logging

ALWAYS_EXCEPT="$SANITY_FLR_EXCEPT "
# Bug number for skipped test:    LU-14818 LU-11381 LU-14765
ALWAYS_EXCEPT+="                  6        201      44c "
# UPDATE THE COMMENT ABOVE WITH BUG NUMBERS WHEN CHANGING ALWAYS_EXCEPT!

# skip all tests for PPC until we can get sanity-pfl to pass
if [[ $(uname -m) = ppc64 ]]; then
	skip "Skip FLR testing for PPC clients"
fi

if [[ "$ost1_FSTYPE" == "zfs" ]]; then
	# bug #:	LU-1941
	ALWAYS_EXCEPT+=" 49a "
fi

build_test_filter

[[ "$MDS1_VERSION" -ge $(version_code 2.10.56) ]] ||
	skip "Need MDS version at least 2.10.56"

check_and_setup_lustre
DIR=${DIR:-$MOUNT}
assert_DIR
rm -rf $DIR/[Rdfs][0-9]*

[ $UID -eq 0 -a $RUNAS_ID -eq 0 ] &&
	error "\$RUNAS_ID set to 0, but \$UID is also 0!"

check_runas_id $RUNAS_ID $RUNAS_GID $RUNAS


# global array to store mirror IDs
declare -a mirror_array
get_mirror_ids() {
	local tf=$1
	local id
	local array

	array=()
	for id in $($LFS getstripe $tf | awk '/lcme_id/{print $2}'); do
		array[${#array[@]}]=$((id >> 16))
	done

	mirror_array=($(printf "%s\n" "${array[@]}" | sort -u))

	echo ${#mirror_array[@]}
}

drop_client_cache() {
	echo 3 > /proc/sys/vm/drop_caches
}

stop_osts() {
	local idx

	for idx in "$@"; do
		stop ost$idx
	done

	for idx in "$@"; do
		wait_osc_import_state client ost$idx "\(DISCONN\|IDLE\)"
	done
}

start_osts() {
	local idx

	for idx in "$@"; do
		start ost$idx $(ostdevname $idx) $OST_MOUNT_OPTS ||
			error "start ost$idx failed"
	done

	for idx in "$@"; do
		wait_recovery_complete ost$idx
	done
}

#
# Verify mirror count with an expected value for a given file.
#
verify_mirror_count() {
	local tf=$1
	local expected=$2
	local mirror_count=$($LFS getstripe -N $tf)

	[[ $mirror_count = $expected ]] || {
		$LFS getstripe -v $tf
		error "verify mirror count failed on $tf:" \
		      "$mirror_count != $expected"
	}
}

#
# Verify component count with an expected value for a given file.
#	$1 coposited layout file
#	$2 expected component number
#
verify_comp_count() {
	local tf=$1
	local expected=$2
	local comp_count=$($LFS getstripe --component-count $tf)

	[[ $comp_count = $expected ]] || {
		$LFS getstripe -v $tf
		error "verify component count failed on $tf:" \
		      "$comp_count != $expected"
	}
}

#
# Verify component attribute with an expected value for a given file
# and component ID.
#
verify_comp_attr() {
	local attr=$1
	local tf=$2
	local comp_id=$3
	local expected=$4
	local cmd="$LFS getstripe -I$comp_id"
	local getstripe_cmd="$cmd -v"
	local value

	case $attr in
		stripe-size) cmd+=" -S $tf" ;;
		stripe-count) cmd+=" -c $tf" ;;
		stripe-index) cmd+=" -i $tf" ;;
		pool) cmd+=" -p $tf" ;;
		comp-start) cmd+=" --component-start $tf" ;;
		comp-end) cmd+=" --component-end $tf" ;;
		lcme_flags) cmd+=" $tf | awk '/lcme_flags:/ { print \$2 }'" ;;
		*) error "invalid attribute $attr";;
	esac

	value=$(eval $cmd)

	[ $attr = lcme_flags ] && {
		local fl
		local expected_list=$(comma_list $expected)
		for fl in ${expected_list//,/ }; do
			local neg=0

			[[ ${fl:0:1} = "^" ]] && neg=1
			[[ $neg = 1 ]] && fl=${fl:1}

			$(echo $value | grep -q $fl)
			local match=$?
			# 0: matched; 1: not matched

			if  [[ $neg = 0 && $match != 0 ||
			       $neg = 1 && $match = 0 ]]; then
				$getstripe_cmd $tf
				[[ $neg = 0 ]] && # expect the flag
				    error "expected flag '$fl' not in $comp_id"
				[[ $neg = 1 ]] && # not expect the flag
				    error "not expected flag '$fl' in $comp_id"
			fi
		done
		return
	}

	[[ $value = $expected ]] ||
	# file sometimes one stripe short if MDS-OST didn't precreate, LU-16623
	[[ $attr == "stripe-count" && $value == $((OSTCOUNT - 1)) ]] || {
		$getstripe_cmd $tf
		error "verify $attr failed on $tf: $value != $expected"
	}
}

#
# Verify component extent with expected start and end extent values
# for a given file and component ID.
#
verify_comp_extent() {
	local tf=$1
	local comp_id=$2
	local expected_start=$3
	local expected_end=$4

	verify_comp_attr comp-start $tf $comp_id $expected_start
	verify_comp_attr comp-end $tf $comp_id $expected_end
}

#
# Verify component attribute with parent directory for a given file
# and component ID.
#
verify_comp_attr_with_parent() {
	local attr=$1
	local tf=$2
	local comp_id=$3
	local td=$(cd $(dirname $tf); echo $PWD)
	local tf_cmd="$LFS getstripe -I$comp_id"
	local td_cmd="$LFS getstripe"
	local opt
	local expected
	local value

	case $attr in
		stripe-size) opt="-S" ;;
		stripe-count) opt="-c" ;;
		pool) opt="-p" ;;
		*) error "invalid attribute $attr";;
	esac

	expected=$($td_cmd $opt $td)
	[[ $expected = -1 ]] && expected=$OSTCOUNT

	value=$($tf_cmd $opt $tf)
	[[ $value = -1 ]] && value=$OSTCOUNT

	[[ $value = $expected ]] ||
	# file sometimes one stripe short if MDS-OST didn't precreate, LU-16623
	[[ $attr == "stripe-count" && $value == $((OSTCOUNT - 1)) ]] || {
		$td_cmd -d $td
		$tf_cmd -v $tf
		error "verify $attr failed with parent on $tf:" \
		      "$value != $expected"
	}
}

#
# Verify component attribute with filesystem-wide default value for a given file
# and component ID.
#
verify_comp_attr_with_default() {
	local attr=$1
	local tf=$2
	local comp_id=$3
	local tf_cmd="$LFS getstripe -I$comp_id"
	local opt
	local expected
	local value

	case $attr in
		stripe-size)
			opt="-S"
			expected=$($LCTL get_param -n \
				   lov.$FSNAME-clilov-*.stripesize | head -n1)
			;;
		stripe-count)
			opt="-c"
			expected=$($LCTL get_param -n \
				   lov.$FSNAME-clilov-*.stripecount | head -n1)
			[[ $expected = -1 ]] && expected=$OSTCOUNT
			;;
		*) error "invalid attribute $attr";;
	esac

	value=$($tf_cmd $opt $tf)
	[[ $value = -1 ]] && value=$OSTCOUNT

	[[ $value = $expected ]] ||
	# file sometimes one stripe short if MDS-OST didn't precreate, LU-16623
	[[ $attr == "stripe-count" && $value == $((OSTCOUNT - 1)) ]] || {
		$tf_cmd -v $tf
		error "verify $attr failed with default value on $tf:" \
		      "$value != $expected"
	}
}

#
# Verify unspecified component attributes for a given file
# and component ID.
#
# This will only verify the inherited attributes:
# stripe size, stripe count and OST pool name
#
verify_comp_attrs() {
	local tf=$1
	local comp_id=$2

	verify_comp_attr_with_default stripe-size $tf $comp_id
	verify_comp_attr_with_default stripe-count $tf $comp_id
	verify_comp_attr_with_parent pool $tf $comp_id
}

verify_flr_state()
{
	local tf=$1
	local expected_state=$2

	local state=$($LFS getstripe -v $tf | awk '/lcm_flags/{ print $2 }')
	[ $expected_state = $state ] ||
		error "expected: $expected_state, actual $state"
}

# command line test cases
test_0a() {
	local td=$DIR/$tdir
	local tf=$td/$tfile
	local mirror_count=16 # LUSTRE_MIRROR_COUNT_DEF
	local mirror_cmd="$LFS mirror create"
	local max_count
	local id
	local ids
	local i

	# create parent directory
	mkdir $td || error "mkdir $td failed"

	$mirror_cmd -N $tf || error "create mirrored file $tf failed"
	verify_mirror_count $tf 1
	id=$($LFS getstripe -I $tf)
	verify_comp_attrs $tf $id
	verify_comp_extent $tf $id 0 EOF

	$mirror_cmd -N0 $tf-1 &> /dev/null && error "invalid mirror count 0"

	# the MDS only enforces the mirror count at create since 2.17.53
	if (( MDS1_VERSION >= $(version_code 2.17.53) )); then
		max_count=$(do_facet mds1 $LCTL get_param -n \
			    lod.$FSNAME-MDT0000-mdtlov.mirror_count_max) ||
			error "cannot get mirror_count_max"
		$mirror_cmd -N$((max_count + 1)) $tf-1 &> /dev/null &&
			error "invalid mirror count $((max_count + 1))"
	fi

	$mirror_cmd -N$mirror_count $tf-1 ||
		error "create mirrored file $tf-1 failed"
	verify_mirror_count $tf-1 $mirror_count
	ids=($($LFS getstripe $tf-1 | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	for ((i = 0; i < $mirror_count; i++)); do
		verify_comp_attrs $tf-1 ${ids[$i]}
		verify_comp_extent $tf-1 ${ids[$i]} 0 EOF
	done

	$mirror_cmd -N -N2 -N3 -N4 $tf-2 ||
		error "create mirrored file $tf-2 failed"
	verify_mirror_count $tf-2 10
	ids=($($LFS getstripe $tf-2 | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	for ((i = 0; i < 10; i++)); do
		verify_comp_attrs $tf-2 ${ids[$i]}
		verify_comp_extent $tf-2 ${ids[$i]} 0 EOF
	done
}
run_test 0a "lfs mirror create with -N option"

test_0b() {
	[[ $OSTCOUNT -lt 4 ]] && skip "need >= 4 OSTs" && return

	local td=$DIR/$tdir
	local tf=$td/$tfile
	local mirror_cmd="$LFS mirror create"
	local ids
	local i

	# create a new OST pool
	local pool_name=$TESTNAME
	create_pool $FSNAME.$pool_name ||
		error "create OST pool $pool_name failed"

	# add OSTs into the pool
	pool_add_targets $pool_name 0 $((OSTCOUNT - 1)) ||
		error "add OSTs into pool $pool_name failed"

	# create parent directory
	mkdir $td || error "mkdir $td failed"
	$LFS setstripe -S 8M -c -1 -p $pool_name $td ||
		error "$LFS setstripe $td failed"

	create_pool $FSNAME.flash || error "create OST pool flash failed"
	create_pool $FSNAME.archive || error "create OST pool archive failed"

	# create a mirrored file with plain layout mirrors
	$mirror_cmd -N -N -S 4M -c 2 -p flash -i 2 -o 2,3 \
		    -N -S 16M -N -c -1 -N -p archive -N -p none $tf ||
		error "create mirrored file $tf failed"
	verify_mirror_count $tf 6
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	for ((i = 0; i < 6; i++)); do
		verify_comp_extent $tf ${ids[$i]} 0 EOF
	done

	# verify component ${ids[0]}
	verify_comp_attrs $tf ${ids[0]}

	# verify component ${ids[1]}
	verify_comp_attr stripe-size $tf ${ids[1]} 4194304
	verify_comp_attr stripe-count $tf ${ids[1]} 2
	verify_comp_attr stripe-index $tf ${ids[1]} 2

	# verify component ${ids[2]}
	verify_comp_attr stripe-size $tf ${ids[2]} 16777216
	verify_comp_attr stripe-count $tf ${ids[2]} 2
	verify_comp_attr pool $tf ${ids[2]} flash

	# verify component ${ids[3]}
	verify_comp_attr stripe-size $tf ${ids[3]} 16777216
	verify_comp_attr stripe-count $tf ${ids[3]} $OSTCOUNT
	verify_comp_attr pool $tf ${ids[3]} flash

	# verify component ${ids[4]}
	verify_comp_attr stripe-size $tf ${ids[4]} 16777216
	verify_comp_attr stripe-count $tf ${ids[4]} $OSTCOUNT
	verify_comp_attr pool $tf ${ids[4]} archive

	# verify component ${ids[5]}
	verify_comp_attr stripe-size $tf ${ids[5]} 16777216
	verify_comp_attr stripe-count $tf ${ids[5]} $OSTCOUNT
	verify_comp_attr_with_parent pool $tf ${ids[5]}

	if [ $MDS1_VERSION -ge $(version_code 2.12.55) ]; then
		# LU-11022 - remove mirror by pool name
		local cnt=$($LFS getstripe $tf | grep archive | wc -l)
		[ "$cnt" != "1" ] && error "unexpected mirror count $cnt"
		$LFS mirror delete --pool archive $tf || error "delete mirror"
		cnt=$($LFS getstripe $tf | grep archive | wc -l)
		[ "$cnt" != "0" ] && error "mirror count after removal: $cnt"
	fi

	# destroy OST pool
	destroy_test_pools
}
run_test 0b "lfs mirror create plain layout mirrors"

test_0c() {
	[[ $OSTCOUNT -lt 4 ]] && skip "need >= 4 OSTs" && return

	local td=$DIR/$tdir
	local tf=$td/$tfile
	local mirror_cmd="$LFS mirror create"
	local ids
	local i

	# create a new OST pool
	local pool_name=$TESTNAME
	create_pool $FSNAME.$pool_name ||
		error "create OST pool $pool_name failed"

	# add OSTs into the pool
	pool_add_targets $pool_name 0 $((OSTCOUNT - 1)) ||
		error "add OSTs into pool $pool_name failed"

	# create parent directory
	mkdir $td || error "mkdir $td failed"
	$LFS setstripe -E 32M -S 8M -c -1 -p $pool_name -E eof -S 16M $td ||
		error "$LFS setstripe $td failed"

	create_pool $FSNAME.flash ||
		error "create OST pool flash failed"
	create_pool $FSNAME.archive ||
		error "create OST pool archive failed"

	# create a mirrored file with composite layout mirrors
	$mirror_cmd -N2 -E 8M -c 2 -p flash -i 1 -o 1,3 -E eof -S 4M \
		    -N -c 4 -p none \
		    -N3 -E 512M -S 16M -p archive -E -1 -i -1 -c -1 $tf ||
		error "create mirrored file $tf failed"
	verify_mirror_count $tf 6
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# verify components ${ids[0]} and ${ids[2]}
	for i in 0 2; do
		verify_comp_attr_with_default stripe-size $tf ${ids[$i]}
		verify_comp_attr stripe-count $tf ${ids[$i]} 2
		verify_comp_attr stripe-index $tf ${ids[$i]} 1
		verify_comp_extent $tf ${ids[$i]} 0 8388608
	done

	# verify components ${ids[1]} and ${ids[3]}
	for i in 1 3; do
		verify_comp_attr stripe-size $tf ${ids[$i]} 4194304
		verify_comp_attr stripe-count $tf ${ids[$i]} 2
		verify_comp_attr pool $tf ${ids[$i]} flash
		verify_comp_extent $tf ${ids[$i]} 8388608 EOF
	done

	# verify component ${ids[4]}
	verify_comp_attr stripe-size $tf ${ids[4]} 4194304
	verify_comp_attr stripe-count $tf ${ids[4]} 4
	verify_comp_attr_with_parent pool $tf ${ids[4]}
	verify_comp_extent $tf ${ids[4]} 0 EOF

	# verify components ${ids[5]}, ${ids[7]} and ${ids[9]}
	for i in 5 7 9; do
		verify_comp_attr stripe-size $tf ${ids[$i]} 16777216
		verify_comp_attr stripe-count $tf ${ids[$i]} 4
		verify_comp_attr pool $tf ${ids[$i]} archive
		verify_comp_extent $tf ${ids[$i]} 0 536870912
	done

	# verify components ${ids[6]}, ${ids[8]} and ${ids[10]}
	for i in 6 8 10; do
		verify_comp_attr stripe-size $tf ${ids[$i]} 16777216
		verify_comp_attr stripe-count $tf ${ids[$i]} -1
		verify_comp_attr pool $tf ${ids[$i]} archive
		verify_comp_extent $tf ${ids[$i]} 536870912 EOF
	done

	# destroy OST pool
	destroy_test_pools
}
run_test 0c "lfs mirror create composite layout mirrors"

test_0d() {
	local td=$DIR/$tdir
	local tf=$td/$tfile
	local mirror_count=16 # LUSTRE_MIRROR_COUNT_DEF
	local mirror_cmd="$LFS mirror extend"
	local ids
	local i

	# create parent directory
	mkdir $td || error "mkdir $td failed"

	$mirror_cmd -N $tf &> /dev/null && error "$tf does not exist"

	# create a non-mirrored file, convert it to a mirrored file and extend
	touch $tf || error "touch $tf failed"
	$mirror_cmd -N $tf || error "convert and extend $tf failed"
	verify_mirror_count $tf 2
	$mirror_cmd $tf || error "extend $tf without --mirror-count|-N failed"
	verify_mirror_count $tf 3
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	for ((i = 0; i < 3; i++)); do
		verify_comp_attrs $tf ${ids[$i]}
		verify_comp_extent $tf ${ids[$i]} 0 EOF
	done

	lfsck_verify_pfid $tf || error "PFID is not set"

	# create a mirrored file and extend it
	$LFS mirror create -N $tf-1 || error "create mirrored file $tf-1 failed"
	$LFS mirror create -N $tf-2 || error "create mirrored file $tf-2 failed"
	$LFS mirror create -N $tf-3 || error "create mirrored file $tf-3 failed"

	$mirror_cmd -N -S 4M -N -f $tf-2 $tf-1 ||
		error "extend mirror with -f failed"

	$mirror_cmd -N$((mirror_count - 1)) $tf-3 ||
		error "extend mirrored file $tf-3 failed"
	verify_mirror_count $tf-3 $mirror_count
	ids=($($LFS getstripe $tf-3 | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	for ((i = 0; i < $mirror_count; i++)); do
		verify_comp_attrs $tf-3 ${ids[$i]}
		verify_comp_extent $tf-3 ${ids[$i]} 0 EOF
	done

	$mirror_cmd -N $tf-3 &> /dev/null
	rc=$?
	(( $rc == 34 || $MDS1_VERSION < $(version_code v2_14_57-72-gf468093cb6) )) ||
		error "exceeded maximum mirror count returns $rc not ERANGE(34)"
}
run_test 0d "lfs mirror extend with -N option"

test_0e() {
	[[ $OSTCOUNT -lt 4 ]] && skip "need >= 4 OSTs" && return

	local td=$DIR/$tdir
	local tf=$td/$tfile
	local mirror_cmd="$LFS mirror extend"
	local ids
	local i

	# create parent directory
	mkdir $td || error "mkdir $td failed"

	create_pool $FSNAME.ssd ||
		error "create OST pool ssd failed"

	# create a mirrored file with plain layout mirrors
	$LFS mirror create -N -S 32M -c 3 -p ssd -i 1 -o 1,2,3 $tf ||
		error "create mirrored file $tf failed"

	create_pool $FSNAME.flash ||
		error "create OST pool flash failed"
	create_pool $FSNAME.archive ||
		error "create OST pool archive failed"

	# extend the mirrored file with plain layout mirrors
	$mirror_cmd -N -S 4M -c 2 -p flash -i 2 -o 2,3 \
		    -N -S 16M -N -c -1 -N -p archive -N -p none $tf ||
		error "extend mirrored file $tf failed"
	verify_mirror_count $tf 6
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	for ((i = 0; i < 6; i++)); do
		verify_comp_extent $tf ${ids[$i]} 0 EOF
	done

	# verify component ${ids[0]}
	verify_comp_attr stripe-size $tf ${ids[0]} 33554432
	verify_comp_attr stripe-count $tf ${ids[0]} 3
	verify_comp_attr stripe-index $tf ${ids[0]} 1

	# verify component ${ids[1]}
	verify_comp_attr stripe-size $tf ${ids[1]} 4194304
	verify_comp_attr stripe-count $tf ${ids[1]} 2
	verify_comp_attr stripe-index $tf ${ids[1]} 2

	# verify component ${ids[2]}
	verify_comp_attr stripe-size $tf ${ids[2]} 16777216
	verify_comp_attr stripe-count $tf ${ids[2]} 2
	verify_comp_attr pool $tf ${ids[2]} flash

	# verify component ${ids[3]}
	verify_comp_attr stripe-size $tf ${ids[3]} 16777216
	verify_comp_attr stripe-count $tf ${ids[3]} $OSTCOUNT
	verify_comp_attr pool $tf ${ids[3]} flash

	# verify component ${ids[4]}
	verify_comp_attr stripe-size $tf ${ids[4]} 16777216
	verify_comp_attr stripe-count $tf ${ids[4]} $OSTCOUNT
	verify_comp_attr pool $tf ${ids[4]} archive

	# verify component ${ids[5]}
	verify_comp_attr stripe-size $tf ${ids[5]} 16777216
	verify_comp_attr stripe-count $tf ${ids[5]} $OSTCOUNT
	verify_comp_attr_with_parent pool $tf ${ids[5]}
}
run_test 0e "lfs mirror extend plain layout mirrors"

# A mirror that "lfs mirror extend" adds in place avoids the OSTs of the
# other mirrors, so a component striped over all OSTs may get as few as the
# 3/4 of them that the MDT accepts for "-c -1".
verify_stripe_count_all() {
	local tf=$1
	local comp_id=$2
	local min=$OSTCOUNT
	local count

	(( MDS1_VERSION >= $(version_code 2.17.62) )) &&
		min=$((OSTCOUNT - OSTCOUNT / 4))
	count=$($LFS getstripe -I$comp_id -c $tf)
	(( count >= min && count <= OSTCOUNT )) || {
		$LFS getstripe -v -I$comp_id $tf
		error "$tf: comp $comp_id: $count stripes, not $min..$OSTCOUNT"
	}
}

test_0f() {
	[[ $OSTCOUNT -lt 4 ]] && skip "need >= 4 OSTs" && return

	local td=$DIR/$tdir
	local tf=$td/$tfile
	local mirror_cmd="$LFS mirror extend"
	local ids
	local i

	# create parent directory
	mkdir $td || error "mkdir $td failed"

	create_pool $FSNAME.ssd ||
		error "create OST pool ssd failed"

	# create a mirrored file with composite layout mirror
	$LFS mirror create -N -E 32M -S 16M -p ssd -E eof -S 32M $tf ||
		error "create mirrored file $tf failed"

	create_pool $FSNAME.flash ||
		error "create OST pool flash failed"
	create_pool $FSNAME.archive ||
		error "create OST pool archive failed"

	# extend the mirrored file with composite layout mirrors
	$mirror_cmd -N -p archive \
		    -N2 -E 8M -c 2 -p flash -i 1 -o 1,3 -E eof -S 4M \
		    -N -c -1 -p none \
		    -N3 -E 512M -S 16M -p archive -E -1 -i -1 -c -1 $tf ||
		error "extend mirrored file $tf failed"
	verify_mirror_count $tf 8
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# verify component ${ids[0]}
	verify_comp_attr stripe-size $tf ${ids[0]} 16777216
	verify_comp_attr_with_default stripe-count $tf ${ids[0]}
	verify_comp_attr pool $tf ${ids[0]} ssd
	verify_comp_extent $tf ${ids[0]} 0 33554432

	# verify component ${ids[1]}
	verify_comp_attr stripe-size $tf ${ids[1]} 33554432
	verify_comp_attr_with_default stripe-count $tf ${ids[1]}
	verify_comp_attr pool $tf ${ids[1]} ssd
	verify_comp_extent $tf ${ids[1]} 33554432 EOF

	# verify component ${ids[2]}
	verify_comp_attr stripe-size $tf ${ids[0]} 16777216
	verify_comp_attr_with_default stripe-count $tf ${ids[2]}
	verify_comp_attr pool $tf ${ids[2]} archive
	verify_comp_extent $tf ${ids[2]} 0 EOF

	# verify components ${ids[3]} and ${ids[5]}
	for i in 3 5; do
		verify_comp_attr_with_default stripe-size $tf ${ids[$i]}
		verify_comp_attr stripe-count $tf ${ids[$i]} 2
		verify_comp_attr stripe-index $tf ${ids[$i]} 1
		verify_comp_extent $tf ${ids[$i]} 0 8388608
	done

	# verify components ${ids[4]} and ${ids[6]}
	for i in 4 6; do
		verify_comp_attr stripe-size $tf ${ids[$i]} 4194304
		verify_comp_attr stripe-count $tf ${ids[$i]} 2
		verify_comp_attr pool $tf ${ids[$i]} flash
		verify_comp_extent $tf ${ids[$i]} 8388608 EOF
	done

	# verify component ${ids[7]}
	verify_comp_attr stripe-size $tf ${ids[7]} 4194304
	verify_stripe_count_all $tf ${ids[7]}
	verify_comp_attr_with_parent pool $tf ${ids[7]}
	verify_comp_extent $tf ${ids[7]} 0 EOF

	# verify components ${ids[8]}, ${ids[10]} and ${ids[12]}
	for i in 8 10 12; do
		verify_comp_attr stripe-size $tf ${ids[$i]} 16777216
		verify_stripe_count_all $tf ${ids[$i]}
		verify_comp_attr pool $tf ${ids[$i]} archive
		verify_comp_extent $tf ${ids[$i]} 0 536870912
	done

	# verify components ${ids[9]}, ${ids[11]} and ${ids[13]}
	for i in 9 11 13; do
		verify_comp_attr stripe-size $tf ${ids[$i]} 16777216
		verify_comp_attr stripe-count $tf ${ids[$i]} -1
		verify_comp_attr pool $tf ${ids[$i]} archive
		verify_comp_extent $tf ${ids[$i]} 536870912 EOF
	done
}
run_test 0f "lfs mirror extend composite layout mirrors"

test_0g() {
	local tf=$DIR/$tfile

	! $LFS mirror create --flags prefer $tf ||
		error "creating $tf w/ --flags but w/o -N option should fail"

	! $LFS mirror create -N --flags foo $tf ||
		error "creating $tf with '--flags foo' should fail"

	! $LFS mirror create -N --flags stale $tf ||
		error "creating $tf with '--flags stale' should fail"

	! $LFS mirror create -N --flags prefer,init $tf ||
		error "creating $tf with '--flags prefer,init' should fail"

	! $LFS mirror create -N --flags ^prefer $tf ||
		error "creating $tf with '--flags ^prefer' should fail"

	$LFS mirror create -N -E 1M -S 1M -o0 --flags=prefer -E eof -o1 \
			   -N -o1 $tf || error "create mirrored file $tf failed"

	verify_comp_attr lcme_flags $tf 0x10001 prefer
	verify_comp_attr lcme_flags $tf 0x10002 prefer

	# write to the mirrored file and check primary
	cp /etc/hosts $tf || error "error writing file '$tf'"

	verify_comp_attr lcme_flags $tf 0x20003 stale

	# resync file and check prefer flag
	$LFS mirror resync $tf || error "error resync-ing file '$tf'"

	cancel_lru_locks osc
	$LCTL set_param osc.*.stats=clear
	cat $tf &> /dev/null || error "error reading file '$tf'"

	# verify that the data was provided by OST1 where mirror 1 resides
	local nr_read=$($LCTL get_param -n osc.$FSNAME-OST0000-osc-[-0-9a-f]*.stats |
			awk '/ost_read/{print $2}')
	[ -n "$nr_read" ] || error "read was not provided by OST1"
}
run_test 0g "lfs mirror create flags support"

test_0h() {
	[ $MDS1_VERSION -lt $(version_code 2.11.57) ] &&
		skip "Need MDS version at least 2.11.57"

	local td=$DIR/$tdir
	local tf=$td/$tfile
	local flag
	local ids
	local i

	# create parent directory
	test_mkdir $td || error "mkdir $td failed"

	$LFS setstripe -N -E 1M -S 1M --flags=prefer -E eof -N2 $td ||
		error "set default mirrored layout on directory $td failed"

	# verify flags are inherited from the directory
	touch $tf

	verify_comp_attr lcme_flags $tf 0x10001 prefer
	verify_comp_attr lcme_flags $tf 0x10002 prefer

	# set flags to the first component
	! $LFS setstripe --comp-set -I 0x10001 --comp-flags=^prefer,foo $tf ||
		error "setting '^prefer,foo' flags should fail"

	! $LFS getstripe --component-flags=prefer,foo $tf ||
		error "getting component(s) with 'prefer,foo' flags should fail"

	$LFS setstripe --comp-set -I 0x10001 --comp-flags=^prefer,stale $tf

	verify_comp_attr lcme_flags $tf 0x10001 stale
	verify_comp_attr lcme_flags $tf 0x10002 prefer

	$LFS setstripe --comp-set -I0x10001 --comp-flags=^stale $tf &&
		error "clearing 'stale' should fail"

	# write and resync file. It can't resync the file directly because the
	# file state is still 'ro'
	cp /etc/hosts $tf || error "error writing file '$tf'"
	$LFS mirror resync $tf || error "error resync-ing file '$tf'"

	for flag in prefer prefrd prefwr; do
		$LFS setstripe --comp-set -I 0x20003 --comp-flags=$flag $tf ||
			error "error setting flag $flag"

		verify_comp_attr lcme_flags $tf 0x20003 $flag

		$LFS setstripe --comp-set -I 0x20003 --comp-flags=^$flag $tf ||
			error "error clearing $flag flag from component 0x20003"
	done

	# MDS disallows setting stale flag on the last non-stale mirror
	[[ "$MDS1_VERSION" -ge $(version_code 2.12.57) ]] || return 0

	cp /etc/hosts $tf || error "error writing file '$tf'"

	verify_comp_attr lcme_flags $tf 0x10002 prefer
	verify_comp_attr lcme_flags $tf 0x20003 stale
	verify_comp_attr lcme_flags $tf 0x30004 stale

	! $LFS setstripe --comp-set -I 0x10002 --comp-flags=^prefer,stale $tf \
		> /dev/null 2>&1 ||
		error "setting stale flag on component 0x10002 should fail"

	$LFS mirror resync $tf || error "error resync-ing file '$tf'"

	$LFS setstripe --comp-set -I 0x10001 --comp-flags=stale $tf ||
		error "error setting stale flag on component 0x10001"
	$LFS setstripe --comp-set -I 0x20003 --comp-flags=stale $tf ||
		error "error setting stale flag on component 0x20003"

	! $LFS setstripe --comp-set -I 0x30004 --comp-flags=stale $tf \
		> /dev/null 2>&1 ||
		error "setting stale flag on component 0x30004 should fail"

	$LFS mirror resync $tf || error "error resync-ing file '$tf'"
}
run_test 0h "set, clear and test flags for FLR files"

test_0j() {
	$LFS mirror create -N2 $DIR/$tfile || error "create $DIR/$tfile failed"

	cp /etc/hosts $DIR/$tfile || error "write to $DIR/$tfile failed"
	$LFS mirror resync $DIR/$tfile || error "resync $DIR/$tfile failed"
	cmp /etc/hosts $DIR/$tfile || error "cmp with /etc/hosts failed"

	$LFS mirror read -N2 -o $TMP/$tfile $DIR/$tfile ||
		error "read mirror failed"
	stack_trap "rm -f $TMP/$tfile"
	cmp $TMP/$tfile $DIR/$tfile || error "cmp with $TMP/$tfile failed"
	$LFS mirror write -N2 -i /etc/passwd $DIR/$tfile ||
		error "write failed"
	$LFS setstripe --comp-set -I 65537 --comp-flags=stale $DIR/$tfile ||
		error "set component 1 stale failed"
	$LFS mirror resync $DIR/$tfile || error "resync $DIR/$tfile failed"
	cmp /etc/passwd $DIR/$tfile || error "cmp with /etc/passwd failed"
}
run_test 0j "test lfs mirror read/write commands"

test_0k() {
	(( $MDS1_VERSION >= $(version_code 2.16.0) )) ||
		skip "need MDS >= 2.16.0 for LU-15486 fix"
	[[ $OSTCOUNT -lt 3 ]] && skip "need >= 3 OSTs" && return

	mkdir $DIR/$tdir
	# default FLR with 2 mirrors
	$LFS setstripe -N -c1 -i0 -N -c1 -i1 $DIR/$tdir ||
		error "set default layout failed"

	# plain file extension under default FLR dir
	echo $tfile >> $DIR/$tdir/$tfile.append || error "create $tfile.append failed"
	echo -n " before extend $tfile.append, mirror count = "
	$LFS getstripe -N $DIR/$tdir/$tfile.append

	$LFS mirror extend -N -c1 -i2 $DIR/$tdir/$tfile.append ||
		error "mirror extend failed"
	echo -n " after extend $tfile.append, mirror count = "
	$LFS getstripe -N $DIR/$tdir/$tfile.append

	# normal file extension under default FLR dir
	touch $DIR/$tdir/$tfile || error "create $tfile failed"
	echo -n " before extend $tfile, mirror count = "
	$LFS getstripe -N $DIR/$tdir/$tfile

	$LFS mirror extend -N -c1 -i2 $DIR/$tdir/$tfile ||
		error "mirror extend $tfile failed"
	echo -n " after extend $tfile, mirror count = "
	$LFS getstripe -N $DIR/$tdir/$tfile
}
run_test 0k "mirroring a file in directory with default FLR layout"

test_0m() {
	local td=$DIR/$tdir
	local tf=$td/$tfile

	mkdir $td

	touch $tf || error "failed to create $tf"
	$LFS mirror extend -N=2 $tf || {
		$LFS getstripe -v $tf
		error "failed to extend $tf"
	}
	verify_mirror_count $tf 2

	# will not return error even no mirror will be extended
	$LFS mirror extend -N=2 $tf || {
		$LFS getstripe -v $tf
		error "failed to call extend $tf"
	}
	verify_mirror_count $tf 2

	$LFS mirror extend -N=4 -E1M -Eeof $tf || {
		$LFS getstripe -v $tf
		error "failed to extend $tf"
	}
	verify_mirror_count $tf 4
}
run_test 0m "mirror extend with -N= option"

test_0n() {
	(( $MDS1_VERSION >= $(version_code 2.17.60) )) ||
		skip "need MDS >= 2.17.60 for stale mirror merge"
	$LCTL get_param mdc.*.connect_flags | grep -qw flr_ec ||
		skip_env "need flr_ec connection for stale mirror merge"

	local td=$DIR/$tdir
	local tf=$td/$tfile
	local cksum
	local cksum2
	local mirror_cmd="$LFS mirror extend"
	local ec_opts

	test_mkdir $td || error "mkdir $td failed"
	stack_trap "rm -rf $td"

	dd if=/dev/urandom of=$tf bs=1M count=$((RANDOM % 10 + 2)) ||
		error "write to $tf failed"
	cksum=$(cat $tf | md5sum)
	echo " - original checksum: $cksum"

	log "extend 1 mirror"
	$mirror_cmd -N -c-1 $tf || error "extend a resync'd mirror failed"
	log "check the 2nd mirror"
	verify_comp_attr lcme_flags $tf 0x20001 ^stale
	cksum2=$($LFS mirror read -N 2 $tf | md5sum; exit ${PIPESTATUS[0]}) ||
		error "(0) mirror read failed"
	log " - mirror 2 checksum: $cksum2"
	[[ "$cksum2" == "$cksum" ]] || {
		$LFS getstripe -v $tf
		error "mirror 2 checksum not sync with original one"
	}

	log "check --no-resync is rejected where it does not apply"
	$LFS mirror create -N $td/victim || error "create victim failed"
	$mirror_cmd -N -f $td/victim --no-resync $tf &&
		error "--no-resync with -f succeeded"
	$LFS setstripe --no-resync -c 1 $td/$tfile.2 &&
		error "setstripe --no-resync succeeded"
	$LFS migrate --no-resync -c 1 $tf &&
		error "migrate --no-resync succeeded"
	for ec_opts in "-N --ec 1+1" "--ec 1+1" "--mirror-id 1 --ec 1+1"; do
		$mirror_cmd $ec_opts --no-resync $tf 2>&1 |
			grep "cannot be specified with --ec" ||
			error "--no-resync with '$ec_opts' not rejected"
	done

	log "extend 2 more mirrors"
	$mirror_cmd -N2 --no-resync -c-1 $tf ||
		error "extend a no-resync'd mirror failed"
	log "check the stale 3rd mirror"
	verify_comp_attr lcme_flags $tf 0x30001 stale
	cksum2=$($LFS mirror read -N 3 $tf | md5sum; exit ${PIPESTATUS[0]}) ||
		error "(1) mirror read failed"
	log " - mirror 3 checksum: $cksum2"
	[[ "$cksum2" != "$cksum" ]] || {
		$LFS getstripe -v $tf
		error "mirror 3 checksum sync with original one"
	}
	log "check the stale 4th mirror"
	verify_comp_attr lcme_flags $tf 0x40001 stale
	cksum2=$($LFS mirror read -N 4 $tf | md5sum; exit ${PIPESTATUS[0]}) ||
		error "(2) mirror read failed"
	log " - mirror 4 checksum: $cksum2"
	[[ "$cksum2" != "$cksum" ]] || {
		$LFS getstripe -v $tf
		error "mirror 4 checksum sync with original one"
	}

	log "resync the file"
	$LFS mirror resync $tf || error "mirror resync failed"
	log "check the 3rd mirror after resync"
	verify_comp_attr lcme_flags $tf 0x30001 ^stale
	cksum2=$($LFS mirror read -N 3 $tf | md5sum; exit ${PIPESTATUS[0]}) ||
		error "(3) mirror read failed"
	log " - mirror 3 checksum after resync: $cksum2"
	[[ "$cksum2" == "$cksum" ]] || {
		$LFS getstripe -v $tf
		error "mirror 3 checksum not sync with original one"
	}
	log "check the 4th mirror after resync"
	verify_comp_attr lcme_flags $tf 0x40001 ^stale
	cksum2=$($LFS mirror read -N 4 $tf | md5sum; exit ${PIPESTATUS[0]}) ||
		error "(4) mirror read failed"
	log " - mirror 4 checksum after resync: $cksum2"
	[[ "$cksum2" == "$cksum" ]] || {
		$LFS getstripe -v $tf
		error "mirror 4 checksum not sync with original one"
	}
}
run_test 0n "lfs mirror extend with --no-resync option"

test_1() {
	local tf=$DIR/$tfile
	local mirror_count=16 # LUSTRE_MIRROR_COUNT_DEF
	local mirror_create_cmd="$LFS mirror create"
	local stripes[0]=$OSTCOUNT

	mirror_create_cmd+=" -N -c ${stripes[0]}"
	for ((i = 1; i < $mirror_count; i++)); do
		# add mirrors with different stripes to the file
		stripes[$i]=$((RANDOM % OSTCOUNT))
		[ ${stripes[$i]} -eq 0 ] && stripes[$i]=1

		mirror_create_cmd+=" -N -c ${stripes[$i]}"
	done

	$mirror_create_cmd $tf || error "create mirrored file $tf failed"
	verify_mirror_count $tf $mirror_count

	# can't create mirrors exceeding LUSTRE_MIRROR_COUNT_DEF
	$LFS mirror extend -N $tf &&
		error "Creating the $((mirror_count+1))th mirror succeeded"

	local ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' |
			tr '\n' ' '))

	# verify the range of components and stripe counts
	for ((i = 0; i < $mirror_count; i++)); do
		verify_comp_attr stripe-count $tf ${ids[$i]} ${stripes[$i]}
		verify_comp_extent $tf ${ids[$i]} 0 EOF
	done
}
run_test 1 "create components with setstripe options"

test_2() {
	local tf=$DIR/$tfile
	local tf2=$DIR/$tfile-2

	$LFS setstripe -E 1M -S 1M -E EOF -c 1 $tf
	$LFS setstripe -E 2M -S 1M -E EOF -c -1 $tf2

	$LFS mirror extend -N -f $tf2 $tf ||
		error "merging $tf2 into $tf failed"

	verify_mirror_count $tf 2
	[[ ! -e $tf2 ]] || error "$tf2 was not unlinked"
}
run_test 2 "create components from existing files"

test_3() {
	[[ $MDSCOUNT -lt 2 ]] && skip "need >= 2 MDTs" && return

	for ((i = 0; i < 2; i++)); do
		$LFS mkdir -i $i $DIR/$tdir-$i
		$LFS setstripe -E -1 $DIR/$tdir-$i/$tfile
	done

	$LFS mirror extend -N -f $DIR/$tdir-1/$tfile \
		$DIR/$tdir-0/$tfile || error "creating mirrors"

	# mdt doesn't support to cancel layout lock for remote objects, do
	# it here manually.
	cancel_lru_locks mdc

	# make sure the mirrorted file was created successfully
	[[ $($LFS getstripe --component-count $DIR/$tdir-0/$tfile) -eq 2 ]] ||
		{ $LFS getstripe $DIR/$tdir-0/$tfile;
			error "expected 2 components"; }

	# cleanup
	rm -rf $DIR/$tdir-*
}
run_test 3 "create components from files located on different MDTs"

test_4() {
	local tf=$DIR/$tdir/$tfile
	local ids=()

	test_mkdir $DIR/$tdir

	# set mirror with setstripe options to directory
	$LFS mirror create -N2 -E 1M -S 1M -E eof $DIR/$tdir ||
		error "set mirror to directory error"

	[ x$($LFS getstripe -v $DIR/$tdir | awk '/lcm_flags/{print $2}') = \
		x"mirrored" ] || error "failed to create mirrored dir"

	touch $tf
	verify_mirror_count $tf 2

	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	verify_comp_extent $tf ${ids[0]} 0 1048576
	verify_comp_extent $tf ${ids[1]} 1048576 EOF

	# sub directory should inherit mirror setting from parent
	test_mkdir $DIR/$tdir/td
	[ x$($LFS getstripe -v $DIR/$tdir/td | awk '/lcm_flags/{print $2}') = \
		x"mirrored" ] || error "failed to inherit mirror from parent"

	# mirror extend won't be applied to directory
	$LFS mirror extend -N2 $DIR/$tdir &&
		error "expecting mirror extend failure"
	true
}
run_test 4 "Make sure mirror attributes can be inhertied from directory"

test_5() {
	local tf=$DIR/$tfile
	local ids=()

	$MULTIOP $tf oO_RDWR:O_CREAT:O_LOV_DELAY_CREATE:T12345c ||
		error "failed to create file with non-empty layout"
	$CHECKSTAT -t file -s 12345 $tf || error "size error: expecting 12345"

	$LFS mirror create -N3 $tf || error "failed to attach mirror layout"
	verify_mirror_count $tf 3

	$CHECKSTAT -t file -s 12345 $tf ||
		error "size error after attaching layout "
}
run_test 5 "Make sure init size work for mirrored layout"

test_6a() {
	(( $MDS1_VERSION >= $(version_code 2.12.58) )) ||
		skip "MDS version older than 2.12.58"

	local tf=$DIR/$tfile

	$LFS mirror create -N -E 1M -L mdt -E eof -S 1M -N -E eof $tf ||
		error "failure to create DoM file with mirror"

	$LFS mirror create -N -E 1M -S 1M -E eof -N -E 1M -L mdt -E eof $tf ||
		error "failure to create mirrored file with DoM"

	$LFS setstripe -E 1M -L mdt -E eof -S 1M $tf ||
		error "failure to create PFL with DoM file"
	$LFS mirror extend -N2 $tf ||
		error "failure to extend mirror with DoM"

	$LFS setstripe -E 1M -L mdt -E eof -S 1M $tf-1 ||
		error "failure to create PFL with DoM file"
	$LFS mirror create -N 2 -E 1M -S 1M -E eof $tf-2 ||
		error "failure to create mirrored file"
	$LFS mirror extend -N -f $tf-1 $tf-2 ||
		error "failure to extend mirrored file with DoM extent"
}
run_test 6a "DoM and FLR work together"

test_6b() {
	(( $MDS1_VERSION >= $(version_code 2.15.58.1) )) ||
		skip "MDS version older than 2.15.58.1"

	local tf=$DIR/$tfile

	$LFS setstripe -E64K -L mdt -Eeof $tf ||
		error "failure to create PFL with DoM file"
	$LFS mirror extend -N -E1M -L mdt -Eeof $tf &&
		error "should not extend mirror with different DoM size"

	return 0
}
run_test 6b "extend mirror with different DoM size"

test_7() {
	local tf=$DIR/$tfile

	# create DoM with setting stripe_size == component size
	$LFS mirror create -N -E1M -S1M -L mdt -Eeof $tf ||
		error "failure to create DoM with stripe_size == comp size"
	rm -f $tf || error "delete $tf"

	# DoM should not inherit previous component stripe_size
	$LFS mirror create -N -E4M -S2M -Eeof -N -E1M -L mdt -Eeof $tf ||
		error "DoM component shouldn't inherit previous stripe_size"
}
run_test 7 "Create mirror with DoM component"

# check that no two components of $1 with the same extent share an OST, and
# that none is stale
check_mirror_osts() {
	local tf=$1
	local dup

	$LFS getstripe $tf | grep -E "lcme_mirror_id|e_start|l_ost_idx"
	dup=$($LFS getstripe $tf | awk '/lcme_extent.e_start:/ { start = $2 }
		/l_ost_idx:/ { sub(",", "", $5); print start ":" $5 }' |
		sort | uniq -d | xargs)
	[[ -z "$dup" ]] || error "$tf: extent:OST $dup used by two mirrors"
	! $LFS getstripe -v $tf | grep -q "lcme_flags:.*stale" ||
		error "$tf: stale component after mirror extend"
	$LFS mirror verify $tf || error "$tf: mirror verify failed"
}

test_8a() {
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 for in-place mirror extend"
	(( OSTCOUNT >= 2 )) || skip "needs >= 2 OSTs"

	local tf=$DIR/$tfile
	local max=$(( OSTCOUNT > 16 ? 16 : OSTCOUNT ))
	local i

	# round-robin would put some of these new mirrors on OST0 as well
	for ((i = 0; i < 2 * OSTCOUNT; i++)); do
		$LFS setstripe -c1 -i0 $tf-$i || error "setstripe $tf-$i failed"
		dd if=/dev/urandom of=$tf-$i bs=64K count=1 status=none ||
			error "write $tf-$i failed"
		$LFS mirror extend -N -c1 $tf-$i ||
			error "mirror extend $tf-$i failed"
		check_mirror_osts $tf-$i
	done

	# extend a plain file to one mirror per OST
	$LFS setstripe -c1 -i1 $tf-a || error "setstripe $tf-a failed"
	dd if=/dev/urandom of=$tf-a bs=1M count=2 status=none ||
		error "write $tf-a failed"
	$LFS mirror extend -N$((max - 1)) -c1 $tf-a ||
		error "mirror extend $tf-a failed"
	check_mirror_osts $tf-a

	# extend a mirrored file
	if (( OSTCOUNT >= 3 )); then
		$LFS setstripe -N2 -c1 $tf-b || error "setstripe $tf-b failed"
		dd if=/dev/urandom of=$tf-b bs=1M count=2 status=none ||
			error "write $tf-b failed"
		# the write left the second mirror stale
		$LFS mirror resync $tf-b || error "mirror resync $tf-b failed"
		$LFS mirror extend -N$((max - 2)) -c1 $tf-b ||
			error "mirror extend $tf-b failed"
		check_mirror_osts $tf-b
	fi

	# extend a PFL file with a PFL mirror
	$LFS setstripe -E1M -c1 -i1 -Eeof -c1 $tf-c ||
		error "setstripe $tf-c failed"
	dd if=/dev/urandom of=$tf-c bs=1M count=3 status=none ||
		error "write $tf-c failed"
	$LFS mirror extend -N -E1M -c1 -Eeof -c1 $tf-c ||
		error "mirror extend $tf-c failed"
	check_mirror_osts $tf-c

	# the resync truncates the new mirror to the file size, so the
	# component that starts there must be instantiated
	local out

	dd if=/dev/urandom of=$tf-h bs=1M count=1 status=none ||
		error "write $tf-h failed"
	out=$($LFS mirror extend -N -E1M -c1 -Eeof -c1 $tf-h 2>&1) ||
		error "mirror extend $tf-h failed: $out"
	[[ -z "$out" ]] || error "mirror extend $tf-h: $out"
	$LFS getstripe --mirror-id=2 --component-start=1048576 -v $tf-h |
		grep "lcme_flags:.*init" || {
		$LFS getstripe $tf-h
		error "$tf-h component at the file size not instantiated"
	}

	# the resync of a file left in sync_pending does not instantiate a
	# new mirror, so it is copied into a new file and merged
	$LFS mirror create -N2 -c1 $tf-i || error "create $tf-i failed"
	dd if=/dev/urandom of=$tf-i bs=1M count=1 status=none ||
		error "write $tf-i failed"
	mirror_io resync -e resync_start $tf-i &&
		error "resync of $tf-i succeeded"
	verify_flr_state $tf-i "sp"
	$LFS mirror extend -N -c1 $tf-i ||
		error "mirror extend of sync_pending $tf-i failed"
	$LFS mirror resync $tf-i || error "mirror resync $tf-i failed"
	$LFS mirror verify $tf-i || error "$tf-i: mirror verify failed"

	# a file open elsewhere cannot be resynced, so is left unchanged
	local before
	local fd

	$LFS setstripe -c1 -i0 $tf-d || error "setstripe $tf-d failed"
	dd if=/dev/urandom of=$tf-d bs=64K count=1 status=none ||
		error "write $tf-d failed"
	before=$($LFS getstripe $tf-d)
	exec {fd}>>$tf-d
	$LFS mirror extend -N -c1 $tf-d &&
		error "mirror extend of busy $tf-d succeeded"
	exec {fd}>&-
	[[ "$($LFS getstripe $tf-d)" == "$before" ]] || {
		$LFS getstripe $tf-d
		error "failed mirror extend changed $tf-d"
	}

	# the resync cannot instantiate a self-extending mirror, so it is
	# copied into a new file and merged
	$LFS setstripe -c1 -i0 $tf-e || error "setstripe $tf-e failed"
	dd if=/dev/urandom of=$tf-e bs=1M count=2 status=none ||
		error "write $tf-e failed"
	$LFS mirror extend -N -Eeof -c1 -z64M $tf-e ||
		error "mirror extend of $tf-e with a SEL mirror failed"
	(( $($LFS getstripe -N $tf-e) == 2 )) ||
		error "$tf-e does not have 2 mirrors"
	$LFS mirror verify $tf-e || error "$tf-e: mirror verify failed"

	# a mirror with another DoM size is refused, leaving the file usable
	$LFS setstripe -E64K -L mdt -Eeof $tf-f ||
		error "setstripe $tf-f failed"
	echo data > $tf-f || error "write $tf-f failed"
	$LFS mirror extend -N -E1M -L mdt -Eeof $tf-f &&
		error "mirror extend of $tf-f with another DoM size succeeded"
	cancel_lru_locks mdc
	(( $($LFS getstripe -N $tf-f) == 1 )) ||
		error "failed mirror extend changed $tf-f"
	[[ "$(cat $tf-f)" == "data" ]] ||
		error "cannot read $tf-f after the failed mirror extend"

	# a foreign (HSM) component is not added in place, so lfs merges it
	local val

	$LFS setstripe -c1 -i0 $tf-g || error "setstripe $tf-g failed"
	echo data > $tf-g || error "write $tf-g failed"
	# lov_comp_md_v1 (little endian), size 152, one component
	val="d00bd60b 98000000 00000000 0000 0100 0000 0000 00000000"
	val+=" 0000000000000000"
	# lov_comp_md_entry_v1, [0, EOF), offset 80, size 72
	val+=" 00000000 00000000 0000000000000000 ffffffffffffffff"
	val+=" 50000000 48000000 00000000 0000000000000000 00000000"
	# lov_hsm_md, POSIX, HS_EXISTS | HS_ARCHIVED, archive id 1
	val+=" d00bd70b 38000000 01000000 09000000 0100000000000000"
	val+=" 0000000000000000 $(printf "%080d" 0)"
	before=$($LFS getstripe $tf-g)
	setfattr -n lustre.lov.extend -v 0x${val// /} $tf-g &&
		error "lustre.lov.extend of $tf-g with an HSM mirror succeeded"
	[[ "$($LFS getstripe $tf-g)" == "$before" ]] || {
		$LFS getstripe $tf-g
		error "failed mirror extend changed $tf-g"
	}

	# a file with only stale mirrors has no data to resync from
	$LFS setstripe -E1M -c1 $tf-j || error "setstripe $tf-j failed"
	# lov_comp_md_v1, size 112, one stale [1M, EOF) component at 80
	val="d00bd60b 70000000 00000000 0000 0100 0000 0000 00000000"
	val+=" 0000000000000000"
	val+=" 00000000 01000000 0000100000000000 ffffffffffffffff"
	val+=" 50000000 20000000 00000000 0000000000000000 00000000"
	# lov_user_md_v1, RAID0, 1MiB stripes, one stripe
	val+=" d00bd10b 01000000 $(printf "%032d" 0) 00001000 0100 ffff"
	setfattr -n lustre.lov.add -v 0x${val// /} $tf-j ||
		error "add a stale component to $tf-j failed"
	before=$($LFS getstripe $tf-j)
	$LFS mirror extend -N -c1 $tf-j &&
		error "mirror extend of all stale $tf-j succeeded"
	[[ "$($LFS getstripe $tf-j)" == "$before" ]] || {
		$LFS getstripe $tf-j
		error "failed mirror extend changed $tf-j"
	}
}
run_test 8a "mirror extend places the new mirror on other OSTs"

test_8b() {
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 for in-place mirror extend"
	(( OSTCOUNT >= 2 )) || skip "needs >= 2 OSTs"

	local td=$DIR/$tdir
	local tf=$td/$tfile
	local td2=$DIR/$tdir-2
	local tf2=$td2/$tfile
	local pool=$TESTNAME
	local mirror_pool

	create_pool $FSNAME.$pool || error "create OST pool $pool failed"
	stack_trap destroy_test_pools
	pool_add_targets $pool 1 1 || error "add OST1 to pool $pool failed"

	mkdir $td $td2 || error "mkdir $td $td2 failed"
	stack_trap "rm -rf $td2"
	for f in $tf $tf2; do
		$LFS setstripe -c1 -i0 $f || error "setstripe $f failed"
		dd if=/dev/urandom of=$f bs=64K count=1 status=none ||
			error "write $f failed"
	done
	# the directory gets its default pool after the file is created
	$LFS setstripe -p $pool $td || error "setstripe -p $pool $td failed"

	# the pool of the first file's directory must not carry over to the
	# second file, which is in a directory without a pool
	$LFS mirror extend -N -c1 $tf $tf2 ||
		error "mirror extend $tf $tf2 failed"
	mirror_pool=$($LFS getstripe --mirror-id=2 -p $tf)
	[[ "$mirror_pool" == "$pool" ]] || {
		$LFS getstripe $tf
		error "new mirror pool '$mirror_pool' != '$pool'"
	}
	(( $($LFS getstripe --mirror-id=2 -i $tf) == 1 )) ||
		error "new mirror is not on OST1 of pool $pool"
	mirror_pool=$($LFS getstripe --mirror-id=2 -p $tf2)
	[[ -z "$mirror_pool" ]] || {
		$LFS getstripe $tf2
		error "$tf2 new mirror pool '$mirror_pool' should be empty"
	}
	$LFS mirror verify $tf || error "$tf: mirror verify failed"
	$LFS mirror verify $tf2 || error "$tf2: mirror verify failed"

	# a fixed OST index in the pool keeps it, one outside the pool or a
	# DoM component gets no pool, as for a copy created in the directory
	local f

	for f in $td/in $td/out $td/dom; do
		dd if=/dev/urandom of=$f bs=64K count=1 status=none ||
			error "write $f failed"
	done
	$LFS mirror extend -N -c1 -i1 $td/in || error "extend -i1 $td/in"
	mirror_pool=$($LFS getstripe --mirror-id=2 -p $td/in)
	[[ "$mirror_pool" == "$pool" ]] || {
		$LFS getstripe $td/in
		error "$td/in new mirror pool '$mirror_pool' != '$pool'"
	}
	$LFS mirror extend -N -c1 -i0 $td/out || error "extend -i0 $td/out"
	mirror_pool=$($LFS getstripe --mirror-id=2 -p $td/out)
	[[ -z "$mirror_pool" ]] &&
	(( $($LFS getstripe --mirror-id=2 -i $td/out) == 0 )) || {
		$LFS getstripe $td/out
		error "$td/out new mirror pool '$mirror_pool' or not on OST0"
	}
	$LFS mirror extend -N -E1M -L mdt -Eeof $td/dom ||
		error "extend DoM mirror $td/dom"
	local dom_pool=$($LFS getstripe --mirror-id=2 --component-start=0 \
		-p $td/dom)

	mirror_pool=$($LFS getstripe --mirror-id=2 --component-start=1048576 \
		-p $td/dom)
	[[ -z "$dom_pool" && "$mirror_pool" == "$pool" ]] || {
		$LFS getstripe $td/dom
		error "$td/dom pools DoM '$dom_pool' OST '$mirror_pool'"
	}
	$LFS mirror verify $td/dom || error "$td/dom: mirror verify failed"

	# a pool that does not exist is refused, and the file is unchanged
	! $LFS mirror extend -N -p ${pool}_none $tf2 ||
		error "extend $tf2 with missing pool ${pool}_none succeeded"
	(( $($LFS getstripe -N $tf2) == 2 )) ||
		error "$tf2 mirror count $($LFS getstripe -N $tf2) != 2"

	# a relative name in a directory with a plain default layout without
	# a pool gets the pool of the plain root default
	save_layout_restore_at_exit $MOUNT
	$LFS setstripe -p $pool $MOUNT || error "setstripe -p $pool $MOUNT"
	$LFS setstripe -c1 $td2 || error "setstripe -c1 $td2 failed"
	dd if=/dev/urandom of=$td2/rel bs=64K count=1 status=none ||
		error "write $td2/rel failed"
	(cd $td2 && $LFS mirror extend -N -c1 rel) ||
		error "mirror extend of relative $td2/rel failed"
	mirror_pool=$($LFS getstripe --mirror-id=2 -p $td2/rel)
	[[ "$mirror_pool" == "$pool" ]] || {
		$LFS getstripe $td2/rel
		error "$td2/rel new mirror pool '$mirror_pool' != '$pool'"
	}
}
run_test 8b "mirror extend gives the new mirror the directory default pool"

test_21() {
	local tf=$DIR/$tfile
	local tf2=$DIR/$tfile-2

	[[ $OSTCOUNT -lt 2 ]] && skip "need >= 2 OSTs" && return

	stack_trap "rm -f $tf $tf2"

	$LFS setstripe -E EOF -o 0 $tf
	$LFS setstripe -E EOF -o 1 $tf2

	local dd_count=$((RANDOM % 20 + 1))
	dd if=/dev/zero of=$tf bs=1M count=$dd_count oflag=sync
	dd if=/dev/zero of=$tf2 bs=1M count=1 seek=$((dd_count - 1)) oflag=sync

	# for zfs - sync OST dataset so that du below will return
	# accurate results
	[[ "$FSTYPE" != "zfs" ]] || do_nodes $(osts_nodes) "$ZPOOL sync"

	local blocks=$(du -kc $tf $tf2 | awk '/total/{print $1}')

	# add component
	$LFS mirror extend -N -f $tf2 $tf ||
		error "merging $tf2 into $tf failed"

	# cancel layout lock
	cancel_lru_locks mdc

	local new_blocks=$(du -k $tf | awk '{print $1}')
	[ $new_blocks -eq $blocks ] ||
	error "i_blocks error expected: $blocks, actual: $new_blocks"
}
run_test 21 "glimpse should report accurate i_blocks"

get_osc_lock_count() {
	local lock_count=0
	local count
	local osc_name
	local ostnum

	for ostnum in "$@"; do
		osc_name=$(ostname_from_index $((ostnum - 1)))-osc-[-0-9a-f]
		count=$(total_used_locks "$osc_name")
		lock_count=$((lock_count + ${count:-0}))
	done
	echo $lock_count
}

test_22() {
	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E EOF -o 0 $tf
	dd if=/dev/zero of=$tf bs=1M count=$((RANDOM % 20 + 1))

	# add component, two mirrors located on the same OST ;-)
	$LFS mirror extend -N -o 0 $tf ||
		error "extending mirrored file $tf failed"

	size_blocks=$(stat --format="%b %s" $tf)

	cancel_lru_locks mdc
	cancel_lru_locks osc

	local new_size_blocks=$(stat --format="%b %s" $tf)

	# make sure there is no lock cached
	[ $(get_osc_lock_count 1) -eq 0 ] || error "glimpse requests were sent"

	[ "$new_size_blocks" = "$size_blocks" ] ||
		echo "size expected: $size_blocks, actual: $new_size_blocks"

	rm -f $tmpfile
}
run_test 22 "no glimpse to OSTs for READ_ONLY files"

test_28() {
	(( $MDS1_VERSION >= $(version_code 2.17.51) )) ||
		skip "Need MDS >= 2.17.51 for mirror_count_max"

	local tf=$DIR/$tfile
	local max=256
	local mdts=$(mdts_nodes)

	local saved=($(do_facet mds1 $LCTL get_param -n \
		       lod.$FSNAME-MDT0000-mdtlov.mirror_count_max))
	stack_trap "do_nodes $mdts $LCTL set_param \
		lod.$FSNAME-*-mdtlov.mirror_count_max=$saved"

	(( ONLY_REPEAT_ITER  < 500 )) || skip "enough iterations"

	do_nodes $mdts $LCTL set_param \
		lod.$FSNAME-*-mdtlov.mirror_count_max=$max ||
		error "failed to set mirror_count_max=$max"

	$LFS setstripe -N$max -c 1 $tf || {
		$LFS df; $LFS df -i
		error "failed to create file with $max mirrors"
	}
	(( ONLY_REPEAT_ITER % 100 != 99 )) || wait_delete_completed

	verify_mirror_count $tf $max
}
run_test 28 "create file with 256 mirrors when mirror_count_max=256"

test_29() {
	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs"
	! filefrag -l 2>&1 | grep -q "invalid option" ||
		skip_env "filefrag missing logical ordering"

	local tf=$DIR/$tfile
	local tf_plain=$DIR/$tfile.plain
	local out=$TMP/$tfile.out
	local facet=ost1
	local dv0 dv1 dv2 dv3 dvp
	local flag pid

	stack_trap "rm -f $tf $tf_plain $out"
	# data_version uses the preferred mirror, whose stripe 0 is on OST0
	$LFS mirror create -N -c 2 -o 0,1 --flags=prefer -N -c 2 -o 2,3 $tf ||
		error "mirror create $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 conv=notrunc ||
		error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	$LFS setstripe -c 1 -i 0 $tf_plain || error "setstripe $tf_plain failed"
	dd if=/dev/urandom of=$tf_plain bs=1M count=1 ||
		error "dd $tf_plain failed"
	local sum=$(md5sum < $tf)
	dv0=$($LFS data_version $tf) || error "data_version $tf failed"
	dvp=$($LFS data_version $tf_plain) ||
		error "data_version $tf_plain failed"

	cancel_lru_locks osc
	stop $facet || error "stop $facet failed"
	stack_trap "facet_up $facet || start_ost_ready $facet"
	wait_osc_import_state client $facet "\(DISCONN\|IDLE\)"

	# FIEMAP must not wait for the OST of a stripe another mirror holds
	filefrag -v $tf > $out 2>&1 &
	wait_pid_ost_stopped 20 $! $facet ||
		{ cat $out; error "filefrag $tf failed"; }
	cat $out
	grep -q " 0000: .*unknown" $out ||
		error "no unknown extent on stopped OST0"
	# osd-zfs has no FIEMAP, so every extent is unknown (LU-1941)
	[[ "$ost1_FSTYPE" == "zfs" ]] ||
		(( $(grep -c unknown $out) == $(grep -c " 0000: " $out) )) ||
		error "unknown extent on OSTs that are running"

	# nor data_version, which leaves out the object on OST0
	for flag in -n -r -w; do
		$LFS data_version $flag $tf > $out &
		wait_pid_ost_stopped 20 $! $facet ||
			error "data_version $flag $tf failed"
		dv2=$(< $out)
		echo "data_version $flag: $dv2 (healthy: $dv0)"
		[[ -z "$dv1" || "$dv2" == "$dv1" ]] ||
			error "data_version $flag $dv2 != $dv1"
		dv1=$dv2
	done
	awk '{ exit !($1 >= 2^63) }' <<< "$dv1" ||
		error "degraded data_version $dv1 has no top bit set"
	$LFS data_version -s $tf &&
		error "data_version --set-hsm of degraded $tf succeeded"
	[[ "$(md5sum < $tf)" == "$sum" ]] || error "read of $tf failed"

	# a file with no other copy of its data still waits for the OST
	$LFS data_version $tf_plain > $out &
	pid=$!
	sleep 10
	kill -0 $pid 2> /dev/null ||
		error "data_version $tf_plain did not wait for $facet"
	start_ost_ready $facet
	wait $pid || error "data_version $tf_plain failed"
	(( $(< $out) == dvp )) || error "data_version $tf_plain changed"
	dv2=$($LFS data_version $tf) || error "data_version $tf failed"
	(( dv2 == dv0 )) || error "data_version $dv2 != $dv0 before stop"

	# Write only stripe 0, so no other object of the preferred mirror
	# changes, then stop OST0 again: the degraded version must change.
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=notrunc ||
		error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	cancel_lru_locks osc
	stop $facet || error "stop $facet failed"
	wait_osc_import_state client $facet "\(DISCONN\|IDLE\)"
	$LFS data_version $tf > $out &
	wait_pid_ost_stopped 20 $! $facet || error "data_version $tf failed"
	dv3=$(< $out)
	echo "data_version after write: $dv3 (before: $dv1)"
	[[ "$dv3" != "$dv1" ]] ||
		error "data_version $dv3 unchanged after write to stopped OST"
}
run_test 29 "FIEMAP and data_version of mirror do not wait for stopped OST"

test_31() {
	local tf=$DIR/$tfile

	$LFS mirror create -N -o 0 -N -o 1 $tf ||
		error "creating mirrored file $tf failed"

	local ost_idx
	for ((ost_idx = 1; ost_idx <= 2; ost_idx++)); do
		cancel_lru_locks osc
		stop_osts $ost_idx

		local tmpfile=$(mktemp)
		stat --format="%b %s" $tf > $tmpfile  &
		local pid=$!

		local cnt=0
		while [ $cnt -le 5 ]; do
			kill -0 $pid > /dev/null 2>&1 || break
			sleep 1
			((cnt += 1))
		done
		kill -0 $pid > /dev/null 2>&1 &&
			error "stat process stuck due to unavailable OSTs"

		# make sure glimpse request has been sent
		[ $(get_osc_lock_count 1 2) -ne 0 ] ||
			error "OST $ost_idx: no glimpse request was sent"

		start_osts $ost_idx
	done
}
run_test 31 "make sure glimpse request can be retried"

test_32() {
	[[ $OSTCOUNT -lt 2 ]] && skip "need >= 2 OSTs" && return
	rm -f $DIR/$tfile $DIR/$tfile-2

	stack_trap "rm -f $DIR/$tfile"

	$LFS setstripe -E EOF -o 0 $DIR/$tfile
	dd if=/dev/urandom of=$DIR/$tfile bs=1M count=$((RANDOM % 10 + 2))

	local fsize=$(stat -c %s $DIR/$tfile)
	[[ $fsize -ne 0 ]] || error "file size is (wrongly) zero"

	local cksum=$(md5sum $DIR/$tfile)

	# create a new mirror in sync mode
	$LFS mirror extend -N -o 1 $DIR/$tfile ||
		error "extending mirrored file $DIR/$tfile failed"

	# make sure the mirrored file was created successfully
	[ $($LFS getstripe -N $DIR/$tfile) -eq 2 ] ||
		{ $LFS getstripe $DIR/$tfile; error "expected 2 mirrors"; }

	drop_client_cache
	stop_osts 1

	# check size is correct, glimpse request should go to the 2nd mirror
	$CHECKSTAT -t file -s $fsize $DIR/$tfile ||
		error "file size error $fsize vs. $(stat -c %s $DIR/$tfile)"

	echo "reading file from the 2nd mirror and verify checksum"
	[[ "$cksum" == "$(md5sum $DIR/$tfile)" ]] ||
		error "checksum error: expected $cksum"

	start_osts 1
}
run_test 32 "data should be mirrored to newly created mirror"

test_33a() {
	[[ $OSTCOUNT -lt 2 ]] && skip "need >= 2 OSTs" && return

	rm -f $DIR/$tfile $DIR/$tfile-2

	# create a file with two mirrors
	$LFS setstripe -E EOF -o 0 $DIR/$tfile
	local max_count=100
	local count=0
	while [ $count -lt $max_count ]; do
		echo "ost1" >> $DIR/$tfile
		count=$((count + 1));
	done

	# tmp file that will be used as mirror
	$LFS setstripe -E EOF -o 1 $DIR/$tfile-2
	count=0
	while [ $count -lt $max_count ]; do
		echo "ost2" >> $DIR/$tfile-2
		count=$((count + 1));
	done

	# create a mirrored file
	$LFS mirror extend -N -f $DIR/$tfile-2 $DIR/$tfile &&
		error "merging $DIR/$tfile-2 into $DIR/$tfile" \
		      "with verification should fail"
	$LFS mirror extend --no-verify -N -f $DIR/$tfile-2 $DIR/$tfile ||
		error "merging $DIR/$tfile-2 into $DIR/$tfile" \
		      "without verification failed"

	# make sure that $tfile has two mirrors and $tfile-2 does not exist
	[ $($LFS getstripe -N $DIR/$tfile) -eq 2 ] ||
		{ $LFS getstripe $DIR/$tfile; error "expected count 2"; }

	[[ ! -e $DIR/$tfile-2 ]] || error "$DIR/$tfile-2 was not unlinked"

	# execpted file size
	local fsize=$((5 * max_count))
	$CHECKSTAT -t file -s $fsize $DIR/$tfile ||
		error "mirrored file size is not $fsize"

	# read file - all OSTs are available
	echo "reading file (data can be provided by any ost)... "
	local rs=$(cat $DIR/$tfile | head -1)
	[[ "$rs" == "ost1" || "$rs" == "ost2" ]] ||
		error "file content error: expected: \"ost1\" or \"ost2\""

	# read file again with ost1 failed
	stop_osts 1
	drop_client_cache

	echo "reading file (data should be provided by ost2)..."
	local rs=$(cat $DIR/$tfile | head -1)
	[[ "$rs" == "ost2" ]] ||
		error "file content error: expected: \"ost2\", actual: \"$rs\""

	# remount ost1
	start_osts 1

	# read file again with ost2 failed
	stop_osts 2
	drop_client_cache

	# check size, glimpse should work
	$CHECKSTAT -t file -s $fsize $DIR/$tfile ||
		error "mirrored file size is not $fsize"

	echo "reading file (data should be provided by ost1)..."
	local rs=$(cat $DIR/$tfile | head -1)
	[[ "$rs" == "ost1" ]] ||
		error "file content error: expected: \"ost1\", actual: \"$rs\""

	start_osts 2
}
run_test 33a "read can choose available mirror to read"

test_33b() {
	[[ $OSTCOUNT -lt 2 ]] && skip "need >= 2 OSTs" && return

	rm -f $DIR/$tfile

	stack_trap "rm -f $DIR/$tfile" EXIT

	# create a file with two mirrors on OST0000 and OST0001
	$LFS setstripe -N -Eeof -o0 -N -Eeof -o1 $DIR/$tfile

	# make sure that $tfile has two mirrors
	[ $($LFS getstripe -N $DIR/$tfile) -eq 2 ] ||
		{ $LFS getstripe $DIR/$tfile; error "expected count 2"; }

	# write 50M
	dd if=/dev/urandom of=$DIR/$tfile bs=2M count=25 ||
		error "write failed for $DIR/$tfile"
	$LFS mirror resync $DIR/$tfile || error "resync failed for $DIR/$tfile"
	verify_flr_state $DIR/$tfile "ro"
	drop_client_cache

	ls -l $DIR/$tfile

	# read file - all OSTs are available
	echo "reading file (data can be provided by any ost)... "
	local t1=$SECONDS
	time cat $DIR/$tfile > /dev/null || error "read all"
	local t2=$SECONDS
	ra=$((t2 - t1))

	# read file again with ost1 {OST0000} failed
	stop_osts 1
	drop_client_cache
	echo "reading file (data should be provided by ost2)..."
	t1=$SECONDS
	time cat $DIR/$tfile > /dev/null || error "read ost2"
	t2=$SECONDS
	r1=$((t2 - t1))

	# remount ost1
	start_osts 1

	# read file again with ost2 {OST0001} failed
	stop_osts 2
	drop_client_cache

	echo "reading file (data should be provided by ost1)..."
	t1=$SECONDS
	time cat $DIR/$tfile > /dev/null || error "read ost1"
	t2=$SECONDS
	r2=$((t2 - t1))

	# remount ost2
	start_osts 2

	(( (r1 * 100) > (ra * 105) && (r1 > ra + 30) )) &&
		error "read mirror too slow without ost1, from $ra to $r1"
	(( (r2 * 100) > (ra * 105) && (r2 > ra + 30) )) &&
		error "read mirror too slow without ost2, from $ra to $r2"

	wait_osc_import_ready client ost2
}
run_test 33b "avoid reading from unhealthy mirror"

test_33c() {
	[[ $OSTCOUNT -lt 3 ]] && skip "need >= 3 OSTs" && return

	rm -f $DIR/$tfile

	stack_trap "rm -f $DIR/$tfile" EXIT

	# create a file with two mirrors
	# mirror1: {OST0000, OST0001}
	# mirror2: {OST0001, OST0002}
	$LFS setstripe -N -Eeof -c2 -o0,1 -N -Eeof -c2 -o1,2 $DIR/$tfile

	# make sure that $tfile has two mirrors
	[ $($LFS getstripe -N $DIR/$tfile) -eq 2 ] ||
		{ $LFS getstripe $DIR/$tfile; error "expected count 2"; }

	# write 50M
	dd if=/dev/urandom of=$DIR/$tfile bs=2M count=25 ||
		error "write failed for $DIR/$tfile"
	$LFS mirror resync $DIR/$tfile || error "resync failed for $DIR/$tfile"
	verify_flr_state $DIR/$tfile "ro"
	drop_client_cache

	ls -l $DIR/$tfile

	# read file - all OSTs are available
	echo "reading file (data can be provided by any ost)... "
	time cat $DIR/$tfile > /dev/null || error "read all"

	# read file again with ost2 (OST0001) failed
	stop_osts 2
	drop_client_cache

	echo "reading file (data should be provided by ost1 and ost3)..."
	time cat $DIR/$tfile > /dev/null || error "read ost1 & ost3"

	# remount ost2
	start_osts 2

	wait_osc_import_ready client ost2
}
run_test 33c "keep reading among unhealthy mirrors"

test_33d() {
	(( OSTCOUNT >= 2 )) || skip "need >= 2 OSTs"
	which python3 > /dev/null || skip_env "needs python3"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	$LFS setstripe -N -Eeof -o0 -N -Eeof -o1 $tf ||
		error "setstripe $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "write $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	local sum=$(md5sum < $tf)
	local ost

	# a read fault on the inactive OSC got -EIO, so SIGBUS, instead of
	# moving to the other mirror as read(2) does
	for ost in 0 1; do
		local osc=$(ostname_from_index $ost)
		local got

		osc=$osc-osc-$($LFS getname -i $MOUNT)
		cancel_lru_locks osc
		$LCTL --device $osc deactivate ||
			error "deactivate $osc failed"
		got=$(python3 -c '
import hashlib, mmap, sys
f = open(sys.argv[1], "rb")
m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
print(hashlib.md5(m[:]).hexdigest() + "  -")' $tf)
		local rc=$?

		$LCTL --device $osc activate || error "activate $osc failed"
		(( rc == 0 )) || error "mmap read without OST$ost: rc $rc"
		[[ "$got" == "$sum" ]] ||
			error "mmap read without OST$ost '$got' != '$sum'"
	done
}
run_test 33d "mmap read can choose available mirror"

test_33f() {
	(( $OSTCOUNT >= 2 )) || skip "need >= 2 OSTs"

	local tf=$DIR/$tfile
	local p="$TMP/$TESTSUITE-$TESTNAME.parameters"
	local sum
	local pid
	local i

	stack_trap "rm -f $tf $TMP/$tfile.md5"
	# an idle import would not notice that the OSTs are away
	save_lustre_params client "osc.$FSNAME-*.idle_timeout" > $p
	stack_trap "restore_lustre_params < $p; rm -f $p"
	$LCTL set_param osc.$FSNAME-*.idle_timeout=0

	# mirror 1 on OST0000, mirror 2 on OST0001, both in sync
	$LFS setstripe -N -Eeof -o0 -N -Eeof -o1 $tf ||
		error "setstripe $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	verify_flr_state $tf "ro"
	sync
	sum=$(md5sum < $tf)
	cancel_lru_locks osc
	drop_client_cache

	# no mirror can serve the read: it waits as for a file with one mirror.
	# Not stop_osts: with both OSTs away the imports stay in CONNECTING.
	# The read starts once the client knows the OSTs are away, when its
	# non-delay RPCs fail at once
	stack_trap "facet_up ost1 || start ost1 $(ostdevname 1) $OST_MOUNT_OPTS"
	stack_trap "facet_up ost2 || start ost2 $(ostdevname 2) $OST_MOUNT_OPTS"
	stop ost1 || error "stop ost1 failed"
	stop ost2 || error "stop ost2 failed"
	for i in 1 2; do
		wait_osc_import_state client ost$i "\(CONNECTING\|DISCONN\)"
	done
	md5sum < $tf > $TMP/$tfile.md5 &
	pid=$!
	# without the fix the read fails within a second
	sleep 3
	kill -0 $pid || { wait $pid; error "read did not wait for the OSTs"; }
	start_osts 1 2
	wait $pid || error "read of $tf failed"
	[[ "$(cat $TMP/$tfile.md5)" == "$sum" ]] || error "$tf content differs"
}
run_test 33f "read waits when no mirror is available"

test_33h() { # LU-20287
	(( OSTCOUNT >= 2 )) || skip "need >= 2 OSTs"

	local old
	local tf=$DIR/$tfile
	local out=$TMP/$tfile.out

	stack_trap "rm -f $tf $out"

	# prefer mirror on OST0000 so the read hits the idle/dead OSC first
	$LFS setstripe -N -c1 -i0 --flags=prefer -N -c1 -i1 $tf ||
		error "setstripe $tf failed"
	echo -n "data" > $tf || error "write $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	verify_flr_state $tf "ro"

	old=$($LCTL get_param -n osc.*.idle_timeout | head -n1)
	$LCTL set_param osc.*.idle_timeout=10 ||
		error "set idle_timeout failed"
	stack_trap "$LCTL set_param osc.*.idle_timeout=$old"

	cancel_lru_locks osc
	wait_osc_import_state client ost1 IDLE

	# OST down while the OSC is still IDLE: the next read wakes it,
	# the connect fails, and ndelay must fail fast with -EAGAIN
	stop_osts 1
	stack_trap "start_osts 1; wait_osc_import_ready client ost1"

	# without the fix the ndelay RPC gets -EIO and the read fails;
	# connect to a stopped OST fails within INITIAL_CONNECT_TIMEOUT
	timeout --signal=KILL 30 cat $tf > $out ||
		error "read timed out or failed after IDLE connect fail"
	[[ $(cat $out) == "data" ]] ||
		error "expected data, got '$(cat $out)'"
}
run_test 33h "FLR read fails over after a failed IDLE reconnect"

test_34a() {
	(( $OSTCOUNT >= 4 )) || skip "need >= 4 OSTs"

	stack_trap "rm -f $DIR/$tfile $DIR/$tfile-2 $DIR/$tfile-ref"

	# reference file
	$LFS setstripe -o 0 $DIR/$tfile-ref
	dd if=/dev/urandom of=$DIR/$tfile-ref bs=1M count=3

	# create a file with two mirrors
	$LFS setstripe -E -1 -o 0,1 -S 1M $DIR/$tfile
	dd if=$DIR/$tfile-ref of=$DIR/$tfile bs=1M

	$LFS setstripe -E -1 -o 2,3 -S 1M $DIR/$tfile-2
	dd if=$DIR/$tfile-ref of=$DIR/$tfile-2 bs=1M

	$CHECKSTAT -t file -s $((3 * 1024 * 1024)) $DIR/$tfile ||
		error "mirrored file size is not 3M"

	# merge a mirrored file
	$LFS mirror extend -N -f $DIR/$tfile-2 $DIR/$tfile ||
		error "merging $DIR/$tfile-2 into $DIR/$tfile failed"

	cancel_lru_locks osc

	# stop two OSTs, so the 2nd stripe of the 1st mirror and
	# the 1st stripe of the 2nd mirror will be inaccessible, ...
	stop_osts 2 3
	stack_trap "start_osts 2 3"

	echo "comparing files ... "

	# however, read can still return the correct data. It should return
	# the 1st stripe from mirror 1 and 2st stripe from mirror 2.
	cmp -n 2097152 <(rwv -f $DIR/$tfile -r -o -n 1 2097152) \
		$DIR/$tfile-ref || error "file reading error"
}
run_test 34a "read mirrored file with multiple stripes"

test_34b() {
	(( $OSTCOUNT >= 4 )) || skip "need >= 4 OSTs"

	stack_trap "rm -f $DIR/$tfile $DIR/$tfile-2 $DIR/$tfile-ref"

	# reference file
	$LFS setstripe -o 0 $DIR/$tfile-ref
	dd if=/dev/urandom of=$DIR/$tfile-ref bs=1M count=3

	$LFS setstripe -E 1M -S 1M -o 0 -E eof -o 1 $DIR/$tfile
	dd if=$DIR/$tfile-ref of=$DIR/$tfile bs=1M

	$LFS setstripe -E 1M -S 1M -o 2 -E eof -o 3 $DIR/$tfile-2
	dd if=$DIR/$tfile-ref of=$DIR/$tfile-2 bs=1M

	$CHECKSTAT -t file -s $((3 * 1024 * 1024)) $DIR/$tfile ||
		error "mirrored file size is not 3M"

	# merge a mirrored file
	$LFS mirror extend -N -f $DIR/$tfile-2 $DIR/$tfile ||
		error "merging $DIR/$tfile-2 into $DIR/$tfile failed"

	cancel_lru_locks osc

	# stop two OSTs, so the 2nd component of the 1st mirror and
	# the 1st component of the 2nd mirror will be inaccessible, ...
	stop_osts 2 3
	stack_trap "start_osts 2 3"

	echo "comparing files ... "

	# however, read can still return the correct data. It should return
	# the 1st stripe from mirror 1 and 2st stripe from mirror 2.
	cmp -n 2097152 <(rwv -f $DIR/$tfile -r -o -n 1 2097152) \
		$DIR/$tfile-ref || error "file reading error"
}
run_test 34b "read mirrored file with multiple components"

test_34c() {
	(( OSTCOUNT >= 2 )) || skip "need >= 2 OSTs"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	$LFS setstripe -N -Eeof -o0 -N -Eeof -o1 $tf ||
		error "setstripe $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "write $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	local sum=$(md5sum < $tf)

	# Fail the first no-delay read RPC, as when its OST dies with the
	# RPC in flight: the -EAGAIN reaches an O_DIRECT read only after
	# cl_io_end(), and was returned to the application instead of
	# the read moving to the other mirror.
	cancel_lru_locks osc
	#define OBD_FAIL_OSC_NDELAY_READ_FAIL	0x422
	$LCTL set_param fail_loc=0x80000422
	stack_trap "$LCTL set_param fail_loc=0"

	local got=$(dd if=$tf bs=1M iflag=direct status=none | md5sum)
	local cfs_failed=0x40000000
	local fl=$($LCTL get_param -n fail_loc)

	(( (fl & cfs_failed) != 0 )) || error "fail_loc 0x422 was not hit"
	[[ "$got" == "$sum" ]] || error "DIO read '$got' != '$sum'"
}
run_test 34c "O_DIRECT read moves to another mirror on a late error"

test_35() {
	local tf=$DIR/$tfile

	$LFS setstripe -E eof $tf

	# add an out-of-sync mirror to the file
	$LFS mirror extend -N -c 2 $tf ||
		error "extending mirrored file $tf failed"

	$MULTIOP $tf oO_WRONLY:c ||
		error "write open a mirrored file failed"

	# truncate file should return error
	$TRUNCATE $tf 100 || error "error truncating a mirrored file"
}
run_test 35 "allow to write to mirrored files"

get_file_layout_version() {
	$LFS getstripe $1 | awk '/lcm_layout_gen/{print $2}'
}

get_ost_layout_version() {
	$MULTIOP $1 oXxc | awk '/ostlayoutversion/{print $2}'
}

verify_ost_layout_version() {
	local tf=$1

	# get file layout version
	local flv=$(get_file_layout_version $tf)

	# layout version from OST objects
	local olv=$(get_ost_layout_version $tf)

	(( flv >= olv )) || error "layout version mismatch: $flv vs. $olv"
}

create_file_36() {
	local tf

	for tf in "$@"; do
		$LFS setstripe -E 1M -S 1M -E 2M -E 4M -E eof -c -1 $tf
		$LFS setstripe -E 3M -S 1M -E 6M -E eof -c -1 $tf-tmp

		$LFS mirror extend -N -f $tf-tmp $tf ||
			error "merging $tf-tmp into $tf failed"
	done
}

test_36a() {
	local tf=$DIR/$tfile

	stack_trap "rm -f $tf $tf-2 $tf-3"

	create_file_36 $tf $tf-2 $tf-3

	[ $($LFS getstripe -N $tf) -gt 1 ] || error "wrong mirror count"

	# test case 1 - check file write and verify layout version
	$MULTIOP $tf oO_WRONLY:c ||
		error "write open a mirrored file failed"

	# write open file should not return error
	$MULTIOP $tf oO_WRONLY:w1024Yc || error "write mirrored file error"

	# instantiate components should work
	dd if=/dev/zero of=$tf bs=1M count=12 || error "write file error"

	# verify OST layout version
	verify_ost_layout_version $tf

	# test case 2
	local mds_facet=mds$(($($LFS getstripe -m $tf-2) + 1))

	local delay_sec=10
	do_facet $mds_facet $LCTL set_param fail_val=$delay_sec

	#define OBD_FAIL_FLR_LV_DELAY 0x1A01
	do_facet $mds_facet $LCTL set_param fail_loc=0x1A01

	# write should take at least $fail_loc seconds and succeed
	local st=$(date +%s)
	$MULTIOP $tf-2 oO_WRONLY:w1024Yc || error "write mirrored file error"

	# verify OST layout version
	verify_ost_layout_version $tf

	do_facet $mds_facet $LCTL set_param fail_loc=0
}
run_test 36a "write to mirrored files"

test_36b() {
	local tf=$DIR/$tfile

	(( OST1_VERSION >= $(version_code 2.15.50) )) ||
		skip "Need OST version at least 2.15.50"

	(( OSTCOUNT >= 2 )) || skip "need >= 2 OSTs"

	# create 2 mirrors using different OSTs
	$LFS setstripe -N -c1 -i0 --flags=prefer -N -c1 -i1 $tf ||
		error "create mirrored file"

	# write 1M data to one mirror
	dd if=/dev/zero of=$tf bs=1M count=1 || error "write file error"
	sync

	# set prefer mirror to another mirror
	$LFS setstripe --comp-set -I0x10001 --comp-flags=^prefer $tf ||
		error "clear prefer mirror error"
	$LFS setstripe --comp-set -I0x20002 --comp-flags=prefer $tf ||
		error "set prefer mirror error"

	# the second write should not hung
	dd if=/dev/zero of=$tf bs=1M count=1 || error "write file error"
}
run_test 36b "write should not hung when prefered mirror is stale"

test_36c() {
	local tf=$DIR/$tfile

	(( OST1_VERSION >= $(version_code 2.15.50) )) ||
		skip "Need OST version at least 2.15.50"

	(( OSTCOUNT >= 2 )) || skip "need >= 2 OSTs"

	# create 2 mirrors using different OSTs
	$LFS setstripe -N -c1 -i0 --flags=prefer -N -c1 -i1 $tf ||
		error "create mirrored file"
	stack_trap "rm -f $tf"

	# write it in the background
	$MULTIOP $tf Ow4096_w4096c &
	local pid=$!

	sleep 1

	$LFS setstripe --comp-set -I0x10001 --comp-flags=^prefer $tf ||
		error "clear prefer mirror error"
	$LFS setstripe --comp-set -I0x20002 --comp-flags=prefer $tf ||
		error "set prefer mirror error"

	kill -USR1 $pid
	wait $pid
}
run_test 36c "change prefer mirror during write shouldn't hung"

test_36d() {
	local tf=$DIR/$tfile

	(( OST1_VERSION >= $(version_code 2.15.50) )) ||
		skip "Need OST version at least 2.15.50"

	echo " ** create $tf"
	$LFS mirror create -N $tf || error "create $tf failed"

	for i in 1 2; do
		echo " ** mirror extend $tf ($i/2)"
		$LFS mirror extend -N $tf || error "mirror extend $tf failed"
		flv=$(get_file_layout_version $tf)
		olv=$(get_ost_layout_version $tf)
		echo "    flv=$flv olv=$olv"
	done

	for i in 1 2; do
		echo " ** write $tf ($i/2)"
		dd if=/dev/zero of=$tf bs=1k count=1 || error "write $tf failed"
		flv=$(get_file_layout_version $tf)
		olv=$(get_ost_layout_version $tf)
		echo "    flv=$flv olv=$olv"
		(( flv == olv )) ||
			error "write update OST layout failed $flv/$olv"
	done

	echo " ** resync $tf"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	flv=$(get_file_layout_version $tf)
	olv=$(get_ost_layout_version $tf)
	echo "    flv=$flv olv=$olv"

	for i in 1 2; do
		echo " ** truncate $tf ($i/2)"
		$TRUNCATE $tf $((1024 * 1024)) || error "truncate $tf fails"
		flv=$(get_file_layout_version $tf)
		olv=$(get_ost_layout_version $tf)
		echo "    flv=$flv olv=$olv"
		(( flv == olv || flv == olv + 1 )) ||
			error "truncate update OST layout failed $flv/$olv"
	done

	echo " ** resync $tf"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	flv=$(get_file_layout_version $tf)
	olv=$(get_ost_layout_version $tf)
	echo "    flv=$flv olv=$olv"

	for i in 1 2; do
		echo " ** write $tf ($i/2)"
		dd if=/dev/zero of=$tf bs=1k count=1 || error "write $tf failed"
		flv=$(get_file_layout_version $tf)
		olv=$(get_ost_layout_version $tf)
		echo "    flv=$flv olv=$olv"
		(( flv == olv )) ||
			error "write update OST layout failed $flv/$olv"
	done
}
run_test 36d "write/punch FLR file update OST layout version"

create_files_37() {
	local tf
	local fsize=$1

	echo "create test files with size $fsize .."

	shift
	for tf in "$@"; do
		$LFS setstripe -E 1M -S 1M -c 1 -E eof -c -1 $tf

		dd if=/dev/urandom of=$tf bs=1M count=16 &> /dev/null
		$TRUNCATE $tf $fsize
	done
}

test_37()
{
	[ $MDS1_VERSION -lt $(version_code 2.11.57) ] &&
		skip "Need MDS version at least 2.11.57"

	local tf=$DIR/$tfile
	local tf2=$DIR/$tfile-2
	local tf3=$DIR/$tfile-3
	local tf4=$DIR/$tfile-4

	stack_trap "rm -f $tf $tf2 $tf3 $tf4"

	create_files_37 $((RANDOM + 15 * 1048576)) $tf $tf2 $tf3
	cp $tf $tf4

	# assume the mirror id will be 1, 2, and 3
	declare -A checksums
	checksums[1]=$(cat $tf | md5sum)
	checksums[2]=$(cat $tf2 | md5sum)
	checksums[3]=$(cat $tf3 | md5sum)

	printf '%s\n' "${checksums[@]}"

	# merge these files into a mirrored file
	$LFS mirror extend --no-verify -N -f $tf2 $tf ||
		error "merging $tf2 into $tf failed"
	$LFS mirror extend --no-verify -N -f $tf3 $tf ||
		error "merging $tf3 into $tf failed"

	get_mirror_ids $tf

	# verify mirror read, checksums should equal to the original files'
	echo "Verifying mirror read .."

	local sum
	for i in "${mirror_array[@]}"; do
		$LCTL set_param ldlm.namespaces.*.lru_size=clear > /dev/null
		sum=$($LFS mirror read -N $i $tf | md5sum)
		[ "$sum" = "${checksums[$i]}" ] ||
			error "$i: mismatch: \'${checksums[$i]}\' vs. \'$sum\'"
	done

	# verify mirror write
	echo "Verifying mirror write .."
	$LFS mirror write -N2 $tf < $tf4

	sum=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$sum" = "${checksums[1]}" ]] ||
		error "2: mismatch \'${checksums[1]}\' vs. \'$sum\'"

	# verify mirror copy, write to this mirrored file will invalidate
	# the other two mirrors
	echo "Verifying mirror copy .."
	local osts=$(osts_nodes)

	$LFS mirror copy -i ${mirror_array[0]} -o-1 $tf ||
		error "mirror copy error"

	# verify copying is successful by checking checksums
	remount_client $MOUNT
	for i in "${mirror_array[@]}"; do
		sum=$($LFS mirror read -N $i $tf | md5sum)
		[ "$sum" = "${checksums[1]}" ] ||
			error "$i: mismatch checksum after copy \'$sum\'"
	done

	rm -f $tf
}
run_test 37 "mirror I/O API verification"

test_38() {
	local tf=$DIR/$tfile
	local ref=$DIR/${tfile}-ref

	stack_trap "rm -f $tf $ref"

	$LFS setstripe -E 1M -S 1M -c 1 -E 4M -c 2 -E eof -c -1 $tf ||
		error "creating $tf failed"
	$LFS setstripe -E 2M -S 1M -c 1 -E 6M -c 2 -E 8M -c -1 -E eof -c -1 \
		$tf-2 || error "creating $tf-2 failed"
	$LFS setstripe -E 4M -c 1 -E 8M -c 2 -E eof -c -1 $tf-3 ||
		error "creating $tf-3 failed"

	# instantiate all components
	$LFS mirror extend -N -f $tf-2 $tf ||
		error "merging $tf-2 into $tf failed"
	$LFS mirror extend -N -f $tf-3 $tf ||
		error "merging $tf-3 into $tf failed"
	$LFS mirror extend -N -c 1 $tf ||
		error "extending mirrored file $tf failed"

	verify_flr_state $tf "ro"

	dd if=/dev/urandom of=$ref  bs=1M count=16 &> /dev/null

	local fsize=$((RANDOM << 8 + 1048576))
	$TRUNCATE $ref $fsize

	local ref_cksum=$(cat $ref | md5sum)

	# case 1: verify write to mirrored file & resync work
	cp $ref $tf || error "copy from $ref to $f error"
	verify_flr_state $tf "wp"

	local file_cksum=$(cat $tf | md5sum)
	[ "$file_cksum" = "$ref_cksum" ] || error "write failed, cksum mismatch"

	get_mirror_ids $tf
	echo "mirror IDs: ${mirror_array[*]}"

	local valid_mirror stale_mirror id mirror_cksum
	for id in "${mirror_array[@]}"; do
		mirror_cksum=$($LFS mirror read -N $id $tf | md5sum)
		[ "$ref_cksum" == "$mirror_cksum" ] &&
			{ valid_mirror=$id; continue; }

		stale_mirror=$id
	done

	[ -z "$stale_mirror" ] && error "stale mirror doesn't exist"
	[ -z "$valid_mirror" ] && error "valid mirror doesn't exist"

	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"

	mirror_cksum=$($LFS mirror read -N $stale_mirror $tf | md5sum)
	[ "$file_cksum" = "$ref_cksum" ] || error "resync failed"

	# case 2: inject an error to make mirror_io exit after changing
	# the file state to sync_pending so that we can start a concurrent
	# write.
	$MULTIOP $tf oO_WRONLY:w$((RANDOM % 1048576 + 1024))c
	verify_flr_state $tf "wp"

	mirror_io resync -e resync_start $tf && error "resync succeeded"
	verify_flr_state $tf "sp"

	# from sync_pending to write_pending
	$MULTIOP $tf oO_WRONLY:w$((RANDOM % 1048576 + 1024))c
	verify_flr_state $tf "wp"

	mirror_io resync -e resync_start $tf && error "resync succeeded"
	verify_flr_state $tf "sp"

	# from sync_pending to read_only
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"
}
run_test 38 "resync"

test_39() {
	local tf=$DIR/$tfile

	rm -f $tf
	$LFS mirror create -N 2 -E1m -c1 -S1M -E-1 $tf ||
	error "create PFL file $tf failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	rm -f $tf || error "delete $tf failed"
}
run_test 39 "check FLR+PFL (a.k.a. PFLR) creation"

test_40() {
	local tf=$DIR/$tfile
	local ops

	for ops in "conv=notrunc" ""; do
		rm -f $tf

		$LFS mirror create -N -E 2M -S 1M -E 4M -E -1 --flags=prefer \
				   -N -E 1M -E 2M -E 4M -E -1 $tf ||
			error "create PFLR file $tf failed"
		dd if=/dev/zero of=$tf $ops bs=1M seek=2 count=1 ||
			error "write PFLR file $tf failed"

		lfs getstripe -vy $tf

		local flags

		# file mirror state should be write_pending
		flags=$($LFS getstripe -v $tf | awk '/lcm_flags:/ { print $2 }')
		[ $flags = wp ] ||
		error "file mirror state $flags"
		# the 1st component (in mirror 1) should be inited
		verify_comp_attr lcme_flags $tf 0x10001 init
		# the 2nd component (in mirror 1) should be inited
		verify_comp_attr lcme_flags $tf 0x10002 init
		# the 3rd component (in mirror 1) should be uninited
		verify_comp_attr lcme_flags $tf 0x10003 prefer
		# the 4th component (in mirror 2) should be inited
		verify_comp_attr lcme_flags $tf 0x20004 init
		# the 5th component (in mirror 2) should be uninited
		verify_comp_attr lcme_flags $tf 0x20005 0
		# the 6th component (in mirror 2) should be stale
		verify_comp_attr lcme_flags $tf 0x20006 stale
		# the 7th component (in mirror 2) should be uninited
		if [[ x$ops = "xconv=notrunc" ]]; then
			verify_comp_attr lcme_flags $tf 0x20007 0
		elif [[ x$ops = "x" ]]; then
			verify_comp_attr lcme_flags $tf 0x20007 stale
		fi
	done

	rm -f $tf || error "delete $tf failed"
}
run_test 40 "PFLR rdonly state instantiation check"

test_41() {
	local tf=$DIR/$tfile

	stack_trap "rm -f $tf $tf-1"

	rm -f $tf $tf-1
	echo " **create two FLR files $tf $tf-1"
	$LFS mirror create -N -E 2M -S 1M -E 4M -E -1 \
			   -N -E 1M -E 2M -E 3M -E -1 $tf ||
		error "create PFLR file $tf failed"
	$LFS mirror create -N -E 2M -S 1M -E eof \
			   -N -E 1M -E eof --flags prefer \
			   -N -E 4m -E eof $tf-1 ||
		error "create PFLR file $tf-1 failed"

	# file should be in ro status
	echo " **verify files be RDONLY"
	verify_flr_state $tf "ro"
	verify_flr_state $tf-1 "ro"

	# write data in [0, 2M)
	dd if=/dev/zero of=$tf bs=1M count=2 conv=notrunc ||
		error "writing $tf failed"
	dd if=/dev/urandom of=$tf-1 bs=1M count=4 conv=notrunc ||
		error "writing $tf-1 failed"

	local sum0=$(cat $tf-1 | md5sum)

	echo " **verify files be WRITE_PENDING"
	verify_flr_state $tf "wp"
	verify_flr_state $tf-1 "wp"

	# file should have stale component
	echo " **verify files have stale component"
	$LFS getstripe $tf | grep lcme_flags | grep stale > /dev/null ||
		error "after writing $tf, it does not contain stale component"
	$LFS getstripe $tf-1 | grep lcme_flags | grep stale > /dev/null ||
		error "after writing $tf-1, it does not contain stale component"

	echo " **full resync"
	$LFS mirror resync $tf $tf-1 || error "mirror resync $tf $tf-1 failed"

	echo " **verify $tf-1 data consistency in all mirrors"
	for i in 1 2 3; do
		local sum=$($LFS mirror read -N$i $tf-1 | md5sum)
		[[ "$sum" = "$sum0" ]] ||
			error "$tf-1.$i: checksum mismatch: $sum != $sum0"
	done

	echo " **verify files be RDONLY"
	verify_flr_state $tf "ro"
	verify_flr_state $tf-1 "ro"

	# file should not have stale component
	echo " **verify files do not contain stale component"
	$LFS getstripe $tf | grep lcme_flags | grep stale &&
		error "after resyncing $tf, it contains stale component"
	$LFS getstripe $tf-1 | grep lcme_flags | grep stale &&
		error "after resyncing $tf, it contains stale component"

	# verify partial resync
	echo " **write $tf-1 for partial resync test"
	dd if=/dev/zero of=$tf-1 bs=1M count=2 conv=notrunc ||
		error "writing $tf-1 failed"

	echo " **only resync mirror 2 (without force, should fail)"
	verify_flr_state $tf-1 "wp"
	$LFS mirror resync --only 2 $tf-1 >/dev/null 2>&1 && \
		error "resync mirror 2 without --force-resync should fail"

	echo " **only resync mirror 2 (with --force-resync)"
	$LFS mirror resync --only 2 --force-resync $tf-1 ||
		error "resync mirror 2 of $tf-1 with --force-resync failed"

	verify_flr_state $tf "ro"

	echo " **verify mirrors are now consistent after force resync"
	$LFS mirror verify $tf-1 ||
		error "mirrors should be consistent after force resync"

	# resync synced mirror
	echo " **resync mirror 2 again (with --force-resync)"
	$LFS mirror resync --only 2 --force-resync $tf-1 ||
		error "resync mirror 2 of $tf-1 failed"
	verify_flr_state $tf-1 "ro"

	# verify should succeed now
	echo " **verify should now succeed after resync"
	$LFS mirror verify $tf-1 || error "verify failed after resync"

	echo " **verify $tf-1 contains stale component"
	$LFS getstripe $tf-1 | grep lcme_flags | grep stale > /dev/null &&
		error "after resyncing $tf-1, it still contains stale component"

	echo " **full resync $tf-1"
	$LFS mirror resync $tf-1 || error "resync of $tf-1 failed"
	verify_flr_state $tf-1 "ro"
	echo " **full resync $tf-1 again"
	$LFS mirror resync $tf-1 || error "resync of $tf-1 failed"
	echo " **verify $tf-1 does not contain stale component"
	$LFS getstripe $tf-1 | grep lcme_flags | grep stale &&
		error "after resyncing $tf-1, it contains stale component"

	return 0
}
run_test 41 "lfs mirror resync check"

test_42() {
	[[ $OSTCOUNT -lt 4 ]] && skip "need >= 4 OSTs" && return

	local td=$DIR/$tdir
	local tf=$td/$tfile
	local mirror_cmd="$LFS mirror verify"
	local i

	stack_trap "rm -rf $td"

	# create parent directory
	mkdir $td || error "mkdir $td failed"

	$mirror_cmd &> /dev/null && error "no file name given"
	$mirror_cmd $tf &> /dev/null && error "cannot stat file $tf"
	$mirror_cmd $td &> /dev/null && error "$td is not a regular file"

	# create mirrored files
	$LFS mirror create -N -E 4M -S 1M -E 10M -E EOF $tf ||
		error "create mirrored file $tf failed"
	$LFS mirror create -N -E 2M -S 1M -E EOF \
			   -N -E 6M -E 8M -E EOF \
			   -N -E 16M -E EOF $tf-1 ||
		error "create mirrored file $tf-1 failed"
	$LFS mirror create -N -c 2 -o 1,3 -N -S 2M -c -1 $tf-2 ||
		error "create mirrored file $tf-2 failed"

	# write data in [0, 10M)
	for i in $tf $tf-1 $tf-2; do
		yes | dd of=$i bs=1M count=10 iflag=fullblock conv=notrunc ||
			error "write $i failed"
	done

	# resync the mirrored files - use force resync for new behavior
	for i in $tf-1 $tf-2; do
		get_mirror_ids $i
		$LFS mirror resync --force-resync --only=${mirror_array[0]} $i ||
			error "force resync $i failed"
	done

	# verify the mirrored files
	$mirror_cmd $tf-1 $tf-2 ||
		error "verify $tf-1 $tf-2 failed"

	get_mirror_ids $tf-1
	$mirror_cmd --only ${mirror_array[0]} $tf-1 &> /dev/null &&
		error "at least 2 mirror ids needed with '--only' option"
	$mirror_cmd --only ${mirror_array[0]},${mirror_array[1]} $tf-1 $tf-2 \
		&> /dev/null &&
		error "'--only' option cannot be used upon multiple files"
	$mirror_cmd --only 65534,${mirror_array[0]},65535 $tf-1 &&
		error "invalid specified mirror ids"

	# change the content of $tf and merge it into $tf-1
	for i in 6 10; do
		echo a | dd of=$tf bs=1M seek=$i conv=notrunc ||
			error "change $tf with seek=$i failed"
		echo b | dd of=$tf-1 bs=1M seek=$i conv=notrunc ||
			error "change $tf-1 with seek=$i failed"
	done

	# Use force resync to make mirrors consistent before merge
	get_mirror_ids $tf-1
	$LFS mirror resync --force-resync --only=${mirror_array[0]} $tf-1 ||
		error "force resync $tf-1 failed"

	# Now extend with the modified $tf to create controlled inconsistencies
	$LFS mirror extend --no-verify -N -f $tf $tf-1 ||
		error "merge $tf into $tf-1 failed"

	# verify the mirrored files
	echo "Verify $tf-1 without -v option:"
	$mirror_cmd $tf-1 &&
		error "verify $tf-1 should fail" || echo "PASS"

	echo "Verify $tf-1 with -v option:"
	$mirror_cmd -v $tf-1 &&
		error "verify $tf-1 should fail"

	get_mirror_ids $tf-1
	echo "Verify $tf-1 with --only option:"
	$mirror_cmd -v --only ${mirror_array[1]},${mirror_array[-1]} $tf-1 &&
		error "verify $tf-1 with mirror ${mirror_array[1]} and" \
		      "${mirror_array[-1]} should fail"

	$mirror_cmd --only ${mirror_array[0]},${mirror_array[1]} $tf-1 ||
		error "verify $tf-1 with mirror ${mirror_array[0]} and" \
		      "${mirror_array[1]} should succeed"

	# set stale components in $tf-1
	for i in 0x40002 0x40003; do
		$LFS setstripe --comp-set -I$i --comp-flags=stale $tf-1 ||
			error "set stale flag on component $i failed"
	done

	# verify the mirrored file
	echo "Verify $tf-1 with stale components:"
	$mirror_cmd -vvv $tf-1 &&
		error "verify $tf-1 with stale components should fail" || true

	echo "Verify $tf-1 with stale components and --only option:"
	$mirror_cmd -vvv --only ${mirror_array[1]},${mirror_array[-1]} $tf-1 &&
		error "verify $tf-1 with mirror ${mirror_array[1]} and" \
		      "${mirror_array[-1]} should fail when stale components exist" ||
				true
}
run_test 42 "lfs mirror verify"

# inactivate one OST && write && restore the OST
write_file_43() {
	local file=$1
	local ost=$2
	local PARAM="osp.$(ostname_from_index $ost)-osc-M*.active"
	local wait

	wait=$(do_facet $SINGLEMDS \
		"$LCTL get_param -n lod.*MDT0000-*.qos_maxage")
	wait=${wait%%[^0-9]*}

	echo "  **deactivate OST$ost, waiting for $((wait*2+2)) seconds"
	$(do_facet $SINGLEMDS "$LCTL set_param -n $PARAM 0")
	# lod_qos_statfs_update needs 2*$wait seconds to refresh targets statfs
	sleep $(($wait * 2 + 2))
	echo "  **write $file"
	dd if=/dev/zero of=$file bs=1M count=1 || error "write $file failed"
	echo "  **restore activating OST$ost, waiting for $((wait*2+2)) seconds"
	$(do_facet $SINGLEMDS "$LCTL set_param -n $PARAM 1")
	sleep $((wait * 2 + 2))

	local flags=$($LFS getstripe -v $file | awk '/lcm_flags:/ { print $2 }')
	[ $flags = wp ] || error "file mirror state $flags != wp"
}

test_43a() {
	[ $OSTCOUNT -lt 3 ] && skip "needs >= 3 OSTs" && return

	local tf=$DIR/$tfile
	local flags

	stack_trap "rm -f $tf"

	##   mirror 0  ost (0, 1)
	##   mirror 1  ost (1, 2)
	##   mirror 2  ost (2, 0)
	$LFS mirror create -N -Eeof -c2 -o0,1 -N -Eeof -c2 -o1,2 \
		-N -Eeof -c2 -o2,0 $tf ||
		error "create 3 mirrors file $tf failed"

	################## OST0 ###########################################
	write_file_43 $tf 0
	echo "  **verify components"
	verify_comp_attr lcme_flags $tf 0x10001 init,stale
	verify_comp_attr lcme_flags $tf 0x20002 init
	verify_comp_attr lcme_flags $tf 0x30003 init,stale

	# resync
	echo "  **resync $tf"
	$LFS mirror resync $tf
	flags=$($LFS getstripe -v $tf | awk '/lcm_flags:/ { print $2 }')
	[ $flags = ro ] || error "file mirror state $flags != ro"

	################## OST1 ###########################################
	write_file_43 $tf 1
	echo "  **verify components"
	verify_comp_attr lcme_flags $tf 0x10001 init,stale
	verify_comp_attr lcme_flags $tf 0x20002 init,stale
	verify_comp_attr lcme_flags $tf 0x30003 init

	# resync
	echo "  **resync $tf"
	$LFS mirror resync $tf
	flags=$($LFS getstripe -v $tf | awk '/lcm_flags:/ { print $2 }')
	[ $flags = ro ] || error "file mirror state $flags != ro"

	################## OST2 ###########################################
	write_file_43 $tf 2
	echo "  **verify components"
	verify_comp_attr lcme_flags $tf 0x10001 init
	verify_comp_attr lcme_flags $tf 0x20002 init,stale
	verify_comp_attr lcme_flags $tf 0x30003 init,stale
}
run_test 43a "mirror pick on write"

test_43b() {
	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	rm -f $tf
	stack_trap "rm -rf $tf"

	# create 3 mirrors FLR file, the first 2 mirrors are preferred
	$LFS setstripe -N -Eeof --flags=prefer -N -Eeof --flags=prefer \
		-N -Eeof $tf || error "create 3 mirrors file $tf failed"
	verify_flr_state $tf "ro"

	echo " ** write to $tf"
	dd if=/dev/zero of=$tf bs=1M count=1 || error "write $tf failed"
	verify_flr_state $tf "wp"

	echo " ** resync $tf"
	$LFS mirror resync $tf || error "resync $tf failed"
	verify_flr_state $tf "ro"
}
run_test 43b "allow writing to multiple preferred mirror file"

test_44a() {
	[ $MDSCOUNT -lt 2 ] && skip "needs >= 2 MDTs" && return
	rm -rf $DIR/$tdir
	rm -rf $DIR/$tdir-1
	local tf=$DIR/$tdir/$tfile
	local tf1=$DIR/$tdir-1/$tfile-1

	stack_trap "rm -rf $tf $tf1"

	$LFS setdirstripe -i 0 -c 1 $DIR/$tdir ||
		error "create directory failed"
	$LFS setdirstripe -i 1 -c 1 $DIR/$tdir-1 ||
		error "create remote directory failed"
	rm -f $tf $tf1 $tf.mirror~2
	# create file with 4 mirrors
	$LFS mirror create -N -E 2M -S 1M -E 4M -E -1 \
			   -N -E 1M -E 2M -E 3M -E -1 -N2 $tf ||
		error "create PFLR file $tf failed"

	# file should be in ro status
	verify_flr_state $tf "ro"

	# write data in [0, 3M)
	dd if=/dev/urandom of=$tf bs=1M count=3 conv=notrunc ||
		error "writing $tf failed"
	verify_flr_state $tf "wp"

	# split mirror 1
	$LFS mirror split --mirror-id 1 -f $tf1 $tf ||
		error "split to $tf1 failed"

	local idx0=$($LFS getstripe -m $tf)
	local idx1=$($LFS getstripe -m $tf1)

	[[ x$idx0 == x0 ]] || error "$tf is not on MDT0"
	[[ x$idx1 == x1 ]] || error "$tf1 is not on MDT1"

	# verify mirror count
	verify_mirror_count $tf 3
	verify_mirror_count $tf1 1

	$LFS mirror split --mirror-id 2 $tf ||
		error "split mirror 2 failed"

	verify_mirror_count $tf 2
	verify_mirror_count $tf.mirror~2 1

	$LFS setstripe --comp-set -I 0x30008 --comp-flags=stale $tf ||
		error "setting stale flag on component 0x30008 failed"

	# allow destroying the last non-stale mirror
	$LFS mirror split --mirror-id 4 -d $tf > /dev/null 2>&1 ||
		error "destroying mirror 4 failed"
	verify_mirror_count $tf 1

	# verify splitted file contains the same content as the orig file does
	diff $tf $tf1 || error "splited file $tf1 diffs from $tf"
	diff $tf $tf.mirror~2 ||
		error "splited file $tf.mirror~2 diffs from $tf"
}
run_test 44a "lfs mirror split check"

test_44b() {
	(( $MDS1_VERSION >= $(version_code 2.14.56) )) ||
		skip "Need MDS version at least 2.14.56"

	rm -rf $DIR/$tdir
	local tf=$DIR/$tdir/$tfile

	mkdir -p $DIR/$tdir || error "create directory failed"

	echo XXX > $tf

	# create 2 mirrors file
	$LFS mirror extend -N -c1 $tf

	echo YYY > $tf

	verify_flr_state $tf "wp"

	local str=$(cat $tf)

	[[ $str == "YYY" ]] || error "$tf content is not YYY"

	# get the non-stale mirror id
	local ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' |
			tr '\n' ' '))
	local mirror_ids=($($LFS getstripe $tf |
			awk '/lcme_mirror_id/{print $2}' | tr '\n' ' '))
	for ((i = 0; i < 2; i++)); do
		$LFS getstripe -I${ids[$i]} --component-flags $tf |
			grep stale > /dev/null || break
	done

	[[ $i -ge 2 ]] && ( $LFS getstripe $tf; error "no stale mirror" )

	$LFS getstripe $tf

	# split the updated mirror
	echo "split mirror_id ${mirror_ids[$i]} id ${ids[$i]}"
	$LFS mirror split --mirror-id=${mirror_ids[$i]} $tf &> /dev/null ||
		error "split --mirror-id=${mirror_ids[$i]} $tf should succeed"

	i=$(( 1 - i ))
	# split the stale mirror
	$LFS getstripe $tf
	echo "split mirror_id ${mirror_ids[$i]} id ${ids[$i]}"
	$LFS mirror split --mirror-id=${mirror_ids[$i]} -d $tf &&
		error "Should fail due to only one mirror now"

	echo "make sure there's no stale comp in the file"
	# make sure there's no stale comp in the file
	$LFS getstripe $tf | awk '/lcme_flags/{print $2}' | grep stale &&
		( $LFS getstripe $tf; error "stale mirror file" )

	str=$(cat $tf)
	[[ $str == "YYY" ]] ||
		( cat $tf; error "$tf content is not YYY after split" )
}
run_test 44b "mirror split does not create stale file"

test_44c() {
	local tf=$DIR/$tdir/$tfile

	stack_trap "rm -f $tf"

	[ $MDS1_VERSION -ge $(version_code 2.14.52) ] ||
		skip "Need MDS version at least 2.14.52"

	[ "$FSTYPE" != "zfs" ] || skip "ZFS file's block number is not accurate"

	mkdir -p $DIR/$tdir || error "create directroy failed"

	dd if=/dev/zero of=$tf bs=1M count=10 || error "dd write $tfile failed"
	sync
	block1=$(( $(stat -c "%b*%B" $tf) ))
	echo " ** before mirror ops, file blocks=$((block1/1024)) KiB"

	$LFS mirror extend -N2 -c1 $tf || error "mirror extend $tfile failed"
	sync
	block2=$(( $(stat -c "%b*%B" $tf) ))
	echo " ** after mirror extend, file blocks=$((block2/1024)) KiB"

	$LFS mirror split -d --mirror-id=2 $tf ||
		error "mirror split $tfile failed"
	$LFS mirror split -d --mirror-id=3 $tf ||
		error "mirror split $tfile failed"
	sync
	lfs getsom $tf
	block3=$(( $(stat -c "%b*%B" $tf) ))
	echo " ** after mirror split, file blocks=$((block3/1024)) KiB"

	[[ $block1 -eq $block3 ]] ||
		error "mirror split does not reduce block# $block3 != $block1"
}
run_test 44c "lfs mirror split reduces block size of a file"

test_44d() {
	local tf=$DIR/$tdir/$tfile
	local size1
	local size2
	local size3
	local size4

	stack_trap "rm -f $tf"

	mkdir -p $DIR/$tdir || error "create directroy failed"

	dd if=/dev/zero of=$tf bs=1M count=10 || error "dd write $tfile failed"
	sync
	size1=$(stat -c "%s" $tf)
	echo " ** before mirror ops, file size=$size1"

	$LFS mirror extend -N2 -c1 $tf || error "mirror extend $tfile failed"
	sync
	size2=$(stat -c "%s" $tf)
	echo " ** after mirror extend, file size=$size2"

	(($size1 == $size2)) ||
		error "mirror extend should not change size, before: $size1, after $size2"

	$LFS mirror split -d --mirror-id=2 $tf ||
		error "mirror split $tfile failed"

	size2=$(stat -c "%s" $tf)
	echo " ** after mirror split, file size=$size2"
	(($size1 == $size2)) ||
		error "mirror split should not change size, before: $size1, after $size2"

	# Remount client to clear cached size information
	remount_client $MOUNT
	size2=$(stat -c "%s" $tf)
	echo " ** after mirror split & remount, file size=$size2"
	(($size1 == $size2)) ||
		error "mirror extend should not change size, before: $size1, after $size2"

}
run_test 44d "lfs mirror split does not break size"

test_44e() {
	local tf=$DIR/$tdir/$tfile
	local p="$TMP/$TESTSUITE-$TESTNAME.parameters"
	local size1
	local size2

	test_mkdir $DIR/$tdir
	(( $MDS1_VERSION >= $(version_code v2_15_50-155-ga3f1c4622a) )) ||
		skip "Need MDS version >= 2.15.50.155 for SOM tunable"

	$LFS mirror create -N2 $tf || error "create mirrored file $tf failed"

	# Disable xattr caching so we can repeatedly check SOM with lfs getsom
	$LCTL set_param llite.*.xattr_cache=0
	stack_trap "$LCTL set_param llite.*.xattr_cache=1"
	stack_trap "rm -rf $tf"

	dd if=/dev/zero of=$tf bs=1M count=10 || error "dd write $tfile failed"
	sync
	size1=$(stat -c "%s" $tf)
	echo " ** before mirror resync, file size=$size1"

	$LFS mirror resync $tf || error "mirror resync file $tf failed"
	size1=$(stat -c "%s" $tf)
	size2=$($LFS getsom -s $tf)

	$LFS getsom $tf

	((size1 == size2)) ||
		error "mirrored file with strict SOM $size1 != no SOM $size2"

	# Remount client to clear cached size information
	remount_client $MOUNT

	save_lustre_params $(get_facets MDS) mdt.*MDT*.enable_strict_som > $p
	stack_trap "restore_lustre_params < $p; rm -f $p"
	local mds_facet=mds$(($($LFS getstripe -m $tf) + 1))

	do_facet $mds_facet $LCTL set_param mdt.*MDT*.enable_strict_som=0

	size2=$(stat -c "%s" $tf)
	# 'getsom' here is just for debugging
	$LFS getsom $tf

	(( size2 == size1 )) ||
		error "mirror file with SOM disabled, SOM size $size2 != $size1"
}
run_test 44e "basic FLR SOM tests + disable SOM"

test_44f() {
	local tf=$DIR/$tdir/$tfile
	local count=40
	local nofile=30
	local files
	local i

	mkdir -p $DIR/$tdir || error "create directory failed"
	stack_trap "rm -rf $DIR/$tdir"

	for ((i = 0; i < count; i++)); do
		$LFS mirror create -N -c1 -N -c1 $tf.$i ||
			error "create mirrored file $tf.$i failed"
	done
	files=$(seq -f "$tf.%.0f" 0 $((count - 1)))

	# The victim file descriptor was only closed for 'lfs mirror delete',
	# which reuses the descriptor of the file being split, so every other
	# split leaked one. Splitting a batch of files in a single command
	# then ran out of descriptors partway through.
	(ulimit -n $nofile; $LFS mirror split --mirror-id 2 $files) ||
		error "mirror split of $count files failed"

	for ((i = 0; i < count; i++)); do
		verify_mirror_count $tf.$i 1
		[[ -f $tf.$i.mirror~2 ]] ||
			error "split of $tf.$i created no victim file"
	done

	# A split that cannot create its victim file must report the failure
	# rather than returning success, and must leave the source alone.
	$LFS mirror create -N -c1 -N -c1 $tf.src ||
		error "create mirrored file $tf.src failed"
	touch $tf.victim || error "create $tf.victim failed"
	$LFS mirror split --mirror-id 2 -f $tf.victim $tf.src &&
		error "split onto an existing victim file should fail"
	verify_mirror_count $tf.src 2
}
run_test 44f "lfs mirror split does not leak the victim file descriptor"

test_44i() {
	local tf=$DIR/$tdir/$tfile
	local blocks

	(( $MDS1_VERSION >= $(version_code v2_15_50-155-ga3f1c4622a) )) ||
		skip "Need MDS version >= 2.15.50.155 for SOM tunable"

	test_mkdir $DIR/$tdir
	$LFS mirror create -N2 $tf || error "create mirrored file $tf failed"
	stack_trap "rm -f $tf"
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=fsync ||
		error "dd write $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"

	# cache the strict SOM size and blocks with the MDS UPDATE lock
	stat $tf > /dev/null || error "stat $tf failed"

	# the write revokes the UPDATE lock, so the strict SOM blocks must
	# not be trusted at fdatasync(), and close() sends the new blocks
	dd if=/dev/urandom of=$tf bs=1M count=3 seek=1 conv=notrunc,fdatasync ||
		error "dd extend $tf failed"
	$LFS getsom $tf
	blocks=$($LFS getsom -b $tf)
	(( blocks >= 4 * 1024 * 1024 / 512 )) ||
		error "SOM blocks $blocks after writing 4MiB, stale strict SOM?"
}
run_test 44i "strict SOM is not trusted after the file is written"

test_44j() {
	local tf=$DIR/$tdir/$tfile
	local size1
	local size2

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $tf"
	$LFS mirror create -N2 $tf || error "create mirrored file $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=3 conv=fsync ||
		error "write $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	size1=$(stat -c %s $tf)
	(( 0x$($LFS getsom -f $tf) & 0x1 )) ||
		skip "MDS did not set strict SOM on $tf"

	# Remount to drop the stripe attributes cached on this client, so
	# only the strict SOM size from the MDS is valid in the inode.
	remount_client $MOUNT
	$MULTIOP $tf oyc || error "fsync $tf failed"
	size2=$(stat -c %s $tf)
	(( size2 == size1 )) || error "size $size2 != $size1 after fsync"
}
run_test 44j "flush does not shrink a strict SOM size"

test_45() {
	[ $OSTCOUNT -lt 2 ] && skip "needs >= 2 OSTs"

	local file=$DIR/$tdir/$tfile
	local dir=$DIR/$tdir/$dir
	local temp=$DIR/$tdir/template
	rm -rf $DIR/$tdir
	test_mkdir $DIR/$tdir

	$LFS setstripe -N -E1m -S1m -c2 -o0,1 -E2m -Eeof -N -E4m -Eeof \
		-N -E3m -S1m -Eeof -N -E8m -Eeof $file ||
			error "Create $file failed"

	verify_yaml_layout $file $file.copy $temp "1. FLR file"
	rm -f $file $file.copy

	$LFS setstripe -N -E1m -S1m -c2 -o0,1 -E2m -Eeof -N -E4m -Eeof \
		-N -E3m -S1m -Eeof -N -E8m --flags=prefer -Eeof $file ||
			error "Create $file failed"

	verify_yaml_layout $file $file.copy $temp "2. FLR file with flags"
}
run_test 45 "Verify setstripe/getstripe with YAML with FLR file"

verify_46() {
	local src=$1
	local dst=$2
	local msg_prefix=$3

	$LFS setstripe --copy=$src $dst || error "setstripe $dst failed"

	local layout1=$(SKIP_INDEX=yes get_layout_param $src)
	local layout2=$(SKIP_INDEX=yes get_layout_param $dst)
	# compare their layout info
	[ "$layout1" == "$layout2" ] ||
		error "$msg_prefix $src <=> $dst layouts are not equal"
}

test_46() {
	[ $OSTCOUNT -lt 2 ] && skip "needs >= 2 OSTs" && return

	local file=$DIR/$tdir/$tfile
	test_mkdir $DIR/$tdir

	########################### 1. PFL file #############################
	echo "  ** 1. PFL file"
	rm -f $file
	$LFS setstripe -E1m -S 1M -c2 -o0,1 -E2m -c2 -E3m -o1,0 -E4m -c1 -E-1 \
		$file || error "1. Create PFL $file failed"

	rm -f $file.copy
	verify_46 $file $file.copy "1. PFL file"

	########################### 2. plain file ###########################
	echo "  ** 2. plain file"
	rm -f $file
	$LFS setstripe -c2 -o0,1 -i1 $file ||
		error "2. Create plain $file failed"

	rm -f $file.copy
	verify_46 $file $file.copy "2. plain file"

	########################### 3. FLR file #############################
	echo "  ** 3. FLR file"
	rm -f $file
	$LFS setstripe -N -E1m -S 1M -c2 -o0,1 -E4m -c1 -Eeof -N -E16m -Eeof \
		$file || error "3. Create FLR $file failed"

	rm -f $file.copy
	verify_46 $file $file.copy "3. FLR file"

	local dir=$DIR/$tdir/dir
	########################### 4. PFL dir ##############################
	echo "  ** 4. PFL dir"
	test_mkdir $dir
	$LFS setstripe -E1m -S 1M -c2 -E2m -c1 -E-1 $dir ||
		error "4. setstripe PFL $dir failed"

	test_mkdir $dir.copy
	verify_46 $dir $dir.copy "4. PFL dir"

	########################### 5. plain dir ############################
	echo "  ** 5. plain dir"
	$LFS setstripe -c2 -i-1 $dir || error "5. setstripe plain $dir failed"

	verify_46 $dir $dir.copy "5. plain dir"

	########################### 6. FLR dir ##############################
	echo "  ** 6. FLR dir"
	$LFS setstripe -N -E1m -S 1M -c2 -E2m -c1 -Eeof -N -E4m -Eeof $dir ||
		error "6. setstripe FLR $dir failed"

	verify_46 $dir $dir.copy "6. FLR dir"

	(( $MDS1_VERSION >= $(version_code 2.13.53.205) )) ||
		echo "server version $MDS1_VERSION does not support SEL" &&
		return 0

	########################### 7. SEL file ##############################
	echo "  ** 7. SEL file"
	rm -f $file
	$LFS setstripe -E256M -S 1M -c2 -o0,1 -z 64M -E-1 -o1,0 -z 128M \
		$file || error "Create $file failed"

	rm -f $file.copy
	verify_46 $file $file.copy "7. SEL file"

	########################### 8. SEL dir ##############################
	echo "  ** 8. SEL dir"
	$LFS setstripe -E256M -S 1M -c2 -z 64M -E-1 -z 128M \
		$dir || error "setstripe $dir failed"

	verify_46 $dir $dir.copy "8. SEL dir"

	########################### 9. FLR SEL file ##########################
	echo "  ** 9. FLR SEL file"
	rm -f $file
	$LFS setstripe -N -E256M -c2 -z 64M -E-1 -z 128M \
		-N -E1G -c4 -z128M -E-1 -z256M $file || error "Create $file failed"

	rm -f $file.copy
	verify_46 $file $file.copy "9. SEL file"

	########################### 10. FLR SEL dir #########################
	echo "  ** 10. FLR SEL dir"
	$LFS setstripe -N -E256M -c2 -z 64M -E-1 -z 128M \
		-N -E1G -c4 -z128M -E-1 -z256M $dir || error "Create $file failed"

	verify_46 $dir $dir.copy "10. SEL dir"
}
run_test 46 "Verify setstripe --copy option"

test_47() {
	[ $OSTCOUNT -lt 3 ] && skip "needs >= 3 OSTs" && return

	local file=$DIR/$tdir/$tfile
	local ids
	local ost
	local osts

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $file"

	# test case 1:
	rm -f $file
	# mirror1: [comp0]ost0,    [comp1]ost1 and ost2
	# mirror2: [comp2]    ,    [comp3] should not use ost1 or ost2
	$LFS mirror create -N -E2m -c1 -o0 --flags=prefer -Eeof -c2 -o1,2 \
		-N -E2m -c1 -Eeof -c1 $file || error "create FLR $file failed"
	ids=($($LFS getstripe $file | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	dd if=/dev/zero of=$file bs=1M count=3 || error "dd $file failed"
	$LFS mirror resync $file || error "resync $file failed"

	ost=$($LFS getstripe -I${ids[2]} $file | awk '/l_ost_idx/{print $5}')
	if [[ x$ost == "x0," ]]; then
		$LFS getstripe $file
		error "component ${ids[2]} objects allocated on $ost " \
		      "shouldn't on OST0"
	fi

	ost=$($LFS getstripe -I${ids[3]} $file | awk '/l_ost_idx/{print $5}')
	if [[ x$ost == "x1," || x$ost == "x2," ]]; then
		$LFS getstripe $file
		error "component ${ids[3]} objects allocated on $ost " \
		      "shouldn't on OST1 or on OST2"
	fi

	## test case 2:
	rm -f $file
	# mirror1: [comp0]    [comp1]
	# mirror2: [comp2]    [comp3]
	# mirror3: [comp4]    [comp5]
	# mirror4: [comp6]    [comp7]
	$LFS mirror create -N4 -E1m -c1 -Eeof -c1 $file ||
		error "create FLR $file failed"
	ids=($($LFS getstripe $file | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	dd if=/dev/zero of=$file bs=1M count=3 || error "dd $file failed"
	$LFS mirror resync $file || error "resync $file failed"

	for ((i = 0; i < 6; i++)); do
		osts[$i]=$($LFS getstripe -I${ids[$i]} $file |
			awk '/l_ost_idx/{print $5}')
	done
	# comp[0],comp[2],comp[4] should use different osts
	if [[ ${osts[0]} == ${osts[2]} || ${osts[0]} == ${osts[4]} ||
	      ${osts[2]} == ${osts[4]} ]]; then
		$LFS getstripe $file
		error "component ${ids[0]}, ${ids[2]}, ${ids[4]} have objects "\
		      "allocated on duplicated OSTs"
	fi
	# comp[1],comp[3],comp[5] should use different osts
	if [[ ${osts[1]} == ${osts[3]} || ${osts[1]} == ${osts[5]} ||
	      ${osts[3]} == ${osts[5]} ]]; then
		$LFS getstripe $file
		error "component ${ids[1]}, ${ids[3]}, ${ids[5]} have objects "\
		      "allocated on duplicated OSTs"
	fi

	return 0
}
run_test 47 "Verify mirror obj alloc"

test_48() {
	[ $MDS1_VERSION -lt $(version_code 2.11.55) ] &&
		skip "Need MDS version at least 2.11.55"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	echo " ** create 2 mirrors FLR file $tf"
	$LFS mirror create -N -E2M -Eeof --flags prefer \
			   -N -E1M -Eeof $tf ||
		error "create FLR file $tf failed"

	echo " ** write it"
	dd if=/dev/urandom of=$tf bs=1M count=3 || error "write $tf failed"
	verify_flr_state $tf "wp"

	local sum0=$(md5sum < $tf)

	echo " ** resync the file"
	$LFS mirror resync $tf

	echo " ** snapshot mirror 2"
	$LFS setstripe --comp-set -I 0x20003 --comp-flags=nosync $tf

	echo " ** write it again"
	dd if=/dev/urandom of=$tf bs=1M count=3 || error "write $tf failed"
	echo " ** resync it again"
	$LFS mirror resync $tf

	verify_flr_state $tf "wp"
	verify_comp_attr lcme_flags $tf 0x20003 nosync,stale

	local sum1=$($LFS mirror read -N1 $tf | md5sum)
	local sum2=$($LFS mirror read -N2 $tf | md5sum)

	echo " ** verify mirror 2 doesn't change"
	echo "original checksum: $sum0"
	echo "mirror 1 checksum: $sum1"
	echo "mirror 2 checksum: $sum2"
	[[ $sum0 = $sum2 ]] ||
		error "original checksum: $sum0, mirror 2 checksum: $sum2"
	echo " ** mirror 2 stripe info"
	$LFS getstripe -v --mirror-index=2 $tf

	echo " ** resync mirror 2"
	$LFS mirror resync --only 2 $tf

	verify_flr_state $tf "ro"
	verify_comp_attr lcme_flags $tf 0x20003 nosync,^stale

	sum1=$($LFS mirror read -N1 $tf | md5sum)
	sum2=$($LFS mirror read -N2 $tf | md5sum)

	echo " ** verify mirror 2 resync-ed"
	echo "original checksum: $sum0"
	echo "mirror 1 checksum: $sum1"
	echo "mirror 2 checksum: $sum2"
	[[ $sum1 = $sum2 ]] ||
		error "mirror 1 checksum: $sum1, mirror 2 checksum: $sum2"
	echo " ** mirror 2 stripe info"
	$LFS getstripe -v --mirror-index=2 $tf
}
run_test 48 "Verify snapshot mirror"

OLDIFS="$IFS"
cleanup_49() {
	trap 0
	IFS="$OLDIFS"
}

test_49a() {
	(( "$OSTCOUNT" >= "2" )) || skip "needs >= 2 OSTs"
	local filefrag_op=$(filefrag -l 2>&1 | grep "invalid option")
	[[ -z "$filefrag_op" ]] || skip_env "filefrag missing logical ordering"
	[[ "$ost1_FSTYPE" != "zfs" ]] ||
		skip "LU-1941: FIEMAP unimplemented on ZFS"

	trap cleanup_49 EXIT RETURN

	local file=$DIR/$tfile

	$LFS setstripe -N -E eof -c1 -o1 -N -E eof -c1 -o0 $file ||
		error "setstripe on $file"
	stack_trap "rm -f $file"

	dd if=/dev/zero of=$file bs=1M count=1 || error "dd failed for $file"
	$LFS mirror resync $file

	filefrag -ves $file || error "filefrag $file failed"
	filefrag_op=$(filefrag -ve -k $file |
		      sed -n '/ext:/,/found/{/ext:/d; /found/d; p}')

#Filesystem type is: bd00bd0
#File size of /mnt/lustre/f49a.sanity-flr is 1048576 (1024 blocks of 1024 bytes)
# ext:     device_logical:        physical_offset: length:  dev: flags:
#   0:        0..    1023:    1572864..   1573887:   1024: 0001: net,eof
#   1:        0..    1023:    1572864..   1573887:   1024: 0000: last,net,eof
#/mnt/lustre/f49a.sanity-flr: 2 extents found

	last_lun=$(echo $filefrag_op | cut -d: -f5)
	IFS=$'\n'
	tot_len=0
	num_luns=1
	for line in $filefrag_op; do
		frag_lun=$(echo $line | cut -d: -f5)
		ext_len=$(echo $line | cut -d: -f4)
		if [[ "$frag_lun" != "$last_lun" ]]; then
			if (( tot_len != 1024 )); then
				cleanup_49
				error "$file: OST$last_lun $tot_len != 1024"
			else
				(( num_luns += 1 ))
				tot_len=0
			fi
		fi
		(( tot_len += ext_len ))
		last_lun=$frag_lun
	done
	if (( num_luns != 2 || tot_len != 1024 )); then
		cleanup_49
		error "$file: $num_luns != 2, $tot_len != 1024 on OST$last_lun"
	fi

	echo "FIEMAP on $file succeeded"
}
run_test 49a "FIEMAP upon FLR file"

test_50A() {	# EX-2179
	mkdir -p $DIR/$tdir

	local file=$DIR/$tdir/$tfile

	$LFS setstripe -c1 -i0 $file || error "setstripe $file failed"

	$LFS mirror extend -N -c1 -i1 $file ||
		error "extending mirror for $file failed"

	local olv=$($LFS getstripe $file | awk '/lcm_layout_gen/{print $2}')

	fail mds1

	$LFS mirror split -d --mirror-id=1 $file || error "split $file failed"

	local flv=$($LFS getstripe $file | awk '/lcm_layout_gen/{print $2}')

	echo "$file layout generation from $olv to $flv"
	(( $flv != ($olv + 1) )) &&
		error "split does not increase layout gen from $olv to $flv"

	dd if=/dev/zero of=$file bs=1M count=1 || error "write $file failed"

	$LFS getstripe -v $file || error "getstripe $file failed"
}
run_test 50A "mirror split update layout generation"

test_50a() {
	$LCTL get_param osc.*.import | grep -q 'connect_flags:.*seek' ||
		skip "OST does not support SEEK_HOLE"
	[ "$FSTYPE" != "zfs" ] ||
		skip "lseek for ZFS is not accurate if obj is not committed"
	(( OST1_VERSION >= $(version_code 2.15.58) )) ||
		skip "Need OST version at least 2.15.58 for unaligned DIO"

	local file=$DIR/$tdir/$tfile
	local offset
	local sum1
	local sum2
	local blocks

	mkdir -p $DIR/$tdir

	echo " ** create striped file $file"
	$LFS setstripe -E 1M -c1 -S 1M -E eof -c2 -S1M $file ||
		error "cannot create file with PFL layout"
	echo " ** write 1st data chunk at 1M boundary"
	dd if=/dev/urandom of=$file bs=1k count=20 seek=1021 ||
		error "cannot write data at 1M boundary"
	echo " ** write 2nd data chunk at 2M boundary"
	dd if=/dev/urandom of=$file bs=1k count=20 seek=2041 ||
		error "cannot write data at 2M boundary"
	echo " ** create hole at the file end"
	$TRUNCATE $file 3700000 || error "truncate fails"

	echo " ** verify sparseness"
	offset=$(lseek_test -d 1000 $file)
	echo "    first data offset: $offset"
	[[ $offset == 1000 ]] &&
		error "src: data is not expected at offset $offset"
	offset=$(lseek_test -l 3500000 $file)
	echo "    hole at the end: $offset"
	[[ $offset == 3500000 ]] ||
		error "src: hole is expected at offset $offset"

	echo " ** extend the file with new mirror"
	# migrate_copy_data() is used
	$LFS mirror extend -N -E 2M -S 1M -E 1G -S 2M -E eof $file ||
		error "cannot create mirror"
	$LFS getstripe $file | grep lcme_flags | grep stale > /dev/null &&
		error "$file still has stale component"

	# check migrate_data_copy() was correct
	sum_1=$($LFS mirror read -N 1 $file | md5sum)
	sum_2=$($LFS mirror read -N 2 $file | md5sum)
	[[ $sum_1 == $sum_2 ]] ||
		error "data mismatch: \'$sum_1\' vs. \'$sum_2\'"

	# stale first mirror
	$LFS setstripe --comp-set -I0x10001 --comp-flags=stale $file
	$LFS setstripe --comp-set -I0x10002 --comp-flags=stale $file

	echo " ** verify mirror #2 sparseness"
	offset=$(lseek_test -d 1000 $file)
	echo "    first data offset: $offset"
	[[ $offset == 1000 ]] &&
		error "dst: data is not expected at offset $offset"
	offset=$(lseek_test -l 3500000 $file)
	echo "    hole at the end: $offset"
	[[ $offset == 3500000 ]] ||
		error "dst: hole is expected at offset $offset"

	echo " ** copy mirror #2 to mirror #1"
	$LFS mirror copy -i 2 -o 1 $file || error "mirror copy fails"
	$LFS getstripe $file | grep lcme_flags | grep stale > /dev/null &&
		error "$file still has stale component"

	# check llapi_mirror_copy_many correctness
	sum_1=$($LFS mirror read -N 1 $file | md5sum)
	sum_2=$($LFS mirror read -N 2 $file | md5sum)
	[[ $sum_1 == $sum_2 ]] ||
		error "data mismatch: \'$sum_1\' vs. \'$sum_2\'"

	# stale 1st component of mirror #2 before lseek call
	$LFS setstripe --comp-set -I0x20001 --comp-flags=stale $file

	echo " ** verify mirror #1 sparseness again"
	offset=$(lseek_test -d 1000 $file)
	echo "    first data offset: $offset"
	[[ $offset == 1000 ]] &&
		error "dst: data is not expected at offset $offset"
	offset=$(lseek_test -l 3500000 $file)
	echo "    hole at the end: $offset"
	[[ $offset == 3500000 ]] ||
		error "dst: hole is expected at offset $offset"

	cancel_lru_locks osc

	blocks=$(stat -c%b $file)
	echo " ** final consumed blocks: $blocks"
	# for 3.5Mb file consumes ~6000 blocks, use 1000 to check
	# that file is still sparse
	(( blocks < 1000 )) ||
		error "Mirrored file consumes $blocks blocks"
}
run_test 50a "mirror extend/copy preserves sparseness"

test_50b() {
	$LCTL get_param osc.*.import | grep -q 'connect_flags:.*seek' ||
		skip "OST does not support SEEK_HOLE"
	[ "$FSTYPE" != "zfs" ] ||
		skip "lseek for ZFS is not accurate if obj is not committed"

	local file=$DIR/$tdir/$tfile
	local offset
	local sum1
	local sum2
	local blocks

	mkdir -p $DIR/$tdir
	stack_trap "rm -f $file"

	echo " ** create mirrored file $file"
	$LFS mirror create -N -E1M -c1 -S1M -E eof \
		-N -E2M -S1M -E eof -S2M $file ||
		error "cannot create mirrored file"
	echo " ** write data chunk at 1M boundary"
	dd if=/dev/urandom of=$file bs=1k count=20 seek=1021 ||
		error "cannot write data at 1M boundary"
	echo " ** create hole at the file end"
	$TRUNCATE $file 3700000 || error "truncate fails"

	echo " ** verify sparseness"
	offset=$(lseek_test -d 1000 $file)
	echo "    first data offset: $offset"
	[[ $offset == 1000 ]] &&
		error "src: data is not expected at offset $offset"
	offset=$(lseek_test -l 3500000 $file)
	echo "    hole at the end: $offset"
	[[ $offset == 3500000 ]] ||
		error "src: hole is expected at 3500000"

	echo " ** resync mirror #2 to mirror #1"
	$LFS mirror resync $file

	# check llapi_mirror_copy_many correctness
	sum_1=$($LFS mirror read -N 1 $file | md5sum)
	sum_2=$($LFS mirror read -N 2 $file | md5sum)
	[[ $sum_1 == $sum_2 ]] ||
		error "data mismatch: \'$sum_1\' vs. \'$sum_2\'"

	cancel_lru_locks osc

	blocks=$(stat -c%b $file)
	echo " ** consumed blocks: $blocks"
	# without full punch() support the first component can be not sparse
	# but the last one should be, so file should use far fewer blocks
	(( blocks < 5000 )) ||
		error "Mirrored file consumes $blocks blocks"

	# stale first component in mirror #1
	$LFS setstripe --comp-set -I0x10001 --comp-flags=stale,nosync $file
	echo " ** truncate file down"
	$TRUNCATE $file 0
	echo " ** write data chunk at 2M boundary"
	dd if=/dev/urandom of=$file bs=1k count=20 seek=2041 conv=notrunc ||
		error "cannot write data at 2M boundary"
	echo " ** resync mirror #2 to mirror #1 with nosync 1st component"
	$LFS mirror resync $file || error "mirror rsync fails"
	# first component is still stale
	$LFS getstripe $file | grep 'lcme_flags:.*stale' > /dev/null ||
		error "$file still has no stale component"
	echo " ** resync mirror #2 to mirror #1 again"
	$LFS setstripe --comp-set -I0x10001 --comp-flags=stale,^nosync $file
	$LFS mirror resync $file || error "mirror rsync fails"
	$LFS getstripe $file | grep 'lcme_flags:.*stale' > /dev/null &&
		error "$file still has stale component"

	# check llapi_mirror_copy_many correctness
	sum_1=$($LFS mirror read -N 1 $file | md5sum)
	sum_2=$($LFS mirror read -N 2 $file | md5sum)
	[[ $sum_1 == $sum_2 ]] ||
		error "data mismatch: \'$sum_1\' vs. \'$sum_2\'"

	cancel_lru_locks osc

	blocks=$(stat -c%b $file)
	echo " ** final consumed blocks: $blocks"
	# while the first component can lose sparseness, the last one should
	# not, so whole file should still use far fewer blocks in total
	(( blocks < 3000 )) ||
		error "Mirrored file consumes $blocks blocks"
}
run_test 50b "mirror rsync handles sparseness"

test_50c() {
	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir

	$LFS setstripe -N2 -c-1 $tf || error "create FLR $tf failed"
	verify_flr_state $tf "ro"

	if [[ "$FSTYPE" == "ldiskfs" ]]; then
		# ZFS does not support fallocate for now
		out=$(fallocate -p -o 1MiB -l 1MiB $tf 2>&1) ||
			skip_eopnotsupp "$out|punch hole in $tf failed"
		verify_flr_state $tf "wp"
	fi

	dd if=/dev/zero of=$tf bs=4096 count=4 || error "write $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	verify_flr_state $tf "ro"

	$MULTIOP $tf OSMWUc || error "$MULTIOP $tf failed"
	verify_flr_state $tf "wp"
}
run_test 50c "punch_hole/mmap_write stale other mirrors"

test_50d() {
	$LCTL get_param osc.*.import | grep -q 'connect_flags:.*seek' ||
		skip "OST does not support SEEK_HOLE"
	[ "$FSTYPE" != "zfs" ] ||
		skip "lseek for ZFS is not accurate if obj is not committed"

	local file=$DIR/$tdir/$tfile
	local offset
	local prt
	local rc

	mkdir -p $DIR/$tdir

	echo " ** create mirrored file $file"
	$LFS mirror create -N -E1M -c1 -S1M -E eof \
		-N -E2M -S1M -E eof -S2M $file ||
		error "cannot create mirrored file"
	echo " ** write data chunk at 1M boundary"
	dd if=/dev/urandom of=$file bs=1k count=20 seek=1021 ||
		error "cannot write data at 1M boundary"
	echo " ** create hole at the file start"
	prt=$(fallocate -p -o 0 -l 1M $file 2>&1)
	rc=$?

	if [[ $rc -eq 0 ]]; then
		verify_flr_state $file "wp"
	elif [[ ! $prt =~ unsupported ]]; then
		error "punch hole in $file failed: $prt"
	else
		skip "Fallocate punch is not supported: $prt"
	fi

	echo " ** verify sparseness"
	offset=$(lseek_test -d 1000 $file)
	echo "    first data offset: $offset"
	(( $offset >= 1024 * 1024 )) ||
		error "src: data is not expected at offset $offset"

	echo " ** resync mirror #2"
	$LFS mirror resync $file

	# check llapi_mirror_copy_many correctness
	sum_1=$($LFS mirror read -N 1 $file | md5sum)
	sum_2=$($LFS mirror read -N 2 $file | md5sum)
	[[ $sum_1 == $sum_2 ]] ||
		error "data mismatch: \'$sum_1\' vs. \'$sum_2\'"

	cancel_lru_locks osc

	# stale first component in mirror #1
	$LFS setstripe --comp-set -I0x10001 --comp-flags=stale,nosync $file
	echo " ** verify sparseness of mirror #2"
	offset=$(lseek_test -d 1000 $file)
	echo "    first data offset: $offset"
	(( $offset >= 1024 * 1024 )) ||
		error "src: data is not expected at offset $offset"
}
run_test 50d "mirror rsync keep holes"

# Return sorted space-separated OST indices for all stripes in an FLR mirror.
get_flr_mirror_osts() {
	local file=$1 mirror=$2

	$LFS getstripe --yaml -v --mirror-index=$mirror $file |
		awk '/l_ost_idx/ { print $3 }' | sort -n | xargs
}

test_50e() {
	remote_mds_nodsh && skip "remote MDS with nodsh"
	(( MDS1_VERSION >= $(version_code 2.17.60.2) )) ||
		skip "Need MDS >= 2.17.60.2 for trunc(0) layout replace"
	# 2 mirrors x 2 stripes need 4 live OSTs after one is stopped;
	# otherwise RR last-resort may place on the DISCONN OST (-EAGAIN).
	(( OSTCOUNT >= 5 )) || skip_env "needs >= 5 OSTs"
	[[ $PARALLEL != "yes" ]] || skip "skip parallel run"

	local file=$DIR/$tdir/$tfile
	local ostidx=0
	local ost=$(ostname_from_index $ostidx)
	local osp_active="osp.${ost}-osc-MDT*.active"
	local -A exp_osts=([pri]="0 1" [sec]="2 3")
	local -A gen_before
	local t osts gen_after

	# Pin to MDT0: OSP active is toggled only on $SINGLEMDS
	test_mkdir -p -c 1 -i 0 $DIR/$tdir
	stack_trap "mds_osp_reactivate ost$((ostidx + 1))"

	# pri: mirror 1 on OST0/1, mirror 2 on OST2/3
	$LFS setstripe -N -E eof -o 0,1 -N -E eof -o 2,3 $file.pri ||
		error "setstripe pri failed"
	# sec: mirror 1 on OST2/3, mirror 2 on OST0/1
	$LFS setstripe -N -E eof -o 2,3 -N -E eof -o 0,1 $file.sec ||
		error "setstripe sec failed"

	for t in pri sec; do
		# write picks mirror 1 as primary and stales mirror 2
		dd if=/dev/zero of=$file.$t bs=1M count=1 ||
			error "$t: write failed"
		osts=$(get_flr_mirror_osts $file.$t 1)
		[[ "$osts" == "${exp_osts[$t]}" ]] ||
			error "$t: primary OSTs $osts, expected ${exp_osts[$t]}"
		$LFS getstripe --mirror-id=2 $file.$t |
			grep -q "lcme_flags:.*stale" ||
			error "$t: mirror 2 not stale"
		gen_before[$t]=$(get_file_layout_version $file.$t)
	done

	# rsync: leading hole, so resync truncates stale mirror 2 to 0
	$LFS setstripe -N -E eof -o 0,1 -N -E eof -o 2,3 $file.rsync ||
		error "setstripe rsync failed"
	dd if=/dev/urandom of=$file.rsync bs=1M seek=1 count=1 ||
		error "rsync: write failed"
	local sum=$(md5sum < $file.rsync)

	# rsync: OST0 deactivated on the MDS (as when draining it) but still
	# readable, so resync can read mirror 1 while the MDS sees it offline
	do_facet $SINGLEMDS "$LCTL set_param -n $osp_active=0" ||
		error "failed to deactivate $ost"
	sleep_maxage

	# rsync: mirror truncate under lease must not replace mirror 1
	$LFS mirror resync $file.rsync || error "rsync: resync failed"
	osts=$(get_flr_mirror_osts $file.rsync 1)
	[[ "$osts" == "${exp_osts[pri]}" ]] ||
		error "rsync: mirror 1 OSTs $osts, expected ${exp_osts[pri]}"
	[[ "$(md5sum < $file.rsync)" == "$sum" ]] ||
		error "rsync: data changed after resync"
	mds_osp_reactivate ost$((ostidx + 1))

	# one stopped OST covers both mirror placements
	stop_ost_unavailable ost$((ostidx + 1))

	for t in pri sec; do
		$TRUNCATE $file.$t 0 || error "$t: truncate failed"
	done

	# pri: primary mirror on stopped OST, layout replaced
	gen_after=$(get_file_layout_version $file.pri)
	(( gen_after != gen_before[pri] )) ||
		error "pri: layout gen unchanged: $gen_after"
	osts=$(get_flr_mirror_osts $file.pri 1)
	[[ " $osts " != *" $ostidx "* ]] ||
		error "pri: primary OSTs $osts, still on OST$ostidx"
	# no mirror of the new layout may be put on the stopped OST
	! $LFS getstripe -y $file.pri | grep -qw "l_ost_idx: $ostidx" ||
		error "pri: new layout uses stopped OST$ostidx"

	# sec: only stale mirror on inactive OST, layout kept
	gen_after=$(get_file_layout_version $file.sec)
	(( gen_after == gen_before[sec] )) ||
		error "sec: layout gen ${gen_before[sec]} -> $gen_after"
	osts=$(get_flr_mirror_osts $file.sec 1)
	[[ "$osts" == "${exp_osts[sec]}" ]] ||
		error "sec: primary OSTs $osts, expected ${exp_osts[sec]}"

	for t in pri sec; do
		echo "post-truncate" > $file.$t || error "$t: write failed"
	done
}
run_test 50e "truncate(0) replaces layout only if primary mirror inactive"

# Print the number of closes this client was told need a resync
close_need_resync_count() {
	$LCTL get_param -n llite.*.stats |
		awk '/^close_need_resync / { sum += $2 } END { print sum + 0 }'
}

test_51() {
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 for close resync flag"

	local tf=$DIR/$tfile
	local before
	local after

	# a cached open handle would delay the CLOSE RPC
	disable_opencache
	stack_trap restore_opencache

	$LFS mirror create -N2 $tf || error "create mirrored $tf failed"
	dd if=/dev/zero of=$tf bs=1M count=1 || error "dd $tf failed"
	$LFS mirror resync $tf || error "first resync $tf failed"
	verify_flr_state $tf "ro"
	dd if=/dev/zero of=$tf.plain bs=4k count=1 || error "dd plain failed"

	# the last close after a write must report the stale mirror
	before=$(close_need_resync_count)
	$MULTIOP $tf oO_WRONLY:w4096c || error "write $tf failed"
	verify_flr_state $tf "wp"
	after=$(close_need_resync_count)
	(( after == before + 1 )) || error "write close: $after != $before + 1"

	# after an MDT restart the layout is not cached, so the state comes
	# from the layout read on open: the stale file is reported again, a
	# plain file is not
	fail mds1

	local old_debug=$(do_facet mds1 $LCTL get_param -n debug)

	stack_trap "do_facet mds1 \"$LCTL set_param -n debug='$old_debug'\""
	do_facet mds1 $LCTL set_param -n debug=+inode
	do_facet mds1 $LCTL clear

	before=$after
	$MULTIOP $tf oO_WRONLY:c || error "stale open/close $tf failed"
	after=$(close_need_resync_count)
	(( after == before + 1 )) || error "stale close: $after != $before + 1"
	do_facet mds1 $LCTL dk | grep -q "needs resync on last close" ||
		error "stale close was not logged"

	before=$after
	$MULTIOP $tf.plain oO_WRONLY:w4096c || error "write $tf.plain failed"
	after=$(close_need_resync_count)
	(( after == before )) || error "plain close: $after != $before"

	# a stale file unlinked while open is not reported on its last close
	$LFS mirror create -N2 $tf.unlink || error "create $tf.unlink failed"
	$MULTIOP $tf.unlink oO_WRONLY:uw4096c || error "unlink+write failed"
	after=$(close_need_resync_count)
	(( after == before )) || error "unlinked close: $after != $before"

	# resync, then a write open without a write does not report it
	$LFS mirror resync $tf || error "resync $tf failed"
	verify_flr_state $tf "ro"
	$MULTIOP $tf oO_WRONLY:c || error "open/close $tf failed"
	after=$(close_need_resync_count)
	(( after == before )) || error "resync close: $after != $before"
}
run_test 51 "close reply reports a file that needs resync"

test_60a() {
	$LCTL get_param osc.*.import | grep -q 'connect_flags:.*seek' ||
		skip "OST does not support SEEK_HOLE"

	local file=$DIR/$tdir/$tfile
	local old_size=2147483648 # 2GiB
	local new_size

	mkdir -p $DIR/$tdir
	dd if=/dev/urandom of=$file bs=4096 count=1 seek=$((134217728 / 4096))
	$TRUNCATE $file $old_size

	$LFS mirror extend -N -c 1 $file
	dd if=/dev/urandom of=$file bs=4096 count=1 seek=$((134217728 / 4096)) conv=notrunc
	$LFS mirror resync $file

	new_size=$(stat --format='%s' $file)
	if ((new_size != old_size)); then
		error "new_size ($new_size) is not equal to old_size ($old_size)"
	fi
}
run_test 60a "mirror extend sets correct size on sparse file"

get_flr_layout_gen() {
	getfattr -n lustre.lov --only-values $tf 2>/dev/null |
		od -tx4 | awk '/000000/ { print "0x"$4; exit; }'
}

check_layout_gen() {
	local tf=$1

	local v1=$(get_flr_layout_gen $tf)
	local v2=$($LFS getstripe -v $tf | awk '/lcm_layout_gen/ { print $2 }')

	[[ $v1 -eq $v2 ]] ||
		error "$tf in-memory layout gen $v1 != $v2 after $2"
}

test_60b() {
	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir

	$LFS setstripe -Eeof $tf || error "setstripe $tf failed"

	for ((i = 0; i < 20; i++)); do
		$LFS mirror extend -N $tf ||
			error "extending mirror for $tf failed"
		check_layout_gen $tf "extend"

		$LFS mirror split -d --mirror-id=$((i+1)) $tf ||
			error "split $tf failed"
		check_layout_gen $tf "split"
	done
}
run_test 60b "mirror merge/split cancel client's in-memory layout gen"

get_times_61() {
	stat --format='%X %Y %Z' $file || error "$file: cannot get times"
}

# An in-place extend resyncs the new mirror, whose objects keep the time of
# the copy, as a time-only setattr reaches only one mirror (LU-21006).  The
# split of the other mirror shows that time.
mirror_extend_in_place() {
	(( MDS1_VERSION >= $(version_code 2.17.62) &&
	   CLIENT_VERSION >= $(version_code 2.17.62) )) &&
		$LCTL get_param -n mdc.*.connect_flags | grep -q flr_ec
}

check_times_61() {
	local file=$1
	local -a old=( $2 $3 $4 )
	local -a new

	new=( $(get_times_61 $file) )
	((${old[0]} == ${new[0]})) ||
		error "$file: atime: old '${old[0]}' != new '${new[0]}'"

	((${old[1]} == ${new[1]})) ||
		error "$file: mtime: old '${old[1]}' != new '${new[1]}'"
}

test_61a() { # LU-14508
	local file=$DIR/$tdir/$tfile
	local old_diff=($(do_facet mds1 "$LCTL get_param -n mdd.*.atime_diff"))
	local mdts=$(mdts_nodes)
	local -a tim
	local nap=5

	do_nodes $mdts "$LCTL set_param mdd.*.atime_diff=1"
	stack_trap "do_nodes $mdts $LCTL set_param mdd.*.atime_diff=$old_diff"

	mkdir -p $DIR/$tdir
	echo "create $file"
	$LFS setstripe -E1M -Eeof $file || error "setstripe $file failed"
	echo "create $file-2"
	$LFS setstripe -E2M -Eeof $file-2 || error "setstripe $file-2 failed"

	echo XXX > $file || error "write $file failed"
	chown $RUNAS_ID $DIR/$tdir $file || error "chown $file failed"

	echo "sleep $nap seconds, then cat $tfile"
	sleep $nap
	cat $file || error "cat $file failed"

	echo "sleep $nap seconds, then re-write $tfile"
	sleep $nap
	echo XXXX > $file || error "write $file failed"
	cp -p $file $file-2 || error "copy $file-2 failed"

	# flush opencache to update atime with close rpc
	cancel_lru_locks mdc

	echo "sleep $nap seconds"
	sleep $nap

	tim=( $(get_times_61 $file) )

	echo "mirror merge $tfile-2 to $tfile and test timestamps"
	$LFS mirror extend -N -f $file-2 $file ||
		error "cannot mirror merge $file-2 to $file"
	check_times_61 $file "${tim[@]}"

	echo "mirror extend $tfile and test timestamps"
	$LFS mirror extend -N -c1 -i1 $file ||
		error "cannot extend mirror $file"
	check_times_61 $file "${tim[@]}"

	echo "migrate $tfile and test timestamps"
	$LFS migrate -n $file || error "cannot migrate $file"
	check_times_61 $file "${tim[@]}"

	echo "normal user migrate $tfile and test timestamps"
	$RUNAS -G0 $LFS migrate -n $file || error "cannot migrate $file"
	check_times_61 $file "${tim[@]}"
}
run_test 61a "mirror extend and migrate preserve timestamps"

test_61b() { # LU-14508
	local file=$DIR/$tdir/$tfile
	local -a tim
	local nap=5

	mkdir -p $DIR/$tdir
	echo "create $file"
	echo XXX > $file || error "create $file failed"
	chown $RUNAS_ID $DIR/$tdir $file || error "chown $file failed"

	echo "sleep $nap seconds, then cat $tfile"
	sleep $nap
	cat $file || error "cat $file failed"

	echo "sleep $nap seconds, then re-write $tfile"
	sleep $nap
	echo XXXX > $file || error "write $file failed"

	echo "sleep $nap seconds, then test timestamps"
	sleep $nap

	tim=( $(get_times_61 $file) )

	echo "mirror extend $tfile and test timestamps"
	$LFS mirror extend -N -c1 -i1 $file ||
		error "cannot extend mirror $file"
	check_times_61 $file "${tim[@]}"

	echo "mirror split $tfile and test timestamps"
	$LFS mirror split -d --mirror-id=1 $file ||
		error "cannot split mirror 1 off $file"
	mirror_extend_in_place || check_times_61 $file "${tim[@]}"

	echo "normal user mirror extend $tfile and test timestamps"
	$RUNAS -G0 $LFS mirror extend -N -c1 -i1 $file ||
		error "cannot extend mirror $file"
	mirror_extend_in_place || check_times_61 $file "${tim[@]}"
}
run_test 61b "mirror extend and split preserve timestamps"

test_61c() { # LU-14508
	local file=$DIR/$tdir/$tfile
	local -a tim
	local nap=5

	mkdir -p $DIR/$tdir
	echo "create $file"
	echo XXX > $file || error "create $file failed"
	chown $RUNAS_ID $DIR/$tdir $file || error "chown $file failed"

	echo "sleep $nap seconds, then cat $tfile"
	sleep $nap
	cat $file || error "cat $file failed"

	echo "sleep $nap seconds, then mirror extend $tfile and write it"
	sleep $nap
	$LFS mirror extend -N -c1 -i1 $file ||
		error "cannot extend mirror $file"
	echo XXXX > $file || error "write $file failed"

	echo "sleep $nap seconds, then resync $tfile and test timestamps"
	tim=( $(get_times_61 $file) )
	sleep $nap
	$LFS mirror resync $file || error "cannot resync mirror $file"
	check_times_61 $file "${tim[@]}"

	echo XXXXXX > $file || error "write $tfile failed"

	echo "normal user resync $tfile and test timestamps"
	tim=( $(get_times_61 $file) )
	$RUNAS $LFS mirror resync $file || error "cannot resync mirror $file"
	check_times_61 $file "${tim[@]}"
}
run_test 61c "mirror resync preserves timestamps"

test_61d() {
	local file=$DIR/$tdir/$tfile
	local -a tim
	local f

	(( $MDS1_VERSION >= $(version_code 2.17.60.1) )) ||
		skip "need MDS >= 2.17.60.1 to keep times across DoM punch"

	mkdir -p $DIR/$tdir
	stack_trap "rm -f $file $file-2"
	for f in $file $file-2; do
		$LFS setstripe -E 64K -L mdt -E eof -c 1 $f ||
			error "setstripe $f failed"
		dd if=/dev/urandom of=$f bs=128K count=1 ||
			error "write $f failed"
		touch -d "2020-01-01 12:00" $f || error "touch $f failed"
	done
	tim=( $(get_times_61 $file) )

	echo "mirror extend $tfile without DoM and test timestamps"
	$LFS mirror extend -N -c 1 $file || error "cannot extend mirror $file"
	check_times_61 $file "${tim[@]}"

	# the split punches the DoM data of mirror 1 on the MDT
	echo "mirror split the DoM mirror off $tfile and test timestamps"
	$LFS mirror split -d --mirror-id=1 $file ||
		error "cannot split mirror 1 off $file"
	! $LFS getstripe $file | grep -q "lmm_pattern:.*mdt" ||
		error "$file still has a DoM component after the split"
	cancel_lru_locks mdc
	mirror_extend_in_place || check_times_61 $file "${tim[@]}"

	# the layout swap of a migrate off DoM punches the DoM data too
	file=$DIR/$tdir/$tfile-2
	tim=( $(get_times_61 $file) )
	echo "migrate $tfile-2 off DoM and test timestamps"
	$LFS migrate -c 1 $file || error "cannot migrate $file"
	! $LFS getstripe $file | grep -q "lmm_pattern:.*mdt" ||
		error "$file still has a DoM component after the migrate"
	cancel_lru_locks mdc
	check_times_61 $file "${tim[@]}"
}
run_test 61d "DoM mirror split and migrate off DoM preserve timestamps"

test_61e() { # LU-21006
	(( OSTCOUNT >= 2 )) || skip_env "needs >= 2 OSTs"

	local file=$DIR/$tdir/$tfile
	local pfl="-E1M -c1 -i0 -Eeof -c1 -i1 -N -E1M -c1 -i1 -Eeof -c1 -i0"
	local -a layouts=("-c1 -i0 -N -c1 -i1" "$pfl")
	local mtime=1000000000

	mkdir -p $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"
	# each mirror must hold the new mtime, so split off either one
	local i
	for ((i = 0; i < ${#layouts[@]}; i++)); do
		local id
		for id in 1 2; do
			local f=$file-$i-$id
			local t
			$LFS mirror create -N ${layouts[i]} $f ||
				error "create mirrored $f failed"
			dd if=/dev/zero of=$f bs=1M count=2 conv=notrunc ||
				error "write $f failed"
			$LFS mirror resync $f || error "resync $f failed"

			touch -m -d @$mtime $f || error "touch $f failed"
			cancel_lru_locks osc
			t=$(stat -c %Y $f) || error "stat $f failed"
			(( t == mtime )) || error "$f: mtime $t != $mtime"

			$LFS mirror split -d --mirror-id=$id $f ||
				error "split mirror $id off $f failed"
			cancel_lru_locks osc
			t=$(stat -c %Y $f) || error "stat $f failed"
			(( t == mtime )) || error "$f: split mtime $t != $mtime"
		done
	done
}
run_test 61e "setattr of times reaches all mirrors"

test_61f() { # LU-21006
	(( OSTCOUNT >= 2 )) || skip_env "needs >= 2 OSTs"
	remote_ost_nodsh && skip "remote OST with nodsh"

	local file=$DIR/$tdir/$tfile
	local start_time

	mkdir -p $DIR/$tdir
	$LFS mirror create -N -c1 -i0 --flags=prefer -N -c1 -i1 $file ||
		error "create mirrored $file failed"
	dd if=/dev/zero of=$file bs=1M count=1 conv=notrunc ||
		error "write $file failed"
	$LFS mirror resync $file || error "resync $file failed"

	# an OST of the other mirror is down, mirror 1 is used for I/O, and
	# no cached lock of the resync covers the other mirror
	cancel_lru_locks osc
	stop ost2 || error "stop ost2 failed"
	stack_trap "facet_up ost2 || start ost2 $(ostdevname 2) $OST_MOUNT_OPTS"
	wait_osc_import_state client ost2 "\(DISCONN\|IDLE\)"

	# a mtime in the past takes a write lock, but not on the other mirror
	start_time=$SECONDS
	touch -m -d @1000000000 $file || error "touch $file failed"
	(( SECONDS - start_time < 10 )) ||
		error "touch took $((SECONDS - start_time))s"
	start ost2 $(ostdevname 2) $OST_MOUNT_OPTS || error "start ost2 failed"
	wait_recovery_complete ost2

	# the OSC of the other mirror's OST is deactivated on the client
	local osc="osc.$FSNAME-OST0001-osc-[^M]*"

	$LCTL set_param $osc.active=0 || error "deactivate $osc failed"
	stack_trap "$LCTL set_param $osc.active=1"
	touch -m -d @1000000000 $file || error "touch $file inactive failed"
	chmod 600 $file || error "chmod $file inactive failed"
}
run_test 61f "setattr of times skips a mirror with an OST down"

test_61g() { # LU-21006
	(( OSTCOUNT >= 2 )) || skip_env "needs >= 2 OSTs"

	local file=$DIR/$tdir/$tfile
	local mtime
	local t

	mkdir -p $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"
	$LFS mirror create -N -c1 -i0 --flags=prefer -N -c1 -i1 $file ||
		error "create mirrored $file failed"
	dd if=/dev/urandom of=$file bs=1M count=8 || error "write $file failed"
	$LFS mirror resync $file || error "resync $file failed"

	# the write makes mirror 2 stale, and the resync sets the mtime of the
	# write again before mirror 2 is in sync
	sleep 2
	dd if=/dev/urandom of=$file bs=4k count=1 seek=10 conv=notrunc ||
		error "rewrite $file failed"
	cancel_lru_locks osc
	mtime=$(stat -c %Y $file) || error "stat $file failed"
	sleep 2
	$LFS mirror resync $file || error "second resync $file failed"

	$LFS mirror split -d --mirror-id=1 $file ||
		error "split mirror 1 off $file failed"
	cancel_lru_locks osc
	t=$(stat -c %Y $file) || error "stat $file failed"
	(( t == mtime )) || error "$file: split mtime $t != $mtime"
}
run_test 61g "mirror resync keeps the mtime of the write on every mirror"

test_62() {
	local file=$DIR/$tdir/$tfile

	mkdir -p $DIR/$tdir

	echo "create mirror file with unknown magic"
	#define OBD_FAIL_LOV_COMP_MAGIC 0x1426
	# mirror 2 in-memory magic is bad
	$LCTL set_param fail_loc=0x1426 fail_val=2
	$LFS setstripe -N --flags=prefer -N2 $file ||
		error "failed to create mirror file $file"
	magic=$($LFS getstripe -v -I131074 $file | awk '/lmm_magic/{print $2}')
	[[ $magic =~ [bB][aA][dD] ]] ||
		error "mirror 2 magic '$magic' does not contain bad as expected"
	cat /etc/passwd > $file || error "cannot write to $file"
	diff /etc/passwd $file || error "read $file error"

	rm -f $file

	echo "create mirror file with unknown pattern"
	#define OBD_FAIL_LOV_COMP_PATTERN 0x1427
	# mirror 1 in-memory pattern is bad
	$LCTL set_param fail_loc=0x1427 fail_val=1
	$LFS setstripe -N -N --flags=prefer $file ||
		error "failed to create mirror file $file"
	pattern=$($LFS getstripe -I65537 $file | awk '/lmm_pattern/{print $2}')
	[[ $pattern =~ 502 || $pattern =~ bad ]] ||
		error "mirror 1 pattern '$pattern' is not 'bad' as expected"
	cat /etc/passwd > $file || error "cannot write to $file"
	diff /etc/passwd $file || error "read $file error"
}
run_test 62 "read/write with unknown type of mirror"

test_62b() {
	(( CLIENT_VERSION >= $(version_code 2.17.62) )) ||
		skip "client older than 2.17.62 cannot pack an unknown pattern"

	local file=$DIR/$tdir/$tfile
	local lov=$TMP/$tfile.lov
	local pattern
	local diffs

	test_mkdir $DIR/$tdir
	$LFS mirror create -N -c 1 -N -c 1 --flags=prefer $file ||
		error "failed to create mirror file $file"
	cat /etc/passwd > $file || error "cannot write to $file"
	$LFS mirror resync $file || error "cannot resync $file"
	stack_trap "rm -f $lov.1 $lov.2"
	getfattr -n lustre.lov --only-values $file > $lov.1 ||
		error "cannot get the layout of $file"
	cancel_lru_locks mdc

	echo "read the layout of a written mirror with unknown pattern"
	#define OBD_FAIL_LOV_COMP_PATTERN 0x1427
	# mirror 1 in-memory pattern is bad
	$LCTL set_param fail_loc=0x1427 fail_val=1
	pattern=$($LFS getstripe -I65537 $file | awk '/lmm_pattern/{print $2}')
	[[ $pattern =~ 502 || $pattern =~ bad ]] ||
		error "mirror 1 pattern '$pattern' is not 'bad' as expected"
	getfattr -n lustre.lov --only-values $file > $lov.2 ||
		error "cannot get the layout of $file with a bad pattern"
	# only the two changed bytes of the pattern differ, so the client used
	# its own bad layout, and mirror 1 keeps its objects
	diffs=$(cmp -l $lov.1 $lov.2 | wc -l)
	(( diffs == 2 )) || {
		cmp -l $lov.1 $lov.2
		error "$diffs bytes of the layout differ, not just the pattern"
	}
	diff /etc/passwd $file || error "read $file error"
}
run_test 62b "layout of an instantiated mirror with unknown pattern"

test_70() {
	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $tf"

	while true; do
		rm -f $tf
		$LFS mirror create -N -E 1M -c -1 -E eof -N $tf
		echo xxxx > $tf
	done &
	c_pid=$!
	echo "mirror create pid $c_pid"

	while true; do
		$LFS mirror split -d --mirror-id=1 $tf &> /dev/null
	done &
	s_pid=$!
	echo "mirror split pid $s_pid"

	echo "mirror create and split race for 60 seconds, should not crash"
	sleep 60
	kill -9 $c_pid &> /dev/null
	kill -9 $s_pid &> /dev/null

	true
}
run_test 70 "mirror create and split race"

test_70a() {
	local tf=$DIR/$tdir/$tfile

	(( $OST1_VERSION >= $(version_code 2.14.51) )) ||
		skip "Need OST version at least 2.14.51"

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $tf"

	$LFS setstripe -N -E1M -c-1 -Eeof -c-1 $tf ||
		error "setstripe $tf failed"

	FSXNUM=${FSXNUM:-1000}
	FSXSEED=${FSXSEED:-0}
	$FSX -p 1 -N $FSXNUM -S $FSXSEED -M $tf ||
		error "fsx FLR file $tf failed"
}
run_test 70a "flr mode fsx test"

test_71() {
	remote_ost_nodsh && skip "remote OST with nodsh"
	[[ "$ost1_FSTYPE" == "ldiskfs" ]] || skip "ldiskfs only test"

	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	$LFS setstripe -c1 -i1 $tf|| error "setstripe $tf failed"
	$LFS mirror extend -N -c1 -i0 $tf || error "mirror extend $tf failed"

	local id=$($LFS getstripe -I $tf)
	local ost=$($LFS getstripe --yaml -v -I$id $tf | awk '/l_ost_idx/ {print $3}')
	local fid=$($LFS getstripe --yaml -v -I$id $tf | awk '/l_fid/ {print $2}')
	local pfid=$($LFS getstripe --yaml -v -I$id $tf | awk '/lmm_fid/ {print $2}')

	ost=$(echo $ost | sed -e "s/,$//g")
	ost=$((ost + 1))

	local dev=$(ostdevname $ost)
	local obj_file=$(ost_fid2_objpath ost$ost $fid)

	ff=$(do_facet ost$ost "$DEBUGFS -c -R 'stat $obj_file' $dev \
			2>/dev/null" | grep "parent=")
	if [ -z "$ff" ]; then
		stop ost$ost
		mount_fstype ost$ost
		ff=$(do_facet ost$ost $LL_DECODE_FILTER_FID \
				$(facet_mntpt ost$ost)/$obj_file)
		unmount_fstype ost$ost
		start ost$ost $dev $OST_MOUNT_OPTS
		clients_up
	fi

	# Get parent fid formatted without brace
	parent=$(echo $ff |  grep -oP 'parent=\K\S+' | tr -d '[]')

	log " ** lfs fid2path $MOUNT $parent"
	$LFS fid2path $MOUNT "$parent" || {
		$LFS getstripe $tf
		error "cannot find parent $parent of OST object $fid"
	}
	[ "$parent" == "$pfid" ] || {
		$LFS getstripe $tf
		error "parent $parent of OST object $fid is not $pfid"
	}
}
run_test 71 "check mirror extend parent fid"

# check component instantiation when appending to mirrored file $1, which
# is empty with mirror 1 "-E1M -E2M -E3M -Eeof" and mirror 2 "-E2M -E4M
# -Eeof", and only the first component of each mirror instantiated
t72() {
	local comp_file="$1"
	local id

	echo "layout after create"
	$LFS getstripe $comp_file
	id=$($LFS getstripe --mirror-id=1 -I0x10001 $comp_file | grep "l_fid")
	[[ -z $id ]] && error "1: 1st component uninstantiated"
	id=$($LFS getstripe --mirror-id=1 -I0x10002 $comp_file | grep "l_fid")
	[[ -n $id ]] && error "1: 2nd component instantiated"
	id=$($LFS getstripe --mirror-id=2 -I0x20005 $comp_file | grep "l_fid")
	[[ -z $id ]] && error "2: 1st component uninstantiated"
	id=$($LFS getstripe --mirror-id=2 -I0x20006 $comp_file | grep "l_fid")
	[[ -n $id ]] && error "2: 2nd component instantiated"

	dd if=/dev/urandom bs=1M count=2 >> $comp_file
	$LFS mirror resync $comp_file || error "cannot resync mirror $comp_file"

	echo "layout after 2M append+resync"
	$LFS getstripe $comp_file
	id=$($LFS getstripe --mirror-id=1 -I0x10002 $comp_file | grep "l_fid")
	[[ -z $id ]] && error "3: 2nd component uninstantiated"
	id=$($LFS getstripe --mirror-id=1 -I0x10003 $comp_file | grep "l_fid")
	[[ -n $id ]] && error "3: 3rd component instantiated"
	id=$($LFS getstripe --mirror-id=2 -I0x20005 $comp_file | grep "l_fid")
	[[ -z $id ]] && error "4: 1st component uninstantiated"
	id=$($LFS getstripe --mirror-id=2 -I0x20006 $comp_file | grep "l_fid")
	[[ -n $id ]] && error "4: 2nd component instantiated"

	dd if=/dev/urandom bs=1M count=1 >> $comp_file
	$LFS getstripe $comp_file
	$LFS mirror resync $comp_file || error "cannot resync mirror $comp_file"

	echo "layout after 1M append+resync"
	$LFS getstripe $comp_file
	id=$($LFS getstripe --mirror-id=1 -I0x10003 $comp_file | grep "l_fid")
	[[ -z $id ]] && error "5: 3rd component uninstantiated"
	id=$($LFS getstripe --mirror-id=1 -I0x10004 $comp_file | grep "l_fid")
	[[ -n $id ]] && error "5: 4th component instantiated"
	id=$($LFS getstripe --mirror-id=2 -I0x20006 $comp_file | grep "l_fid")
	[[ -z $id ]] && error "6: 2nd component uninstantiated"
	id=$($LFS getstripe --mirror-id=2 -I0x20007 $comp_file | grep "l_fid")
	[[ -n $id ]] && error "6: 3rd component instantiated"

	return 0
}

test_72a() {
	local comp_file=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir || error "mkdir $DIR/$tdir failed"
	stack_trap "rm -rf $DIR/$tdir"

	$LFS mirror create -N -E1M -S1M -c1 -E 2M -E 3M -E eof \
		-N -E2M -S1M -c1 -E4M -E eof $comp_file ||
		error "Create $comp_file failed"

	t72 $comp_file
}
run_test 72a "check append on FLR file with setstripe"

test_72b() {
	local comp_file=$DIR/$tdir/$tfile

	(( MDS1_VERSION >= $(version_code 2.17.60.1) )) ||
		skip "need MDS >= 2.17.60.1 for NO_APPEND handling"
	[[ $(mount | grep "$MOUNT ") =~ noappend_layout ]] ||
		skip "client mounted with append_layout"

	test_mkdir $DIR/$tdir || error "mkdir $DIR/$tdir failed"
	stack_trap "rm -rf $DIR/$tdir"

	$LFS setstripe -N -E1M -S1M -c1 -E 2M -E 3M -E eof \
		-N -E2M -S1M -c1 -E4M -E eof $DIR/$tdir ||
		error "setstripe on $DIR/$tdir failed"

	# create file with open(O_APPEND)
	echo 1 >> $comp_file ||
		error "create $comp_file failed with append"
	# truncate to zero so writes do not spill into next comp
	> $comp_file || error "truncate $comp_file failed"

	t72 $comp_file
}
run_test 72b "check append on FLR file with open(O_APPEND)"

# check_ost_obj_ids <file> <uid> <gid> <projid|""> <ostidx>...
# After osp_sync, verify OST object uid/gid(/projid) via debugfs.
check_ost_obj_ids() {
	local file=$1 uid=$2 gid=$3 projid=$4
	local idx facet fid objpath u g p

	shift 4
	sync_all_data
	wait_mds_ost_sync || error "wait_mds_ost_sync failed"
	do_nodes $(all_osts_nodes) "sync; echo 3 > /proc/sys/vm/drop_caches"

	for idx in "$@"; do
		facet=ost$((idx + 1))
		fid=$($LFS getstripe -y $file | awk -v want=$idx '
			/l_ost_idx:/ { i = $NF; gsub(/,/, "", i) }
			/l_fid:/ && i == want { print $2; exit }')
		[[ -n "$fid" ]] || error "no object on OST$idx for $file"
		objpath=$(ost_fid2_objpath $facet $fid)
		read -r u g p < <(do_facet $facet "$DEBUGFS -c -R \
			'stat $objpath' $(ostdevname $((idx + 1)))" |
			awk '/^User:/ { print $2, $4, $6 }')

		[[ "$u:$g" == "$uid:$gid" ]] ||
			error "OST$idx uid:gid $u:$g != $uid:$gid"
		[[ -z "$projid" || "$p" == "$projid" ]] ||
			error "OST$idx projid $p != $projid"
	done
}

# LU-20287: setattr must not block on a stopped OST of the preferred mirror
test_100a() {
	(( OSTCOUNT >= 2 )) || skip "needs >= 2 OSTs"
	remote_ost_nodsh && skip "remote OST with nodsh"

	local tf=$DIR/$tfile
	local old_mtime=946684800
	local cmd pid mtime

	# preferred mirror 1 on OST0, mirror 2 on OST1
	$LFS mirror create -N -c1 -i0 --flags=prefer -N -c1 -i1 $tf ||
		error "create mirrored file $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=notrunc ||
		error "dd $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	verify_flr_state $tf "ro"

	stack_trap "facet_up ost1 || start ost1 $(ostdevname 1) $OST_MOUNT_OPTS"
	# keep size cache; avoid glimpse hang if the other mirror is unusable
	stop ost1 || error "stop ost1 failed"
	wait_osc_import_state client ost1 "\(DISCONN\|IDLE\)"

	for cmd in "chown $RUNAS_ID:$RUNAS_GID" "chmod 640" "touch"; do
		timeout 30 $cmd $tf || error "'$cmd' timed out or failed"
	done
	[[ "$(stat -c '%u:%g:%a' $tf)" == "$RUNAS_ID:$RUNAS_GID:640" ]] ||
		error "MDT attrs $(stat -c '%u:%g:%a' $tf) wrong"

	# mtime moved backwards must wait for the OST
	touch -m -d @$old_mtime $tf &
	pid=$!
	sleep 10
	kill -0 $pid 2>/dev/null ||
		error "touch -d returned before ost1 restart"

	start ost1 $(ostdevname 1) $OST_MOUNT_OPTS || error "start ost1 failed"
	wait_recovery_complete ost1
	wait $pid || error "touch -d failed: rc=$?"

	cancel_lru_locks osc
	mtime=$(stat -c %Y $tf)
	(( mtime == old_mtime )) || error "mtime $mtime != $old_mtime"
}
run_test 100a "setattr does not block on stopped preferred mirror OST"

# LU-20287: resync re-pushes UID/GID/PROJID after missed stripe setattr
test_100b() {
	(( MDS1_VERSION >= $(version_code 2.17.59.69) )) ||
		skip "Need MDS >= 2.17.59.69 for resync ID repair"
	(( OSTCOUNT >= 2 )) || skip "needs >= 2 OSTs"
	remote_ost_nodsh && skip "remote OST with nodsh"
	[[ "$ost1_FSTYPE" == "ldiskfs" ]] || skip "ldiskfs only"

	local tf=$DIR/$tfile
	local old_projid=
	local new_projid=

	$LFS mirror create -N -c1 -i0 -N -c1 -i1 $tf ||
		error "create mirrored file $tf failed"
	if is_project_quota_supported; then
		old_projid=$($LFS project -d $tf | awk '{ print $1 }')
		new_projid=$((old_projid + 42))
	fi

	# Skip stripe setattr so MDT owns the new IDs but OST objects do not
	#define OBD_FAIL_LFSCK_BAD_OWNER 0x1613
	do_facet $SINGLEMDS $LCTL set_param fail_loc=0x1613
	stack_trap "do_facet $SINGLEMDS $LCTL set_param fail_loc=0"
	chown $RUNAS_ID:$RUNAS_GID $tf || error "chown $tf failed"
	[[ -z "$new_projid" ]] || $LFS project -p $new_projid $tf ||
		error "lfs project -p $new_projid $tf failed"
	do_facet $SINGLEMDS $LCTL set_param fail_loc=0
	check_ost_obj_ids $tf $(id -u) $(id -g) "$old_projid" 0 1

	# Dirty the file so resync runs, then RESYNC_DONE re-pushes IDs
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=notrunc ||
		error "dd $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	check_ost_obj_ids $tf $RUNAS_ID $RUNAS_GID "$new_projid" 0 1
}
run_test 100b "mirror resync repairs OST UID/GID/PROJID after missed setattr"

write_file_200() {
	local tf=$1

	local fsize=$(stat --printf=%s $tf)

	while [ -f $ctrl_file ]; do
		local off=$((RANDOM << 8))
		local len=$((RANDOM << 5 + 131072))

		[ $((off + len)) -gt $fsize ] && {
			fsize=$((off + len))
			echo "Extending file size to $fsize .."
		}

		flock -s $lock_file -c \
			"$MULTIOP $tf oO_WRONLY:z${off}w${len}c" ||
				{ rm -f $ctrl_file;
				  error "failed writing to $off:$len"; }
		sleep 0.$((RANDOM % 2 + 1))
	done
}

read_file_200() {
	local tf=$1

	while [ -f $ctrl_file ]; do
		flock -s $lock_file -c "cat $tf &> /dev/null" ||
			{ rm -f $ctrl_file; error "read failed"; }
		sleep 0.$((RANDOM % 2 + 1))
	done
}

resync_file_200() {
	local tf=$1

	options=("" "-e resync_start" "-e delay_before_copy -d 1" "" "")

	exec 200<>$lock_file
	while [ -f $ctrl_file ]; do
		local lock_taken=false
		local index=$((RANDOM % ${#options[@]}))
		local cmd="mirror_io resync ${options[$index]}"

		[ "${options[$index]}" = "" ] && cmd="$LFS mirror resync"

		[ $((RANDOM % 4)) -eq 0 ] && {
			index=0
			lock_taken=true
			echo -n "lock to "
		}

		echo -n "resync file $tf with '$cmd' .."

		if [[ $lock_taken = "true" ]]; then
			flock -x 200 &&
			$cmd $tf &> /dev/null && echo "done" || echo "failed"
			flock -u 200
		else
			$cmd $tf &> /dev/null && echo "done" || echo "failed"
		fi

		sleep 0.$((RANDOM % 8 + 1))
	done
}

# this was test_200 before adding "b" and "c" subtests
test_200a() {
	local tf=$DIR/$tfile
	local tf2=$DIR2/$tfile
	local tf3=$DIR3/$tfile

	ctrl_file=$(mktemp /tmp/CTRL.XXXXXX)
	lock_file=$(mktemp /var/lock/FLR.XXXXXX)
	stack_trap "rm -f $ctrl_file $lock_file $tf $tf-2 $tf-3"

	$LFS setstripe -E 1M -S 1M -E 2M -c 2 -E 4M -E 16M -E eof $tf
	$LFS setstripe -E 2M -S 1M -E 6M -c 2 -E 8M -E 32M -E eof $tf-2
	$LFS setstripe -E 4M -c 2 -E 8M -E 64M -E eof $tf-3

	$LFS mirror extend -N -f $tf-2 $tf ||
		error "merging $tf-2 into $tf failed"
	$LFS mirror extend -N -f $tf-3 $tf ||
		error "merging $tf-3 into $tf failed"

	mkdir -p $MOUNT2 && mount_client $MOUNT2

	mkdir -p $MOUNT3 && mount_client $MOUNT3

	verify_flr_state $tf3 "ro"

	#define OBD_FAIL_FLR_RANDOM_PICK_MIRROR	0x1A03
	$LCTL set_param fail_loc=0x1A03

	local mds_idx=mds$(($($LFS getstripe -m $tf) + 1))
	do_facet $mds_idx $LCTL set_param fail_loc=0x1A03

	declare -a pids

	write_file_200 $tf &
	pids+=($!)

	read_file_200 $tf &
	pids+=($!)

	write_file_200 $tf2 &
	pids+=($!)

	read_file_200 $tf2 &
	pids+=($!)

	resync_file_200 $tf3 &
	pids+=($!)

	local sleep_time=60
	[ "$SLOW" = "yes" ] && sleep_time=360
	while [ $sleep_time -gt 0 -a -f $ctrl_file ]; do
		sleep 1
		((--sleep_time))
	done

	rm -f $ctrl_file

	echo "Waiting ${pids[*]}"
	wait "${pids[@]}"

	umount_client $MOUNT2
	umount_client $MOUNT3

	# resync and verify mirrors
	$LFS mirror resync $tf || error "final resync failed"
	get_mirror_ids $tf

	local csum=$($LFS mirror read -N "${mirror_array[0]}" $tf | md5sum)

	for id in "${mirror_array[@]:1}"; do
		[ "$($LFS mirror read -N $id $tf | md5sum)" = "$csum" ] ||
			error "checksum error for mirror $id"
	done

	true
}
run_test 200a "stress test"

test_200b() {
	local tf=$DIR/$tfile
	local tf2=$DIR2/$tfile
	local tf3=$DIR3/$tfile

	ctrl_file=$(mktemp /tmp/CTRL.XXXXXX)
	lock_file=$(mktemp /var/lock/FLR.XXXXXX)
	stack_trap "rm -f $ctrl_file $lock_file $tf $tf-2 $tf-3"

	$LFS setstripe -E 1M -S 1M -E 2M -c 2 -E 4M -E 16M -E eof $tf
	$LFS setstripe -E 2M -S 1M -E 6M -c 2 -E 8M -E 32M -E eof $tf-2
	$LFS setstripe -E 4M -c 2 -E 8M -E 64M -E eof $tf-3

	$LFS mirror extend -N -f $tf-2 $tf ||
		error "merging $tf-2 into $tf failed"
	$LFS mirror extend -N -f $tf-3 $tf ||
		error "merging $tf-3 into $tf failed"

	mkdir -p $MOUNT2 && mount_client $MOUNT2

	mkdir -p $MOUNT3 && mount_client $MOUNT3

	verify_flr_state $tf3 "ro"

#define OBD_FAIL_LLITE_PANIC_ON_ESTALE		    0x1423
	$LCTL set_param fail_loc=0x1423

	local -a pids

	write_file_200 $tf &
	pids+=($!)

	read_file_200 $tf &
	pids+=($!)

	write_file_200 $tf2 &
	pids+=($!)

	read_file_200 $tf2 &
	pids+=($!)

	resync_file_200 $tf3 &
	pids+=($!)

	local sleep_time=60
	[ "$SLOW" = "yes" ] && sleep_time=400
	sleep $sleep_time
	rm -f $ctrl_file

	echo "Waiting ${pids[@]}"
	wait ${pids[@]}

	umount_client $MOUNT2
	umount_client $MOUNT3

	# resync and verify mirrors
	$LFS mirror resync $tf || {
		ps ax
		error "final resync failed"
	}
	get_mirror_ids $tf

	local csum=$($LFS mirror read -N ${mirror_array[0]} $tf | md5sum)
	for id in ${mirror_array[@]:1}; do
		[ "$($LFS mirror read -N $id $tf | md5sum)" = "$csum" ] ||
			error "checksum error for mirror $id"
	done

	true
}
run_test 200b "racing IO, mirror extend and resync"

test_200c() {
	(( MDS1_VERSION >= $(version_code 2.15.53) )) ||
		skip "Need MDS version at least 2.15.53"

	local tf=$DIR/$tfile
	local tf2=$DIR2/$tfile

	mkdir -p $MOUNT2 && mount_client $MOUNT2
	stack_trap "umount_client $MOUNT2"
	stack_trap "rm -f $tf"

	$LFS df

	dd if=/dev/urandom of=$tf bs=1M count=2 || error "can't write"
	local mdt_idx
	mdt_idx=$($LFS getstripe -m $tf)

	cancel_lru_locks mdc
	cancel_lru_locks osc

	# start a process modifying file, block it just
	# before layout lock acquisition
#define OBD_FAIL_MDS_DELAY_OPEN		 0x175
	do_facet mds$((mdt_idx+1)) $LCTL set_param fail_loc=0x80000175 fail_val=10
	#log "dd to stale replica"
	dd if=/dev/urandom of=$tf bs=1M count=2 oflag=direct conv=notrunc &
	local PID=$!
	sleep 0.5

	# make a replica
	log "mirror extend"
	$LFS mirror extend -N -c -1 $tf2 || {
		ps ax
		error "can't mirror"
	}
	log "mirror extend done"
	do_facet mds$((mdt_idx+1)) $LCTL set_param fail_loc=0 fail_val=0

	# wait for blocking dd to complete and modify file
	wait $PID || error "2nd dd failed"
	log "dd completed"

	verify_mirror_count $tf 2

	$LFS getstripe $tf | grep -q lcme_flags.*stale || {
		$LFS getstripe $tf
		$LFS getstripe $tf2
		error "both replicas are still in sync"
	}

	$LFS mirror verify -vvv $tf && {
		$LFS getstripe $tf
		error "corrupted in-sync file"
	} || true
}
run_test 200c "layout change racing with open: LOVEA changes"

cleanup_test_201() {
	do_facet $SINGLEMDS $LCTL --device $MDT0 changelog_deregister $CL_USER

	umount_client $MOUNT2
}

test_201() {
	local delay=${RESYNC_DELAY:-5}

	MDT0=$($LCTL get_param -n mdc.*.mds_server_uuid |
	       awk '{ gsub(/_UUID/,""); print $1 }' | head -n1)

	stack_trap cleanup_test_201 EXIT

	CL_USER=$(do_facet $SINGLEMDS $LCTL --device $MDT0 \
			changelog_register -n)

	mkdir -p $MOUNT2 && mount_client $MOUNT2

	local index=0
	while :; do
		local log=$($LFS changelog $MDT0 $index | grep FLRW)
		[ -z "$log" ] && { sleep 1; continue; }

		index=$(echo $log | awk '{print $1}')
		local ts=$(date -d "$(echo $log | awk '{print $3}')" "+%s" -u)
		local fid=$(echo $log | awk '{print $6}' | sed -e 's/t=//')
		local file=$($LFS fid2path $MOUNT2 $fid 2> /dev/null)

		((++index))
		[ -z "$file" ] && continue

		local now=$(date +%s)

		echo "file: $file $fid was modified at $ts, now: $now, " \
		     "will be resynced at $((ts+delay))"

		[ $now -lt $((ts + delay)) ] && sleep $((ts + delay - now))

		$LFS mirror resync $file
		echo "$file resync done"
	done
}
run_test 201 "FLR data mover"

test_202() {
	[[ $OSTCOUNT -lt 2 ]] && skip "need >= 2 OSTs" && return

	local tf=$DIR/$tfile
	local ids

	$LFS setstripe -E 1M -S 1M -c 1 $tf
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	verify_comp_attr stripe-count $tf ${ids[0]} 1

	$LFS setstripe --component-add -E 2M -c $OSTCOUNT $tf
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	verify_comp_attr stripe-count $tf ${ids[0]} 1
	verify_comp_attr stripe-count $tf ${ids[1]} $OSTCOUNT

	dd if=/dev/zero of=$tf bs=1M count=2
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	verify_comp_attr stripe-count $tf ${ids[0]} 1
	verify_comp_attr stripe-count $tf ${ids[1]} $OSTCOUNT
}
run_test 202 "lfs setstripe --add-component wide striping"

test_203() {
	[ $MDS1_VERSION -lt $(version_code 2.11.55) ] &&
		skip "Need MDS version at least 2.11.55"
	[[ $OSTCOUNT -lt 2 ]] && skip "need >= 2 OSTs"

	local tf=$DIR/$tfile

	#create 2 mirrors
	$LFS mirror create -N2 -c1 $tf || error "create FLR file $tf"
	#delete first mirror
	$LFS mirror delete --mirror-id=1 $tf || error "delete first mirror"

	$LFS getstripe $tf
	local old_id=$($LFS getstripe --mirror-id=2 -I $tf)
	local count=$($LFS getstripe --mirror-id=2 -c $tf) ||
		error "getstripe count of mirror 2"
	[[ x$count = x1 ]] || error "mirror 2 stripe count $count is not 1"

	#extend a mirror with 2 OSTs
	$LFS mirror extend -N -c2 $tf || error "extend mirror"
	$LFS getstripe $tf

	local new_id=$($LFS getstripe --mirror-id=2 -I $tf)
	count=$($LFS getstripe --mirror-id=2 -c $tf) ||
		error "getstripe count of mirror 2"
	[[ x$old_id = x$new_id ]] ||
		error "mirror 2 changed ID from $old_id to $new_id"
	[[ x$count = x1 ]] || error "mirror 2 stripe count $count is not 1"

	count=$($LFS getstripe --mirror-id=3 -c $tf) ||
		error "getstripe count of mirror 3"
	[[ x$count = x2 ]] || error "mirror 3 stripe count $count is not 2"
}
run_test 203 "mirror file preserve mirror ID"

# Simple test of FLR + self-extending layout, SEL in non-primary mirror
test_204a() {
	[ "$MDS1_VERSION" -lt $(version_code $SEL_VER) ] &&
		skip "skipped for lustre < $SEL_VER"

	local comp_file=$DIR/$tdir/$tfile
	local flg_opts=""
	local found=""

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $comp_file"

	# first mirror is 0-10M, then 10M-(-1), second mirror is 1M followed
	# by extension space to -1
	$LFS setstripe -N -E 10M -E-1 -N -E 1M -E-1 -z64M $comp_file ||
		error "Create $comp_file failed"

	# Write to first component, extending & staling second mirror
	dd if=/dev/zero bs=2M count=1 of=$comp_file conv=notrunc ||
		error "dd to extend + stale failed"

	$LFS getstripe $comp_file

	flg_opts="--component-flags init,stale"
	found=$($LFS find --component-end 65M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: Second comp end incorrect"

	flg_opts="--component-flags extension"
	found=$($LFS find --component-start 65M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: Third comp start incorrect"

	# mirror resync should not change the extents
	$LFS mirror resync $comp_file

	flg_opts="--component-flags init"
	found=$($LFS find --component-end 65M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: Second comp end incorrect"

	flg_opts="--component-flags extension"
	found=$($LFS find --component-start 65M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: Third comp start incorrect"

	sel_layout_sanity $comp_file 5
}
run_test 204a "FLR write/stale/resync tests with self-extending mirror"

# Simple test of FLR + self-extending layout, SEL in primary mirror
test_204b() {
	[ "$MDS1_VERSION" -lt $(version_code $SEL_VER) ] &&
		skip "skipped for lustre < $SEL_VER"

	local comp_file=$DIR/$tdir/$tfile
	local flg_opts=""
	local found=""

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $comp_file"

	# first mirror is 1M followed by extension space to -1, second mirror
	# is 0-10M, then 10M-(-1),
	$LFS setstripe -N -E 1M -E-1 -z64M -N -E 10M -E-1 $comp_file ||
		error "Create $comp_file failed"

	# Write to first component, extending first component & staling
	# other mirror
	dd if=/dev/zero bs=2M count=1 of=$comp_file conv=notrunc ||
		error "dd to extend + stale failed"

	$LFS getstripe $comp_file

	flg_opts="--component-flags init"
	found=$($LFS find --component-end 65M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: First comp end incorrect"

	flg_opts="--component-flags extension"
	found=$($LFS find --component-start 65M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: Second comp start incorrect"

	flg_opts="--component-flags init,stale"
	found=$($LFS find --component-end 10M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: First mirror comp flags incorrect"

	# This component is staled because it overlaps the extended first
	# component of the primary mirror, even though it doesn't overlap
	# the actual write - thus not inited.
	flg_opts="--component-flags stale"
	found=$($LFS find --component-start 10M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: Second mirror comp flags incorrect"

	# mirror resync should not change the extents
	$LFS mirror resync $comp_file

	$LFS getstripe $comp_file

	flg_opts="--component-flags init"
	found=$($LFS find --component-end 65M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: First comp end incorrect"

	flg_opts="--component-flags extension"
	found=$($LFS find --component-start 65M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: Second comp start incorrect"

	flg_opts="--component-flags init"
	found=$($LFS find --component-end 10M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: First mirror comp flags incorrect"

	# a resync does not instantiate components beyond the file size
	flg_opts="--component-flags init"
	(( MDS1_VERSION >= $(version_code 2.17.62) &&
	   CLIENT_VERSION >= $(version_code 2.17.62) )) &&
		flg_opts="--component-flags ^init,^stale"
	found=$($LFS find --component-start 10M $flg_opts $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: Second mirror comp flags incorrect"

	sel_layout_sanity $comp_file 5
}
run_test 204b "FLR write/stale/resync tests with self-extending primary"

# FLR + SEL failed extension & component removal
# extension space in second mirror
test_204c() {
	[ $OSTCOUNT -lt 2 ] && skip "needs >= 2 OSTs"
	[ "$MDS1_VERSION" -lt $(version_code $SEL_VER) ] &&
		skip "skipped for lustre < $SEL_VER"

	local comp_file=$DIR/$tdir/$tfile
	local found=""
	local ost_idx1=0
	local ost_name=$(ostname_from_index $ost_idx1)

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $comp_file"

	# first mirror is is 0-10M, then 10M-(-1), second mirror is 0-1M, then
	# extension space from 1M to 1G, then normal space to -1
	$LFS setstripe -N -E 10M -E-1 -N -E 1M -E 1G -i $ost_idx1 -z 64M \
		-E -1 $comp_file || error "Create $comp_file failed"

	do_facet ost1 $LCTL set_param -n obdfilter.$ost_name.degraded=1
	sleep_maxage

	# write to first comp (0 - 10M) of mirror 1, extending + staling
	# first + second comp of mirror 2
	dd if=/dev/zero bs=2M count=1 of=$comp_file conv=notrunc
	RC=$?

	do_facet ost1 $LCTL set_param -n obdfilter.$ost_name.degraded=0
	sleep_maxage

	[ $RC -eq 0 ] || error "dd to extend + stale failed"

	$LFS getstripe $comp_file

	found=$($LFS find --component-start 0m --component-end 1m \
		--comp-flags init,stale $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: First mirror comp incorrect"

	found=$($LFS find --component-start 1m --component-end EOF \
		--comp-flags stale,^init $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: Second mirror comp incorrect"

	local mirror_id=$($LFS getstripe --component-start=1m	\
			 --component-end=EOF $comp_file |	\
			 grep lcme_mirror_id | awk '{ print $2 }')

	[[ $mirror_id -eq 2 ]] ||
		error "component not in correct mirror? $mirror_id"

	$LFS mirror resync $comp_file

	$LFS getstripe $comp_file

	# component dimensions should not change from resync
	found=$($LFS find --component-start 1m --component-end EOF \
		--component-flags init $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: Second mirror comp incorrect"

	sel_layout_sanity $comp_file 4
}
run_test 204c "FLR write/stale/resync test with component removal"

# Successful repeated component in primary mirror
test_204d() {
	[ $OSTCOUNT -lt 2 ] && skip "needs >= 2 OSTs"
	[ "$MDS1_VERSION" -lt $(version_code $SEL_VER) ] &&
		skip "skipped for lustre < $SEL_VER"

	local comp_file=$DIR/$tdir/$tfile
	local found=""

	wait_delete_completed
	wait_mds_ost_sync
	test_mkdir $DIR/$tdir
	stack_trap "rm -f $comp_file"

	# first mirror is 64M followed by extension space to -1, second mirror
	# is 0-10M, then 10M-(-1)
	$LFS setstripe -N -E-1 -z64M -N -E 10M -E-1 $comp_file ||
		error "Create $comp_file failed"

	local ost_idx1=$($LFS getstripe -I65537 -i $comp_file)
	local ost_name=$(ostname_from_index $ost_idx1)
	# degrade OST for first comp so we won't extend there
	do_facet ost$((ost_idx1+1)) $LCTL set_param -n \
		obdfilter.$ost_name.degraded=1
	sleep_maxage

	# Write beyond first component, causing repeat & stale second mirror
	dd if=/dev/zero bs=1M count=1 seek=66 of=$comp_file conv=notrunc
	RC=$?

	do_facet ost$((ost_idx1+1)) $LCTL set_param -n \
		obdfilter.$ost_name.degraded=0
	sleep_maxage

	[ $RC -eq 0 ] || error "dd to repeat & stale failed"

	$LFS getstripe $comp_file

	found=$($LFS find --component-start 64m --component-end 128m \
		--component-flags init $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: Repeat comp incorrect"

	local ost_idx2=$($LFS getstripe --component-start=64m		\
			 --component-end=128m --component-flags=init	\
			 -i $comp_file)
	[[ $ost_idx1 -eq $ost_idx2 ]] && error "$ost_idx1 == $ost_idx2"
	local mirror_id=$($LFS getstripe --component-start=64m		\
			 --component-end=128m --component-flags=init	\
			 $comp_file | grep lcme_mirror_id | awk '{ print $2 }')
	[[ $mirror_id -eq 1 ]] ||
		error "component not in correct mirror: $mirror_id, not 1"

	$LFS mirror resync $comp_file

	$LFS getstripe $comp_file

	# component dimensions should not change from resync
	found=$($LFS find --component-start 0m --component-end 64m \
		--component-flags init $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: first comp incorrect"
	found=$($LFS find --component-start 64m --component-end 128m \
		--component-flags init $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: repeat comp incorrect"

	sel_layout_sanity $comp_file 5
}
run_test 204d "FLR write/stale/resync sel test with repeated comp"

# Successful repeated component, SEL in non-primary mirror
test_204e() {
	[ $OSTCOUNT -lt 2 ] && skip "needs >= 2 OSTs"
	[ "$MDS1_VERSION" -lt $(version_code $SEL_VER) ] &&
		skip "skipped for lustre < $SEL_VER"

	local comp_file=$DIR/$tdir/$tfile
	local found=""

	wait_delete_completed
	wait_mds_ost_sync

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $comp_file"

	# first mirror is is 0-100M, then 100M-(-1), second mirror is extension
	# space to -1 (-z 64M, so first comp is 0-64M)
	# Note: we have to place both 1st components on OST0, otherwise 2 OSTs
	# will be not enough - one will be degraded, the other is used on
	# an overlapping mirror.
	$LFS setstripe -N -E 100M -i 0 -E-1 -N -E-1 -i 0 -z 64M $comp_file ||
		error "Create $comp_file failed"

	local ost_idx1=$($LFS getstripe --component-start=0 \
			 --component-end=64m -i $comp_file)
	local ost_name=$(ostname_from_index $ost_idx1)
	# degrade OST for first comp of 2nd mirror so we won't extend there
	do_facet ost$((ost_idx1+1)) $LCTL set_param -n \
		obdfilter.$ost_name.degraded=1
	sleep_maxage

	$LFS getstripe $comp_file

	# Write to first component, stale & instantiate second mirror components
	# overlapping with the written component (0-100M);
	dd if=/dev/zero bs=2M count=1 of=$comp_file conv=notrunc
	RC=$?

	do_facet ost$((ost_idx1+1)) $LCTL set_param -n \
		obdfilter.$ost_name.degraded=0
	sleep_maxage
	$LFS getstripe $comp_file

	[ $RC -eq 0 ] || error "dd to repeat & stale failed"

	found=$($LFS find --component-start 0m --component-end 64m \
		--component-flags init,stale $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: first comp incorrect"

	# was repeated due to degraded ost
	found=$($LFS find --component-start 64m --component-end 128m \
		--component-flags init,stale $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: repeated comp incorrect"

	local ost_idx2=$($LFS getstripe --component-start=64m		\
			 --component-end=128m --component-flags=init	\
			 -i $comp_file)
	[[ $ost_idx1 -eq $ost_idx2 ]] && error "$ost_idx1 == $ost_idx2"
	local mirror_id=$($LFS getstripe --component-start=0m		\
			 --component-end=64m --component-flags=init	\
			 $comp_file | grep lcme_mirror_id | awk '{ print $2 }')
	[[ $mirror_id -eq 2 ]] ||
		error "component not in correct mirror? $mirror_id"

	$LFS mirror resync $comp_file

	$LFS getstripe $comp_file

	# component dimensions should not change from resync
	found=$($LFS find --component-start 0m --component-end 64m \
		--component-flags init,^stale $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: first comp incorrect"
	found=$($LFS find --component-start 64m --component-end 128m \
		--component-flags init,^stale $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: repeated comp incorrect"

	sel_layout_sanity $comp_file 5
}
run_test 204e "FLR write/stale/resync sel test with repeated comp"

# FLR + SEL: failed repeated component, SEL in non-primary mirror
test_204f() {
	[ $OSTCOUNT -lt 2 ] && skip "needs >= 2 OSTs"
	[ "$MDS1_VERSION" -lt $(version_code $SEL_VER) ] &&
		skip "skipped for lustre < $SEL_VER"

	local comp_file=$DIR/$tdir/$tfile
	local found=""

	wait_delete_completed
	wait_mds_ost_sync
	test_mkdir $DIR/$tdir
	stack_trap "rm -f $comp_file"

	pool_add $TESTNAME || error "Pool creation failed"
	pool_add_targets $TESTNAME 0 1 || error "Pool add targets failed"

	# first mirror is is 0-100M, then 100M-(-1), second mirror is extension
	# space to -1 (-z 64M, so first comp is 0-64M)
	$LFS setstripe -N -E 100M -E-1 -N --pool="$TESTNAME" \
		-E-1 -c 1 -z 64M $comp_file || error "Create $comp_file failed"

	local ost_name0=$(ostname_from_index 0)
	local ost_name1=$(ostname_from_index 1)

	# degrade both OSTs in pool, so we'll try to repeat, then fail and
	# extend original comp
	do_facet ost1 $LCTL set_param -n obdfilter.$ost_name0.degraded=1
	do_facet ost2 $LCTL set_param -n obdfilter.$ost_name1.degraded=1
	sleep_maxage

	# a write to the 1st component, 100M length, which will try to stale
	# the first 100M of mirror 2, attempting to extend its 0-64M component
	dd if=/dev/zero bs=2M count=1 of=$comp_file conv=notrunc
	RC=$?

	do_facet ost1 $LCTL set_param -n obdfilter.$ost_name0.degraded=0
	do_facet ost2 $LCTL set_param -n obdfilter.$ost_name1.degraded=0
	sleep_maxage

	[ $RC -eq 0 ] || error "dd to extend mirror comp failed"

	$LFS getstripe $comp_file

	found=$($LFS find --component-start 0m --component-end 128m \
		--component-flags init,stale $comp_file | wc -l)
	[ $found -eq 1 ] || error "write: First mirror comp incorrect"

	local mirror_id=$($LFS getstripe --component-start=0m		\
			 --component-end=128m --component-flags=init	\
			 $comp_file | grep lcme_mirror_id | awk '{ print $2 }')

	[[ $mirror_id -eq 2 ]] ||
		error "component not in correct mirror? $mirror_id, not 2"

	$LFS mirror resync $comp_file

	$LFS getstripe $comp_file

	# component dimensions should not change from resync
	found=$($LFS find --component-start 0m --component-end 128m \
		--component-flags init,^stale $comp_file | wc -l)
	[ $found -eq 1 ] || error "resync: First mirror comp incorrect"

	sel_layout_sanity $comp_file 4
}
run_test 204f "FLR write/stale/resync sel w/forced extension"

function test_205a() {
	local tf=$DIR/$tfile
	local mirrors

	$LFS setstripe -c1 $tf
	$LFS mirror extend -N $tf
	mirrors=$($LFS getstripe $tf | grep lcme_mirror_id | wc -l )
	(( $mirrors == 2 )) || error "no new mirror was created?"

	$LFS mirror extend -N --flags=prefer $tf
	mirrors=$($LFS getstripe $tf | grep lcme_mirror_id | wc -l )
	(( $mirrors == 3 )) || error "no new mirror with prefer flag was created?"

	$($LFS getstripe $tf | grep lcme_flags: | tail -1 | grep -q prefer) ||
		error "prefer flag was not set on the new mirror"
}
run_test 205a "lfs mirror extend to set prefer flag"

function test_205b() {
	if (( MDS1_VERSION <= $(version_code v2_15_61-245-g37e1316050) )) ; then
		skip "Need MDS > v2_15_61-245-g37e1316050 to test nocompr flag"
	fi

	local tf=$DIR/$tfile
	local mirrors

	$LFS setstripe -c1 $tf ||
		error "$LFS setstripe -c $tf failed"

	$LFS mirror extend -N --flags=nocompr $tf ||
		error "$LFS mirror extend -N --flags=nocompr $tf failed"

	mirrors=$($LFS getstripe $tf | grep lcme_mirror_id | wc -l )
	(( $mirrors == 2 )) || error "no new mirror with nocompr flag was created?"

	$($LFS getstripe $tf | grep lcme_flags: | tail -1 | grep -q nocompr) ||
		error "nocompr flag was not set on the new mirror"

	$LFS mirror extend -N --flags=prefer,nocompr $tf ||
		error "$LFS mirror extend -N --flags=prefer,nocompr $tf failed"
	mirrors=$($LFS getstripe $tf | grep lcme_mirror_id | wc -l )

	(( $mirrors == 3 )) || error "no new mirror with prefer,nocompr flags was created?"

	$($LFS getstripe $tf | grep lcme_flags: | tail -1 | grep -q "prefer,nocompr") ||
		error "prefer,nocompr flags were not set on the new mirror"
}
run_test 205b "lfs mirror extend to set nocompr flag"

function test_206() {
	# create a new OST pool
	local pool_name=$TESTNAME

	create_pool $FSNAME.$pool_name ||
		error "create OST pool $pool_name failed"
	# add OSTs into the pool
	pool_add_targets $pool_name 0 1 ||
		error "add OSTs into pool $pool_name failed"

	$LFS setstripe -c1 --pool=$pool_name $DIR/$tfile ||
		error "can't setstripe"
	$LFS mirror extend -N $DIR/$tfile ||
		error "can't create replica"
	if $LFS getstripe $DIR/$tfile | grep -q prefer ; then
		$LFS getstripe $DIR/$tfile
		error "prefer found"
	fi
	$LFS setstripe --comp-set --comp-flags=prefer -p $pool_name $DIR/$tfile || {
		$LFS getstripe $DIR/$tfile
		error "can't setstripe prefer"
	}

	if ! $LFS getstripe $DIR/$tfile | grep -q prefer ; then
		$LFS getstripe $DIR/$tfile
		error "no prefer found"
	fi

	# destroy OST pool
	destroy_test_pools
}
run_test 206 "lfs setstripe -pool .. --comp-flags=.. "

test_207() {
	local file=$DIR/$tfile
	local tmpfile=$DIR/$tfile-tt

	(( $MDS1_VERSION >= $(version_code v2_14_50-161-g571f3cf111) )) ||
		skip "Need MDS >= 2.14.50.161 for stale components fix"

	stack_trap "rm -f $tmpfile $file"

	# generate data for verification
	dd if=/dev/urandom of=$tmpfile bs=1M count=1 ||
		error "can't generate file with random data"

	# create a mirrored file with one stale replica
	$LFS mirror create -N -S 4M -c 2 -N -S 1M -c -1 $file ||
		error "create mirrored file $file failed"
	get_mirror_ids $file
	echo "mirror IDs: ${mirror_array[*]}"

	dd if=$tmpfile of=$file bs=1M || error "can't copy"
	get_mirror_ids $file
	echo "mirror IDs: ${mirror_array[*]}"

	drop_client_cache
	cmp $tmpfile $file || error "files don't match"
	get_mirror_ids $file
	echo "mirror IDs: ${mirror_array[*]}"

	# mirror creation should work fine
	$LFS mirror extend -N -S 8M -c -1 $file ||
		error "mirror extend $file failed"

	get_mirror_ids $file
	echo "mirror IDs: ${mirror_array[*]}"

	drop_client_cache
	$LFS mirror verify -v $file && error "verification failed" || true
	cmp $tmpfile $file || error "files don't match"
}
run_test 207 "create another replica with existing out-of-sync one"

function check_ost_used() {
	local ddarg
	local ost
	local i
	local file=$1
	local io=$2

	shift 2

	cancel_lru_locks osc # to drop pages
	cancel_lru_locks mdc # to refresh layout
	# XXX: cancel_lru_locks mdc doesn't work
	# XXX: need a better way to reload the layout
	umount_client $MOUNT || error "umount failed"
	mount_client $MOUNT || error "mount failed"

	# refresh non-rotation status on MDTs
	sleep 10
	touch $DIR/$tfile-temp
	rm -f $DIR/$tfile-temp
	# refresh non-rotational status on the client
	$LFS df >&/dev/null
	sleep 2

	$LCTL set_param osc.*.stats=clear >/dev/null
	if [[ $io == "read" ]]; then
		ddarg="if=$file of=/dev/null"
	elif [[ $io == "write" ]]; then
		ddarg="if=/dev/zero of=$file"
	else
		error "unknown type $io"
	fi
	dd $ddarg bs=8M count=1 || error "can't $io $file"
	cancel_lru_locks osc

	# check only specified OSTs got reads
	for ((ost = 0; ost < $OSTCOUNT; ost++)); do
		local nr=$($LCTL get_param -n \
			osc.$(ostname_from_index $ost)-osc-[-0-9a-f]*.stats |
			awk "/ost_$io/{print \$2}")
		nr=${nr:-0}
		if [[ " $* " =~ " $ost " ]]; then
			(( nr > 0 )) || error "expected reads on $ost"
		else
			(( nr == 0 )) || error "unexpected $nr reads on $ost"
		fi
	done
}

test_208a() {
	local tf=$DIR/$tfile
	local osts=$(osts_nodes)

	(( $OSTCOUNT >= 4 )) || skip "needs >= 4 OSTs"
	(( $MDS1_VERSION >= $(version_code 2.14.55) )) ||
		skip "Need MDS version at least 2.14.55"

	local p="$TMP/$TESTSUITE-$TESTNAME.parameters"

	save_lustre_params $(get_facets OST) osd*.*OST*.nonrotational > $p
	stack_trap "restore_lustre_params < $p; rm -f $p"

	stack_trap "rm -f $tf"
	$LFS setstripe -i0 -c1 $tf || error "can't setstripe"
	dd if=/dev/zero of=$tf bs=8M count=1 || error "can't dd (1)"
	$LFS mirror extend -N -c1 -o1 $tf || error "can't create mirror"
	$LFS mirror extend -N -c2 -o 2,3 $tf || error "can't create mirror"
	$LFS mirror resync --only 2 --force-resync $tf ||
		error "can't resync mirror 2"
	$LFS mirror resync --only 3 --force-resync $tf ||
		error "can't resync mirror 3"
	$LFS getstripe $tf

	log "set OST0000 non-rotational"
	do_nodes $osts \
		$LCTL set_param osd*.*OST*.nonrotational=0
	do_nodes $osts \
		$LCTL set_param osd*.*OST0000*.nonrotational=1
	check_ost_used $tf read 0

	log "set OST0002 and OST0003 non-rotational, two fast OSTs is better"
	do_nodes $osts \
		$LCTL set_param osd*.*OST*.nonrotational=0
	do_nodes $osts \
		$LCTL set_param osd*.*OST0002*.nonrotational=1 \
			osd*.*OST0003*.nonrotational=1
	check_ost_used $tf read 2 3

	log "set mirror 1 on OST0001 preferred"
	$LFS setstripe --comp-set -I 0x20001 --comp-flags=prefer $tf ||
		error "can't set prefer"
	check_ost_used $tf read 1
}
run_test 208a "mirror selection to prefer non-rotational devices for reads"

test_208b() {
	local tf=$DIR/$tfile
	local osts=$(osts_nodes)

	(( $OSTCOUNT >= 4 )) || skip "needs >= 4 OSTs"
	(( $MDS1_VERSION >= $(version_code 2.14.55) )) ||
		skip "Need MDS version at least 2.14.55"

	local p="$TMP/$TESTSUITE-$TESTNAME.parameters"

	save_lustre_params $(get_facets OST) osd*.*OST*.nonrotational > $p
	stack_trap "restore_lustre_params < $p; rm -f $p"

	stack_trap "rm -f $tf"
	$LFS setstripe -i0 -c1 -S1M $tf || error "can't setstripe"
	dd if=/dev/zero of=$tf bs=8M count=1 || error "can't dd (1)"
	$LFS mirror extend -N -c1 -o1 $tf || error "can't create mirror"
	$LFS mirror extend -N -c2 -o 2,3 $tf || error "can't create mirror"
	$LFS mirror resync --only 2 --force-resync $tf ||
		error "can't resync mirror 2"
	$LFS mirror resync --only 3 --force-resync $tf ||
		error "can't resync mirror 3"
	$LFS getstripe $tf | grep -q flags.*stale && error "still stale"

	log "set OST0000 non-rotational"
	do_nodes $osts \
		$LCTL set_param osd*.*OST*.nonrotational=0
	do_nodes $osts \
		$LCTL set_param osd*.*OST0000*.nonrotational=1
	check_ost_used $tf write 0
	$LFS mirror resync --only 2 --force-resync $tf ||
		error "can't resync mirror 2"
	$LFS mirror resync --only 3 --force-resync $tf ||
		error "can't resync mirror 3"

	log "set OST0002 and OST0003 non-rotational, two fast OSTs is better"
	do_nodes $osts \
		$LCTL set_param osd*.*OST*.nonrotational=0
	do_nodes $osts \
		$LCTL set_param osd*.*OST0002*.nonrotational=1 \
			osd*.*OST0003*.nonrotational=1
	check_ost_used $tf write 2 3
	$LFS mirror resync --only 2 --force-resync $tf ||
		error "can't resync mirror 2"
	$LFS mirror resync --only 3 --force-resync $tf ||
		error "can't resync mirror 3"

	log "set mirror 1 on OST0001 preferred"
	$LFS setstripe --comp-set -I 0x20001 --comp-flags=prefer $tf ||
		error "can't set prefer"
	check_ost_used $tf write 1
}
run_test 208b "mirror selection to prefer non-rotational devices for writes"

test_209a() {
	local tf=$DIR/$tfile
	local tmpfile="$TMP/$TESTSUITE-$TESTNAME-multiop.output"
	local p="$TMP/$TESTSUITE-$TESTNAME.parameters"
	local osts=$(osts_nodes)

	stack_trap "rm -f $tmpfile"

	mkdir -p $MOUNT2 && mount_client $MOUNT2
	stack_trap "umount_client $MOUNT2"

	# to make replica on ost1 preferred for new writes
	save_lustre_params $(get_facets OST) osd*.*OST*.nonrotational > $p
	stack_trap "restore_lustre_params < $p; rm -f $p"
	do_nodes $osts \
		$LCTL set_param osd*.*OST*.nonrotational=0
	do_nodes $osts \
		$LCTL set_param osd*.*OST0001*.nonrotational=1

	$LFS setstripe -c1 -i0 $tf || errro "can't create $tf"
	echo "AAAA" >$tf
	$LFS mirror extend -N -o1 $tf || error "can't make replica"
	log "replicated file created"

	cancel_lru_locks mdc
	cancel_lru_locks osc

	log "open(O_RDONLY) and first read from OST"
	$MULTIOP $tf vvoO_RDONLY:r4_z0r4_z0r4c >$tmpfile &
	PID=$!
	sleep 1
	log "first read complete"

	echo "BBBB" | dd bs=1 count=4 of=$DIR2/$tfile conv=notrunc ||
		error "can't write BBBB"
	log "BBBB written which made replica on ost1 stale"

	log "fast read from pagecache in the original process"
	kill -USR1 $PID
	sleep 1

	log "read via $DIR2 new open(2)"
	$MULTIOP $DIR2/$tfile vvoO_RDONLY:r4c

	log "fast read from pagecache after 5s in the original process"
	sleep 5
	kill -USR1 $PID
	wait $PID
	cat $tmpfile
	local nr=$(grep "BBBB" $tmpfile | wc -l)
	(( nr == 2 )) || {
		cat $tmpfile
		error "$nr != 2"
	}

	log "read via new open(2)"
	$MULTIOP $tf vvoO_RDONLY:r4c
}
run_test 209a "skip fast reads after layout invalidation"

function sum_ost_reads() {
	$LCTL get_param -n osc.$FSNAME-OST*-osc-[-0-9a-f]*.stats |
		awk '/^ost_read/{sum=sum+$2}END{print sum}'
}

test_209b() {
	local tf=$DIR/$tfile

	dd if=/dev/zero of=$tf bs=4k count=2 || error "can't create file"
	cancel_lru_locks osc
	echo "the very first read"
	cat $tf >/dev/null || error "can't read"

	# cancel layout lock
	cancel_lru_locks mdc

	# now read again, data must be in the cache, so no ost reads
	$LCTL set_param osc.*.stats=clear >/dev/null
	echo "read with warm cache"
	cat $tf >/dev/null || error "can't read"
	nr=$(sum_ost_reads)
	(( nr == 0 )) || error "reads with warm cache"

	# now verify we can catch reads at all
	cancel_lru_locks osc
	cat $tf >/dev/null || error "can't read"
	nr=$(sum_ost_reads)
	(( nr > 0 )) || error "no reads with cold cache"
}
run_test 209b "pagecache can be used after LL cancellation"

test_210a() {
	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	dd if=/dev/zero of=$tf bs=1M count=1 || error "can't dd"
	$LFS mirror extend -N $tf || error "can't mirror"

	# break the layout at its next change, which the extend may not be
	local id=$($LFS getstripe $tf |
		   awk '/lcme_id/ { id = $2 } END { print id }')

#define OBD_FAIL_LOV_INVALID_OSTIDX		    0x1428
	do_facet mds1 "$LCTL set_param fail_loc=0x1428"
	stack_trap "do_facet mds1 $LCTL set_param fail_loc=0"
	$LFS setstripe --comp-set -I $id --comp-flags=prefer $tf ||
		error "can't set prefer on $id"
	$LFS getstripe -v $tf
	stat $tf || error "can't stat"
}
run_test 210a "handle broken mirrored lovea"

test_210b() {
	local tf=$DIR/$tfile

	[ "$FSTYPE" != "zfs" ] || skip "ZFS file number is not accurate"

	$LFS setstripe -i0 -c1 $tf || error "can't create file"
	dd if=/dev/zero of=$tf bs=1M count=1 || error "can't dd"

	local ostdev=$(ostdevname 1)
	local fids=($($LFS getstripe $DIR/$tfile | grep 0x))
	local fid="${fids[3]}:${fids[2]}:0"
	local objpath=$(ost_fid2_objpath ost1 $fid)
	local cmd="$DEBUGFS -c -R \\\"stat $objpath\\\" $ostdev"

	local ino=$(do_facet ost1 $cmd | grep Inode:)
	[[ -n $ino ]] || error "can't access obj object: $objpath"

	$LFS mirror extend -N $tf || error "can't mirror"

	# break the layout at its next change, which the extend may not be
	local id=$($LFS getstripe $tf |
		   awk '/lcme_id/ { id = $2 } END { print id }')

#define OBD_FAIL_LOV_INVALID_OSTIDX		    0x1428
	do_facet mds1 "$LCTL set_param fail_loc=0x1428"
	stack_trap "do_facet mds1 $LCTL set_param fail_loc=0"
	$LFS setstripe --comp-set -I $id --comp-flags=prefer $tf ||
		error "can't set prefer on $id"

	# now remove the file with bogus ostidx in the striping info
	rm $tf || error "can't remove"
	[[ -f $tf ]] && error "rm failed"
	wait_delete_completed

	local ino=$(do_facet ost1 $cmd | grep Inode:)
	[[ -z $ino ]] || error "still CAN access obj object: $objpath"
}
run_test 210b "handle broken mirrored lovea (unlink)"

# LU-18468
test_211() {
	local tf=$DIR/$tfile

	dd if=/dev/zero of=$tf bs=$PAGE_SIZE count=10 oflag=direct ||
		error "error writing initial data to '$tf'"

	$LFS mirror extend -N $tf || error "error extending mirror for '$tf'"

	dd if=/dev/zero of=$tf bs=$PAGE_SIZE count=1 oflag=direct ||
		error "error writing $((PAGE_SIZE/1024))k to '$tf'"
	echo "size after second write"
	ls -la $tf
	md5_1=$(md5sum $tf) || error "error getting first md5sum of '$tf'"

	$LFS mirror delete --mirror-id=1 $tf ||
		error "error deleting mirror 1 of '$tf'"
	echo "size after mirror delete"
	ls -la $tf
	md5_2=$(md5sum $tf) || error "error getting second md5sum of '$tf'"
	[[ "${md5_1%% *}" = "${md5_2%% *}" ]] ||
		error "md5sums don't match after mirror ops on '$tf'"
}
run_test 211 "mirror delete should not cause bad size"

test_212a() {
	local tf=$DIR/$tfile

	$LFS mirror create -N2 $tf || error "create mirrored file $tf failed"

	# write some data to the file
	echo "data for test" > $tf || error "write $tf failed"

	# verify file is in write-pending state after initial write
	verify_flr_state $tf "wp"

	# resync to get to read-only state
	$LFS mirror resync $tf

	# verify file is now in read-only state (no stale components)
	verify_flr_state $tf "ro"

	# Verify should return success when mirrors are consistent
	$LFS mirror verify $tf ||
		error "mirror verify should succeed when mirrors are consistent"

	$LFS setstripe --comp-set --comp-flags=stale --mirror-id=2 $tf ||
		error "Failed to set stale flag to $tf for mirror 2"

	$LFS getstripe --mirror-id=2 $tf | grep -q stale ||
		error "no stale components found for mirror 2"

	# Verify should return error when mirrors have stale components
	$LFS mirror verify $tf &&
		error "verify should return error when components are stale" ||
			true
}
run_test 212a "Testing lfs setstripe --comp-set --comp-flags=stale --mirror-id"

test_212b() {
	local tf=$DIR/$tfile

	# Create 3-mirror file for comprehensive testing
	$LFS mirror create -N3 $tf || error "create 3-mirror file $tf failed"

	# Write initial data to all mirrors
	echo "initial data for all mirrors" > $tf || error "write $tf failed"
	$LFS mirror resync $tf || error "initial resync failed"
	verify_flr_state $tf "ro"

	# Verify behavior with consistent mirrors
	$LFS mirror verify -v $tf ||
		error "verify should succeed with consistent mirrors"

	# Create inconsistency by writing to specific mirror
	echo "Writing different data to mirror 2 only"
	$LFS mirror write -N 2 $tf <<< "mirror 2 specific data" ||
		error "failed to write to mirror 2"

	# Verify should fail with inconsistent mirrors
	echo "=== Verify inconsistent mirrors ==="
	$LFS mirror verify $tf &&
		error "verify should fail when mirrors are inconsistent" ||
		echo "verify correctly failed with inconsistent mirrors"

	# Test --stale option behavior
	$LFS mirror verify --stale $tf
	local stale_rc=$?

	if [ $stale_rc -eq 0 ]; then

		# Check if any mirrors were marked as stale
		local stale_count=$($LFS getstripe $tf | grep -c "stale")
		if [ $stale_count -gt 0 ]; then
			echo "Found $stale_count stale components"
		else
			error "No stale components found"
		fi
	else
		error "mirror verify --stale failed with rc=$stale_rc"
	fi

	# Resync and verify final state
	echo "=== Resync and final verification ==="
	$LFS mirror resync $tf || error "final resync failed"
	verify_flr_state $tf "ro"

	$LFS mirror verify $tf ||
		error "mirrors should be consistent after final resync"

	echo "verify --stale test completed successfully"
}
run_test 212b "Testing lfs mirror verify --stale option"

# io_scope exits with the errno from llapi_io_scope_set().
# io_scope_errno <errno> <io_scope args>: io_scope must exit with <errno>
io_scope_errno() {
	local want=$1
	local rc

	shift
	io_scope "$@"
	rc=$?
	(( rc == want )) || error "io_scope $*: expected $want, got $rc"
}

test_213a() {
	local tf=$DIR/$tfile
	# io_scope exits with the errno from llapi_io_scope_set()
	local EOPNOTSUPP=95
	local EINVAL=22
	local scope
	local mid
	local idx

	stack_trap "rm -f $tf"
	$LFS mirror create -N2 -c1 $tf || error "mirror create failed"

	io_scope -s FILE $tf || error "FILE set_scope failed"
	# FILE takes no stripe index
	io_scope_errno $EINVAL -s FILE -x 1 $tf

	# MIRROR and STRIPE need a mirror ID in [1, 0x7FFF]
	for scope in MIRROR STRIPE; do
		io_scope -s $scope -i 1 $tf || error "$scope id 1 failed"
		io_scope -s $scope -i 32767 $tf ||
			error "$scope id 0x7FFF failed"
		for mid in 0 32768 4294967295; do
			io_scope_errno $EINVAL -s $scope -i $mid $tf
		done
	done

	# Only STRIPE takes a stripe index, less than
	# LOV_EC_MAX_CODING_STRIPES (15). It is not checked against p
	# until a read or write needs it.
	io_scope_errno $EINVAL -s MIRROR -i 1 -x 1 $tf
	io_scope -s STRIPE -i 1 -x 14 $tf || error "STRIPE idx 14 failed"
	for idx in 15 16 4294967295; do
		io_scope_errno $EINVAL -s STRIPE -i 1 -x $idx $tf
	done

	# OBJECT is reserved
	io_scope_errno $EOPNOTSUPP -s OBJECT $tf

	# resync writes the stale mirror through SET_MIRROR, which stays
	# an alias for {MIRROR, id}
	dd if=/dev/zero of=$tf bs=64k count=1 conv=notrunc oflag=direct \
		2>/dev/null || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	$LFS mirror verify $tf || error "mirrors differ after resync"

	# a non-parity component ignores the stripe index
	for mid in 1 2; do
		io_scope -s STRIPE -i $mid -x 14 -r $tf ||
			error "STRIPE read of mirror $mid failed"
	done
}
run_test 213a "I/O scope SET ioctl"

test_213b() {
	local tf=$DIR/$tfile
	local olv

	stack_trap "rm -f $tf"
	$LFS setstripe -c1 $tf || error "setstripe $tf failed"

	# a non-FLR file has no generation to check the version against
	io_scope -s MIRROR -i 1 -v 0x3fffffff -w $tf ||
		error "MIRROR write with layout version failed"
	olv=$(get_ost_layout_version $tf)
	(( olv == 0 )) || error "non-FLR write set OST layout version $olv"

	$LFS mirror extend -N $tf || error "mirror extend $tf failed"
	dd if=/dev/zero of=$tf bs=4k count=1 conv=notrunc oflag=direct ||
		error "write to mirrored $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	verify_ost_layout_version $tf
}
run_test 213b "I/O scope layout version is not sent for non-FLR file"

test_213c() {
	local tf=$DIR/$tfile
	local EINVAL=22
	local nomid=32767
	local mid
	local rc

	stack_trap "rm -f $tf"
	$LFS mirror create -N2 -c1 $tf || error "mirror create $tf failed"
	dd if=/dev/urandom of=$tf bs=4k count=1 oflag=direct conv=notrunc ||
		error "write $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	get_mirror_ids $tf
	mid=${mirror_array[0]}

	# a mirror scope must not reach the page cache
	io_scope -s MIRROR -i $mid -p 0:$PAGE_SIZE $tf ||
		error "DIO mirror read failed"
	io_scope -s MIRROR -i $mid -b -p 0:$PAGE_SIZE $tf
	rc=$?
	(( rc == EINVAL )) || error "buffered mirror read: rc = $rc"
	io_scope -s MIRROR -i $mid -b -w $tf
	rc=$?
	(( rc == EINVAL )) || error "buffered mirror write: rc = $rc"

	# a read keeps its scope when the scope is cleared during it
	[[ " ${mirror_array[*]} " != *" $nomid "* ]] ||
		error "$tf has mirror $nomid"
	io_scope -s MIRROR -i $nomid -p 0:$PAGE_SIZE $tf
	rc=$?
	(( rc == EINVAL )) || error "read from no mirror: rc = $rc"

	#define OBD_FAIL_LLITE_READ_PAUSE	0x1431
	$LCTL set_param fail_loc=0x1431 fail_val=5
	stack_trap "$LCTL set_param fail_loc=0 fail_val=0"
	io_scope -s MIRROR -i $nomid -S $tf
	rc=$?
	# CFS_FAILED is set once the read reached the pause
	(( $($LCTL get_param -n fail_loc) & 0x40000000 )) ||
		error "read pause not hit"
	(( rc == EINVAL )) || error "scope changed during read: rc = $rc"
}
run_test 213c "I/O scope is DIO only and stable during an operation"

complete_test $SECONDS
check_and_cleanup_lustre
exit_status

#!/usr/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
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

ALWAYS_EXCEPT="$SANITY_EC_EXCEPT "

# tests 41d: a degraded mmap read never completes.  The OSC alternates
# between "too many resent retries" and osc_brw_redo_request() forever,
# so -EIO never reaches the LOV layer and CIT_FAULT never switches to
# CIT_EC_RD.  The read hangs until the harness kills the node rather
# than failing, so it stays off until the retry loop is fixed.
# tests 53a: a recovery read at a non-zero offset intermittently
# reconstructs wrong data.  Measured at 2 failures in 10 runs, and it
# still fails 1 in 10 with the proactive dead-OST detection applied, so
# it is not the reconstruction bug the other offset tests hit (LU-12668)
always_except LU-20708 41d
always_except LU-20709 53a

if [[ "$ost1_FSTYPE" == "zfs" ]]; then
	# test 5b: EC resync hole-punches stale parity, but osd-zfs has no
	# fallocate hole-punch, so resync fails with EOPNOTSUPP (LU-20435)
	always_except LU-20435 5b 12b 12e
fi

build_test_filter

check_and_setup_lustre

(( MDS1_VERSION >= $(version_code 2.17.52) )) ||
	skip "Need MDS version at least 2.17.52 for EC support"
DIR=${DIR:-$MOUNT}
assert_DIR
rm -rf $DIR/[Rdfs][0-9]*

(( UID != 0 || RUNAS_ID != 0 )) ||
	error "\$RUNAS_ID set to 0, but \$UID is also 0!"

check_runas_id $RUNAS_ID $RUNAS_GID $RUNAS

# the EC read-fault helpers select OSTs through a 16-bit fail_val mask
(( OSTCOUNT <= 16 )) ||
	error "limit used OST indexes to <= 15 for EC_FAULT_MASK"

# EC layouts are only usable once the client has negotiated parity
# support with the MDS at connect time; establish it deterministically
setup_pattern_negotiation

#
# Verify mirror count with an expected value for a given file.
#
verify_mirror_count() {
	local tf=$1
	local expected=$2
	local mirror_count=$($LFS getstripe -N $tf)

	(( mirror_count == expected )) || {
		$LFS getstripe -v $tf
		error "verify mirror count failed on $tf:" \
		      "$mirror_count != $expected"
	}
}

#
# Verify component count with an expected value for a given file.
#	$1 composite layout file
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
# Verify component has the parity flag set
#
verify_comp_parity() {
	local tf=$1
	local comp_id=$2
	local flags=$($LFS getstripe -I$comp_id $tf |
		      awk '/lcme_flags:/ { print $2 }')

	[[ $flags =~ "parity" ]] || {
		$LFS getstripe -I$comp_id -v $tf
		error "verify parity flag failed on $tf component $comp_id:" \
		      "flags=$flags"
	}
}

#
# Enable erasure coding and restore on exit
#
enable_ec() {
	(( OSTCOUNT >= 3 )) || skip "needs >= 3 OSTs for EC"

	local ec_enable=($($LCTL get_param -n llite.*.enable_erasure_coding))

	$LCTL set_param llite.*.enable_erasure_coding=1
	stack_trap "$LCTL set_param -n llite.*.enable_erasure_coding=$ec_enable"

	# Scale a generic EC layout to the number of available OSTs so the
	# tests run on any configuration with a small number of OSTs instead
	# of hard-coding a fixed geometry that needs a large OST count.
	# The raidset allocator requires a unique OST for every data stripe
	# plus one per parity in a single raidset, so keep data + parity <=
	# OSTCOUNT. Tests that need a specific geometry set their own values.
	EC_CSTRIPE=$((OSTCOUNT > 4 ? 2 : 1))
	EC_DSTRIPE=$((OSTCOUNT > 7 ? 6 : OSTCOUNT - EC_CSTRIPE))
	EC_MINSTRIPE=$((EC_DSTRIPE + EC_CSTRIPE))
	EC_ARG="--ec $EC_DSTRIPE+$EC_CSTRIPE"
}

#
# Verify EC stripe counts (data and coding stripes)
#
verify_ec_stripe_count() {
	local tf=$1
	local comp_id=$2
	local expected_dstripe=$3
	local expected_cstripe=$4
	local dstripe=$($LFS getstripe -I$comp_id $tf | \
			awk '/lcme_dstripe_count:/ { print $2 }')
	local cstripe=$($LFS getstripe -I$comp_id $tf | \
			awk '/lcme_cstripe_count:/ { print $2 }')

	[[ $dstripe = $expected_dstripe ]] || {
		$LFS getstripe -I$comp_id -v $tf
		error "verify dstripe count failed on $tf component $comp_id:" \
		      "$dstripe != $expected_dstripe"
	}

	[[ $cstripe = $expected_cstripe ]] || {
		$LFS getstripe -I$comp_id -v $tf
		error "verify cstripe count failed on $tf component $comp_id:" \
		      "$cstripe != $expected_cstripe"
	}
}

#
# Verify EC raidset map on a parity component.
#	$1 file
#	$2 parity component ID (empty to dump whole file)
#	$3 expected raidset count
#	$4+ substrings expected in raidset output lines
#
verify_ec_raidsets() {
	local tf=$1
	local comp_id=$2
	local expected_count=$3
	local output
	local -a cmd

	cmd=($LFS getstripe --ec-map)
	[[ -n "$comp_id" ]] && cmd+=(-I$comp_id)
	cmd+=($tf)

	output=$("${cmd[@]}")
	echo "$output"

	echo "$output" | verify_yaml ||
		error "verify raidset map failed on $tf: invalid YAML"

	echo "$output" | grep -q "lcme_id:" ||
		error "verify raidset map failed on $tf: missing lcme_id"

	local count=$(echo "$output" | awk '/lcme_ec_raidset_count:/ { print $2 }')
	(( count == expected_count )) ||
		error "$tf raidset count on comp $comp_id: $count != $expected_count"

	shift 3
	while (( $# > 0 )); do
		echo "$output" | grep -q "$1" ||
			error "verify raidset map failed on $tf:missing '$1'"
		shift
	done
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
	local start=$($LFS getstripe -I$comp_id --component-start $tf)
	local end=$($LFS getstripe -I$comp_id --component-end $tf)

	[[ $start = $expected_start ]] || {
		$LFS getstripe -I$comp_id -v $tf
		error "verify component start failed on $tf comp $comp_id:" \
		      "$start != $expected_start"
	}

	[[ $end = $expected_end ]] || {
		$LFS getstripe -I$comp_id -v $tf
		error "verify component end failed on $tf comp $comp_id:" \
		      "$end != $expected_end"
	}
}

#
# Verify FLR state (ro, wp, sp) for a given file
#
verify_flr_state() {
	local tf=$1
	local expected_state=$2

	local state=$($LFS getstripe -v $tf | awk '/lcm_flags/{ print $2 }')
	[[ $expected_state = $state ]] ||
		error "expected: $expected_state, actual $state"
}

#
# Verify component has stale flag set
#
verify_comp_stale() {
	local tf=$1
	local comp_id=$2
	local flags=$($LFS getstripe -I$comp_id $tf |
			awk '/lcme_flags:/ { print $2 }')

	[[ $flags =~ "stale" ]] || {
		$LFS getstripe -I$comp_id -v $tf
		error "verify stale flag failed on $tf component $comp_id:" \
		      "flags=$flags"
	}
}

#
# Verify stripe size matches between data and EC components
#
verify_ec_stripe_size() {
	local tf=$1
	local data_comp_id=$2
	local ec_comp_id=$3
	local data_stripe_size=$($LFS getstripe -I$data_comp_id $tf | \
				awk '/lmm_stripe_size:/ { print $2 }')
	local ec_stripe_size=$($LFS getstripe -I$ec_comp_id $tf | \
				awk '/lmm_stripe_size:/ { print $2 }')

	[[ $data_stripe_size = $ec_stripe_size ]] || {
		$LFS getstripe -v $tf
		error "stripe size mismatch on $tf:" \
		      "data component $data_comp_id has $data_stripe_size," \
		      "EC component $ec_comp_id has $ec_stripe_size"
	}
}

# Assign failure domain values to the OSTs
# This will assign failure domain values 1..$1 in round robin fashion to
# all OSTs
#
assign_failure_domain() {
	local maxfd=$1
	local ostnum ost ostname domain

	for ostnum in $(seq $OSTCOUNT); do
		ost=$((ostnum - 1))
		ostname=$(ostname_from_index $ost)
		domain=$((ost % maxfd + 1))
		do_facet ost$ostnum $LCTL set_param -n \
			obdfilter.$ostname.failure_domain=$domain
		# Wait until the domain is visible via statfs (MDS cache)
		wait_update_facet client \
			"$LFS df --ost=$ost --output=domain $MOUNT" \
			"$domain" ||
			error "OST$ost failure_domain not $domain"
	done
}

#
# Clear the failure domain for all OSTs
#
clear_failure_domain() {
	local ostnum ost ostname

	for ostnum in $(seq $OSTCOUNT); do
		ost=$((ostnum - 1))
		ostname=$(ostname_from_index $ost)
		do_facet ost$ostnum $LCTL set_param -n \
			obdfilter.$ostname.failure_domain=0
		wait_update_facet client \
			"$LFS df --ost=$ost --output=domain $MOUNT" "0" ||
			error "OST$ost failure_domain not cleared"
	done
	# Give the MDS-side LOD QOS statfs cache (refreshed at most every
	# 2 * ld_qos_maxage seconds, independent from the client-visible
	# $LFS df value checked above) time to pick up the cleared failure
	# domains before a subsequent test relies on them being gone.
	sleep 10
}

# number of different failure domains of OSTs $2..., for domains from
# "assign_failure_domain $1"
fdom_count() {
	local nfdom=$1
	local ost

	shift
	for ost in "$@"; do
		echo $((ost % nfdom))
	done | sort -u | wc -l
}

# check the data and parity stripes of each raid set of file $1 are in
# different failure domains, for domains from "assign_failure_domain $2"
check_raidset_fdoms() {
	local tf=$1
	local nfdom=$2
	local rs dcount dstart dend pstart pend osts

	# each raid set: RS, data count, data stripes A-B, parity stripes C-D
	while read rs dcount dstart dend pstart pend; do
		osts="$(get_osts_by_comp $tf 65537 $dstart \
				$((dend - dstart + 1)))
		      $(get_osts_by_comp $tf 131074 $pstart \
				$((pend - pstart + 1)))"
		(( $(fdom_count $nfdom $osts) ==
		   dend - dstart + pend - pstart + 2 )) || {
			$LFS getstripe --ec-map $tf
			$LFS getstripe $tf
			error "$tf raid set $rs domain reused:" $osts
		}
	done < <($LFS getstripe --ec-map $tf |
		 awk '/data_stripes/ { gsub(/[^0-9]+/, " "); print }')
}

#
# Check up to 4K of a parity dump at @offset for zeros / non-zeros.
# Usage: check_parity_dump <dump> <offset> <yes|no>
#
check_parity_dump() {
	local dump=$1
	local offset=$2
	local expect_zeros=$3
	local sz n rc=0

	sz=$(stat -c%s $dump)
	n=$((sz > offset ? sz - offset : 0))
	(( n > 0 )) || error "offset $offset: past dump end ($sz)"
	(( n > 4096 )) && n=4096

	# cmp: 0 all zeros, 1 some data, 2 trouble
	cmp -s -i $offset:0 -n $n $dump /dev/zero || rc=$?
	if [[ $expect_zeros == "yes" ]]; then
		(( rc == 0 )) || error "offset $offset: expected zeros"
	else
		(( rc == 1 )) || error "offset $offset: expected parity data"
	fi
}

#
# Print the distinct mirror ids of a file, lowest id first.
#
mirror_ids_of() {
	$LFS getstripe $1 | awk '/lcme_mirror_id:/ {print $2}' | sort -un
}

#
# Print the OST indices holding a mirror's objects, one per line.
#	$1 file
#	$2 mirror id
#
mirror_ost_indices() {
	$LFS getstripe --mirror-id=$2 $1 |
		awk 'match($0, /l_ost_idx: +[0-9]+/) {
			idx = substr($0, RSTART, RLENGTH)
			gsub(/[^0-9]/, "", idx)
			print idx
		}'
}

#
# Verify that a mirror's lcme_mirror_link_id names an expected mirror. An
# expected id of 0 means the mirror must not be linked at all.
#	$1 file
#	$2 mirror id to check
#	$3 expected mirror id of the counterpart
#
verify_mirror_link() {
	local tf=$1
	local mirror_id=$2
	local expected=$3
	local link=$($LFS getstripe --mirror-id=$mirror_id $tf |
		     awk '/lcme_mirror_link_id:/ {print $2; exit}')

	(( ${link:-0} == expected )) || {
		$LFS getstripe -v $tf
		error "mirror $mirror_id of $tf links to '${link:-0}'," \
		      "expected $expected"
	}
}

#
# Classify the mirrors of an EC file into the globals ec_parity_id (carries the
# parity flag), ec_data_id (the data mirror linked to it via
# lcme_mirror_link_id) and ec_plain_id (a mirror with no link). Any of them is
# empty if the file has no such mirror.
#
identify_ec_mirrors() {
	local tf=$1
	local id flags link

	ec_data_id=""
	ec_parity_id=""
	ec_plain_id=""

	for id in $($LFS getstripe $tf | awk '/lcme_mirror_id:/ {print $2}' |
		    sort -u); do
		flags=$($LFS getstripe --mirror-id=$id $tf |
			awk '/lcme_flags:/ {print $2; exit}')
		if [[ $flags =~ "parity" ]]; then
			ec_parity_id=$id
			continue
		fi
		link=$($LFS getstripe -v $tf | awk -v m=$id '
			/lcme_mirror_id:/ { cur = $2 }
			/lcme_mirror_link_id:/ {
				if (cur == m) { print $2; exit }
			}')
		if [[ -n $link && $link != 0x0 ]]; then
			ec_data_id=$id
		else
			ec_plain_id=$id
		fi
	done
}

#
# lseek on a designated mirror; compare result to @expected.
# Usage: check_mirror_lseek <-l|-d> <file> <mirror_id> <offset> <expected>
#
check_mirror_lseek() {
	local opt=$1
	local file=$2
	local mirror_id=$3
	local offset=$4
	local expected=$5
	local got

	got=$($LUSTRE/tests/lseek_test $opt $offset -m $mirror_id $file 2>&1) ||
		error "mirror lseek $opt at $offset on mirror $mirror_id failed: $got"

	(( got == expected )) ||
		error "mirror $mirror_id lseek $opt at $offset: $expected != $got"
}

#
# Run gfni_ec_test for one (k, m, len) geometry and report.  len is
# optional and defaults to the tester's own default.  Exit status 77
# means the host has no GFNI, which test_0 screens for up front.
#
gfni_ec_run() {
	local tester=$1 k=$2 m=$3 len=${4:-} isa=${5:-}
	local start elapsed rc result

	start=$SECONDS
	$tester -k $k -m $m ${len:+-l $len} ${isa:+-i $isa} >/dev/null 2>&1
	rc=$?
	elapsed=$((SECONDS - start))
	if (( rc == 0 )); then result=PASS; else result=FAIL; fi
	printf "  k=%3d m=%2d  k+m=%3d  len=%-6s %-6s %3ds  %s\n" \
		$k $m $((k + m)) "${len:-default}" "${isa:-auto}" \
		$elapsed $result
	return $rc
}

test_0() {
	local tester
	local k m len rc

	for tester in "$LUSTRE/tests/gfni_ec_test" \
		      "$LUSTRE/utils/erasurecode/gfni_ec_test"; do
		[[ -x "$tester" ]] && break
		tester=""
	done

	[[ -n "$tester" ]] ||
		skip "gfni_ec_test not built; needs libec.a with LUSTRE_EC_GFNI"

	# Without GFNI the tester compares the base path against itself,
	# so every geometry below would report a vacuous PASS.  It exits
	# 77 in that case; screen for it once before running the sweep.
	$tester -k 2 -m 1 >/dev/null 2>&1
	rc=$?
	# Plain skip, not skip_env: skip_env means "the environment is
	# misconfigured" and becomes an error under FAIL_ON_SKIP_ENV, but a
	# CPU without GFNI is hardware, not misconfiguration.
	(( rc != 77 )) ||
		skip "no GFNI on $(hostname); nothing to verify"
	(( rc == 0 )) ||
		error "gfni_ec_test probe run failed: rc=$rc"

	# All geometries chosen below satisfy k + m <= 256.

	# Standard range: small/medium k, m up to 7 (forces multi-pass)
	for k in 2 4 8 16; do
		for m in 1 2 3 6 7; do
			(( k >= m )) || continue
			gfni_ec_run "$tester" $k $m ||
				error "gfni_ec_test k=$k m=$m failed"
		done
	done

	# Standard range: wider k, larger m
	for k in 8 16 24 32; do
		for m in 8 12 15; do
			(( k >= m )) || continue
			gfni_ec_run "$tester" $k $m ||
				error "gfni_ec_test k=$k m=$m failed"
		done
	done

	# Extended range: large k (EC-expert), plus one random value each
	# pass so coverage isn't limited to round/power-of-two geometries.
	for k in 64 128 200 240 $(((RANDOM % 237) + 4)); do
		for m in 4 8 15 $(((RANDOM % 14) + 2)); do
			(( k >= m )) || continue
			gfni_ec_run "$tester" $k $m ||
				error "gfni_ec_test k=$k m=$m failed"
		done
	done

	# Length sweep.  Every run above uses the default len=4096, an exact
	# multiple of 64, so the masked tail in the AVX-512 kernels and the
	# 32B / sub-32B staged tails in the AVX2 ones never execute.  Cover
	# both sides of each block boundary, plus one random length.
	for len in 1 2 31 32 33 63 64 65 95 96 97 127 129 4095 4097 \
		   $(((RANDOM % 8192) + 1)); do
		gfni_ec_run "$tester" 6 3 $len ||
			error "gfni_ec_test len=$len failed"
	done

	# Everything above uses the runtime dispatch, which tests
	# isal_have_avx512_gfni() first -- so on a CPU with both (every
	# server part that has GFNI at all) the five AVX2 kernels never
	# execute, and the nine AVX-512 ones never do on a GFNI-only
	# client.  Force each family so both halves are covered.  Kept to a
	# representative set on purpose: the sweeps above are already the
	# long pole in this suite.
	for isa in avx2 avx512; do
		$tester -k 2 -m 1 -i $isa >/dev/null 2>&1
		(( $? != 77 )) || {
			echo "  $isa: not available on $(hostname), skipping"
			continue
		}
		for k in 2 6 16; do
			for m in 1 2 3 6; do
				(( k >= m )) || continue
				for len in 64 4096 4097; do
					gfni_ec_run "$tester" $k $m $len \
						    $isa ||
						error "gfni_ec_test $isa" \
						      "k=$k m=$m len=$len"
				done
			done
		done
	done
}
run_test 0 "GFNI/base byte-identical parity self-test"

test_1a() {
	enable_ec
	local tf=$DIR/$tfile
	local ids

	# Single component with EC
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror (mirror 1, component 0)
	verify_comp_extent $tf ${ids[0]} 0 EOF

	# Verify parity mirror (mirror 2, component 1)
	verify_comp_parity $tf ${ids[1]}
	verify_ec_stripe_count $tf ${ids[1]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[1]} 0 EOF

	# Verify stripe size matches between data and EC components
	verify_ec_stripe_size $tf ${ids[0]} ${ids[1]}
}
run_test 1a "basic setstripe with single component and EC"

test_1b() {
	enable_ec
	local tf=$DIR/$tfile
	local ids

	# Order independence: --ec before -E
	$LFS setstripe $EC_ARG -E -1 -c $EC_DSTRIPE $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror (mirror 1, component 0)
	verify_comp_extent $tf ${ids[0]} 0 EOF

	# Verify parity mirror (mirror 2, component 1)
	verify_comp_parity $tf ${ids[1]}
	verify_ec_stripe_count $tf ${ids[1]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[1]} 0 EOF
}
run_test 1b "setstripe with --ec before -E (order independence)"

test_1c() {
	enable_ec
	local tf=$DIR/$tfile
	local ids

	# Test colon separator: --ec 4:2 instead of 4+2
	$LFS setstripe -E -1 -c $EC_DSTRIPE --ec $EC_DSTRIPE:$EC_CSTRIPE $tf ||
		error "setstripe with colon separator failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror (mirror 1, component 0)
	verify_comp_extent $tf ${ids[0]} 0 EOF

	# Verify parity mirror (mirror 2, component 1)
	verify_comp_parity $tf ${ids[1]}
	verify_ec_stripe_count $tf ${ids[1]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[1]} 0 EOF
}
run_test 1c "setstripe with colon separator (--ec dstripe:cstripe)"

test_1d() {
	enable_ec
	local tf=$DIR/$tfile
	local ids

	# Multiple components, single EC spec
	$LFS setstripe -E 128M -E -1 $EC_ARG $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror components (mirror 1)
	verify_comp_extent $tf ${ids[0]} 0 134217728
	verify_comp_extent $tf ${ids[1]} 134217728 EOF

	# Verify parity mirror components (mirror 2)
	# First parity component
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[2]} 0 134217728

	# Second parity component
	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[3]} 134217728 EOF
}
run_test 1d "setstripe with multiple components and single EC spec"

test_1e() {
	enable_ec
	local tf=$DIR/$tfile
	local ids

	# EC specified on first component, should inherit to second
	$LFS setstripe -E 128M $EC_ARG -E -1 -c 2 $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror components (mirror 1)
	verify_comp_extent $tf ${ids[0]} 0 134217728
	verify_comp_extent $tf ${ids[1]} 134217728 EOF

	# Verify parity mirror components (mirror 2)
	# First component keeps the spec EC($EC_DSTRIPE+$EC_CSTRIPE)
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[2]} 0 134217728

	# Second component reduced to EC(2+$EC_CSTRIPE) because the data
	# component has -c 2 (fewer than $EC_DSTRIPE data stripes)
	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} 2 $EC_CSTRIPE
	verify_comp_extent $tf ${ids[3]} 134217728 EOF
}
run_test 1e "setstripe with EC inheriting to second component"

test_1f() {
	# needs >= 4 OSTs so the default EC layout differs from 2+1
	(( OSTCOUNT >= 4 )) || skip "needs >= 4 OSTs"

	enable_ec
	local tf=$DIR/$tfile
	# boundary is a multiple of both row widths (2M and ${EC_DSTRIPE}M)
	local end=$((32 * EC_DSTRIPE << 20))
	local ids

	# Different EC for different components: first 2+1, second the default
	# EC layout with -c $EC_DSTRIPE
	$LFS setstripe -E $end --ec 2+1 -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror components (mirror 1)
	verify_comp_extent $tf ${ids[0]} 0 $end
	verify_comp_extent $tf ${ids[1]} $end EOF

	# Verify parity mirror components (mirror 2)
	# First component should have EC(2+1)
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} 2 1
	verify_comp_extent $tf ${ids[2]} 0 $end

	# Second component has the default EC (data has -c $EC_DSTRIPE)
	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[3]} $end EOF
}
run_test 1f "setstripe with different EC for different components"

test_1g() {
	(( OSTCOUNT >= 5 )) || skip "needs >= 5 OSTs"

	enable_ec
	local tf=$DIR/$tfile
	local ids

	# Different parity counts
	# Note: second component has -c 4, so EC will be adjusted to 4+1
	# (can't have 8 data stripes with only 4 total stripes)
	$LFS setstripe -E 128M --ec 4+1 -E -1 -c 4 --ec 8+1 $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror components (mirror 1)
	verify_comp_extent $tf ${ids[0]} 0 134217728
	verify_comp_extent $tf ${ids[1]} 134217728 EOF

	# Verify parity mirror components (mirror 2)
	# First component should have EC(4+1)
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} 4 1
	verify_comp_extent $tf ${ids[2]} 0 134217728

	# Second component has EC adjusted to 4+1 (data component has -c 4)
	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} 4 1
	verify_comp_extent $tf ${ids[3]} 134217728 EOF
}
run_test 1g "setstripe with different parity counts"

test_1h() {
	# needs >= 4 OSTs so the default EC layout differs from 2+1
	(( OSTCOUNT >= 4 )) || skip "needs >= 4 OSTs"

	enable_ec
	local tf=$DIR/$tfile
	# boundary is a multiple of both row widths (2M and ${EC_DSTRIPE}M)
	local end=$((2 * EC_DSTRIPE << 20))
	local ids

	# Test -N flag with explicit stripe counts and --ec
	# This should create:
	# Mirror 1: data mirror 2 comps ([0, end] -c 1, [end, EOF] -c 1)
	# Mirror 2: data mirror 2 comps ([0, end] -c $EC_DSTRIPE,
	#           [end, EOF] -c 2)
	# Mirror 3: parity 2 EC comps ([0, end] $EC_ARG, [end, EOF] EC(2+1))
	#
	# This test verifies that when using -N with multiple mirrors and --ec,
	# the EC parity components correctly bind to the data components in the
	# mirror they were added with (Mirror 2), not to components from other
	# mirrors (Mirror 1).

	$LFS setstripe -N -E $end -c 1 -E -1 -c 1 \
		-N -E $end -c $EC_DSTRIPE $EC_ARG -E -1 -c 2 --ec 2+1 $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 3
	verify_comp_count $tf 6

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify Mirror 1: data mirror without EC
	verify_comp_extent $tf ${ids[0]} 0 $end
	verify_comp_extent $tf ${ids[1]} $end EOF

	# Verify Mirror 2: data mirror with explicit stripe counts
	verify_comp_extent $tf ${ids[2]} 0 $end
	verify_comp_extent $tf ${ids[3]} $end EOF

	# Verify Mirror 3: parity mirror with EC
	# First component should have the default EC layout
	verify_comp_parity $tf ${ids[4]}
	verify_ec_stripe_count $tf ${ids[4]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[4]} 0 $end

	# Second component should have EC(2+1) with dstripe=2
	verify_comp_parity $tf ${ids[5]}
	verify_ec_stripe_count $tf ${ids[5]} 2 1
	verify_comp_extent $tf ${ids[5]} $end EOF
}
run_test 1h "setstripe with -N flag and explicit stripe counts with --ec"

test_1i() {
	enable_ec
	local td=$DIR/$tdir
	local ids

	test_mkdir $td

	# Set default EC layout on directory
	$LFS setstripe -E 128M -E -1 $EC_ARG $td ||
		error "setstripe on directory failed"

	# Create file in directory - should inherit EC layout
	touch $td/$tfile || error "touch failed"

	verify_mirror_count $td/$tfile 2
	verify_comp_count $td/$tfile 4

	# Get component IDs
	ids=($($LFS getstripe $td/$tfile | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror components (mirror 1)
	verify_comp_extent $td/$tfile ${ids[0]} 0 134217728
	verify_comp_extent $td/$tfile ${ids[1]} 134217728 EOF

	# Verify parity mirror components (mirror 2)
	verify_comp_parity $td/$tfile ${ids[2]}
	verify_ec_stripe_count $td/$tfile ${ids[2]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $td/$tfile ${ids[2]} 0 134217728

	verify_comp_parity $td/$tfile ${ids[3]}
	verify_ec_stripe_count $td/$tfile ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $td/$tfile ${ids[3]} 134217728 EOF

	# Create another file to verify inheritance works consistently
	touch $td/${tfile}.2 || error "touch second file failed"
	verify_mirror_count $td/${tfile}.2 2
	verify_comp_count $td/${tfile}.2 4
}
run_test 1i "default EC layout on directory"

test_1k() {
	local td=$DIR/$tdir
	local subdir=$td/subdir
	local tf=$subdir/$tfile
	local ef=$subdir/explicit
	local ids

	# needs >= 4 OSTs so the default EC layout differs from 2+1
	(( OSTCOUNT >= 4 )) || skip "needs >= 4 OSTs"

	enable_ec

	# boundary is a multiple of the ${EC_DSTRIPE}M row width
	local end=$((32 * EC_DSTRIPE << 20))

	test_mkdir $td

	# Set default EC layout on the parent directory
	$LFS setstripe -E $end -E -1 $EC_ARG $td ||
		error "setstripe for $td failed"

	# create another dir layer to verify the link id is inherited correctly
	mkdir $subdir || error "mkdir for $subdir failed"

	# ... and create a file in that subdir
	touch $tf || error "touch for $tf failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror components (mirror 1)
	verify_comp_extent $tf ${ids[0]} 0 $end
	verify_comp_extent $tf ${ids[1]} $end EOF

	# Verify parity mirror components (mirror 2)
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[2]} 0 $end

	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[3]} $end EOF

	# verify that explicit EC layouts on new files overwrite dir defaults
	$LFS setstripe -E -1 --ec 2+1 $ef ||
		error "explicit setstripe fir $ef failed"
	verify_mirror_count $ef 2
	verify_comp_count $ef 2
	ids=($($LFS getstripe $ef | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	verify_comp_parity $ef ${ids[1]}
	verify_ec_stripe_count $ef ${ids[1]} 2 1
}
run_test 1k "default EC layout inherited through nested directories"

test_1l() {
	local td=$DIR/$tdir
	local subdir=$td/subdir
	local tf=$subdir/$tfile
	local ids

	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"

	enable_ec

	test_mkdir $td

	# Two EC mirrors, each a PFL with mixed EC params
	#   mirror 1: [0,128M) 2+1, [128M,EOF) 4+2
	#   mirror 2: [0,64M)  4+1, [64M,EOF)  3+2
	# yields 4 mirrors (2 data + 2 parity) and 8 components.
	$LFS setstripe -N -E 128M --ec 2+1 -E -1 --ec 4+2 \
		       -N -E 64M --ec 4+1 -E -1 --ec 3+2 $td ||
		error "setstripe complex EC layout for $td failed"

	# A subdir inherits the complex default, and a file created in it must
	# inherit the full layout (every component/mirror and its EC params).
	mkdir $subdir || error "mkdir for $subdir failed"
	touch $tf || error "touch for $tf failed"

	verify_mirror_count $tf 4
	verify_comp_count $tf 8

	# Get component IDs (4 mirrors x 2 PFL comps, in mirror order)
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Mirror 1 data components
	verify_comp_extent $tf ${ids[0]} 0 134217728
	verify_comp_extent $tf ${ids[1]} 134217728 EOF

	# Mirror 1 parity components (2+1, then 4+2)
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} 2 1
	verify_comp_extent $tf ${ids[2]} 0 134217728

	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} 4 2
	verify_comp_extent $tf ${ids[3]} 134217728 EOF

	# Mirror 2 data components
	verify_comp_extent $tf ${ids[4]} 0 67108864
	verify_comp_extent $tf ${ids[5]} 67108864 EOF

	# Mirror 2 parity components (4+1, then 3+2)
	verify_comp_parity $tf ${ids[6]}
	verify_ec_stripe_count $tf ${ids[6]} 4 1
	verify_comp_extent $tf ${ids[6]} 0 67108864

	verify_comp_parity $tf ${ids[7]}
	verify_ec_stripe_count $tf ${ids[7]} 3 2
	verify_comp_extent $tf ${ids[7]} 67108864 EOF
}
run_test 1l "default EC layout inherited through nested dirs (complex)"

test_1m() {
	(( MDS1_VERSION > $(version_code 2.17.60) )) ||
		skip "need MDS > 2.17.60 to check lcme_ec_version"
	which getfattr setfattr > /dev/null ||
		skip_env "could not find getfattr/setfattr"

	enable_ec

	local td=$DIR/$tdir
	local value
	local count
	local bad
	local pos
	local i

	stack_trap "rm -rf $td"
	test_mkdir $td
	$LFS setstripe -E 1M -c 1 -E -1 -c 2 --ec 2+1 $td ||
		error "setstripe default --ec 2+1 on $td failed"
	value=$(getfattr -e hex -n lustre.lov $td 2> /dev/null |
		sed -n 's/^lustre.lov=//p')
	[[ -n "$value" ]] || error "getfattr lustre.lov on $td failed"

	# the unmodified layout is accepted
	test_mkdir $td/good
	setfattr -n lustre.lov -v $value $td/good ||
		error "setfattr lustre.lov on $td/good failed"

	# "0x" + 32-byte lov_comp_md_v1 header, 48-byte entries, and
	# lcme_cstripe_count at byte 45 of each entry; the high 4 bits of
	# that byte are lcme_ec_version.  The MDS limits version 2 from a
	# template to the latest one it knows when it allocates the parity.
	count=$($LFS getstripe --component-count $td)
	(( count == 4 )) || error "$td has $count components, not 4"
	bad=$value
	for ((i = 0; i < count; i++)); do
		pos=$((2 + (32 + i * 48 + 45) * 2))
		bad=${bad:0:pos}$(printf "%02x" \
			$((16#${bad:pos:2} & 0x0f | 0x20)))${bad:pos+2}
	done
	test_mkdir $td/bad
	setfattr -n lustre.lov -v $bad $td/bad ||
		error "setfattr lustre.lov on $td/bad failed"
	dd if=/dev/urandom of=$td/bad/$tfile bs=1M count=2 status=none ||
		error "write $td/bad/$tfile failed"
	$LFS getstripe -v $td/bad/$tfile | grep "lcme_ec_version" &&
		error "$td/bad/$tfile parity has a nonzero lcme_ec_version"
	$LFS mirror resync $td/bad/$tfile ||
		error "resync $td/bad/$tfile failed"
	$LFS mirror verify $td/bad/$tfile ||
		error "verify $td/bad/$tfile failed"
}
run_test 1m "MDS limits lcme_ec_version of a new parity"

test_1n() {
	(( MDS1_VERSION > $(version_code 2.17.60) )) ||
		skip "need MDS > 2.17.60 to keep lcme_ec_version"
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	[[ "$mds1_FSTYPE" == ldiskfs ]] || skip_env "ldiskfs only"
	which getfattr setfattr > /dev/null ||
		skip_env "could not find getfattr/setfattr"

	enable_ec

	local tf=$DIR/$tfile
	local mntpt=$(facet_mntpt mds1)
	local lov=$mntpt/ROOT/$tfile
	local value
	local count
	local ids
	local sum
	local pos
	local i

	stack_trap "rm -f $tf"

	# only the first extent and its parity are instantiated
	$LFS setstripe -E 4M -c 2 --ec 2+1 -E -1 -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 conv=fsync status=none ||
		error "write $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	count=$($LFS getstripe --component-count $tf)
	identify_ec_mirrors $tf
	ids=($($LFS getstripe --mirror-id=$ec_parity_id $tf |
	       awk '/lcme_id:/ { print $2 }'))
	(( ${#ids[@]} == 2 )) || error "expected 2 parity components"

	# a later MDS may have written the layout with another EC mapping:
	# set lcme_ec_version = 2, the high 4 bits of byte 45 of each
	# 48-byte entry after the 32-byte lov_comp_md_v1 header
	stop mds1 || error "stop mds1 failed"
	mount_fstype mds1 || error "mount mds1 as $mds1_FSTYPE failed"
	value=$(do_facet mds1 getfattr -e hex -n trusted.lov $lov 2> /dev/null |
		sed -n 's/^trusted.lov=//p')
	for ((i = 0; i < count && ${#value} > 0; i++)); do
		pos=$((2 + (32 + i * 48 + 45) * 2))
		value=${value:0:pos}$(printf "%02x" \
			$((16#${value:pos:2} & 0x0f | 0x20)))${value:pos+2}
	done
	[[ -n "$value" ]] &&
		do_facet mds1 setfattr -n trusted.lov -v $value $lov
	unmount_fstype mds1 || error "unmount mds1 failed"
	start mds1 $(mdsdevname 1) $MDS_MOUNT_OPTS || error "start mds1 failed"
	[[ -n "$value" ]] || error "getfattr trusted.lov on $lov failed"
	wait_recovery_complete mds1
	# the client may still cache the layout from before the change
	remount_client $MOUNT || error "remount $MOUNT failed"
	enable_ec

	$LFS getstripe -v -I${ids[0]} $tf |
		grep -q "lcme_ec_version: *2 (unknown)" ||
		error "lcme_ec_version 2 not reported for $tf"

	# an in-sync file is not resynced, though its parity is not verified
	$LFS mirror verify $tf &&
		error "verify of unknown EC version $tf succeeded"
	$LFS mirror resync $tf || error "resync of in-sync $tf failed"

	# a copy of the layout, as tar or rsync restore it, gets new parity
	# objects of the version this MDS knows
	local copy=$(getfattr -e hex -n lustre.lov $tf 2> /dev/null |
		     sed -n 's/^lustre.lov=//p')

	stack_trap "rm -f $tf.copy"
	$MCREATE $tf.copy || error "mcreate $tf.copy failed"
	setfattr -n lustre.lov -v $copy $tf.copy ||
		error "setfattr lustre.lov copy of $tf failed"
	$LFS getstripe -v $tf.copy | grep "lcme_ec_version" &&
		error "copy of $tf kept the unknown lcme_ec_version"
	cp $tf $tf.copy || error "cp $tf $tf.copy failed"
	$LFS mirror resync $tf.copy || error "resync of $tf.copy failed"
	$LFS mirror verify $tf.copy || error "verify of $tf.copy failed"

	# the data is read as plain RAID0, but its parity is not used
	cancel_lru_locks osc
	sum=$(md5sum < $tf)
	dd if=/dev/urandom of=$tf bs=1M count=1 seek=1 conv=notrunc,fsync \
		status=none || error "overwrite of $tf failed"
	$LFS mirror verify $tf &&
		error "verify of unknown EC version $tf succeeded"

	# the parity of the second extent, instantiated by the resync, is
	# laid out as this MDS does it; only the parity of the unknown
	# version is left stale
	dd if=/dev/urandom of=$tf bs=1M count=1 seek=5 conv=notrunc,fsync \
		status=none || error "write of second extent of $tf failed"
	$LFS mirror resync $tf || error "resync of $tf failed"
	$LFS getstripe -v -I${ids[1]} $tf | grep "lcme_ec_version" &&
		error "new parity of $tf kept lcme_ec_version"
	$LFS getstripe -I${ids[0]} $tf | grep -q "lcme_flags:.*stale" ||
		error "parity of unknown EC version resynced"
	$LFS getstripe -I${ids[1]} $tf | grep -q "lcme_flags:.*stale" &&
		error "new parity of $tf was not resynced"
	sum=$(md5sum < $tf)
	cancel_lru_locks osc
	[[ "$(md5sum < $tf)" == "$sum" ]] || error "reread of $tf differs"
	$LFS getstripe -v -I${ids[0]} $tf | grep -q "lcme_ec_version: *2" ||
		error "lcme_ec_version of $tf changed"
	rm -f $tf || error "unlink of unknown EC version $tf failed"
}
run_test 1n "do not use or rewrite parity of an unknown lcme_ec_version"

test_2a() {
	enable_ec
	local tf=$DIR/$tfile
	local ids

	# Single data mirror with EC using -N
	$LFS setstripe -N -E 128M -E -1 $EC_ARG $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror (mirror 1)
	verify_comp_extent $tf ${ids[0]} 0 134217728
	verify_comp_extent $tf ${ids[1]} 134217728 EOF

	# Verify parity mirror (mirror 2)
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[2]} 0 134217728

	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[3]} 134217728 EOF
}
run_test 2a "setstripe with -N and EC"

test_2b() {
	enable_ec
	local tf=$DIR/$tfile
	# boundary is a multiple of the ${EC_DSTRIPE}M row width
	local end=$((32 * EC_DSTRIPE << 20))
	local ids

	# Two data mirrors, one with EC
	$LFS setstripe -N -E $end -E -1 $EC_ARG \
			-N -E 256M -E -1 $tf || error "setstripe failed"

	verify_mirror_count $tf 3
	verify_comp_count $tf 6

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify mirror 1 (data with EC)
	verify_comp_extent $tf ${ids[0]} 0 $end
	verify_comp_extent $tf ${ids[1]} $end EOF

	# Verify mirror 2 (parity for mirror 1)
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[2]} 0 $end

	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[3]} $end EOF

	# Verify mirror 3 (data without EC)
	verify_comp_extent $tf ${ids[4]} 0 268435456
	verify_comp_extent $tf ${ids[5]} 268435456 EOF
}
run_test 2b "setstripe with -N: two data mirrors, one with EC"

test_2c() {
	(( OSTCOUNT >= 8 )) || skip "needs >= 8 OSTs"

	enable_ec
	local tf=$DIR/$tfile
	local ids

	# Two data mirrors, both with EC
	$LFS setstripe -N -E 128M --ec 2+2 -E -1 --ec 4+2 \
			-N -E 256M --ec 3+1 -E -1 \
			$tf || error "setstripe failed"

	verify_mirror_count $tf 4
	verify_comp_count $tf 8

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify mirror 1 (data)
	verify_comp_extent $tf ${ids[0]} 0 134217728
	verify_comp_extent $tf ${ids[1]} 134217728 EOF

	# Verify mirror 2 (parity for mirror 1)
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} 2 2
	verify_comp_extent $tf ${ids[2]} 0 134217728

	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} 4 2
	verify_comp_extent $tf ${ids[3]} 134217728 EOF

	# Verify mirror 3 (data)
	verify_comp_extent $tf ${ids[4]} 0 268435456
	verify_comp_extent $tf ${ids[5]} 268435456 EOF

	# Verify mirror 4 (parity for mirror 3)
	verify_comp_parity $tf ${ids[6]}
	verify_ec_stripe_count $tf ${ids[6]} 3 1
	verify_comp_extent $tf ${ids[6]} 0 268435456

	verify_comp_parity $tf ${ids[7]}
	verify_ec_stripe_count $tf ${ids[7]} 3 1
	verify_comp_extent $tf ${ids[7]} 268435456 EOF
}
run_test 2c "setstripe with -N: two data mirrors, both with EC"

test_2d() {
	(( OSTCOUNT >= 6 )) || skip "needs >= 6 OSTs"

	enable_ec
	local tf=$DIR/$tfile
	local ids

	# Multiple identical EC mirrors using -N count
	$LFS setstripe -N2 -E 128M -E -1 --ec 2+1 $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 4
	verify_comp_count $tf 8

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify mirror 1 (data)
	verify_comp_extent $tf ${ids[0]} 0 134217728
	verify_comp_extent $tf ${ids[1]} 134217728 EOF

	# Verify mirror 2 (parity for mirror 1)
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} 2 1
	verify_comp_extent $tf ${ids[2]} 0 134217728

	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} 2 1
	verify_comp_extent $tf ${ids[3]} 134217728 EOF

	# Verify mirror 3 (data, identical to mirror 1)
	verify_comp_extent $tf ${ids[4]} 0 134217728
	verify_comp_extent $tf ${ids[5]} 134217728 EOF

	# Verify mirror 4 (parity for mirror 3, identical to mirror 2)
	verify_comp_parity $tf ${ids[6]}
	verify_ec_stripe_count $tf ${ids[6]} 2 1
	verify_comp_extent $tf ${ids[6]} 0 134217728

	verify_comp_parity $tf ${ids[7]}
	verify_ec_stripe_count $tf ${ids[7]} 2 1
	verify_comp_extent $tf ${ids[7]} 134217728 EOF
}
run_test 2d "setstripe with -N2: multiple identical EC mirrors"

test_2e() {
	(( OSTCOUNT >= 8 )) || skip "needs >= 8 OSTs"

	enable_ec
	local tf=$DIR/$tfile
	local ids

	# Mixed: regular mirror + EC mirror
	$LFS setstripe -N -E -1 -c 2 \
			-N -E -1 -c 4 --ec 4+2 \
			$tf || error "setstripe failed"

	verify_mirror_count $tf 3
	verify_comp_count $tf 3

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify mirror 1 (data, no EC)
	verify_comp_extent $tf ${ids[0]} 0 EOF

	# Verify mirror 2 (data with EC)
	verify_comp_extent $tf ${ids[1]} 0 EOF

	# Verify mirror 3 (parity for mirror 2)
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} 4 2
	verify_comp_extent $tf ${ids[2]} 0 EOF
}
run_test 2e "setstripe with -N: mixed regular and EC mirrors"

test_2f() {
	enable_ec
	local td=$DIR/$tdir
	# boundary is a multiple of the ${EC_DSTRIPE}M row width
	local end=$((32 * EC_DSTRIPE << 20))
	local ids

	test_mkdir $td

	# Set default EC layout on directory using mirror mode (-N)
	$LFS setstripe -N -E $end -E -1 $EC_ARG $td ||
		error "setstripe with -N on directory failed"

	# Create file in directory - should inherit EC layout
	touch $td/$tfile || error "touch failed"

	verify_mirror_count $td/$tfile 2
	verify_comp_count $td/$tfile 4

	# Get component IDs
	ids=($($LFS getstripe $td/$tfile | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data mirror (mirror 1)
	verify_comp_extent $td/$tfile ${ids[0]} 0 $end
	verify_comp_extent $td/$tfile ${ids[1]} $end EOF

	# Verify parity mirror (mirror 2)
	verify_comp_parity $td/$tfile ${ids[2]}
	verify_ec_stripe_count $td/$tfile ${ids[2]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $td/$tfile ${ids[2]} 0 $end

	verify_comp_parity $td/$tfile ${ids[3]}
	verify_ec_stripe_count $td/$tfile ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $td/$tfile ${ids[3]} $end EOF

	# Test with multiple data mirrors + EC
	$LFS setstripe -d $td || error "delete default layout failed"
	$LFS setstripe -N -E -1 -c 2 -N -E -1 $EC_ARG $td ||
		error "setstripe with mixed mirrors on directory failed"

	touch $td/${tfile}.mixed || error "touch mixed file failed"

	# Should have 3 mirrors: 1 regular data + 1 EC data + 1 EC parity
	verify_mirror_count $td/${tfile}.mixed 3
	verify_comp_count $td/${tfile}.mixed 3
}
run_test 2f "default EC layout on directory using mirror mode"

# Test 3: lfs mirror create with EC
test_3a() {
	enable_ec
	local tf=$DIR/$tfile
	local ids

	$LFS mirror create -N -E 128M -E -1 $EC_ARG $tf ||
		error "failed to create mirrored file with EC"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify parity components (components 2 and 3 in parity mirror)
	verify_comp_parity $tf ${ids[2]}
	verify_comp_parity $tf ${ids[3]}

	# Verify EC stripe counts
	verify_ec_stripe_count $tf ${ids[2]} $EC_DSTRIPE $EC_CSTRIPE
	verify_ec_stripe_count $tf ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
}
run_test 3a "lfs mirror create with single EC mirror"

test_3b() {
	(( OSTCOUNT >= 6 )) || skip "needs >= 6 OSTs"

	enable_ec
	local tf=$DIR/$tfile
	local ids

	$LFS mirror create -N2 -E 128M -E -1 --ec 2+1 $tf ||
		error "failed to create mirrored file with -N2"

	verify_mirror_count $tf 4
	verify_comp_count $tf 8

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify parity components (components 2,3 and 6,7)
	verify_comp_parity $tf ${ids[2]}
	verify_comp_parity $tf ${ids[3]}
	verify_comp_parity $tf ${ids[6]}
	verify_comp_parity $tf ${ids[7]}

	# Verify EC stripe counts
	verify_ec_stripe_count $tf ${ids[2]} 2 1
	verify_ec_stripe_count $tf ${ids[3]} 2 1
	verify_ec_stripe_count $tf ${ids[6]} 2 1
	verify_ec_stripe_count $tf ${ids[7]} 2 1
}
run_test 3b "lfs mirror create with -N2 and EC"

test_3c() {
	enable_ec
	local tf=$DIR/$tfile
	local ids

	$LFS mirror create -N -E 128M -E -1 $EC_ARG \
			   -N -E 256M -E -1 $tf ||
		error "failed to create mixed mirror file"

	verify_mirror_count $tf 3
	verify_comp_count $tf 6

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify parity components (only first mirror has EC, components 2,3)
	verify_comp_parity $tf ${ids[2]}
	verify_comp_parity $tf ${ids[3]}

	# Verify EC stripe counts
	verify_ec_stripe_count $tf ${ids[2]} $EC_DSTRIPE $EC_CSTRIPE
	verify_ec_stripe_count $tf ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
}
run_test 3c "lfs mirror create with mixed EC and regular mirrors"

test_3d() {
	(( OSTCOUNT >= 6 )) || skip "needs >= 6 OSTs"

	enable_ec
	local tf=$DIR/$tfile
	local ids

	$LFS mirror create -N -E 128M -E -1 --ec 2+1 \
			   -N -E 256M -E -1 --ec 2+1 $tf ||
		error "failed to create file with different EC configs"

	verify_mirror_count $tf 4
	verify_comp_count $tf 8

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify parity components (components 2,3 and 6,7)
	verify_comp_parity $tf ${ids[2]}
	verify_comp_parity $tf ${ids[3]}
	verify_comp_parity $tf ${ids[6]}
	verify_comp_parity $tf ${ids[7]}

	# Verify EC stripe counts
	verify_ec_stripe_count $tf ${ids[2]} 2 1
	verify_ec_stripe_count $tf ${ids[3]} 2 1
	verify_ec_stripe_count $tf ${ids[6]} 2 1
	verify_ec_stripe_count $tf ${ids[7]} 2 1
}
run_test 3d "lfs mirror create with different EC configs per mirror"

test_3e() {
	(( OSTCOUNT >= 6 )) || skip "needs >= 6 OSTs"

	enable_ec
	local tf=$DIR/$tfile
	local ids

	$LFS mirror create -N -E 64M --ec 4+1 -E 128M --ec 4+2 -E -1 $tf ||
		error "failed to create file with multiple EC specs"

	verify_mirror_count $tf 2
	verify_comp_count $tf 6

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify parity components (components 3,4,5)
	verify_comp_parity $tf ${ids[3]}
	verify_comp_parity $tf ${ids[4]}
	verify_comp_parity $tf ${ids[5]}

	# Verify EC stripe counts
	verify_ec_stripe_count $tf ${ids[3]} 4 1
	verify_ec_stripe_count $tf ${ids[4]} 4 2
	verify_ec_stripe_count $tf ${ids[5]} 4 2
}
run_test 3e "lfs mirror create with multiple EC specs in one mirror"

test_3f() {
	enable_ec
	local tf=$DIR/$tfile
	local ids

	# Test EC inheritance with "holes" - the middle component has no --ec
	# and should inherit the EC layout from the first component
	$LFS mirror create -N -E 128M $EC_ARG -E 512M -E -1 $EC_ARG $tf ||
		error "failed to create file with EC holes"

	verify_mirror_count $tf 2
	verify_comp_count $tf 6

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify parity components (components 3,4,5)
	verify_comp_parity $tf ${ids[3]}
	verify_comp_parity $tf ${ids[4]}
	verify_comp_parity $tf ${ids[5]}

	# Verify EC stripe counts
	# First component: 4+2 (explicitly set)
	verify_ec_stripe_count $tf ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
	# Second component inherits EC from the first
	verify_ec_stripe_count $tf ${ids[4]} $EC_DSTRIPE $EC_CSTRIPE
	# Third component: explicitly set
	verify_ec_stripe_count $tf ${ids[5]} $EC_DSTRIPE $EC_CSTRIPE
}
run_test 3f "EC inheritance with holes"

test_3g() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local pool_name=$TESTNAME
	local ids
	local data_pool
	local ec_pool

	stack_trap "rm -f $tf"

	# create a new OST pool and add all OSTs to it
	create_pool $FSNAME.$pool_name ||
		error "create OST pool $pool_name failed"

	pool_add_targets $pool_name 0 $((OSTCOUNT - 1)) ||
		error "add OSTs into pool $pool_name failed"

	# Create EC file with data + parity mirror. The data mirror is
	# explicitly on pool; parity mirror should inherit it.
	$LFS setstripe -N -E -1 -c 4 -p $pool_name --ec 4+2 $tf ||
		error "create EC file with pool failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' |
	     tr '\n' ' '))

	# Component 0: data mirror; Component 1: parity mirror
	data_pool=$($LFS getstripe -I${ids[0]} -p $tf)
	ec_pool=$($LFS getstripe -I${ids[1]} -p $tf)

	[[ $data_pool = $pool_name ]] ||
		error "data mirror pool $data_pool != $pool_name"

	[[ $ec_pool = $pool_name ]] ||
		error "EC mirror pool $ec_pool != $pool_name"

	destroy_test_pools
	}
run_test 3g "EC parity mirror inherits pool from data mirror"

# Test 4: EC parameters
test_4a() {
	(( OSTCOUNT >= 5 )) || skip_env "needs >= 5 OSTs"
	enable_ec
	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# p > k is allowed
	$LFS setstripe -E -1 -c 2 --ec 2+3 $tf ||
		error "should accept EC with parity > data"
}
run_test 4a "accept EC parameters: parity > data"

test_4b() {
	enable_ec
	local tf=$DIR/$tfile

	# Invalid: parity stripe count = 0 (k == 1 is allowed)
	$LFS setstripe -E -1 --ec 1+0 $tf 2>&1 |
		grep -qi "invalid parity stripe count" ||
		error "should reject EC with parity count = 0"

	# k == 1 is valid (parity is a copy of the data). k == 0 is not.
	$LFS setstripe -E -1 --ec 0+1 $tf 2>&1 |
		grep -qi "invalid data stripe count" ||
		error "should reject EC with data count = 0"

	# Invalid: data stripe count does not fit in uint8
	$LFS setstripe -E -1 --ec 256+1 $tf 2>&1 |
		grep -qi "invalid data stripe count" ||
		error "should reject EC with data count > 255"

	! [[ -f $tf ]] || error "file should not have been created"
}
run_test 4b "reject invalid EC parameters: zero counts and data count > 255"

test_4c() {
	enable_ec
	local tf=$DIR/$tfile

	# Invalid: parity = 0
	$LFS setstripe -E -1 --ec 4+0 $tf 2>&1 |
		grep -qi "invalid parity stripe count" ||
		error "should reject EC with parity = 0"

	! [[ -f $tf ]] || error "file should not have been created"
}
run_test 4c "reject invalid EC parameters: parity = 0"

test_4d() {
	enable_ec
	local tf=$DIR/$tfile

	# Invalid: malformed EC specification (missing +)
	$LFS setstripe -E -1 --ec 42 $tf 2>&1 | grep -qi "invalid.*format" ||
		error "should reject malformed EC spec (missing +)"

	# Invalid: malformed EC specification (non-numeric)
	$LFS setstripe -E -1 --ec abc+def $tf 2>&1 | grep -qi "invalid" ||
		error "should reject malformed EC spec (non-numeric)"

	! [[ -f $tf ]] || error "file should not have been created"
}
run_test 4d "reject malformed EC specifications"

test_4e() {
	enable_ec
	local tf=$DIR/$tfile
	local ids

	stack_trap "rm -f $tf"

	# --ec without -E should automatically create [0,EOF] component
	$LFS setstripe $EC_ARG $tf || error "setstripe failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify data component has [0,EOF] extent
	verify_comp_extent $tf ${ids[0]} 0 EOF

	# Verify parity component
	verify_comp_parity $tf ${ids[1]}
	verify_ec_stripe_count $tf ${ids[1]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${ids[1]} 0 EOF
}
run_test 4e "auto-create [0,EOF] component when --ec without -E"

test_4f() {
	enable_ec
	local tf=$DIR/$tfile

	# Invalid: --ec with --foreign
	$LFS setstripe -E -1 --ec 4+2 --foreign=none --xattr=test $tf 2>&1 |
		grep -qi "only.*options are valid with --foreign" ||
		error "should reject --ec with --foreign"

	! [[ -f $tf ]] || error "file should not have been created"
}
run_test 4f "reject --ec with incompatible options (--foreign)"

test_4g() {
	enable_ec
	local tf=$DIR/$tfile
	local output

	stack_trap "rm -f $tf"

	# Test 1: Reject data stripe count > 32 without --ec-expert
	output=$($LFS setstripe -E -1 -c 64 --ec 64+2 $tf 2>&1) ||
		true
	echo "$output" | grep -qi "exceeds supported limit.*--ec-expert" ||
		error "should reject data count > 32 without --ec-expert"
	[[ -f $tf ]] && error "file should not have been created"

	# Test 2: Reject parity stripe count > 4 without --ec-expert
	output=$($LFS setstripe -E -1 -c 16 --ec 16+5 $tf 2>&1) ||
		true
	echo "$output" | grep -qi "exceeds supported limit.*--ec-expert" ||
		error "should reject parity count > 4 without --ec-expert"
	[[ -f $tf ]] && error "file should not have been created"

	# Test 3: Allow data stripe count > 32 with --ec-expert
	# (may fail for other reasons, but not due to limit check)
	output=$($LFS setstripe -E -1 -c 64 --ec-expert 64+2 $tf 2>&1) ||
		true
	echo "$output" | grep -qi "exceeds supported limit" &&
		error "should not reject data count > 32 with --ec-expert"

	rm -f $tf

	# Test 4: Allow parity stripe count > 4 with --ec-expert
	# (may fail for other reasons, but not due to limit check)
	output=$($LFS setstripe -E -1 -c 16 --ec-expert 16+5 $tf 2>&1) ||
		true
	echo "$output" | grep -qi "exceeds supported limit" &&
		error "should not reject parity count > 4 with --ec-expert"
	return 0
}
run_test 4g "reject EC stripe counts exceeding limits without --ec-expert"

test_5a() {
	enable_ec

	local ids
	local tf=$DIR/$tfile

	stack_trap "rm -f $tf $TMP/$tfile.mirror $TMP/$tfile.data"

	# Create EC file with data mirror + parity mirror
	# Layout: N1 = data, N2 = data, N3 = parity (4+1)
	$LFS setstripe -N -E 1M -c 1 -E -1 -c 1 \
		-N -E 1M -c 4 --ec 4+1 -E -1 -c 4 --ec 4+1 $tf ||
		error "create EC file failed"

	# Get component IDs
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify EC parameters on parity components (mirror 3, N3)
	# Components: 0,1=N1(data), 2,3=N2(data), 4,5=N3(parity)
	verify_comp_parity $tf ${ids[4]}
	verify_ec_stripe_count $tf ${ids[4]} 4 1
	verify_comp_parity $tf ${ids[5]}
	verify_ec_stripe_count $tf ${ids[5]} 4 1

	# Test 1: Read from empty parity mirror - should return immediately
	# with 0 bytes (not hang)
	$LFS mirror read -N3 -o $TMP/$tfile.mirror $tf ||
		error "mirror read from empty parity failed"
	local empty_size=$(stat -c %s $TMP/$tfile.mirror)
	(( empty_size == 0 )) ||
		error "empty parity read should return 0 bytes, got $empty_size"
	rm -f $TMP/$tfile.mirror

	# Test 2: Write data, resync, then read from parity
	cp /etc/passwd $tf || error "failed to write data"

	# Resync to compute parity
	$LFS mirror resync $tf || error "mirror resync failed"

	# Read from parity mirror (N3) - should work after resync
	$LFS mirror read -N3 -o $TMP/$tfile.mirror $tf ||
		error "mirror read from parity failed"

	# Parity data won't match /etc/passwd directly (it's computed parity),
	# but verify we got non-empty data of reasonable size
	local parity_size=$(stat -c %s $TMP/$tfile.mirror)
	(( parity_size > 0 )) || error "parity mirror read returned empty"

	# Also verify data mirror can be read correctly
	$LFS mirror read -N1 -o $TMP/$tfile.data $tf ||
		error "mirror read from data failed"
	cmp $TMP/$tfile.data /etc/passwd ||
		error "data mirror read mismatch"
}
run_test 5a "EC mirror read/write commands"

test_5b() {
	enable_ec

	local tf=$DIR/$tfile
	local flags
	local ids

	stack_trap "rm -f $tf"

	# Create EC file with lfs setstripe
	# Layout: Mirror 1 has 3 data components [0,128M], [128M,1G], [1G,EOF]
	#         Mirror 2 has 3 EC components at same extents
	$LFS setstripe -E 128M -E 1G -E -1 $EC_ARG $tf ||
		error "setstripe failed"

	# Verify file starts in RDONLY state
	verify_flr_state $tf "ro"

	# Get component IDs for both mirrors
	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	echo "Component IDs: ${ids[@]}"

	# Verify EC parameters on parity components (mirror 2)
	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_parity $tf ${ids[4]}
	verify_ec_stripe_count $tf ${ids[4]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_parity $tf ${ids[5]}
	verify_ec_stripe_count $tf ${ids[5]} $EC_DSTRIPE $EC_CSTRIPE

	# Write to first component (0-1M, within [0,128M] extent)
	dd if=/dev/zero of=$tf conv=notrunc bs=1M count=1 ||
		error "write to first component failed"

	# Verify file is now in WRITE_PENDING state
	verify_flr_state $tf "wp"

	# Verify the corresponding EC component in mirror 2 is stale
	# Mirror 1 components are ids[0], ids[1], ids[2]
	# Mirror 2 components are ids[3], ids[4], ids[5]
	# After writing to first component, ids[3] should be stale
	verify_comp_stale $tf ${ids[3]}

	# Verify other EC components are NOT stale (component-level granularity)
	flags=$($LFS getstripe -I${ids[4]} $tf |
			awk '/lcme_flags:/ { print $2 }')
	[[ ! $flags =~ "stale" ]] ||
		error "component ${ids[4]} should not be stale after write to first component"

	flags=$($LFS getstripe -I${ids[5]} $tf |
			awk '/lcme_flags:/ { print $2 }')
	[[ ! $flags =~ "stale" ]] ||
		error "component ${ids[5]} should not be stale after write to first component"

	# Resync the file
	$LFS mirror resync $tf || error "mirror resync failed"

	# Verify file is back to RDONLY state
	verify_flr_state $tf "ro"

	# Verify component is no longer stale
	local flags=$($LFS getstripe -I${ids[3]} $tf |
			awk '/lcme_flags:/ { print $2 }')
	[[ ! $flags =~ "stale" ]] ||
		error "component ${ids[3]} still stale after resync: $flags"

	echo "** Write to second component **"

	# Write to second component (at offset 256M, within [128M,1G] extent)
	dd if=/dev/zero of=$tf conv=notrunc bs=1M count=1 seek=256 ||
		error "write to second component failed"

	# Verify file is in WRITE_PENDING state
	verify_flr_state $tf "wp"

	# Verify the corresponding EC component in mirror 2 is stale
	# ids[4] is the second EC component
	verify_comp_stale $tf ${ids[4]}

	# Verify other EC components are NOT stale (component-level granularity)
	flags=$($LFS getstripe -I${ids[3]} $tf |
			awk '/lcme_flags:/ { print $2 }')
	[[ ! $flags =~ "stale" ]] ||
		error "component ${ids[3]} should not be stale after write to second component"

	flags=$($LFS getstripe -I${ids[5]} $tf |
			awk '/lcme_flags:/ { print $2 }')
	[[ ! $flags =~ "stale" ]] ||
		error "component ${ids[5]} should not be stale after write to second component"

	# Resync the file
	$LFS mirror resync $tf || error "mirror resync failed"

	# Verify file is back to RDONLY state
	verify_flr_state $tf "ro"

	# Verify component is no longer stale
	flags=$($LFS getstripe -I${ids[4]} $tf |
			awk '/lcme_flags:/ { print $2 }')
	[[ ! $flags =~ "stale" ]] ||
		error "component ${ids[4]} still stale after resync: $flags"
}
run_test 5b "EC FLR state transitions with writes to different components"

test_5c() {
	enable_ec

	local tf=$DIR/$tfile
	local out=$TMP/$tfile.parity
	local fsize=$((5 * 1048576))
	local pmid
	local psize
	local off
	local n

	stack_trap "rm -f $out"
	$LFS setstripe -E -1 -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=$((fsize >> 20)) ||
		error "write $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	identify_ec_mirrors $tf
	pmid=$ec_parity_id
	[[ -n $pmid ]] || error "$tf has no parity mirror"

	# the parity mirror ends below i_size, reading it must not fail there
	$LFS mirror read -N $pmid -o $out $tf ||
		error "read parity mirror $pmid failed"
	psize=$(stat -c %s $out)
	(( psize > 0 && psize < fsize )) ||
		error "parity size $psize, file size $fsize"

	# a read across the parity EOF is short, one at or past it gets EOF
	n=$(io_scope -s MIRROR -i $pmid -p 0:$fsize $tf) ||
		error "read across parity EOF failed"
	(( n == psize )) || error "read across parity EOF: $n != $psize"
	for off in $psize $((fsize - PAGE_SIZE)); do
		n=$(io_scope -s MIRROR -i $pmid -p $off:$PAGE_SIZE $tf) ||
			error "read at $off failed"
		(( n == 0 )) || error "read at $off: $n bytes"
	done
}
run_test 5c "EC parity mirror read stops at parity EOF"

test_6a() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file with two components in each mirror
	# Mirror 1 (data): [0, 1M], [1M, EOF]
	# Mirror 2 (parity): [0, 1M], [1M, EOF] with EC 4+2
	$LFS setstripe -E 1M -c 2 -E -1 -c 4 --ec 4+2 $tf ||
		error "create EC file failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	# Get component IDs
	local ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' |
			tr '\n' ' '))
	echo "Component IDs: ${ids[@]}"

	local data_comp1=${ids[0]}
	local data_comp2=${ids[1]}
	local parity_comp1=${ids[2]}
	local parity_comp2=${ids[3]}

	# Verify EC parameters on all parity components
	verify_comp_parity $tf $parity_comp1
	verify_ec_stripe_count $tf $parity_comp1 2 2
	verify_comp_parity $tf $parity_comp2
	verify_ec_stripe_count $tf $parity_comp2 4 2

	# Test 1: Cannot set prefer on parity component
	$LFS setstripe --comp-set -I $parity_comp1 --comp-flags=prefer \
		$tf 2>&1 |
		grep -q "cannot set prefer flags on parity component" ||
		error "should not allow prefer on parity component"

	# Test 2: Cannot set prefrd on parity component
	$LFS setstripe --comp-set -I $parity_comp2 --comp-flags=prefrd \
		$tf 2>&1 |
		grep -q "cannot set prefer flags on parity component" ||
		error "should not allow prefrd on parity component"

	# Test 3: Cannot set prefwr on parity component
	$LFS setstripe --comp-set -I $parity_comp1 --comp-flags=prefwr \
		$tf 2>&1 |
		grep -q "cannot set prefer flags on parity component" ||
		error "should not allow prefwr on parity component"

	# Test 4: Can set prefwr on data component in data mirror
	$LFS setstripe --comp-set -I $data_comp1 --comp-flags=prefwr \
		$tf || error "should allow prefwr on data component"
	$LFS getstripe -I$data_comp1 $tf | grep -q "prefwr" ||
		error "prefwr flag not set on data component"

	# Test 5: Can set prefer on data component in data mirror
	$LFS setstripe --comp-set -I $data_comp2 --comp-flags=prefer \
		$tf || error "should allow prefer on data component"
	$LFS getstripe -I$data_comp2 $tf | grep -q "prefer" ||
		error "prefer flag not set on data component"

	# Test 6: Can set prefrd on data component in data mirror
	$LFS setstripe --comp-set -I $data_comp1 --comp-flags=^prefwr \
		$tf || error "failed to clear prefwr"
	$LFS setstripe --comp-set -I $data_comp1 --comp-flags=prefrd \
		$tf || error "should allow prefrd on data component"
	$LFS getstripe -I$data_comp1 $tf | grep -q "prefrd" ||
		error "prefrd flag not set on data component"
}
run_test 6a "Block setting prefer flags on parity components"

test_6b() {
	enable_ec

	local tf=$DIR/$tfile

	# Create EC file: data mirror + parity mirror
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "create EC file failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	# Find data and parity component IDs via the parity flag rather than
	# relying on mirror id ordering.
	local data_comp_id=$($LFS getstripe $tf |
		awk '/lcme_id:/ {id=$2}
		     /lcme_flags:/ && !/parity/ {print id; exit}')
	local parity_comp_id=$($LFS getstripe $tf |
		awk '/lcme_id:/ {id=$2}
		     /lcme_flags:.*parity/ {print id; exit}')

	echo "Data component: $data_comp_id, Parity component: $parity_comp_id"

	[[ -n "$data_comp_id" ]] || error "could not find data component ID"
	[[ -n "$parity_comp_id" ]] ||
		error "could not find parity component ID"

	# Verify EC parameters on parity component
	verify_comp_parity $tf $parity_comp_id
	verify_ec_stripe_count $tf $parity_comp_id $EC_DSTRIPE $EC_CSTRIPE

	# Write to file - should select data mirror as primary
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "write to EC file failed"

	# After write, data mirror should be non-stale (init),
	# parity mirror should be stale
	$LFS getstripe -I$data_comp_id $tf | grep -q "init" ||
		error "data mirror should be init after write"

	# Verify parity mirror is stale
	$LFS getstripe -I$parity_comp_id $tf | grep -q "stale" ||
		error "parity mirror should be stale after write"

	# Snapshot the data before resync so we can verify integrity across it
	local sum1=$(md5sum $tf | awk '{print $1}')

	# Resync to update parity mirror
	$LFS mirror resync $tf || error "mirror resync failed"

	# After resync, both mirrors should be init (non-stale)
	$LFS getstripe -I$data_comp_id $tf | grep -q "init" ||
		error "data mirror should be init after resync"
	$LFS getstripe -I$parity_comp_id $tf | grep -q "init" ||
		error "parity mirror should be init after resync"

	local sum2=$(md5sum $tf | awk '{print $1}')
	[[ "$sum1" == "$sum2" ]] ||
		error "data changed after resync: $sum1 vs $sum2"
}
run_test 6b "EC write selects data mirror, not parity mirror"

test_6c() {
	(( OSTCOUNT >= 8 )) || skip "needs >= 8 OSTs"

	enable_ec

	local tf=$DIR/$tfile

	# Create file with 2 data mirrors + 1 EC mirror (data + parity)
	# Mirror 1 (data): stripe on OST0,1
	# Mirror 2 (data): stripe on OST2,3
	# Mirror 3 (data): EC data component with 2 stripes
	# Mirror 4 (parity): EC parity component with 2+2
	$LFS setstripe -N -E -1 -c 2 -o 0,1 \
		-N -E -1 -c 2 -o 2,3 \
		-N -E -1 -c 2 --ec 2+2 $tf ||
		error "create multi-mirror EC file failed"

	verify_mirror_count $tf 4
	verify_comp_count $tf 4

	# Get component IDs for EC verification
	local ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' |
			tr '\n' ' '))
	echo "Component IDs: ${ids[@]}"

	# Verify EC parameters on EC parity component (mirror 4)
	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[3]} 2 2

	# Write to file - should select one of the data mirrors
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "write to EC file failed"
	$LFS getstripe $tf

	# Get mirror IDs
	local mirror_ids=($($LFS getstripe $tf |
		awk '/lcme_mirror_id:/ {print $2}' | sort -u))
	echo "Mirror IDs: ${mirror_ids[@]}"

	# Count non-stale mirrors (should be 1 - the primary data mirror)
	local non_stale_count=0
	local stale_count=0
	local parity_mirror_id=""

	for mirror_id in "${mirror_ids[@]}"; do
		# Get first component of this mirror
		# lcme_id comes before lcme_mirror_id, so we need to save it
		local comp_id=$($LFS getstripe $tf |
			awk -v mid="$mirror_id" \
			'/lcme_id:/ {id=$2} \
			/lcme_mirror_id:/ {if ($2 == mid) {print id; exit}}')

		if $LFS getstripe -I$comp_id $tf | grep -q "stale"; then
			((stale_count++))
		else
			((non_stale_count++))
		fi

		# Check if this is the parity mirror
		if $LFS getstripe -I$comp_id $tf | grep -q "parity"; then
			parity_mirror_id=$mirror_id
		fi
	done

	echo "Non-stale mirrors: $non_stale_count, Stale mirrors: $stale_count"
	echo "Parity mirror ID: $parity_mirror_id"

	# Should have exactly 1 non-stale mirror (the selected data mirror)
	(( non_stale_count == 1 )) ||
		error "expected 1 non-stale mirror, got $non_stale_count"

	# Should have 3 stale mirrors (2 other data mirrors + parity mirror)
	(( stale_count == 3 )) ||
		error "expected 3 stale mirrors, got $stale_count"

	# Parity mirror should be stale
	[[ -n "$parity_mirror_id" ]] ||
		error "could not find parity mirror"
	local parity_comp_id=$($LFS getstripe $tf |
		awk -v mid="$parity_mirror_id" \
		'/lcme_id:/ {id=$2} \
		/lcme_mirror_id:/ {if ($2 == mid) {print id; exit}}')
	$LFS getstripe -I$parity_comp_id $tf | grep -q "stale" ||
		error "parity mirror should be stale after write"
}
run_test 6c "EC with multiple data mirrors - parity never selected"

test_6d() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file: data mirror + parity mirror
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "create EC file failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	# Find data and parity component IDs via the parity flag rather than
	# relying on mirror id ordering.
	local data_comp_id=$($LFS getstripe $tf |
		awk '/lcme_id:/ {id=$2}
		     /lcme_flags:/ && !/parity/ {print id; exit}')
	local parity_comp_id=$($LFS getstripe $tf |
		awk '/lcme_id:/ {id=$2}
		     /lcme_flags:.*parity/ {print id; exit}')

	echo "Data component: $data_comp_id, Parity component: $parity_comp_id"

	[[ -n "$data_comp_id" ]] || error "could not find data component ID"
	[[ -n "$parity_comp_id" ]] ||
		error "could not find parity component ID"

	# Verify EC parameters on parity component
	verify_comp_parity $tf $parity_comp_id
	verify_ec_stripe_count $tf $parity_comp_id $EC_DSTRIPE $EC_CSTRIPE

	# Write and resync to get both mirrors in sync
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "write to EC file failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	# Verify both mirrors are in sync (init, not stale)
	$LFS getstripe -I$data_comp_id $tf | grep -q "init" ||
		error "data mirror should be init after resync"
	$LFS getstripe -I$parity_comp_id $tf | grep -q "init" ||
		error "parity mirror should be init after resync"

	# Manually mark parity mirror stale
	$LFS setstripe --comp-set -I $parity_comp_id --comp-flags=stale \
		$tf || error "failed to mark parity mirror stale"

	# Verify parity mirror is now stale
	$LFS getstripe -I$parity_comp_id $tf | grep -q "stale" ||
		error "parity mirror should be stale after manual marking"

	# Verify data mirror is still init
	$LFS getstripe -I$data_comp_id $tf | grep -q "init" ||
		error "data mirror should still be init"

	# Resync should restore parity mirror from data mirror
	$LFS mirror resync $tf || error "mirror resync failed"

	# After resync, both should be init again
	$LFS getstripe -I$data_comp_id $tf | grep -q "init" ||
		error "data mirror should be init after resync"
	$LFS getstripe -I$parity_comp_id $tf | grep -q "init" ||
		error "parity mirror should be init after resync"

	# Verify data integrity
	local sum1=$(md5sum $tf | awk '{print $1}')
	$LFS mirror resync $tf || error "final resync failed"
	local sum2=$(md5sum $tf | awk '{print $1}')
	[[ "$sum1" == "$sum2" ]] ||
		error "data changed after resync: $sum1 vs $sum2"
}
run_test 6d "Manually mark parity mirror stale and resync"

test_6e() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file: data mirror + parity mirror
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "create EC file failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	# Find data and parity component IDs via the parity flag rather than
	# relying on mirror id ordering.
	local data_comp_id=$($LFS getstripe $tf |
		awk '/lcme_id:/ {id=$2}
		     /lcme_flags:/ && !/parity/ {print id; exit}')
	local parity_comp_id=$($LFS getstripe $tf |
		awk '/lcme_id:/ {id=$2}
		     /lcme_flags:.*parity/ {print id; exit}')

	echo "Data component: $data_comp_id, Parity component: $parity_comp_id"

	[[ -n "$data_comp_id" ]] || error "could not find data component ID"
	[[ -n "$parity_comp_id" ]] ||
		error "could not find parity component ID"

	# Verify EC parameters on parity component
	verify_comp_parity $tf $parity_comp_id
	verify_ec_stripe_count $tf $parity_comp_id $EC_DSTRIPE $EC_CSTRIPE

	# Write and resync to get both mirrors in sync
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "write to EC file failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	# Verify both mirrors are in sync (init, not stale)
	$LFS getstripe -I$data_comp_id $tf | grep -q "init" ||
		error "data mirror should be init after resync"
	$LFS getstripe -I$parity_comp_id $tf | grep -q "init" ||
		error "parity mirror should be init after resync"

	# Manually mark data mirror stale, leaving only parity mirror valid
	$LFS setstripe --comp-set -I $data_comp_id --comp-flags=stale $tf ||
		error "failed to mark data mirror stale"

	# Verify data mirror is now stale
	$LFS getstripe -I$data_comp_id $tf | grep -q "stale" ||
		error "data mirror should be stale after manual marking"

	# Verify parity mirror is still init (non-stale)
	$LFS getstripe -I$parity_comp_id $tf | grep -q "init" ||
		error "parity mirror should still be init"

	# Attempt to write with only parity mirror non-stale should fail
	# with ENODATA (61 - No data available) because parity mirrors
	# cannot be selected as write targets
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=notrunc 2>&1 |
		grep -q "No data available" ||
		error "write should fail with ENODATA when only parity" \
			"mirror is valid"

	# Verify file state unchanged - data mirror still stale
	$LFS getstripe -I$data_comp_id $tf | grep -q "stale" ||
		error "data mirror should still be stale after failed write"
}
run_test 6e "Write fails when only parity mirror is non-stale"

test_6f() {
	enable_ec

	local tf=$DIR/$tfile
	local ids
	local data_comp_id

	stack_trap "rm -f $tf"

	# The parity flag (LCME_FL_PARITY) is reserved for EC parity mirrors
	# that are created implicitly by --ec.  It must not be settable on a
	# file layout component through "lfs setstripe --comp-set
	# --comp-flags=parity", nor clearable with "^parity", on either a
	# plain data component or the data component of an EC file.

	# Create a plain composite file so we have a real data component id
	# to target with --comp-set.
	$LFS setstripe -E 1M -E -1 $tf ||
		error "create plain composite file failed"

	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	data_comp_id=${ids[0]}

	# Test 1: setting parity flag on a plain data component must fail
	$LFS setstripe --comp-set -I $data_comp_id --comp-flags=parity $tf &&
		error "setstripe should fail when setting parity flag"

	# Verify the parity flag was NOT actually applied
	$LFS getstripe -I$data_comp_id $tf | grep -q "parity" &&
		error "parity flag should not be set on data component"

	# Test 2: clearing parity flag (^parity) on a data component must fail
	$LFS setstripe --comp-set -I $data_comp_id --comp-flags=^parity $tf &&
		error "setstripe should fail when clearing parity flag"

	# Recreate as an EC file and retry against its data component to make
	# sure the rejection also holds within an EC layout.
	rm -f $tf
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "create EC file failed"

	# Find the data component (the one without the parity flag)
	data_comp_id=$($LFS getstripe $tf |
		awk '/lcme_id:/ {id=$2}
		     /lcme_flags:/ && !/parity/ {print id; exit}')
	[[ -n "$data_comp_id" ]] ||
		error "could not find data component ID in EC file"

	# Sanity check: confirm we picked the data component, not a parity one
	$LFS getstripe -I$data_comp_id $tf | grep -q "parity" &&
		error "selected component should not already have parity flag"

	# Test 3: setting parity flag on the data component of an EC file
	# must fail
	$LFS setstripe --comp-set -I $data_comp_id --comp-flags=parity $tf &&
		error "setstripe should fail setting parity flag on EC data component"

	# Verify the data component is still not a parity component
	$LFS getstripe -I$data_comp_id $tf | grep -q "parity" &&
		error "parity flag should not be set on EC data component"

	# Test 4: combining parity with an allowed flag must still be rejected
	# outright; parity must not sneak in alongside a valid flag, and the
	# allowed flag must not be partially applied either.
	$LFS setstripe --comp-set -I $data_comp_id --comp-flags=parity,nosync \
		$tf &&
		error "setstripe should fail when mixing parity with nosync"

	# Neither parity nor nosync should be applied after the failed call
	$LFS getstripe -I$data_comp_id $tf | grep -q "parity" &&
		error "parity flag should not be set after mixed-flags failure"
	$LFS getstripe -I$data_comp_id $tf | grep -q "nosync" &&
		error "nosync flag should not be set after mixed-flags failure"

	return 0
}
run_test 6f "Block setting parity flag on file layout components"

test_7a() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file: data mirror + parity mirror
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "create EC file failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	# Get component IDs - data mirror is mirror_id 1, parity is mirror_id 2
	local data_comp_id=$($LFS getstripe $tf |
		awk '/lcme_id:/ {id=$2} /lcme_mirror_id:.*1$/ {print id; exit}')
	local parity_comp_id=$($LFS getstripe $tf |
		awk '/lcme_id:/ {id=$2} /lcme_mirror_id:.*2$/ {print id; exit}')

	echo "Data component: $data_comp_id, Parity component: $parity_comp_id"

	[[ -n "$data_comp_id" ]] || error "could not find data component ID"
	[[ -n "$parity_comp_id" ]] ||
		error "could not find parity component ID"

	# Verify EC parameters on parity component
	verify_comp_parity $tf $parity_comp_id
	verify_ec_stripe_count $tf $parity_comp_id $EC_DSTRIPE $EC_CSTRIPE

	# Write initial data and resync
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "write to EC file failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	# Verify both mirrors are in sync (init, not stale)
	$LFS getstripe -I$data_comp_id $tf | grep -q "init" ||
		error "data mirror should be init after resync"
	$LFS getstripe -I$parity_comp_id $tf | grep -q "init" ||
		error "parity mirror should be init after resync"

	# Save checksum of parity mirror
	local sum0=$($LFS mirror read -N2 $tf | dd bs=1M count=2 | md5sum)
	echo "Initial parity mirror checksum: $sum0"

	# Set nosync flag on parity mirror to snapshot it
	$LFS setstripe --comp-set -I $parity_comp_id --comp-flags=nosync \
		$tf || error "failed to set nosync on parity mirror"

	# Verify nosync flag is set
	$LFS getstripe -I$parity_comp_id $tf | grep -q "nosync" ||
		error "nosync flag not set on parity mirror"

	# Write new data - this should update data mirror but not parity
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "second write to EC file failed"

	# Resync - parity mirror should remain stale due to nosync flag
	$LFS mirror resync $tf || error "mirror resync failed"

	# Verify parity mirror is still stale and has nosync flag
	$LFS getstripe -I$parity_comp_id $tf | grep -q "stale" ||
		error "parity mirror should be stale after resync with nosync"
	$LFS getstripe -I$parity_comp_id $tf | grep -q "nosync" ||
		error "nosync flag should still be set on parity mirror"

	# Verify parity mirror content hasn't changed
	local sum1=$($LFS mirror read -N1 $tf | md5sum)
	local sum2=$($LFS mirror read -N2 $tf | dd bs=1M count=2 | md5sum)

	echo "Data mirror checksum: $sum1"
	echo "Parity mirror checksum: $sum2"
	[[ $sum0 = $sum2 ]] ||
		error "parity mirror changed: $sum0 vs $sum2"

	# Clear nosync flag and resync to update parity mirror
	$LFS setstripe --comp-set -I $parity_comp_id \
		--comp-flags=^nosync $tf ||
		error "failed to clear nosync on parity mirror"

	$LFS mirror resync $tf || error "final resync failed"

	# After clearing nosync and resyncing, both mirrors should be init
	$LFS getstripe -I$data_comp_id $tf | grep -q "init" ||
		error "data mirror should be init after final resync"
	$LFS getstripe -I$parity_comp_id $tf | grep -q "init" ||
		error "parity mirror should be init after final resync"

	# Verify parity mirror is now updated
	sum1=$($LFS mirror read -N1 $tf | md5sum)
	sum2=$($LFS mirror read -N2 $tf | md5sum)
	echo "Final data mirror checksum: $sum1"
	echo "Final parity mirror checksum: $sum2"
}
run_test 7a "nosync flag on parity mirror prevents resync updates"

test_7b() {
	enable_ec

	local tf=$DIR/$tfile
	local victim=$DIR/$tfile.victim

	stack_trap "rm -f $tf $victim"

	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"
	verify_mirror_count $tf 2

	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id ]] ||
		error "failed to identify data/parity mirrors"

	# A parity mirror holds no file data, so a file left holding only one
	# cannot be read.  Splitting a parity mirror into a file of its own is
	# refused, both with an explicit victim and with the default
	# '<file>.mirror~ID' name.  Its contents are still reachable with
	# 'lfs mirror read -N ID', and 'lfs mirror delete' removes it.
	$LFS mirror split --mirror-id $ec_parity_id -f $victim $tf &&
		error "split of a parity mirror to a file should be refused"
	[[ ! -e $victim ]] ||
		error "refused split left victim file '$victim' behind"

	$LFS mirror split --mirror-id $ec_parity_id $tf &&
		error "split of a parity mirror should be refused"
	[[ ! -e $tf.mirror~$ec_parity_id ]] ||
		error "refused split left a victim file behind"

	verify_mirror_count $tf 2

	return 0
}
run_test 7b "mirror split of a parity mirror to a file is refused"

test_7c() {
	enable_ec

	local tf=$DIR/$tfile
	# boundary is a multiple of the ${EC_DSTRIPE}M row width
	local end_mb=$((32 * EC_DSTRIPE))
	local ids

	stack_trap "rm -f $tf"

	# Create file with multiple components and EC
	$LFS setstripe -E ${end_mb}M $EC_ARG -E -1 $EC_ARG $tf ||
		error "setstripe failed"
	dd if=/dev/zero of=$tf bs=1M count=1 || error "write failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	# Get mirror IDs
	ids=($($LFS getstripe $tf | awk '/lcme_mirror_id:/ {print $2}' |
		sort -u | tr '\n' ' '))

	(( ${#ids[@]} == 2 )) ||
		error "expected 2 mirrors, got ${#ids[@]}"

	# Find parity mirror
	local parity_mirror_id
	local flags=$($LFS getstripe --mirror-id=${ids[1]} $tf |
		      awk '/lcme_flags:/ {print $2; exit}')

	if [[ $flags =~ "parity" ]]; then
		parity_mirror_id=${ids[1]}
	else
		parity_mirror_id=${ids[0]}
	fi

	# Split parity mirror with -d
	$LFS mirror split --mirror-id $parity_mirror_id -d $tf ||
		error "split -d failed for parity mirror"

	# Verify only data mirror remains with 2 components
	verify_mirror_count $tf 1
	verify_comp_count $tf 2

	# The uninstantiated data tail must work without its former parity.
	dd if=/dev/zero of=$tf bs=1M count=1 seek=$((end_mb + 1)) \
		conv=notrunc ||
		error "cannot instantiate data tail after deleting parity"
}
run_test 7c "mirror split -d works for multi-component parity mirrors"

test_7d() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile
	local ids

	# Create file with regular mirror + EC mirror
	$LFS mirror create -N -E -1 -c 2 \
			   -N -E -1 -c 2 --ec 2+2 $tf ||
		error "mirror create failed"

	verify_mirror_count $tf 3

	# Get all mirror IDs
	ids=($($LFS getstripe $tf | awk '/lcme_mirror_id:/ {print $2}' |
		sort -u | tr '\n' ' '))

	(( ${#ids[@]} == 3 )) ||
		error "expected 3 mirrors, got ${#ids[@]}"

	# Find parity mirror (should be the last one)
	local parity_mirror_id
	for id in "${ids[@]}"; do
		local flags=$($LFS getstripe --mirror-id=$id $tf |
			      awk '/lcme_flags:/ {print $2; exit}')
		if [[ $flags =~ "parity" ]]; then
			parity_mirror_id=$id
			break
		fi
	done

	[[ -n $parity_mirror_id ]] ||
		error "could not find parity mirror"

	# Split parity mirror with -d
	$LFS mirror split --mirror-id $parity_mirror_id -d $tf ||
		error "split -d failed for parity mirror"

	# Verify 2 mirrors remain (2 data mirrors)
	verify_mirror_count $tf 2
}
run_test 7d "mirror split -d works with mixed regular and EC mirrors"

test_7e() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile

	# Build a 3-mirror file: a plain mirror plus an EC data+parity pair, so
	# co-splitting the data mirror (which drags its parity along) still
	# leaves a mirror behind and does not trip the empty-file guard.
	$LFS mirror create -N -E -1 -c 2 \
			   -N -E -1 -c 2 --ec 2+2 $tf ||
		error "mirror create failed"
	verify_mirror_count $tf 3

	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id && -n $ec_plain_id ]] ||
		error "failed to identify data/parity/plain mirrors"

	local plain_id=$ec_plain_id

	# Splitting the EC data mirror must co-split its parity mirror
	# automatically, leaving only the plain mirror behind.
	$LFS mirror split --mirror-id $ec_data_id -d $tf ||
		error "split -d of EC data mirror failed"

	verify_mirror_count $tf 1
	local remaining_id=$($LFS getstripe $tf |
			     awk '/lcme_mirror_id:/ {print $2; exit}')
	(( remaining_id == plain_id )) ||
		error "expected plain mirror $plain_id, got $remaining_id"

	# A lone data+parity pair cannot be split apart with -d: removing the
	# data mirror would co-split the parity and empty the file, so the MDS
	# must refuse it and leave the file untouched.
	local tf2=$DIR/$tfile.pair
	$LFS setstripe -E -1 -c 2 --ec 2+2 $tf2 ||
		error "setstripe failed"
	verify_mirror_count $tf2 2

	identify_ec_mirrors $tf2
	[[ -n $ec_data_id && -n $ec_parity_id ]] ||
		error "failed to identify data/parity mirrors of $tf2"

	$LFS mirror split --mirror-id $ec_data_id -d $tf2 &&
		error "splitting a lone data+parity pair should be refused"
	verify_mirror_count $tf2 2
}
run_test 7e "split data mirror -d co-splits its EC parity mirror"

test_7f() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E -1 -c 4 --ec 4+2 $tf ||
		error "setstripe failed"
	verify_mirror_count $tf 2

	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id ]] ||
		error "failed to identify data/parity mirrors"

	# Removing the parity mirror is allowed, and warns while naming the
	# data mirror that is losing EC protection.
	local expect="parity mirror $ec_parity_id .* data mirror $ec_data_id"
	local out

	out=$($LFS mirror delete --mirror-id $ec_parity_id $tf 2>&1) ||
		error "mirror delete of parity mirror $ec_parity_id failed"
	echo "$out" | grep -q "$expect" ||
		error "expected warning naming data mirror $ec_data_id: $out"

	verify_mirror_count $tf 1

	local remaining_id=$($LFS getstripe $tf |
			     awk '/lcme_mirror_id:/ {print $2; exit}')
	(( remaining_id == ec_data_id )) ||
		error "expected data mirror $ec_data_id, got $remaining_id"

	# The data mirror left behind is no longer protected, so its link to
	# the removed parity mirror must be gone.
	local link=$($LFS getstripe -v --mirror-id=$ec_data_id $tf |
		     awk '/lcme_mirror_link_id:/ {print $2; exit}')
	(( ${link:-0} == 0 )) ||
		error "data mirror $ec_data_id still links to '$link'"

	# Removing the parity of a file that keeps another data mirror takes
	# away no redundancy, so it must not warn.
	local tf2=$DIR/$tfile.redundant

	stack_trap "rm -f $tf2"

	$LFS mirror create -N -E -1 -c 2 \
			   -N -E -1 -c 2 --ec 2+2 $tf2 ||
		error "mirror create failed"
	verify_mirror_count $tf2 3

	identify_ec_mirrors $tf2
	[[ -n $ec_parity_id ]] || error "failed to identify parity mirror"

	out=$($LFS mirror delete --mirror-id $ec_parity_id $tf2 2>&1) ||
		error "mirror delete of parity mirror failed"
	echo "$out" | grep -qi "warning" &&
		error "warned though a data mirror remains: $out"
	verify_mirror_count $tf2 2
}
run_test 7f "mirror delete of a parity mirror warns only if redundancy lost"

test_7g() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile
	local victim=$DIR/$tfile.victim

	stack_trap "rm -f $tf $victim"

	# Build a 3-mirror file: a plain mirror plus an EC data+parity pair,
	# so co-splitting the data mirror to the victim (which drags its
	# parity along) still leaves a mirror behind on the source.
	$LFS mirror create -N -E -1 -c 2 \
			   -N -E -1 -c 2 --ec 2+2 $tf ||
		error "mirror create failed"
	verify_mirror_count $tf 3

	dd if=/dev/urandom of=$tf bs=1M count=2 || error "write failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	local sum=$(md5sum $tf | awk '{print $1}')

	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id && -n $ec_plain_id ]] ||
		error "failed to identify data/parity/plain mirrors"

	local data_id=$ec_data_id
	local parity_id=$ec_parity_id
	local plain_id=$ec_plain_id

	# Splitting the EC data mirror to a victim must move both the data
	# mirror and its parity mirror to the victim, making the victim a
	# standalone read-only 2-mirror EC file.
	$LFS mirror split --mirror-id $data_id -f $victim $tf ||
		error "split -f of EC data mirror failed"

	# Source keeps only the plain mirror.
	verify_mirror_count $tf 1
	local remaining_id=$($LFS getstripe $tf |
			     awk '/lcme_mirror_id:/ {print $2; exit}')
	(( remaining_id == plain_id )) ||
		error "expected plain mirror $plain_id, got $remaining_id"

	# Victim holds exactly the data+parity pair.
	verify_mirror_count $victim 2
	local victim_parity_flags=$($LFS getstripe --mirror-id=$parity_id \
				    $victim |
				    awk '/lcme_flags:/ {print $2; exit}')
	[[ $victim_parity_flags =~ "parity" ]] ||
		error "mirror $parity_id in victim should keep the parity flag"

	local victim_flags=$($LFS getstripe -v $victim |
			     awk '/lcm_flags:/ {print $2; exit}')
	[[ $victim_flags =~ "ro" ]] ||
		error "victim should be read-only, got flags '$victim_flags'"

	# The data<->parity link must survive the split.
	local vlink=$($LFS getstripe -v $victim | awk -v m=$data_id '
		/lcme_mirror_id:/ { cur = $2 }
		/lcme_mirror_link_id:/ { if (cur == m) { print $2; exit } }')
	(( vlink == parity_id )) ||
		error "victim data mirror links to '$vlink', not $parity_id"

	local vsum=$(md5sum $victim | awk '{print $1}')
	[[ $vsum == $sum ]] ||
		error "victim content differs from source ($vsum != $sum)"

	# A lone data+parity pair cannot be co-split to a victim: moving both
	# mirrors would empty the source, so the MDS must refuse it and leave
	# the file untouched.
	local tf2=$DIR/$tfile.pair
	local victim2=$DIR/$tfile.victim2

	stack_trap "rm -f $tf2 $victim2"
	$LFS setstripe -E -1 -c 2 --ec 2+2 $tf2 ||
		error "setstripe failed"
	verify_mirror_count $tf2 2

	identify_ec_mirrors $tf2
	[[ -n $ec_data_id && -n $ec_parity_id ]] ||
		error "failed to identify data/parity mirrors of $tf2"

	local out
	out=$($LFS mirror split --mirror-id $ec_data_id -f $victim2 $tf2 \
	      2>&1) &&
		error "co-splitting a lone data+parity pair should be refused"
	verify_mirror_count $tf2 2
	echo "$out" | grep -q "only data mirror" ||
		error "refusal should name the only data mirror, got: $out"
	[[ ! -e $victim2 ]] ||
		error "refused split left victim file '$victim2' behind"
}
run_test 7g "split data mirror -f co-splits its EC parity mirror to victim"

test_7h() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile
	local victim=$DIR/$tfile.victim

	stack_trap "rm -f $tf $victim"

	# Build a plain mirror plus an EC data+parity pair, so the plain
	# mirror stays in-sync and the split is not resynced away first.
	$LFS mirror create -N -E -1 -c 2 \
			   -N -E -1 -c 2 --ec 2+2 $tf ||
		error "mirror create failed"
	verify_mirror_count $tf 3

	dd if=/dev/urandom of=$tf bs=1M count=2 || error "write failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id && -n $ec_plain_id ]] ||
		error "failed to identify data/parity/plain mirrors"

	local data_id=$ec_data_id
	local parity_id=$ec_parity_id

	# Mark only the EC data mirror stale, leaving its parity in-sync.
	$LFS setstripe --comp-set --mirror-id $data_id --comp-flags=stale \
		$tf || error "failed to mark data mirror $data_id stale"
	$LFS getstripe --mirror-id=$data_id $tf | grep -q "stale" ||
		error "data mirror $data_id should be stale"

	# The victim's data mirror is its only copy of the file, so the split
	# must clear its stale flag.  Its parity was computed from a different
	# version of that data, so the parity is the one that must be marked
	# stale for `lfs mirror resync` to rebuild it.
	$LFS mirror split --mirror-id $data_id -f $victim $tf ||
		error "split of stale EC data mirror failed"

	verify_mirror_count $victim 2

	local dflags=$($LFS getstripe --mirror-id=$data_id $victim |
		       awk '/lcme_flags:/ {print $2; exit}')
	[[ ! $dflags =~ "stale" ]] ||
		error "victim data mirror $data_id is stale: '$dflags'"

	local pflags=$($LFS getstripe --mirror-id=$parity_id $victim |
		       awk '/lcme_flags:/ {print $2; exit}')
	[[ $pflags =~ "stale" ]] ||
		error "victim parity mirror $parity_id not stale: '$pflags'"

	# A victim left with a stale data mirror is unusable: it reads back as
	# a 0-length file, and `lfs mirror resync` cannot repair it because
	# the only non-stale mirror is the parity one.
	$LFS mirror resync $victim || error "resync of victim failed"

	$LFS getstripe $victim | grep -q "stale" &&
		error "victim still has a stale mirror after resync"

	# Both mirrors in-sync on the source must leave both in-sync on the
	# victim: there is nothing for the split to invalidate.
	local tf2=$DIR/$tfile.sync
	local victim2=$DIR/$tfile.victim2

	stack_trap "rm -f $tf2 $victim2"
	$LFS mirror create -N -E -1 -c 2 \
			   -N -E -1 -c 2 --ec 2+2 $tf2 ||
		error "mirror create failed"
	dd if=/dev/urandom of=$tf2 bs=1M count=2 || error "write failed"
	$LFS mirror resync $tf2 || error "mirror resync failed"

	identify_ec_mirrors $tf2
	[[ -n $ec_data_id && -n $ec_parity_id ]] ||
		error "failed to identify data/parity mirrors of $tf2"

	$LFS mirror split --mirror-id $ec_data_id -f $victim2 $tf2 ||
		error "split of in-sync EC data mirror failed"

	$LFS getstripe $victim2 | grep -q "stale" &&
		error "in-sync split should not mark any victim mirror stale"

	return 0
}
run_test 7h "split of a stale EC data mirror leaves a usable victim"

test_7i() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile
	local tf2=$DIR/$tfile.pair
	local sum new

	stack_trap "rm -f $tf $tf2"

	# A parity mirror holds no copy of the file data, so it must not count
	# as the good copy that lets a split skip the last-good-copy resync.

	# Splitting the only in-sync data mirror while the other data mirror
	# is stale: the in-sync parity keeps the layout from looking all-stale,
	# so nothing downstream refuses the split and the file is destroyed
	# unless the resync runs first.
	$LFS mirror create -N -E -1 -c 2 \
			   -N -E -1 -c 2 --ec 2+2 $tf ||
		error "mirror create failed"
	dd if=/dev/urandom of=$tf bs=1M count=2 || error "write failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	sum=$(md5sum $tf | awk '{print $1}')

	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id && -n $ec_plain_id ]] ||
		error "failed to identify data/parity/plain mirrors"

	$LFS setstripe --comp-set --mirror-id $ec_data_id \
		--comp-flags=stale $tf ||
		error "failed to mark EC data mirror $ec_data_id stale"

	$LFS mirror split --mirror-id $ec_plain_id -d $tf ||
		error "split of the last good copy failed"

	new=$(md5sum $tf 2>/dev/null | awk '{print $1}')
	[[ $new == $sum ]] ||
		error "source content lost after split ('$new' != '$sum')"

	$LFS getstripe $tf | grep -q "stale" &&
		error "source left with a stale mirror after split"

	# Co-splitting the only in-sync data mirror drags its parity along, so
	# the parity left behind cannot stand in for the resync either.
	$LFS mirror create -N -E -1 -c 2 --ec 2+2 \
			   -N -E -1 -c 2 $tf2 ||
		error "mirror create failed"
	dd if=/dev/urandom of=$tf2 bs=1M count=2 || error "write failed"
	$LFS mirror resync $tf2 || error "mirror resync failed"
	sum=$(md5sum $tf2 | awk '{print $1}')

	identify_ec_mirrors $tf2
	[[ -n $ec_data_id && -n $ec_parity_id && -n $ec_plain_id ]] ||
		error "failed to identify mirrors of $tf2"

	$LFS setstripe --comp-set --mirror-id $ec_plain_id \
		--comp-flags=stale $tf2 ||
		error "failed to mark plain mirror $ec_plain_id stale"

	$LFS mirror split --mirror-id $ec_data_id -d $tf2 ||
		error "co-split of the last good copy failed"

	verify_mirror_count $tf2 1

	new=$(md5sum $tf2 2>/dev/null | awk '{print $1}')
	[[ $new == $sum ]] ||
		error "source content lost after co-split ('$new' != '$sum')"

	$LFS getstripe $tf2 | grep -q "stale" &&
		error "source left with a stale mirror after co-split"

	return 0
}
run_test 7i "split resyncs when only parity mirrors are non-stale"

test_8a() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Two-mirror data-only file (no EC).
	$LFS mirror create -N -E -1 -c $EC_DSTRIPE \
			   -N -E -1 -c $EC_DSTRIPE $tf ||
		error "mirror create failed"
	verify_mirror_count $tf 2

	local mids=($(mirror_ids_of $tf))

	(( ${#mids[@]} == 2 )) || error "expected 2 mirror ids, got ${#mids[@]}"

	$LFS mirror extend --mirror-id ${mids[0]} $EC_ARG $tf ||
		error "mirror extend --mirror-id ${mids[0]} $EC_ARG failed"

	verify_mirror_count $tf 3

	# Highest mirror id is the new parity mirror.
	local all_mids=($(mirror_ids_of $tf))
	local parity_mid=${all_mids[-1]}
	local parity_comps=($($LFS getstripe --mirror-id=$parity_mid $tf |
			      awk '/lcme_id/ {print $2}'))

	(( ${#parity_comps[@]} == 1 )) ||
		error "expected 1 parity component, got ${#parity_comps[@]}"
	verify_comp_parity $tf ${parity_comps[0]}
	verify_ec_stripe_count $tf ${parity_comps[0]} $EC_DSTRIPE $EC_CSTRIPE
	verify_comp_extent $tf ${parity_comps[0]} 0 EOF

	# Both directions of the link, as 'lfs setstripe --ec' creates them:
	# parity I/O walks parity -> data, 'lfs mirror split' data -> parity.
	verify_mirror_link $tf $parity_mid ${mids[0]}
	verify_mirror_link $tf ${mids[0]} $parity_mid

	# The untouched data mirror must not have acquired a link.
	verify_mirror_link $tf ${mids[1]} 0
}
run_test 8a "mirror extend --mirror-id attaches parity to named mirror"

test_8b() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf=$DIR/$tfile
	# boundary is a multiple of the ${EC_DSTRIPE}M row width
	local end=$((32 * EC_DSTRIPE << 20))

	stack_trap "rm -f $tf"

	# FLR file: one multi-component data mirror and one simple data mirror.
	# --mirror-id targets the multi-component one; the parity layout must
	# match its component extents.
	$LFS mirror create -N -E $end -c 2 -E -1 -c $EC_DSTRIPE \
			   -N -E -1 -c $EC_DSTRIPE $tf ||
		error "mirror create failed"
	verify_mirror_count $tf 2

	local data_mid=$($LFS getstripe $tf |
			 awk '/lcme_mirror_id:/ {print $2; exit}')

	$LFS mirror extend --mirror-id $data_mid $EC_ARG $tf ||
		error "mirror extend --mirror-id $data_mid $EC_ARG failed"

	verify_mirror_count $tf 3
	# Two multi-comp data comps + one simple data comp + two new parity
	# comps with extents matching the multi-comp mirror.
	verify_comp_count $tf 5

	local all_mids=($(mirror_ids_of $tf))
	local parity_mid=${all_mids[-1]}
	local parity_comps=($($LFS getstripe --mirror-id=$parity_mid $tf |
			      awk '/lcme_id/ {print $2}'))

	(( ${#parity_comps[@]} == 2 )) ||
		error "expected 2 parity comps, got ${#parity_comps[@]}"
	verify_comp_parity $tf ${parity_comps[0]}
	verify_comp_parity $tf ${parity_comps[1]}
	verify_comp_extent $tf ${parity_comps[0]} 0 $end
	verify_comp_extent $tf ${parity_comps[1]} $end EOF
}
run_test 8b "mirror extend --mirror-id parity matches PFL data extents"

test_8c() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Plain mirrored file, no EC.
	$LFS mirror create -N -E -1 -c $EC_DSTRIPE $tf ||
		error "mirror create failed"
	verify_mirror_count $tf 1

	# -N --ec D+P should add one data mirror plus one parity mirror.
	$LFS mirror extend -N -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "mirror extend -N $EC_ARG failed"
	verify_mirror_count $tf 3

	# Exactly one parity mirror should be present (id-wise: the highest).
	local all_mids=($(mirror_ids_of $tf))
	local parity_mid=${all_mids[-1]}
	local parity_comps=($($LFS getstripe --mirror-id=$parity_mid $tf |
			      awk '/lcme_id/ {print $2}'))

	verify_comp_parity $tf ${parity_comps[0]}
	verify_ec_stripe_count $tf ${parity_comps[0]} $EC_DSTRIPE $EC_CSTRIPE

	# The parity mirror protects the mirror added alongside it, not the
	# pre-existing one.
	verify_mirror_link $tf $parity_mid ${all_mids[1]}
	verify_mirror_link $tf ${all_mids[1]} $parity_mid
	verify_mirror_link $tf ${all_mids[0]} 0
}
run_test 8c "mirror extend -N --ec adds data + parity pair"

test_8d() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	(( OSTCOUNT >= 6 )) || skip "need >= 6 OSTs for EC 4+2"
	enable_ec

	local tf=$DIR/$tfile
	local tfec=$DIR/$tfile.ec
	local opt
	local out

	# Registered before the first create: the later files are declared
	# next to the cases that use them, but a failure in any case must
	# still clean up the ones already made.
	stack_trap "rm -f $DIR/$tfile $DIR/$tfile.ec $DIR/$tfile.wide \
		    $DIR/$tfile.sel $DIR/$tfile.dom $DIR/$tfile.victim"

	# FLR file, so the data mirror id is >= 1.
	$LFS mirror create -N -E -1 -c 4 -N -E -1 -c 4 $tf ||
		error "mirror create failed"

	local mid=$($LFS getstripe $tf |
		    awk '/lcme_mirror_id:/ {print $2; exit}')

	# Mirror id 0 is reserved for non-FLR layouts; auto mode covers that
	# case instead.
	$LFS mirror extend --mirror-id 0 --ec 4+2 $tf 2>&1 |
		grep -q "invalid mirror ID" ||
		error "expected '--mirror-id 0' to be rejected"

	$LFS mirror extend --mirror-id 9999 --ec 4+2 $tf 2>&1 |
		grep -q "not found" ||
		error "expected 'mirror id ... not found' rejection"

	# --mirror-id targets one existing mirror, -N adds new ones.
	$LFS mirror extend --mirror-id $mid --ec 4+2 -N $tf 2>&1 |
		grep -q "cannot be combined" ||
		error "expected mutex rejection for --mirror-id then -N"

	$LFS mirror extend -N --mirror-id $mid --ec 4+2 $tf 2>&1 |
		grep -q "cannot be combined" ||
		error "expected mutex rejection for -N then --mirror-id"

	# One D+P specification per extend, and a usage error must be
	# reflected in the exit status, not only printed.
	out=$($LFS mirror extend -N --ec 4+2 --ec 8+2 $tf 2>&1) &&
		error "expected a second --ec to fail"
	echo "$out" | grep -q "single D+P specification" ||
		error "expected 'single D+P specification' rejection, got: $out"

	out=$($LFS mirror extend -N --ec 4+2 --ec 8+2 -N $tf 2>&1) &&
		error "expected a second --ec before -N to fail"
	echo "$out" | grep -q "single D+P specification" ||
		error "expected 'single D+P specification' rejection, got: $out"

	# Layout options would be silently ignored, so they are rejected.
	for opt in "-E -1" "-c 2" "-S 1M" "-p ignored"; do
		$LFS mirror extend --mirror-id $mid --ec 4+2 $opt $tf 2>&1 |
			grep -q "derives the parity layout" ||
			error "expected layout-options rejection for '$opt'"
	done

	# Parity of parity is meaningless.
	$LFS setstripe -E -1 -c 4 --ec 4+2 $tfec || error "setstripe failed"
	identify_ec_mirrors $tfec
	[[ -n $ec_parity_id ]] || error "could not locate parity mirror id"

	$LFS mirror extend --mirror-id $ec_parity_id --ec 4+2 $tfec 2>&1 |
		grep -q "is a parity mirror" ||
		error "expected rejection when target is a parity mirror"

	# A parity mirror that fails after its data mirror was merged, here
	# because EC is off on the client, must not leave that data mirror
	# behind without parity.
	$LCTL set_param llite.*.enable_erasure_coding=0
	$LFS mirror extend -N -E -1 -c 4 --ec 4+2 $tf &&
		error "expected -N --ec to fail with EC disabled"
	$LCTL set_param llite.*.enable_erasure_coding=1
	verify_mirror_count $tf 2

	# An uninstantiated '-c -1' component has no width yet, so the number
	# of raidsets cannot be derived from it.
	local tfwide=$DIR/$tfile.wide

	$LFS setstripe -E 64M -c 4 -E -1 -c -1 $tfwide ||
		error "setstripe failed"
	dd if=/dev/zero of=$tfwide bs=1M count=1 2>/dev/null ||
		error "write failed"
	$LFS mirror extend --ec 4+2 $tfwide 2>&1 |
		grep -q "no fixed stripe count yet" ||
		error "expected unresolved-stripe-count rejection"

	# A self-extending component's extent moves as the file grows, so a
	# parity component could not stay matched to it.
	local tfsel=$DIR/$tfile.sel

	$LFS setstripe -E 1G -c 4 -z 64M -E -1 -c 4 $tfsel ||
		error "setstripe failed"
	dd if=/dev/zero of=$tfsel bs=1M count=1 2>/dev/null ||
		error "write failed"
	out=$($LFS mirror extend --ec 4+2 $tfsel 2>&1) &&
		error "expected a self-extending component to fail"
	echo "$out" | grep -q "self-extending component" ||
		error "expected self-extending rejection, got: $out"

	# A Data-on-MDT component has no OST stripes to spread a raidset over.
	local tfdom=$DIR/$tfile.dom

	$LFS setstripe -E 64K -L mdt -E -1 -c 4 $tfdom ||
		error "setstripe failed"
	dd if=/dev/zero of=$tfdom bs=1M count=1 2>/dev/null ||
		error "write failed"
	out=$($LFS mirror extend --ec 4+2 $tfdom 2>&1) &&
		error "expected a Data-on-MDT component to fail"
	echo "$out" | grep -q "Data-on-MDT component" ||
		error "expected Data-on-MDT rejection, got: $out"

	# -f takes the new mirror's content and layout from the victim file,
	# leaving nothing for --ec to act on.
	local tfvic=$DIR/$tfile.victim

	$LFS setstripe -E -1 -c 4 $tfvic || error "setstripe failed"
	out=$($LFS mirror extend -N --ec 4+2 -f $tfvic $tf 2>&1) &&
		error "expected --ec with -f to fail"
	echo "$out" | grep -q "cannot be combined with -f" ||
		error "expected '-f' rejection, got: $out"

	out=$($LFS mirror extend -N -f $tfvic --ec 4+2 $tf 2>&1) &&
		error "expected -f before --ec to fail"
	echo "$out" | grep -q "cannot be combined with -f" ||
		error "expected '-f' rejection, got: $out"
	# A following -N must not hide an earlier mirror's invalid options.
	out=$($LFS mirror extend -N --ec 4+2 -f $tfvic -N $tf 2>&1) &&
		error "expected --ec with -f before another -N to fail"
	echo "$out" | grep -q "cannot be combined with -f" ||
		error "expected earlier-mirror rejection, got: $out"

	out=$($LFS mirror extend -N -f $tfvic --ec 4+2 -N $tf 2>&1) &&
		error "expected -f with --ec before another -N to fail"
	echo "$out" | grep -q "cannot be combined with -f" ||
		error "expected earlier-mirror rejection, got: $out"

	out=$($LFS mirror extend --mirror-id $mid --ec 4+2 -f $tfvic \
		--no-verify $tf 2>&1) &&
		error "expected --mirror-id with -f to fail"
	echo "$out" | grep -q "cannot be combined with --mirror-id" ||
		error "expected '--mirror-id' rejection, got: $out"
	verify_mirror_count $tf 2
	[[ -e $tfvic ]] || error "rejected extend consumed the victim"

}
run_test 8d "mirror extend --ec rejects invalid option combinations"

test_8e() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Single-mirror data file wide enough to fit the EC layout.
	$LFS mirror create -N -E -1 -c $EC_DSTRIPE $tf ||
		error "mirror create failed"
	verify_mirror_count $tf 1

	dd if=/dev/urandom of=$tf bs=1M count=4 conv=fsync ||
		error "dd write failed"
	local sum_before=$(md5sum $tf | awk '{print $1}')

	# Auto mode: --ec without --mirror-id targets the lone mirror.
	$LFS mirror extend $EC_ARG $tf ||
		error "mirror extend $EC_ARG (auto) failed"

	verify_mirror_count $tf 2

	# Adding a parity mirror must not change what readers see.
	cancel_lru_locks osc
	local sum_after=$(md5sum $tf | awk '{print $1}')

	[[ $sum_before == $sum_after ]] ||
		error "data changed across extend: $sum_before vs $sum_after"

	# The new parity mirror is in sync when extend returns.
	local all_mids=($(mirror_ids_of $tf))
	local parity_mid=${all_mids[-1]}

	$LFS getstripe --mirror-id=$parity_mid $tf | grep -q "stale" &&
		error "parity mirror $parity_mid is stale after extend"

	return 0
}
run_test 8e "mirror extend --ec (auto) preserves data, parity in sync"

test_8f() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local mid

	$LFS mirror create -N -E -1 -c $EC_DSTRIPE $tf ||
		error "mirror create failed"
	verify_mirror_count $tf 1

	dd if=/dev/urandom of=$tf bs=1M count=4 conv=fsync ||
		error "dd write failed"
	local sum_before=$(md5sum $tf | awk '{print $1}')

	$LFS mirror extend -N -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "mirror extend -N $EC_ARG failed"
	verify_mirror_count $tf 3

	cancel_lru_locks osc
	local sum_after=$(md5sum $tf | awk '{print $1}')

	[[ $sum_before == $sum_after ]] ||
		error "data changed across extend: $sum_before vs $sum_after"

	# Both new mirrors are in sync when extend returns.
	local mids=($(mirror_ids_of $tf))
	local original_mid=${mids[0]}

	for mid in "${mids[@]:1}"; do
		$LFS getstripe --mirror-id=$mid $tf | grep -q "stale" &&
			error "newly-added mirror $mid should not be stale"
	done

	# The new data mirror must carry a full copy of the file data.
	local new_data_mid=""

	for mid in "${mids[@]:1}"; do
		$LFS getstripe --mirror-id=$mid $tf |
			grep -q "lcme_flags:.*parity" || new_data_mid=$mid
	done
	[[ -n $new_data_mid ]] || error "no new data mirror found"

	local new_data_sum=$($LFS mirror read -N $new_data_mid $tf |
			     md5sum | awk '{print $1}')

	[[ $new_data_sum == $sum_before ]] ||
		error "new data mirror $new_data_mid content mismatch"
}
run_test 8f "mirror extend -N --ec preserves data, new mirrors in sync"

test_8g() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Plain non-FLR file. Such a layout is not composite, so
	# 'lfs getstripe -N' returns nothing until it is extended.
	$LFS setstripe -c $EC_DSTRIPE $tf || error "setstripe failed"

	# Auto mode resolves the lone data mirror as the target. The kernel
	# promotes the file's mirror id 0 to 1 when it becomes FLR.
	$LFS mirror extend $EC_ARG $tf ||
		error "mirror extend $EC_ARG (auto) failed"
	verify_mirror_count $tf 2

	# Exactly one parity mirror, freshly added and already in sync.
	local all_mids=($(mirror_ids_of $tf))

	(( ${#all_mids[@]} == 2 )) ||
		error "expected 2 mirror ids, got ${#all_mids[@]}"

	local parity_mid=${all_mids[-1]}
	local parity_comps=($($LFS getstripe --mirror-id=$parity_mid $tf |
			      awk '/lcme_id/ {print $2}'))

	(( ${#parity_comps[@]} >= 1 )) ||
		error "expected at least 1 parity comp"
	verify_comp_parity $tf ${parity_comps[0]}
	verify_mirror_link $tf $parity_mid ${all_mids[0]}
	verify_mirror_link $tf ${all_mids[0]} $parity_mid

	$LFS getstripe --mirror-id=$parity_mid $tf | grep -q "stale" &&
		error "parity mirror $parity_mid is stale after extend"

	return 0
}
run_test 8g "mirror extend --ec (auto) targets lone mirror of non-FLR file"

test_8h() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local out

	$LFS mirror create -N -E -1 -c $EC_DSTRIPE \
			   -N -E -1 -c $EC_DSTRIPE $tf ||
		error "mirror create failed"

	local mids=($(mirror_ids_of $tf))

	# A write stales every non-primary mirror. Parity built from a stale
	# mirror would be silently wrong: resyncing the mirror afterwards does
	# not re-stale the parity, so resync can never correct it.
	dd if=/dev/urandom of=$tf bs=1M count=4 conv=notrunc ||
		error "write failed"

	local stale_mid=""
	local mid

	for mid in ${mids[@]}; do
		$LFS getstripe --mirror-id=$mid $tf | grep -q stale || continue
		stale_mid=$mid
		break
	done
	[[ -n $stale_mid ]] || error "write left no stale mirror"

	out=$($LFS mirror extend --mirror-id $stale_mid $EC_ARG $tf 2>&1) &&
		error "extend onto stale mirror $stale_mid should be refused"
	echo "$out" | grep -q "is stale" ||
		error "refusal should name the stale mirror, got: $out"
	verify_mirror_count $tf 2

	# Resyncing clears the way for the same command to succeed.
	$LFS mirror resync $tf || error "mirror resync failed"
	$LFS mirror extend --mirror-id $stale_mid $EC_ARG $tf ||
		error "extend onto resynced mirror $stale_mid failed"
	verify_mirror_count $tf 3
}
run_test 8h "mirror extend --ec refuses a stale data mirror"

test_8i() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf1=$DIR/$tfile.one
	local tf2=$DIR/$tfile.two

	stack_trap "rm -f $tf1 $tf2"
	local out

	$LFS mirror create -N -E -1 -c $EC_DSTRIPE $tf1 ||
		error "mirror create failed"
	$LFS mirror create -N -E -1 -c $EC_DSTRIPE \
			   -N -E -1 -c $EC_DSTRIPE $tf2 ||
		error "mirror create failed"

	# -N=TOTAL that adds nothing must stay the no-op it warns about, not
	# fall through to the auto mode that plain --ec selects.
	out=$($LFS mirror extend -N=1 $EC_ARG $tf1 2>&1) ||
		error "'-N=1 --ec' no-op should succeed, got: $out"
	echo "$out" | grep -q "no new mirrors will be created" ||
		error "expected the 'no new mirrors' warning, got: $out"
	verify_mirror_count $tf1 1

	out=$($LFS mirror extend -N=2 $EC_ARG $tf2 2>&1) ||
		error "'-N=2 --ec' no-op should succeed, got: $out"
	echo "$out" | grep -q "has multiple mirrors" &&
		error "'-N=2' no-op must not ask for -N again, got: $out"
	verify_mirror_count $tf2 2

	# -N=TOTAL that does add a mirror still attaches parity to it.
	$LFS mirror extend -N=2 $EC_ARG $tf1 ||
		error "'-N=2 --ec' on a 1-mirror file failed"
	verify_mirror_count $tf1 3
}
run_test 8i "mirror extend -N=TOTAL no-op does not trigger --ec auto mode"

test_8j() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf=$DIR/$tfile
	local mdts=$(mdts_nodes)
	local saved=$(do_facet mds1 $LCTL get_param -n \
		      lod.*MDT0000*.qos_threshold_rr | sed -e 's/%//')
	local i

	# The round-robin allocator lays a small EC layout down sequentially
	# and clears the data mirror by luck, which hides a parity placed
	# without consulting it.  Force the QoS allocator, which any
	# filesystem with uneven OST usage is already using.
	stack_trap "do_nodes $mdts $LCTL set_param \
		    lod.*.qos_threshold_rr=$saved > /dev/null"
	do_nodes $mdts $LCTL set_param lod.*.qos_threshold_rr=0 > /dev/null

	stack_trap "rm -f $tf"

	for ((i = 0; i < 5; i++)); do
		rm -f $tf

		$LFS setstripe -E -1 -c $EC_DSTRIPE $tf ||
			error "setstripe failed"
		dd if=/dev/urandom of=$tf bs=1M count=2 ||
			error "write failed"

		$LFS mirror extend $EC_ARG $tf ||
			error "mirror extend $EC_ARG failed"

		identify_ec_mirrors $tf
		[[ -n $ec_data_id && -n $ec_parity_id ]] ||
			error "failed to identify data/parity mirrors"

		local data_osts=($(mirror_ost_indices $tf $ec_data_id))
		local parity_osts=($(mirror_ost_indices $tf $ec_parity_id))

		(( ${#parity_osts[@]} > 0 )) ||
			error "parity mirror $ec_parity_id has no objects"

		# A parity object sharing an OST with the data it protects
		# spends one of the failures the layout promises: losing that
		# OST costs a data and a parity stripe of the same raid set.
		local p d
		for p in "${parity_osts[@]}"; do
			for d in "${data_osts[@]}"; do
				(( p != d )) || {
					$LFS getstripe $tf
					error "iteration $i: parity OST $p" \
					      "also holds data of mirror" \
					      "$ec_data_id"
				}
			done
		done
	done
}
run_test 8j "mirror extend --ec keeps parity off its data mirror's OSTs"

test_8k() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf=$DIR/$tfile
	local reference=$TMP/$tfile.reference
	local mirrors data_mid parity_mid tail_id flags sum
	local mids
	# data tail starts on a ${EC_DSTRIPE}M row, below the 100M write
	local tail_mb=$((16 * EC_DSTRIPE))

	stack_trap "rm -f $tf $reference"
	dd if=/dev/urandom of=$reference bs=1M count=1 ||
		error "cannot create reference data"

	for mirrors in 1 2; do
		rm -f $tf
		if (( mirrors == 1 )); then
			$LFS setstripe -E ${tail_mb}M -c $EC_DSTRIPE -E -1 \
				-c $EC_DSTRIPE $tf || error "setstripe failed"
		else
			$LFS mirror create -N -E -1 -c 1 -N -E ${tail_mb}M \
				-c $EC_DSTRIPE -E -1 -c $EC_DSTRIPE $tf ||
				error "mirror create failed"
		fi
		if (( mirrors == 1 )); then
			dd if=$reference of=$tf bs=1M count=1 ||
				error "initial write failed"
			$LFS mirror extend $EC_ARG $tf ||
				error "parity attach failed"
		else
			mids=($(mirror_ids_of $tf))
			$LFS mirror extend --mirror-id ${mids[1]} $EC_ARG \
				$tf || error "parity attach failed"
			# Resync must instantiate the former EC tail; direct
			# writes go to the plain mirror.
			$LFS setstripe --comp-set --mirror-id ${mids[0]} \
				--comp-flags=prefwr $tf ||
				error "cannot prefer the plain data mirror"
			dd if=$reference of=$tf bs=1M count=1 ||
				error "initial write failed"
		fi

		identify_ec_mirrors $tf
		data_mid=$ec_data_id
		parity_mid=$ec_parity_id
		[[ -n $data_mid && -n $parity_mid ]] ||
			error "cannot identify EC mirrors"
		tail_id=$($LFS getstripe --mirror-id=$data_mid $tf |
			  awk '/lcme_id:/ {id=$2} END {print id}')
		flags=$($LFS getstripe -I$tail_id $tf |
			awk '/lcme_flags:/ {print $2}')
		[[ $flags != *init* ]] || error "data tail already instantiated"

		$LFS mirror delete --mirror-id $parity_mid $tf ||
			error "parity delete failed"
		verify_mirror_count $tf $mirrors
		verify_mirror_link $tf $data_mid 0

		dd if=$reference of=$tf bs=1M count=1 seek=100 conv=notrunc ||
			error "write after parity delete failed"
		if (( mirrors == 2 )); then
			flags=$($LFS getstripe -I$tail_id $tf |
				awk '/lcme_flags:/ {print $2}')
			[[ $flags != *init* ]] ||
				error "nonpreferred tail was instantiated"
			$LFS mirror resync --only $data_mid $tf ||
				error "resync after parity delete failed"
		fi
		flags=$($LFS getstripe -I$tail_id $tf |
			awk '/lcme_flags:/ {print $2}')
		[[ $flags == *init* ]] || error "data tail not instantiated"

		sum=$(md5sum $tf | awk '{print $1}')
		[[ $($LFS mirror read -N $data_mid $tf | md5sum |
		     awk '{print $1}') == $sum ]] ||
			error "former EC data mirror content differs"
		dd if=$tf bs=1M skip=100 count=1 | cmp - $reference ||
			error "tail data differs from reference"
		dd if=$tf bs=1M count=1 | cmp - $reference ||
			error "initial data changed after parity delete"
	done
}
run_test 8k "write and resync data tail after parity deletion"

test_8l() {
	(( MDS1_VERSION > $(version_code 2.17.57) )) ||
		skip "need MDS > 2.17.57 to attach EC parity to a data mirror"
	enable_ec

	local tf=$DIR/$tfile
	local victim=$DIR/$tfile.victim
	local order sum mid
	local mids

	stack_trap "rm -f $tf $victim"
	for order in ec_first file_first; do
		rm -f $tf $victim
		$LFS setstripe -E -1 -c $EC_DSTRIPE $tf ||
			error "setstripe failed"
		dd if=/dev/urandom of=$tf bs=1M count=1 ||
			error "write failed"
		sum=$(md5sum $tf | awk '{print $1}')
		$LFS setstripe -E -1 -c 1 $victim ||
			error "victim create failed"
		dd if=$tf of=$victim bs=1M || error "victim copy failed"

		if [[ $order == ec_first ]]; then
			$LFS mirror extend -N -E -1 -c $EC_DSTRIPE $EC_ARG \
				-N -f $victim $tf ||
				error "EC then victim extend failed"
		else
			$LFS mirror extend -N -f $victim \
				-N -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
				error "victim then EC extend failed"
		fi
		verify_mirror_count $tf 4
		[[ ! -e $victim ]] || error "extend did not consume victim"
		identify_ec_mirrors $tf
		[[ -n $ec_data_id && -n $ec_parity_id ]] ||
			error "extended file has no EC pair"
		verify_mirror_link $tf $ec_data_id $ec_parity_id
		verify_mirror_link $tf $ec_parity_id $ec_data_id

		mids=($(mirror_ids_of $tf))
		for mid in "${mids[@]}"; do
			(( mid == ec_parity_id )) && continue
			[[ $($LFS mirror read -N $mid $tf | md5sum |
			     awk '{print $1}') == $sum ]] ||
				error "data mirror $mid content differs"
		done
	done
}
run_test 8l "extend accepts EC and victim on separate mirrors in either order"

test_8m() {
	(( MDS1_VERSION >= $(version_code 2.17.62.1) )) ||
		skip "need MDS >= 2.17.62.1 for EC p > k"
	(( OSTCOUNT >= 5 )) || skip "need >= 5 OSTs for EC 2+3"
	enable_ec

	local tf=$DIR/$tfile
	local mids all_mids parity_mid parity_comps

	stack_trap "rm -f $tf"

	# --mirror-id: hits build_parity_layout_for_mirror(); p > k.
	$LFS mirror create -N -E -1 -c 2 -N -E -1 -c 2 $tf ||
		error "mirror create failed"
	mids=($(mirror_ids_of $tf))
	(( ${#mids[@]} == 2 )) || error "expected 2 mirror ids, got ${#mids[@]}"

	$LFS mirror extend --mirror-id ${mids[0]} --ec 2+3 $tf ||
		error "mirror extend --mirror-id ${mids[0]} --ec 2+3 failed"
	verify_mirror_count $tf 3

	all_mids=($(mirror_ids_of $tf))
	parity_mid=${all_mids[-1]}
	parity_comps=($($LFS getstripe --mirror-id=$parity_mid $tf |
			awk '/lcme_id/ {print $2}'))
	(( ${#parity_comps[@]} == 1 )) ||
		error "expected 1 parity component, got ${#parity_comps[@]}"
	verify_comp_parity $tf ${parity_comps[0]}
	verify_ec_stripe_count $tf ${parity_comps[0]} 2 3
	verify_mirror_link $tf $parity_mid ${mids[0]}
	verify_mirror_link $tf ${mids[0]} $parity_mid

	dd if=/dev/urandom of=$tf bs=1M count=2 conv=fsync ||
		error "write 2M failed"
	$LFS mirror resync $tf || error "resync failed"
	$LFS mirror verify $tf || error "verify failed"

	# -N: hits mirror_extend_check_ec(), the other call site.
	rm -f $tf
	$LFS setstripe -E -1 -c 2 $tf || error "setstripe failed"
	$LFS mirror extend -N -E -1 -c 2 --ec 2+3 $tf ||
		error "mirror extend -N --ec 2+3 failed"
	verify_mirror_count $tf 3
	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id ]] ||
		error "no EC pair after -N --ec 2+3"
	parity_comps=($($LFS getstripe --mirror-id=$ec_parity_id $tf |
			awk '/lcme_id/ {print $2}'))
	verify_ec_stripe_count $tf ${parity_comps[0]} 2 3
}
run_test 8m "mirror extend --ec 2+3 on a two-stripe target (p > k)"

test_8n() {
	(( MDS1_VERSION >= $(version_code 2.17.62.1) )) ||
		skip "need MDS >= 2.17.62.1 to skip parity over uninit data"
	enable_ec

	local tf=$DIR/$tfile
	local data_ids parity_ids gen

	stack_trap "rm -f $tf"

	# Only the first PFL extent is written; the RESYNC lease must not
	# instantiate the second-extent parity while its data is still uninit.
	$LFS setstripe -E 128M --ec 2+1 -E -1 -c 2 --ec 2+1 $tf ||
		error "setstripe PFL EC failed"
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=fsync ||
		error "write 1M failed"
	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id ]] ||
		error "missing data/parity mirror"
	data_ids=($($LFS getstripe --mirror-id=$ec_data_id $tf |
		    awk '/lcme_id:/ {print $2}'))
	parity_ids=($($LFS getstripe --mirror-id=$ec_parity_id $tf |
		      awk '/lcme_id:/ {print $2}'))
	(( ${#data_ids[@]} == 2 && ${#parity_ids[@]} == 2 )) ||
		error "expected 2 data and 2 parity components"
	# first-extent comps are already INIT at create (size 0 covers e_start)
	$LFS getstripe -I${parity_ids[0]} $tf | grep -q "lcme_flags:.*init" ||
		error "first-extent parity should be init after create"

	gen=$($LFS getstripe $tf | awk '/lcm_layout_gen/{print $2}')
	# copy I/O is not EC-aware; only the RESYNC lease matters here
	$LFS mirror copy -i $ec_data_id -o $ec_parity_id $tf || true
	(( $($LFS getstripe $tf | awk '/lcm_layout_gen/{print $2}') > gen )) ||
		error "RESYNC lease was not granted"
	$LFS getstripe -I${data_ids[1]} $tf | grep -q "lcme_flags:.*init" &&
		error "second data component should still be uninit"
	$LFS getstripe -I${parity_ids[1]} $tf | grep -q "lcme_flags:.*init" &&
		error "parity of uninit data should not be instantiated"
	# skipped orphan parity must leave the file destroyable
	rm -f $tf || error "unlink after mirror copy failed"
}
run_test 8n "mirror copy lease skips parity over uninit PFL data"

test_8o() {
	(( MDS1_VERSION >= $(version_code 2.17.62.1) )) ||
		skip "need MDS >= 2.17.62.1 for EC p > k"
	(( OSTCOUNT >= 5 )) || skip_env "needs >= 5 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	local ids

	# Finite PFL extent used to reject 2+3 (parity would not fit).
	$LFS setstripe -E 2M -c 2 -S 1M --ec 2+3 -E -1 $tf ||
		error "PFL --ec 2+3 -E 2M create failed"

	$LFS getstripe $tf | awk '/lmm_pattern/ { print $2 }' |
		grep -qx parity ||
		error "parity component should use LOV_PATTERN_PARITY"

	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	verify_comp_extent $tf ${ids[0]} 0 2097152
	verify_comp_parity $tf ${ids[2]}
	verify_ec_stripe_count $tf ${ids[2]} 2 3
	verify_comp_extent $tf ${ids[2]} 0 2097152

	dd if=/dev/urandom of=$tf bs=1M count=3 conv=fsync ||
		error "write 3M failed"

	$LFS mirror resync $tf || error "PFL 2+3 resync failed"
	$LFS mirror verify $tf || error "PFL 2+3 verify failed"
}
run_test 8o "PFL 2+3 create/resync/verify with finite first extent"

test_8p() {
	(( MDS1_VERSION >= $(version_code 2.17.62.1) )) ||
		skip "need MDS >= 2.17.62.1 for EC p > k"
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local ids
	local pcount

	stack_trap "rm -f $tf"

	# 5 data, k=2: raidsets 3+2 (p=3 on each), as a raid set never has a
	# single data stripe. Not 2+3 -E 2M (1 set).
	$LFS setstripe -E -1 -S 1M -c 5 --ec 2+3 $tf ||
		error "setstripe -c 5 --ec 2+3 failed"

	dd if=/dev/urandom of=$tf bs=1M count=15 conv=fsync ||
		error "write 15M failed"

	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	verify_comp_parity $tf ${ids[1]}
	verify_ec_stripe_count $tf ${ids[1]} 2 3
	pcount=$($LFS getstripe -I${ids[1]} $tf |
		awk '/l_ost_idx:/ { n++ } END { print n+0 }')
	(( pcount == 6 )) ||
		error "parity objects $pcount != 6 (2 raidsets * p)"

	$LFS mirror resync $tf || error "resync failed"
	$LFS mirror verify $tf || error "verify failed"
}
run_test 8p "p>k multi-raidset -c 5 --ec 2+3 create/resync/verify"

test_8r() {
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 for parity on other raid sets' data"
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local pool=$TESTNAME
	local mids sib_osts o

	stack_trap "rm -f $tf"
	create_pool $FSNAME.$pool || error "create pool $pool failed"
	pool_add_targets $pool 0 6 || error "add OST0-6 to pool failed"

	# -c 4 --ec 2+3 in a 7-OST pool, with OSTs outside it so that mirror
	# avoidance is not exhausted: the sibling mirror uses 2 OSTs and leaves
	# 1 free, so each raid set needs the data OSTs of the other one and the
	# free OST for its parity, and none on the sibling mirror
	$LFS mirror create -N -E -1 -c 4 -p $pool -N -E -1 -c 2 -p $pool $tf ||
		error "mirror create failed"
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=fsync ||
		error "write $tf failed"
	mids=($(mirror_ids_of $tf))
	sib_osts=" $(mirror_ost_indices $tf ${mids[1]} | xargs) "

	$LFS mirror extend --mirror-id ${mids[0]} --ec 2+3 $tf ||
		error "mirror extend --ec 2+3 failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	$LFS mirror verify $tf || error "verify $tf failed"

	mids=($(mirror_ids_of $tf))
	for o in $(mirror_ost_indices $tf ${mids[-1]}); do
		[[ $sib_osts != *" $o "* ]] || {
			$LFS getstripe $tf
			error "parity OST $o used by mirror ${mids[1]}"
		}
	done
}
run_test 8r "EC parity uses other raid sets' data before other mirrors"

test_10() {
	local tf=${DIR}/${tdir}/$tfile

	(( OSTCOUNT >= 5 )) || skip_env "needs >= 5 OSTs"
	enable_ec

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $tf"

	$LFS setstripe -E -1 -S 1M -c 2 --ec 2+3 $tf ||
		error "setstripe --ec 2+3 failed"

	$LFS getstripe $tf | awk '/lmm_pattern/ { print $2 }' |
		grep -qx parity ||
		error "parity component should use LOV_PATTERN_PARITY"

	dd if=/dev/urandom of=$tf bs=1M count=2 conv=fsync ||
		error "write 2M failed"

	$LFS mirror resync $tf || error "mirror resync failed"
	$LFS mirror verify $tf || error "mirror verify failed"
}
run_test 10 "create and resync 2+3 EC (p > k)"

test_12a() {
	local tf=${DIR}/${tdir}/$tfile
	local tf_data=${DIR}/${tdir}/${tfile}.data
	local tf_ec=${DIR}/${tdir}/${tfile}.ec

	# test resyncing a stale ec mirror
	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs"
	enable_ec

	test_mkdir $DIR/$tdir

	$LFS setstripe -E -1 -S 4M -c 4 --ec 2+2 $tf ||
	    error "setstripe --ec 2+2 failed"

	# Write the first 3 stripes with \001, \002 and \003
	tr "\000" "\001" < /dev/zero | dd bs=64k count=64          \
		iflag=fullblock of=$tf 2>/dev/null
	tr "\000" "\002" < /dev/zero | dd bs=64k count=64 seek=64  \
		iflag=fullblock of=$tf 2>/dev/null
	tr "\000" "\003" < /dev/zero | dd bs=64k count=64 seek=128 \
		iflag=fullblock of=$tf 2>/dev/null

	# Expected file content:
	#  od -t x1 -A x $tf
	#  000000 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01
	#  *
	#  400000 02 02 02 02 02 02 02 02 02 02 02 02 02 02 02 02
	#  *
	#  800000 03 03 03 03 03 03 03 03 03 03 03 03 03 03 03 03
	#  *
	#  c00000

	echo "fa9fe1782aee74e978e806fb6a0e7a4a1c83610f $tf" \
	    | sha1sum -c - || error "wrong content in $tf after write"

	# resync the ec mirror:
	$LFS mirror resync $tf || error "failed to resync ec mirror"

	# Verify the mirror is no longer stale
	$LFS getstripe $tf | grep lcme_flags | grep stale &&
	    error "after resyncing $tf, it still contains stale component"

	# verify the file content did not change after updating ec mirror
	echo "fa9fe1782aee74e978e806fb6a0e7a4a1c83610f $tf" |
		sha1sum -c - || error "wrong content in $tf after resync"

	# Verify the data mirror is still correct
	rm -f $tf_data
	$LFS mirror read --mirror-id 1 -o $tf_data $tf
	echo "fa9fe1782aee74e978e806fb6a0e7a4a1c83610f $tf_data" |
		sha1sum -c - || error "wrong content in data mirror"

	# Expected content of the ec mirror.
	# With --ec 2+2 on a 4-stripe file, ec_split_stripes creates
	# 2 raid sets of 2 data stripes each, with 2 parity stripes per set
	# (4 parity stripes total, 16 MiB parity mirror).
	#
	# Raid set 0: data stripes 0 (0x01) and 1 (0x02) -> parity stripes 0, 1
	# Raid set 1: data stripes 2 (0x03) and 3 (0x00) -> parity stripes 2, 3
	#
	#  000000 7b 7b 7b ...  (parity stripe 0)
	#  400000 f5 f5 f5 ...  (parity stripe 1)
	#  800000 8f 8f 8f ...  (parity stripe 2)
	#  c00000 01 01 01 ...  (parity stripe 3)

	# Verify we have expected content in the ec mirror
	rm -f $tf_ec
	$LFS mirror read --mirror-id 2 -o $tf_ec $tf
	echo "f1a95d68d4c98de8833bb4ce63756a338df99795 $tf_ec" |
	    sha1sum -c - || error "wrong content in ec mirror"
}
run_test 12a "resync stale parities"

test_12b() {
	# ZFS lseek does not reliably report holes for dirty data
	# (dmu_offset_next() returns EBUSY and the txg_wait_synced() retry in
	# osd_lseek() is not enough), so the resync computes and writes ec
	# parities across the whole sparse region instead of skipping the holes,
	# eventually exhausting OST space and failing with ENOSPC.
	#
	# This seems to be related to LU-14217 where the fix was not enough. It
	# needs to be investigated separately.
	[[ "$ost1_FSTYPE" != "zfs" ]] ||
		skip "LU-14217: lseek holes unreliable on ZFS"

	# test resyncing a stale ec mirror with huge sparse file
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	enable_ec

	test_mkdir $DIR/$tdir

	$LFS setstripe -E -1 -S 4M -c 3 --ec 2+1 $DIR/$tdir/$tfile ||
		error "setstripe --ec 2+1 failed"

	# gauge I/O performance so resync can be bounded relative to it later
	local start=$SECONDS
	# Sparse file: one stripe at the head and one near 4 TiB, gap in between.
	tr "\000" "\001" < /dev/zero | dd bs=64k count=64          \
		iflag=fullblock of=$DIR/$tdir/$tfile 2>/dev/null
	tr "\000" "\002" < /dev/zero | dd bs=64k count=64          \
		seek=64000000  \
		iflag=fullblock of=$DIR/$tdir/$tfile 2>/dev/null
	local elapsed=$((SECONDS - start))
	# SECONDS has 1s resolution; treat sub-second writes as 1s.
	(( elapsed >= 1 )) || elapsed=1

	# Truncate to 10 TiB to have a hole at the end
	$TRUNCATE $DIR/$tdir/$tfile 10995116277760 ||
		error "failed to truncate file to 10 TiB"

	# Resync the EC mirror. Holes in the sparse file cause stale parity
	# regions to be punched on resync. When the OST backend lacks fallocate
	# hole-punch (e.g. osd-zfs), resync falls back to writing zeros; with
	# holes this large that fallback is rejected as unsupported and resync
	# fails with EOPNOTSUPP. Keep this test disabled on ZFS until osd-zfs
	# hole-punch is implemented (LU-20435).
	#
	# When holes are skipped correctly, resync should only touch the two
	# data regions above and finish within 10x of the initial write time.
	# A regression would hit the timeout instead of running for hours.
	local timeout=$((elapsed * 10))
	echo "mirror resync timeout set to $timeout"
	timeout -k 10 $timeout $LFS mirror resync $DIR/$tdir/$tfile ||
		error "failed to resync ec mirror"

	# Verify the mirror is no longer stale
	$LFS getstripe $DIR/$tdir/$tfile | grep lcme_flags | grep stale &&
		error "$DIR/$tdir/$tfile still stale after resync" || true
}
run_test 12b "resync huge sparse file (10 TiB)"

test_12c() {
	# Sparse file like 12b: stripe sets 0 and 3 written, 1 and 2 are holes.
	# Resync must skip holed stripe sets and punch the matching parity
	# regions instead of rewriting them.
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=${DIR}/${tdir}/$tfile
	local stripe_size=$((4 * 1024 * 1024))
	local stripe_set_size=$((4 * stripe_size))
	# EC with one raidset (--ec 4+2): one stripe set is one stripe_size
	local ec_set_size=$stripe_size

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $tf"

	$LFS setstripe -E -1 -S 4M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	tr "\000" "\001" < /dev/zero | dd bs=$stripe_set_size count=1 \
		iflag=fullblock of=$tf 2>/dev/null ||
		error "failed to write stripe set 0"
	tr "\000" "\001" < /dev/zero | dd bs=$stripe_set_size count=1 seek=3 \
		iflag=fullblock of=$tf 2>/dev/null ||
		error "failed to write stripe set 3"

	(( $($LUSTRE/tests/lseek_test -l 0 $tf) == $stripe_set_size )) ||
		error "expected hole at $stripe_set_size"
	(( $($LUSTRE/tests/lseek_test -d $stripe_set_size $tf) ==
		$((3 * stripe_set_size)) )) ||
		error "expected next data at $((3 * stripe_set_size))"

	$LFS mirror resync $tf || error "failed to resync ec mirror"
	$LFS getstripe $tf | grep lcme_flags | grep stale &&
		error "stale component after resync"

	#  lcme_id:             131074
	#  lcme_mirror_id:      2
	#  lcme_flags:          init,parity
	local parity_mirror_id=$($LFS getstripe $tf |
		grep -B1 "lcme_flags.*parity" |
		grep "lcme_mirror_id" | awk '{print $2}')
	# Parity: [0, ec_set_size) and [3*ec_set_size, ...) have data;
	# [ec_set_size, 3*ec_set_size) is holed for stripe sets 1 and 2.
	check_mirror_lseek -d $tf $parity_mirror_id 0 0
	check_mirror_lseek -l $tf $parity_mirror_id 0 $ec_set_size
	check_mirror_lseek -d $tf $parity_mirror_id $ec_set_size \
		$((3 * ec_set_size))

	$LFS mirror verify $tf || error "mirror verify failed after resync"
}
run_test 12c "resync skips holed stripe sets"

test_12d() {
	# Sparse file at raidset granularity: with 3+2 and -c 6 each stripe
	# set holds two raidsets (k=3). Raidsets 0 and 2 written; raidset
	# 1 is a hole. Resync must skip the holed raidset and punch parity.
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=${DIR}/${tdir}/$tfile
	local stripe_size=$((1024 * 1024))
	local raidset_size=$((3 * stripe_size))
	# RAID10-like: p parities share one offset, so one raidset is ss
	local ec_raidset_size=$stripe_size

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $tf"

	$LFS setstripe -E -1 -S 1M -c 6 --ec 3+2 $tf ||
		error "setstripe --ec 3+2 failed"

	tr "\000" "\001" < /dev/zero | dd bs=$raidset_size count=1 \
		iflag=fullblock of=$tf 2>/dev/null ||
		error "failed to write raidset 0"
	tr "\000" "\001" < /dev/zero | dd bs=$raidset_size count=1 seek=2 \
		iflag=fullblock of=$tf 2>/dev/null ||
		error "failed to write raidset 2"

	(( $($LUSTRE/tests/lseek_test -l 0 $tf) == $raidset_size )) ||
		error "expected hole at $raidset_size"
	(( $($LUSTRE/tests/lseek_test -d $raidset_size $tf) ==
		$((2 * raidset_size)) )) ||
		error "expected next data at $((2 * raidset_size))"

	$LFS mirror resync $tf || error "failed to resync ec mirror"
	$LFS getstripe $tf | grep lcme_flags | grep stale &&
		error "stale component after resync"

	#  lcme_id:             131074
	#  lcme_mirror_id:      2
	#  lcme_flags:          init,parity
	local parity_mirror_id=$($LFS getstripe $tf |
		grep -B1 "lcme_flags.*parity" |
		grep "lcme_mirror_id" | awk '{print $2}')
	# Parity: [0, ec_raidset_size) and [2*ec_raidset_size, ...) have data;
	# [ec_raidset_size, 2*ec_raidset_size) is holed for raidset 1.
	# osd-zfs has no hole-punch, so resync zero-fills that range and
	# SEEK_HOLE/DATA no longer match true sparseness; mirror verify
	# already accepts hole-or-zero content (LU-20435). Drop the zfs
	# guard once osd-zfs hole-punch is implemented.
	if [[ "$ost1_FSTYPE" != "zfs" ]]; then
		check_mirror_lseek -d $tf $parity_mirror_id 0 0
		check_mirror_lseek -l $tf $parity_mirror_id 0 $ec_raidset_size
		check_mirror_lseek -d $tf $parity_mirror_id $ec_raidset_size \
			$((2 * ec_raidset_size))
	fi

	$LFS mirror verify $tf || error "mirror verify failed after resync"
}
run_test 12d "resync skips holed raidsets"

test_12e() {
	# Punch overlapping holes on both data stripes; the overlap leaves a
	# matching hole in the parity stripe after resync.  Resync aligns parity
	# coverage to the client PAGE_SIZE, so size everything in pages.
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	enable_ec

	local tf=${DIR}/${tdir}/$tfile
	local stripe_size=$((1024 * 1024))
	local stripe_set_size=$((2 * stripe_size))
	local punch_len=$((3 * PAGE_SIZE))

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $tf"

	$LFS setstripe -E -1 -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"

	tr "\000" "\001" < /dev/zero | dd bs=$stripe_set_size count=1 \
		iflag=fullblock of=$tf 2>/dev/null ||
		error "failed to write one raidset"

	$LFS mirror resync $tf || error "failed to resync ec mirror"
	$LFS getstripe $tf | grep lcme_flags | grep stale &&
		error "stale component after initial resync"

	local parity_mirror_id=$($LFS getstripe $tf |
		grep -B1 "lcme_flags.*parity" |
		grep "lcme_mirror_id" | awk '{print $2}')

	check_mirror_lseek -d $tf $parity_mirror_id 0 0
	check_mirror_lseek -l $tf $parity_mirror_id 0 $stripe_size

	# Punch data0 pages [1, 4) and data1 pages [2, 5); overlap is [2, 4).
	local fallocate_out
	fallocate_out=$(fallocate -p --offset $PAGE_SIZE -l $punch_len \
		$tf 2>&1) ||
		skip_eopnotsupp "$fallocate_out|fallocate punch data0 failed"
	fallocate_out=$(fallocate -p --offset $((stripe_size + 2 * PAGE_SIZE)) \
		-l $punch_len $tf 2>&1) ||
		skip_eopnotsupp "$fallocate_out|fallocate punch data1 failed"

	$LFS getstripe $tf | grep lcme_flags | grep stale ||
		error "parity should be stale after punching data stripes"

	$LFS mirror resync $tf || error "failed to resync after punch"
	$LFS getstripe $tf | grep lcme_flags | grep stale &&
		error "stale component after resync following punch"

	# Parity: pages [0, 2) and [4, ...) have data; [2, 4) is a hole.
	check_mirror_lseek -d $tf $parity_mirror_id 0 0
	check_mirror_lseek -l $tf $parity_mirror_id 0 $((2 * PAGE_SIZE))
	check_mirror_lseek -d $tf $parity_mirror_id $((2 * PAGE_SIZE)) \
		$((4 * PAGE_SIZE))

	$LFS mirror verify $tf || error "mirror verify failed after punch resync"
}
run_test 12e "overlapping data holes punch parity gap verify"

test_12f() {
	# Write 2k (EOF not page-aligned), resync, and verify parity is written
	# through the enclosing client page: data at [0, PAGE_SIZE), hole after.
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	enable_ec

	local tf=${DIR}/${tdir}/$tfile
	local write_len=$((2 * 1024))
	local parity_len=$PAGE_SIZE

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $tf"

	$LFS setstripe -E -1 -S 1M -c 2 --ec 2+1 $tf || error "setstripe failed"

	tr "\000" "\001" < /dev/zero | dd bs=$write_len count=1 \
		iflag=fullblock of=$tf 2>/dev/null ||
		error "failed to write $write_len bytes"

	$LFS mirror resync $tf || error "failed to resync ec mirror"
	$LFS getstripe $tf | grep lcme_flags | grep stale &&
		error "stale component after resync"

	local parity_mirror_id=$($LFS getstripe $tf |
		grep -B1 "lcme_flags.*parity" |
		grep "lcme_mirror_id" | awk '{print $2}')

	# osd-zfs has no hole-punch, so resync zero-fills the whole parity
	# stripe [0, stripe_size) before writing [0, PAGE_SIZE); SEEK_HOLE then
	# reports stripe_size instead of PAGE_SIZE. Keep SEEK_DATA checks (incl.
	# past i_size) and rely on mirror verify for hole-or-zero (LU-20435).
	# Drop the zfs guard once osd-zfs hole-punch is implemented.
	check_mirror_lseek -d $tf $parity_mirror_id 0 0
	if [[ "$ost1_FSTYPE" != "zfs" ]]; then
		check_mirror_lseek -l $tf $parity_mirror_id 0 $parity_len
	fi
	# SEEK_DATA from i_size: exercises skipping the i_size fast-fail
	check_mirror_lseek -d $tf $parity_mirror_id $write_len $write_len

	$LFS mirror verify $tf || error "mirror verify failed after resync"
}
run_test 12f "short write resync parity spans [0, PAGE_SIZE) verify"

test_12g() {
	# EC-only stale resync must emit --stats YAML (lamigo liveness).
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	enable_ec

	local tf=${DIR}/${tdir}/$tfile
	local output_file=${DIR}/${tdir}/${tfile}.stats

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $tf $output_file"

	$LFS setstripe -E -1 -S 4M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"

	tr "\000" "\001" < /dev/zero | dd bs=1M count=8 \
		iflag=fullblock of=$tf 2>/dev/null ||
		error "failed to write $tf"
	[[ "$($LFS getstripe $tf)" =~ lcme_flags:.*stale ]] ||
		error "expected stale parity after write"

	$LFS mirror resync --stats --stats-interval=1 $tf | tee $output_file
	rc=${PIPESTATUS[0]}
	(( rc == 0 )) || error "resync failed rc = $rc"
	[[ ! "$($LFS getstripe $tf)" =~ lcme_flags:.*stale ]] ||
		error "stale component after resync"

	grep -q "copied:" $output_file ||
		error "no stats output from EC resync"
	verify_yaml_available || skip_env "YAML verification not installed"
	verify_yaml < $output_file || error "stats is not valid YAML"
}
run_test 12g "lfs mirror resync --stats for EC parity"

test_12h() {
	# -W must throttle EC parity writes, not only FLR data copies.
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	enable_ec

	local tf=${DIR}/${tdir}/$tfile
	local output_file=${DIR}/${tdir}/${tfile}.stats
	# 16 MiB data, 2+1: two raidsets write ~8 MiB of parity.
	local data_mb=16
	local parity_mb=8

	test_mkdir $DIR/$tdir
	stack_trap "rm -f $tf $output_file"

	$LFS setstripe -E -1 -S 4M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"

	tr "\000" "\001" < /dev/zero | dd bs=1M count=$data_mb \
		iflag=fullblock of=$tf 2>/dev/null ||
		error "failed to write $tf"
	[[ "$($LFS getstripe $tf)" =~ lcme_flags:.*stale ]] ||
		error "expected stale parity after write"

	local start=$SECONDS
	$LFS mirror resync --stats --stats-interval=1 -W 1M $tf |
		tee $output_file
	rc=${PIPESTATUS[0]}
	(( rc == 0 )) || error "resync failed rc = $rc"
	local elapsed=$((SECONDS - start))
	[[ ! "$($LFS getstripe $tf)" =~ lcme_flags:.*stale ]] ||
		error "stale component after resync"

	(( elapsed >= parity_mb * 95 / 100 )) ||
		error "'lfs mirror resync -W' too fast ($elapsed < 0.95 * $parity_mb)?"

	(( elapsed <= parity_mb * 120 / 100 )) ||
		error_not_in_vm "'lfs mirror resync -W' slow ($elapsed > 1.2 * $parity_mb)"

	(( elapsed <= parity_mb * 350 / 100 )) ||
		error "'lfs mirror resync -W' too slow in VM ($elapsed > 3.5 * $parity_mb)"
}
run_test 12h "lfs mirror resync -W for EC parity"

test_12i() {
	local tf=$DIR/$tfile
	local data_id
	local stats

	enable_ec

	stack_trap "rm -f $tf"
	$LFS setstripe -E -1 -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=$((EC_DSTRIPE * 2)) ||
		error "write $tf failed"
	$LFS getstripe $tf | grep -q "stale.*parity\|parity.*stale" ||
		error "parity of $tf is not stale after write"

	# with one data mirror, a write leaves only the parity stale, and
	# --only the data mirror resyncs the parity protecting it
	data_id=$($LFS getstripe $tf |
		awk '/lcme_mirror_id:/ { id = $2 }
		     /lcme_flags:/ && $2 !~ /parity/ { print id; exit }')
	[[ -n "$data_id" ]] || error "no data mirror in $tf"
	stats=$($LFS mirror resync --only $data_id \
		--stats-interval=1 $tf) ||
		error "resync --only $data_id $tf failed"
	echo "$stats"
	$LFS getstripe $tf | grep -q "stale" &&
		error "stale components left in $tf"
	verify_flr_state $tf "ro"
	$LFS mirror verify $tf || error "verify $tf failed"
}
run_test 12i "resync --only a data mirror resyncs its parity"

test_12j() {
	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs"

	local tf=$DIR/$tfile

	enable_ec

	stack_trap "rm -f $tf"
	$LFS mirror create -N -E -1 -c 1 -N -E -1 -c 2 --ec 2+1 $tf ||
		error "mirror create $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"

	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id ]] ||
		error "failed to identify data/parity mirrors of $tf"

	# parity computed from a stale data mirror would protect stale data
	$LFS setstripe --comp-set --mirror-id $ec_data_id --comp-flags=stale \
		$tf || error "failed to mark data mirror $ec_data_id stale"
	$LFS setstripe --comp-set --mirror-id $ec_parity_id \
		--comp-flags=stale $tf ||
		error "failed to mark parity mirror $ec_parity_id stale"
	$LFS mirror resync --only $ec_parity_id $tf &&
		error "resync --only $ec_parity_id with stale data succeeded"
	$LFS getstripe --mirror-id=$ec_parity_id $tf | grep -q "stale" ||
		error "parity mirror $ec_parity_id is not stale"

	$LFS mirror resync $tf || error "resync $tf failed"
	$LFS getstripe $tf | grep -q "stale" &&
		error "stale components left in $tf"
	$LFS mirror verify $tf || error "verify $tf failed"
}
run_test 12j "resync --only parity of a stale data mirror fails"

test_12k() {
	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs"

	local tf=$DIR/$tfile

	enable_ec

	stack_trap "rm -f $tf"
	$LFS mirror create -N -E -1 -c 1 -N -E -1 -c 2 --ec 2+1 $tf ||
		error "mirror create $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"

	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id ]] ||
		error "failed to identify data/parity mirrors of $tf"
	$LFS setstripe --comp-set --mirror-id $ec_data_id --comp-flags=nosync \
		$tf || error "failed to mark data mirror $ec_data_id nosync"

	# parity of an in-sync NOSYNC data mirror is resynced
	$LFS setstripe --comp-set --mirror-id $ec_parity_id \
		--comp-flags=stale $tf ||
		error "failed to mark parity mirror $ec_parity_id stale"
	$LFS mirror resync $tf || error "resync $tf with stale parity failed"
	$LFS getstripe $tf | grep -q "stale" &&
		error "stale components left in $tf"

	# parity of a stale NOSYNC data mirror is left stale with it
	$LFS setstripe --comp-set --mirror-id $ec_data_id --comp-flags=stale \
		$tf || error "failed to mark data mirror $ec_data_id stale"
	$LFS setstripe --comp-set --mirror-id $ec_parity_id \
		--comp-flags=stale $tf ||
		error "failed to mark parity mirror $ec_parity_id stale"
	$LFS mirror resync $tf ||
		error "resync $tf with stale nosync mirror $ec_data_id failed"
	$LFS getstripe --mirror-id=$ec_parity_id $tf | grep -q "stale" ||
		error "parity of stale nosync mirror $ec_data_id was resynced"

	# unless the NOSYNC mirror is resynced too
	$LFS mirror resync --only $ec_data_id $tf ||
		error "resync --only $ec_data_id $tf failed"
	$LFS getstripe $tf | grep -q "stale" &&
		error "stale components left in $tf after resync --only"
	$LFS mirror verify $tf || error "verify $tf failed"
}
run_test 12k "resync parity of a NOSYNC data mirror only with its data"

test_12l() {
	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs"

	local tf=$DIR/$tfile

	enable_ec

	stack_trap "rm -f $tf"
	$LFS mirror create -N -E -1 -c 1 -N -E -1 -c 2 --ec 2+1 $tf ||
		error "mirror create $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"

	identify_ec_mirrors $tf
	[[ -n $ec_data_id && -n $ec_parity_id ]] ||
		error "failed to identify data/parity mirrors of $tf"

	# forcing the resync of an in-sync data mirror also recomputes the
	# stale parity protecting it
	$LFS setstripe --comp-set --mirror-id $ec_parity_id \
		--comp-flags=stale $tf ||
		error "failed to mark parity mirror $ec_parity_id stale"
	$LFS mirror resync --only $ec_data_id --force-resync $tf ||
		error "resync --only $ec_data_id --force-resync $tf failed"
	$LFS getstripe $tf | grep -q "stale" &&
		error "stale components left in $tf"
	$LFS mirror verify $tf || error "verify $tf failed"

	# with only one data mirror, it is the source, never the parity
	local tf2=$DIR/$tfile-2
	local data_id

	stack_trap "rm -f $tf2"
	$LFS setstripe -E -1 -c 2 --ec 2+1 $tf2 ||
		error "setstripe --ec 2+1 $tf2 failed"
	dd if=/dev/urandom of=$tf2 bs=1M count=4 || error "write $tf2 failed"
	$LFS mirror resync $tf2 || error "resync $tf2 failed"
	data_id=$($LFS getstripe $tf2 |
		awk '/lcme_mirror_id:/ { id = $2 }
		     /lcme_flags:/ && $2 !~ /parity/ { print id; exit }')
	[[ -n "$data_id" ]] || error "no data mirror in $tf2"
	$LFS mirror resync --only $data_id --force-resync $tf2 ||
		error "resync --only $data_id --force-resync $tf2 failed"
	$LFS getstripe $tf2 | grep -q "stale" &&
		error "stale components left in $tf2"
	$LFS mirror verify $tf2 || error "verify $tf2 failed"

	# a forced data mirror ahead of the source mirror is not its own source
	local tf3=$DIR/$tfile-3
	local tmp=$TMP/$tfile-3

	stack_trap "rm -f $tf3 $tmp $tmp.data $tmp.plain"
	$LFS mirror create -N -E -1 -c 2 --ec 2+1 -N -E -1 -c 1 $tf3 ||
		error "mirror create $tf3 failed"
	dd if=/dev/urandom of=$tf3 bs=1M count=4 || error "write $tf3 failed"
	$LFS mirror resync $tf3 || error "resync $tf3 failed"
	identify_ec_mirrors $tf3
	[[ -n $ec_data_id && -n $ec_plain_id ]] ||
		error "failed to identify data/plain mirrors of $tf3"
	(( ec_data_id < ec_plain_id )) ||
		error "data mirror $ec_data_id not ahead of $ec_plain_id"
	dd if=/dev/urandom of=$tmp bs=1M count=4 || error "write $tmp failed"
	$LFS mirror write -N $ec_data_id -i $tmp $tf3 ||
		error "mirror write $ec_data_id of $tf3 failed"
	$LFS mirror resync --only $ec_data_id --force-resync $tf3 ||
		error "resync --only $ec_data_id --force-resync $tf3 failed"
	$LFS mirror read -N $ec_data_id -o $tmp.data $tf3 ||
		error "mirror read $ec_data_id of $tf3 failed"
	$LFS mirror read -N $ec_plain_id -o $tmp.plain $tf3 ||
		error "mirror read $ec_plain_id of $tf3 failed"
	cmp $tmp.data $tmp.plain ||
		error "data mirror $ec_data_id not resynced from $ec_plain_id"
	$LFS mirror verify $tf3 || error "verify $tf3 failed"
}
run_test 12l "resync --only a data mirror --force-resync resyncs its parity"

test_13() {
	local tf=${DIR}/${tdir}/$tfile
	local tf_data=${DIR}/${tdir}/${tfile}.data
	local tf_ec=${DIR}/${tdir}/${tfile}.ec

	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs"
	enable_ec

	test_mkdir $DIR/$tdir

	$LFS setstripe -E -1 -S 4M -c 1 --ec 3+1 $tf ||
	    error "setstripe -c 1 --ec 3+1 failed"

	# Write the first 3 stripes with \001, \002 and \003
	tr "\000" "\001" < /dev/zero | dd bs=64k iflag=fullblock count=64          \
		of=$tf 2>/dev/null
	tr "\000" "\002" < /dev/zero | dd bs=64k iflag=fullblock count=64 seek=64  \
		of=$tf 2>/dev/null
	tr "\000" "\003" < /dev/zero | dd bs=64k iflag=fullblock count=64 seek=128 \
		of=$tf 2>/dev/null

	# resync the ec mirror:
	$LFS mirror resync $tf || error "failed to resync ec mirror"

	# Expected content of both data and "ec" mirror
	#  od -t x1 -A x $tf
	#  000000 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01
	#  *
	#  400000 02 02 02 02 02 02 02 02 02 02 02 02 02 02 02 02
	#  *
	#  800000 03 03 03 03 03 03 03 03 03 03 03 03 03 03 03 03
	#  *
	#  c00000
	rm -f $tf_data
	stack_trap "rm -f $tf_data"
	$LFS mirror read --mirror-id 1 -o $tf_data $tf
	echo "fa9fe1782aee74e978e806fb6a0e7a4a1c83610f $tf_data" |
	    sha1sum -c - || error "wrong content in data mirror"

	rm -f $tf_ec
	stack_trap "rm -f $tf_ec"
	$LFS mirror read --mirror-id 2 -o $tf_ec $tf
	echo "fa9fe1782aee74e978e806fb6a0e7a4a1c83610f $tf_ec" |
	    sha1sum -c - || error "wrong content in ec mirror"
}
run_test 13 "parity of single stripe data is just a copy"

test_14() {
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 to hide parity from old clients"
	enable_ec

	local tf=$DIR/$tfile
	local mnt=$MOUNT3
	local tf3=$mnt/$tfile
	local sum
	local rc

	# a mount that, like a client before 2.18, does not send the layout
	# patterns it can parse
	! is_mounted $mnt || skip "$mnt is already mounted"
	mkdir -p $mnt
	#define OBD_FAIL_LLITE_NO_FLR_EC	0x140d
	$LCTL set_param fail_loc=0x140d
	mount_client $mnt
	rc=$?
	$LCTL set_param fail_loc=0
	(( rc == 0 )) || error "mount $mnt failed"
	stack_trap "umount_client $mnt"
	$LCTL get_param -n mdc.*-mdc-$($LFS getname -i $mnt).import |
		grep -q flr_ec && error "$mnt negotiated flr_ec"

	stack_trap "rm -f $tf $tf.copy $tf.raw $tf.raw15"
	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	sum=$(md5sum < $tf)

	# no parity, but a stale data-less mirror that keeps the file FLR
	$LFS getstripe -v $tf3
	$LFS getstripe -v $tf3 | grep -q "parity" &&
		error "$tf3 shows parity components"
	verify_mirror_count $tf3 2
	verify_flr_state $tf3 "ro"
	$LFS getstripe -v $tf3 | grep -q "lhm_flags: *som" ||
		error "$tf3 has no SOM mirror"
	getfattr -n lustre.lov $tf3 > /dev/null || error "getfattr $tf3 failed"
	[[ "$(md5sum < $tf3)" == "$sum" ]] || error "$tf3 data differs"

	# a write must stale the parity that the mount cannot see, here
	# leaving a hole, as a resync from that mount would truncate the file
	# at the first hole when "copying" it to the SOM mirror
	dd if=/dev/urandom of=$tf3 bs=1M count=1 seek=6 conv=notrunc ||
		error "dd $tf3 failed"
	sum=$(md5sum < $tf3)
	verify_flr_state $tf "wp"
	local id
	for id in $($LFS getstripe --component-flags=parity -I $tf); do
		$LFS getstripe -I$id $tf | grep -q "lcme_flags:.*stale" ||
			error "parity component $id of $tf not stale"
	done
	# lfs skips the stale SOM mirror, which only a copytool can resync,
	# so a resync from this mount must leave the parity stale
	$LFS mirror resync $tf3 || error "mirror resync $tf3 failed"
	# an older lfs does not skip it, so the MDT must refuse the resync
	local out
	out=$(mirror_io resync $tf3 2>&1) && error "MDT allowed resync of $tf3"
	[[ "$out" =~ "llapi_lease_set resync" ]] ||
		error "resync of $tf3 failed before the MDT check: $out"
	verify_flr_state $tf "wp"
	for id in $($LFS getstripe --component-flags=parity -I $tf); do
		$LFS getstripe -I$id $tf | grep -q "lcme_flags:.*stale" ||
			error "parity $id of $tf in sync after $tf3 resync"
	done
	[[ "$(md5sum < $tf3)" == "$sum" ]] ||
		error "$tf3 data differs after its resync"
	$LFS mirror resync $tf || error "mirror resync $tf after write failed"
	[[ "$(md5sum < $tf)" == "$sum" ]] || error "$tf data differs"

	# a copy of the layout gets neither the parity nor the SOM mirror
	$LFS setstripe --copy=$tf3 $tf3.copy ||
		error "setstripe --copy=$tf3 failed"
	$LFS getstripe -v $tf.copy
	$LFS getstripe -v $tf.copy | grep -q "lhm_flags" &&
		error "$tf.copy has the SOM mirror"
	verify_mirror_count $tf.copy 1

	# nor does a raw copy of lustre.lov to a new file, with any foreign
	# mirror dropped, not only the SOM one
	local lov0=$(getfattr -e hex -n lustre.lov --absolute-names $tf3 |
		     awk -F= '/^lustre.lov=/ { print $2 }')
	local pre=${lov0%%d00bd70b*}
	local lov

	[[ "$pre" != "$lov0" ]] || error "$tf3 lustre.lov has no foreign mirror"
	# lhm_flags is 12 bytes after lhm_magic: HS_SOM to HS_EXISTS
	lov=${lov0:0:${#pre}+24}01000000${lov0:${#pre}+32}
	$MCREATE $tf.raw || error "mcreate $tf.raw failed"
	setfattr -n lustre.lov -v $lov $tf.raw ||
		error "setfattr lustre.lov $tf.raw failed"
	$LFS getstripe -v $tf.raw
	$LFS getstripe -v $tf.raw | grep -q "lhm_flags" &&
		error "$tf.raw has a foreign mirror"
	verify_mirror_count $tf.raw 1

	# a 2.15 client copies the foreign mirror as a lov_mds_md, so it has
	# LOV_PATTERN_FOREIGN as lhm_length, and no lhm_type or lhm_flags
	lov=${lov0:0:${#pre}+8}000400000000000000000000${lov0:${#pre}+32}
	$MCREATE $tf.raw15 || error "mcreate $tf.raw15 failed"
	setfattr -n lustre.lov -v $lov $tf.raw15 ||
		error "setfattr 2.15 lustre.lov $tf.raw15 failed"
	$LFS getstripe -v $tf.raw15 | grep -q "lhm_flags" &&
		error "$tf.raw15 has a foreign mirror"
	verify_mirror_count $tf.raw15 1

	# a directory default layout loses only its parity
	local td=$DIR/$tdir

	test_mkdir $td
	stack_trap "rm -rf $td"
	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $td ||
		error "setstripe --ec 2+1 $td failed"
	$LFS getstripe -d -v $mnt/$tdir
	$LFS getstripe -d -v $mnt/$tdir | grep -Eq "parity|lhm_flags" &&
		error "$mnt/$tdir default layout shows parity or SOM mirror"
	$LFS setstripe --copy=$mnt/$tdir $mnt/$tdir/copy ||
		error "setstripe --copy=$mnt/$tdir failed"
	[[ -n "$($LFS getstripe --component-flags=parity -I $td/copy)" ]] &&
		error "$td/copy has parity"
	touch $mnt/$tdir/new || error "touch $mnt/$tdir/new failed"
	[[ -n "$($LFS getstripe --component-flags=parity -I $td/new)" ]] ||
		error "$td/new created in $mnt/$tdir has no parity"

	# with two data mirrors there is no need for the SOM mirror
	$LFS mirror extend -N -c 1 $tf || error "mirror extend $tf failed"
	$LFS getstripe -v $tf3 | grep -q "lhm_flags" &&
		error "$tf3 with two data mirrors has the SOM mirror"
	verify_mirror_count $tf3 2
	[[ "$(md5sum < $tf3)" == "$sum" ]] || error "$tf3 data differs"
}
run_test 14 "hide EC parity from clients that cannot parse it"

test_15() {
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 to add back the parity to copies"
	enable_ec

	local tf=$DIR/$tfile
	local mnt=$MOUNT3
	local tf3=$mnt/$tfile
	local ids sum lov bad fid id rc

	# a mount that, like a client before 2.18, cannot see the parity
	! is_mounted $mnt || skip "$mnt is already mounted"
	mkdir -p $mnt
	#define OBD_FAIL_LLITE_NO_FLR_EC	0x140d
	$LCTL set_param fail_loc=0x140d
	mount_client $mnt
	rc=$?
	$LCTL set_param fail_loc=0
	(( rc == 0 )) || error "mount $mnt failed"
	stack_trap "umount_client $mnt"

	# the first component has a single stripe, fewer than k
	stack_trap "rm -f $tf $tf.raw $tf.bad $tf.plain $tf.c1"
	$LFS setstripe -E 1M -S 1M -E eof -S 1M --ec 2+1 $tf ||
		error "setstripe --ec 2+1 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	sum=$(md5sum $tf | awk '{ print $1 }')

	# the SOM mirror lists the k+p of each data component
	$LFS getstripe -v $tf3 | grep -q "lhm_archive_uuid:.*ec:2+1,2+1" ||
		error "$tf3 SOM mirror does not list the EC geometry"

	# a raw copy of the layout, as "rsync -X" or "tar --xattrs" make, gets
	# the parity back, which a write from that mount then stales
	lov=$(getfattr -e hex -n lustre.lov --absolute-names $tf3 |
	      awk -F= '/^lustre.lov=/ { print $2 }')
	$MCREATE $tf.raw || error "mcreate $tf.raw failed"
	setfattr -n lustre.lov -v $lov $mnt/$tfile.raw ||
		error "setfattr lustre.lov $tf.raw failed"
	$LFS getstripe -v $tf.raw
	ids=($($LFS getstripe --component-flags=parity -I $tf.raw))
	(( ${#ids[@]} == 2 )) ||
		error "$tf.raw has ${#ids[@]} parity components, not 2"
	for id in ${ids[@]}; do
		verify_ec_stripe_count $tf.raw $id 2 1
	done
	cat $tf > $mnt/$tfile.raw || error "copy to $tf.raw failed"
	for id in ${ids[@]}; do
		$LFS getstripe -I$id $tf.raw | grep -q "lcme_flags:.*stale" ||
			error "parity component $id of $tf.raw is not stale"
	done
	$LFS mirror resync $tf.raw || error "mirror resync $tf.raw failed"
	[[ "$(md5sum $tf.raw | awk '{ print $1 }')" == "$sum" ]] ||
		error "$tf.raw data differs"
	$LFS mirror verify $tf.raw || error "mirror verify $tf.raw failed"

	# a layout swapped in from that mount, as by "lfs migrate", gets the
	# parity of the file back, stale until a resync, with a changelog
	# record for the resync
	$LFS setstripe -E 1M -S 1M -E eof -S 1M -c 2 $mnt/$tfile.plain ||
		error "setstripe $tf.plain failed"
	cat $tf > $mnt/$tfile.plain || error "copy to $tf.plain failed"
	changelog_register || error "changelog_register failed"
	$LFS swap_layouts $tf3 $mnt/$tfile.plain ||
		error "swap_layouts $tf3 $tf.plain failed"
	$LFS getstripe -v $tf
	verify_flr_state $tf "wp"
	ids=($($LFS getstripe --component-flags=parity -I $tf))
	(( ${#ids[@]} == 2 )) ||
		error "$tf has ${#ids[@]} parity components after swap, not 2"
	for id in ${ids[@]}; do
		$LFS getstripe -I$id $tf | grep -q "lcme_flags:.*stale" ||
			error "parity component $id of $tf is not stale"
	done
	fid=$($LFS path2fid $tf)
	changelog_dump | grep FLRW | grep -qF "t=$fid" ||
		error "no FLRW changelog record for $tf $fid"
	$LFS mirror resync $tf || error "mirror resync $tf after swap failed"
	[[ "$(md5sum $tf | awk '{ print $1 }')" == "$sum" ]] ||
		error "$tf data differs after swap"
	$LFS mirror verify $tf || error "mirror verify $tf after swap failed"

	# the same for "lfs migrate", which swaps at close
	$LFS migrate -E 1M -S 1M -E eof -S 1M -c 2 $tf3 ||
		error "migrate $tf3 failed"
	verify_flr_state $tf "wp"
	ids=($($LFS getstripe --component-flags=parity,stale -I $tf))
	(( ${#ids[@]} == 2 )) ||
		error "$tf has ${#ids[@]} stale parity components after migrate"
	$LFS mirror resync $tf || error "mirror resync $tf after migrate failed"
	[[ "$(md5sum $tf | awk '{ print $1 }')" == "$sum" ]] ||
		error "$tf data differs after migrate"
	$LFS mirror verify $tf || error "mirror verify $tf after migrate failed"

	# a layout that no longer matches the parity gets none
	$LFS setstripe -E 1M -S 1M -c 1 -E eof -S 1M -c 1 $mnt/$tfile.c1 ||
		error "setstripe $tf.c1 failed"
	cat $tf > $mnt/$tfile.c1 || error "copy to $tf.c1 failed"
	$LFS swap_layouts $tf3 $mnt/$tfile.c1 ||
		error "swap_layouts $tf3 $tf.c1 failed"
	$LFS getstripe --component-flags=parity -I $tf | grep -q . &&
		error "$tf has parity after swap to other stripe counts"
	[[ "$(md5sum $tf | awk '{ print $1 }')" == "$sum" ]] ||
		error "$tf data differs after swap to other stripe counts"

	# nor does a copy whose geometry is not valid, without an error
	bad=${lov/322b312c322b31/392b302c392b30}
	[[ "$bad" != "$lov" ]] || error "$tf3 lustre.lov lists no geometry"
	$MCREATE $tf.bad || error "mcreate $tf.bad failed"
	setfattr -n lustre.lov -v $bad $mnt/$tfile.bad ||
		error "setfattr lustre.lov $tf.bad failed"
	verify_mirror_count $tf.bad 1
}
run_test 15 "add back the parity to copies made by clients that cannot see it"

test_20() {
	enable_ec

	local tf=$DIR/$tdir/$tfile
	local ssize ids size

	test_mkdir $DIR/$tdir

	# The parity component must get the data component's stripe size
	for ssize in 4194304 1048576 65536; do
		rm -f $tf
		$LFS setstripe -E -1 -S $ssize -c $EC_DSTRIPE $EC_ARG $tf ||
			error "setstripe -S $ssize $EC_ARG failed"

		verify_mirror_count $tf 2
		verify_comp_count $tf 2
		ids=($($LFS getstripe $tf | awk '/lcme_id/ { print $2 }'))
		verify_comp_extent $tf ${ids[0]} 0 EOF
		verify_comp_parity $tf ${ids[1]}
		verify_ec_stripe_count $tf ${ids[1]} $EC_DSTRIPE $EC_CSTRIPE
		verify_comp_extent $tf ${ids[1]} 0 EOF
		verify_ec_stripe_size $tf ${ids[0]} ${ids[1]}

		size=$($LFS getstripe -I${ids[1]} $tf |
			awk '/lmm_stripe_size:/ { print $2 }')
		[[ $size == $ssize ]] || {
			$LFS getstripe -v $tf
			error "parity stripe size $size != $ssize"
		}
	done
}
run_test 20 "parity component gets the stripe size of the data component"

# Test 21: lfs migrate with EC layouts
test_21a() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	enable_ec

	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create a plain (non-EC) file with data
	$LFS setstripe -c 1 $tf || error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=5 ||
		error "write to plain file failed"
	local old_chksum=$(md5sum $tf | awk '{print $1}')

	# Migrate plain file to EC layout
	$LFS migrate -E -1 -c 2 --ec 2+1 $tf ||
		error "migrate (plain -> EC) failed"

	# Verify EC layout after migration
	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	# Get component IDs
	local ids=($($LFS getstripe $tf |
		awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify parity component layout
	verify_comp_parity $tf ${ids[1]}
	verify_ec_stripe_count $tf ${ids[1]} 2 1

	# Verify data integrity
	local new_chksum=$(md5sum $tf | awk '{print $1}')
	[[ "$old_chksum" == "$new_chksum" ]] ||
		error "data changed after migrate: $old_chksum != $new_chksum"

	# For multi-stripe EC (2+1), parity is XOR across stripes, so
	# parity content must differ from the data mirror content.
	local data_sum=$($LFS mirror read -N1 $tf | md5sum)
	local parity_sum=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$data_sum" != "$parity_sum" ]] ||
		error "parity identical to data - migrate didn't compute parity"
}
run_test 21a "migrate plain file to EC layout"

test_21b() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	enable_ec

	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create EC file with data
	$LFS setstripe -E -1 -c 2 --ec 2+1 $tf ||
		error "setstripe EC failed"
	dd if=/dev/urandom of=$tf bs=1M count=5 ||
		error "write to EC file failed"
	$LFS mirror resync $tf || error "resync failed"

	local old_chksum=$(md5sum $tf | awk '{print $1}')

	# Verify EC layout before migration
	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	# Migrate EC file to plain layout
	$LFS migrate -c 2 $tf || error "migrate (EC -> plain) failed"

	# Verify no parity components remain
	$LFS getstripe $tf | grep -q "parity" &&
		error "parity components should not exist after migrate to plain"

	# Verify no composite/FLR layout remains
	$LFS getstripe $tf | grep -q "lcm_mirror_count" &&
		error "should not have mirror layout after migrate to plain"

	# Verify data integrity
	local new_chksum=$(md5sum $tf | awk '{print $1}')
	[[ "$old_chksum" == "$new_chksum" ]] ||
		error "data changed after migrate: $old_chksum != $new_chksum"
}
run_test 21b "migrate EC file to plain layout"

test_21c() {
	# needs >= 4 OSTs so the default EC layout differs from 2+1
	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs"
	enable_ec

	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create EC file with 2+1 and write data
	$LFS setstripe -E -1 -c 2 --ec 2+1 $tf ||
		error "setstripe EC 2+1 failed"
	dd if=/dev/urandom of=$tf bs=1M count=5 ||
		error "write to EC file failed"
	$LFS mirror resync $tf || error "initial resync failed"

	local old_chksum=$(md5sum $tf | awk '{print $1}')

	# Migrate EC 2+1 to the default EC layout
	$LFS migrate -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "migrate (EC 2+1 -> $EC_ARG) failed"

	# Verify new EC layout
	verify_mirror_count $tf 2
	verify_comp_count $tf 2

	local ids=($($LFS getstripe $tf |
		awk '/lcme_id/{print $2}' | tr '\n' ' '))

	verify_comp_parity $tf ${ids[1]}
	verify_ec_stripe_count $tf ${ids[1]} $EC_DSTRIPE $EC_CSTRIPE

	# Verify data integrity
	local new_chksum=$(md5sum $tf | awk '{print $1}')
	[[ "$old_chksum" == "$new_chksum" ]] ||
		error "data changed after migrate: $old_chksum != $new_chksum"

	# For multi-stripe EC, parity is XOR across stripes and must
	# differ from data content.
	local data_sum=$($LFS mirror read -N1 $tf | md5sum)
	local parity_sum=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$data_sum" != "$parity_sum" ]] ||
		error "parity identical to data after EC config change"
}
run_test 21c "migrate between different EC configurations"

test_21d() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	enable_ec

	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create multi-component PFL file with data
	$LFS setstripe -E 1M -c 1 -E -1 -c 2 $tf ||
		error "setstripe PFL failed"
	dd if=/dev/urandom of=$tf bs=1M count=5 ||
		error "write to PFL file failed"

	local old_chksum=$(md5sum $tf | awk '{print $1}')

	# Migrate PFL to EC with multiple components
	$LFS migrate -E 1M -c 2 -E -1 -c 2 --ec 2+1 $tf ||
		error "migrate (PFL -> EC) failed"

	# Verify EC layout
	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	local ids=($($LFS getstripe $tf |
		awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Verify parity components
	verify_comp_parity $tf ${ids[2]}
	verify_comp_parity $tf ${ids[3]}
	verify_ec_stripe_count $tf ${ids[2]} 2 1
	verify_ec_stripe_count $tf ${ids[3]} 2 1

	# Verify data integrity
	local new_chksum=$(md5sum $tf | awk '{print $1}')
	[[ "$old_chksum" == "$new_chksum" ]] ||
		error "data changed after migrate: $old_chksum != $new_chksum"
}
run_test 21d "migrate PFL file to EC layout"

# Test 22: mirror split with EC
test_22a() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create file with plain data mirror + EC data mirror + parity mirror
	$LFS setstripe -N -E -1 -c 2 \
		-N -E -1 -c 2 --ec 2+2 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=3 ||
		error "write failed"
	$LFS mirror resync $tf || error "resync failed"

	local old_chksum=$(md5sum $tf | awk '{print $1}')

	# Should have 3 mirrors: data, data+EC, parity
	verify_mirror_count $tf 3

	# Split off mirror 1 (plain data mirror) - should work fine
	$LFS mirror split --mirror-id 1 -d $tf ||
		error "split plain data mirror failed"

	# Should now have 2 mirrors: data+EC, parity
	verify_mirror_count $tf 2

	# Parity component should still exist
	$LFS getstripe $tf | grep -q "parity" ||
		error "parity component lost after split"

	# Verify data integrity
	local new_chksum=$(md5sum $tf | awk '{print $1}')
	[[ "$old_chksum" == "$new_chksum" ]] ||
		error "data changed after split: $old_chksum != $new_chksum"

	# Verify remaining EC layout is functional: write new data,
	# resync, and confirm parity is recomputed
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=notrunc ||
		error "write after split failed"
	verify_flr_state $tf "wp"
	$LFS mirror resync $tf || error "resync after split+write failed"
	verify_flr_state $tf "ro"

	# For multi-stripe EC (2+2), parity is computed across stripes and
	# must differ from data content, confirming EC is functional.
	local data_sum=$($LFS mirror read -N1 $tf | md5sum)
	local parity_sum=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$data_sum" != "$parity_sum" ]] ||
		error "parity identical to data after split - EC not functional"
}
run_test 22a "mirror split removes plain mirror, keeps EC"

# Test 23: truncate and fallocate with EC
test_23a() {
	enable_ec

	local tf=$DIR/$tdir/$tfile
	local ids

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create EC file and write data
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=5 ||
		error "write failed"
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"

	# Save parity mirror checksum before truncate
	local parity_sum_before=$($LFS mirror read -N2 $tf | md5sum)

	# Truncate to smaller size
	$TRUNCATE $tf 2097152 || error "truncate to 2M failed"

	# After truncate, file should be in write-pending state
	verify_flr_state $tf "wp"

	# Get component IDs
	ids=($($LFS getstripe $tf |
		awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Parity component should be stale after truncate
	verify_comp_stale $tf ${ids[1]}

	# Resync - this should recompute parity for truncated data
	$LFS mirror resync $tf || error "resync after truncate failed"
	verify_flr_state $tf "ro"

	local size=$(stat -c%s $tf)
	(( size == 2097152 )) ||
		error "file size wrong after truncate: $size != 2097152"

	# Verify parity was actually recomputed (checksum should change
	# because parity of 2M of data differs from parity of 5M of data)
	local parity_sum_after=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$parity_sum_before" != "$parity_sum_after" ]] ||
		error "parity mirror unchanged after truncate+resync"

	# Verify data mirror still has correct content
	local data_sum=$($LFS mirror read -N1 $tf | md5sum)
	local file_sum=$(md5sum < $tf)
	[[ "$data_sum" == "$file_sum" ]] ||
		error "data mirror content mismatch after truncate"
}
run_test 23a "truncate EC file to smaller size"

test_23b() {
	enable_ec

	local tf=$DIR/$tdir/$tfile
	local ids

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create EC file and write data
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "write failed"
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"

	# Truncate to larger size (extends with zeros)
	$TRUNCATE $tf 10485760 || error "truncate to 10M failed"

	# After truncate, file should be in write-pending state
	verify_flr_state $tf "wp"

	# Get component IDs
	ids=($($LFS getstripe $tf |
		awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# Parity component should be stale after truncate
	verify_comp_stale $tf ${ids[1]}

	# Resync - parity must be recomputed for the extended data
	$LFS mirror resync $tf || error "resync after truncate failed"
	verify_flr_state $tf "ro"

	local size=$(stat -c%s $tf)
	(( size == 10485760 )) ||
		error "file size wrong after truncate: $size != 10485760"

	# Verify data mirror content matches file read
	local data_sum=$($LFS mirror read -N1 $tf | md5sum)
	local file_sum=$(md5sum < $tf)
	[[ "$data_sum" == "$file_sum" ]] ||
		error "data mirror content mismatch after truncate"

	# Verify parity covers the extended region: write non-zero data
	# into the previously zero-extended area and confirm parity is
	# recomputed (a zero-only extension produces zero parity, which
	# is indistinguishable from unwritten parity storage, so we need
	# real data to meaningfully exercise parity over the new range).
	local parity_sum_before=$($LFS mirror read -N2 $tf | md5sum)
	dd if=/dev/urandom of=$tf bs=1M count=4 seek=4 conv=notrunc ||
		error "write into extended region failed"
	$LFS mirror resync $tf || error "resync after extended write failed"
	verify_flr_state $tf "ro"
	local parity_sum_after=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$parity_sum_before" != "$parity_sum_after" ]] ||
		error "parity mirror unchanged after write into extended region"
}
run_test 23b "truncate EC file to larger size"

test_23c() {
	enable_ec
	check_fallocate_or_skip ost1 alloc # Probe for feature support
	check_set_fallocate_or_skip

	local tf=$DIR/$tdir/$tfile
	local ids

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create EC file
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"

	# fallocate space - preallocate without writing data
	fallocate -l 5M $tf || error "fallocate failed"

	# After fallocate, parity should be stale
	verify_flr_state $tf "wp"
	ids=($($LFS getstripe $tf |
		awk '/lcme_id/{print $2}' | tr '\n' ' '))
	verify_comp_stale $tf ${ids[1]}

	# Resync parity for the preallocated region
	$LFS mirror resync $tf || error "resync after fallocate failed"
	verify_flr_state $tf "ro"

	# Now write actual data into the preallocated region
	dd if=/dev/urandom of=$tf bs=1M count=5 conv=notrunc ||
		error "write to preallocated file failed"

	# Parity must go stale again from the actual write
	verify_flr_state $tf "wp"
	verify_comp_stale $tf ${ids[1]}

	# Resync parity with real data
	$LFS mirror resync $tf || error "resync after write failed"
	verify_flr_state $tf "ro"

	# Verify data mirror matches file content (proving EC resync
	# correctly processed the preallocated+written region)
	local file_sum=$(md5sum < $tf)
	local data_sum=$($LFS mirror read -N1 $tf | md5sum)
	[[ "$file_sum" == "$data_sum" ]] ||
		error "data mirror content mismatch after fallocate+write"

	# For multi-stripe EC (k >= 2), parity is computed across stripes and
	# must differ from data content.
	local parity_sum=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$data_sum" != "$parity_sum" ]] ||
		error "parity mirror identical to data - not real parity"
}
run_test 23c "fallocate on EC file"

# Test 24: comp-add/del with EC
test_24a() {
	enable_ec

	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create EC file
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"

	# Attempting --comp-add with --ec should be rejected
	local output
	output=$($LFS setstripe --comp-add -E -1 $EC_ARG $tf 2>&1) &&
		error "should reject --ec with --comp-add"
	echo "$output" | grep -q "cannot be used with" ||
		error "unexpected error message: $output"

	return 0
}
run_test 24a "reject --ec with --comp-add"

test_24b() {
	enable_ec

	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create EC file with two components per mirror
	# Mirror 1 (data): [0, 1M], [1M, EOF]
	# Mirror 2 (parity): [0, 1M], [1M, EOF]
	$LFS setstripe -E 1M -c 2 -E -1 -c 4 --ec 4+2 $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	local ids=($($LFS getstripe $tf |
		awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# ids[0], ids[1] = data mirror components
	# ids[2], ids[3] = parity mirror components

	# Attempting to delete data component that is protected by
	# parity should fail
	$LFS setstripe --comp-del -I ${ids[1]} $tf 2>&1 &&
		error "should not allow deleting data comp protected by parity"

	# Verify layout unchanged
	verify_comp_count $tf 4

	# Attempting to delete parity component directly should also fail
	$LFS setstripe --comp-del -I ${ids[2]} $tf 2>&1 &&
		error "should not allow deleting parity component directly"

	verify_comp_count $tf 4

	return 0
}
run_test 24b "reject deleting data component protected by parity"

# Test 25: lfs find with EC attributes
test_25a() {
	enable_ec

	local td=$DIR/$tdir

	test_mkdir $td
	stack_trap "rm -rf $td"

	# Create EC file
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $td/ec_file ||
		error "setstripe EC failed"

	# Create plain file
	$LFS setstripe -c 1 $td/plain_file ||
		error "setstripe plain failed"

	# Create mirrored file without EC
	$LFS mirror create -N2 -E -1 -c 2 $td/mirror_file ||
		error "mirror create failed"

	# Find files with parity components
	local found=$($LFS find $td --component-flags parity | wc -l)
	(( found == 1 )) ||
		error "expected 1 file with parity, found $found"

	# The found file should be the EC file
	$LFS find $td --component-flags parity | grep -q "ec_file" ||
		error "find did not return the EC file"

	# Verify that plain and mirror files are not returned
	local parity_files=$($LFS find $td --component-flags parity)
	echo "$parity_files" | grep -q "plain_file" &&
		error "find returned plain_file as having parity"
	echo "$parity_files" | grep -q "mirror_file" &&
		error "find returned mirror_file as having parity"

	return 0
}
run_test 25a "lfs find with --component-flags parity"

# Test 26: larger I/O and multi-stripe EC data integrity
test_26a() {
	enable_ec

	local tf=$DIR/$tdir/$tfile
	local tf_data=$DIR/$tdir/${tfile}.data
	local tf_ec=$DIR/$tdir/${tfile}.ec

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create EC file with EC_DSTRIPE data and EC_CSTRIPE parity stripes
	# Use 1M stripe size so the data spans 5 full stripe rows
	$LFS setstripe -E -1 -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"

	# Write 5 full rows of EC_DSTRIPE x 1M stripes of random data
	dd if=/dev/urandom of=$tf bs=1M count=$((EC_DSTRIPE * 5)) ||
		error "write failed"

	local old_chksum=$(md5sum $tf | awk '{print $1}')

	# Resync EC parity
	$LFS mirror resync $tf || error "resync failed"

	# Verify data unchanged after resync
	local new_chksum=$(md5sum $tf | awk '{print $1}')
	[[ "$old_chksum" == "$new_chksum" ]] ||
		error "data changed after resync: $old_chksum != $new_chksum"

	# Read data mirror and verify
	$LFS mirror read --mirror-id 1 -o $tf_data $tf ||
		error "mirror read data failed"
	echo "$old_chksum  $tf_data" | md5sum -c - ||
		error "data mirror content mismatch"

	# Save parity checksum before overwrite
	local parity_sum_before=$($LFS mirror read -N2 $tf | md5sum)

	# Overwrite 4M in the middle of the file
	dd if=/dev/urandom of=$tf bs=1M count=4 seek=$((EC_DSTRIPE * 2)) \
		conv=notrunc ||
		error "overwrite failed"

	# After overwrite, parity should be stale
	verify_flr_state $tf "wp"

	# Resync after overwrite - parity must be recomputed
	$LFS mirror resync $tf || error "resync after overwrite failed"
	verify_flr_state $tf "ro"

	# Verify parity was recomputed (data changed so parity must differ)
	local parity_sum_after=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$parity_sum_before" != "$parity_sum_after" ]] ||
		error "parity unchanged after data overwrite+resync"

	# Verify data mirror has correct content after overwrite+resync
	local final_chksum=$(md5sum $tf | awk '{print $1}')
	rm -f $tf_data
	$LFS mirror read --mirror-id 1 -o $tf_data $tf ||
		error "mirror read data after overwrite failed"
	echo "$final_chksum  $tf_data" | md5sum -c - ||
		error "data mirror content mismatch after overwrite"
}
run_test 26a "multi-stripe EC data integrity with 5-row file"

test_26b() {
	enable_ec

	local tf=$DIR/$tdir/$tfile
	local tf_data=$DIR/$tdir/${tfile}.data
	local tf_ec=$DIR/$tdir/${tfile}.ec

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create EC file with 2 data stripes and 2 parity stripes
	# Use 4M stripe size for larger stripe coverage
	$LFS setstripe -E -1 -S 4M -c 2 --ec 2+2 $tf ||
		error "setstripe failed"

	# Write a pattern: alternating blocks of \xAA and \x55
	tr "\000" "\252" < /dev/zero | dd of=$tf bs=1M count=8 \
		iflag=fullblock 2>/dev/null
	tr "\000" "\125" < /dev/zero | dd of=$tf bs=1M count=8 seek=8 \
		iflag=fullblock 2>/dev/null

	local old_chksum=$(md5sum $tf | awk '{print $1}')

	# Resync
	$LFS mirror resync $tf || error "resync failed"

	# Verify data
	local new_chksum=$(md5sum $tf | awk '{print $1}')
	[[ "$old_chksum" == "$new_chksum" ]] ||
		error "data changed after resync: $old_chksum != $new_chksum"

	# Read back and verify both mirrors
	$LFS mirror read --mirror-id 1 -o $tf_data $tf ||
		error "mirror read data failed"
	echo "$old_chksum  $tf_data" | md5sum -c - ||
		error "data mirror content mismatch"

	# Read EC parity mirror
	$LFS mirror read --mirror-id 2 -o $tf_ec $tf ||
		error "mirror read ec failed"
	[[ -s $tf_ec ]] || error "EC mirror is empty"

	# For multi-stripe EC (2+2), parity is XOR across data stripes,
	# so parity content must differ from data content.
	local data_sum=$(md5sum < $tf_data)
	local ec_sum=$(md5sum < $tf_ec)
	[[ "$data_sum" != "$ec_sum" ]] ||
		error "parity mirror identical to data mirror - not real parity"

	# Overwrite first half with different pattern, resync,
	# and verify parity changes
	local ec_sum_before=$ec_sum
	tr "\000" "\377" < /dev/zero | dd of=$tf bs=1M count=8 \
		iflag=fullblock conv=notrunc 2>/dev/null
	$LFS mirror resync $tf || error "resync after overwrite failed"
	rm -f $tf_ec
	$LFS mirror read --mirror-id 2 -o $tf_ec $tf ||
		error "mirror read ec after overwrite failed"
	local ec_sum_after=$(md5sum < $tf_ec)
	[[ "$ec_sum_before" != "$ec_sum_after" ]] ||
		error "parity unchanged after data modification"
}
run_test 26b "EC data integrity with patterned data and 4M stripes"

# Test 27: PFL lazy instantiation with EC
test_27a() {
	enable_ec

	local tf=$DIR/$tdir/$tfile
	local ids
	local flags

	test_mkdir $DIR/$tdir

	# Create EC file with PFL: [0, R], [R, 2R], [2R, EOF], where R is the
	# ${EC_DSTRIPE}M row width of 1M stripes, so every EC component
	# starts on a row
	$LFS setstripe -E ${EC_DSTRIPE}M -S 1M -c $EC_DSTRIPE \
		-E $((2 * EC_DSTRIPE))M -S 1M -c $EC_DSTRIPE \
		-E -1 -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 6

	# Component layout:
	# ids[0]: data [0, R]     ids[3]: parity [0, R]
	# ids[1]: data [R, 2R]    ids[4]: parity [R, 2R]
	# ids[2]: data [2R, EOF]  ids[5]: parity [2R, EOF]

	# Write only to the first component (< R)
	dd if=/dev/urandom of=$tf bs=512K count=1 ||
		error "write to first component failed"

	# Get component IDs
	ids=($($LFS getstripe $tf |
		awk '/lcme_id/{print $2}' | tr '\n' ' '))

	# First data component should be init (instantiated by write)
	$LFS getstripe -I${ids[0]} $tf | grep -q "init" ||
		error "first data component should be init"

	# Second and third parity components should NOT be init yet
	# (no data written to those extents, so parity not needed)
	flags=$($LFS getstripe -I${ids[4]} $tf |
		awk '/lcme_flags:/ { print $2 }')
	[[ ! "$flags" =~ "init" ]] ||
		error "second parity component should not be init yet"
	flags=$($LFS getstripe -I${ids[5]} $tf |
		awk '/lcme_flags:/ { print $2 }')
	[[ ! "$flags" =~ "init" ]] ||
		error "third parity component should not be init yet"

	# Resync first component's parity
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"

	# First parity component should now be init after resync
	flags=$($LFS getstripe -I${ids[3]} $tf |
		awk '/lcme_flags:/ { print $2 }')
	[[ "$flags" =~ "init" ]] ||
		error "first parity component should be init after resync"

	# Save parity checksum after first resync
	local parity_sum1=$($LFS mirror read -N2 $tf | md5sum)

	# Now write to the second component extent (at R + 1M)
	dd if=/dev/urandom of=$tf bs=1M count=1 seek=$((EC_DSTRIPE + 1)) \
		conv=notrunc ||
		error "write to second component failed"
	verify_flr_state $tf "wp"

	# Resync
	$LFS mirror resync $tf || error "resync after second write failed"
	verify_flr_state $tf "ro"

	# Parity should have changed (new data in second component)
	local parity_sum2=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$parity_sum1" != "$parity_sum2" ]] ||
		error "parity unchanged after writing to second component"

	# Write to the third component extent (at 2R + 2M)
	dd if=/dev/urandom of=$tf bs=1M count=1 seek=$((2 * EC_DSTRIPE + 2)) \
		conv=notrunc ||
		error "write to third component failed"
	verify_flr_state $tf "wp"

	# Resync everything
	$LFS mirror resync $tf || error "final resync failed"
	verify_flr_state $tf "ro"

	# Parity should have changed again
	local parity_sum3=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$parity_sum2" != "$parity_sum3" ]] ||
		error "parity unchanged after writing to third component"

	# Verify data can be read back correctly
	local file_sum=$(md5sum < $tf)
	local data_sum=$($LFS mirror read -N1 $tf | md5sum)
	[[ "$file_sum" == "$data_sum" ]] ||
		error "data mirror content mismatch"
}
run_test 27a "PFL lazy instantiation with EC across multiple components"

test_27b() {
	(( OSTCOUNT >= 6 )) || skip "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile

	# Create a a stripeset using all available OSTs and
	# multiple raidsets.
	$LFS setstripe -E -1 -S 1M -c ${OSTCOUNT} --ec 4+2 $tf ||
		error "setstripe failed when using ALL OSTs"
}
run_test 27b "test we can create -c n --ec 4+2 with n OSTs"

test_27c() {
	(( OSTCOUNT >= 6 )) || skip "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile
	local aoet=$((OSTCOUNT + 2))
	local sc

	# Without overstriping, -c n+2 is reduced to the available OSTs
	# (75% EC floor / geometry shrink) rather than failing create.
	$LFS setstripe -E -1 -S 1M -c ${aoet} --ec 4+2 $tf ||
		error "setstripe -c ${aoet} --ec 4+2 failed"
	sc=$($LFS getstripe $tf | awk '/lmm_stripe_count:/{print $2; exit}')
	(( sc > 0 && sc <= OSTCOUNT )) ||
		error "expected 0 < stripe count <= $OSTCOUNT, got '$sc'"
	rm -f $tf

	# With overstriping, n+2 stripes are allocated as requested
	$LFS setstripe -E -1 -S 1M -C ${aoet} --ec 4+2 $tf ||
		error "setstripe -C ${aoet} --ec 4+2 failed"
	sc=$($LFS getstripe $tf | awk '/lmm_stripe_count:/{print $2; exit}')
	(( sc == aoet )) ||
		error "expected stripe count $aoet with -C, got '$sc'"
}
run_test 27c "test creating with n+2 OSTs"

#
# Get a range of OSTs from a component.
# NOTE: Tail numbering starts at 1, not 0
#
get_osts_by_comp() {
	local filename="$1"
	local component="$2"
	local stripe_idx="$3"
	local stripe_cnt="$4"

	$LFS getstripe --component-id=$component "$filename" |
	    grep "l_ost_idx" |
	    tail -n +$((stripe_idx + 1)) | head -n +$stripe_cnt |
	    sed -e "s/^.*l_ost_idx: *//" -e "s/\,.*$//"
}

#
# Verifies the allocation of a raidset that OSTS are not reused
#
verify_raidset_allocation() {
	local filename="$1"
	local raidset="$2"
	local dstripe_idx="$3"
	local dstripe_cnt="$4"
	local cstripe_idx="$5"
	local cstripe_cnt="$6"

	local dosts=$(get_osts_by_comp "$filename" 65537 \
		$dstripe_idx $dstripe_cnt)
	local costs=$(get_osts_by_comp "$filename" 131074 \
		$cstripe_idx $cstripe_cnt)
	declare -A all_osts
	for ost in $dosts $costs; do
		all_osts[$ost]=$ost
	done
	local nosts=${#all_osts[*]}

	if (( nosts != cstripe_cnt + dstripe_cnt )); then
		echo "Raidset # $raidset"
		echo "Current allocation:"
		$LFS getstripe "$filename"
		echo "Data stripes:" $dosts
		echo "Parity stripes:" $costs
		return 1
	fi

	return 0
}

#
# A component is marked overstriped if and only if an OST holds two of its
# stripes, so its layout can be copied or recreated from "lfs getstripe".
#
verify_comp_overstriped() {
	local tf=$1
	local comp_id=$2
	local nstripes osts nuniq pattern

	# older MDSs dropped the flag of EC data that reused an OST
	(( MDS1_VERSION >= $(version_code 2.17.62) )) || return 0

	nstripes=$($LFS getstripe -I$comp_id -c $tf) && [[ -n $nstripes ]] ||
		error "getstripe -I$comp_id -c $tf failed"
	osts=$(get_osts_by_comp $tf $comp_id 0 $nstripes)
	nuniq=$(echo $osts | tr ' ' '\n' | sort -u | wc -l)
	pattern=$($LFS getstripe -I$comp_id -L $tf)

	if (( nuniq < nstripes )); then
		[[ $pattern =~ overstriped ]] && return 0
	else
		[[ ! $pattern =~ overstriped ]] && return 0
	fi
	$LFS getstripe -I$comp_id $tf
	error "$tf comp $comp_id '$pattern': $nstripes stripes, $nuniq OSTs"
}

test_27d() {
	(( OSTCOUNT >= 6 )) || skip "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	# Test -C 8 --ec 5+2
	# Will result in 2x4+2 raidsets
	$LFS setstripe -E -1 -S 1M -C 8 --ec 4+2 $tf ||
		error "setstripe failed to create test file"

	# First raidset are data stripes 0-3 and parity stripes 0-1
	verify_raidset_allocation $tf 0 0 4 0 2 ||
	    error "Failed. OST reused within a single raidset"

	# Second raidset are data stripes 4-7 and parity stripes 2-3
	verify_raidset_allocation $tf 1 4 4 2 2 ||
	    error "Failed. OST reused within a single raidset"

	verify_comp_overstriped $tf 65537
	verify_comp_overstriped $tf 131074
}
run_test 27d "test raidset OSTs allocations are valid for -C 8 --ec 4+2"

test_27e() {
	(( OSTCOUNT >= 7 )) || skip "needs >= 7 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	# Test -C 13 --ec 5+2
	# Will result in 1x5+2 2x4+2 raidsets
	$LFS setstripe -E -1 -S 1M -C 13 --ec 5+2 $tf ||
		error "setstripe failed to create test file"

	# First raidset are data stripes 0-4 and parity stripes 0-1
	verify_raidset_allocation $tf 0 0 5 0 2 ||
	    error "Failed. OST reused within a single raidset"

	# Second raidset are data stripes 5-8 and parity stripes 2-3
	verify_raidset_allocation $tf 1 5 4 2 2 ||
	    error "Failed. OST reused within a single raidset"

	# Third raidset are data stripes 5-8 and parity stripes 2-3
	verify_raidset_allocation $tf 2 9 4 4 2 ||
	    error "Failed. OST reused within a single raidset"

	verify_comp_overstriped $tf 65537
	verify_comp_overstriped $tf 131074
}
run_test 27e "test raidset OSTs allocations are valid for -C 13 --ec 5+2"

test_27f() {
	(( OSTCOUNT >= 7 )) || skip "needs >= 7 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	# Test -C 20 --ec 5+2
	# Will result in 4x5+2 raidsets
	$LFS setstripe -E -1 -S 1M -C 20 --ec 5+2 $tf ||
		error "setstripe failed to create test file"

	# First raidset are data stripes 0-4 and parity stripes 0-1
	verify_raidset_allocation $tf 0 0 5 0 2 ||
	    error "Failed. OST reused within a single raidset"

	# Second raidset are data stripes 5-9 and parity stripes 2-3
	verify_raidset_allocation $tf 1 5 5 2 2 ||
	    error "Failed. OST reused within a single raidset"

	# Third raidset are data stripes 10-14 and parity stripes 4-6
	verify_raidset_allocation $tf 2 10 5 4 2 ||
	    error "Failed. OST reused within a single raidset"

	# Fourth raidset are data stripes 15-19 and parity stripes 7-8
	verify_raidset_allocation $tf 3 15 5 6 2 ||
	    error "Failed. OST reused within a single raidset"

	verify_comp_overstriped $tf 65537
	verify_comp_overstriped $tf 131074
}
run_test 27f "test raidset OSTs allocations are valid for -C 20 --ec 5+2"

test_27g() {
	(( OSTCOUNT >= 4 )) || skip "needs >= 4 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	# Create a single raidset EC file with data mirror + parity mirror
	local aoet=$(($OSTCOUNT - 2))
	$LFS setstripe -E -1 -S 1M -c ${aoet} --ec ${aoet}+2 $tf ||
		error "setstripe --ec ${aoet}+2 failed"
}
run_test 27g "test we can create -c (n-2) --ec (n-2)+2 with n OSTs"

test_27h() {
	(( OSTCOUNT >= 5 )) || skip "needs >= 5 OSTs"
	enable_ec

	# more than 12 OSTs need more than 4 parity stripes, see below
	local nost=$((OSTCOUNT > 12 ? 12 : OSTCOUNT))
	local mdts=$(mdts_nodes)
	local qos_old=$(do_facet mds1 \
		"$LCTL get_param -n lod.$FSNAME-*.qos_threshold_rr" | head -n 1)
	local tf=$DIR/$tfile
	local pool=$TESTNAME
	local k=$((nost - 1))
	local p=$((k / 4 + 2))
	local rr

	stack_trap "rm -f $tf.*"
	stack_trap "do_nodes $mdts \
		'$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=${qos_old%%%}'"
	create_pool $FSNAME.$pool || error "create pool $pool failed"
	pool_add_targets $pool 0 $((nost - 1)) ||
		error "add OSTs to $pool failed"
	# a single raid set can have K - K/4 data stripes, as for -c, but
	# then K + P does not fit, so use smaller raid sets that keep P, with
	# both the RR (100) and QoS (0) allocators
	for rr in 100 0; do
		do_nodes $mdts \
			"$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=$rr"
		if (( MDS1_VERSION < $(version_code 2.17.62) )); then
			$LFS setstripe -E -1 -S 1M -c $k -p $pool \
				--ec $k+$p $tf.$rr &&
				error "setstripe --ec $k+$p on $nost OSTs worked"
			continue
		fi
		$LFS setstripe -E -1 -S 1M -c $k -p $pool --ec $k+$p \
			$tf.$rr || error "setstripe --ec $k+$p failed, rr=$rr"
		verify_ec_stripe_count $tf.$rr 131074 $((nost - p)) $p
		# with one more OST than P, each data stripe is a raid set of
		# its own, and the parity of the two raid sets shares OSTs
		$LFS setstripe -E -1 -S 1M -c 2 -p $pool \
			--ec-expert 2+$((nost - 1)) $tf.k1$rr ||
			error "setstripe --ec 2+$((nost - 1)) failed, rr=$rr"
		verify_ec_stripe_count $tf.k1$rr 131074 1 $((nost - 1))
		$LFS getstripe -I131074 $tf.k1$rr | grep -q overstriped || {
			$LFS getstripe $tf.k1$rr
			error "rr=$rr: parity of $tf.k1$rr not overstriped"
		}
		# a -C data component that reuses OSTs is marked overstriped
		$LFS setstripe -E -1 -S 1M -C $((nost * 2)) -p $pool \
			--ec 4+1 $tf.C$rr ||
			error "setstripe -C $((nost * 2)) --ec 4+1 failed"
		(( $($LFS getstripe -I65537 -c $tf.C$rr) == nost * 2 )) || {
			$LFS getstripe $tf.C$rr
			error "rr=$rr: not $((nost * 2)) data stripes"
		}
		verify_comp_overstriped $tf.C$rr 65537
		verify_comp_overstriped $tf.C$rr 131074
		# but fail if there are no more OSTs than P
		$LFS setstripe -E -1 -S 1M -c 2 -p $pool --ec-expert 2+$nost \
			$tf.p$rr 2>&1 | grep "No space left" ||
			error "setstripe --ec 2+$nost did not fail with ENOSPC"
	done

	(( MDS1_VERSION >= $(version_code 2.17.62) )) || return 0
	(( nost >= 6 )) || return 0

	# both allocators use fewer data stripes if that fits
	k=$((nost - 2))
	for rr in 100 0; do
		do_nodes $mdts \
			"$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=$rr"
		$LFS setstripe -E -1 -S 1M -c $k -p $pool --ec $k+3 \
			$tf.k$rr || error "setstripe --ec $k+3 failed, rr=$rr"
		(( $($LFS getstripe -I65537 -c $tf.k$rr) == nost - 3 )) || {
			$LFS getstripe $tf.k$rr
			error "rr=$rr: not $((nost - 3)) data stripes"
		}
	done
}
run_test 27h "test EC data stripes fit the OSTs with both allocators"

test_27i() {
	(( OSTCOUNT >= 7 )) || skip "needs >= 7 OSTs"
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 to fit EC raid sets to the OSTs"
	enable_ec

	local mdts=$(mdts_nodes)
	local qos_old=$(do_facet mds1 \
		"$LCTL get_param -n lod.$FSNAME-*.qos_threshold_rr" | head -n 1)
	local tf=$DIR/$tfile
	local pool6=${TESTNAME}_6
	local pool7=${TESTNAME}_7
	local rr f

	stack_trap "rm -f $tf.*"
	stack_trap "do_nodes $mdts \
		'$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=${qos_old%%%}'"
	create_pool $FSNAME.$pool6 || error "create pool $pool6 failed"
	pool_add_targets $pool6 0 5 || error "add OSTs to $pool6 failed"
	create_pool $FSNAME.$pool7 || error "create pool $pool7 failed"
	pool_add_targets $pool7 0 6 || error "add OSTs to $pool7 failed"

	# Smaller raid sets need more parity stripes, which may be more than
	# the data stripes of the component, as resync accepts that too
	for rr in 100 0; do
		do_nodes $mdts \
			"$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=$rr"

		# -c 9 fits 7 OSTs as {3, 2, 2}, with 9 parity stripes for 7
		# data stripes
		$LFS setstripe -E -1 -S 1M -c 9 -p $pool7 --ec 3+3 \
			$tf.c9.$rr || error "setstripe -c 9 --ec 3+3 failed"
		(( $($LFS getstripe -I65537 -c $tf.c9.$rr) == 7 )) || {
			$LFS getstripe $tf.c9.$rr
			error "rr=$rr: -c 9 --ec 3+3 not 7 data stripes"
		}
		verify_ec_stripe_count $tf.c9.$rr 131074 3 3

		# 4+3 raid sets do not fit 6 OSTs, so use as many raid sets of
		# 3+3 as there are stripes for
		$LFS setstripe -E -1 -S 1M -C 8 -p $pool6 --ec 4+3 \
			$tf.c8.$rr || error "setstripe -C 8 --ec 4+3 failed"
		(( $($LFS getstripe -I65537 -c $tf.c8.$rr) == 6 )) || {
			$LFS getstripe $tf.c8.$rr
			error "rr=$rr: -C 8 --ec 4+3 not 6 data stripes"
		}
		verify_ec_stripe_count $tf.c8.$rr 131074 3 3

		# 4+4 does not fit 7 OSTs, so use one 3+4 raid set
		$LFS setstripe -E -1 -S 1M -c 4 -p $pool7 --ec 4+4 \
			$tf.c4.$rr || error "setstripe -c 4 --ec 4+4 failed"
		(( $($LFS getstripe -I65537 -c $tf.c4.$rr) == 3 )) || {
			$LFS getstripe $tf.c4.$rr
			error "rr=$rr: -c 4 --ec 4+4 not 3 data stripes"
		}
		verify_ec_stripe_count $tf.c4.$rr 131074 3 4

		for f in $tf.c9.$rr $tf.c8.$rr $tf.c4.$rr; do
			dd if=/dev/urandom of=$f bs=1M count=16 ||
				error "write $f failed"
			$LFS mirror resync $f || error "resync $f failed"
			$LFS mirror verify $f || error "verify $f failed"
		done
	done
}
run_test 27i "test EC raid sets with more parity than data fit the OSTs"

test_27j() {
	(( OSTCOUNT >= 8 )) || skip "needs >= 8 OSTs"
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 to shrink EC raid sets"
	enable_ec

	local mdts=$(mdts_nodes)
	local qos_old=$(do_facet mds1 \
		"$LCTL get_param -n lod.$FSNAME-*.qos_threshold_rr" | head -n 1)
	local tf=$DIR/$tfile
	local pool=$TESTNAME
	local rr f

	stack_trap "rm -f $tf.*"
	stack_trap "do_nodes $mdts \
		'$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=${qos_old%%%}'"
	create_pool $FSNAME.$pool || error "create pool $pool failed"
	pool_add_targets $pool 0 7 || error "add OSTs to $pool failed"

	# OST0 counts as active when the layout is fitted, but the allocators
	# skip it, so 8 data stripes {2, 2, 2, 2} shrink at allocation.  An
	# odd count would make a raid set of 3, larger than fitted, so 7
	# usable OSTs give 6 data stripes {2, 2, 2}, not {3, 2, 2}, which is
	# still 3/4 of the stripes.
	#define OBD_FAIL_MDS_OSC_PRECREATE	0x139
	do_nodes $mdts "$LCTL set_param fail_loc=0x139"
	stack_trap "do_nodes $mdts '$LCTL set_param fail_loc=0'"
	for rr in 100 0; do
		do_nodes $mdts \
			"$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=$rr"

		f=$tf.$rr
		$LFS setstripe -E -1 -S 1M -c 8 -p $pool --ec 2+1 $f ||
			error "setstripe -c 8 --ec 2+1 failed"
		(( $($LFS getstripe -I65537 -c $f) == 6 )) || {
			$LFS getstripe $f
			error "rr=$rr: -c 8 --ec 2+1 not 6 data stripes"
		}
		verify_ec_stripe_count $f 131074 2 1
	done
	do_nodes $mdts "$LCTL set_param fail_loc=0"

	for rr in 100 0; do
		f=$tf.$rr
		dd if=/dev/urandom of=$f bs=1M count=8 ||
			error "write $f failed"
		$LFS mirror resync $f || error "resync $f failed"
		$LFS mirror verify $f || error "verify $f failed"
	done
}
run_test 27j "test EC raid sets shrink at allocation without a 1-stripe set"

test_27k() {
	(( OSTCOUNT >= 8 )) || skip "needs >= 8 OSTs"
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 to fit EC raid sets to the OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local n pool

	stack_trap "rm -f $tf.*"
	for n in 6 7 8; do
		pool=${TESTNAME}_$n
		create_pool $FSNAME.$pool || error "create pool $pool failed"
		pool_add_targets $pool 0 $((n - 1)) ||
			error "add OSTs to $pool failed"
	done

	# -c 16 is reduced to the pool, and the raid sets are kept as large
	# as the OSTs allow with the parity, down to 6 - 6/4 = 5, rather than
	# using all OSTs for data in smaller raid sets, e.g. {4, 4}+2 on 8
	for n in 7 8; do
		pool=${TESTNAME}_$n
		$LFS setstripe -E -1 -S 1M -c 16 -p $pool --ec 6+2 $tf.$n ||
			error "setstripe -c 16 --ec 6+2 on $n OSTs failed"
		(( $($LFS getstripe -I65537 -c $tf.$n) == n - 2 )) || {
			$LFS getstripe $tf.$n
			error "-c 16 --ec 6+2 on $n OSTs not $((n - 2)) stripes"
		}
		verify_ec_stripe_count $tf.$n 131074 $((n - 2)) 2
	done

	# the pool reduces -c 16 to a single 6+2 raid set, which does not fit
	# 6 OSTs, and 4+2 is below 3/4 of the requested 6 data stripes, so
	# keep the 2 parity stripes and use all 6 data stripes in raid sets
	# of at most 4, {3, 3}+2
	$LFS setstripe -E -1 -S 1M -c 16 -p ${TESTNAME}_6 --ec 6+2 $tf.6 ||
		error "setstripe -c 16 --ec 6+2 on 6 OSTs failed"
	(( $($LFS getstripe -I65537 -c $tf.6) == 6 )) || {
		$LFS getstripe $tf.6
		error "-c 16 --ec 6+2 on 6 OSTs not 6 stripes"
	}
	verify_ec_stripe_count $tf.6 131074 4 2
}
run_test 27k "test EC raid sets of a -c wider than the OSTs stay large"

test_27l() {
	(( OSTCOUNT >= 8 )) || skip "needs >= 8 OSTs"
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 to fit EC data to free OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local pool=$TESTNAME
	local ids plain data o

	stack_trap "rm -f $tf"
	create_pool $FSNAME.$pool || error "create pool $pool failed"
	pool_add_targets $pool 0 7 || error "add OSTs to $pool failed"

	# EC data never shares an OST with an overlapping component of another
	# mirror, so the 8 data stripes are fitted to the 4 OSTs the plain
	# mirror leaves free, one 4+2 raid set, rather than failing to shrink
	$LFS mirror create -N -E -1 -S 1M -c 4 -p $pool \
		-N -E -1 -S 1M -c 8 -p $pool --ec 4+2 $tf ||
		error "mirror create -c 4 + -c 8 --ec 4+2 failed"
	mapfile -t ids < <($LFS getstripe $tf | awk '/lcme_id/ { print $2 }')
	(( ${#ids[*]} == 3 )) || error "$tf has ${#ids[*]} components, not 3"
	(( $($LFS getstripe -I${ids[1]} -c $tf) == 4 )) || {
		$LFS getstripe $tf
		error "EC data of $tf not 4 stripes"
	}
	verify_ec_stripe_count $tf ${ids[2]} 4 2
	plain=$($LFS getstripe -I${ids[0]} $tf | grep l_ost_idx |
		sed -e "s/.*idx: *//" -e "s/,.*//")
	data=$($LFS getstripe -I${ids[1]} $tf | grep l_ost_idx |
		sed -e "s/.*idx: *//" -e "s/,.*//")
	for o in $data; do
		[[ " ${plain//$'\n'/ } " != *" $o "* ]] || {
			$LFS getstripe $tf
			error "EC data on OST $o of the plain mirror"
		}
	done
}
run_test 27l "test EC data of a new mirror avoids OSTs of other mirrors"

# Test 28: file operations (hardlink, rename, symlink) on EC files
test_28a() {
	enable_ec

	local tf=$DIR/$tdir/$tfile
	local tf_link=$DIR/$tdir/${tfile}.link

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	# Create EC file with data and sync parity
	$LFS setstripe -E -1 -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "write failed"
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"

	local old_chksum=$(md5sum $tf | awk '{print $1}')
	local parity_sum_before=$($LFS mirror read -N2 $tf | md5sum)

	# Create hardlink
	ln $tf $tf_link || error "hardlink failed"

	# Verify EC layout accessible through hardlink
	verify_mirror_count $tf_link 2
	$LFS getstripe $tf_link | grep -q "parity" ||
		error "parity not visible through hardlink"

	# Write through the hardlink - should make parity stale
	dd if=/dev/urandom of=$tf_link bs=1M count=1 conv=notrunc ||
		error "write through hardlink failed"
	verify_flr_state $tf "wp"

	# Verify parity is stale when checked through original name
	local ids=($($LFS getstripe $tf |
		awk '/lcme_id/{print $2}' | tr '\n' ' '))
	verify_comp_stale $tf ${ids[1]}

	# Resync through original name
	$LFS mirror resync $tf || error "resync through original name failed"
	verify_flr_state $tf "ro"

	# Verify parity was recomputed (data changed via hardlink write)
	local parity_sum_after=$($LFS mirror read -N2 $tf | md5sum)
	[[ "$parity_sum_before" != "$parity_sum_after" ]] ||
		error "parity unchanged after write-through-hardlink+resync"

	# Verify data readable through both names matches
	local sum_orig=$(md5sum < $tf)
	local sum_link=$(md5sum < $tf_link)
	[[ "$sum_orig" == "$sum_link" ]] ||
		error "data differs between original and hardlink after resync"
}
run_test 28a "EC parity correctly tracks writes through hardlinks"

#
# Failure injection / degraded mode tests (test_29x - test_33x)
#
# These tests exercise EC behavior under OST failures, degraded OSTs,
# and injected I/O errors.
#

drop_client_cache() {
	echo 3 > /proc/sys/vm/drop_caches
}

test_29a() {
	# With 2+1 EC, losing 2 OSTs exceeds parity tolerance.
	# The read must wait for them rather than fail or return bad data.
	(( OSTCOUNT >= 4 )) || skip "need >= 4 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local got=$TMP/$tfile.md5
	local sum pid mode

	stack_trap "rm -f $tf $got"

	# 2+1 EC: can only tolerate 1 failure
	$LFS setstripe -E -1 -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe failed"

	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write failed"
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"
	sum=$(dd if=$tf bs=4M 2> /dev/null | md5sum)

	# Identify two distinct OSTs used by the data stripe
	local ost_indices=($($LFS getstripe $tf |
		awk '/l_ost_idx:/ {print $5}' | head -2 | tr -d ','))

	local facet1=ost$((ost_indices[0] + 1))
	local facet2=ost$((ost_indices[1] + 1))

	for mode in buffered direct; do
		local iflag=""

		[[ $mode == direct ]] && iflag="iflag=direct"
		echo "$mode read, stopping $facet1 and $facet2 (over parity)"
		stop $facet1 || error "stop $facet1 failed"
		stop $facet2 || error "stop $facet2 failed"
		stack_trap "facet_up $facet1 || \
			start $facet1 $(ostdevname $((ost_indices[0] + 1))) \
			$OST_MOUNT_OPTS; \
			facet_up $facet2 || \
			start $facet2 $(ostdevname $((ost_indices[1] + 1))) \
			$OST_MOUNT_OPTS"
		wait_osc_import_state client $facet1 "\(DISCONN\|IDLE\)"
		wait_osc_import_state client $facet2 "\(DISCONN\|IDLE\)"
		drop_client_cache

		# As for a file without parity, the read waits for the stopped
		# OSTs to return (e.g. an OSS failover), then returns the data
		dd if=$tf bs=4M $iflag 2> /dev/null | md5sum > $got &
		pid=$!
		sleep 10
		kill -0 $pid 2> /dev/null ||
			error "$mode read did not wait with 2 OSTs down"

		start $facet1 $(ostdevname $((ost_indices[0] + 1))) \
			$OST_MOUNT_OPTS || error "start $facet1 failed"
		start $facet2 $(ostdevname $((ost_indices[1] + 1))) \
			$OST_MOUNT_OPTS || error "start $facet2 failed"
		wait_recovery_complete $facet1
		wait_recovery_complete $facet2

		wait $pid || error "$mode read failed after the OSTs returned"
		[[ "$(cat $got)" == "$sum" ]] ||
			error "$mode read after the OSTs returned wrong data"
	done
}
run_test 29a "EC read with OST losses over parity waits for them"

test_29b() {
	(( OSTCOUNT >= 6 )) || skip "need >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local got=$TMP/$tfile.md5
	local sum pid mode

	stack_trap "rm -f $tf $got"

	# two 2+1 raid sets: data stripes 0,1 and 2,3, one parity stripe each
	$LFS setstripe -E -1 -S 1M -c 4 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write failed"
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"
	sum=$(dd if=$tf bs=4M 2> /dev/null | md5sum)

	# the data component is listed first, then the parity component
	local all=($($LFS getstripe $tf | awk '/l_ost_idx:/ { print $5 }' |
		tr -d ','))
	local data=(${all[@]:0:4})

	(( ${#all[@]} == 6 )) || error "bad layout: OSTs ${all[*]}"
	(( $(printf '%s\n' "${all[@]}" | sort -u | wc -l) == 6 )) ||
		skip "data and parity objects share OSTs: ${all[*]}"

	local facet1=ost$((data[0] + 1))
	local facet2=ost$((data[1] + 1))
	local saved=$($LCTL get_param -n osc.*.resend_count | head -n1)

	# raid set 1 loses stripe 2, which its parity can rebuild; fail its
	# reads on the OST as ec_deactivate_ost() does (defined after this)
	(( data[2] < 16 )) || skip "OST index ${data[2]} over fault mask"
	$LCTL set_param -n osc.*.resend_count=1
	stack_trap "$LCTL set_param -n osc.*.resend_count=$saved"
	#define OBD_FAIL_OST_BRW_READ_BULK	0x20f
	do_nodes $(osts_nodes) $LCTL set_param -n fail_loc=0x20f \
		fail_val=$((0x10000 | (1 << data[2]))) ||
		error "set fail_loc on OST failed"
	stack_trap "do_nodes $(osts_nodes) $LCTL set_param -n \
		fail_loc=0 fail_val=0"

	for mode in buffered direct; do
		local iflag=""

		[[ $mode == direct ]] && iflag="iflag=direct"
		echo "$mode read, stopping $facet1 and $facet2 (raid set 0)"
		stop $facet1 || error "stop $facet1 failed"
		stop $facet2 || error "stop $facet2 failed"
		stack_trap "facet_up $facet1 || \
			start $facet1 $(ostdevname $((data[0] + 1))) \
			$OST_MOUNT_OPTS; \
			facet_up $facet2 || \
			start $facet2 $(ostdevname $((data[1] + 1))) \
			$OST_MOUNT_OPTS"
		wait_osc_import_state client $facet1 "\(DISCONN\|IDLE\)"
		wait_osc_import_state client $facet2 "\(DISCONN\|IDLE\)"
		drop_client_cache

		# raid set 0 waits for its OSTs, raid set 1 is still rebuilt
		dd if=$tf bs=4M $iflag 2> /dev/null | md5sum > $got &
		pid=$!
		sleep 10
		kill -0 $pid 2> /dev/null ||
			error "$mode read did not wait for raid set 0"

		start $facet1 $(ostdevname $((data[0] + 1))) \
			$OST_MOUNT_OPTS || error "start $facet1 failed"
		start $facet2 $(ostdevname $((data[1] + 1))) \
			$OST_MOUNT_OPTS || error "start $facet2 failed"
		wait_recovery_complete $facet1
		wait_recovery_complete $facet2

		wait $pid || error "$mode read failed after the OSTs returned"
		[[ "$(cat $got)" == "$sum" ]] ||
			error "$mode read of rebuilt raid set 1 wrong data"
	done
}
run_test 29b "EC read rebuilds a later raid set after waiting"

test_29c() {
	(( OSTCOUNT >= 6 )) || skip "need >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local got=$TMP/$tfile.md5
	local sum pid mode i

	stack_trap "rm -f $tf $got"

	# two 2+1 raid sets: data stripes 0,1 and 2,3, one parity stripe each
	$LFS setstripe -E -1 -S 1M -c 4 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write failed"
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"
	sum=$(dd if=$tf bs=4M 2> /dev/null | md5sum)

	# the data component is listed first, then the parity component
	local all=($($LFS getstripe $tf | awk '/l_ost_idx:/ { print $5 }' |
		tr -d ','))
	local data=(${all[@]:0:4})

	(( ${#all[@]} == 6 )) || error "bad layout: OSTs ${all[*]}"
	(( $(printf '%s\n' "${all[@]}" | sort -u | wc -l) == 6 )) ||
		skip "data and parity objects share OSTs: ${all[*]}"

	# raid set 0 loses stripe 0, which its parity can rebuild, and
	# raid set 1 loses stripes 2 and 3, which its parity cannot
	local idx=(${data[0]} ${data[2]} ${data[3]})
	local facets=() devs=()

	for i in ${idx[@]}; do
		facets+=(ost$((i + 1)))
		devs+=($(ostdevname $((i + 1))))
	done

	for mode in buffered direct; do
		local iflag=""

		[[ $mode == direct ]] && iflag="iflag=direct"
		echo "$mode read, stopping ${facets[*]}"
		for i in 0 1 2; do
			stop ${facets[i]} || error "stop ${facets[i]} failed"
			stack_trap "facet_up ${facets[i]} || \
				start ${facets[i]} ${devs[i]} $OST_MOUNT_OPTS"
		done
		for i in 0 1 2; do
			wait_osc_import_state client ${facets[i]} \
				"\(DISCONN\|IDLE\)"
		done
		drop_client_cache

		dd if=$tf bs=4M $iflag 2> /dev/null | md5sum > $got &
		pid=$!
		sleep 10
		kill -0 $pid 2> /dev/null ||
			error "$mode read did not wait for raid set 1"

		# only raid set 1's OSTs return: raid set 0 is still rebuilt
		# from parity, so the read must not wait for ${facets[0]}
		for i in 1 2; do
			start ${facets[i]} ${devs[i]} $OST_MOUNT_OPTS ||
				error "start ${facets[i]} failed"
		done
		wait_recovery_complete ${facets[1]}
		wait_recovery_complete ${facets[2]}

		for i in {1..60}; do
			kill -0 $pid 2> /dev/null || break
			sleep 1
		done
		if kill -0 $pid 2> /dev/null; then
			start ${facets[0]} ${devs[0]} $OST_MOUNT_OPTS
			wait $pid
			error "$mode read waited for ${facets[0]} of raid set 0"
		fi
		wait $pid || error "$mode read failed after the OSTs returned"
		[[ "$(cat $got)" == "$sum" ]] ||
			error "$mode read of rebuilt raid set 0 wrong data"

		start ${facets[0]} ${devs[0]} $OST_MOUNT_OPTS ||
			error "start ${facets[0]} failed"
		wait_recovery_complete ${facets[0]}
	done
}
run_test 29c "EC read rebuilds an earlier raid set before waiting"

test_29d() {
	# Parity that is stale after a write cannot rebuild a lost stripe.
	# The read must wait for its OST rather than fail.
	(( OSTCOUNT >= 3 )) || skip "need >= 3 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local got=$TMP/$tfile.md5
	local sum pid mode ost facet

	stack_trap "rm -f $tf $got"

	$LFS setstripe -E -1 -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write failed"
	$LFS mirror resync $tf || error "resync failed"
	# the parity is stale until the next resync
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=notrunc,fsync ||
		error "rewrite failed"
	[[ -n "$($LFS getstripe --component-flags=stale,parity -I $tf)" ]] ||
		error "parity is not stale after the rewrite"
	sum=$(dd if=$tf bs=4M 2> /dev/null | md5sum)

	ost=$($LFS getstripe $tf | awk '/l_ost_idx:/ { print $5; exit }' |
	      tr -d ',')
	facet=ost$((ost + 1))

	for mode in buffered direct; do
		local iflag=""

		[[ $mode == direct ]] && iflag="iflag=direct"
		echo "$mode read, stopping $facet with stale parity"
		stop $facet || error "stop $facet failed"
		stack_trap "facet_up $facet || \
			start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS"
		wait_osc_import_state client $facet "\(DISCONN\|IDLE\)"
		drop_client_cache

		dd if=$tf bs=4M $iflag 2> /dev/null | md5sum > $got &
		pid=$!
		sleep 10
		kill -0 $pid 2> /dev/null ||
			error "$mode read did not wait with stale parity"

		start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS ||
			error "start $facet failed"
		wait_recovery_complete $facet

		wait $pid || error "$mode read failed after the OST returned"
		[[ "$(cat $got)" == "$sum" ]] ||
			error "$mode read after the OST returned wrong data"
	done
}
run_test 29d "EC read with stale parity waits for a lost OST"

test_30b() {
	# Test resync after parity OST recovery. Write data (parity
	# becomes stale), cycle the parity OST down and back up, then
	# verify resync succeeds and data is intact.
	# Note: we do NOT attempt resync while the OST is down because
	# designated writes to a downed OST enter uninterruptible kernel
	# sleep and cannot be timed out.
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf" EXIT

	$LFS setstripe -E -1 -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"

	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write failed"
	local cksum_before=$(md5sum $tf | awk '{print $1}')

	# Parity is stale after the write. Cycle the parity OST.
	local parity_ost_idx=$($LFS getstripe --mirror-id=2 $tf |
		awk '/l_ost_idx:/ {print $5; exit}' | tr -d ',')
	[[ -n "$parity_ost_idx" ]] || error "could not find parity OST"
	local parity_facet=ost$((parity_ost_idx + 1))

	echo "Cycling $parity_facet (parity OST index $parity_ost_idx)"
	stop $parity_facet
	wait_osc_import_state client $parity_facet "\(DISCONN\|IDLE\)"

	# Restart the parity OST
	start $parity_facet $(ostdevname $((parity_ost_idx + 1))) \
		$OST_MOUNT_OPTS
	wait_recovery_complete $parity_facet

	# Resync should succeed now that the OST is back
	$LFS mirror resync $tf || error "resync failed after OST recovery"
	verify_flr_state $tf "ro"

	# Verify data integrity is maintained through the whole sequence
	local cksum_after=$(md5sum $tf | awk '{print $1}')
	[[ "$cksum_before" == "$cksum_after" ]] ||
		error "data corrupted: $cksum_before != $cksum_after"
}
run_test 30b "resync succeeds after parity OST recovery"

test_30d() {
	# test that reading from ec mirror reads the full set of parities
	(( OSTCOUNT >= 4 )) || skip "needs >= 4 OSTs"

	enable_ec

	local tf=$DIR/$tfile

	# Create a simple EC file with data mirror + parity mirror
	$LFS setstripe -E -1 -S 64k -c 4 --ec 2+2 $tf ||
		error "setstripe --ec 2+2 failed"

	# Write some data to the file at block 40
	tr "\000" "\002" < /dev/zero | dd bs=64k count=1 seek=40  \
		iflag=fullblock of=$tf 2>/dev/null

	rm -f $TMP/$tfile.parity
	stack_trap "rm -f $TMP/$tfile.parity"

	# stripe size 64k, 4 data stripes, ec 2+2
	# With EC_MIN_SPLIT_SIZE=4, 4 data stripes split into 2 raid
	# sets of 2, giving 4 parity stripes per row.
	# seek=40: data reaches row 10, so 11 rows of parity.
	# parity mirror size = 11 * 4 * 64k = 2883584
	$LFS mirror read --mirror-id 2 -o $TMP/$tfile.parity $tf
	stat $TMP/$tfile.parity | grep "Size: 2883584" ||
	    error "Wrong size of parity mirror"
}
run_test 30d "test that size of parity mirror is 11*4*64k"

test_31a() {
	# Inject OBD_FAIL_OST_BRW_WRITE_BULK on a parity OST during
	# resync. The data mirror must remain intact regardless of
	# whether the resync succeeds or fails.
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf" EXIT

	$LFS setstripe -E -1 -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"

	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write failed"
	local cksum_before=$(md5sum $tf | awk '{print $1}')

	# Parity is stale. Now inject write failure on a parity OST.
	local parity_ost_idx=$($LFS getstripe --mirror-id=2 $tf |
		awk '/l_ost_idx:/ {print $5; exit}' | tr -d ',')
	[[ -n "$parity_ost_idx" ]] || error "could not find parity OST"
	local parity_facet=ost$((parity_ost_idx + 1))

	#define OBD_FAIL_OST_BRW_WRITE_BULK  0x20e
	echo "Injecting OBD_FAIL_OST_BRW_WRITE_BULK on $parity_facet"
	do_facet $parity_facet $LCTL set_param fail_loc=0x8000020e

	echo "Attempting resync with write failure injected..."
	$LFS mirror resync $tf 2>/dev/null
	local rc=$?

	# Clear the fail_loc
	do_facet $parity_facet $LCTL set_param fail_loc=0

	# Data mirror must be untouched regardless of resync outcome
	local cksum_after=$(md5sum $tf | awk '{print $1}')
	[[ "$cksum_before" == "$cksum_after" ]] ||
		error "data corrupted by failed resync: $cksum_before != $cksum_after"

	if (( rc != 0 )); then
		echo "Resync correctly failed with write error on parity OST"
	else
		echo "Resync appeared to succeed despite injected write failure"
	fi

	# The parity may now be corrupt (partial write). Write new data
	# to make parity stale again, then resync cleanly.
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=notrunc ||
		error "write to re-stale parity failed"
	$LFS mirror resync $tf ||
		error "resync failed after re-staling parity"
	verify_flr_state $tf "ro"
}
run_test 31a "data mirror intact after write failure on parity OST during resync"

test_31b() {
	# test that reading from ec mirror reads the full set of parities
	(( OSTCOUNT >= 6 )) || skip "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile

	# Create a simple EC file with data mirror + parity mirror
	$LFS setstripe -E -1 -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	# Write some data to the file
	echo "Hello" > $tf || error "error writing to file"

	rm -f $TMP/$tfile.parity
	stack_trap "rm -f $TMP/$tfile.parity"

	# stripe size 1M
	# 4 data stripes, ec 4+2
	# 1 raid set with 2 parities
	# parity mirror size should be 1 * 2 * 1M
	$LFS mirror read --mirror-id 2 -o $TMP/$tfile.parity $tf
	stat $TMP/$tfile.parity | grep "Size: 2097152" ||
	    error "Wrong size of parity mirror"
}
run_test 31b "test that size of parity mirror is 1*2*1M"

test_31c() {
	# test that reading from ec mirror reads the full set of parities
	(( OSTCOUNT >= 6 )) || skip "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile

	# Create a simple EC file with data mirror + parity mirror
	$LFS setstripe -E -1 -S 64k -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	# Write some data to the file
	echo "Hello" > $tf || error "error writing to file"

	rm -f $TMP/$tfile.parity
	stack_trap "rm -f $TMP/$tfile.parity"

	# stripe size 64k
	# 4 data stripes, ec 4+2
	# 1 raid set with 2 parities
	# parity mirror size should be 1 * 2 * 64k
	$LFS mirror read --mirror-id 2 -o $TMP/$tfile.parity $tf
	stat $TMP/$tfile.parity | grep "Size: 131072" ||
	    error "Wrong size of parity mirror"
}
run_test 31c "test that size of parity mirror is 1*2*64k"

test_31d() {
	# test that reading from ec mirror reads the full set of parities
	(( OSTCOUNT >= 4 )) || skip "needs >= 4 OSTs"

	enable_ec

	local tf=$DIR/$tfile

	# Create a simple EC file with data mirror + parity mirror
	$LFS setstripe -E -1 -S 64k -c 4 --ec 2+2 $tf ||
		error "setstripe --ec 2+2 failed"

	# Write some data to the file
	echo "Hello" > $tf || error "error writing to file"

	rm -f $TMP/$tfile.parity
	stack_trap "rm -f $TMP/$tfile.parity"

	# stripe size 64k
	# 4 data stripes, ec 2+2
	# With EC_MIN_SPLIT_SIZE=4, split into 2 raid sets of 2,
	# each with 2 parities = 4 parity stripes
	# parity mirror size should be 2 * 2 * 64k
	$LFS mirror read --mirror-id 2 -o $TMP/$tfile.parity $tf
	stat $TMP/$tfile.parity | grep "Size: 262144" ||
	    error "Wrong size of parity mirror"
}
run_test 31d "test that size of parity mirror is 2*2*64k"

test_31e() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile
	local stripe_size=$((128 * 1024))

	rm -f $TMP/$tfile.parity
	stack_trap "rm -f $TMP/$tfile.parity"

	# Data and parity mirrors each have two components:
	# data [0, 1M) and [1M, EOF), both EC(4+2), 4 data stripes, 128k stripes
	$LFS setstripe -E 1M -S $stripe_size -c 4 -E -1 -S $stripe_size \
		-c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 with PFL failed"

	verify_mirror_count $tf 2
	verify_comp_count $tf 4

	# Write 1.5M so data spans both components (1M + 512k).
	dd if=/dev/urandom of=$tf bs=512K count=3 2>/dev/null ||
		error "failed to write 1.5M"
	(( $(stat -c %s $tf) == $((3 * 512 * 1024)) )) ||
		error "unexpected file size"

	$LFS mirror resync $tf || error "mirror resync failed"

	# RAID0 dump concatenates each component: p objects per raidset.
	# Comp 0 [0, 1M): 2 stripe sets * 1 raidset * 2p * 128k = 512k
	# Comp 1 [1M, EOF): 1 stripe set * 1 raidset * 2p * 128k = 256k
	local expected=$((768 * 1024))
	$LFS mirror read --mirror-id 2 -o $TMP/$tfile.parity $tf ||
		error "mirror read from parity failed"
	stat $TMP/$tfile.parity | grep "Size: $expected" ||
		error "Wrong size of parity mirror (expected $expected)"
}
run_test 31e "test parity mirror size with multiple PFL components"

test_31f() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	verify_yaml_available || skip_env "YAML verification not installed"
	enable_ec

	local tf=$DIR/$tfile

	# 7 data stripes, EC 3+2 -> uneven raidsets (k=3,2,2)
	$LFS setstripe -E -1 -c 7 --ec 3+2 $tf || error "setstripe failed"

	local parity_mirror_id=$($LFS getstripe $tf |
		awk '/lcme_mirror_id:/ { id=$2 }
		     /lcme_flags.*parity/ { print id; exit }')
	[[ -n "$parity_mirror_id" ]] || error "could not find parity mirror"

	local parity_comp_id=$($LFS getstripe $tf |
		awk -v mid="$parity_mirror_id" '
		/lcme_id:/ { id=$2 }
		/lcme_mirror_id:/ { if ($2 == mid) { print id; exit } }')

	verify_comp_parity $tf $parity_comp_id

	local data_comp_id=$($LFS getstripe $tf |
		awk '/lcme_id:/ {id=$2}
		     /lcme_flags:/ {
			if ($0 !~ /parity/) { print id; exit }
		     }')
	[[ -n "$data_comp_id" ]] || error "could not find data component"

	# Whole-file --ec-map (no -I): every parity component, with lcme_id
	verify_ec_raidsets $tf "" 3 \
		"lcme_id:.*$parity_comp_id" \
		'lcme_ec:[[:space:]]*3+2' \
		'0: { ec_data_count: 3, data_stripes: "0-2", parity_stripes: "0-1" }' \
		'1: { ec_data_count: 2, data_stripes: "3-4", parity_stripes: "2-3" }' \
		'2: { ec_data_count: 2, data_stripes: "5-6", parity_stripes: "4-5" }'

	# Filtered --ec-map with -I on parity
	verify_ec_raidsets $tf $parity_comp_id 3 \
		"lcme_id:.*$parity_comp_id" \
		'lcme_ec:[[:space:]]*3+2' \
		'0: { ec_data_count: 3, data_stripes: "0-2", parity_stripes: "0-1" }' \
		'1: { ec_data_count: 2, data_stripes: "3-4", parity_stripes: "2-3" }' \
		'2: { ec_data_count: 2, data_stripes: "5-6", parity_stripes: "4-5" }'

	# -I on data: reverse-lookup parity, same raidset map
	verify_ec_raidsets $tf $data_comp_id 3 \
		"lcme_id:.*$data_comp_id" \
		'lcme_ec:[[:space:]]*3+2' \
		'0: { ec_data_count: 3, data_stripes: "0-2", parity_stripes: "0-1" }' \
		'1: { ec_data_count: 2, data_stripes: "3-4", parity_stripes: "2-3" }' \
		'2: { ec_data_count: 2, data_stripes: "5-6", parity_stripes: "4-5" }'
}
run_test 31f "test getstripe EC raidset map"

test_31g() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	verify_yaml_available || skip_env "YAML verification not installed"
	enable_ec

	local tf=$DIR/$tfile
	local id out

	# Later PFL component is a template: k+p known, raidsets empty
	$LFS setstripe -E 1G -c 4 --ec 2+1 -E -1 -c 4 --ec 4+2 $tf ||
		error "setstripe failed"
	id=$($LFS getstripe $tf |
		awk '/lcme_id:/ { id=$2 }
		     /lcme_flags:/ && /parity/ && !/init/ { print id; exit }')
	[[ -n "$id" ]] || error "no uninstantiated parity component"
	verify_ec_raidsets $tf $id 0 \
		'lcme_ec:[[:space:]]*4+2' \
		'lcme_ec_raidsets: \[\]'

	# Non-EC: no stdout, warning on stderr
	$LFS setstripe -c 1 $tf.plain || error "setstripe plain failed"
	out=$($LFS getstripe --ec-map $tf.plain 2>/dev/null)
	[[ -z "$out" ]] || error "--ec-map on non-EC file: $out"
	$LFS getstripe --ec-map $tf.plain 2>&1 >/dev/null |
		grep -q "no parity component found" ||
		error "--ec-map on non-EC file missing warning"
}
run_test 31g "test getstripe --ec-map empty and uninstantiated"

test_31h() {
	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs"
	verify_yaml_available || skip_env "YAML verification not installed"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf*"

	# An odd stripe count with k=2 must not leave a raidset with one data
	# stripe: 5 stripes split into {3, 2}, not {2, 2, 1}.  A 3+1 raidset
	# needs 4 unique OSTs, so overstripe to run with only 4 OSTs.
	$LFS setstripe -E -1 -C 5 --ec 2+1 $tf.5 || error "setstripe 5 failed"
	verify_ec_raidsets $tf.5 "" 2 \
		'0: .* data_stripes: "0-2", parity_stripes: "0-0"' \
		'1: .* data_stripes: "3-4", parity_stripes: "1-1"'

	$LFS setstripe -E -1 -C 7 --ec 2+1 $tf.7 || error "setstripe 7 failed"
	verify_ec_raidsets $tf.7 "" 3 \
		'0: .* data_stripes: "0-2", parity_stripes: "0-0"' \
		'1: .* data_stripes: "3-4", parity_stripes: "1-1"' \
		'2: .* data_stripes: "5-6", parity_stripes: "2-2"'

	# {2, 2, 1} needs 6 parity stripes to protect 5 data stripes, one set
	# of them for a single data stripe; {3, 2} needs only 4
	(( OSTCOUNT >= 5 )) || return 0
	$LFS setstripe -E -1 -c 5 --ec 2+2 $tf.p2 ||
		error "setstripe -c 5 --ec 2+2 failed"
	verify_ec_raidsets $tf.p2 "" 2 \
		'0: .* data_stripes: "0-2", parity_stripes: "0-1"' \
		'1: .* data_stripes: "3-4", parity_stripes: "2-3"'
}
run_test 31h "no raidset with a single data stripe for k=2"

test_31i() {
	# with 8 OSTs, 4 domains have 2 OSTs each and 5 domains 1 or 2, so the
	# parity of a raid set may need OSTs of the other raid set
	(( OSTCOUNT >= 8 )) || skip "needs >= 8 OSTs"
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 to share parity OSTs of raid sets"
	enable_ec

	local mdts=$(mdts_nodes)
	local qos_old=$(do_facet mds1 \
		"$LCTL get_param -n lod.$FSNAME-*.qos_threshold_rr" | head -n 1)
	local td=$DIR/$tdir
	local nfdom rr tf count

	# The MDTs do not show the failure domains of their OSTs, and with DNE
	# another MDT can still have the old ones after the wait below, so
	# create the files on MDT0000 only
	test_mkdir -i 0 -c 1 $td
	stack_trap "rm -rf $td"
	stack_trap "do_nodes $mdts \
		'$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=${qos_old%%%}'"
	stack_trap "clear_failure_domain"

	# 5 data stripes with 2+2 are raid sets of 3+2 and 2+2, see test_31h,
	# which need 5 failure domains.  With 4, one data stripe is left out
	# for two raid sets of 2+2 rather than failing.
	for nfdom in 4 5; do
		assign_failure_domain $nfdom
		sleep 10 # MDS statfs cache, see clear_failure_domain()
		for rr in 100 0; do
			do_nodes $mdts \
				"$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=$rr"
			tf=$td/f$nfdom.$rr
			$LFS setstripe -E -1 -c 5 --ec 2+2 $tf ||
				error "setstripe $tf with $nfdom domains failed"
			count=$($LFS getstripe -I65537 -c $tf)
			(( count == nfdom )) || {
				$LFS getstripe --ec-map $tf
				error "$tf has $count data stripes, not $nfdom"
			}
			(( $($LFS getstripe --ec-map $tf |
			     grep -c data_stripes) == 2 )) || {
				$LFS getstripe --ec-map $tf
				error "$tf does not have 2 raid sets"
			}
			check_raidset_fdoms $tf $nfdom
		done
	done
}
run_test 31i "EC 2+M raid sets with an odd count fit failure domains"

test_32a() {
	# Stop a data OST and start it again, then check that the data is
	# intact and that a new write and resync give correct parity.
	# Repeat to exercise the stale tracking across several cycles.
	enable_ec

	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"

	$LFS setstripe -E -1 -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"

	# Write known data and resync to establish good parity
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write 0 failed"
	$LFS mirror resync $tf || error "resync 0 failed"
	verify_flr_state $tf "ro"

	local cksum=$(md5sum $tf | awk '{print $1}')
	local parity_sum=$($LFS mirror read -N2 $tf | md5sum)
	local i data_ost_idx data_facet got parity_new

	for i in 1 2; do
		echo "=== Cycle $i ==="

		# Stop a data OST and restart it
		data_ost_idx=$($LFS getstripe --mirror-id=1 $tf |
			awk '/l_ost_idx:/ {print $5; exit}' | tr -d ',')
		data_facet=ost$((data_ost_idx + 1))
		echo "Cycling $data_facet (data OST index $data_ost_idx)"
		stop $data_facet
		wait_osc_import_state client $data_facet "\(DISCONN\|IDLE\)"
		start $data_facet $(ostdevname $((data_ost_idx + 1))) \
			$OST_MOUNT_OPTS
		wait_recovery_complete $data_facet

		# Data must be intact right after the restart
		drop_client_cache
		got=$(md5sum $tf | awk '{print $1}')
		[[ "$cksum" == "$got" ]] ||
			error "data changed by OST cycle $i: $cksum != $got"

		# Write new data and resync
		dd if=/dev/urandom of=$tf bs=1M count=4 conv=notrunc ||
			error "write $i after OST cycle failed"
		verify_flr_state $tf "wp"
		$LFS mirror resync $tf || error "resync $i after cycle failed"
		verify_flr_state $tf "ro"

		# Parity must have changed (new data -> new parity)
		parity_new=$($LFS mirror read -N2 $tf | md5sum)
		[[ "$parity_sum" != "$parity_new" ]] ||
			error "parity unchanged after write $i"
		parity_sum=$parity_new

		# The file and the data mirror must agree
		cksum=$(md5sum $tf | awk '{print $1}')
		got=$($LFS mirror read --mirror-id 1 $tf | md5sum |
			awk '{print $1}')
		[[ "$cksum" == "$got" ]] ||
			error "data mirror inconsistent after cycle $i"
	done
}
run_test 32a "EC data and resync correct across OST restart cycles"

# Sets data_osts[], parity_osts[] and safe_osts[] in the caller.
# safe_osts = data OSTs not used as parity anywhere.
ec_classify_osts() {
	local tf=$1
	local ids=($($LFS getstripe $tf | awk '/lcme_id/ { print $2 }'))
	local id flags o

	data_osts=()
	parity_osts=()
	safe_osts=()
	for id in "${ids[@]}"; do
		local osts

		flags=$($LFS getstripe -I$id $tf |
			awk '/lcme_flags:/ { print $2 }')
		osts=($($LFS getstripe -I$id $tf |
			awk '/l_ost_idx:/ { print $5 }'))
		if [[ "$flags" == *parity* ]]; then
			parity_osts+=("${osts[@]%,}")
		else
			data_osts+=("${osts[@]%,}")
		fi
	done

	local safe_flag
	for o in "${data_osts[@]}"; do
		local p

		safe_flag=true
		for p in "${parity_osts[@]}"; do
			[[ $o -eq $p ]] && safe_flag=false && break
		done
		$safe_flag && safe_osts+=($o)
	done
	safe_osts=($(printf '%s\n' "${safe_osts[@]}" | sort -un))
}

# Stop the OST of data stripe 0 of EC file $1, which must hold no parity of
# the file, and set ec_stopped_ost and ec_stopped_facet.
ec_stop_data_ost() {
	local tf=$1

	ec_classify_osts $tf
	ec_stopped_ost=${data_osts[0]}
	[[ " ${safe_osts[*]} " == *" $ec_stopped_ost "* ]] ||
		skip_env "stripe 0 OST$ec_stopped_ost also holds parity"
	ec_stopped_facet=ost$((ec_stopped_ost + 1))

	cancel_lru_locks osc
	stop $ec_stopped_facet || error "stop $ec_stopped_facet failed"
	stack_trap "facet_up $ec_stopped_facet ||
		start_ost_ready $ec_stopped_facet"
	wait_osc_import_state client $ec_stopped_facet "\(DISCONN\|IDLE\)"
}

# Run "lfs $1 --wait $2" in the background, check that it waits for the
# stopped OST, then start the OST and check that the command succeeds.
ec_wait_ost_cmd() {
	local cmd=$1
	local tf=$2
	local out=$TMP/$tfile.wait
	local ost=$(printf "OST%04x" $ec_stopped_ost)
	local pid

	stack_trap "rm -f $out"
	$LFS $cmd --wait $tf > $out 2>&1 &
	pid=$!
	sleep 5
	kill -0 $pid 2> /dev/null ||
		{ cat $out; error "lfs $cmd --wait did not wait for $ost"; }
	start_ost_ready $ec_stopped_facet
	wait $pid || { cat $out; error "lfs $cmd --wait $tf failed"; }
	cat $out
	grep -q "waiting for $ost" $out ||
		error "lfs $cmd --wait did not report $ost"
}

test_33a() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local out=$TMP/$tfile.out
	local cmd ost sum

	stack_trap "rm -f $tf $out"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	sum=$(md5sum < $tf)

	ec_stop_data_ost $tf
	ost=$(printf "OST%04x" $ec_stopped_ost)

	# nothing to resync, but the parity cannot be verified without the
	# stopped data stripe, so fail at once rather than wait for it
	for cmd in "mirror resync" "mirror verify"; do
		$LFS $cmd $tf > $out 2>&1 &
		wait_pid_ost_stopped 20 $! $ec_stopped_facet &&
			{ cat $out; error "lfs $cmd $tf succeeded"; }
		cat $out
		grep -q "$ost unavailable" $out ||
			error "lfs $cmd did not report $ost"
	done
	verify_flr_state $tf "ro"
	[[ "$(md5sum < $tf)" == "$sum" ]] || error "degraded read of $tf failed"

	ec_wait_ost_cmd "mirror resync" $tf
	ec_stop_data_ost $tf
	ec_wait_ost_cmd "mirror verify" $tf
	verify_flr_state $tf "ro"
}
run_test 33a "resync of in-sync EC file does not wait for a stopped OST"

test_33b() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local out=$TMP/$tfile.out
	local ost sum

	stack_trap "rm -f $tf $out"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	# write data stripe 1, which leaves the parity stale
	dd if=/dev/urandom of=$tf bs=1M count=1 seek=1 conv=notrunc ||
		error "dd $tf failed"
	verify_flr_state $tf "wp"
	sum=$(md5sum < $tf)

	ec_stop_data_ost $tf
	ost=$(printf "OST%04x" $ec_stopped_ost)

	# the parity cannot be computed without the stopped data stripe, and
	# the size of the file is not known without it either
	$LFS mirror resync $tf > $out 2>&1 &
	wait_pid_ost_stopped 20 $! $ec_stopped_facet &&
		{ cat $out; error "lfs mirror resync $tf succeeded"; }
	cat $out
	grep -q "$ost unavailable" $out ||
		error "lfs mirror resync did not report $ost"
	verify_flr_state $tf "wp"

	ec_wait_ost_cmd "mirror resync" $tf
	verify_flr_state $tf "ro"
	[[ "$(md5sum < $tf)" == "$sum" ]] || error "$tf changed by resync"
	$LFS mirror verify $tf || error "verify $tf failed"
}
run_test 33b "resync of stale EC parity does not wait for a stopped OST"

test_33c() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local out=$TMP/$tfile.out
	local pid sum

	stack_trap "rm -f $tf $out"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=32 || error "dd $tf failed"
	verify_flr_state $tf "wp"
	sum=$(md5sum < $tf)

	# stop the OST after the resync checked it, so its I/O must not wait
	$LFS mirror resync --bandwidth 1M $tf > $out 2>&1 &
	pid=$!
	sleep 2
	kill -0 $pid 2> /dev/null ||
		{ cat $out; error "resync of $tf ended before the OST stop"; }
	ec_stop_data_ost $tf
	wait_pid_ost_stopped 20 $pid $ec_stopped_facet &&
		{ cat $out; error "lfs mirror resync $tf succeeded"; }
	cat $out
	# the resync started, but did not finish
	verify_flr_state $tf "sp"

	start_ost_ready $ec_stopped_facet
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	verify_flr_state $tf "ro"
	[[ "$(md5sum < $tf)" == "$sum" ]] || error "$tf changed by resync"

	# with --wait, the resync starts over once the OST is back
	dd if=/dev/urandom of=$tf bs=1M count=32 conv=notrunc ||
		error "dd $tf failed"
	verify_flr_state $tf "wp"
	sum=$(md5sum < $tf)
	$LFS mirror resync --wait --bandwidth 1M $tf > $out 2>&1 &
	pid=$!
	sleep 2
	kill -0 $pid 2> /dev/null ||
		{ cat $out; error "resync of $tf ended before the OST stop"; }
	ec_stop_data_ost $tf
	sleep 5
	kill -0 $pid 2> /dev/null ||
		{ cat $out; error "resync --wait of $tf did not wait"; }
	start_ost_ready $ec_stopped_facet
	wait $pid || { cat $out; error "resync --wait of $tf failed"; }
	cat $out
	verify_flr_state $tf "ro"
	[[ "$(md5sum < $tf)" == "$sum" ]] || error "$tf changed by resync"
	$LFS mirror verify $tf || error "verify $tf failed"
}
run_test 33c "EC resync does not wait for an OST stopped during it"

test_34a() {
	# a mirror resync, read or verify must not change the file size
	enable_ec

	local tf=$DIR/$tdir/$tfile

	test_mkdir $DIR/$tdir
	$LFS setstripe -E -1 -S 4M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG failed"

	# create a small file
	echo "hello" > $tf
	local size1=$(stat -c %s $tf)
	local size2

	stat -c "after write: size=%s blocks=%b" $tf
	$LFS mirror resync $tf || error "failed to resync ec mirror"
	size2=$(stat -c %s $tf)
	(( size1 == size2 )) ||
		error "mirror resync changed eof: $size1 vs $size2"

	$LFS mirror read -N 2 $tf > /dev/null ||
		error "failed to read ec mirror"
	size2=$(stat -c %s $tf)
	(( size1 == size2 )) ||
		error "mirror read changed eof: $size1 vs $size2"

	$LFS mirror verify $tf || error "failed to verify ec mirror"
	size2=$(stat -c %s $tf)
	(( size1 == size2 )) ||
		error "mirror verify changed eof: $size1 vs $size2"
	stat -c "after verify: size=%s blocks=%b" $tf
}
run_test 34a "lfs mirror resync, read and verify of EC keep eof"

test_34c() {
	# test that reading past parity data returns zeros, not garbage
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"

	enable_ec

	test_mkdir $DIR/$tdir

	# -c 8 --ec 3+2 -S 4M => 3 raidsets ([3,2][3,2][2,2]).
	# RAID0 dump: rs0p0@0, rs0p1@4M, rs1p0@8M, rs1p1@12M,
	# rs2p0@16M, rs2p1@20M; one row of 24M per 32M stripe set.
	#
	# Raidset 0 holds the first 12M of a stripe set, raidset 1 the
	# next 12M and raidset 2 the last 8M.  Sizes cover the edges:
	# - 4M     exactly one stripe
	# - 12M    raidset 0 full, raidsets 1 and 2 without parity
	# - 16.5M  partial stripe reaching raidset 1
	local stripe_size=$((4 * 1024 * 1024))
	local -a test_sizes=($stripe_size \
			     $((3 * stripe_size)) \
			     $((4 * stripe_size + 512 * 1024)))
	local size rs1_zeros
	local parity_mirror_id
	local tf=$DIR/$tdir/$tfile
	local dump=$TMP/$tfile.parity_dump

	stack_trap "rm -f $dump"

	for size in "${test_sizes[@]}"; do
		echo "Testing with data size: $size bytes"
		rs1_zeros=yes
		(( size > 3 * stripe_size )) && rs1_zeros=no

		rm -f $tf
		$LFS setstripe -E -1 -S 4M -c 8 --ec 3+2 $tf ||
			error "setstripe --ec 3+2 failed"

		dd if=/dev/urandom of=$tf bs=$size count=1 2>/dev/null ||
			error "failed to write $size bytes"

		$LFS mirror resync $tf ||
			error "failed to resync ec mirror"

		parity_mirror_id=$($LFS getstripe $tf |
			grep -B1 "lcme_flags.*parity" |
			grep "lcme_mirror_id" | awk '{print $2}')

		echo "Parity mirror ID: $parity_mirror_id"
		rm -f $dump
		$LFS mirror read --mirror-id $parity_mirror_id -o $dump $tf ||
			error "mirror read failed"

		echo "  Checking offset 0 (rs0 p0)..."
		check_parity_dump $dump 0 "no"
		echo "  Checking offset 1M (within rs0 p0)..."
		check_parity_dump $dump $((1024 * 1024)) "no"
		echo "  Checking offset 4M (rs0 p1, same raidset)..."
		check_parity_dump $dump $stripe_size "no"
		echo "  Checking offset 8M (rs1 p0, zeros: $rs1_zeros)..."
		check_parity_dump $dump $((2 * stripe_size)) $rs1_zeros
		echo "  Checking offset 16M (rs2 p0, no data)..."
		check_parity_dump $dump $((4 * stripe_size)) "yes"
		# One stripe set of data: the dump is one RAID0 row
		(( $(stat -c%s $dump) == 6 * stripe_size )) ||
			error "dump size $(stat -c%s $dump) != one RAID0 row"
	done
}
run_test 34c "test that reading past parity data returns zeros"

test_34d() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local dump=$TMP/$tfile.parity_dump
	local stripe_size=$((1024 * 1024))
	local ids off

	stack_trap "rm -f $tf $dump"

	# [0, 3M) -c 2 --ec 1+2: 2 raidsets of 1, p=2, stripe set 2M, so
	# the second row only has raidset 0 in this component. The dump
	# stops at e_end: 3 slots * 2 = 6M, not 2 rows * 2 * 2 = 8M.
	# [3M, EOF) -c 1 --ec 1+1: p=1, one 1M slot for 1M of data.
	# Reading parity stripe 1 of the first component glimpses the
	# whole file, including the second component with p=1.
	$LFS setstripe -E 3M -S 1M -c 2 --ec 1+2 -E eof -S 1M -c 1 --ec 1+1 \
		$tf || error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 conv=fsync ||
		error "write 4M failed"
	$LFS mirror resync $tf || error "resync failed"
	ids=($($LFS getstripe $tf | awk '/lcme_id/ { print $2 }'))
	verify_comp_parity $tf ${ids[2]}
	verify_comp_parity $tf ${ids[3]}
	(( $($LFS getstripe -I${ids[2]} -c $tf) == 4 )) ||
		error "first parity component is not 2 raidsets of p=2"
	(( $($LFS getstripe -I${ids[3]} -c $tf) == 1 )) ||
		error "second parity component is not 1 raidset of p=1"

	$LFS mirror read --mirror-id 2 -o $dump $tf ||
		error "mirror read of a mixed-p parity mirror failed"
	(( $(stat -c%s $dump) == 7 * stripe_size )) ||
		error "dump size $(stat -c%s $dump) != 7M"
	for off in 0 1 2 3 4 5 6; do
		check_parity_dump $dump $((off * stripe_size)) "no"
	done

	# [512K, 3M) -S 1M starts inside a stripe: its 2.5M hold two 1M
	# slots and a 512K one, so the dump is 512K + 2.5M + 1M.
	rm -f $tf $dump
	$LFS setstripe -E 512K -S 512K -c 1 --ec 1+1 -E 3M -S 1M -c 1 --ec 1+1 \
		-E eof -S 1M -c 1 --ec 1+1 $tf || error "setstripe 512K failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 conv=fsync ||
		error "write 4M failed"
	$LFS mirror resync $tf || error "resync failed"
	$LFS mirror read --mirror-id 2 -o $dump $tf ||
		error "mirror read of an unaligned start failed"
	(( $(stat -c%s $dump) == 4 * stripe_size )) ||
		error "dump size $(stat -c%s $dump) != 4M"
	for off in 0 512 1536 2560 3072; do
		check_parity_dump $dump $((off * 1024)) "no"
	done
}
run_test 34d "parity dump stops at e_end and reads a mixed-p mirror"

test_35a() {
	(( $OSTCOUNT >= 8 )) || skip "needs >= 8 OSTs"
	enable_ec

	local td=$DIR/$tdir
	stack_trap "rm -rf $td"

	test_mkdir $td

	stack_trap "clear_failure_domain"
	#
	# Assign failure domains 1,2,3,4 to the OSTs in round robin fashion
	#
	assign_failure_domain 4
	sleep 10

	local domains=$($LFS df -u target,domain | grep OST)
	local FIDX tf count
	for FIDX in $(seq 10); do
		tf=$td/$FIDX
		$LFS setstripe -E -1 -c 2 --ec 2+2 $tf ||
			error "setstripe failed"
		#
		# If each OST is from a unique failure domain we would now have
		# four different OSTs with 4 different values for "ost_index % 4"
		count=$($LFS getstripe $tf | grep l_ost_idx |
			sed -e "s/.*idx: *//" -e "s/,.*//" | while read IDX; do
				echo $((IDX % 4))
			done | sort | uniq | wc -l)

		echo === failure domains picked ===
		$LFS getstripe $tf | grep l_ost_idx |
			sed -e "s/.*idx: *//" -e "s/,.*//" | while read IDX; do
				echo $((IDX % 4 + 1))
			done
		echo Count $count
		(( count == 4 )) || {
			echo "Domains" $domains
			$LFS getstripe $tf
			error "Failure domain was re-used"
		}
	done

	(( MDS1_VERSION >= $(version_code 2.17.59.3) )) || {
		echo "need MDS >= 2.17.59.3 for per raid set domains"
		return 0
	}

	# with -c only the stripes of each raid set need different domains,
	# but the data stripes are still on different OSTs
	local mdts=$(comma_list $(mdts_nodes))
	local qos_old=$(do_facet mds1 \
		"$LCTL get_param -n lod.$FSNAME-*.qos_threshold_rr" | head -n 1)
	local rr i dosts

	stack_trap "do_nodes $mdts \
		'$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=${qos_old%%%}'"
	# both the RR (100) and QoS (0) allocators
	for rr in 100 0; do
		do_nodes $mdts \
			"$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=$rr"
		for ((i = 0; i < 5; i++)); do
			tf=$td/c$rr.$i
			$LFS setstripe -E -1 -c 8 --ec 2+2 $tf ||
				error "setstripe $tf failed"
			# RR leaves out an OST that is still precreating
			# objects, down to 3 of the 4 raid sets as in
			# lod_stripe_count_min(), so check the stripes are
			# unique and in different domains, not their count
			count=$($LFS getstripe -I65537 -c $tf)
			dosts=$(get_osts_by_comp $tf 65537 0 $count)
			(( count >= 6 &&
			   $(sort -u <<< "$dosts" | wc -l) == count )) || {
				$LFS getstripe $tf
				error "$tf $count data OSTs not unique:" $dosts
			}
			check_raidset_fdoms $tf 4
		done
	done

	# with fewer than K+M domains, raid sets of fewer data stripes are
	# used down to 3/4 of K, as for the stripe count of other layouts
	local k

	for rr in 100 0; do
		do_nodes $mdts \
			"$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=$rr"
		tf=$td/k$rr
		$LFS setstripe -E -1 -c 8 --ec 4+1 $tf ||
			error "setstripe $tf 4+1 failed"
		k=$($LFS getstripe --ec-map $tf |
		    awk '/lcme_ec:/ { print $2; exit }')
		[[ "$k" == "3+1" ]] || {
			$LFS getstripe --ec-map $tf
			error "$tf has EC $k, not 3+1"
		}
		check_raidset_fdoms $tf 4
		# a single raid set gets fewer data stripes instead
		$LFS setstripe -E -1 -c 4 --ec 4+1 $tf.one ||
			error "setstripe $tf.one 4+1 failed"
		k=$($LFS getstripe --ec-map $tf.one |
		    awk '/lcme_ec:/ { print $2; exit }')
		[[ "$k" == "3+1" &&
		   $($LFS getstripe -I65537 -c $tf.one) == 3 ]] || {
			$LFS getstripe --ec-map $tf.one
			error "$tf.one has EC $k, not 3+1"
		}
		check_raidset_fdoms $tf.one 4
		# 3 data stripes are one raid set, 2 make the requested 2+2
		$LFS setstripe -E -1 -c 3 --ec 2+2 $tf.two ||
			error "setstripe $tf.two 2+2 failed"
		k=$($LFS getstripe --ec-map $tf.two |
		    awk '/lcme_ec:/ { print $2; exit }')
		[[ "$k" == "2+2" &&
		   $($LFS getstripe -I65537 -c $tf.two) == 2 ]] || {
			$LFS getstripe --ec-map $tf.two
			error "$tf.two has EC $k, not 2+2 with 2 stripes"
		}
		check_raidset_fdoms $tf.two 4
		# 6+2 does not fit 4 domains, so keep the 2 parity stripes in
		# raid sets of 2+2
		if (( MDS1_VERSION < $(version_code 2.17.62) )); then
			$LFS setstripe -E -1 -c 8 --ec 6+2 $tf.short &&
				error "setstripe $tf.short 6+2 worked"
			continue
		fi
		$LFS setstripe -E -1 -c 8 --ec 6+2 $tf.short ||
			error "setstripe $tf.short 6+2 with 4 domains failed"
		k=$($LFS getstripe --ec-map $tf.short |
		    awk '/lcme_ec:/ { print $2; exit }')
		[[ "$k" == "2+2" ]] || {
			$LFS getstripe --ec-map $tf.short
			error "$tf.short has EC $k, not 2+2"
		}
		check_raidset_fdoms $tf.short 4
	done

	# a -c layout is fitted to the active OSTs before it is placed, and
	# its raid sets need 4 domains too
	local ostlast=$(ostname_from_index $((OSTCOUNT - 1)))

	do_nodes $mdts "$LCTL set_param osp.$ostlast-osc-MDT*.active=0"
	stack_trap "do_nodes $mdts \
		'$LCTL set_param osp.$ostlast-osc-MDT*.active=1'"
	for rr in 100 0; do
		do_nodes $mdts \
			"$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=$rr"
		for ((i = 0; i < 5; i++)); do
			tf=$td/s$rr.$i
			$LFS setstripe -E -1 -c $OSTCOUNT --ec 3+1 $tf ||
				error "setstripe $tf failed"
			dosts=$(get_osts_by_comp $tf 65537 0 $OSTCOUNT)
			(( $(wc -w <<< $dosts) < OSTCOUNT &&
			   $(sort -u <<< "$dosts" | wc -l) ==
			   $(wc -w <<< $dosts) )) || {
				$LFS getstripe $tf
				error "$tf data stripes not shrunk:" $dosts
			}
			check_raidset_fdoms $tf 4
		done
	done
	do_nodes $mdts "$LCTL set_param osp.$ostlast-osc-MDT*.active=1"
	wait_osc_import_state mds ost$OSTCOUNT FULL

	# with K=1 each raid set is one data stripe and its parity, so two
	# domains are enough for any number of data stripes
	assign_failure_domain 2
	sleep 10
	for rr in 100 0; do
		do_nodes $mdts \
			"$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=$rr"
		tf=$td/one$rr
		$LFS setstripe -E -1 -c 4 --ec 1+1 $tf ||
			error "setstripe $tf 1+1 with 2 domains failed"
		check_raidset_fdoms $tf 2
	done
}
run_test 35a "test raidset OSTs allocations using failure domains"

test_35b() {
	(( $OSTCOUNT >= 8 )) || skip "needs >= 8 OSTs"
	enable_ec

	local td=$DIR/$tdir
	stack_trap "rm -rf $td"

	test_mkdir $td

	stack_trap "clear_failure_domain"
	#
	# Assign failure domains 1,2,3,4 to the OSTs in round robin fashion
	#
	assign_failure_domain 4
	sleep 10

	local domains=$($LFS df -u target,domain | grep OST)
	local FIDX tf count
	for FIDX in $(seq 10); do
		tf=$td/$FIDX
		$LFS mirror create -N2 -E -1 -S 1M -c 2 $tf ||
			error "mirror create failed"
		#
		# If each OST is from a unique failure domain we would now have
		# four different OSTs with 4 different values for "ost_index % 4"
		count=$($LFS getstripe $tf | grep l_ost_idx |
			sed -e "s/.*idx: *//" -e "s/,.*//" | while read IDX; do
				echo $((IDX % 4))
			done | sort | uniq | wc -l)

		echo === failure domains picked ===
		$LFS getstripe $tf | grep l_ost_idx |
			sed -e "s/.*idx: *//" -e "s/,.*//" | while read IDX; do
				echo $((IDX % 4 + 1))
			done
		echo Count $count
		(( count == 4 )) || {
			echo "Domains" $domains
			$LFS getstripe $tf
			error "Failure domain was re-used"
		}
	done

	(( MDS1_VERSION >= $(version_code 2.17.59.3) )) || {
		echo "need MDS >= 2.17.59.3 for per raid set domains"
		return 0
	}

	# a plain mirror with the same geometry as an EC mirror must not
	# share a domain with its data or parity, so use all 5 domains
	assign_failure_domain 5
	sleep 10 # MDS statfs cache, see clear_failure_domain()

	local -a layouts=("-N -E -1 -c 2 --ec 2+1 -N -E -1 -c 2"
			  "-N -E -1 -c 2 -N -E -1 -c 2 --ec 2+1")
	local i j osts

	for ((j = 0; j < ${#layouts[@]}; j++)); do
		for ((i = 0; i < 10; i++)); do
			tf=$td/m$j.$i
			$LFS setstripe ${layouts[j]} $tf ||
				error "setstripe ${layouts[j]} $tf failed"
			osts=$($LFS getstripe $tf |
			       sed -n 's/.*l_ost_idx: *\([0-9]*\),.*/\1/p')
			(( $(fdom_count 5 $osts) == 5 )) || {
				$LFS getstripe $tf
				error "$tf domain reused:" $osts
			}
		done
	done
}
run_test 35b "test FLR OSTs allocations using failure domains"

test_35c() {
	(( MDS1_VERSION >= $(version_code 2.17.59.3) )) ||
		skip "need MDS >= 2.17.59.3 for failure domain RR balance"
	(( OSTCOUNT >= 6 )) || skip "needs >= 6 OSTs"
	enable_ec

	local td=$DIR/$tdir
	local mdts=$(comma_list $(mdts_nodes))
	local qos_old=$(do_facet mds1 \
		"$LCTL get_param -n lod.$FSNAME-*.qos_threshold_rr" | head -n 1)

	do_nodes $mdts "$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=100"
	stack_trap "do_nodes $mdts \
		'$LCTL set_param lod.$FSNAME-*.qos_threshold_rr=${qos_old%%%}'"

	test_mkdir -i 0 -c 1 $td
	stack_trap "rm -rf $td"

	# domains of different sizes: half of the OSTs in domain 1, and the
	# rest alternating between domains 2 and 3
	stack_trap "clear_failure_domain"
	local ost domain ostname
	local -a fd

	for ((ost = 0; ost < OSTCOUNT; ost++)); do
		fd[ost]=$((ost < OSTCOUNT / 2 ? 1 : ost % 2 + 2))
		ostname=$(ostname_from_index $ost)
		do_facet ost$((ost + 1)) $LCTL set_param -n \
			obdfilter.$ostname.failure_domain=${fd[ost]}
		wait_update_facet client \
			"$LFS df --ost=$ost --output=domain $MOUNT" \
			"${fd[ost]}" || error "OST$ost domain not ${fd[ost]}"
	done
	sleep 10 # MDS statfs cache, see clear_failure_domain()

	# each 2+1 layout needs one OST from every domain
	local nfiles=$((OSTCOUNT * 20))
	local i

	for ((i = 0; i < nfiles; i++)); do
		$LFS setstripe -E -1 -c 2 --ec 2+1 $td/g$i ||
			error "setstripe $td/g$i failed"
	done

	# OSTs in the same domain should have about the same number of
	# objects, and none may be skipped entirely
	local layouts=$($LFS getstripe $td/g*)
	local -a objs

	for ((ost = 0; ost < OSTCOUNT; ost++)); do
		objs[ost]=$(grep -Ec "l_ost_idx: +$ost," <<< "$layouts")
		echo "OST$ost domain ${fd[ost]} has ${objs[ost]} objects"
	done
	for domain in 1 2 3; do
		local min=$nfiles max=0

		for ((ost = 0; ost < OSTCOUNT; ost++)); do
			(( fd[ost] == domain )) || continue
			(( objs[ost] < min )) && min=${objs[ost]}
			(( objs[ost] > max )) && max=${objs[ost]}
		done
		(( min > 0 && max * 4 <= min * 5 )) ||
			error "domain $domain objects min $min max $max"
	done
}
run_test 35c "check RR balance with unequal failure domains"

test_40a() {
	(( $OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs for EC rebuild"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	enable_ec
	local dstripe=$EC_DSTRIPE
	local cstripe=$EC_CSTRIPE
	# Create a simple EC file with data mirror + parity mirror
	$LFS setstripe -E eof -S 1M -c $dstripe --ec $dstripe+$cstripe $tf ||
		error "setstripe --ec $dstripe+$cstripe failed"

	# Write some data to the file
	dd if=/dev/urandom of=$tf bs=1M count=$dstripe || error "dd failed"

	# Copy data to a temp file
	local tmpfile=$(mktemp)
	stack_trap "rm -f $tmpfile"
	dd if=$tf of=$tmpfile bs=1M count=$dstripe ||
		error "copy to $tmpfile failed"

	# Resync to update parity mirror
	$LFS mirror resync $tf || error "mirror resync failed"

	$LFS find --printf "%Lo\n" $tf

	# collect objects
	local ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' |
		tr '\n' ' '))
	local osts=($($LFS getstripe -I${ids[0]} $tf |
		awk '/l_ost_idx:/ { print $5 }' | tr -d "," ))

	# randomly disable 2 OSTs
	local idx1=$((RANDOM % ${#osts[@]}))
	local idx2=$((RANDOM % ${#osts[@]}))
	while (( $idx2 == $idx1 )); do
		idx2=$((RANDOM % ${#osts[@]}))
	done

	cancel_lru_locks osc
	echo "** Disabling OST ${osts[$idx1]}"
	local osc1=$($LCTL dl |
		awk "/OST.*${osts[$idx1]}-osc-[^M]/ {print \$4}")
	$LCTL --device $osc1 deactivate || error "deactivate $osc1 failed"
	stack_trap "$LCTL --device $osc1 activate || true"

	#Verify read still succeeds
	ls -l $tmpfile
	ls -l $tf
	cmp $tmpfile $tf || {
		diff -y --suppress-common-lines <(od -Ax -tx1z $tmpfile) \
			<(od -Ax -tx1z $tf) | head -n 20
		error "data mismatch after OST failure"
	}
	echo "         passed"

	(( cstripe > 1)) || return 0

	cancel_lru_locks osc
	echo "** Disabling OST ${osts[$idx2]}"
	local osc2=$($LCTL dl |
		awk "/OST.*${osts[$idx2]}-osc-[^M]/ {print \$4}")
	$LCTL --device $osc2 deactivate || error "deactivate $osc2 failed"
	stack_trap "$LCTL --device $osc2 activate || true"

	#Verify read still succeeds
	ls -l $tf
	cmp $tmpfile $tf || {
		diff -y --suppress-common-lines <(od -Ax -tx1z $tmpfile) \
			<(od -Ax -tx1z $tf) | head -n 20
		error "data mismatch after OST failure"
	}
	echo "         passed"
}
run_test 40a "test recovery read"

# OBD_FAIL_OST_BRW_READ_BULK is evaluated in tgt_brw_read() on the OSS,
# so fail_loc has to be set on the OST nodes, not the client.
ec_ost_fail_loc() {
	local loc=$1
	local val=${2:-0}

	do_nodes $(osts_nodes) \
		$LCTL set_param -n fail_loc=$loc fail_val=$val > /dev/null
}

# Drop resend_count to 1 so an injected -EIO reaches the LOV layer
# instead of being resent.  0 means "resend forever", so save and
# restore the original rather than assuming a default.
EC_SAVED_RESEND=""
ec_set_resend_count() {
	[[ -n "$EC_SAVED_RESEND" ]] ||
		EC_SAVED_RESEND=$($LCTL get_param -n osc.*.resend_count |
			head -n1)
	$LCTL set_param -n osc.*.resend_count=$1 > /dev/null
}

ec_restore_resend_count() {
	[[ -n "$EC_SAVED_RESEND" ]] || return 0
	$LCTL set_param -n osc.*.resend_count=$EC_SAVED_RESEND > /dev/null
	EC_SAVED_RESEND=""
}

# Simulate OST loss by failing its BRW reads while the OSC stays active,
# so the read really enters CIT_EC_RD reconstruction.  "lctl deactivate"
# would return -EIO before the recovery path and never exercise it.
# In fail_val, 0x10000 means "low bits are an OST index mask".
EC_FAULT_MASK=0
ec_apply_fault() {
	if (( EC_FAULT_MASK == 0 )); then
		ec_ost_fail_loc 0 0
		ec_restore_resend_count
	else
		ec_set_resend_count 1
		ec_ost_fail_loc 0x20f $(( 0x10000 | EC_FAULT_MASK ))
	fi
	# returns non-zero when no unused locks remain; not an error here
	cancel_lru_locks osc || true
}

# Fail an OST by index, pushing the fault-clear onto stack_trap.
ec_deactivate_ost() {
	local ost=$1

	ec_check_fault_index $ost
	EC_FAULT_MASK=$(( EC_FAULT_MASK | (1 << ost) ))
	ec_apply_fault
	stack_trap "EC_FAULT_MASK=\$(( EC_FAULT_MASK & ~(1 << $ost) )); \
		ec_apply_fault"
}

ec_reactivate_ost() {
	local ost=$1

	EC_FAULT_MASK=$(( EC_FAULT_MASK & ~(1 << ost) ))
	ec_apply_fault
}

#
# Inject BRW read failures for EC recovery testing.  Both helpers use
# OBD_FAIL_OST_BRW_READ_BULK (0x20f) and drop resend_count to 1 so an
# injected -EIO reaches the LOV layer instead of being absorbed by the
# OSC.  Each must be paired with its ec_stop_* counterpart (via
# stack_trap or an explicit call).
#
# ec_start_read_fault fails one data OST for as long as the fault is
# armed, which a 4+2 or 2+1 layout can still recover from, so the read
# has to reconstruct from parity.  A one-shot fault (CFS_FAIL_ONCE) does
# not work here: resend_count=1 still permits one OSC resend, and that
# resend lands after the fault has cleared itself, so the read succeeds
# without ever reaching the recovery path.
#
# ec_start_all_reads_fail fails every OST persistently, so the parity
# reads fail too and recovery cannot succeed -- that is what the
# unrecoverable-error tests want.
#
# Use ec_deactivate_ost() when a test needs to name the OSTs itself.
#

# Map data-stripe positions to the OST indices holding them, so a test
# can say "the first and last data stripe" without assuming the
# allocator put the file on OST 0..n.  Index -1 is the last stripe.
# Fails when a wanted stripe shares an OST with a parity object: taking
# that OST out costs two objects rather than one, which would push the
# read past the recovery limit and test something else entirely.
# Usage: ec_data_stripe_osts <file> <stripe>...  -> sets EC_STRIPE_OSTS
EC_STRIPE_OSTS=()
ec_data_stripe_osts() {
	local tf=$1
	local i p

	shift
	ec_classify_osts $tf
	EC_STRIPE_OSTS=()
	for i in "$@"; do
		(( i < 0 )) && i=$(( ${#data_osts[@]} + i ))
		(( i >= 0 && i < ${#data_osts[@]} )) ||
			error "layout has ${#data_osts[@]} data stripes"
		for p in "${parity_osts[@]}"; do
			(( data_osts[i] == p )) &&
				error "data stripe $i shares a parity OST"
		done
		EC_STRIPE_OSTS+=(${data_osts[i]})
	done
}

# Pick the first of the given data stripes whose OST is not also carrying
# parity, and leave it in EC_PICKED_OST.  Stripe order is what matters: a
# file smaller than one raid set holds data on stripe 0 alone, so choosing
# by lowest OST index instead arms the fault on an object the read never
# reaches.  Stripes sharing an OST with a parity object are passed over,
# because failing one costs two objects at once.
# Usage: ec_pick_data_ost <file> [stripe]...   (default: every data stripe)
# Returns non-zero when no candidate is free of parity duty.
EC_PICKED_OST=""
ec_pick_data_ost() {
	local tf=$1
	local stripes=()
	local i p shared

	shift
	ec_classify_osts $tf
	if (( $# > 0 )); then
		stripes=("$@")
	else
		for ((i = 0; i < ${#data_osts[@]}; i++)); do
			stripes+=($i)
		done
	fi

	EC_PICKED_OST=""
	for i in "${stripes[@]}"; do
		(( i >= 0 && i < ${#data_osts[@]} )) || continue
		shared=false
		for p in "${parity_osts[@]}"; do
			(( data_osts[i] == p )) && shared=true && break
		done
		$shared && continue
		EC_PICKED_OST=${data_osts[i]}
		return 0
	done

	return 1
}

# Collect one parity-free OST from every data mirror, so a read cannot be
# served by simply switching to an intact copy.  With several data mirrors
# each holding the whole file, failing a single OST proves nothing: the
# client just reads the other mirror and no reconstruction runs.
# Usage: ec_mirror_victims <file>   -> sets EC_MIRROR_VICTIMS
EC_MIRROR_VICTIMS=()
ec_mirror_victims() {
	local tf=$1
	local comp osts o p shared

	ec_classify_osts $tf
	EC_MIRROR_VICTIMS=()
	for comp in $($LFS getstripe $tf |
		awk '/lcme_id:/ { id = $2 }
		     /lcme_flags:/ { if ($0 !~ /parity/) print id }'); do
		osts=($($LFS getstripe -I$comp $tf |
			awk '/l_ost_idx:/ { print $5 }' | tr -d ","))
		for o in "${osts[@]}"; do
			shared=false
			for p in "${parity_osts[@]}"; do
				(( o == p )) && shared=true && break
			done
			$shared && continue
			EC_MIRROR_VICTIMS+=($o)
			break
		done
	done

	(( ${#EC_MIRROR_VICTIMS[@]} > 0 ))
}

# cfs_fail_index() decodes only bits 0-15 of fail_val in bitmask mode, so a
# mask bit for an OST index >= 16 selects no OST at all: the fault never
# fires and the read succeeds without recovery, which looks exactly like a
# pass.  Fail rather than report success for a fault that was never armed.
ec_check_fault_index() {
	local ost

	for ost in "$@"; do
		(( ost < 16 )) ||
			error "OST index $ost outside fail_val mask (0-15)"
	done
}

# Usage: ec_start_read_fault <file> [ost_index]...
# Defaults to the OST holding the file's first data stripe.  Note this is
# not safe_osts[0]: that array is sorted numerically, so its first element
# is the lowest OST index rather than the OST carrying stripe 0.  A file
# smaller than one raid set has data only on stripe 0, so failing any other
# OST arms a fault the read never reaches.
EC_READ_FAULT_OSTS=()
ec_start_read_fault() {
	local tf=$1
	local mask=0
	local ost

	shift
	if (( $# > 0 )); then
		EC_READ_FAULT_OSTS=("$@")
	else
		ec_pick_data_ost $tf ||
			error "no data OST free of parity duty"
		EC_READ_FAULT_OSTS=($EC_PICKED_OST)
	fi

	ec_check_fault_index "${EC_READ_FAULT_OSTS[@]}"
	for ost in "${EC_READ_FAULT_OSTS[@]}"; do
		mask=$(( mask | (1 << ost) ))
	done

	ec_set_resend_count 1
	ec_ost_fail_loc 0x20f $(( 0x10000 | mask ))
	# cancel_lru_locks forces pages out of the client cache so
	# the next read actually issues a BRW RPC and fires fail_loc.
	# Plain drop_caches is not sufficient: pages from a buffered
	# write remain bulk-pinned for replay until the OST commits
	# the write, and mapping_evict_folio refuses to evict them.
	cancel_lru_locks osc
}

ec_stop_read_fault() {
	EC_READ_FAULT_OSTS=()
	ec_ost_fail_loc 0 0
	ec_restore_resend_count
}

# Read a file with data OSTs failed and compare its md5sum each time.
# Only data OSTs that hold no parity are failed, taken in stripe order,
# so a file smaller than one row still loses the stripe with its data.
#   each: fail every such OST, one at a time
#   one:  fail the first such OST
#   two:  fail the first such OST, then the first two together; only
#         for a layout with at least 2 parity stripes
# Callers push stack_trap "ec_stop_read_fault" themselves.
# Usage: ec_check_degraded <file> <md5sum> <each|one|two>
ec_check_degraded() {
	local tf=$1
	local sum=$2
	local mode=$3
	local osts=()
	local down=()
	local ost got

	ec_classify_osts $tf
	for ost in "${data_osts[@]}"; do
		[[ " ${safe_osts[*]} " == *" $ost "* ]] || continue
		[[ " ${osts[*]} " == *" $ost "* ]] || osts+=($ost)
	done
	(( ${#osts[@]} > 0 )) || error "$tf: no data OST free of parity"
	[[ $mode == each ]] || osts=(${osts[@]:0:2})

	for ost in "${osts[@]}"; do
		ec_start_read_fault $tf $ost
		got=$(md5sum $tf | awk '{print $1}')
		ec_stop_read_fault
		[[ "$got" == "$sum" ]] || error "$tf OST$ost down: $got != $sum"
		down+=($ost)
		[[ $mode == each ]] || break
	done
	echo "  1-down OK on OST ${down[*]}"

	[[ $mode == two ]] || return 0
	(( ${#osts[@]} == 2 )) || error "$tf: need 2 data OSTs free of parity"

	ec_start_read_fault $tf "${osts[@]}"
	got=$(md5sum $tf | awk '{print $1}')
	ec_stop_read_fault
	[[ "$got" == "$sum" ]] ||
		error "$tf OST${osts[0]}+OST${osts[1]} down: $got != $sum"
	echo "  2-down OK on OST ${osts[*]}"
}

# ec_start_all_reads_fail injects a persistent (non-ONCE) fault so every
# subsequent OST BRW_READ bulk fails on every OST.  EC recovery cannot
# succeed because parity reads also hit the fault.  Use this for tests
# that verify unrecoverable error paths (e.g., EIO propagation when too
# many OSTs fail for the parity count to cover).
ec_start_all_reads_fail() {
	ec_set_resend_count 1
	# 0x20f = OBD_FAIL_OST_BRW_READ_BULK, no CFS_FAIL_ONCE bit.
	# fail_val=0 targets all OSTs.  Fires on every BRW_READ until
	# cleared.
	ec_ost_fail_loc 0x20f 0
	cancel_lru_locks osc
}
ec_stop_all_reads_fail() {
	ec_ost_fail_loc 0 0
	ec_restore_resend_count
}

test_40b() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs for 2+1"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"

	dd if=/dev/urandom of=$tf bs=1M count=2 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	local sum1=$(md5sum $tf | awk '{print $1}')

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	local sum2=$(md5sum $tf | awk '{print $1}')
	[[ "$sum1" == "$sum2" ]] ||
		error "data changed after read fault: $sum1 vs $sum2"
}
run_test 40b "test recovery read with 2+1 EC"

test_40c() {
	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs for 2+2"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 2 --ec 2+2 $tf ||
		error "setstripe --ec 2+2 failed"

	dd if=/dev/urandom of=$tf bs=1M count=2 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	local sum1=$(md5sum $tf | awk '{print $1}')

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	local sum2=$(md5sum $tf | awk '{print $1}')
	[[ "$sum1" == "$sum2" ]] ||
		error "data changed after read fault: $sum1 vs $sum2"
}
run_test 40c "test recovery read with 2+2 EC"

test_40d() {
	(( OSTCOUNT >= 5 )) || skip_env "needs >= 5 OSTs for 4+1"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+1 $tf ||
		error "setstripe --ec 4+1 failed"

	dd if=/dev/urandom of=$tf bs=1M count=4 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	local sum1=$(md5sum $tf | awk '{print $1}')

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	local sum2=$(md5sum $tf | awk '{print $1}')
	[[ "$sum1" == "$sum2" ]] ||
		error "data changed after read fault: $sum1 vs $sum2"
}
run_test 40d "test recovery read with 4+1 EC"

test_40e() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs for 1+2"
	enable_ec

	local tf=$DIR/$tfile
	local data_ost par_ost

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 1 --ec 1+2 $tf ||
		error "setstripe --ec 1+2 failed"

	dd if=/dev/urandom of=$tf bs=1M count=2 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	local sum1=$(md5sum $tf | awk '{print $1}')

	# A k == 1 raidset stores a copy of the data stripe as each parity,
	# not an RS codeword.  Fail the data stripe and parity stripe 0 so the
	# read has to be copied back from parity stripe 1: any surviving
	# parity has to be as good as the first one.
	ec_classify_osts $tf
	(( ${#parity_osts[@]} == 2 )) ||
		skip_env "expected 2 parity stripes, got ${#parity_osts[@]}"
	ec_pick_data_ost $tf || skip_env "no data OST free of parity duty"
	data_ost=$EC_PICKED_OST
	par_ost=${parity_osts[0]}

	ec_start_read_fault $tf $data_ost $par_ost
	stack_trap "ec_stop_read_fault"

	local sum2=$(md5sum $tf | awk '{print $1}')
	[[ "$sum1" == "$sum2" ]] ||
		error "data changed after read fault: $sum1 vs $sum2"
}
run_test 40e "test recovery read with 1+2 EC from the second parity"

test_41a() {
	enable_ec

	local tf=$DIR/$tfile
	local ref=$TMP/$tfile.ref
	local k=1024
	local m=1048576
	local row=$((EC_DSTRIPE * m))
	local size=$((4 * row))
	# offset and length of each read: aligned and unaligned reads, and
	# reads spanning several rows (raid sets)
	local reads=(
		"0 $size" "0 $m" "$((3 * m)) $((2 * m))" "$((size - m)) $m"
		"$((2 * m)) $((2 * m))" "$((512 * k)) $((2 * m))"
		"$((1280 * k)) $((2 * m))" "$((64 * k)) $((128 * k))"
		"0 $((2 * row))" "$row $((3 * row))"
		"$((row - 512 * k)) $row"
	)

	stack_trap "rm -f $tf $ref"
	$LFS setstripe -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=$((size / m)) || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	cp $tf $ref || error "cp $ref failed"

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	# Drop the locks before every read: a cached read issues no BRW
	# RPC, so it never hits the fault and reconstructs nothing.
	local r off len exp got
	for r in "${reads[@]}"; do
		read -r off len <<< "$r"
		exp=$(dd if=$ref bs=64K iflag=skip_bytes,count_bytes \
			skip=$off count=$len 2>/dev/null | md5sum)
		cancel_lru_locks osc
		got=$(dd if=$tf bs=64K iflag=skip_bytes,count_bytes \
			skip=$off count=$len 2>/dev/null | md5sum)
		[[ "$exp" == "$got" ]] ||
			error "read $len at $off: ${exp% *} != ${got% *}"
	done
	echo "** aligned, unaligned and multi-row reads match"
}
run_test 41a "EC degraded reads at various offsets and lengths"

test_41d() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local out=$TMP/$tfile.mmap.out
	stack_trap "rm -f $out"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	# $MMAP_CAT does mmap(MAP_PRIVATE|MAP_POPULATE) + write.  This
	# forces the page-fault path (CIT_FAULT), unlike md5sum/cat
	# which use read(2).  Baseline first to confirm mmap returns
	# the same bytes as a plain read before any fault injection.
	$MMAP_CAT $tf > $out || error "mmap_cat baseline failed"
	local sum_mmap=$(md5sum $out | awk '{print $1}')
	local sum_read=$(md5sum $tf | awk '{print $1}')
	[[ "$sum_mmap" == "$sum_read" ]] ||
		error "mmap baseline mismatch: $sum_mmap vs $sum_read"

	# Inject a persistent BRW_READ_BULK failure on the OST holding
	# the first data object so every read of that stripe forces EC
	# recovery via parity.  fail_val = 0x10000 | mask, mask bit i =
	# filesystem OST index i, so the index has to come from the
	# layout -- nothing pins the file's objects to OST 0.
	local ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}'))
	local osts=($($LFS getstripe -I${ids[0]} $tf |
		awk '/l_ost_idx:/ { print $5 }' | tr -d ","))
	local ost=${osts[0]}

	ec_check_fault_index $ost
	ec_set_resend_count 1
	stack_trap "ec_ost_fail_loc 0 0; ec_restore_resend_count"
	#define OBD_FAIL_OST_BRW_READ_BULK 0x20f
	ec_ost_fail_loc 0x20f $(( 0x10000 | (1 << ost) ))
	cancel_lru_locks osc
	sync; echo 3 > /proc/sys/vm/drop_caches

	# CIT_FAULT must route through EC recovery, otherwise the
	# page-fault read returns garbage or kills mmap_cat with
	# SIGBUS (process exits 135).
	$MMAP_CAT $tf > $out
	local rc=$?
	(( rc == 0 )) ||
		error "mmap_cat exited $rc (SIGBUS=135) under OST $ost fault"

	local sum_after=$(md5sum $out | awk '{print $1}')
	[[ "$sum_mmap" == "$sum_after" ]] ||
		error "mmap checksum changed under OST $ost fault:" \
			"$sum_mmap vs $sum_after"

	echo "** mmap read checksum matches with OST $ost persistently failing"
}
run_test 41d "test mmap reads with EC recovery"

test_41e() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file with the default EC layout
	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG failed"

	# Write 8MB of data using Direct I/O
	dd if=/dev/urandom of=$tf bs=1M count=8 oflag=direct ||
		error "dd with direct I/O failed"

	# Resync to update parity
	$LFS mirror resync $tf || error "mirror resync failed"

	# ll_file_io_generic() sets ci_switch_ec_io and restarts a
	# failed DIO read on an EC file as CIT_EC_RD, so O_DIRECT has a
	# recovery path of its own; check it returns the same bytes as
	# the pre-failure read.

	# Get checksum using Direct I/O read
	local sum_before=$(dd if=$tf bs=1M count=8 iflag=direct 2>/dev/null |
		md5sum | awk '{print $1}')

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	# Verify Direct I/O read still works
	local sum_after=$(dd if=$tf bs=1M count=8 iflag=direct 2>/dev/null |
		md5sum | awk '{print $1}')
	[[ "$sum_before" == "$sum_after" ]] ||
		error "Direct I/O read checksum changed:" \
			"$sum_before vs $sum_after"

	echo "** Direct I/O read checksum matches after OST failures"
}
run_test 41e "test Direct I/O reads with recovery"

test_41g() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file with 2+1 -- smaller stripe count
	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"

	dd if=/dev/urandom of=$tf bs=1M count=2 oflag=direct ||
		error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	local sum_before=$(dd if=$tf bs=1M count=2 iflag=direct 2>/dev/null |
		md5sum | awk '{print $1}')

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	local sum_after=$(dd if=$tf bs=1M count=2 iflag=direct 2>/dev/null |
		md5sum | awk '{print $1}')
	[[ "$sum_before" == "$sum_after" ]] ||
		error "DIO recovery with 2+1 EC failed: $sum_before vs" \
			"$sum_after"
}
run_test 41g "test DIO recovery with 2+1 EC"

test_41h() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG failed"

	# Write 16MB with DIO -- spans multiple raid sets
	dd if=/dev/urandom of=$tf bs=1M count=16 oflag=direct ||
		error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	local sum_before=$(dd if=$tf bs=1M count=16 iflag=direct \
		2>/dev/null | md5sum | awk '{print $1}')

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	local sum_after=$(dd if=$tf bs=1M count=16 iflag=direct \
		2>/dev/null | md5sum | awk '{print $1}')
	[[ "$sum_before" == "$sum_after" ]] ||
		error "DIO multi-raidset recovery failed: $sum_before vs" \
			"$sum_after"
}
run_test 41h "test DIO recovery spanning multiple raid sets"

test_41i() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG failed"

	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	# Verify buffered recovery works first
	local sum_before=$(md5sum $tf | awk '{print $1}')
	ec_start_read_fault $tf
	local sum_buffered=$(md5sum $tf | awk '{print $1}')
	ec_stop_read_fault
	[[ "$sum_before" == "$sum_buffered" ]] ||
		error "buffered recovery failed: $sum_before vs" \
			"$sum_buffered"

	# Now try the same file with DIO
	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	echo 3 > /proc/sys/vm/drop_caches
	local sum_dio=$(dd if=$tf bs=1M count=8 iflag=direct 2>/dev/null |
		md5sum | awk '{print $1}')
	[[ "$sum_before" == "$sum_dio" ]] ||
		error "buffered recovery works but DIO fails:" \
			"$sum_before vs $sum_dio"
}
run_test 41i "test DIO vs buffered recovery on same file"

test_41j() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec
	which aiocp || skip_env "no aiocp installed"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local tmp=$DIR/$tfile.aio

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	dd if=/dev/urandom of=$tf bs=1M count=8 oflag=direct ||
		error "dd write failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	# Baseline: AIO read without faults
	touch $tmp
	aiocp -a $PAGE_SIZE -b 1M -s 8M -f O_DIRECT $tf $tmp ||
		error "aiocp baseline failed"
	local sum_before=$(md5sum $tmp | awk '{print $1}')
	rm -f $tmp

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"
	echo 3 > /proc/sys/vm/drop_caches

	# AIO read during recovery
	touch $tmp
	aiocp -a $PAGE_SIZE -b 1M -s 8M -f O_DIRECT $tf $tmp ||
		error "aiocp with fault failed"
	# $tmp is on Lustre as well, so clear the fault before reading it
	# back: otherwise the verification read is itself taken through the
	# faulted OSTs and a mismatch says nothing about $tf.  The
	# stack_trap above still covers the error paths.
	ec_stop_read_fault
	local sum_after=$(md5sum $tmp | awk '{print $1}')
	rm -f $tmp

	[[ "$sum_before" == "$sum_after" ]] ||
		error "AIO read checksum changed: $sum_before vs $sum_after"
}
run_test 41j "test AIO reads with EC recovery"

test_41k() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec
	which aiocp || skip_env "no aiocp installed"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local tmp=$DIR/$tfile.aio

	# 2+1 EC -- smaller stripe count
	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"

	dd if=/dev/urandom of=$tf bs=1M count=2 oflag=direct ||
		error "dd write failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	touch $tmp
	aiocp -a $PAGE_SIZE -b 1M -s 2M -f O_DIRECT $tf $tmp ||
		error "aiocp baseline failed"
	local sum_before=$(md5sum $tmp | awk '{print $1}')
	rm -f $tmp

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"
	echo 3 > /proc/sys/vm/drop_caches

	touch $tmp
	aiocp -a $PAGE_SIZE -b 1M -s 2M -f O_DIRECT $tf $tmp ||
		error "aiocp with fault failed"
	# clear the fault before checksumming the copy, which is on Lustre
	ec_stop_read_fault
	local sum_after=$(md5sum $tmp | awk '{print $1}')
	rm -f $tmp

	[[ "$sum_before" == "$sum_after" ]] ||
		error "AIO 2+1 checksum changed: $sum_before vs $sum_after"
}
run_test 41k "test AIO recovery with 2+1 EC"

test_41l() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec
	which aiocp || skip_env "no aiocp installed"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local tmp=$DIR/$tfile.aio

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	# 16MB spans multiple raid sets
	dd if=/dev/urandom of=$tf bs=1M count=16 oflag=direct ||
		error "dd write failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	touch $tmp
	aiocp -a $PAGE_SIZE -b 1M -s 16M -f O_DIRECT $tf $tmp ||
		error "aiocp baseline failed"
	local sum_before=$(md5sum $tmp | awk '{print $1}')
	rm -f $tmp

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"
	echo 3 > /proc/sys/vm/drop_caches

	touch $tmp
	aiocp -a $PAGE_SIZE -b 1M -s 16M -f O_DIRECT $tf $tmp ||
		error "aiocp multi-raidset failed"
	# clear the fault before checksumming the copy, which is on Lustre
	ec_stop_read_fault
	local sum_after=$(md5sum $tmp | awk '{print $1}')
	rm -f $tmp

	[[ "$sum_before" == "$sum_after" ]] ||
		error "AIO multi-raidset checksum changed: $sum_before vs" \
			"$sum_after"
}
run_test 41l "test AIO recovery spanning multiple raid sets"

test_41m() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec
	which aiocp || skip_env "no aiocp installed"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local tmp=$DIR/$tfile.aio

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	# Large block size -- single AIO covers full file
	touch $tmp
	aiocp -a $PAGE_SIZE -b 8M -s 8M -f O_DIRECT $tf $tmp ||
		error "aiocp baseline failed"
	local sum_before=$(md5sum $tmp | awk '{print $1}')
	rm -f $tmp

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"
	echo 3 > /proc/sys/vm/drop_caches

	touch $tmp
	aiocp -a $PAGE_SIZE -b 8M -s 8M -f O_DIRECT $tf $tmp ||
		error "aiocp large block failed"
	# clear the fault before checksumming the copy, which is on Lustre
	ec_stop_read_fault
	local sum_after=$(md5sum $tmp | awk '{print $1}')
	rm -f $tmp

	[[ "$sum_before" == "$sum_after" ]] ||
		error "AIO large block checksum changed: $sum_before vs" \
			"$sum_after"
}
run_test 41m "test AIO recovery with large block size"

test_41n() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec
	which aiocp || skip_env "no aiocp installed"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local tmp=$DIR/$tfile.aio

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	# Verify buffered and sync DIO recovery work first
	local sum_before=$(md5sum $tf | awk '{print $1}')

	ec_start_read_fault $tf
	local sum_buffered=$(md5sum $tf | awk '{print $1}')
	ec_stop_read_fault
	[[ "$sum_before" == "$sum_buffered" ]] ||
		error "buffered recovery failed: $sum_before vs" \
			"$sum_buffered"

	# Now try AIO on the same file
	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"
	echo 3 > /proc/sys/vm/drop_caches

	touch $tmp
	aiocp -a $PAGE_SIZE -b 1M -s 8M -f O_DIRECT $tf $tmp ||
		error "aiocp with fault failed"
	# clear the fault before checksumming the copy, which is on Lustre
	ec_stop_read_fault
	local sum_aio=$(md5sum $tmp | awk '{print $1}')
	rm -f $tmp

	[[ "$sum_before" == "$sum_aio" ]] ||
		error "buffered works but AIO fails: $sum_before vs" \
			"$sum_aio"
}
run_test 41n "test AIO vs buffered recovery on same file"

test_41p() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec
	which aiocp || skip_env "no aiocp installed"

	local tf=$DIR/$tfile
	local tmp=$TMP/$tfile.aio
	local ostname osc

	stack_trap "rm -f $tf $tmp"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 oflag=direct ||
		error "dd write failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	local sum_before=$(md5sum $tf | awk '{print $1}')

	ec_data_stripe_osts $tf 1
	ostname=$(ostname_from_index ${EC_STRIPE_OSTS[0]} $DIR)
	osc=$(get_clientosc_proc_path $ostname)
	cancel_lru_locks osc
	$LCTL set_param osc.$osc.active=0 ||
		error "deactivate $ostname failed"
	stack_trap "$LCTL set_param osc.$osc.active=1"

	# The first stripe queues DIO before the inactive second stripe.
	touch $tmp
	aiocp -a $PAGE_SIZE -b 8M -s 8M -f O_DIRECT $tf $tmp ||
		error "AIO read with inactive stripe failed"
	local sum_after=$(md5sum $tmp | awk '{print $1}')

	[[ "$sum_before" == "$sum_after" ]] ||
		error "AIO inactive stripe checksum: $sum_before vs $sum_after"
}
run_test 41p "test AIO recovery with an inactive later stripe"

test_41q() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	remote_ost_nodsh && skip "remote OST with nodsh"
	remote_ost || skip_env "client and OST fail_loc need separate nodes"
	enable_ec
	which aiocp || skip_env "no aiocp installed"

	local tf=$DIR/$tfile
	local tmp=$TMP/$tfile.aio
	local id ost

	stack_trap "rm -f $tf $tmp"
	# The preferred plain mirror is read first, so the first pass of
	# the read is not on an EC component.
	$LFS setstripe -N -E eof -S 1M -c 2 --flags=prefer \
		-N -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe plain + EC mirrors failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 oflag=direct ||
		error "dd write failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	local sum_before=$(md5sum $tf | awk '{print $1}')

	id=$($LFS getstripe $tf | awk '/lcme_id/ { print $2; exit }')
	ost=$($LFS getstripe -I$id $tf | awk '/l_ost_idx:/ { print $5; exit }')
	ost=${ost%,}
	ec_check_fault_index $ost
	ec_set_resend_count 1
	stack_trap "ec_ost_fail_loc 0 0; ec_restore_resend_count"
	#define OBD_FAIL_OST_BRW_READ_BULK 0x20f
	ec_ost_fail_loc 0x20f $(( 0x10000 | (1 << ost) ))
	cancel_lru_locks osc

	# Queue the failing first stripe, then restart the read at the
	# second stripe, which moves it to the EC mirror.
	#define OBD_FAIL_LLITE_LOST_LAYOUT 0x1407
	stack_trap "$LCTL set_param fail_loc=0"
	$LCTL set_param fail_loc=0xa0001407 fail_val=1
	touch $tmp
	if aiocp -a $PAGE_SIZE -b 8M -s 8M -f O_DIRECT $tf $tmp; then
		local sum_after=$(md5sum $tmp | awk '{print $1}')

		[[ "$sum_before" == "$sum_after" ]] ||
			error "AIO read returned wrong data:" \
				"$sum_before vs $sum_after"
	else
		echo "AIO read failed, as sync DIO does"
	fi
}
run_test 41q "test AIO read error on a plain mirror of an EC file"

test_42a() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file with the default EC layout, 1M stripe size
	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG failed"

	# Write file smaller than one stripe (512K with 1M stripe)
	# This tests if recovery works when file doesn't span all data OSTs
	dd if=/dev/urandom of=$tf bs=512K count=1 || error "dd failed"

	# Resync to update parity
	$LFS mirror resync $tf || error "mirror resync failed"

	# Get checksum before failure
	local sum1=$(md5sum $tf | awk '{print $1}')

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	# Verify read still succeeds
	local sum2=$(md5sum $tf | awk '{print $1}')
	[[ "$sum1" == "$sum2" ]] ||
		error "data changed after OST failure: $sum1 vs $sum2"
	echo "** File smaller than stripe size: recovery successful"
}
run_test 42a "test recovery with file smaller than stripe size"

test_42d() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create PFL file with EC - two components with different extents
	# Component 1: [0, EC_DSTRIPE M] (one raid set), default EC layout
	# Component 2: [EC_DSTRIPE M, EOF], default EC layout
	$LFS setstripe -E ${EC_DSTRIPE}M -S 1M -c $EC_DSTRIPE $EC_ARG \
		-E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe with PFL failed"

	# Write data that spans the component boundary:
	# EC_DSTRIPE MiB in first component, 2M in second component
	dd if=/dev/urandom of=$tf bs=1M count=$((EC_DSTRIPE + 2)) ||
		error "dd failed"

	# Resync to update parity
	$LFS mirror resync $tf || error "mirror resync failed"

	# Get checksums before failure
	local sum_full=$(md5sum $tf | awk '{print $1}')
	# Read from first component only (0 to EC_DSTRIPE MiB)
	local sum_comp1=$(dd if=$tf bs=1M count=$EC_DSTRIPE 2>/dev/null |
		md5sum | awk '{print $1}')
	# Read from second component only (the last 2M)
	local sum_comp2=$(dd if=$tf bs=1M skip=$EC_DSTRIPE count=2 \
		2>/dev/null | md5sum | awk '{print $1}')
	# Read spanning the boundary, from the middle of the first
	# component to EOF
	local half=$((EC_DSTRIPE / 2))
	local span=$((EC_DSTRIPE + 2 - half))
	local sum_span=$(dd if=$tf bs=1M skip=$half count=$span \
		2>/dev/null | md5sum | awk '{print $1}')

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	# Verify all reads still succeed
	local sum_full_after=$(md5sum $tf | awk '{print $1}')
	[[ "$sum_full" == "$sum_full_after" ]] ||
		error "full file checksum changed: $sum_full vs $sum_full_after"

	# Each per-component read needs its own lock cancellation, or it is
	# served from the cache the full-file read just filled and never
	# reaches the faulted OST.
	cancel_lru_locks osc
	local sum_comp1_after=$(dd if=$tf bs=1M count=$EC_DSTRIPE 2>/dev/null |
		md5sum | awk '{print $1}')
	[[ "$sum_comp1" == "$sum_comp1_after" ]] ||
		error "component 1 checksum changed: $sum_comp1 vs" \
			"$sum_comp1_after"

	cancel_lru_locks osc
	local sum_comp2_after=$(dd if=$tf bs=1M skip=$EC_DSTRIPE count=2 \
		2>/dev/null | md5sum | awk '{print $1}')
	[[ "$sum_comp2" == "$sum_comp2_after" ]] ||
		error "component 2 checksum changed: $sum_comp2 vs" \
			"$sum_comp2_after"

	cancel_lru_locks osc
	local sum_span_after=$(dd if=$tf bs=1M skip=$half count=$span \
		2>/dev/null | md5sum | awk '{print $1}')
	[[ "$sum_span" == "$sum_span_after" ]] ||
		error "boundary-spanning checksum changed: $sum_span vs" \
			"$sum_span_after"

	echo "** PFL component boundary recovery successful"
}
run_test 42d "test recovery at PFL component boundaries"

test_43a() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file with the default EC layout
	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG failed"

	# Write 8MB of data
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd failed"

	# Resync to update parity
	$LFS mirror resync $tf || error "mirror resync failed"

	# Get checksum before failure
	local sum_before=$(md5sum $tf | awk '{print $1}')

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	# Verify read still succeeds with 1 OST failure
	local sum_after=$(md5sum $tf | awk '{print $1}')
	[[ "$sum_before" == "$sum_after" ]] ||
		error "checksum changed after single OST failure: $sum_before" \
			"vs $sum_after"

	echo "** Single OST failure recovery successful"
}
run_test 43a "test recovery with single data OST failure"

test_44a() {
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG failed"

	dd if=/dev/urandom of=$tf bs=1M count=8 conv=fsync ||
		error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	# Fail every OST read persistently: EC cannot recover.
	ec_start_all_reads_fail
	stack_trap "ec_stop_all_reads_fail"

	# Verify read returns EIO (not corrupt data or crash)
	dd if=$tf of=/dev/null bs=1M 2>&1 | grep -q "Input/output error" ||
		error "Read should return EIO when all reads fail"
	echo "** Read correctly returned -EIO"

	# Clear faults and verify file is accessible again
	ec_stop_all_reads_fail
	cancel_lru_locks osc
	dd if=$tf of=/dev/null bs=1M 2>/dev/null ||
		error "File should be readable after faults cleared"

	echo "** Error handling verified: -EIO returned, file accessible" \
		"after clear"
}
run_test 44a "test error handling with too many OST failures"

test_45a() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	(( CLIENT_VERSION >= $(version_code 2.17.62) )) ||
		skip "client older than 2.17.62 cannot rebuild a lost object"

	local tf=$DIR/$tfile
	local ref=$TMP/$tfile.ref
	local ost

	enable_ec
	stack_trap "rm -f $tf $ref"

	$LFS setstripe -E eof -c 2 -S 1M --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"
	dd if=/dev/urandom of=$ref bs=1M count=4 2>/dev/null ||
		error "create $ref failed"
	cp $ref $tf || error "copy to $tf failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	# the client unpacks the layout again only for a new inode
	remount_client $MOUNT || error "remount $MOUNT failed"

	# as for a dummy slot that LFSCK leaves for a lost object
	ost=$($LFS getstripe -I65537 -i $tf)
	#define OBD_FAIL_MAKE_LOVEA_HOLE 0x1406
	$LCTL set_param fail_loc=0x1406 fail_val=$((ost + 1))
	stack_trap "$LCTL set_param fail_loc=0 fail_val=0"
	cmp $ref $tf || error "read with no object on OST $ost failed"
	$LCTL set_param fail_loc=0 fail_val=0
	remount_client $MOUNT || error "remount $MOUNT failed"
	cmp $ref $tf || error "read with all objects failed"
}
run_test 45a "EC read rebuilds a data stripe that has no object"

test_46d() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create PFL file with mixed stripe sizes:
	# Component 1: [0, 4M] with 1M stripe
	# Component 2: [4M, EOF] with 4M stripe
	$LFS setstripe -E 4M -S 1M -c 4 --ec 4+2 \
		-E eof -S 4M -c 4 --ec 4+2 $tf ||
		error "setstripe with mixed stripe sizes failed"

	# Write 12MB of data spanning both components
	dd if=/dev/urandom of=$tf bs=1M count=12 || error "dd failed"

	# Resync to update parity
	$LFS mirror resync $tf || error "mirror resync failed"

	# Get checksums for different regions
	local sum_full=$(md5sum $tf | awk '{print $1}')
	local sum_comp1=$(dd if=$tf bs=1M count=4 2>/dev/null |
		md5sum | awk '{print $1}')
	local sum_comp2=$(dd if=$tf bs=1M skip=4 count=8 2>/dev/null |
		md5sum | awk '{print $1}')

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	# Verify all reads succeed
	local sum_full_after=$(md5sum $tf | awk '{print $1}')
	[[ "$sum_full" == "$sum_full_after" ]] ||
		error "Mixed stripe full recovery failed"

	# Without cancelling locks these re-reads come from the page cache
	# the full-file read filled and never issue a BRW RPC.
	cancel_lru_locks osc
	local sum_comp1_after=$(dd if=$tf bs=1M count=4 2>/dev/null |
		md5sum | awk '{print $1}')
	[[ "$sum_comp1" == "$sum_comp1_after" ]] ||
		error "Mixed stripe comp1 recovery failed"

	cancel_lru_locks osc
	local sum_comp2_after=$(dd if=$tf bs=1M skip=4 count=8 2>/dev/null |
		md5sum | awk '{print $1}')
	[[ "$sum_comp2" == "$sum_comp2_after" ]] ||
		error "Mixed stripe comp2 recovery failed"

	echo "** Mixed stripe sizes recovery successful"
}
run_test 46d "test EC recovery with mixed stripe sizes in PFL layout"

test_47b() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create PFL file with EC and non-EC components:
	# Component 1: [0, 4M] RAID0 (no EC)
	# Component 2: [4M, EOF] with 4+2 EC
	$LFS setstripe -E 4M -S 1M -c 4 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe with EC and non-EC components failed"

	dd if=/dev/urandom of=$tf bs=1M count=16 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	local sum_comp2=$(dd if=$tf bs=1M skip=4 count=12 2>/dev/null |
		md5sum | awk '{print $1}')

	# ec_classify_osts() lumps every non-parity component into
	# data_osts with comp1 first, so data stripe 4 is the EC
	# component's first stripe.  Failing one of comp1's plain RAID0
	# OSTs instead would leave the 4M-16M read below untouched and its
	# comparison true no matter what recovery does.
	ec_data_stripe_osts $tf 4
	ec_start_read_fault $tf "${EC_STRIPE_OSTS[@]}"
	stack_trap "ec_stop_read_fault"

	# EC component should recover via parity
	local sum_comp2_after=$(dd if=$tf bs=1M skip=4 count=12 \
		2>/dev/null | md5sum | awk '{print $1}')
	[[ "$sum_comp2" == "$sum_comp2_after" ]] ||
		error "EC recovery failed: $sum_comp2 vs $sum_comp2_after"
	echo "** EC+non-EC mixed layout recovery successful"
}
run_test 47b "test EC recovery with EC and non-EC components in PFL"

test_48a() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file with 4+2 configuration
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	# Write data
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd failed"

	# Get checksum before any failures
	local sum_before=$(md5sum $tf | awk '{print $1}')

	# Intentionally DO NOT resync - parity is stale
	echo "** Skipping resync - parity remains stale"

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	# Parity was never computed, so EC cannot reconstruct the failed
	# stripe.  Either outcome is acceptable -- the read returns the
	# original bytes, or it fails -- but handing back silently wrong
	# data would be a corruption bug, so assert against it.
	local out=$TMP/$tfile.stale
	stack_trap "rm -f $out"

	if dd if=$tf of=$out bs=1M 2>/dev/null; then
		local sum_after=$(md5sum $out | awk '{print $1}')

		[[ "$sum_before" == "$sum_after" ]] ||
			error "stale-parity read returned wrong data:" \
				"$sum_before vs $sum_after"
		echo "** Read with stale parity returned correct data"
	else
		echo "** Read with stale parity failed, as expected"
	fi
}
run_test 48a "test recovery behavior with stale parity"

test_48b() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create PFL file with two EC components to allow partial resync
	# Component 1: [0, 16M] with 4+2 EC
	# Component 2: [16M, EOF] with 4+2 EC
	$LFS setstripe -E 16M -S 1M -c 4 --ec 4+2 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe for partial resync test failed"

	# Write 32MB spanning both components
	dd if=/dev/urandom of=$tf bs=1M count=32 || error "dd failed"

	# Get checksums for both halves
	local sum_first=$(dd if=$tf bs=1M count=16 2>/dev/null |
		md5sum | awk '{print $1}')
	local sum_second=$(dd if=$tf bs=1M skip=16 count=16 2>/dev/null |
		md5sum | awk '{print $1}')

	# Resync the whole file.  A component-qualified resync is not
	# available here, so both components are brought up to date.
	# Use mirror resync with component ID
	local ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' |
		tr '\n' ' '))
	echo "** Component IDs: ${ids[*]}"
	echo "** Resyncing the file (component ${ids[0]} included)"

	# Full resync then write to second half to make it stale
	$LFS mirror resync $tf || error "mirror resync failed"

	# Overwrite second half to make its parity stale
	dd if=/dev/urandom of=$tf bs=1M seek=16 count=16 conv=notrunc ||
		error "overwrite second half failed"

	# Update checksum for second half after overwrite
	sum_second=$(dd if=$tf bs=1M skip=16 count=16 2>/dev/null |
		md5sum | awk '{print $1}')

	# Now first half has valid parity, second half has stale parity
	echo "** First half: valid parity, Second half: stale parity"

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	# First half should recover correctly (valid parity)
	local sum_first_after=$(dd if=$tf bs=1M count=16 2>/dev/null |
		md5sum | awk '{print $1}')
	[[ "$sum_first" == "$sum_first_after" ]] ||
		error "First half recovery failed: $sum_first vs" \
			"$sum_first_after"
	echo "** First half (valid parity) recovery successful"

	# The second half's parity is stale, so recovery there may fail;
	# what it must not do is return data that differs from what was
	# written.
	local out=$TMP/$tfile.second
	stack_trap "rm -f $out"

	if dd if=$tf of=$out bs=1M skip=16 count=16 2>/dev/null; then
		local sum_second_after=$(md5sum $out | awk '{print $1}')

		[[ "$sum_second" == "$sum_second_after" ]] ||
			error "second half returned wrong data:" \
				"$sum_second vs $sum_second_after"
		echo "** Second half (stale parity) returned correct data"
	else
		echo "** Second half read failed, as expected with stale parity"
	fi
}
run_test 48b "test recovery with partially stale parity"

test_48c() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file with 4+2 configuration
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	# Write initial data
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "initial dd failed"

	# Resync to have valid parity
	$LFS mirror resync $tf || error "mirror resync failed"

	# Get checksum of synced data
	local sum_synced=$(md5sum $tf | awk '{print $1}')
	echo "** Initial data synced, checksum: $sum_synced"

	# Overwrite part of the file WITHOUT resyncing
	# This makes parity stale for the overwritten region
	dd if=/dev/urandom of=$tf bs=1M seek=2 count=4 conv=notrunc ||
		error "overwrite dd failed"

	# Get new checksum after overwrite
	local sum_overwritten=$(md5sum $tf | awk '{print $1}')
	echo "** After overwrite (no resync), checksum: $sum_overwritten"

	# DO NOT resync - parity is now stale for overwritten region
	echo "** Skipping resync after overwrite - parity is stale"

	ec_start_read_fault $tf
	stack_trap "ec_stop_read_fault"

	# Parity still covers the pre-overwrite contents, so recovery of
	# the overwritten range may fail.  Returning the stale, pre-
	# overwrite bytes would be worse than failing: it is a silent
	# rollback of an acknowledged write.
	local out=$TMP/$tfile.overwritten
	local rc=0

	stack_trap "rm -f $out"
	dd if=$tf of=$out bs=1M 2>/dev/null || rc=$?

	if (( rc == 0 )); then
		local sum_after=$(md5sum $out | awk '{print $1}')

		[[ "$sum_synced" != "$sum_after" ]] ||
			error "recovery returned pre-overwrite data"
		[[ "$sum_overwritten" == "$sum_after" ]] ||
			error "recovery returned wrong data:" \
				"$sum_overwritten vs $sum_after"
		echo "** Read after overwrite returned correct data"
	else
		echo "** Read with stale parity failed, as expected"
	fi

	# LCME_FL_STALE is per component, so the overwrite above stales the
	# whole parity mirror and the branch taken there is not guaranteed.
	# Resync and repeat: with parity up to date the degraded read must
	# succeed and return the post-overwrite bytes.  That is the check
	# that can actually fail.
	ec_stop_read_fault
	$LFS mirror resync $tf || error "resync after overwrite failed"

	ec_start_read_fault $tf
	dd if=$tf of=$out bs=1M 2>/dev/null ||
		error "degraded read failed after resync"

	local sum_resynced=$(md5sum $out | awk '{print $1}')

	[[ "$sum_overwritten" == "$sum_resynced" ]] ||
		error "recovery after resync returned wrong data:" \
			"$sum_overwritten vs $sum_resynced"
	echo "** Recovery after resync returned the overwritten data"
}
run_test 48c "test recovery after overwrite without resync"

test_49a() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	dd if=/dev/urandom of=$tf bs=1M count=32 ||
		error "dd failed"

	$LFS mirror resync $tf || error "mirror resync failed"

	local sum_expected=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"

	echo "** Concurrent reads: Disabling OSTs" \
		"${safe_osts[0]} and ${safe_osts[1]}"
	ec_deactivate_ost ${safe_osts[0]}
	ec_deactivate_ost ${safe_osts[1]}

	cancel_lru_locks osc

	# concurrent readers stress EC recovery page-cache serialization
	local pids=()
	local i
	for i in 1 2 3 4; do
		md5sum $tf > $TMP/ec_read_${i}_$tfile 2>&1 &
		pids+=($!)
	done
	stack_trap "rm -f $TMP/ec_read_*_$tfile"

	local failures=0
	for i in 1 2 3 4; do
		local out=$TMP/ec_read_${i}_$tfile
		wait ${pids[$((i-1))]}
		local rc=$?
		if (( rc != 0 )); then
			echo "Reader $i: process failed (exit $rc)"
			[[ -s $out ]] && echo "Reader $i output:" &&
				sed 's/^/  /' $out
			failures=$((failures + 1))
			continue
		fi
		local sum
		sum=$(awk '{print $1}' $out)
		if [[ "$sum_expected" != "$sum" ]]; then
			echo "Reader $i: $sum != $sum_expected"
			[[ -s $out ]] && echo "Reader $i output:" &&
				sed 's/^/  /' $out
			failures=$((failures + 1))
		fi
	done
	(( failures == 0 )) ||
		error "$failures of 4 concurrent readers failed"

	echo "** All 4 concurrent reads succeeded"
}
run_test 49a "test concurrent reads during EC recovery"

test_49b() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local tf_other=$DIR/${tfile}_other

	# Create EC file with 4+2 configuration
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	# Write data
	dd if=/dev/urandom of=$tf bs=1M count=32 ||
		error "dd failed"

	# Resync parity
	$LFS mirror resync $tf || error "mirror resync failed"

	# Get checksum
	local sum_expected=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"

	# Pre-allocate other files on a parity OST
	# (which stays active during test)
	local active_ost=${parity_osts[0]}
	local i
	for i in 1 2 3; do
		$LFS setstripe -c 1 -i $active_ost \
			${tf_other}_$i ||
			error "setstripe ${tf_other}_$i"
		dd if=/dev/urandom of=${tf_other}_$i \
			bs=1M count=1 2>/dev/null ||
			error "pre-write ${tf_other}_$i"
	done
	stack_trap "rm -f ${tf_other}_*"

	echo "** Write during recovery: Disabling" \
		"OSTs ${safe_osts[0]} and ${safe_osts[1]}"
	ec_deactivate_ost ${safe_osts[0]}
	ec_deactivate_ost ${safe_osts[1]}

	# Start recovery read in background
	local read_result=$TMP/read_result_$$
	stack_trap "rm -f $read_result"
	cancel_lru_locks osc
	md5sum $tf > $read_result 2>&1 &
	local read_pid=$!
	echo "** Started recovery read (PID $read_pid)"

	# Overwrite the pre-allocated files while
	# EC recovery is in progress
	local write_ok=true
	for i in 1 2 3; do
		dd if=/dev/urandom of=${tf_other}_$i \
			bs=1M count=4 2>/dev/null ||
			write_ok=false
	done

	# Wait for recovery read
	if ! wait $read_pid; then
		error "Recovery read failed"
	fi

	local sum_got=$(awk '{print $1}' $read_result)
	[[ "$sum_expected" == "$sum_got" ]] ||
		error "Recovery read got wrong data:" \
			"$sum_got vs $sum_expected"

	$write_ok ||
		error "Writes to other files failed"

	for i in 1 2 3; do
		local sz=$(stat -c %s ${tf_other}_$i)
		(( sz == 4 * 1048576 )) ||
			error "${tf_other}_$i: $sz != 4M"
	done

	echo "** Recovery read and concurrent writes OK"
}
run_test 49b "test writes to other files during EC recovery"

test_49c() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Create EC file with 4+2 configuration
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	dd if=/dev/urandom of=$tf bs=1M count=32 ||
		error "dd failed"
	$LFS mirror resync $tf ||
		error "initial mirror resync failed"

	local sum_expected=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"

	# A resync only does work when a component is stale.  $tf was just
	# resynced, so resyncing it again would fall through to the verify
	# path and the concurrent resync this test is named for would never
	# happen.  Give it a second file whose parity really is stale.
	local tf2=$DIR/$tfile.stale

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf2 ||
		error "setstripe $tf2 failed"
	dd if=/dev/urandom of=$tf2 bs=1M count=8 || error "dd $tf2 failed"
	$LFS mirror resync $tf2 || error "resync $tf2 failed"
	dd if=/dev/urandom of=$tf2 bs=1M seek=2 count=4 conv=notrunc ||
		error "overwrite $tf2 failed"
	stack_trap "rm -f $tf2"

	echo "** Resync during recovery: Disabling" \
		"OSTs ${safe_osts[0]} and ${safe_osts[1]}"
	ec_deactivate_ost ${safe_osts[0]}
	ec_deactivate_ost ${safe_osts[1]}
	cancel_lru_locks osc

	# Start recovery read in background
	local read_result=$TMP/resync_read_result_$$
	stack_trap "rm -f $read_result"
	md5sum $tf > $read_result 2>&1 &
	local read_pid=$!
	echo "** Started recovery read (PID $read_pid)"

	# Simultaneously resync the stale file.  It may fail with OSTs
	# down; what matters is that it runs concurrently with the
	# recovery read and neither wedges the other.
	echo "** Attempting mirror resync during recovery..."
	$LFS mirror resync $tf2 2>/dev/null &&
		echo "** Resync succeeded" ||
		echo "** Resync failed (expected with OSTs down)"

	# Two failed OSTs is within a 4+2 layout's tolerance, so the read
	# has to succeed with the right data whether or not the competing
	# resync got anywhere.
	wait $read_pid || error "recovery read failed during resync"

	local sum_got=$(awk '{print $1}' $read_result)

	[[ "$sum_expected" == "$sum_got" ]] ||
		error "recovery read got wrong data: $sum_got vs $sum_expected"
	echo "** Recovery read succeeded"

	echo "** Resync during recovery: no deadlock"
}
run_test 49c "test mirror resync during EC recovery"

test_49d() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	dd if=/dev/urandom of=$tf bs=1M count=64 ||
		error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	local sum_expected=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"

	echo "** OST reactivation: Disabling" \
		"OSTs ${safe_osts[0]} and ${safe_osts[1]}"
	ec_deactivate_ost ${safe_osts[0]}
	ec_deactivate_ost ${safe_osts[1]}
	cancel_lru_locks osc

	# Start recovery read in background
	local read_result=$TMP/reactivate_read_result_$$
	stack_trap "rm -f $read_result"
	md5sum $tf > $read_result 2>&1 &
	local read_pid=$!
	echo "** Started recovery read (PID $read_pid)"

	# Brief delay then reactivate OSTs mid-read
	sleep 0.5
	echo "** Reactivating OSTs during read..."
	ec_reactivate_ost ${safe_osts[0]}
	ec_reactivate_ost ${safe_osts[1]}
	echo "** OSTs reactivated"

	# Wait for read to complete
	if ! wait $read_pid; then
		error "Recovery read failed after reactivation"
	fi

	local sum_got=$(awk '{print $1}' $read_result)
	[[ "$sum_expected" == "$sum_got" ]] ||
		error "Read got wrong data:" \
			"$sum_got vs $sum_expected"

	echo "** OST reactivation during recovery OK"
}
run_test 49d "test OST reactivation during EC recovery"

test_49e() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# two 2+1 raid sets per row, read 2MB (one raid set) at a time
	$LFS setstripe -E eof -S 1M -c 4 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"
	dd if=/dev/urandom of=$tf bs=1M count=64 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	local sums=($(md5sum < $tf | awk '{ print $1 }')
		    $(dd if=$tf bs=2M skip=1 status=none | md5sum |
		      awk '{ print $1 }'))

	# Stop the OSTs of the second data stripe in each raid set.  A down
	# OST that is not deactivated passes iter_init but fails the lock
	# enqueue, and an EC read of the other raid set resets its shared
	# stripe state to LSS_OK while a reader of this raid set holds no
	# lock on it (LU-12669).
	ec_data_stripe_osts $tf 1 3
	# cancel the locks while the OSTs can still be reached
	cancel_lru_locks osc

	local ost

	for ost in ${EC_STRIPE_OSTS[@]}; do
		local facet=ost$((ost + 1))

		stop $facet || error "stop $facet failed"
		stack_trap "start $facet $(ostdevname $((ost + 1))) \
			$OST_MOUNT_OPTS; wait_recovery_complete $facet; \
			wait_osc_import_ready client $facet"
	done
	for ost in ${EC_STRIPE_OSTS[@]}; do
		wait_osc_import_state client ost$((ost + 1)) "\(DISCONN\|IDLE\)"
	done

	# concurrent readers offset by one raid set, so they read different
	# raid sets of the same row at the same time
	local pass

	stack_trap "rm -f $TMP/ec_read_*_$tfile"
	for pass in {1..10}; do
		local pids=()
		local i

		for i in {0..3}; do
			dd if=$tf bs=2M skip=$((i % 2)) status=none | md5sum \
				> $TMP/ec_read_${i}_$tfile &
			pids+=($!)
		done
		for i in {0..3}; do
			local want=${sums[i % 2]}
			local sum

			wait ${pids[i]} || error "pass $pass reader $i failed"
			sum=$(awk '{ print $1 }' $TMP/ec_read_${i}_$tfile)
			[[ $sum == $want ]] ||
				error "pass $pass reader $i: $sum != $want"
		done
		drop_client_cache
	done
}
run_test 49e "concurrent EC reads with stopped OSTs (no deactivation)"

ec_osc_read_rpcs() {
	$LCTL get_param -n osc.*.stats |
		awk '/^read_bytes/ { sum += $2 } END { print sum + 0 }'
}

test_49f() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local tf2=$DIR2/$tfile

	if ! is_mounted $MOUNT2; then
		mkdir -p $MOUNT2
		mount_client $MOUNT2 || error "mount_client $MOUNT2 failed"
		stack_trap "umount_client $MOUNT2"
	fi
	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	local sum=$(md5sum < $tf)

	# stop the OST of stripe 0, so an mmap read faults its pages first
	ec_classify_osts $tf
	local ost=${data_osts[0]}
	[[ " ${safe_osts[*]} " == *" $ost "* ]] ||
		skip_env "stripe 0 OST$ost also holds parity"
	local facet=ost$((ost + 1))
	local osc=$(ostname_from_index $ost)-osc-$($LFS getname -i $MOUNT)

	cancel_lru_locks osc
	stop $facet || error "stop $facet failed"
	stack_trap "facet_up $facet || {
		start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS;
		wait_recovery_complete $facet; }"
	wait_osc_import_state client $facet "\(DISCONN\|IDLE\)"

	# the first read rebuilds the stripe under a placeholder lock
	local sum1=$(md5sum < $tf)
	[[ "$sum1" == "$sum" ]] || error "degraded read '$sum1' != '$sum'"
	local locks=$($LCTL get_param -n ldlm.namespaces.$osc.lock_count)
	(( locks > 0 )) || error "no placeholder lock on $osc"

	# the second read is served from the page cache
	local rpcs=$(ec_osc_read_rpcs)
	sum1=$(md5sum < $tf)
	[[ "$sum1" == "$sum" ]] || error "cached read '$sum1' != '$sum'"
	rpcs=$(( $(ec_osc_read_rpcs) - rpcs ))
	(( rpcs == 0 )) || error "cached read sent $rpcs read RPCs"

	# map the file now, as an open after the write refreshes the layout
	local out=$TMP/$tfile.mmap
	python3 -c '
import hashlib, mmap, signal, sys
f = open(sys.argv[1], "rb")
m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGUSR1])
print("mapped", flush=True)
signal.sigwait([signal.SIGUSR1])
print(hashlib.md5(m[:]).hexdigest(), flush=True)' $tf > $out &
	local pid=$!
	stack_trap "kill $pid 2> /dev/null || true; rm -f $out"
	local i
	for ((i = 0; i < 20; i++)); do
		grep -q mapped $out && break
		sleep 0.5
	done
	grep -q mapped $out || error "mmap of $tf failed"

	# the placeholder is not replayed, and stays over OST recovery
	start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS ||
		error "start $facet failed"
	wait_recovery_complete $facet
	wait_osc_import_state client $facet FULL
	locks=$($LCTL get_param -n ldlm.namespaces.$osc.lock_count)
	(( locks > 0 )) || error "placeholder lock on $osc lost in recovery"

	# The OST does not know the placeholder, so a write from $MOUNT2 is
	# only seen on $MOUNT because it stales the parity and so revokes the
	# layout lock, after which mmap and read must not use the old pages.
	# A read of $tf before the write would take a server lock, and its
	# cancel would discard the old pages anyway.
	dd if=/dev/urandom of=$tf2 bs=1M count=8 conv=notrunc ||
		error "dd $tf2 failed"
	locks=$($LCTL get_param -n ldlm.namespaces.$osc.lock_count)
	(( locks == 0 )) || error "placeholder lock on $osc kept after write"
	$LFS mirror resync $tf2 || error "mirror resync $tf2 failed"
	sum=$(md5sum < $tf2)
	kill -USR1 $pid
	wait $pid || error "mmap read of $tf failed"
	sum1=$(tail -n 1 $out)
	[[ "$sum1" == "${sum%% *}" ]] ||
		error "mmap after write '$sum1' != '${sum%% *}'"
	sum1=$(md5sum < $tf)
	[[ "$sum1" == "$sum" ]] || error "read after write '$sum1' != '$sum'"
}
run_test 49f "keep reconstructed EC pages cached under placeholder"

test_49g() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	which python3 > /dev/null || skip_env "needs python3"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	local sum=$(md5sum < $tf)

	ec_data_stripe_osts $tf 0
	local osc=$(ostname_from_index ${EC_STRIPE_OSTS[0]})
	osc=$osc-osc-$($LFS getname -i $MOUNT)

	cancel_lru_locks osc
	$LCTL --device $osc deactivate || error "deactivate $osc failed"
	stack_trap "$LCTL --device $osc activate || true"

	# a read fault on the inactive OSC got -EIO, so SIGBUS, before it
	# could rebuild the page from parity
	local got

	got=$(python3 -c '
import hashlib, mmap, sys
f = open(sys.argv[1], "rb")
m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
print(hashlib.md5(m[:]).hexdigest() + "  -")' $tf)

	(( $? == 0 )) || error "mmap read of $tf failed"
	[[ "$got" == "$sum" ]] || error "mmap read '$got' != '$sum'"
}
run_test 49g "mmap read of an EC file with a deactivated OST"

test_49h() {
	enable_ec

	local tf=$DIR/$tfile
	local sum got ost facet

	stack_trap "rm -f $tf"
	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=16 || error "dd $tf failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	sum=$(md5sum < $tf)
	ost=$($LFS getstripe $tf | awk '/l_ost_idx:/ { print $5 }' |
		head -n1 | tr -d ',')
	facet=ost$((ost + 1))

	# stop the OST of stripe 0, as for an OSS failover
	cancel_lru_locks osc
	stop $facet || error "stop $facet failed"
	stack_trap "facet_up $facet || \
		start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS"
	wait_osc_import_state client $facet "\(DISCONN\|IDLE\)"

	local fast_read=$($LCTL get_param -n llite.*.fast_read | head -n1)
	local start fr

	stack_trap "$LCTL set_param -n llite.*.fast_read=$fast_read"
	# page faults rebuild the stripe from parity, as read() does,
	# rather than wait for the OST, also without the fast fault path
	for fr in 1 0; do
		$LCTL set_param -n llite.*.fast_read=$fr
		echo 1 > /proc/sys/vm/drop_caches
		start=$SECONDS
		got=$(timeout 60 $MMAP_CAT $tf | md5sum)
		(( SECONDS - start < 30 )) ||
			error "fast_read=$fr: mmap took $((SECONDS - start))s"
		[[ "$got" == "$sum" ]] ||
			error "fast_read=$fr: mmap read $got != $sum"
	done

	start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS ||
		error "start $facet failed"
	wait_recovery_complete $facet
}
run_test 49h "mmap read with a stopped EC data OST"

test_50a() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local tf2=$DIR2/$tfile

	# Setup second mount
	# check_and_setup_lustre() already mounts $MOUNT2 when the
	# session sets MOUNT_2; only tear down a mount this test made.
	if ! is_mounted $MOUNT2; then
		mkdir -p $MOUNT2
		mount_client $MOUNT2 || error "mount_client $MOUNT2 failed"
		stack_trap "umount_client $MOUNT2"
	fi

	# Create EC file with 4+2 configuration
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	# Write data
	dd if=/dev/urandom of=$tf bs=1M count=16 || error "dd failed"

	# Resync parity
	$LFS mirror resync $tf || error "mirror resync failed"

	# Get expected checksum
	local sum_expected=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"
	echo "** Multi-mount test: Disabling OSTs ${safe_osts[0]} and" \
		"${safe_osts[1]}"

	ec_deactivate_ost ${safe_osts[0]}
	ec_deactivate_ost ${safe_osts[1]}
	cancel_lru_locks osc

	# Both mounts read simultaneously
	local result_dir=$TMP/multi_mount_$$
	mkdir -p $result_dir
	stack_trap "rm -rf $result_dir"

	md5sum $tf > $result_dir/mount1 2>&1 &
	local pid1=$!
	md5sum $tf2 > $result_dir/mount2 2>&1 &
	local pid2=$!

	echo "** Started readers on both mounts: PIDs $pid1, $pid2"

	wait $pid1 || error "Mount1 read failed"
	wait $pid2 || error "Mount2 read failed"

	# Verify both got correct data
	local sum1=$(awk '{print $1}' $result_dir/mount1)
	local sum2=$(awk '{print $1}' $result_dir/mount2)

	[[ "$sum_expected" == "$sum1" ]] ||
		error "Mount1 got wrong data: $sum1 vs $sum_expected"
	[[ "$sum_expected" == "$sum2" ]] ||
		error "Mount2 got wrong data: $sum2 vs $sum_expected"
	[[ "$sum1" == "$sum2" ]] ||
		error "Mounts got different data: $sum1 vs $sum2"

	echo "** Both mounts read identical correct data during recovery"
}
run_test 50a "test both mounts read same EC file during recovery"

test_50b() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local tf2=$DIR2/$tfile

	# Setup second mount
	# check_and_setup_lustre() already mounts $MOUNT2 when the
	# session sets MOUNT_2; only tear down a mount this test made.
	if ! is_mounted $MOUNT2; then
		mkdir -p $MOUNT2
		mount_client $MOUNT2 || error "mount_client $MOUNT2 failed"
		stack_trap "umount_client $MOUNT2"
	fi

	# Create EC file with 4+2 configuration
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	# Write data
	dd if=/dev/urandom of=$tf bs=1M count=32 || error "dd failed"

	# Resync parity
	$LFS mirror resync $tf || error "mirror resync failed"

	# Get checksums for different regions
	local sum_first=$(dd if=$tf bs=1M count=8 2>/dev/null |
		md5sum | awk '{print $1}')
	local sum_middle=$(dd if=$tf bs=1M skip=12 count=8 2>/dev/null |
		md5sum | awk '{print $1}')
	local sum_last=$(dd if=$tf bs=1M skip=24 count=8 2>/dev/null |
		md5sum | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"
	echo "** Interleaved reads: Disabling OSTs ${safe_osts[0]} and" \
		"${safe_osts[1]}"

	ec_deactivate_ost ${safe_osts[0]}
	ec_deactivate_ost ${safe_osts[1]}
	cancel_lru_locks osc

	# Interleaved reads from different offsets
	# Mount1 reads first 8M, Mount2 reads middle 8M, then swap
	local result_dir=$TMP/interleaved_$$
	mkdir -p $result_dir
	stack_trap "rm -rf $result_dir"

	# Round 1: Mount1 reads first, Mount2 reads middle
	dd if=$tf bs=1M count=8 2>/dev/null |
		md5sum > $result_dir/m1_first &
	local pid1=$!
	dd if=$tf2 bs=1M skip=12 count=8 2>/dev/null |
		md5sum > $result_dir/m2_middle &
	local pid2=$!

	wait $pid1 || error "Mount1 first region read failed"
	wait $pid2 || error "Mount2 middle region read failed"

	# Round 2: Mount1 reads last, Mount2 reads first
	dd if=$tf bs=1M skip=24 count=8 2>/dev/null |
		md5sum > $result_dir/m1_last &
	pid1=$!
	dd if=$tf2 bs=1M count=8 2>/dev/null |
		md5sum > $result_dir/m2_first &
	pid2=$!

	wait $pid1 || error "Mount1 last region read failed"
	wait $pid2 || error "Mount2 first region read failed"

	# Verify all reads got correct data
	local got
	got=$(awk '{print $1}' $result_dir/m1_first)
	[[ "$sum_first" == "$got" ]] ||
		error "Mount1 first region wrong: $got vs $sum_first"

	got=$(awk '{print $1}' $result_dir/m2_middle)
	[[ "$sum_middle" == "$got" ]] ||
		error "Mount2 middle region wrong: $got vs $sum_middle"

	got=$(awk '{print $1}' $result_dir/m1_last)
	[[ "$sum_last" == "$got" ]] ||
		error "Mount1 last region wrong: $got vs $sum_last"

	got=$(awk '{print $1}' $result_dir/m2_first)
	[[ "$sum_first" == "$got" ]] ||
		error "Mount2 first region wrong: $got vs $sum_first"

	echo "** Interleaved reads from both mounts successful"
}
run_test 50b "test interleaved partial reads from both mounts during recovery"

test_51a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Single-component 3+1 EC with 6 data stripes.
	# ec_split_stripes(6, 3) → k0=3, n0=2:
	#   2 stripe sets of 3 stripes per RAID set.
	# swidth = 6 * 1M = 6M.
	# RAID set 0: [0, 6M)
	#   SS0: stripes 0,1,2 → [0, 3M)
	#   SS1: stripes 3,4,5 → [3M, 6M)
	# RAID set 1: [6M, 12M)
	#   SS0: stripes 0,1,2 → [6M, 9M)
	#   SS1: stripes 3,4,5 → [9M, 12M)
	#
	# Test EOF at 4 positions:
	#  2M: inside RS0/SS0 (partial first stripe set)
	#  5M: inside RS0/SS1 (partial second stripe set)
	#  8M: inside RS1/SS0 (second RAID set, first SS)
	# 11M: inside RS1/SS1 (second RAID set, second SS)
	local sizes="2 5 8 11"
	local labels=(
		"RS0/SS0"
		"RS0/SS1"
		"RS1/SS0"
		"RS1/SS1"
	)

	local idx=0
	local sz
	for sz in $sizes; do
		echo "** EOF at ${sz}M (${labels[$idx]})"

		rm -f $tf
		$LFS setstripe -E eof -S 1M -c 6 --ec 3+1 \
			$tf ||
			error "setstripe failed for ${sz}M test"

		dd if=/dev/urandom of=$tf bs=1M count=$sz ||
			error "dd ${sz}M failed"

		$LFS mirror resync $tf ||
			error "resync failed for ${sz}M test"

		local sum=$(md5sum $tf | awk '{print $1}')

		# Collect parity and data OSTs to find
		# safe OSTs (data-only, not reused for
		# parity)
		local ids=($($LFS getstripe $tf |
			awk '/lcme_id/{print $2}'))
		local parity_osts=()
		local data_osts=()
		local id flags osts
		for id in "${ids[@]}"; do
			flags=$($LFS getstripe -I$id $tf |
				awk '/lcme_flags:/{print $2}')
			osts=($($LFS getstripe -I$id $tf |
				awk '/l_ost_idx:/{print $5}' |
				tr -d ","))
			if [[ "$flags" == *parity* ]]; then
				parity_osts+=("${osts[@]}")
			elif (( ${#data_osts[@]} == 0 )); then
				data_osts=("${osts[@]}")
			fi
		done

		local safe=()
		local o p safe_flag
		for o in "${data_osts[@]}"; do
			safe_flag=true
			for p in "${parity_osts[@]}"; do
				(( o == p )) &&
					safe_flag=false && break
			done
			$safe_flag && safe+=($o)
		done

		(( ${#safe[@]} >= 1 )) ||
			skip_env "no safe data OSTs for ${sz}M"
		local ost1=${safe[0]}
		echo "** Disabling data OST $ost1"

		ec_deactivate_ost $ost1

		local sum_after=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost1

		[[ "$sum" == "$sum_after" ]] ||
			error "EOF ${sz}M ${labels[$idx]}:"\
				" md5 $sum != $sum_after"

		echo "** EOF at ${sz}M (${labels[$idx]}) OK"
		((idx++))
	done
}
run_test 51a "test EC recovery with EOF inside RAID / stripe sets"

test_51b() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local out=$TMP/$tfile.tail

	stack_trap "rm -f $tf $out"
	# [8M, 9M) is on stripe 0 alone, so with its OST deactivated the
	# file's KMS ends short of 9M, at most at 8M
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=9 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	local want=$(dd if=$tf bs=1M skip=8 status=none | md5sum)

	ec_data_stripe_osts $tf 0
	local osc=$(ostname_from_index ${EC_STRIPE_OSTS[0]})
	osc=$osc-osc-$($LFS getname -i $MOUNT)

	cancel_lru_locks osc
	$LCTL --device $osc deactivate || error "deactivate $osc failed"
	stack_trap "$LCTL --device $osc activate || true"
	stack_trap "$LCTL set_param fail_loc=0 fail_val=0"

	# Pause the EC read of [8M, 9M) after it has the file size from
	# the MDT (0x1441), or after it raised i_size for its copy-out
	# (0x1442), while a read inside the KMS writes that KMS to i_size.
	# The EC read used to stop at the KMS and return no data (LU-12669).
	local fl

	for fl in 0x1441 0x1442; do
		cancel_lru_locks osc
		#define OBD_FAIL_LLITE_EC_RD_SIZE_PAUSE	0x1441
		#define OBD_FAIL_LLITE_EC_RD_COPY_PAUSE	0x1442
		$LCTL set_param fail_loc=$((0x80000000 | fl)) fail_val=3
		dd if=$tf of=$out bs=1M skip=8 count=1 iflag=direct \
			status=none &
		local pid=$!

		sleep 1
		dd if=$tf of=/dev/null bs=4k skip=$((5 * 256)) count=1 \
			iflag=direct status=none || error "read at 5M failed"
		wait $pid || error "fail_loc $fl: EC read of [8M, 9M) failed"
		$LCTL set_param fail_loc=0 fail_val=0

		local got=$(md5sum < $out)
		local bytes=$(stat -c %s $out)

		[[ "$got" == "$want" ]] ||
			error "fail_loc $fl: read $bytes bytes, $got != $want"
	done
}
run_test 51b "EC read at end of file not cut short by a concurrent read"

test_51c() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local cache_mb=64

	stack_trap "rm -f $tf"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 $tf failed"
	# the lost stripe is a quarter of the file: twice the page cache
	dd if=/dev/urandom of=$tf bs=1M count=$((cache_mb * 8)) ||
		error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	local sum=$(md5sum < $tf)

	ec_classify_osts $tf
	local ost=${data_osts[0]}
	[[ " ${safe_osts[*]} " == *" $ost "* ]] ||
		skip_env "stripe 0 OST$ost also holds parity"
	local osc=$(ostname_from_index $ost)-osc-$($LFS getname -i $MOUNT)

	local max_cached_mb=$($LCTL get_param llite.*.max_cached_mb |
			      awk '/^max_cached_mb/ { print $2 }')
	stack_trap "$LCTL set_param -n llite.*.max_cached_mb=$max_cached_mb"
	$LCTL set_param -n llite.*.max_cached_mb=$cache_mb

	# deactivate, so the lost stripe's pages are rebuilt without any
	# read RPC (a failed RPC would put them in the LRU list)
	cancel_lru_locks osc
	$LCTL --device $osc deactivate || error "deactivate $osc failed"
	stack_trap "$LCTL --device $osc activate || true"

	# Rebuilt pages used to stay busy until their lock was cancelled,
	# so this read waited for page cache space forever (LU-12669).
	local sum1=$(timeout -s KILL 300 dd if=$tf bs=4M iflag=direct \
		     status=none | md5sum)
	[[ "$sum1" == "$sum" ]] || error "degraded read '$sum1' != '$sum'"

	local busy=$($LCTL get_param -n osc.$osc.osc_cached_mb |
		     awk '/^busy_cnt:/ { print $2 }')
	(( busy == 0 )) || error "$busy rebuilt pages still busy on $osc"
}
run_test 51c "rebuilt EC pages do not pin the page cache"

test_52b() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 4+2 EC: pcount=2, so 3 data OSTs down = unrecoverable
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum_before=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 3 )) ||
		skip_env "not enough safe data OSTs (${#safe_osts[@]})"

	echo "** Over-degradation: disabling 3 data OSTs:" \
		"${safe_osts[0]}, ${safe_osts[1]}," \
		"${safe_osts[2]}"

	ec_deactivate_ost ${safe_osts[0]}
	ec_deactivate_ost ${safe_osts[1]}
	ec_deactivate_ost ${safe_osts[2]}
	cancel_lru_locks osc

	# Read must fail: 3 lost data stripes exceed the pcount=2 parity
	# capacity, so there is nothing left to reconstruct from and an
	# error is the only correct answer.  Handing back bytes at all is
	# silent corruption, and handing back the original content means
	# the fault never took effect.  md5sum runs on its own here rather
	# than in a pipeline, so rc is md5sum's status and not awk's.
	local out sum_after rc=0

	out=$(md5sum $tf 2>/dev/null) || rc=$?
	sum_after=$(echo "$out" | awk '{print $1}')

	if (( rc == 0 )); then
		[[ "$sum_before" != "$sum_after" ]] ||
			error "over-degradation returned the original data," \
				"so failing 3 of 4 data OSTs had no effect"
		error "over-degradation returned data ($sum_after) instead" \
			"of an error with 3 of 4 data OSTs down"
	fi
	echo "** Over-degradation correctly returned read error (rc=$rc)"
}
run_test 52b "test EC over-degradation (pcount+1 data OSTs down)"

test_52c() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 4+2 EC: lose 1 data + 1 parity. Still recoverable
	# since 1 parity remains for the 1 lost data stripe.
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum_before=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "not enough safe data OSTs"
	(( ${#parity_osts[@]} >= 1 )) ||
		skip_env "no parity OSTs found"

	# Pick one safe data OST and one parity OST
	local data_victim=${safe_osts[0]}
	# Find a parity OST that's not also a data OST
	local par_victim=""
	local p o in_data
	for p in "${parity_osts[@]}"; do
		in_data=false
		for o in "${data_osts[@]}"; do
			(( p == o )) &&
				in_data=true && break
		done
		if ! $in_data; then
			par_victim=$p
			break
		fi
	done
	[[ -n "$par_victim" ]] ||
		skip_env "no parity-only OST found"

	echo "** Mixed failure: disabling data" \
		"OST$data_victim + parity OST$par_victim"

	ec_deactivate_ost $data_victim
	ec_deactivate_ost $par_victim
	cancel_lru_locks osc

	# With 4+2, losing 1 data + 1 parity = 2 failures
	# total, within pcount tolerance. The remaining
	# parity stripe provides enough data to recover
	# the single lost data stripe.
	local sum_after=$(md5sum $tf | awk '{print $1}')
	[[ "$sum_before" == "$sum_after" ]] ||
		error "mixed parity+data failure recovery" \
			"failed: $sum_before vs $sum_after"

	echo "** Mixed parity+data failure recovery passed"
}
run_test 52c "test EC recovery with mixed parity and data OST failure"

test_53a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Single-component 3+1 EC with 6 data stripes.
	# swidth = 6M. Write 12M (2 full RAID sets).
	# Then read from various non-zero offsets with
	# one data OST down, forcing EC recovery with
	# crw_pos != 0.
	$LFS setstripe -E eof -S 1M -c 6 --ec 3+1 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=12 ||
		error "dd failed"
	$LFS mirror resync $tf || error "resync failed"

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"
	local victim=${safe_osts[0]}

	# Offsets to test (in 1M blocks):
	#  1M: start of stripe 1 in RS0/SS0
	#  3M: start of SS1 in RS0
	#  5M: start of stripe 5 in RS0/SS1
	#  6M: exact RAID set boundary (RS1 start)
	#  7M: start of stripe 1 of the second row, RS1/SS0
	# 10M: start of stripe 4 of the second row, RS1/SS1
	local offsets="1 3 5 6 7 10"

	local off
	for off in $offsets; do
		local remain=$((12 - off))

		# Get reference read from healthy file
		local ref=$(dd if=$tf bs=1M skip=$off \
			count=$remain 2>/dev/null | md5sum |
			awk '{print $1}')

		echo "** offset=${off}M count=${remain}M"

		ec_deactivate_ost $victim
		cancel_lru_locks osc

		local got=$(dd if=$tf bs=1M skip=$off \
			count=$remain 2>/dev/null | md5sum |
			awk '{print $1}')

		ec_reactivate_ost $victim

		[[ "$ref" == "$got" ]] ||
			error "offset ${off}M: $ref != $got"
	done
}
run_test 53a "test EC recovery with non-zero read offsets"

# Client-side OSC device name for OST index $1 under osc.* (never the
# MDT-side osc-MDT0000 devices).
ec_client_osc() {
	local ost=$1

	printf "osc.%s-OST%04x-osc-[^M][^D][^T]*" $FSNAME $ost
}

# Value of one key of osc.*.slow_read_stats for OST $1; keys are
# slow_read_pct, slow_read_min_ms, slow_until_ms, backoff, soft_timeouts,
# or a size such as 4K for its smoothed latency.
ec_slow_read_stat() {
	local ost=$1
	local key=$2

	$LCTL get_param -n $(ec_client_osc $ost).slow_read_stats |
		awk -v k="$key:" '$1 == k {
			v = $2 == "{" ? $4 : $2; sub(",", "", v); print v }'
}

# Number of read RPCs the client has sent to OST $1.
ec_ost_read_rpcs() {
	local ost=$1

	$LCTL get_param -n $(ec_client_osc $ost).stats |
		awk '$1 == "read_bytes" { print $2 }'
}

# Bytes the client has read from OST $1; an abandoned read adds none.
ec_osc_read_bytes() {
	local ost=$1

	$LCTL get_param -n $(ec_client_osc $ost).stats |
		awk '$1 == "read_bytes" { print $7 }'
}

ec_ms_now() {
	date +%s%3N
}

# Turn readahead off for the test, so one 4K read is one 1-page RPC and
# a read of a live stripe never drags the dead one in through readahead.
ec_readahead_off() {
	local ra=$($LCTL get_param -n llite.*.max_read_ahead_mb | head -1)

	$LCTL set_param llite.*.max_read_ahead_mb=0 > /dev/null
	stack_trap "$LCTL set_param llite.*.max_read_ahead_mb=$ra > /dev/null"
}

# Set slow_read_pct on every client OSC for the test.
ec_slow_read_pct() {
	local old=$($LCTL get_param -n \
		osc.*OST*-osc-[^M][^D][^T]*.slow_read_pct | head -1)

	$LCTL set_param osc.*OST*-osc-[^M][^D][^T]*.slow_read_pct=$1 \
		> /dev/null || error "cannot set slow_read_pct=$1"
	stack_trap "$LCTL set_param \
		osc.*OST*-osc-[^M][^D][^T]*.slow_read_pct=$old > /dev/null"
}

# Keep the import of OST $1 from going IDLE, so stopping the OST moves
# it to DISCONN instead of leaving it IDLE (which reads as healthy).
ec_no_idle() {
	local ost=$1
	local osc=$(ec_client_osc $ost)
	local old=$($LCTL get_param -n $osc.idle_timeout)

	$LCTL set_param $osc.idle_timeout=0 > /dev/null
	stack_trap "$LCTL set_param $osc.idle_timeout=$old > /dev/null"
}

# Stop the OST holding data stripe 0, register its restart, and wait
# for the client import to leave FULL.  Sets facet in the caller.
ec_54_stop_ost() {
	local ost=$1

	facet=ost$((ost + 1))
	stop $facet || error "stop $facet failed"
	stack_trap "facet_up $facet || \
		start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS; \
		wait_recovery_complete $facet; \
		wait_osc_import_ready client $facet"
	wait_osc_import_state client $facet "\(DISCONN\|CONNECTING\)"
}

# 4M file, 2+1 EC with 1M stripes: byte 0 is data stripe 0 and byte 1M
# is data stripe 1, chunks alternate.  Parity resynced.  Sets tf,
# data_osts[] and parity_osts[] in the caller and leaves the cache cold.
# $1 is optional setstripe options for one 1-stripe component before
# the EC one.
ec_54_setup() {
	(( OSTCOUNT >= 4 )) || skip "need >= 4 OSTs"
	enable_ec

	tf=$DIR/$tfile
	stack_trap "rm -f $tf"
	$LFS setstripe $1 -E -1 -S ${2:-1M} -c 2 --ec 2+1 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "write failed"
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"

	ec_classify_osts $tf
	# leave out the first component and its parity, listed first
	if [[ -n "$1" ]]; then
		data_osts=("${data_osts[@]:1}")
		parity_osts=("${parity_osts[@]:1}")
	fi
	(( ${#data_osts[@]} == 2 && ${#parity_osts[@]} == 1 )) ||
		error "layout: data=${data_osts[*]} parity=${parity_osts[*]}"
	(( parity_osts[0] != data_osts[0] &&
	   parity_osts[0] != data_osts[1] )) ||
		error "parity shares OST ${parity_osts[0]} with a data stripe"
	echo "data stripes on OST ${data_osts[*]}, parity on ${parity_osts[0]}"

	# averages, marks and counters persist per OSC since mount: start clean
	$LCTL set_param osc.*OST*-osc-[^M][^D][^T]*.slow_read_stats=0 \
		> /dev/null || error "cannot clear slow_read_stats"

	# Drop pages only.  The DLM locks from the write stay, so the size
	# is known and no read needs a glimpse; a glimpse would wait for a
	# stopped OST.
	sync; echo 3 > /proc/sys/vm/drop_caches
}

# Read one 4K block at block index $2 of $1 into $3, buffered unless $4
# is "direct".  Leaves the elapsed milliseconds in EC_READ_MS.  Not a
# subshell function on purpose: error() must end the test, and a
# command substitution would swallow it.
EC_READ_MS=0
ec_54_read_block() {
	local tf=$1
	local blk=$2
	local out=$3
	local mode=${4:-buffered}
	local iflag=""
	local t0

	[[ $mode == direct ]] && iflag="iflag=direct"
	t0=$(ec_ms_now)
	dd if=$tf of=$out bs=4k count=1 skip=$blk $iflag 2> /dev/null ||
		error "$mode read of block $blk failed"
	EC_READ_MS=$(( $(ec_ms_now) - t0 ))
}

# Arm a fail_loc on the OSS serving OST $1 only.  ec_ost_fail_loc() arms
# every OSS and CFS_FAIL_ONCE is consumed per node, so on a multi-OSS
# cluster the reconstruction's own first read would trip it.
ec_ost_fail_loc_on() {
	local ost=$1
	local loc=$2
	local val=${3:-0}

	do_facet ost$((ost + 1)) \
		$LCTL set_param -n fail_loc=$loc fail_val=$val > /dev/null
}

# Poll "$1" every 200 ms for up to $3 seconds until its output is "$2".
# wait_update() polls once a second, too slow for an import state that
# lasts only a few seconds.
ec_wait_output() {
	local cmd=$1
	local want=$2
	local max=$3
	local i

	for ((i = 0; i < max * 5; i++)); do
		[[ "$(eval "$cmd")" == "$want" ]] && return 0
		sleep 0.2
	done
	return 1
}

# Import state of OST $1 on the client, and its last $2 states.
ec_osc_state() {
	$LCTL get_param -n $(ec_client_osc $1).ost_server_uuid |
		awk '{ print $2 }'
}

ec_osc_state_tail() {
	$LCTL get_param -n $(ec_client_osc $1).state |
		awk '/^ *- \[/ { print $4 }' | tail -$2 | xargs
}

# Read stripe 1 of $tf into a file that must match $2 while data stripe
# 0 is out of service ($3 says how): the read must reach stripe 1's OST
# and send no parity read, and the whole file must still match md5 $1.
# Uses tf, data_osts[] and parity_osts[] of the caller.
ec_54_read_live() {
	local sum0=$1
	local want=$2
	local why=$3
	local got=$TMP/$tfile.got
	local before after live_before live_after

	before=$(ec_ost_read_rpcs ${parity_osts[0]})
	live_before=$(ec_ost_read_rpcs ${data_osts[1]})
	ec_54_read_block $tf 256 $got
	after=$(ec_ost_read_rpcs ${parity_osts[0]})
	live_after=$(ec_ost_read_rpcs ${data_osts[1]})
	cmp $want $got || error "live-stripe read with $why returned wrong data"
	(( live_after > live_before )) ||
		error "live-stripe read with $why was served from cache"
	(( after == before )) ||
		error "live read, $why: $((after - before)) parity RPCs"
	echo "live-stripe read with $why took ${EC_READ_MS}ms, no parity reads"

	# no stat here: a glimpse would wait for a stopped OST.  A shrunken
	# cached size would show up as a short whole-file read anyway.
	[[ $(md5sum < $tf) == $sum0 ]] ||
		error "whole-file md5 changed with $why"
}

test_54a() {
	local tf data_osts parity_osts
	local want0=$TMP/$tfile.want0
	local want1=$TMP/$tfile.want1
	local got=$TMP/$tfile.got
	local dk=$TMP/$tfile.dk
	local ost facet osc sum0 ms

	ec_54_setup
	ec_readahead_off
	stack_trap "rm -f $want0 $want1 $got $dk"
	ost=${data_osts[0]}
	facet=ost$((ost + 1))
	ec_no_idle $ost

	sum0=$(md5sum < $tf)
	ec_54_read_block $tf 0 $want0
	ec_54_read_block $tf 256 $want1
	sync; echo 3 > /proc/sys/vm/drop_caches

	# a read that misses the out-of-service stripe stays on the normal
	# path, first with its OST deactivated
	osc=$($LCTL dl | awk "/OST00*${ost}-osc-[^M]/ {print \$4}")
	[[ -n $osc ]] || error "no client OSC device for OST $ost"
	echo "deactivating OST $ost (device $osc)"
	$LCTL --device $osc deactivate || error "deactivate $osc failed"
	stack_trap "$LCTL --device $osc activate"
	ec_54_read_live "$sum0" $want1 "OST $ost deactivated"
	$LCTL --device $osc activate || error "activate $osc failed"
	wait_osc_import_ready client $facet

	# deactivation dropped stripe 0's locks: take them again, so that no
	# read below needs a glimpse of the stopped OST
	ec_54_read_block $tf 0 $got
	ec_54_read_block $tf 256 $got
	sync; echo 3 > /proc/sys/vm/drop_caches

	# then with it stopped
	echo "stopping $facet (data stripe 0)"
	ec_54_stop_ost $ost
	ec_54_read_live "$sum0" $want1 "$facet down"
	sync; echo 3 > /proc/sys/vm/drop_caches

	# a read of the dead stripe reconstructs at once
	debugsave
	stack_trap debugrestore
	$LCTL set_param debug=+vfstrace > /dev/null
	$LCTL clear
	ec_54_read_block $tf 0 $got
	ms=$EC_READ_MS
	$LCTL dk > $dk

	cmp $want0 $got || error "data differs with $facet down"
	echo "read of stripe 0 with $facet down took ${ms}ms"
	(( ms < 2000 )) || error "read took ${ms}ms, expected under 2000"
	grep -q "no intact mirror, switch to CIT_EC_RD" $dk ||
		error "mirror selection did not route the read to CIT_EC_RD"
}
run_test 54a "dead stripe read reconstructs at once, live one does not"

test_54b() {
	local tf data_osts parity_osts
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local ost0 ost1 par mode round blk ms n avg t0 t1 tp

	ec_54_setup
	ec_readahead_off
	stack_trap "rm -f $want $got"
	ost0=${data_osts[0]}
	ost1=${data_osts[1]}
	par=${parity_osts[0]}
	stack_trap "ec_ost_fail_loc 0 0"

	for mode in buffered direct; do
		# each mode starts with no averages, marks or counters
		ec_slow_read_pct 0
		$LCTL set_param osc.*OST*-osc-[^M][^D][^T]*.slow_read_stats=0 \
			> /dev/null || error "cannot clear slow_read_stats"

		# warm the 1-page-RPC average of both data OSTs (blocks 0/512
		# are stripe 0, 256/768 are stripe 1)
		for round in 1 2 3; do
			for blk in 0 256 512 768; do
				ec_54_read_block $tf $blk $want $mode
			done
			cancel_lru_locks osc
			sync; echo 3 > /proc/sys/vm/drop_caches
		done
		avg=$(ec_slow_read_stat $ost0 4K)
		[[ -n $avg && $avg -gt 0 ]] ||
			error "$mode: no OST $ost0 4K latency after warm-up"
		echo "OST $ost0 4K read average ${avg}us," \
			"OST $ost1 $(ec_slow_read_stat $ost1 4K)us"

		ec_54_read_block $tf 0 $want $mode
		cancel_lru_locks osc
		sync; echo 3 > /proc/sys/vm/drop_caches

		# one bulk read on the OSS stalls 20s: the read of stripe 0
		# must return long before that, and only the OSC of its OST
		# records a soft timeout
		ec_slow_read_pct 300
		t0=$(ec_slow_read_stat $ost0 soft_timeouts)
		t1=$(ec_slow_read_stat $ost1 soft_timeouts)
		tp=$(ec_slow_read_stat $par soft_timeouts)
#define OBD_FAIL_OST_BRW_PAUSE_BULK	0x214
		ec_ost_fail_loc_on $ost0 0x80000214 20
		ec_54_read_block $tf 0 $got $mode
		ms=$EC_READ_MS
		ec_ost_fail_loc_on $ost0 0 0

		cmp $want $got || error "$mode read returned wrong data"
		echo "$mode read of stripe 0 during a 20s stall took ${ms}ms"
		(( ms < 5000 )) || error "$mode read took ${ms}ms > 5000ms"
		n=$(ec_slow_read_stat $ost0 soft_timeouts)
		(( n == t0 + 1 )) ||
			error "$mode: OST $ost0 soft_timeouts=$n != $((t0 + 1))"
		n=$(ec_slow_read_stat $ost1 soft_timeouts)
		(( n == t1 )) ||
			error "$mode: OST $ost1 soft_timeouts=$n, expected $t1"
		n=$(ec_slow_read_stat $par soft_timeouts)
		(( n == tp )) ||
			error "$mode: parity OST $par soft_timeouts=$n != $tp"
		n=$(ec_slow_read_stat $ost0 slow_until_ms)
		(( n > 0 )) ||
			error "$mode: OST $ost0 not slow after soft timeout"

		# stripe 1 lives on a healthy OST and must read normally
		ec_54_read_block $tf 256 $got $mode
		ms=$EC_READ_MS
		(( ms < 2000 )) || error "$mode read of stripe 1 took ${ms}ms"
	done

	# with the tunable off the stall is waited out
	ec_slow_read_pct 0
	ec_54_read_block $tf 768 $want
	cancel_lru_locks osc
	sync; echo 3 > /proc/sys/vm/drop_caches
	t1=$(ec_slow_read_stat $ost1 soft_timeouts)
	ec_ost_fail_loc_on $ost1 0x80000214 5
	ec_54_read_block $tf 768 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on $ost1 0 0
	cmp $want $got || error "read with slow_read_pct=0 wrong data"
	echo "read of stripe 1 during a 5s stall with pct=0 took ${ms}ms"
	(( ms >= 4500 )) || error "read took ${ms}ms, expected the full 5s"
	n=$(ec_slow_read_stat $ost1 soft_timeouts)
	(( n == t1 )) || error "pct=0: OST $ost1 soft_timeouts=$n != $t1"
}
run_test 54b "read gives up on a stalled OST after pct x average"

test_54c() {
	local tf data_osts parity_osts
	local want0=$TMP/$tfile.want0
	local want1=$TMP/$tfile.want1
	local got=$TMP/$tfile.got
	local ost round blk ms n o t1 live_before live_after
	local -A before

	ec_54_setup
	ec_readahead_off
	stack_trap "rm -f $want0 $want1 $got"
	ost=${data_osts[0]}
	ec_no_idle $ost

	# warm the 1-page-RPC average of stripe 1's OST
	for round in 1 2 3; do
		for blk in 256 768; do
			ec_54_read_block $tf $blk $want1
		done
		cancel_lru_locks osc
		sync; echo 3 > /proc/sys/vm/drop_caches
	done
	ec_54_read_block $tf 0 $want0
	ec_54_read_block $tf 256 $want1
	sync; echo 3 > /proc/sys/vm/drop_caches

	ec_54_stop_ost $ost
	ec_slow_read_pct 300
	stack_trap "ec_ost_fail_loc 0 0"

	# the first bulk read on the node is a survivor or parity read of
	# the reconstruction of stripe 0; it must be waited out, never
	# abandoned
	for o in ${data_osts[1]} ${parity_osts[0]}; do
		before[$o]=$(ec_slow_read_stat $o soft_timeouts)
	done
	ec_ost_fail_loc_on ${data_osts[1]} 0x80000214 3
	ec_54_read_block $tf 0 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on ${data_osts[1]} 0 0

	cmp $want0 $got || error "reconstructed data wrong after the stall"
	echo "reconstruction through a 3s survivor stall took ${ms}ms"
	(( ms >= 2500 )) || error "survivor read abandoned after ${ms}ms"
	for o in ${data_osts[1]} ${parity_osts[0]}; do
		n=$(ec_slow_read_stat $o soft_timeouts)
		(( n == before[$o] )) ||
			error "OST $o soft_timeouts=$n during reconstruction," \
				"expected ${before[$o]}"
	done
	sync; echo 3 > /proc/sys/vm/drop_caches

	# the 3s wait went into stripe 1's read average: start again from a
	# fresh one, so the next read is abandoned at its usual deadline
	ec_slow_read_pct 0
	$LCTL set_param osc.*OST*-osc-[^M][^D][^T]*.slow_read_stats=0 \
		> /dev/null || error "cannot clear slow_read_stats"
	for round in 1 2 3; do
		for blk in 256 768; do
			ec_54_read_block $tf $blk $got
		done
		sync; echo 3 > /proc/sys/vm/drop_caches
	done
	ec_slow_read_pct 300

	# stripe 0 is dead, so a 2+1 raid set has no error to spare: when the
	# read of stripe 1 is abandoned at its soft deadline and stripe 1 is
	# marked slow, the retry must read it and wait rather than fail for
	# lack of parity
	t1=$(ec_slow_read_stat ${data_osts[1]} soft_timeouts)
	live_before=$(ec_osc_read_bytes ${data_osts[1]})
	ec_ost_fail_loc_on ${data_osts[1]} 0x80000214 20
	ec_54_read_block $tf 256 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on ${data_osts[1]} 0 0
	live_after=$(ec_osc_read_bytes ${data_osts[1]})

	cmp $want1 $got || error "read of the slow-marked survivor wrong data"
	(( live_after > live_before )) ||
		error "the slow-marked survivor was not read"
	echo "stripe 1 read, stripe 0 dead, stripe 1 slow: ${ms}ms"
	(( ms < 5000 )) || error "read took ${ms}ms, expected under 5000"
	n=$(ec_slow_read_stat ${data_osts[1]} soft_timeouts)
	(( n == t1 + 1 )) ||
		error "OST ${data_osts[1]} soft_timeouts=$n != $((t1 + 1))"
}
run_test 54c "reads only a stalled survivor can serve are waited out"

test_54d() {
	local tf data_osts parity_osts
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local dk=$TMP/$tfile.dk
	local ost par ms n t0 t1 round blk mark before after

	ec_54_setup
	ec_readahead_off
	stack_trap "rm -f $want $got $dk"
	ost=${data_osts[0]}
	par=${parity_osts[0]}
	stack_trap "ec_ost_fail_loc 0 0"
	debugsave
	stack_trap debugrestore
	$LCTL set_param debug=+vfstrace > /dev/null

	# warm the 1-page-RPC averages of both data stripes' OSTs
	for round in 1 2 3; do
		for blk in 0 256 512 768; do
			ec_54_read_block $tf $blk $want
		done
		cancel_lru_locks osc
		sync; echo 3 > /proc/sys/vm/drop_caches
	done
	ec_54_read_block $tf 0 $want
	ec_54_read_block $tf 256 $want
	sync; echo 3 > /proc/sys/vm/drop_caches

	# a read of stripe 0 abandoned at its soft deadline marks it slow
	ec_slow_read_pct 300
	ec_ost_fail_loc_on $ost 0x80000214 20
	ec_54_read_block $tf 0 $got
	ec_ost_fail_loc_on $ost 0 0
	sync; echo 3 > /proc/sys/vm/drop_caches
	mark=$(ec_slow_read_stat $ost slow_until_ms)
	(( mark > 0 )) || error "OST $ost was not marked slow"

	# stripe 1 turns slow too: two slow stripes of a 2+1 raid set are
	# more than its parity covers, so the read of stripe 1 must wait for
	# it rather than reconstruct stripe 0 and then wait anyway
	t1=$(ec_slow_read_stat ${data_osts[1]} soft_timeouts)
	before=$(ec_osc_read_bytes $par)
	$LCTL clear
	ec_ost_fail_loc_on ${data_osts[1]} 0x80000214 20
	ec_54_read_block $tf 256 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on ${data_osts[1]} 0 0
	$LCTL dk > $dk
	after=$(ec_osc_read_bytes $par)

	cmp $want $got || error "read of stripe 1 returned wrong data"
	echo "read of stripe 1, stripes 0 and 1 slow-marked, took ${ms}ms"
	(( ms < 5000 )) || error "read took ${ms}ms, expected under 5000"
	n=$(ec_slow_read_stat ${data_osts[1]} soft_timeouts)
	(( n == t1 + 1 )) ||
		error "OST ${data_osts[1]} soft_timeouts=$n != $((t1 + 1))"
	! grep -q "switch to CIT_EC_RD" $dk ||
		error "reconstructed with more slow stripes than parity"
	(( after == before )) ||
		error "parity read $((after - before)) bytes, expected 0"

	# a write after the resync leaves the parity stale
	ec_slow_read_pct 0
	$LCTL set_param osc.*OST*-osc-[^M][^D][^T]*.slow_read_stats=0 \
		> /dev/null || error "cannot clear slow_read_stats"
	dd if=/dev/urandom of=$tf bs=4k count=1 conv=notrunc status=none ||
		error "write failed"
	verify_flr_state $tf "wp"
	$LFS getstripe $tf | grep lcme_flags | grep -q stale ||
		error "parity is not stale after the write"
	sync; echo 3 > /proc/sys/vm/drop_caches

	# warm the 1-page-RPC average of stripe 0's OST
	for round in 1 2 3; do
		for blk in 0 512; do
			ec_54_read_block $tf $blk $want
		done
		cancel_lru_locks osc
		sync; echo 3 > /proc/sys/vm/drop_caches
	done
	ec_54_read_block $tf 0 $want
	cancel_lru_locks osc
	sync; echo 3 > /proc/sys/vm/drop_caches

	# with no parity to reconstruct from, the read must wait out the
	# stall rather than give up on the OST and fail for lack of parity
	ec_slow_read_pct 300
	t0=$(ec_slow_read_stat $ost soft_timeouts)
	ec_ost_fail_loc_on $ost 0x214 3
	ec_54_read_block $tf 0 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on $ost 0 0

	cmp $want $got || error "read with stale parity returned wrong data"
	echo "read of stripe 0 with stale parity during a 3s stall took ${ms}ms"
	(( ms >= 2500 )) ||
		error "read took ${ms}ms, expected to wait out the stall"
	n=$(ec_slow_read_stat $ost soft_timeouts)
	(( n == t0 )) ||
		error "stale parity: OST $ost soft_timeouts=$n != $t0"

	# the parity back in sync, then its OST down
	ec_slow_read_pct 0
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"
	$LCTL set_param osc.*OST*-osc-[^M][^D][^T]*.slow_read_stats=0 \
		> /dev/null || error "cannot clear slow_read_stats"
	ec_no_idle $par

	# warm the 1-page-RPC average of stripe 0's OST
	for round in 1 2 3; do
		for blk in 0 512; do
			ec_54_read_block $tf $blk $want
		done
		cancel_lru_locks osc
		sync; echo 3 > /proc/sys/vm/drop_caches
	done
	ec_54_read_block $tf 0 $want
	sync; echo 3 > /proc/sys/vm/drop_caches

	ec_54_stop_ost $par

	# the parity is dead, so the raid set has no error to spare: when
	# the read of stripe 0 is abandoned at its soft deadline and stripe
	# 0 is marked slow, the retry must read it and wait rather than
	# skip it and fail for lack of parity
	ec_slow_read_pct 300
	t0=$(ec_slow_read_stat $ost soft_timeouts)
	before=$(ec_osc_read_bytes $ost)
	ec_ost_fail_loc_on $ost 0x80000214 20
	ec_54_read_block $tf 0 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on $ost 0 0
	after=$(ec_osc_read_bytes $ost)

	cmp $want $got || error "read with the parity OST down wrong data"
	(( after > before )) || error "the slow-marked stripe was not read"
	echo "stripe 0 read, parity dead, stripe 0 slow: ${ms}ms"
	(( ms < 5000 )) || error "read took ${ms}ms, expected under 5000"
	n=$(ec_slow_read_stat $ost soft_timeouts)
	(( n == t0 + 1 )) ||
		error "OST $ost soft_timeouts=$n, expected $((t0 + 1))"
}
run_test 54d "slow stripe is waited on when parity cannot stand in for it"

test_54e() {
	local tf data_osts parity_osts
	local tfm=$DIR/$tfile.mirror
	local aio=$DIR/$tfile.aio
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local mode rmode iflag round avg hio thr t0 ms

	(( OSTCOUNT >= 4 )) || skip "need >= 4 OSTs"
	stack_trap "rm -f $tfm $aio $want $got"
	stack_trap "ec_ost_fail_loc 0 0"

	# a direct read of a plain mirror cannot be restarted on another
	# mirror once it fails; reads go to the preferred mirror first, on
	# OST 0.  "hybrid" is a buffered read that hybrid IO sends direct.
	$LFS mirror create -N -o 0 --flags=prefer -N -o 1 $tfm ||
		error "mirror create failed"
	dd if=/dev/urandom of=$tfm bs=1M count=1 || error "write failed"
	$LFS mirror resync $tfm || error "resync failed"
	verify_flr_state $tfm "ro"
	$LCTL set_param osc.*OST*-osc-[^M][^D][^T]*.slow_read_stats=0 \
		> /dev/null || error "cannot clear slow_read_stats"

	for mode in direct hybrid; do
		rmode=direct
		iflag="iflag=direct"
		if [[ $mode == hybrid ]]; then
			local thp=llite.*.hybrid_io_read_threshold_bytes

			hio=$($LCTL get_param -n llite.*.hybrid_io | head -n1)
			thr=$($LCTL get_param -n $thp | head -n1)
			$LCTL set_param llite.*.hybrid_io=1 $thp=4096 ||
				error "cannot send 4K reads through hybrid IO"
			stack_trap "$LCTL set_param llite.*.hybrid_io=$hio \
				$thp=$thr > /dev/null"
			rmode=buffered
			iflag=""
		fi

		ec_slow_read_pct 0
		for round in 1 2 3; do
			ec_54_read_block $tfm 0 $want $rmode
		done
		avg=$(ec_slow_read_stat 0 4K)
		[[ -n $avg && $avg -gt 0 ]] ||
			error "no 4K read average on OST 0 after $mode warm-up"

		ec_slow_read_pct 300
		ec_ost_fail_loc_on 0 0x80000214 3
		t0=$(ec_ms_now)
		dd if=$tfm of=$got bs=4k count=1 $iflag status=none ||
			error "$mode plain mirror read failed during stall"
		ms=$(( $(ec_ms_now) - t0 ))
		ec_ost_fail_loc_on 0 0 0

		cmp $want $got || error "$mode read returned wrong data"
		echo "$mode plain mirror read during 3s stall: ${ms}ms"
		(( ms >= 2500 )) ||
			error "$mode read took ${ms}ms, did not wait out stall"
	done

	# an asynchronous direct read of an EC file completes after the
	# system call has returned and cannot be restarted either
	if ! which aiocp > /dev/null 2>&1; then
		echo "no aiocp installed, AIO read not tested"
		return 0
	fi
	ec_54_setup
	ec_slow_read_pct 0
	for round in 1 2 3; do
		ec_54_read_block $tf 0 $want direct
	done
	avg=$(ec_slow_read_stat ${data_osts[0]} 4K)
	[[ -n $avg && $avg -gt 0 ]] ||
		error "no 4K read average on OST ${data_osts[0]} after warm-up"

	ec_slow_read_pct 300
	touch $aio
	ec_ost_fail_loc_on ${data_osts[0]} 0x80000214 3
	t0=$(ec_ms_now)
	aiocp -a $PAGE_SIZE -b 4k -s 4k -f O_DIRECT $tf $aio ||
		error "AIO direct read failed during a stall"
	ms=$(( $(ec_ms_now) - t0 ))
	ec_ost_fail_loc_on ${data_osts[0]} 0 0

	cmp $want $aio || error "AIO read returned wrong data"
	echo "AIO read of stripe 0 during a 3s stall took ${ms}ms"
	(( ms >= 2500 )) ||
		error "AIO read took ${ms}ms, expected it to wait out the stall"
}
run_test 54e "reads that cannot be restarted wait out a stalled OST"

test_54f() {
	local tf data_osts parity_osts
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local dk=$TMP/$tfile.dk
	local plain=$DIR/$tfile.plain
	local ost facet osc old pid ppid t0 n hist

	ec_54_setup
	ec_readahead_off
	stack_trap "rm -f $want $got $dk $plain"
	ost=${data_osts[0]}
	facet=ost$((ost + 1))
	osc=$(ec_client_osc $ost)
	ec_54_read_block $tf 0 $want
	stack_trap "ec_ost_fail_loc 0 0"
	debugsave
	stack_trap debugrestore
	$LCTL set_param debug=+vfstrace > /dev/null

	# no locks and no requests let stripe 0's import go idle
	old=$($LCTL get_param -n $osc.idle_timeout)
	$LCTL set_param $osc.idle_timeout=2 > /dev/null
	stack_trap "$LCTL set_param $osc.idle_timeout=$old > /dev/null"
	cancel_lru_locks osc
	sync; echo 3 > /proc/sys/vm/drop_caches
	wait_osc_import_state client $facet IDLE

	# hold the reconnect from IDLE at the OST so the read starts during it
#define OBD_FAIL_TGT_DELAY_CONNECT	0x703
	ec_ost_fail_loc_on $ost 0x80000703
	$LCTL set_param $osc.idle_connect=1 > /dev/null
	wait_osc_import_state client $facet CONNECTING

	# the wait for the reconnect must not count toward the read's
	# soft deadline
	ec_slow_read_pct 300
	t0=$(ec_slow_read_stat $ost soft_timeouts)
	$LCTL clear
	dd if=$tf of=$got bs=4k count=1 status=none &
	pid=$!
	sleep 2
	ec_ost_fail_loc_on $ost 0 0
	wait $pid || error "read during the reconnect from idle failed"
	$LCTL dk > $dk

	cmp $want $got ||
		error "read during the reconnect from idle returned wrong data"
	! grep -q "switch to CIT_EC_RD" $dk ||
		error "read during a reconnect from idle was reconstructed"
	n=$(ec_slow_read_stat $ost soft_timeouts)
	(( n == t0 )) ||
		error "idle reconnect: OST $ost soft_timeouts=$n != $t0"

	# a plain file on stripe 0's OST: its read is the request that
	# arrives while the idle DISCONNECT is in flight
	ec_slow_read_pct 0
	$LCTL set_param osc.*OST*-osc-[^M][^D][^T]*.slow_read_stats=0 \
		> /dev/null || error "cannot clear slow_read_stats"
	$LFS setstripe -c 1 -i $ost $plain || error "setstripe $plain failed"
	dd if=/dev/urandom of=$plain bs=4k count=1 status=none ||
		error "write of $plain failed"

	# hold the DISCONNECT at the OST for 3s (the request times out
	# after INITIAL_CONNECT_TIMEOUT = 5s)
#define OBD_FAIL_OST_DISCONNECT_DELAY	0x245
	ec_ost_fail_loc_on $ost 0x245 3
	cancel_lru_locks osc
	sync; echo 3 > /proc/sys/vm/drop_caches
	ec_wait_output "ec_osc_state $ost" CONNECTING 30 ||
		error "OST $ost import did not start its idle disconnect"

	# a request arriving now makes ptlrpc_disconnect_idle_interpret()
	# reconnect at once, with no IDLE state in between; hold that
	# reconnect at the OST so the read below starts during it
	dd if=$plain of=/dev/null bs=4k count=1 status=none &
	ppid=$!
	ec_ost_fail_loc_on $ost 0x80000703
	if ! ec_wait_output "ec_osc_state_tail $ost 4" \
	     "FULL CONNECTING NEW CONNECTING" 10; then
		hist=$(ec_osc_state_tail $ost 4)
		error "OST $ost import went '$hist', not into a reconnect"
	fi

	ec_slow_read_pct 300
	t0=$(ec_slow_read_stat $ost soft_timeouts)
	$LCTL clear
	dd if=$tf of=$got bs=4k count=1 status=none &
	pid=$!
	sleep 2
	ec_ost_fail_loc_on $ost 0 0
	wait $pid || error "read during disconnect reconnect failed"
	wait $ppid || error "plain read during the reconnect failed"
	$LCTL dk > $dk

	cmp $want $got ||
		error "read during disconnect reconnect: wrong data"
	! grep -q "switch to CIT_EC_RD" $dk ||
		error "read during disconnect reconnect reconstructed"
	n=$(ec_slow_read_stat $ost soft_timeouts)
	(( n == t0 )) ||
		error "disconnect reconnect: OST $ost soft_timeouts=$n != $t0"
}
run_test 54f "read during a reconnect from idle is not treated as an outage"

# Read 4K blocks $2.. of $1 into $3 with a cold cache each time, $4 rounds,
# so each read is a 1-page RPC that feeds the latency estimates.
ec_54_warm() {
	local tf=$1
	local out=$2
	local rounds=$3
	local round blk

	shift 3
	for ((round = 0; round < rounds; round++)); do
		for blk in "$@"; do
			ec_54_read_block $tf $blk $out
		done
		cancel_lru_locks osc
		sync; echo 3 > /proc/sys/vm/drop_caches
	done
}

test_54g() {
	local tf data_osts parity_osts
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local ost ms n mark

	ec_54_setup
	ec_readahead_off
	stack_trap "rm -f $want $got"
	ost=${data_osts[0]}
	stack_trap "ec_ost_fail_loc 0 0"

	ec_slow_read_pct 0
	ec_54_warm $tf $got 3 0 256
	ec_54_warm $tf $want 1 0
	ec_slow_read_pct 300

	# the first soft timeout abandons the read at slow_read_min_ms and
	# avoids the OST for four times that
	local min=$(ec_slow_read_stat $ost slow_read_min_ms)

	ec_ost_fail_loc_on $ost 0x80000214 20
	ec_54_read_block $tf 0 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on $ost 0 0
	cmp $want $got || error "first stalled read returned wrong data"
	echo "first read during a 20s stall took ${ms}ms, min ${min}ms"
	(( ms < 2 * min )) || error "first read took ${ms}ms, min ${min}ms"
	n=$(ec_slow_read_stat $ost backoff)
	(( n == 1 )) || error "backoff=$n after one soft timeout, expected 1"
	mark=$(ec_slow_read_stat $ost slow_until_ms)
	(( mark > 2 * min && mark <= 4 * min )) ||
		error "slow mark ${mark}ms, expected up to $((4 * min))ms"

	# once the mark expires, the next stalled read waits twice as long
	# and the OST is avoided twice as long
	sleep $(( (mark + 999) / 1000 + 1 ))
	cancel_lru_locks osc
	sync; echo 3 > /proc/sys/vm/drop_caches
	ec_ost_fail_loc_on $ost 0x80000214 20
	ec_54_read_block $tf 0 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on $ost 0 0
	cmp $want $got || error "second stalled read returned wrong data"
	echo "second read during a 20s stall took ${ms}ms"
	(( ms >= 2 * min - 100 && ms < 4 * min )) ||
		error "second read took ${ms}ms, expected about $((2 * min))ms"
	n=$(ec_slow_read_stat $ost backoff)
	(( n == 2 )) || error "backoff=$n after two soft timeouts, expected 2"
	mark=$(ec_slow_read_stat $ost slow_until_ms)
	(( mark > 4 * min && mark <= 8 * min )) ||
		error "slow mark ${mark}ms, expected up to $((8 * min))ms"

	# a successful read clears the backoff and the mark
	sleep $(( (mark + 999) / 1000 + 1 ))
	cancel_lru_locks osc
	sync; echo 3 > /proc/sys/vm/drop_caches
	ec_54_read_block $tf 0 $got
	cmp $want $got || error "read after the stall returned wrong data"
	n=$(ec_slow_read_stat $ost backoff)
	(( n == 0 )) || error "backoff=$n after a successful read"
	n=$(ec_slow_read_stat $ost slow_until_ms)
	(( n == 0 )) || error "slow mark ${n}ms after a successful read"
}
run_test 54g "repeated soft timeouts back off the deadline and the slow mark"

test_54h() {
	local tf data_osts parity_osts
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local ost peer ms n t0

	ec_54_setup
	ec_readahead_off
	stack_trap "rm -f $want $got"
	ost=${data_osts[0]}
	peer=${data_osts[1]}
	stack_trap "ec_ost_fail_loc 0 0"

	# enough history of the peer's usual 4K latency, then a few reads
	# delayed 1s each so its smoothed latency is far above that
	ec_slow_read_pct 0
	ec_54_warm $tf $got 10 0 256 512 768
	ec_54_warm $tf $want 1 0
#define OBD_FAIL_OST_BRW_PAUSE_BULK	0x214
	ec_ost_fail_loc_on $peer 0x214 1
	ec_54_warm $tf $got 4 256
	ec_ost_fail_loc_on $peer 0 0
	echo "OST $peer 4K latency $(ec_slow_read_stat $peer 4K)us"
	$LCTL get_param -n $(ec_client_osc $peer).io_latency_stats |
		grep "rd_4K"

	# a read of only stripe 0 with stripe 1 loaded gets no soft deadline:
	# reconstructing it would read stripe 1 and add to that load
	ec_slow_read_pct 300
	t0=$(ec_slow_read_stat $ost soft_timeouts)
	ec_ost_fail_loc_on $ost 0x80000214 5
	ec_54_read_block $tf 0 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on $ost 0 0
	cmp $want $got || error "read with a loaded peer returned wrong data"
	echo "stripe 0 read, stripe 1 loaded, 5s stall: ${ms}ms"
	(( ms >= 4500 )) || error "read took ${ms}ms, expected the full 5s"
	n=$(ec_slow_read_stat $ost soft_timeouts)
	(( n == t0 )) || error "OST $ost soft_timeouts=$n, expected $t0"

	# with the peer's estimate cleared it is no longer seen as loaded, so
	# the same read is abandoned at its soft deadline and reconstructed;
	# clear the stalled OST's too, which the 5s read above raised
	$LCTL set_param $(ec_client_osc $peer).slow_read_stats=0 \
		$(ec_client_osc $ost).slow_read_stats=0 > /dev/null ||
		error "cannot clear OST $peer and $ost slow_read_stats"
	t0=$(ec_slow_read_stat $ost soft_timeouts)
	cancel_lru_locks osc
	sync; echo 3 > /proc/sys/vm/drop_caches
	ec_ost_fail_loc_on $ost 0x80000214 20
	ec_54_read_block $tf 0 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on $ost 0 0
	cmp $want $got || error "read with an idle peer returned wrong data"
	echo "stripe 0 read, stripe 1 idle, 20s stall: ${ms}ms"
	(( ms < 5000 )) || error "read took ${ms}ms, expected under 5000"
	n=$(ec_slow_read_stat $ost soft_timeouts)
	(( n == t0 + 1 )) || error "OST $ost soft_timeouts=$n != $((t0 + 1))"
}
run_test 54h "partial raid set read with loaded peers waits, not reconstructs"

test_54i() {
	local tfm=$DIR/$tfile.mirror
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local ms n t0

	(( OSTCOUNT >= 2 )) || skip "need >= 2 OSTs"
	ec_readahead_off
	stack_trap "rm -f $tfm $want $got"
	stack_trap "ec_ost_fail_loc 0 0"

	# a write leaves the mirror on OST 1 stale, so only OST 0 can serve
	# a read: abandoning it would only retry the same OST
	$LFS mirror create -N -o 0 --flags=prefer -N -o 1 $tfm ||
		error "mirror create failed"
	dd if=/dev/urandom of=$tfm bs=1M count=1 conv=fsync ||
		error "write failed"
	verify_flr_state $tfm "wp"
	ec_54_read_block $tfm 0 $want
	cancel_lru_locks osc
	sync; echo 3 > /proc/sys/vm/drop_caches

	ec_slow_read_pct 300
	t0=$(ec_slow_read_stat 0 soft_timeouts)
	ec_ost_fail_loc_on 0 0x80000214 3
	ec_54_read_block $tfm 0 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on 0 0 0
	cmp $want $got || error "read of a single valid mirror wrong data"
	echo "read of the only valid mirror during a 3s stall: ${ms}ms"
	(( ms >= 2500 )) || error "read took ${ms}ms, did not wait out stall"
	n=$(ec_slow_read_stat 0 soft_timeouts)
	(( n == t0 )) || error "OST 0 soft_timeouts=$n != $t0"

	# once both mirrors are in sync, the read of the stalled preferred
	# mirror is abandoned at its soft deadline and served by the other;
	# clear the latency estimate the 3s read above raised
	$LFS mirror resync $tfm || error "mirror resync failed"
	verify_flr_state $tfm "ro"
	$LCTL set_param $(ec_client_osc 0).slow_read_stats=0 > /dev/null ||
		error "cannot clear OST 0 slow_read_stats"
	t0=$(ec_slow_read_stat 0 soft_timeouts)
	cancel_lru_locks osc
	sync; echo 3 > /proc/sys/vm/drop_caches
	ec_ost_fail_loc_on 0 0x80000214 20
	ec_54_read_block $tfm 0 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc_on 0 0 0
	cmp $want $got || error "read of two mirrors wrong data"
	echo "read of two mirrors during a 20s stall: ${ms}ms"
	(( ms < 5000 )) || error "read took ${ms}ms, did not try mirror 2"
	n=$(ec_slow_read_stat 0 soft_timeouts)
	(( n == t0 + 1 )) || error "OST 0 soft_timeouts=$n != $((t0 + 1))"
}
run_test 54i "read waits for its only valid mirror, or tries the other"

test_54j() {
	local tf data_osts parity_osts
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local ost par facet pid

	ec_54_setup
	ec_readahead_off
	stack_trap "rm -f $want $got"
	ost=${data_osts[0]}
	par=${parity_osts[0]}
	ec_no_idle $ost
	ec_no_idle $par
	ec_54_read_block $tf 0 $want
	ec_54_read_block $tf 256 $got
	sync; echo 3 > /proc/sys/vm/drop_caches

	# with stripe 0 and the parity both down, as in an OSS failover, the
	# raid set has more unavailable stripes than parity: the read must
	# wait for the OSTs to come back rather than fail
	ec_54_stop_ost $par
	ec_54_stop_ost $ost
	ec_54_read_block $tf 0 $got &
	pid=$!
	sleep 5
	kill -0 $pid || error "read of stripe 0 did not wait for its OST"
	for facet in ost$((ost + 1)) ost$((par + 1)); do
		start $facet $(ostdevname ${facet#ost}) $OST_MOUNT_OPTS ||
			error "start $facet failed"
	done
	wait $pid || error "read of stripe 0 failed after the OSTs returned"
	cmp $want $got || error "read after the OSTs returned wrong data"
}
run_test 54j "read waits for an OSS failover parity cannot cover"

test_54k() {
	(( OSTCOUNT >= 6 )) || skip "need >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local data_osts parity_osts safe_osts
	local ost facet pid

	stack_trap "rm -f $tf $want $got"
	# 2+1 on 4 stripes is two raid sets: data stripes 0,1 with parity
	# stripe 0, and data stripes 2,3 with parity stripe 1
	$LFS setstripe -E -1 -S 1M -c 4 --ec 2+1 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "write failed"
	$LFS mirror resync $tf || error "resync failed"
	verify_flr_state $tf "ro"
	ec_classify_osts $tf
	(( ${#data_osts[@]} == 4 && ${#parity_osts[@]} == 2 )) ||
		error "layout: data=${data_osts[*]} parity=${parity_osts[*]}"
	(( $(printf '%s\n' ${data_osts[@]} ${parity_osts[@]} |
	     sort -u | wc -l) == 6 )) ||
		skip "data and parity stripes share OSTs"
	ec_readahead_off
	dd if=$tf of=$want bs=4M count=1 2> /dev/null || error "read failed"
	sync; echo 3 > /proc/sys/vm/drop_caches

	# raid set 0 lost one data stripe, which its parity can rebuild, but
	# raid set 1 lost a data stripe and its parity, as in an OSS failover:
	# a read of both sets must wait for the OSTs, not fail or spin
	for ost in ${data_osts[0]} ${data_osts[2]} ${parity_osts[1]}; do
		ec_no_idle $ost
		ec_54_stop_ost $ost
	done
	dd if=$tf of=$got bs=4M count=1 &
	pid=$!
	sleep 5
	if ! kill -0 $pid 2> /dev/null; then
		wait $pid
		error "read of both raid sets did not wait: rc=$?," \
			"$(stat -c %s $got) bytes"
	fi
	for ost in ${data_osts[0]} ${data_osts[2]} ${parity_osts[1]}; do
		facet=ost$((ost + 1))
		start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS ||
			error "start $facet failed"
	done
	wait $pid || error "read of both raid sets failed after OSTs returned"
	cmp $want $got || error "read after the OSTs returned wrong data"
}
run_test 54k "read waits when one of its raid sets cannot be rebuilt"

# Read the 2M raid set at offset $1 MiB (even) of a file made by
# ec_54_setup in one direct read with its stripe 0 slow, and check that its
# peer gives it a soft deadline of slow_read_pct $2 (default 300) percent.
# With smaller stripes, stripe 0 is read by several RPCs, and as many may
# be abandoned.
ec_54_hedge() {
	local off=$1
	local pct=${2:-300}
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local ost=${data_osts[0]}
	# only the slow OST gets a low floor: another one without a latency
	# estimate yet would abandon its own first read at that floor
	local param=osc.$FSNAME-OST$(printf %04x $ost)-osc-[^M][^D][^T]*
	local ms n t0 old

	param+=.slow_read_min_ms
	stack_trap "rm -f $want $got"
	stack_trap "ec_ost_fail_loc 0 0"
	old=$($LCTL get_param -n $param | head -1)
	stack_trap "$LCTL set_param $param=$old > /dev/null"
	$LCTL set_param $param=50 > /dev/null || error "cannot set $param"
	dd if=$tf of=$want bs=2M count=1 skip=$((off / 2)) iflag=direct ||
		error "read of raid set at ${off}M failed"

	# every read of stripe 0 takes 1s longer, so its own latency
	# estimate gives it a soft deadline well over that
	ec_slow_read_pct 0
#define OBD_FAIL_OST_BRW_PAUSE_READ_IDX	0x257
	ec_ost_fail_loc_on $ost 0x257 $((ost + 1))
	for n in 1 2 3 4; do
		dd if=$tf of=/dev/null bs=1M count=1 skip=$off iflag=direct ||
			error "read $n of stripe 0 failed"
	done
	echo "OST $ost 1M latency $(ec_slow_read_stat $ost 1024K)us"

	# a direct read of the whole raid set reads stripe 1 in a few ms,
	# which gives stripe 0 a soft deadline of slow_read_min_ms, so the
	# read is reconstructed instead of waiting for stripe 0
	ec_slow_read_pct $pct
	t0=$(ec_slow_read_stat $ost soft_timeouts)
	n=$(ec_ms_now)
	dd if=$tf of=$got bs=2M count=1 skip=$((off / 2)) iflag=direct ||
		error "read of raid set at ${off}M with stripe 0 slow failed"
	ms=$(( $(ec_ms_now) - n ))
	ec_ost_fail_loc_on $ost 0 0
	cmp $want $got || error "read with stripe 0 slow returned wrong data"
	echo "raid set read with stripe 0 1s slower: ${ms}ms"
	(( ms < 800 )) || error "read took ${ms}ms, did not hedge stripe 0"
	n=$(ec_slow_read_stat $ost soft_timeouts)
	if [[ -z "$2" ]]; then
		(( n == t0 + 1 )) ||
			error "OST $ost soft_timeouts=$n != $((t0 + 1))"
	else
		(( n > t0 )) || error "OST $ost soft_timeouts=$n <= $t0"
	fi
}

test_54l() {
	local tf data_osts parity_osts

	(( OST1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need OST >= 2.17.62 for per-OST read delay"

	ec_54_setup
	ec_54_hedge 0
}
run_test 54l "raid set read gives a slow stripe a deadline from its peers"

# Deactivate the client OSC of OST $1 for the rest of the test.
ec_54_deactivate() {
	local ost=$1
	local name=$(printf OST%04x $ost)
	local osc=$($LCTL dl | awk "/$name-osc-[^M]/ { print \$4 }")

	[[ -n $osc ]] || error "no client OSC device for OST $ost"
	$LCTL --device $osc deactivate || error "deactivate $osc failed"
	stack_trap "$LCTL --device $osc activate"
}

test_54m() {
	local tf data_osts parity_osts
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local ra ost peer n0 n1

	ec_54_setup
	stack_trap "rm -f $want $got"
	ost=${data_osts[0]}
	peer=${data_osts[1]}
	ec_54_read_block $tf 5 $want
	sync; echo 3 > /proc/sys/vm/drop_caches

	ra=$($LCTL get_param -n llite.*.max_read_ahead_mb | head -1)
	stack_trap "$LCTL set_param llite.*.max_read_ahead_mb=$ra > /dev/null"
	$LCTL set_param llite.*.max_read_ahead_mb=64 > /dev/null

	# a sequential read of stripe 1 reads ahead the rest of it
	n0=$(ec_osc_read_bytes $peer)
	dd if=$tf of=/dev/null bs=4k count=4 skip=256 2> /dev/null ||
		error "sequential read of stripe 1 failed"
	n1=$(ec_osc_read_bytes $peer)
	echo "OST $peer read $((n1 - n0)) bytes for a 16K read"
	(( n1 - n0 > 32768 )) || error "no readahead of stripe 1"

	# reconstructing block 5 of stripe 0 needs block 261 of stripe 1,
	# which readahead read but no reader used yet; it is not read again
	$LCTL set_param llite.*.max_read_ahead_mb=0 > /dev/null
	ec_54_deactivate $ost
	n0=$(ec_ost_read_rpcs $peer)
	ec_54_read_block $tf 5 $got
	n1=$(ec_ost_read_rpcs $peer)
	cmp $want $got || error "reconstructed block 5 wrong data"
	echo "reconstruction of block 5 read $((n1 - n0)) RPCs from OST $peer"
	(( n1 == n0 )) || error "OST $peer read $((n1 - n0)) RPCs, expected 0"
}
run_test 54m "reconstruction uses survivor pages read ahead"

test_54n() {
	local tf=$DIR/$tfile
	local want=$TMP/$tfile.want
	local got=$TMP/$tfile.got
	local data_osts parity_osts mask ms
	local param=ost.OSS.ost_io.threads_min
	local node ncpt tmin

	(( OSTCOUNT >= 4 )) || skip "need >= 4 OSTs"
	(( OST1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need OST >= 2.17.62 for per-OST read delay"
	enable_ec

	stack_trap "rm -f $tf $want $got"
	$LFS setstripe -E -1 -S 1M -c 3 --ec 3+1 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=6 || error "write failed"
	$LFS mirror resync $tf || error "resync failed"
	ec_classify_osts $tf
	(( ${#data_osts[@]} == 3 )) || error "layout: data=${data_osts[*]}"
	(( data_osts[1] < 16 && data_osts[2] < 16 )) ||
		skip "OST ${data_osts[1]}/${data_osts[2]} not in fail_val mask"
	ec_readahead_off
	ec_54_read_block $tf 0 $want
	sync; echo 3 > /proc/sys/vm/drop_caches

	# with stripe 0 out of service, block 0 is rebuilt from stripes 1
	# and 2, each delayed 1s, which are read in parallel
	ec_54_deactivate ${data_osts[0]}
	stack_trap "ec_ost_fail_loc 0 0"
	mask=$(( 0x10000 | (1 << data_osts[1]) | (1 << data_osts[2]) ))
#define OBD_FAIL_OST_BRW_PAUSE_READ_IDX	0x257
	ec_ost_fail_loc 0x257 $mask
	# an OSS keeps two ost_io threads of each CPU partition for other
	# requests, so it needs four to serve both delayed reads at once
	for node in $(osts_nodes | tr ',' ' '); do
		ncpt=$(do_node $node $LCTL get_param -n cpu_partition_table |
		       wc -l)
		tmin=$(do_node $node $LCTL get_param -n $param)
		(( tmin < 4 * ncpt )) || continue
		stack_trap "do_node $node $LCTL set_param $param=$tmin"
		do_node $node $LCTL set_param $param=$((4 * ncpt)) ||
			error "cannot set $param=$((4 * ncpt)) on $node"
		(( $(do_node $node $LCTL get_param -n ${param%_min}_started) >=
		   4 * ncpt )) || error "$param did not start threads on $node"
	done
	ec_54_read_block $tf 0 $got
	ms=$EC_READ_MS
	ec_ost_fail_loc 0 0
	cmp $want $got || error "reconstructed block 0 wrong data"
	echo "reconstruction with two survivors 1s slow: ${ms}ms"
	(( ms >= 900 && ms < 1800 )) ||
		error "read took ${ms}ms, expected about 1000ms"
}
run_test 54n "reconstruction reads survivor stripes in parallel"

test_54o() {
	local tf data_osts parity_osts
	local param
	local ost old n t0

	(( OST1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need OST >= 2.17.62 for per-OST read delay"

	ec_54_setup
	ost=${data_osts[1]}
	# only the slow OST gets a low floor, as in ec_54_hedge()
	param=osc.$FSNAME-OST$(printf %04x $ost)-osc-[^M][^D][^T]*
	param+=.slow_read_min_ms
	stack_trap "ec_ost_fail_loc 0 0"
	old=$($LCTL get_param -n $param | head -1)
	stack_trap "$LCTL set_param $param=$old > /dev/null"
	$LCTL set_param $param=50 > /dev/null || error "cannot set $param"

	# every read of stripe 1 takes 1s longer, so its own latency
	# estimate gives it a soft deadline well over that
	ec_slow_read_pct 0
#define OBD_FAIL_OST_BRW_PAUSE_READ_IDX	0x257
	ec_ost_fail_loc_on $ost 0x257 $((ost + 1))
	for n in 1 2 3 4; do
		dd if=$tf of=/dev/null bs=1M count=1 skip=1 iflag=direct ||
			error "read $n of stripe 1 failed"
	done

	# a direct read of the last page of stripe 0 and all of stripe 1
	# reaches the quorum with that one page, which takes a few ms: the
	# deadline of the 1M read of stripe 1 scales with its 256 pages, so
	# it is not abandoned after 30 times those few ms
	ec_slow_read_pct 3000
	t0=$(ec_slow_read_stat $ost soft_timeouts)
	$MULTIOP $tf oO_RDONLY:O_DIRECT:z1044480r1052672c ||
		error "read of [1M-4K, 2M) failed"
	ec_ost_fail_loc_on $ost 0 0
	n=$(ec_slow_read_stat $ost soft_timeouts)
	(( n == t0 )) ||
		error "OST $ost soft_timeouts $t0 -> $n, stripe 1 abandoned"
}
run_test 54o "raid set deadline scales with the pages of each stripe"

test_54p() {
	local tf data_osts parity_osts

	(( OST1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need OST >= 2.17.62 for per-OST read delay"

	# the EC component starts at 1M, in the middle of a stripe row: its
	# raid sets still start at stripe 0 of rows counted from offset 0
	ec_54_setup "-E 1M -c 1"
	ec_54_hedge 2
}
run_test 54p "raid set peer deadline in a component not at offset 0"

# Start enough I/O threads on the OSS of each data stripe for a read RPC
# to every OST of the raid sets at once.  Each read of the slow OST holds
# a thread for its delay, and a raid set whose peer RPC waits behind them
# on the same OSS reaches no quorum, so its slow RPC gets no deadline.
ec_54_oss_threads() {
	local param=ost.OSS.ost_io.threads_min
	local mrif=$($LCTL get_param -n \
		osc.*OST*-osc-[^M][^D][^T]*.max_rpcs_in_flight |
		sort -n | tail -1)
	local facet ncpts old max want ost

	for ost in "${data_osts[@]}"; do
		facet=ost$((ost + 1))
		ncpts=$(check_cpt_number $facet)
		old=$(do_facet $facet $LCTL get_param -n $param)
		max=$(do_facet $facet $LCTL get_param -n \
		      ost.OSS.ost_io.threads_max)
		want=$((2 * (mrif + 1) * ncpts))
		(( want <= max )) || {
			echo "$facet: threads_min capped at threads_max=$max"
			want=$max; }
		(( want > old )) || continue
		stack_trap "do_facet $facet $LCTL set_param $param=$old \
			    > /dev/null"
		do_facet $facet $LCTL set_param $param=$want > /dev/null ||
			error "cannot set $param=$want on $facet"
	done
}

test_54q() {
	local tf data_osts parity_osts

	(( OST1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need OST >= 2.17.62 for per-OST read delay"

	# with 64KiB stripes, the 2MiB read of ec_54_hedge() covers 16 raid
	# sets, whose rows of each stripe may go in one RPC: the slow stripe's
	# RPC is no larger than its peer's, so its deadline is not scaled up
	# by the number of rows, which a large slow_read_pct would make longer
	# than the delay of the slow stripe
	ec_54_setup "" 64K
	ec_54_oss_threads
	ec_54_hedge 0 3000
}
run_test 54q "raid set peer deadline for RPCs of several raid sets"

test_55a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Tiny files: 1 byte and 4K (one page).
	# With 3+1 EC and 6 data stripes, only stripe 0
	# has any data. All other stripes are beyond-EOF.
	# Tests the i_size cap in lov_ecio_add_data_sub
	# that prevents false LSS_READ_ERR for empty stripes.
	local -a sizes=(1 4096)
	local -a labels=("1-byte" "4K-one-page")

	local i
	for ((i = 0; i < ${#sizes[@]}; i++)); do
		local sz=${sizes[$i]}
		echo "** ${labels[$i]} (${sz} bytes)"

		rm -f $tf
		$LFS setstripe -E eof -S 1M -c 6 --ec 3+1 \
			$tf ||
			error "setstripe failed for ${labels[$i]}"
		dd if=/dev/urandom of=$tf bs=1 count=$sz ||
			error "dd ${labels[$i]} failed"
		$LFS mirror resync $tf ||
			error "resync ${labels[$i]} failed"

		local sum=$(md5sum $tf | awk '{print $1}')

		# Only stripe 0 holds data in a file this small, and
		# safe_osts is sorted by OST index, so its first entry is
		# usually an OST this read never touches.
		ec_data_stripe_osts $tf 0
		local victim=${EC_STRIPE_OSTS[0]}

		ec_deactivate_ost $victim
		cancel_lru_locks osc

		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $victim

		[[ "$sum" == "$got" ]] ||
			error "${labels[$i]}: $sum != $got"

		echo "** ${labels[$i]} OK"
	done
}
run_test 55a "test EC recovery with tiny files (1 byte, one page)"

test_56a() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs for 2+1"
	$LCTL get_param mdc.*.import | grep -q client_encryption ||
		skip "client encryption not supported"

	# remount with a dummy key, which encrypts every new directory
	stack_trap "umount_client $MOUNT; mount_client $MOUNT $MOUNT_OPTS"
	umount_client $MOUNT || error "umount $MOUNT failed"
	mount_client $MOUNT $MOUNT_OPTS,test_dummy_encryption ||
		error "mount with test_dummy_encryption failed"
	enable_ec

	local tf=$DIR/$tdir/$tfile

	mkdir $DIR/$tdir || error "mkdir $tdir failed"
	stack_trap "rm -rf $DIR/$tdir"
	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"
	lsattr $tf | grep -q "^[^ ]*E" || error "$tf is not encrypted"
	# stripe 1 has a hole at the start, which the OST stores as zeroes
	# but which encrypts to non-zero data
	dd if=/dev/urandom of=$tf bs=1M count=1 || error "dd stripe 0 failed"
	dd if=/dev/urandom of=$tf bs=4k count=1 seek=384 conv=notrunc ||
		error "dd stripe 1 failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	cancel_lru_locks osc

	local sum=$(md5sum < $tf | awk '{print $1}')

	ec_data_stripe_osts $tf 0
	local victim=${EC_STRIPE_OSTS[0]}

	ec_deactivate_ost $victim

	# rebuild stripe 0 from stripe 1 and the parity read from the OSTs
	cancel_lru_locks osc
	local got=$(md5sum < $tf | awk '{print $1}')

	[[ "$got" == "$sum" ]] || error "cold read $got != $sum"

	# rebuild it again with stripe 1, including its hole, in the cache
	cancel_lru_locks osc
	dd if=$tf of=/dev/null bs=1M skip=1 || error "read stripe 1 failed"
	got=$(md5sum < $tf | awk '{print $1}')

	[[ "$got" == "$sum" ]] || error "cached read $got != $sum"
}
run_test 56a "test EC recovery of an encrypted file"

test_56b() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs for 2+1"
	$LCTL get_param mdc.*.import | grep -q client_encryption ||
		skip "client encryption not supported"

	# remount with a dummy key, which encrypts every new directory
	stack_trap "umount_client $MOUNT; mount_client $MOUNT $MOUNT_OPTS"
	umount_client $MOUNT || error "umount $MOUNT failed"
	mount_client $MOUNT $MOUNT_OPTS,test_dummy_encryption ||
		error "mount with test_dummy_encryption failed"
	enable_ec

	local tf=$DIR/$tdir/$tfile
	local out=$TMP/$tfile.md5

	mkdir $DIR/$tdir || error "mkdir $tdir failed"
	stack_trap "rm -rf $DIR/$tdir $out"
	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"
	lsattr $tf | grep -q "^[^ ]*E" || error "$tf is not encrypted"
	dd if=/dev/urandom of=$tf bs=1M count=2 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	cancel_lru_locks osc

	local sum=$(md5sum < $tf | awk '{print $1}')

	ec_data_stripe_osts $tf 0 1
	local ost=$((EC_STRIPE_OSTS[1] + 1))

	ec_deactivate_ost ${EC_STRIPE_OSTS[0]}

	# cache stripe 1, which the recovery of stripe 0 reads again as
	# stored on the OST, then stop its OST for a while
	cancel_lru_locks osc
	dd if=$tf of=/dev/null bs=1M skip=1 || error "read stripe 1 failed"
	stop ost$ost || error "stop ost$ost failed"
	stack_trap "facet_up ost$ost || \
		start ost$ost $(ostdevname $ost) $OST_MOUNT_OPTS"
	wait_osc_import_state client ost$ost DISCONN ||
		error "ost$ost import not disconnected"

	# the read returns the data once ost$ost is back
	timeout 300 md5sum < $tf > $out &
	local pid=$!
	stack_trap "kill $pid 2> /dev/null || true"

	sleep 5
	start ost$ost $(ostdevname $ost) $OST_MOUNT_OPTS ||
		error "start ost$ost failed"
	wait $pid || error "read failed while ost$ost was restarted"

	local got=$(awk '{print $1}' $out)

	[[ "$got" == "$sum" ]] || error "read $got != $sum"
}
run_test 56b "EC recovery of an encrypted file waits for a cached stripe"

test_58a() {
	(( OSTCOUNT >= 4 )) || skip "needs >= 4 OSTs for 2+2"
	enable_ec

	# Test parity_used[] with every 2-OST combination.  With 2 parity
	# OSTs, degrading 2 data OSTs exercises parity selection and
	# coefficient matrix construction in lov_recover_data().  Every
	# pair also covers each pair of stripe positions in a row.
	local tf=$DIR/$tfile
	# data stripes, parity stripes, file size in MiB
	local geoms=("2 2 6")

	(( EC_CSTRIPE < 2 )) ||
		geoms+=("$EC_DSTRIPE $EC_CSTRIPE $((2 * EC_DSTRIPE))")

	stack_trap "rm -f $tf"
	stack_trap "ec_stop_read_fault"

	local g dstripe cstripe mb sum got i j n
	for g in "${geoms[@]}"; do
		read -r dstripe cstripe mb <<< "$g"
		rm -f $tf
		$LFS setstripe -S 1M -c $dstripe --ec $dstripe+$cstripe $tf ||
			error "setstripe $dstripe+$cstripe failed"
		dd if=/dev/urandom of=$tf bs=1M count=$mb ||
			error "dd ${mb}M failed"
		$LFS mirror resync $tf ||
			error "resync $dstripe+$cstripe failed"

		sum=$(md5sum $tf | awk '{print $1}')

		ec_classify_osts $tf
		n=${#safe_osts[@]}
		(( n >= 2 )) || error "$dstripe+$cstripe: $n safe data OSTs"

		for ((i = 0; i < n - 1; i++)); do
			for ((j = i + 1; j < n; j++)); do
				ec_start_read_fault $tf ${safe_osts[i]} \
					${safe_osts[j]}
				got=$(md5sum $tf | awk '{print $1}')
				ec_stop_read_fault
				[[ "$sum" == "$got" ]] ||
					error "$dstripe+$cstripe" \
					      "OST${safe_osts[i]}+" \
					      "OST${safe_osts[j]}:" \
					      "$sum != $got"
				echo "  $dstripe+$cstripe OST${safe_osts[i]}+" \
				     "OST${safe_osts[j]} OK"
			done
		done
	done
}
run_test 58a "EC parity_used[] with every pair of failed data OSTs"

test_58b() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	# Combined stress: PFL 4+2 with 2 degraded data stripes
	# and stripe rotation from non-zero e_start. Tests the
	# interaction of parity_eof, err_array, and parity_used[]
	# all together under PFL offset mapping.
	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local sizes="3 5 8 12 17"

	for sz in $sizes; do
		rm -f $tf
		$LFS setstripe \
			-E 4M -S 1M -c 4 --ec 4+2 \
			-E eof -S 1M -c 4 --ec 4+2 $tf ||
			error "setstripe PFL 4+2 failed"
		dd if=/dev/urandom of=$tf bs=1M count=$sz ||
			error "dd ${sz}M failed"
		$LFS mirror resync $tf ||
			error "resync ${sz}M failed"

		local sum=$(md5sum $tf | awk '{print $1}')

		ec_classify_osts $tf
		(( ${#safe_osts[@]} >= 2 )) ||
			skip_env "need >= 2 safe data OSTs (sz=$sz)"
		local v1=${safe_osts[0]}
		local v2=${safe_osts[1]}

		ec_deactivate_ost $v1
		ec_deactivate_ost $v2
		cancel_lru_locks osc

		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $v2
		ec_reactivate_ost $v1

		[[ "$sum" == "$got" ]] ||
			error "PFL 4+2 sz=${sz}M " \
				"OST${v1}+OST${v2}:" \
				"$sum != $got"
		echo "  sz=${sz}M OST${v1}+OST${v2} OK"
	done
}
run_test 58b "EC combined PFL 4+2 with 2 degraded + rotation"

test_59a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# PFL: [0,4M) + [4M,EOF), both 4+2 (2 parity for 2-down)
	$LFS setstripe \
		-E 4M -S 1M -c 4 --ec 4+2 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe PFL failed"

	# Write 2M, skip to 6M, write 4M => spans comp boundary
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "dd first 2M failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 seek=6 ||
		error "dd at offset 6M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"

	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$sum" == "$got" ]] ||
			error "PFL sparse OST$ost:" \
				"$sum != $got"
		echo "  OST$ost OK"
	done

	# 2-down test (needs pcount >= 2, so 4+2 layout)
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs for 2-down"

	local v1=${safe_osts[0]}
	local v2=${safe_osts[1]}
	ec_deactivate_ost $v1
	ec_deactivate_ost $v2
	cancel_lru_locks osc
	local got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $v2
	ec_reactivate_ost $v1
	[[ "$sum" == "$got" ]] ||
		error "PFL sparse 2-down: $sum != $got"
	echo "** PFL sparse with 2 OSTs down OK"
}
run_test 59a "EC recovery with sparse PFL file spanning components"

test_60a() {
	enable_ec

	local tf=$DIR/$tfile
	local k=$EC_DSTRIPE
	local m=1048576
	local nd=one

	(( EC_CSTRIPE < 2 )) || nd=two
	stack_trap "rm -f $tf"
	stack_trap "ec_stop_read_fault"

	# mid: truncate 2 rows to 2.5M, in the middle of a stripe
	# row: truncate 3 rows to the first row boundary
	# zero: truncate 2 rows to 0, read it degraded, write a partial row
	# extend: truncate 2 rows to 2M, resync, extend to 3 rows
	local recipe mb size sum sum_row got
	for recipe in mid row zero extend; do
		echo "truncate recipe $recipe"
		rm -f $tf
		$LFS setstripe -S 1M -c $k $EC_ARG $tf ||
			error "setstripe failed"
		mb=$((2 * k))
		[[ $recipe != row ]] || mb=$((3 * k))
		dd if=/dev/urandom of=$tf bs=1M count=$mb ||
			error "dd $recipe ${mb}M failed"
		$LFS mirror resync $tf || error "resync $recipe 1 failed"

		case $recipe in
		mid)
			size=$((2 * m + m / 2))
			$TRUNCATE $tf $size || error "truncate $recipe failed"
			;;
		row)
			sum_row=$(dd if=$tf bs=1M count=$k 2>/dev/null | md5sum)
			size=$((k * m))
			$TRUNCATE $tf $size || error "truncate $recipe failed"
			[[ "$(md5sum < $tf)" == "$sum_row" ]] ||
				error "first row changed by truncate"
			;;
		zero)
			$TRUNCATE $tf 0 || error "truncate $recipe failed"
			ec_start_read_fault $tf
			(( $(stat -c %s $tf) == 0 )) ||
				error "size $(stat -c %s $tf) != 0"
			# read through the client rather than asking fstat:
			# wc -c on a regular file takes the stat shortcut
			got=$(dd if=$tf bs=1M 2>/dev/null | wc -c)
			ec_stop_read_fault
			(( got == 0 )) ||
				error "read $got bytes from truncated file"

			size=$(((k + 1) * m))
			dd if=/dev/urandom of=$tf bs=1M count=$((k + 1)) ||
				error "dd $recipe rewrite failed"
			;;
		extend)
			$TRUNCATE $tf $((2 * m)) ||
				error "truncate $recipe failed"
			$LFS mirror resync $tf ||
				error "resync $recipe 2 failed"
			size=$((3 * k * m))
			dd if=/dev/urandom of=$tf bs=1M count=$((3 * k - 2)) \
				seek=2 || error "dd $recipe extend failed"
			;;
		esac
		$LFS mirror resync $tf || error "resync $recipe failed"

		# the size must not depend on the OST that is down
		ec_start_read_fault $tf
		(( $(stat -c %s $tf) == size )) ||
			error "$recipe size $(stat -c %s $tf) != $size"
		ec_stop_read_fault

		sum=$(md5sum $tf | awk '{print $1}')
		if [[ $recipe == extend ]]; then
			ec_check_degraded $tf $sum $nd
		else
			ec_check_degraded $tf $sum one
		fi
	done
}
run_test 60a "EC recovery after truncate"

test_60d() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# PFL: comp1 [0,16M] 2+1, comp2 [16M,EOF] 4+2
	$LFS setstripe -E 16M -S 1M -c 2 --ec 2+1 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe PFL failed"

	# Write 32M spanning both components, resync
	dd if=/dev/urandom of=$tf bs=1M count=32 ||
		error "dd write failed"
	$LFS mirror resync $tf || error "resync failed"

	# Save comp1 checksum before truncate
	local sum_comp1=$(dd if=$tf bs=1M count=16 \
		2>/dev/null | md5sum | awk '{print $1}')

	# Truncate at component boundary (16M) — removes comp2
	$TRUNCATE $tf $((16 * 1024 * 1024)) ||
		error "truncate to 16M failed"
	$LFS mirror resync $tf ||
		error "resync after trunc failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	[[ "$sum_comp1" == "$sum" ]] ||
		error "comp1 changed by truncate: $sum_comp1 != $sum"

	# Degrade and verify comp1 recovers.  The truncate leaves comp2 in
	# the layout, so its OSTs stay in the classification even though
	# nothing reads them now; restrict the choice to comp1's own two
	# data stripes, both of which still hold 8M of the file.  This
	# layout needs 9 objects and rarely gets 9 distinct OSTs, so one
	# of the two usually doubles as parity.
	ec_pick_data_ost $tf 0 1 ||
		skip_env "no parity-free data OST in comp1"
	local victim=$EC_PICKED_OST
	echo "** Deactivating data OST $victim"

	ec_deactivate_ost $victim
	cancel_lru_locks osc

	local got=$(md5sum $tf | awk '{print $1}')
	[[ "$sum" == "$got" ]] ||
		error "60d: comp-boundary truncate recovery" \
			"failed: $sum != $got"

	local sz=$(stat -c %s $tf)
	(( sz == 16 * 1024 * 1024 )) ||
		error "size mismatch: $sz != 16777216"

	# Verify no data beyond comp boundary
	local tail=$(dd if=$tf bs=1M skip=16 count=1 \
		2>/dev/null | wc -c)
	(( tail == 0 )) ||
		error "got $tail bytes beyond comp boundary"

	echo "** EC recovery after PFL comp-boundary truncate OK"
}
run_test 60d "EC recovery after PFL component-boundary truncate"

test_61a() {
	enable_ec

	local tf=$DIR/$tfile
	local k=1024
	local m=1048576
	local row=$((EC_DSTRIPE * m))
	# stripe size and file size: sub-stripe sizes, a partial second
	# stripe, an incomplete row, and several full rows
	local cases=(
		"$m $((4 * k))" "$m $((32 * k))" "$m $((64 * k))"
		"$m $((512 * k))" "$m $((m - 1))" "$m $((m * 3 / 2))"
		"$m $((row - m))"
		"$((64 * k)) 1" "$((64 * k)) $((4 * k))"
		"$((64 * k)) $((64 * k - 1))" "$((64 * k)) $m"
		"$((256 * k)) $row"
		"$((4 * m)) $((4 * row))"
	)

	stack_trap "rm -f $tf"
	stack_trap "ec_stop_read_fault"

	local c ssize fsize sum
	for c in "${cases[@]}"; do
		read -r ssize fsize <<< "$c"
		echo "stripe size $ssize, file size $fsize"
		rm -f $tf
		$LFS setstripe -S $ssize -c $EC_DSTRIPE $EC_ARG $tf ||
			error "setstripe -S $ssize failed"
		dd if=/dev/urandom of=$tf bs=$fsize count=1 iflag=fullblock ||
			error "dd $fsize failed"
		$LFS mirror resync $tf || error "resync $ssize/$fsize failed"
		sum=$(md5sum $tf | awk '{print $1}')

		# fail the OST of the first data stripe, which a file of any
		# size has data on
		ec_check_degraded $tf $sum one
	done
}
run_test 61a "EC recovery with various file and stripe sizes"

test_61c() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# PFL: comp1 [0,4M) 4+2 64K stripes (swidth=256K)
	# comp2 [4M,EOF) 4+2 1M stripes
	# File stays within comp1 at sub-stripe size
	$LFS setstripe \
		-E 4M -S 64K -c 4 --ec 4+2 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe PFL failed"

	# Write less than one 64K stripe (32K)
	dd if=/dev/urandom of=$tf bs=32K count=1 ||
		error "dd 32K failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"

	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$sum" == "$got" ]] ||
			error "PFL sub-stripe OST$ost:" \
				"$sum != $got"
		echo "  OST$ost OK"
	done
}
run_test 61c "EC recovery sub-stripe file in PFL with 64K stripes"

test_61d() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 4+2, 1M stripe: sub-stripe file with 2 OSTs down
	$LFS setstripe -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"

	dd if=/dev/urandom of=$tf bs=100K count=1 ||
		error "dd 100K failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	# A 100K file occupies stripe 0 only.  Fail that stripe's OST plus
	# one more, so the 2-down case really loses the stripe being read
	# rather than two OSTs the read never reaches.
	ec_data_stripe_osts $tf 0 1

	local v1=${EC_STRIPE_OSTS[0]}
	local v2=${EC_STRIPE_OSTS[1]}

	ec_deactivate_ost $v1
	ec_deactivate_ost $v2
	cancel_lru_locks osc
	local got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $v2
	ec_reactivate_ost $v1
	[[ "$sum" == "$got" ]] ||
		error "sub-stripe 2-down: $sum != $got"
	echo "** sub-stripe 100K with 2 OSTs down OK"
}
run_test 61d "EC recovery sub-stripe file with 2 OST failures"

test_62a() {
	enable_ec

	local tf=$DIR/$tfile
	local nd=one
	local m=1048576

	(( EC_CSTRIPE < 2 )) || nd=two
	stack_trap "rm -f $tf"
	stack_trap "ec_stop_read_fault"

	local recipe size sum i
	for recipe in staged unaligned small; do
		echo "append recipe $recipe"
		rm -f $tf
		$LFS setstripe -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
			error "setstripe failed"

		case $recipe in
		staged)	# 3 appends of 2M, resync after each
			for i in 1 2 3; do
				dd if=/dev/urandom of=$tf bs=1M count=2 \
					oflag=append conv=notrunc ||
					error "append $i failed"
				$LFS mirror resync $tf ||
					error "resync $i failed"
			done
			size=$((6 * m))
			;;
		unaligned) # 3M, 1M, 512K, 3M, then a single resync
			dd if=/dev/urandom of=$tf bs=1M count=3 ||
				error "write 3M failed"
			dd if=/dev/urandom of=$tf bs=1M count=1 \
				oflag=append conv=notrunc ||
				error "append 1M failed"
			dd if=/dev/urandom of=$tf bs=512K count=1 \
				oflag=append conv=notrunc ||
				error "append 512K failed"
			dd if=/dev/urandom of=$tf bs=1M count=3 \
				oflag=append conv=notrunc ||
				error "append last 3M failed"
			size=$((7 * m + m / 2))
			;;
		small)	# 10 appends of 100K, all inside stripe 0
			for ((i = 0; i < 10; i++)); do
				dd if=/dev/urandom of=$tf bs=100K count=1 \
					oflag=append conv=notrunc ||
					error "append $i failed"
			done
			size=$((1000 * 1024))
			;;
		esac
		$LFS mirror resync $tf || error "resync $recipe failed"

		(( $(stat -c %s $tf) == size )) ||
			error "$recipe size $(stat -c %s $tf) != $size"
		sum=$(md5sum $tf | awk '{print $1}')
		case $recipe in
		staged) ec_check_degraded $tf $sum each ;;
		*) ec_check_degraded $tf $sum $nd ;;
		esac
	done
}
run_test 62a "EC recovery after append writes"

test_62c() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# PFL: [0,4M) + [4M,EOF), both 4+2
	$LFS setstripe \
		-E 4M -S 1M -c 4 --ec 4+2 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe PFL failed"

	# Write 2M in comp1, resync
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "dd 2M failed"
	$LFS mirror resync $tf || error "resync 1 failed"

	# Append to cross into comp2
	dd if=/dev/urandom of=$tf bs=1M count=4 \
		oflag=append conv=notrunc ||
		error "append 4M failed"
	$LFS mirror resync $tf || error "resync 2 failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"

	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$sum" == "$got" ]] ||
			error "PFL append OST$ost:" \
				"$sum != $got"
		echo "  OST$ost OK"
	done
}
run_test 62c "EC recovery after append crossing PFL boundary"

test_63a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 4+2 layout, 1M stripes
	$LFS setstripe -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd 8M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 3 )) ||
		skip_env "need >= 3 safe data OSTs"

	# Cycle through each safe OST one at a time
	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$sum" == "$got" ]] ||
			error "cycle OST$ost: $sum != $got"
		echo "  OST$ost OK"
	done
	echo "** single-OST cycling OK"
}
run_test 63a "EC recovery cycling through each data OST"

test_63c() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 4+2 layout, 1M stripes
	$LFS setstripe -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd 8M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"

	# Deactivate first, read, deactivate second while
	# first is still down, read again, then recover
	local v1=${safe_osts[0]}
	local v2=${safe_osts[1]}

	ec_deactivate_ost $v1
	cancel_lru_locks osc
	local got1=$(md5sum $tf | awk '{print $1}')
	[[ "$sum" == "$got1" ]] ||
		error "1-down OST$v1: $sum != $got1"
	echo "  1-down OST$v1 OK"

	# Add second failure while first still down
	ec_deactivate_ost $v2
	cancel_lru_locks osc
	local got2=$(md5sum $tf | awk '{print $1}')
	[[ "$sum" == "$got2" ]] ||
		error "2-down OST${v1}+OST${v2}:" \
			"$sum != $got2"
	echo "  2-down OST${v1}+OST${v2} OK"

	# Recover first, read with only second down
	ec_reactivate_ost $v1
	cancel_lru_locks osc
	local got3=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $v2
	[[ "$sum" == "$got3" ]] ||
		error "swap to OST$v2-only:" \
			"$sum != $got3"
	echo "** progressive fail/recover cycle OK"
}
run_test 63c "EC recovery with progressive failure and partial recovery"

test_63d() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local ids

	stack_trap "rm -f $tf"

	# PFL: [0,4M) 2+1, [4M,EOF) 2+1 with two raidsets per stripe set,
	# so recovery reads parity of raidset 1 at a non-zero e_start.
	# A wider first component leaves too few OSTs on 8 OSTs, and lod
	# shrinks the second one to a single raidset.
	$LFS setstripe \
		-E 4M -S 1M -c 2 --ec 2+1 \
		-E eof -S 1M -c 4 --ec 2+1 $tf ||
		error "setstripe PFL failed"
	ids=($($LFS getstripe $tf | awk '/lcme_id/ { print $2 }'))
	verify_comp_parity $tf ${ids[3]}
	dd if=/dev/urandom of=$tf bs=1M count=12 ||
		error "dd 12M failed"
	$LFS mirror resync $tf || error "resync failed"
	# parity is instantiated by the resync
	(( $($LFS getstripe -I${ids[3]} -c $tf) == 2 )) ||
		error "second parity component is not 2 raidsets"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 3 )) ||
		skip_env "need >= 3 safe data OSTs"

	# Cycle: fail OST A, verify, reactivate A,
	# fail OST B, verify, reactivate B, ...
	local prev=""
	local ost
	for ost in "${safe_osts[@]}"; do
		[[ -n "$prev" ]] && ec_reactivate_ost $prev
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		[[ "$sum" == "$got" ]] ||
			error "PFL cycle OST$ost:" \
				"$sum != $got"
		echo "  OST$ost OK"
		prev=$ost
	done
	[[ -n "$prev" ]] && ec_reactivate_ost $prev
	echo "** PFL OST cycling OK"
}
run_test 63d "EC recovery cycling OSTs with PFL multi-raidset layout"

test_64a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local tf2=$DIR2/$tfile

	# check_and_setup_lustre() already mounts $MOUNT2 when the
	# session sets MOUNT_2; only tear down a mount this test made.
	if ! is_mounted $MOUNT2; then
		mkdir -p $MOUNT2
		mount_client $MOUNT2 || error "mount_client $MOUNT2 failed"
		stack_trap "umount_client $MOUNT2"
	fi
	enable_ec

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd 8M failed"
	$LFS mirror resync $tf || error "resync 1 failed"

	local sum1=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"
	local victim=${safe_osts[0]}

	ec_deactivate_ost $victim
	cancel_lru_locks osc

	local got2=$(md5sum $tf2 | awk '{print $1}')
	ec_reactivate_ost $victim

	[[ "$sum1" == "$got2" ]] ||
		error "mount2 after write1: $sum1 != $got2"

	echo "** mount2 reads mount1 data after resync OK"

	cancel_lru_locks osc
	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd overwrite failed"
	$LFS mirror resync $tf || error "resync 2 failed"

	local sum2=$(md5sum $tf | awk '{print $1}')
	[[ "$sum1" != "$sum2" ]] ||
		error "overwrite produced same checksum"

	ec_deactivate_ost $victim
	cancel_lru_locks osc

	got2=$(md5sum $tf2 | awk '{print $1}')
	ec_reactivate_ost $victim

	[[ "$sum2" == "$got2" ]] ||
		error "mount2 after write2: $sum2 != $got2"

	echo "** mount2 reads updated data after re-resync OK"
}
run_test 64a "mount2 EC recovery after mount1 write+resync cycles"

test_64d() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local tf2=$DIR2/$tfile

	# check_and_setup_lustre() already mounts $MOUNT2 when the
	# session sets MOUNT_2; only tear down a mount this test made.
	if ! is_mounted $MOUNT2; then
		mkdir -p $MOUNT2
		mount_client $MOUNT2 || error "mount_client $MOUNT2 failed"
		stack_trap "umount_client $MOUNT2"
	fi
	enable_ec

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"

	dd if=/dev/urandom of=$tf bs=1M count=4 ||
		error "dd mount1 failed"

	dd if=/dev/urandom of=$tf2 bs=1M count=4 \
		oflag=append conv=notrunc ||
		error "dd mount2 append failed"

	local fsize=$(stat -c '%s' $tf)
	(( fsize == 8388608 )) ||
		error "file size $fsize != 8388608"

	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"
	local victim=${safe_osts[0]}

	ec_deactivate_ost $victim
	cancel_lru_locks osc

	local got1=$(md5sum $tf | awk '{print $1}')
	local got2=$(md5sum $tf2 | awk '{print $1}')

	ec_reactivate_ost $victim

	[[ "$sum" == "$got1" ]] ||
		error "mount1 recovery: $sum != $got1"
	[[ "$sum" == "$got2" ]] ||
		error "mount2 recovery: $sum != $got2"

	echo "** multi-mount append + recovery OK"
}
run_test 64d "EC recovery after multi-mount append"

test_65b() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 4 PFL components with different EC configs
	$LFS setstripe \
		-E 2M -S 64K -c 4 --ec 4+2 \
		-E 8M -S 256K -c 2 --ec 2+1 \
		-E 32M -S 1M -c 4 --ec 4+2 \
		-E eof -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe 4-comp PFL failed"

	# Write 48M spanning all four components
	dd if=/dev/urandom of=$tf bs=1M count=48 ||
		error "dd 48M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"

	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$sum" == "$got" ]] ||
			error "4-comp OST$ost: $sum != $got"
		echo "  OST$ost OK"
	done
}
run_test 65b "EC recovery with 4-component PFL layout"

test_65c() {
	# The layout below is sparse from 2M to 20M, so resync has to find
	# the holes to know which stripe sets to skip.  ZFS lseek does not
	# report holes reliably for dirty data, as test 12b describes.
	[[ "$ost1_FSTYPE" != "zfs" ]] ||
		skip "LU-14217: lseek holes unreliable on ZFS"

	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 3 PFL components, data only in comp1 and comp3
	$LFS setstripe \
		-E 4M -S 1M -c 4 --ec 4+2 \
		-E 16M -S 1M -c 2 --ec 2+1 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe 3-comp PFL failed"

	# Write 2M in comp1, skip comp2, write 4M in comp3
	dd if=/dev/urandom of=$tf bs=1M count=2 ||
		error "dd comp1 2M failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 seek=20 ||
		error "dd comp3 at 20M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"

	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$sum" == "$got" ]] ||
			error "sparse 3-comp OST$ost:" \
				"$sum != $got"
		echo "  OST$ost OK"
	done
}
run_test 65c "EC recovery with sparse 3-component PFL layout"

test_65d() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 3 PFL components, all 4+2 for 2-down testing
	$LFS setstripe \
		-E 4M -S 1M -c 4 --ec 4+2 \
		-E 16M -S 1M -c 4 --ec 4+2 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe 3-comp PFL failed"

	dd if=/dev/urandom of=$tf bs=1M count=24 ||
		error "dd 24M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs for 2-down"

	local v1=${safe_osts[0]}
	local v2=${safe_osts[1]}

	ec_deactivate_ost $v1
	ec_deactivate_ost $v2
	cancel_lru_locks osc
	local got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $v2
	ec_reactivate_ost $v1
	[[ "$sum" == "$got" ]] ||
		error "3-comp 2-down: $sum != $got"
	echo "** 3-component PFL with 2 OSTs down OK"
}
run_test 65d "EC recovery with 3-comp PFL and 2 OST failures"

test_65e() {
	(( OSTCOUNT >= 5 )) || skip_env "needs >= 5 OSTs for 3+1 and 2+1"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 5 stripes with 2+1 make raidsets of 3+1 and 2+1, see test_31h.
	# No overstriping, so the 5 data stripes are on different OSTs, but
	# the parity of the 2+1 raidset may share an OST with the 3+1 one.
	$LFS setstripe -E eof -S 1M -c 5 --ec 2+1 $tf ||
		error "setstripe -c 5 --ec 2+1 failed"

	dd if=/dev/urandom of=$tf bs=1M count=10 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	local sum1=$(md5sum $tf | awk '{print $1}')

	# fail the middle data stripe of the 3+1 raidset
	ec_classify_osts $tf
	ec_start_read_fault $tf ${data_osts[1]}
	stack_trap "ec_stop_read_fault"

	local sum2=$(md5sum $tf | awk '{print $1}')
	[[ "$sum1" == "$sum2" ]] ||
		error "data changed after read fault: $sum1 vs $sum2"
}
run_test 65e "EC recovery of a 3+1 raidset with 2+1 EC"

test_66a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Two data mirrors, both with EC (2+1)
	$LFS setstripe -N -E eof -S 1M -c 2 --ec 2+1 \
		-N -E eof -S 1M -c 2 --ec 2+1 \
		$tf || error "setstripe 2-EC-mirror failed"

	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd 8M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	# Degrade every data mirror at once.  Failing one OST would leave
	# the other mirror intact and the read would be served from it
	# without any reconstruction.
	ec_mirror_victims $tf ||
		skip_env "no parity-free data OST per mirror"

	local ost
	for ost in "${EC_MIRROR_VICTIMS[@]}"; do
		ec_deactivate_ost $ost
	done
	cancel_lru_locks osc

	local got=$(md5sum $tf | awk '{print $1}')
	local read="md5sum"
	local bs pass

	# Reads smaller than a page, and reads of pages a previous EC read
	# rebuilt, which may come back through the other EC mirror.
	for bs in 4k 32k; do
		cancel_lru_locks osc
		for pass in 1 2; do
			[[ "$got" == "$sum" ]] || break 2
			read="dd bs=$bs pass $pass"
			got=$(dd if=$tf bs=$bs 2> /dev/null | md5sum |
			      awk '{print $1}')
		done
	done

	for ost in "${EC_MIRROR_VICTIMS[@]}"; do
		ec_reactivate_ost $ost
	done

	[[ "$sum" == "$got" ]] ||
		error "2-EC-mirror OSTs ${EC_MIRROR_VICTIMS[*]}:" \
			"$sum != $got ($read)"
	echo "  OSTs ${EC_MIRROR_VICTIMS[*]} OK"
}
run_test 66a "EC recovery with two EC data mirrors"

test_66b() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Mixed: one regular data mirror + one EC data mirror
	$LFS setstripe -N -E eof -S 1M -c 2 \
		-N -E eof -S 1M -c 2 --ec 2+1 \
		$tf || error "setstripe mixed failed"

	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd 8M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	# Degrade every data mirror at once.  Failing one OST would leave
	# the other mirror intact and the read would be served from it
	# without any reconstruction.
	ec_mirror_victims $tf ||
		skip_env "no parity-free data OST per mirror"

	local ost
	for ost in "${EC_MIRROR_VICTIMS[@]}"; do
		ec_deactivate_ost $ost
	done
	cancel_lru_locks osc

	local got=$(md5sum $tf | awk '{print $1}')

	for ost in "${EC_MIRROR_VICTIMS[@]}"; do
		ec_reactivate_ost $ost
	done

	[[ "$sum" == "$got" ]] ||
		error "mixed mirror OSTs ${EC_MIRROR_VICTIMS[*]}:" \
			"$sum != $got"
	echo "  OSTs ${EC_MIRROR_VICTIMS[*]} OK"
}
run_test 66b "EC recovery with mixed regular and EC mirrors"

test_66c() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Two EC mirrors with different configs: 2+2 and 2+1
	$LFS setstripe -N -E eof -S 1M -c 2 --ec 2+2 \
		-N -E eof -S 1M -c 2 --ec 2+1 \
		$tf || error "setstripe diff-EC failed"

	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd 8M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	# Degrade every data mirror at once.  Failing one OST would leave
	# the other mirror intact and the read would be served from it
	# without any reconstruction.
	ec_mirror_victims $tf ||
		skip_env "no parity-free data OST per mirror"

	local ost
	for ost in "${EC_MIRROR_VICTIMS[@]}"; do
		ec_deactivate_ost $ost
	done
	cancel_lru_locks osc

	local got=$(md5sum $tf | awk '{print $1}')

	for ost in "${EC_MIRROR_VICTIMS[@]}"; do
		ec_reactivate_ost $ost
	done

	[[ "$sum" == "$got" ]] ||
		error "diff-EC OSTs ${EC_MIRROR_VICTIMS[*]}:" \
			"$sum != $got"
	echo "  OSTs ${EC_MIRROR_VICTIMS[*]} OK"
}
run_test 66c "EC recovery with two different EC configs"

test_66d() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# Two EC mirrors (2+2) with 2 OST failures
	$LFS setstripe -N -E eof -S 1M -c 2 --ec 2+2 \
		-N -E eof -S 1M -c 2 --ec 2+2 \
		$tf || error "setstripe 2-EC failed"

	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd 8M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	# One victim per data mirror, so both mirrors are degraded at once.
	# Two victims picked by OST index could land in the same mirror and
	# leave the other one able to answer the read on its own.
	ec_mirror_victims $tf ||
		skip_env "no parity-free data OST per mirror"
	(( ${#EC_MIRROR_VICTIMS[@]} >= 2 )) ||
		skip_env "need a victim in each of the 2 mirrors"

	local ost
	for ost in "${EC_MIRROR_VICTIMS[@]}"; do
		ec_deactivate_ost $ost
	done
	cancel_lru_locks osc

	local got=$(md5sum $tf | awk '{print $1}')

	for ost in "${EC_MIRROR_VICTIMS[@]}"; do
		ec_reactivate_ost $ost
	done

	[[ "$sum" == "$got" ]] ||
		error "2-EC 2-down OSTs ${EC_MIRROR_VICTIMS[*]}:" \
			"$sum != $got"
	echo "** two EC mirrors with 2 OSTs down OK"
}
run_test 66d "EC recovery with two EC mirrors and 2 OST failures"

test_67a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"

	# Write initial data and resync parity
	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd initial failed"
	$LFS mirror resync $tf || error "resync initial failed"

	# Find which stripe index maps to which OST
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"
	local victim=${safe_osts[0]}

	# Find the stripe index for the victim OST so we
	# can write to other stripes while it's down
	local ids=($($LFS getstripe $tf |
		awk '/lcme_id/{print $2}'))
	local stripe_osts=($($LFS getstripe -I${ids[0]} \
		$tf | awk '/l_ost_idx:/ { print $5 }' |
		tr -d ","))
	local victim_idx=-1 i
	for ((i = 0; i < ${#stripe_osts[@]}; i++)); do
		[[ ${stripe_osts[$i]} -eq $victim ]] &&
			victim_idx=$i && break
	done
	(( victim_idx >= 0 )) ||
		error "victim OST$victim not in stripe map"

	# Pick a safe stripe to write to (not the victim)
	local write_idx=$(( (victim_idx + 1) % 4 ))

	ec_deactivate_ost $victim
	cancel_lru_locks osc

	# Write 1M to a stripe NOT on the degraded OST.  Note the injected
	# fault is OBD_FAIL_OST_BRW_READ_BULK, which fails reads only, so
	# the write itself is not degraded; what this checks is that a
	# write issued while one data object is unreadable still resyncs
	# and reconstructs correctly afterwards.
	dd if=/dev/urandom of=$tf bs=1M count=1 \
		seek=$write_idx conv=notrunc ||
		error "dd to stripe $write_idx failed"

	ec_reactivate_ost $victim
	$LFS mirror resync $tf ||
		error "resync after degraded write failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	# Verify recovery returns correct data
	ec_deactivate_ost $victim
	cancel_lru_locks osc
	local got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $victim

	[[ "$sum" == "$got" ]] ||
		error "degraded write recovery: $sum != $got"
	echo "** write to non-degraded stripe + recovery OK"
}
run_test 67a "EC write to available stripes with one OST unreadable"

test_68a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 2+1: 2 data stripes, 1 parity, max 1 failure
	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe 2+1 failed"

	# 6M = 3 full RAID sets with k=2
	dd if=/dev/urandom of=$tf bs=1M count=6 ||
		error "dd 6M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs for 2+1"

	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$sum" == "$got" ]] ||
			error "2+1 OST$ost: $sum != $got"
		echo "  2+1 OST$ost OK"
	done
}
run_test 68a "EC 2+1 recovery cycling all safe data OSTs"

test_68c() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# 4+1: 4 data stripes, 1 parity, max 1 failure
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+1 $tf ||
		error "setstripe 4+1 failed"

	# 16M = 4 full RAID sets with k=4
	dd if=/dev/urandom of=$tf bs=1M count=16 ||
		error "dd 16M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs for 4+1"

	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$sum" == "$got" ]] ||
			error "4+1 OST$ost: $sum != $got"
		echo "  4+1 OST$ost OK"
	done
}
run_test 68c "EC 4+1 recovery cycling all safe data OSTs"

test_68d() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# PFL with different EC geometry per component
	# comp1: 2+1 (3 OSTs), comp2: 4+2 (6 OSTs)
	$LFS setstripe -E 4M -S 1M -c 2 --ec 2+1 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe mixed PFL failed"

	# Write spanning both components
	dd if=/dev/urandom of=$tf bs=1M count=12 ||
		error "dd 12M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs for mixed PFL"

	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$sum" == "$got" ]] ||
			error "mixed PFL OST$ost:" \
				"$sum != $got"
		echo "  mixed PFL OST$ost OK"
	done
}
run_test 68d "EC recovery with mixed 2+1 and 4+2 PFL components"

test_69a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"

	# Write with O_DIRECT
	dd if=/dev/urandom of=$tf bs=1M count=8 oflag=direct ||
		error "dd DIO write failed"
	$LFS mirror resync $tf || error "resync failed"

	# Read back with buffered I/O for baseline
	local sum=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"

	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$sum" == "$got" ]] ||
			error "DIO-write OST$ost: $sum != $got"
		echo "  DIO-write OST$ost OK"
	done
}
run_test 69a "EC recovery after O_DIRECT writes"

test_69b() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"

	# DIO write with 2-OST failure tolerance
	dd if=/dev/urandom of=$tf bs=1M count=8 oflag=direct ||
		error "dd DIO write failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"
	local v1=${safe_osts[0]}
	local v2=${safe_osts[1]}

	ec_deactivate_ost $v1
	ec_deactivate_ost $v2
	cancel_lru_locks osc
	local got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $v2
	ec_reactivate_ost $v1

	[[ "$sum" == "$got" ]] ||
		error "DIO-write 2-down: $sum != $got"
	echo "** DIO write with 2 OSTs down OK"
}
run_test 69b "EC recovery after O_DIRECT write with 2 OST failures"

test_69c() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"

	# Initial buffered write + resync
	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd initial failed"
	$LFS mirror resync $tf || error "resync 1 failed"

	# DIO overwrite + resync
	dd if=/dev/urandom of=$tf bs=1M count=8 \
		oflag=direct conv=notrunc ||
		error "dd DIO overwrite failed"
	$LFS mirror resync $tf || error "resync 2 failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"
	local victim=${safe_osts[0]}

	ec_deactivate_ost $victim
	cancel_lru_locks osc
	local got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $victim

	[[ "$sum" == "$got" ]] ||
		error "DIO-overwrite recovery: $sum != $got"
	echo "** buffered write then DIO overwrite + recovery OK"
}
run_test 69c "EC recovery after buffered write then O_DIRECT overwrite"

test_69d() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	# PFL with DIO writes
	$LFS setstripe -E 4M -S 1M -c 4 --ec 4+2 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe PFL failed"

	dd if=/dev/urandom of=$tf bs=1M count=12 \
		oflag=direct || error "dd DIO PFL failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"
	local v1=${safe_osts[0]}
	local v2=${safe_osts[1]}

	# 1-down
	ec_deactivate_ost $v1
	cancel_lru_locks osc
	local got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $v1
	[[ "$sum" == "$got" ]] ||
		error "DIO PFL 1-down: $sum != $got"
	echo "** DIO PFL 1-OST down OK"

	# 2-down
	ec_deactivate_ost $v1
	ec_deactivate_ost $v2
	cancel_lru_locks osc
	got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $v2
	ec_reactivate_ost $v1
	[[ "$sum" == "$got" ]] ||
		error "DIO PFL 2-down: $sum != $got"
	echo "** DIO PFL 2-OSTs down OK"
}
run_test 69d "EC recovery after O_DIRECT write to PFL layout"

test_69e() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs for 2+1"
	$LCTL get_param mdc.*.import | grep -q client_encryption ||
		skip "client encryption not supported"

	# remount with a dummy key, which encrypts every new directory
	stack_trap "umount_client $MOUNT; mount_client $MOUNT $MOUNT_OPTS"
	umount_client $MOUNT || error "umount $MOUNT failed"
	mount_client $MOUNT $MOUNT_OPTS,test_dummy_encryption ||
		error "mount with test_dummy_encryption failed"
	enable_ec

	local tf=$DIR/$tdir/$tfile
	local raw=$TMP/$tfile.raw

	mkdir $DIR/$tdir || error "mkdir $tdir failed"
	stack_trap "rm -rf $DIR/$tdir $raw $raw.2"
	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"
	dd if=/dev/urandom of=$tf bs=1M count=3 || error "dd $tf failed"
	echo -n tail >> $tf
	$LFS mirror resync $tf || error "mirror resync failed"
	dd if=$tf of=$raw bs=1M iflag=direct,dsync,nonblock,noctty ||
		error "O_CIPHERTEXT read of $tf failed"

	ec_data_stripe_osts $tf 0
	local ost=$((${EC_STRIPE_OSTS[0]} + 1))

	# a lock cancel would wait for the stopped OST
	cancel_lru_locks osc
	stop ost$ost || error "stop ost$ost failed"
	stack_trap "facet_up ost$ost || \
		start ost$ost $(ostdevname $ost) $OST_MOUNT_OPTS; \
		wait_recovery_complete ost$ost; \
		wait_osc_import_ready client ost$ost"
	wait_osc_import_state client ost$ost "\(DISCONN\|IDLE\)"

	# O_CIPHERTEXT DIO must not fail or return clear text while the OST
	# is down, nor once it returns
	timeout 300 dd if=$tf of=$raw.2 bs=1M \
		iflag=direct,dsync,nonblock,noctty &
	local pid=$!
	stack_trap "kill $pid 2> /dev/null || true"

	start ost$ost $(ostdevname $ost) $OST_MOUNT_OPTS ||
		error "start ost$ost failed"
	wait $pid || error "O_CIPHERTEXT read failed after ost$ost returned"
	cmp $raw $raw.2 || error "O_CIPHERTEXT read returned wrong data"
}
run_test 69e "EC O_CIPHERTEXT DIO read with an unavailable OST"

test_70a() {
	enable_ec

	local tf=$DIR/$tfile
	local k=$EC_DSTRIPE
	local nd=one

	(( EC_CSTRIPE < 2 )) || nd=two
	stack_trap "rm -f $tf"
	stack_trap "ec_stop_read_fault"

	# recipe name, MiB to write first, then the overwrite dd arguments
	local recipes=(
		"mid $((2 * k)) bs=1M count=2 seek=$((k - 1))"
		"unaligned $((2 * k)) bs=512K count=1 seek=3"
		"extend $k bs=1M count=$k"
		"partial $((2 * k)) bs=1M count=$(((k + 1) / 2))"
		"pfl1 $((2 * k)) bs=1M count=$k"
		"pfl2 $((3 * k)) bs=1M count=$k seek=$k"
	)
	# mid: 2M across the first row boundary
	# unaligned: 512K at 1.5M, ending on a stripe boundary
	# extend: write a row, extend by 2 rows, rewrite the first row
	# partial: the first half of the first row
	# pfl1, pfl2: the first or the second PFL component only

	local r recipe mb args sum
	for r in "${recipes[@]}"; do
		read -r recipe mb args <<< "$r"
		echo "overwrite recipe $recipe"
		rm -f $tf
		if [[ $recipe == pfl* ]]; then
			$LFS setstripe -E ${k}M -S 1M -c $k $EC_ARG \
				-E eof -S 1M -c $k $EC_ARG $tf ||
				error "setstripe PFL failed"
		else
			$LFS setstripe -S 1M -c $k $EC_ARG $tf ||
				error "setstripe failed"
		fi

		dd if=/dev/urandom of=$tf bs=1M count=$mb ||
			error "dd $recipe ${mb}M failed"
		$LFS mirror resync $tf || error "resync $recipe 1 failed"
		if [[ $recipe == extend ]]; then
			dd if=/dev/urandom of=$tf bs=1M count=$((2 * k)) \
				seek=$k || error "dd $recipe extend failed"
			$LFS mirror resync $tf ||
				error "resync $recipe 2 failed"
		fi
		dd if=/dev/urandom of=$tf $args conv=notrunc ||
			error "dd $recipe overwrite failed"
		$LFS mirror resync $tf || error "resync $recipe failed"

		sum=$(md5sum $tf | awk '{print $1}')
		case $recipe in
		mid|pfl2) ec_check_degraded $tf $sum each ;;
		extend|partial) ec_check_degraded $tf $sum $nd ;;
		*) ec_check_degraded $tf $sum one ;;
		esac
	done
}
run_test 70a "EC recovery after overwrite and resync"

test_71a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	stack_trap "rm -f $DIR/$tfile.*"

	# Create 8 EC files with different sizes
	local files=()
	local sums=()
	local i
	for ((i = 0; i < 8; i++)); do
		local f=$DIR/${tfile}.${i}
		$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $f ||
			error "setstripe file $i failed"
		local sz=$(( (i + 1) * 2 ))
		dd if=/dev/urandom of=$f bs=1M count=$sz ||
			error "dd file $i (${sz}M) failed"
		$LFS mirror resync $f ||
			error "resync file $i failed"
		files+=("$f")
		sums+=($(md5sum $f | awk '{print $1}'))
	done

	# Degrade one OST, verify ALL files
	ec_classify_osts ${files[0]}
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"
	local victim=${safe_osts[0]}

	ec_deactivate_ost $victim
	cancel_lru_locks osc

	for ((i = 0; i < 8; i++)); do
		local got=$(md5sum ${files[$i]} | awk '{print $1}')
		[[ "${sums[$i]}" == "$got" ]] ||
			error "file $i OST$victim:" \
				"${sums[$i]} != $got"
		echo "  file $i OK"
	done
	ec_reactivate_ost $victim

	echo "** 8 files all recovered with 1 OST down"
}
run_test 71a "EC batch recovery: 8 files with 1 OST failure"

test_71b() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	stack_trap "rm -f $DIR/$tfile.*"

	# Mix of EC geometries in different files
	local f1=$DIR/${tfile}.2p1
	local f2=$DIR/${tfile}.4p2
	local f3=$DIR/${tfile}.2p2

	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $f1 ||
		error "setstripe 2+1 failed"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $f2 ||
		error "setstripe 4+2 failed"
	$LFS setstripe -E eof -S 1M -c 2 --ec 2+2 $f3 ||
		error "setstripe 2+2 failed"

	dd if=/dev/urandom of=$f1 bs=1M count=6 ||
		error "dd f1 failed"
	dd if=/dev/urandom of=$f2 bs=1M count=8 ||
		error "dd f2 failed"
	dd if=/dev/urandom of=$f3 bs=1M count=6 ||
		error "dd f3 failed"

	$LFS mirror resync $f1 || error "resync f1 failed"
	$LFS mirror resync $f2 || error "resync f2 failed"
	$LFS mirror resync $f3 || error "resync f3 failed"

	local s1=$(md5sum $f1 | awk '{print $1}')
	local s2=$(md5sum $f2 | awk '{print $1}')
	local s3=$(md5sum $f3 | awk '{print $1}')

	# Find an OST that is a safe data OST for all files
	ec_classify_osts $f2
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"
	local victim=${safe_osts[0]}

	ec_deactivate_ost $victim
	cancel_lru_locks osc

	local g1=$(md5sum $f1 | awk '{print $1}')
	local g2=$(md5sum $f2 | awk '{print $1}')
	local g3=$(md5sum $f3 | awk '{print $1}')
	ec_reactivate_ost $victim

	[[ "$s1" == "$g1" ]] ||
		error "2+1 file: $s1 != $g1"
	[[ "$s2" == "$g2" ]] ||
		error "4+2 file: $s2 != $g2"
	[[ "$s3" == "$g3" ]] ||
		error "2+2 file: $s3 != $g3"
	echo "** mixed geometry batch recovery OK"
}
run_test 71b "EC batch recovery: mixed geometries with 1 OST failure"

test_71c() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	stack_trap "rm -f $DIR/$tfile.*"

	# 5 files with different sizes, 2-OST failure
	local files=()
	local sums=()
	local sizes=(1 3 5 8 12)
	local i
	for ((i = 0; i < 5; i++)); do
		local f=$DIR/${tfile}.${i}
		$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $f ||
			error "setstripe file $i failed"
		dd if=/dev/urandom of=$f \
			bs=1M count=${sizes[$i]} ||
			error "dd file $i failed"
		$LFS mirror resync $f ||
			error "resync file $i failed"
		files+=("$f")
		sums+=($(md5sum $f | awk '{print $1}'))
	done

	ec_classify_osts ${files[0]}
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"
	local v1=${safe_osts[0]}
	local v2=${safe_osts[1]}

	ec_deactivate_ost $v1
	ec_deactivate_ost $v2
	cancel_lru_locks osc

	for ((i = 0; i < 5; i++)); do
		local got=$(md5sum ${files[$i]} | awk '{print $1}')
		[[ "${sums[$i]}" == "$got" ]] ||
			error "file $i 2-down:" \
				"${sums[$i]} != $got"
		echo "  file $i (${sizes[$i]}M) OK"
	done
	ec_reactivate_ost $v2
	ec_reactivate_ost $v1

	echo "** 5 files with 2 OSTs down OK"
}
run_test 71c "EC batch recovery: 5 varied files with 2 OST failures"

test_71d() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	stack_trap "rm -f $DIR/$tfile.*"

	# Mix of plain and PFL files
	local f1=$DIR/${tfile}.plain
	local f2=$DIR/${tfile}.pfl

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $f1 ||
		error "setstripe plain failed"
	$LFS setstripe -E 4M -S 1M -c 4 --ec 4+2 \
		-E eof -S 1M -c 4 --ec 4+2 $f2 ||
		error "setstripe PFL failed"

	dd if=/dev/urandom of=$f1 bs=1M count=8 ||
		error "dd plain failed"
	dd if=/dev/urandom of=$f2 bs=1M count=12 ||
		error "dd PFL failed"

	$LFS mirror resync $f1 || error "resync plain failed"
	$LFS mirror resync $f2 || error "resync PFL failed"

	local s1=$(md5sum $f1 | awk '{print $1}')
	local s2=$(md5sum $f2 | awk '{print $1}')

	ec_classify_osts $f1
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"

	local ost
	for ost in "${safe_osts[@]}"; do
		ec_deactivate_ost $ost
		cancel_lru_locks osc
		local g1=$(md5sum $f1 | awk '{print $1}')
		local g2=$(md5sum $f2 | awk '{print $1}')
		ec_reactivate_ost $ost
		[[ "$s1" == "$g1" ]] ||
			error "plain OST$ost: $s1 != $g1"
		[[ "$s2" == "$g2" ]] ||
			error "PFL OST$ost: $s2 != $g2"
		echo "  OST$ost: plain+PFL OK"
	done
}
run_test 71d "EC batch recovery: plain and PFL files cycling OSTs"

test_72a() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	enable_ec

	local ec_param=llite.$FSNAME-*.enable_erasure_coding
	local tf=$DIR/$tfile
	local sum

	stack_trap "rm -f $tf $tf.off"

	$LFS setstripe -E eof -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 || error "dd failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	sum=$(md5sum < $tf)

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) || skip_env "need a safe data OST"

	# with EC off, no new EC files and no rebuild from parity: a read
	# that needs a failed OST waits for it as for a file without parity
	stack_trap "$LCTL set_param $ec_param=1"
	$LCTL set_param $ec_param=0
	$LFS setstripe -E eof -c 2 --ec 2+1 $tf.off &&
		error "EC file created with $ec_param=0"

	ec_deactivate_ost ${safe_osts[0]}
	cancel_lru_locks osc
	[[ "$(timeout 30 md5sum < $tf)" != "$sum" ]] ||
		error "data rebuilt from parity with $ec_param=0"

	$LCTL set_param $ec_param=1
	cancel_lru_locks osc
	[[ "$(md5sum < $tf)" == "$sum" ]] ||
		error "data not rebuilt from parity with $ec_param=1"
}
run_test 72a "enable_erasure_coding=0 stops EC creation and parity rebuild"

test_73a() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local sz=16

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=$sz ||
		error "dd failed"
	$LFS mirror resync $tf || error "resync failed"

	# Compute md5 of whole file and individual 1M blocks
	local sum_full=$(md5sum $tf | awk '{print $1}')
	local block_sums=()
	local i
	for ((i = 0; i < sz; i++)); do
		block_sums+=($(dd if=$tf bs=1M skip=$i count=1 \
			2>/dev/null | md5sum | awk '{print $1}'))
	done

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"

	# Read blocks in random (non-sequential) order while
	# degraded to exercise EC recovery with seeks
	local victim=${safe_osts[0]}
	ec_deactivate_ost $victim
	cancel_lru_locks osc

	# Full sequential read first
	local got_full=$(md5sum $tf | awk '{print $1}')
	# NOTE: if this fails, it may indicate a bug in EC
	# recovery for sequential reads after degradation.
	[[ "$sum_full" == "$got_full" ]] ||
		error "full read OST$victim:" \
			"$sum_full != $got_full"

	cancel_lru_locks osc

	# Random-order single-block reads
	local order=($(shuf -i 0-$((sz - 1))))
	local failures=0
	for i in "${order[@]}"; do
		local got=$(dd if=$tf bs=1M skip=$i count=1 \
			2>/dev/null | md5sum | awk '{print $1}')
		if [[ "${block_sums[$i]}" != "$got" ]]; then
			echo "block $i: ${block_sums[$i]} != $got"
			failures=$((failures + 1))
		fi
	done
	ec_reactivate_ost $victim

	# NOTE: failures here may indicate a bug in EC
	# recovery when reading non-sequential offsets
	# (e.g. parity offset calculation per-stripe).
	(( failures == 0 )) ||
		error "$failures/$sz blocks failed random read"

	echo "** random-order block reads: all $sz OK"
}
run_test 73a "EC random/non-sequential reads during recovery"

test_73b() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec
	# need allocate-mode fallocate: osd-zfs only implements punch
	check_fallocate_or_skip ost1 alloc
	check_set_fallocate_or_skip

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"

	# Fallocate 16M, then write 8M into the middle
	fallocate -l 16M $tf ||
		error "fallocate 16M failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 seek=4 \
		conv=notrunc ||
		error "dd into fallocated region failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs"

	# 1-down recovery
	local victim=${safe_osts[0]}
	ec_deactivate_ost $victim
	cancel_lru_locks osc
	local got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $victim
	# NOTE: failure may indicate a bug in EC recovery
	# for sparse/fallocated regions (zero-fill vs
	# actual parity mismatch).
	[[ "$sum" == "$got" ]] ||
		error "fallocate 1-down OST$victim:" \
			"$sum != $got"
	echo "  fallocate 1-down OK"

	# Also test pure fallocate (no dd overwrites)
	local tf2=$DIR/${tfile}.pure
	stack_trap "rm -f $tf2"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf2 ||
		error "setstripe tf2 failed"
	fallocate -l 8M $tf2 ||
		error "fallocate tf2 failed"
	$LFS mirror resync $tf2 ||
		error "resync tf2 failed"

	local sum2=$(md5sum $tf2 | awk '{print $1}')
	ec_classify_osts $tf2
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "no safe data OSTs for tf2"
	victim=${safe_osts[0]}

	ec_deactivate_ost $victim
	cancel_lru_locks osc
	local got2=$(md5sum $tf2 | awk '{print $1}')
	ec_reactivate_ost $victim
	# NOTE: pure fallocate with no user data tests
	# whether EC recovery handles all-zero stripes.
	[[ "$sum2" == "$got2" ]] ||
		error "pure fallocate 1-down: $sum2 != $got2"

	echo "** fallocate EC recovery OK"
}
run_test 73b "EC recovery after fallocate"

test_73d() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"

	# Seed the file with initial data, resync parity
	dd if=/dev/urandom of=$tf bs=1M count=4 ||
		error "dd seed failed"
	$LFS mirror resync $tf || error "resync 1 failed"

	# Append 8M using O_APPEND via dd
	dd if=/dev/urandom of=$tf bs=1M count=8 \
		oflag=append conv=notrunc ||
		error "dd O_APPEND failed"
	$LFS mirror resync $tf || error "resync 2 failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	local fsize=$(stat -c '%s' $tf)
	(( fsize == 12 * 1048576 )) ||
		error "expected 12M, got $fsize bytes"

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"

	# 1-down degraded read
	local v1=${safe_osts[0]}
	ec_deactivate_ost $v1
	cancel_lru_locks osc
	local got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $v1
	# NOTE: failure may indicate a bug in EC recovery
	# for appended regions where parity was computed
	# over the extended file range.
	[[ "$sum" == "$got" ]] ||
		error "O_APPEND 1-down: $sum != $got"
	echo "  O_APPEND 1-down OK"

	# 2-down degraded read
	ec_deactivate_ost ${safe_osts[0]}
	ec_deactivate_ost ${safe_osts[1]}
	cancel_lru_locks osc
	got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost ${safe_osts[1]}
	ec_reactivate_ost ${safe_osts[0]}
	[[ "$sum" == "$got" ]] ||
		error "O_APPEND 2-down: $sum != $got"
	echo "  O_APPEND 2-down OK"

	# Append in degraded mode. The BRW_READ_BULK fault
	# leaves the OSC import active and fails only reads,
	# so (unlike an inactive import) the append itself
	# succeeds; the new data lands in the data mirror
	# with parity left stale until the next resync.
	ec_deactivate_ost ${safe_osts[0]}
	dd if=/dev/urandom of=$tf bs=1M count=4 \
		oflag=append conv=notrunc ||
		error "degraded O_APPEND write failed"
	ec_reactivate_ost ${safe_osts[0]}

	fsize=$(stat -c '%s' $tf)
	(( fsize == 16 * 1048576 )) ||
		error "expected 16M after degraded append, " \
			"got $fsize bytes"

	# Restore parity over the extended range, then confirm
	# the whole file still reads back through parity
	# reconstruction with a data OST down.
	$LFS mirror resync $tf || error "resync 3 failed"
	sum=$(md5sum $tf | awk '{print $1}')

	ec_deactivate_ost ${safe_osts[0]}
	cancel_lru_locks osc
	local got3=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost ${safe_osts[0]}
	[[ "$sum" == "$got3" ]] ||
		error "degraded-append recovery mismatch:" \
			"$sum != $got3"
	echo "  degraded O_APPEND succeeded and recovers"

	echo "** O_APPEND degraded mode: all OK"
}
run_test 73d "EC O_APPEND during degraded mode"

test_73e() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local sz=128

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"
	stack_trap "rm -f $tf"

	# Write 128M
	dd if=/dev/urandom of=$tf bs=1M count=$sz ||
		error "dd ${sz}M failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')
	local fsize=$(stat -c '%s' $tf)
	(( fsize == sz * 1048576 )) ||
		error "size mismatch: expected ${sz}M, " \
			"got $fsize"

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"

	# 1-down: single data OST failure
	local v1=${safe_osts[0]}
	ec_deactivate_ost $v1
	cancel_lru_locks osc
	local got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost $v1
	# NOTE: large file recovery exercises many RAID
	# sets (128M / 4M swidth = 32 sets). Failure may
	# indicate offset calculation bugs that only
	# manifest at higher offsets.
	[[ "$sum" == "$got" ]] ||
		error "large ${sz}M 1-down: $sum != $got"
	echo "  ${sz}M 1-down OK"

	# 2-down: two data OST failures
	ec_deactivate_ost ${safe_osts[0]}
	ec_deactivate_ost ${safe_osts[1]}
	cancel_lru_locks osc
	got=$(md5sum $tf | awk '{print $1}')
	ec_reactivate_ost ${safe_osts[1]}
	ec_reactivate_ost ${safe_osts[0]}
	[[ "$sum" == "$got" ]] ||
		error "large ${sz}M 2-down: $sum != $got"
	echo "  ${sz}M 2-down OK"

	# Spot-check: read a few individual blocks at
	# high offsets to verify per-stripe recovery
	local offsets=(0 31 64 96 127)
	local block_sums=()
	local i
	for i in "${offsets[@]}"; do
		block_sums+=($(dd if=$tf bs=1M skip=$i \
			count=1 2>/dev/null |
			md5sum | awk '{print $1}'))
	done

	ec_deactivate_ost ${safe_osts[0]}
	cancel_lru_locks osc

	local failures=0
	local j=0
	for i in "${offsets[@]}"; do
		local got_blk=$(dd if=$tf bs=1M skip=$i \
			count=1 2>/dev/null |
			md5sum | awk '{print $1}')
		if [[ "${block_sums[$j]}" != "$got_blk" ]]; then
			echo "block $i: ${block_sums[$j]}" \
				"!= $got_blk"
			failures=$((failures + 1))
		fi
		j=$((j + 1))
	done
	ec_reactivate_ost ${safe_osts[0]}

	(( failures == 0 )) ||
		error "$failures/${#offsets[@]} blocks " \
			"failed at high offsets"

	echo "** large file (${sz}M) recovery: all OK"
}
run_test 73e "EC large file recovery (128M)"

test_74a() {
	[[ $OSTCOUNT -ge 8 ]] || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local sz=64
	local rounds=20

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=$sz ||
		error "dd failed"
	$LFS mirror resync $tf || error "resync failed"

	local sum=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 2 )) ||
		skip_env "need >= 2 safe data OSTs"

	# Race deactivation against active reads so the
	# failure lands mid-I/O.
	local failures=0
	local reads_done=0
	local i

	for ((i = 1; i <= rounds; i++)); do
		local pids=()
		local j
		for ((j = 0; j < 4; j++)); do
			md5sum $tf \
				> $TMP/ec_race_${j}_$tfile \
				2>&1 &
			pids+=($!)
		done

		# deactivate while readers are likely in flight
		sleep 0.$((RANDOM % 3))
		local victim=${safe_osts[$((i % 2))]}
		ec_deactivate_ost $victim

		for ((j = 0; j < 4; j++)); do
			local out=$TMP/ec_race_${j}_$tfile
			wait ${pids[$j]}
			local rc=$?
			if (( rc != 0 )); then
				echo "round $i reader $j:" \
					"process failed (exit $rc)"
				[[ -s $out ]] &&
					echo "round $i reader $j output:" &&
					sed 's/^/  /' $out
				failures=$((failures + 1))
				continue
			fi
			local got
			got=$(awk '{print $1}' $out)
			if [[ "$sum" != "$got" ]]; then
				echo "round $i reader $j:" \
					"$sum != $got"
				[[ -s $out ]] &&
					echo "round $i reader $j output:" &&
					sed 's/^/  /' $out
				failures=$((failures + 1))
			fi
			reads_done=$((reads_done + 1))
		done

		ec_reactivate_ost $victim
		cancel_lru_locks osc
	done
	stack_trap "rm -f $TMP/ec_race_*_$tfile"

	echo "** $reads_done reads across $rounds rounds," \
		"$failures failures"
	(( failures == 0 )) ||
		error "$failures reads failed racing with" \
			"OST deactivation"
}
run_test 74a "EC reads racing with OST deactivation"

test_74b() {
	remote_mds_nodsh && skip "remote MDS with nodsh"
	(( MDS1_VERSION >= $(version_code 2.17.60.2) )) ||
		skip "Need MDS >= 2.17.60.2 for trunc(0) layout replace"
	# 2+1 needs 3 OSTs; one spare so replace can allocate a new
	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs"
	[[ $PARALLEL != "yes" ]] || skip "skip parallel run"
	enable_ec

	local file=$DIR/$tdir/$tfile

	# Pin to MDT0: OSP active is toggled only on $SINGLEMDS
	test_mkdir -p -c 1 -i 0 $DIR/$tdir
	$LFS setstripe -E -1 -c 2 --ec 2+1 $file || error "setstripe EC failed"
	dd if=/dev/zero of=$file bs=1M count=1 || error "write failed"

	local ostidx=$($LFS getstripe --mirror-id=1 $file |
		awk '/l_ost_idx:/ { print $5; exit }' | tr -d ',')
	[[ -n "$ostidx" ]] || error "no data OST"
	local gen_before=$($LFS getstripe -g $file | head -1)
	local n

	stop_ost_unavailable ost$((ostidx + 1))

	$TRUNCATE $file 0 || error "truncate failed"

	local gen_after=$($LFS getstripe -g $file | head -1)
	(( gen_after != gen_before )) ||
		error "layout gen unchanged: $gen_before"

	# no data or parity object may be left on, or put on, the stopped OST
	n=$($LFS getstripe $file |
	    awk '/l_ost_idx: '$ostidx',/ { n++ } END { print n + 0 }')
	(( n == 0 )) || error "still on stopped OST$ostidx"

	echo "post-truncate" > $file || error "write after trunc failed"
}
run_test 74b "truncate(0) replaces EC layout on stopped OST"

test_75a() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd failed"
	$LFS mirror resync $tf || error "resync failed"

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "need >= 1 safe data OST"

	# Baseline for the degraded reads below.  Without it the reads
	# only prove that md5sum exited 0, so a reconstruction returning
	# correct-length but wrong bytes would pass.
	local sum=$(md5sum $tf | awk '{print $1}')

	# stat/getattr on healthy file.  These are served from the MDS and
	# the inode LVB, so the injected BRW read fault does not affect
	# them; they assert that degrading an OST does not disturb the
	# size, not that stat itself goes through recovery.
	local sz
	sz=$(stat -c %s $tf)
	(( sz == 8 * 1024 * 1024 )) ||
		error "size $sz != 8M before degrade"

	# degrade 1 data OST
	ec_deactivate_ost ${safe_osts[0]}
	cancel_lru_locks osc

	# lfs getstripe must always work (MDS-only)
	$LFS getstripe $tf > /dev/null ||
		error "getstripe failed with OST down"

	# Data reads via EC recovery must work and return the same bytes
	local got
	got=$(md5sum $tf | awk '{print $1}') ||
		error "md5sum failed with OST down"
	[[ "$sum" == "$got" ]] ||
		error "degraded read returned wrong data: $sum vs $got"

	echo "** data read during degraded mode: OK"

	# Degrade every parity OST instead.  Skip one that also holds a
	# data stripe, so the data stripes really stay intact.
	ec_reactivate_ost ${safe_osts[0]}
	(( ${#parity_osts[@]} >= 1 )) ||
		skip_env "need >= 1 parity OST"

	local ost
	for ost in $(printf '%s\n' "${parity_osts[@]}" | sort -un); do
		[[ " ${data_osts[*]} " == *" $ost "* ]] && continue
		ec_deactivate_ost $ost
	done
	cancel_lru_locks osc

	# Stat should succeed when only parity is down
	sz=$(stat -c %s $tf)
	(( sz == 8 * 1024 * 1024 )) ||
		error "size $sz != 8M after parity degrade"

	$LFS getstripe $tf > /dev/null ||
		error "getstripe failed with parity down"

	# With only parity unreadable the data stripes are all intact, so
	# the read must succeed without reconstructing anything.
	got=$(md5sum $tf | awk '{print $1}') ||
		error "md5sum failed with parity down"
	[[ "$sum" == "$got" ]] ||
		error "read with parity down returned wrong data:" \
			"$sum vs $got"

	echo "** stat/getattr during degraded mode: OK"
}
run_test 75a "EC stat/getattr during degraded mode"

test_75b() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	local iterations=50
	local fail_count=0

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"

	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "need >= 1 safe data OST"

	local i sum got
	for ((i = 0; i < iterations; i++)); do
		dd if=/dev/urandom of=$tf bs=1M count=4 \
			conv=notrunc 2>/dev/null ||
			error "dd failed iter $i"
		$LFS mirror resync $tf 2>/dev/null ||
			error "mirror resync failed"

		sum=$(md5sum $tf | awk '{print $1}')

		ec_deactivate_ost ${safe_osts[0]}
		cancel_lru_locks osc

		got=$(md5sum $tf | awk '{print $1}')
		ec_reactivate_ost ${safe_osts[0]}

		if [[ "$sum" != "$got" ]]; then
			((fail_count++))
			echo "FAIL iteration $i: $sum != $got"
		fi
	done

	(( fail_count == 0 )) ||
		error "$fail_count/$iterations iterations " \
			"had checksum mismatch"
	echo "** $iterations stress iterations passed"
}
run_test 75b "EC stress/repeatability degraded read loop"

test_75c() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tdir=$DIR/$tdir
	test_mkdir $tdir
	stack_trap "rm -rf $tdir"

	# Create a PFL file with 2 EC components that
	# use overlapping OSTs via stripe rotation
	local tf=$tdir/$tfile
	$LFS setstripe \
		-E 4M -S 1M -c 4 --ec 4+2 \
		-E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "PFL setstripe failed"

	dd if=/dev/urandom of=$tf bs=1M count=12 ||
		error "dd failed"
	$LFS mirror resync $tf 2>/dev/null ||
		error "mirror resync failed"

	# Verify both components are present
	local ncomp
	ncomp=$($LFS getstripe --component-count $tf)
	(( ncomp >= 4 )) ||
		error "expected >= 4 components, got $ncomp"

	# Degrade: pick an OST in the first component
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "need >= 1 safe data OST"

	local sum
	sum=$(md5sum $tf | awk '{print $1}')

	ec_deactivate_ost ${safe_osts[0]}
	cancel_lru_locks osc

	local got
	got=$(md5sum $tf | awk '{print $1}')
	[[ "$sum" == "$got" ]] ||
		error "PFL rotation collision: $sum != $got"

	echo "** PFL stripe rotation collision: data OK"
}
run_test 75c "EC stripe rotation collision in PFL"

test_75d() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"

	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 ||
		error "dd failed"
	$LFS mirror resync $tf ||
		error "mirror resync failed"

	# mirror verify must succeed on a healthy file
	$LFS mirror verify $tf ||
		error "mirror verify failed on healthy file"

	local sum=$(md5sum $tf | awk '{print $1}')

	ec_classify_osts $tf
	(( ${#parity_osts[@]} >= 1 )) ||
		skip_env "need >= 1 parity OST"
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "need >= 1 safe data OST"

	# Test 1: SEEK_DATA/SEEK_HOLE with a data OST down.  This asserts
	# that LSEEK still returns the right answers while a stripe is
	# unreadable; it does not by itself prove the lov_lock_enqueue
	# degraded-stripe path ran, since a fully allocated file can be
	# answered without consulting every stripe.  A sparse file is used
	# so the offsets below have to come from the OSTs, and the seek
	# starts past stripe 0 so it crosses the degraded stripe.
	#
	# ZFS lseek does not report holes reliably for dirty data, as test
	# 12b describes, so neither the resync nor the offsets below can be
	# asserted there and only the mirror verify below runs (LU-14217).
	if [[ "$ost1_FSTYPE" != "zfs" ]]; then
		local tfs=$DIR/$tfile.sparse

		$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tfs ||
			error "setstripe sparse failed"
		stack_trap "rm -f $tfs"
		dd if=/dev/urandom of=$tfs bs=1M count=1 seek=5 \
			conv=notrunc || error "sparse dd failed"
		$LFS mirror resync $tfs || error "resync sparse failed"

		echo "** Test SEEK_DATA with data OST down"
		ec_deactivate_ost ${safe_osts[0]}
		cancel_lru_locks osc

		local data_off hole_off

		data_off=$($LUSTRE/tests/lseek_test -d 1048576 $tfs) ||
			error "SEEK_DATA failed with data OST down"
		(( data_off == 5 * 1024 * 1024 )) ||
			error "SEEK_DATA returned $data_off, expected 5M"

		hole_off=$($LUSTRE/tests/lseek_test -l 0 $tfs) ||
			error "SEEK_HOLE failed with data OST down"
		(( hole_off == 0 )) ||
			error "SEEK_HOLE returned $hole_off, expected 0"

		ec_reactivate_ost ${safe_osts[0]}
	fi

	# Test 2: parity OST down — verify should
	# detect unreadable parity but not crash/hang
	echo "** Test mirror verify with parity OST down"
	ec_deactivate_ost ${parity_osts[0]}
	cancel_lru_locks osc

	# Verify cannot read the parity objects, so it is allowed to fail;
	# rc is reported rather than asserted on.  What must hold is that it
	# returns instead of hanging, and leaves the file itself intact --
	# that is what the checksum below actually checks.
	local out rc
	out=$($LFS mirror verify $tf 2>&1)
	rc=$?
	echo "mirror verify (parity down): rc=$rc"
	echo "$out" | head -5

	ec_reactivate_ost ${parity_osts[0]}
	cancel_lru_locks osc

	local sum_after=$(md5sum $tf | awk '{print $1}')
	[[ "$sum" == "$sum_after" ]] ||
		error "mirror verify with parity down changed the data:" \
			"$sum vs $sum_after"

	# Note: mirror verify with data OST down is
	# currently blocked by an O_DIRECT bug
	# (LBUGs in osc_req_attr_set for uncovered
	# pages). When that is fixed, add a test here.
	echo "** mirror verify degraded tests: done"
}
run_test 75d "EC lfs mirror verify in degraded mode"

test_75e() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tdir=$DIR/$tdir
	test_mkdir $tdir
	stack_trap "rm -rf $tdir"

	# Set EC default on directory
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tdir ||
		error "setstripe on dir failed"

	# Create files that inherit directory layout
	local i tf sum got
	for ((i = 0; i < 5; i++)); do
		tf=$tdir/file.$i
		dd if=/dev/urandom of=$tf bs=1M count=4 \
			2>/dev/null ||
			error "dd failed for file.$i"
	done

	# Verify files inherited EC layout
	for ((i = 0; i < 5; i++)); do
		tf=$tdir/file.$i
		local cstripe
		cstripe=$($LFS getstripe $tf |
			awk '/lcme_cstripe_count:/ {print $2}')
		(( cstripe == 2 )) ||
			error "file.$i: cstripe $cstripe != 2"
	done

	# Resync all
	for ((i = 0; i < 5; i++)); do
		$LFS mirror resync $tdir/file.$i 2>/dev/null ||
			error "mirror resync failed"
	done

	# Degrade and verify all files still readable
	ec_classify_osts $tdir/file.0
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "need >= 1 safe data OST"

	ec_deactivate_ost ${safe_osts[0]}
	cancel_lru_locks osc

	for ((i = 0; i < 5; i++)); do
		tf=$tdir/file.$i
		md5sum $tf > /dev/null 2>&1 ||
			error "read failed on file.$i " \
				"with OST down"
	done

	echo "** dir-inherited EC recovery: all OK"
}
run_test 75e "EC directory-inherited layout recovery"

test_75f() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tdir=$DIR/$tdir
	test_mkdir $tdir
	stack_trap "rm -rf $tdir"

	# Create multiple EC files — stripe rotation
	# means each file starts on a different OST
	local nfiles=8
	local i tf
	for ((i = 0; i < nfiles; i++)); do
		tf=$tdir/file.$i
		$LFS setstripe -E eof -S 1M -c 4 \
			--ec 4+2 $tf ||
			error "setstripe file.$i failed"
		dd if=/dev/urandom of=$tf bs=1M count=4 \
			2>/dev/null ||
			error "dd file.$i failed"
		$LFS mirror resync $tf 2>/dev/null ||
			error "mirror resync failed"
	done

	# Collect md5sums before degrade
	local -A sums
	for ((i = 0; i < nfiles; i++)); do
		sums[$i]=$(md5sum $tdir/file.$i |
			awk '{print $1}')
	done

	# Degrade an OST
	ec_classify_osts $tdir/file.0
	(( ${#safe_osts[@]} >= 1 )) ||
		skip_env "need >= 1 safe data OST"

	ec_deactivate_ost ${safe_osts[0]}
	cancel_lru_locks osc

	# All files should be readable via EC recovery
	local fail=0
	for ((i = 0; i < nfiles; i++)); do
		local got
		got=$(md5sum $tdir/file.$i 2>&1 |
			awk '{print $1}')
		if [[ "${sums[$i]}" != "$got" ]]; then
			echo "FAIL file.$i: expected " \
				"${sums[$i]} got $got"
			((fail++))
		fi
	done

	(( fail == 0 )) ||
		error "$fail/$nfiles files had " \
			"checksum mismatch"
	echo "** stripe rotation across $nfiles files: OK"
}
run_test 75f "EC stripe rotation across files"

test_80a() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	! filefrag -l 2>&1 | grep -q "invalid option" ||
		skip_env "filefrag missing logical ordering"
	enable_ec

	local tf=$DIR/$tfile
	local out=$TMP/$tfile.fiemap

	stack_trap "rm -f $tf $out"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	filefrag -v $tf || error "filefrag $tf failed"

	ec_stop_data_ost $tf
	local dev=$(printf "%04x" $ec_stopped_ost)

	# FIEMAP must not wait for the OST of a stripe parity can rebuild
	filefrag -v $tf > $out 2>&1 &
	wait_pid_ost_stopped 20 $! $ec_stopped_facet ||
		{ cat $out; error "filefrag $tf failed"; }
	cat $out
	grep -q " $dev: .*unknown" $out ||
		error "no unknown extent on stopped OST$ec_stopped_ost"
	# osd-zfs has no FIEMAP, so every extent is unknown (LU-1941)
	[[ "$ost1_FSTYPE" == "zfs" ]] ||
		(( $(grep -c unknown $out) == $(grep -c " $dev: " $out) )) ||
		error "unknown extent on OSTs that are running"
}
run_test 80a "FIEMAP of EC file does not wait for a stopped data OST"

test_80b() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local out=$TMP/$tfile.dv
	local dv0 dv1 dv2 dv3 dv4
	local flag

	stack_trap "rm -f $tf $out"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	local sum=$(md5sum < $tf)
	dv0=$($LFS data_version $tf) || error "data_version $tf failed"

	ec_stop_data_ost $tf

	# the version is taken without the object on the stopped OST
	for flag in -n -r -w; do
		$LFS data_version $flag $tf > $out &
		wait_pid_ost_stopped 20 $! $ec_stopped_facet ||
			error "data_version $flag $tf failed"
		dv2=$(< $out)
		echo "data_version $flag: $dv2 (healthy: $dv0)"
		[[ -z "$dv1" || "$dv2" == "$dv1" ]] ||
			error "data_version $flag $dv2 != $dv1"
		dv1=$dv2
	done
	# with the top bit set, so it never matches one with every object
	awk '{ exit !($1 >= 2^63) }' <<< "$dv1" ||
		error "degraded data_version $dv1 has no top bit set"
	# HSM must not keep it
	$LFS data_version -s $tf &&
		error "data_version --set-hsm of degraded $tf succeeded"
	[[ "$(md5sum < $tf)" == "$sum" ]] || error "degraded read of $tf failed"

	start_ost_ready $ec_stopped_facet
	dv3=$($LFS data_version $tf) || error "data_version $tf failed"
	(( dv3 == dv0 )) || error "data_version $dv3 != $dv0 before stop"

	# Write only the stripe of that OST, so the version of no other data
	# object changes, then stop the OST again: the degraded version must
	# still change.
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=notrunc ||
		error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	ec_stop_data_ost $tf
	$LFS data_version $tf > $out &
	wait_pid_ost_stopped 20 $! $ec_stopped_facet ||
		error "data_version $tf failed"
	dv4=$(< $out)
	echo "data_version after write: $dv4 (before: $dv1)"
	[[ "$dv4" != "$dv1" ]] ||
		error "data_version $dv4 unchanged after write to stopped OST"
}
run_test 80b "data_version of EC file does not wait for a stopped data OST"

test_80c() {
	(( MDSCOUNT >= 2 )) || skip "needs >= 2 MDTs"
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tdir/$tfile

	test_mkdir -i 0 -c 1 $DIR/$tdir
	stack_trap "rm -rf $DIR/$tdir"
	$LFS setstripe -E eof -S 1M -c 4 --ec 4+2 $tf ||
		error "setstripe --ec 4+2 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 || error "dd $tf failed"
	$LFS mirror resync $tf || error "mirror resync $tf failed"
	local sum=$(md5sum < $tf)

	ec_stop_data_ost $tf
	# MDT0000 skips the parent FID update only for an OST it sees offline
	wait_osp_import mds1 $ec_stopped_facet "\(DISCONN\|CONNECTING\)"

	# The OST objects stay, and the MDT does not compare the data version
	$LFS migrate -m 1 $DIR/$tdir &
	wait_pid_ost_stopped 20 $! $ec_stopped_facet ||
		error "migrate -m 1 $DIR/$tdir failed"
	(( $($LFS getstripe -m $tf) == 1 )) || error "$tf is not on MDT0001"
	[[ "$(md5sum < $tf)" == "$sum" ]] || error "migrated $tf differs"
}
run_test 80c "MDT migration of EC file does not wait for a stopped data OST"

test_301() {
	(( OSTCOUNT >= 4 )) || skip_env "needs >= 4 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local ids out

	stack_trap "rm -f $tf"

	# --ec 2+2 -c 2 over [1M, 4M) ends within the stripe of e_start,
	# which is not the last of its raidset: the parity of the whole
	# stripe [1M, 5M) would end past e_end.
	out=$($LFS setstripe -E 1M -S 1M -c 1 -E 4M -S 4M -c 2 \
		-E -1 -S 4M -c 2 --ec 2+2 $tf 2>&1) &&
		error "setstripe with parity past e_end succeeded"
	echo "$out"
	[[ "$out" == *"shorter than one stripe at an unaligned start"* ]] ||
		error "parity past e_end refused for another reason"
	rm -f $tf

	# Second component e_start=1M is not a multiple of stripe_size=4M.
	# Parity I/O must chunk at e_start + n*ss so [4M, 8M) splits at 5M.
	# First component uses -c 1: -c 2 would be shrunk to 1 by LOD
	# (extent 1M / stripe_size 1M) while dstripe_count stays 2.
	$LFS setstripe -E 1M -S 1M -c 1 -E -1 -S 4M -c 4 --ec 2+2 $tf ||
		error "setstripe PFL --ec 2+2 with unaligned e_start failed"

	ids=($($LFS getstripe $tf | awk '/lcme_id/{print $2}' | tr '\n' ' '))
	verify_comp_extent $tf ${ids[1]} 1048576 EOF
	verify_comp_parity $tf ${ids[3]}
	verify_comp_extent $tf ${ids[3]} 1048576 EOF

	# Rows count from offset 0: 9M covers raidset 0 [0, 8M), whose
	# [0, 1M) is before e_start, and raidset 1 [8M, 16M).
	dd if=/dev/urandom of=$tf bs=1M count=9 conv=fsync ||
		error "write 9M failed"

	$LFS mirror resync $tf || error "resync across unaligned raidset failed"
	$LFS mirror verify $tf || error "verify across unaligned raidset failed"

	rm -f $tf
	$LFS setstripe -E 1M -S 1M -c 1 -E -1 -S 4M -c 4 --ec 2+2 $tf ||
		error "setstripe for hole test failed"

	# Row [0, 16M) holds data; row [16M, 32M) is a full stripe set of
	# holes, punched or verified in one transfer of ec_size.
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=fsync ||
		error "write first megabyte failed"
	dd if=/dev/urandom of=$tf bs=1M count=1 seek=33 conv=fsync ||
		error "write at 33M failed"

	$LFS mirror resync $tf ||
		error "resync of unaligned hole stripe sets failed"
	$LFS mirror verify $tf ||
		error "verify of unaligned hole stripe sets failed"
}
run_test 301 "EC unaligned e_start: layout check, resync and verify"

test_302() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local ids layout

	stack_trap "rm -f $tf"

	# Common PFL layouts with an unaligned mid component need 4 data +
	# 2 parity OSTs. [1M, 64M) with -S 4M and [64K, 1M) with -S 1M
	# (as after a 64K DoM component) hold their parity within the
	# extent, from e_start.
	local layouts=(
		"-E 1M -c 1 -S 1M -E 64M -c 1 -S 4M -E eof -c 4 -S 4M --ec 4+2"
		"-E 64K -c 1 -S 64K -E 1M -c 1 -S 1M -E eof -c 4 -S 4M --ec 4+2"
	)

	for layout in "${layouts[@]}"; do
		local osts sum got o

		rm -f $tf
		$LFS setstripe $layout $tf || error "setstripe $layout failed"
		ids=($($LFS getstripe $tf | awk '/lcme_id/ { print $2 }'))

		dd if=/dev/urandom of=$tf bs=1M count=2 conv=fsync ||
			error "write [0, 2M) failed"
		dd if=/dev/urandom of=$tf bs=1M count=10 seek=60 \
			conv=fsync,notrunc || error "write [60M, 70M) failed"
		sum=$(md5sum < $tf)

		$LFS mirror resync $tf || error "resync of '$layout' failed"
		$LFS mirror verify $tf || error "verify of '$layout' failed"

		# Read back through the parity of the unaligned component
		osts=($($LFS getstripe -I${ids[1]} $tf |
			awk '/l_ost_idx:/ { print $5 }'))
		o=${osts[0]%,}
		ec_classify_osts $tf
		if [[ " ${safe_osts[*]} " != *" $o "* ]]; then
			echo "OST $o also holds parity, skip degraded read"
			continue
		fi
		ec_deactivate_ost $o
		cancel_lru_locks osc
		got=$(md5sum < $tf)
		ec_reactivate_ost $o
		[[ "$got" == "$sum" ]] ||
			error "'$layout' degraded read: $got != $sum"
	done
}
run_test 302 "EC unaligned e_start in common PFL layouts, degraded read"

test_303() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local ids data_id parity_id dosts costs sum got o set first total
	local tc start layout kstr
	local -A seen
	local -a ks
	# start MB, layout, data stripes of each raid set. Each layout
	# keeps data + parity objects within 8 OSTs, as lod would shrink
	# a larger geometry (-c 8 --ec 4+1 becomes 6 stripes).
	local cases=(
		# e_start=3M, stripe width=6*1M: not aligned. Absolute RAID0
		# puts offset 3M on object 3 (raid set 1). An e_start-relative
		# mapping treats it as set 0, so resync encodes set-1 data
		# into set-0 parity; taking down a set-0 data OST then
		# reconstructs garbage.
		"3|-E 3M -c 1 -E -1 -S 1M -c 6 --ec 3+1|3 3"
		# e_start=3M, stripe width=5*1M, split 3+2: e_start is in the
		# second, smaller raid set, which ends the row, so the read
		# cycle and the parity row end with the k1 sets.
		"3|-E 3M -c 1 -E -1 -S 1M -c 5 --ec 3+1|3 2"
	)

	stack_trap "rm -f $tf"

	for tc in "${cases[@]}"; do
		IFS='|' read -r start layout kstr <<< "$tc"
		ks=($kstr)
		total=0
		for o in "${ks[@]}"; do
			total=$((total + o))
		done

		rm -f $tf
		$LFS setstripe $layout $tf ||
			error "setstripe $layout failed"

		ids=($($LFS getstripe $tf | awk '/lcme_id/ { print $2 }'))
		verify_comp_count $tf 4
		data_id=${ids[1]}
		parity_id=${ids[3]}
		verify_comp_parity $tf $parity_id

		# Leave [0, e_start) sparse so only the EC component is at
		# risk. 16M from e_start spans the partial first RAID0 row
		# and full rows after it.
		dd if=/dev/urandom of=$tf bs=1M seek=$start count=16 \
			conv=fsync || error "write 16M at ${start}M failed"
		$LFS mirror resync $tf || error "resync of '$layout' failed"
		sum=$(md5sum < $tf)

		# the raid sets below assume the requested stripe count
		o=$($LFS getstripe -I$data_id $tf |
			awk '/lmm_stripe_count:/ { print $2 }')
		(( o == total )) ||
			error "'$layout' has $o data stripes, not $total"

		# Per raid set: the parity OST is none of the set's data OSTs
		first=0
		for ((set = 0; set < ${#ks[@]}; set++)); do
			dosts=$(get_osts_by_comp $tf $data_id $first ${ks[set]})
			costs=$(get_osts_by_comp $tf $parity_id $set 1)
			seen=()
			for o in $dosts $costs; do
				seen[$o]=1
			done
			(( ${#seen[@]} == ks[set] + 1 )) ||
				error "'$layout' set $set: [$dosts] + [$costs]"
			first=$((first + ks[set]))
		done

		for o in $(get_osts_by_comp $tf $data_id 0 $total); do
			ec_deactivate_ost $o
			cancel_lru_locks osc
			got=$(md5sum < $tf)
			ec_reactivate_ost $o
			[[ "$got" == "$sum" ]] ||
				error "'$layout' degraded OST$o: $got != $sum"
		done
	done
}
run_test 303 "EC recovery when e_start is not a multiple of stripe width"

test_304() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local ids data_id parity_id dosts costs sum got o
	local -A seen

	stack_trap "rm -f $tf"

	# e_start=3M, -S 2M, -c 4 --ec 2+2: first raidset has stripe 0
	# wholly before the component ([0, 2M)) and stripe 1 live only in
	# [3M, 4M). Taking stripe 1 down forces recovery to zero-fill
	# stripe 0 and to use the parity slot after its 1M skip.
	$LFS setstripe -E 3M -c 1 -S 1M -E -1 -S 2M -c 4 --ec 2+2 $tf ||
		error "setstripe e_start=3M -S 2M -c 4 --ec 2+2 failed"

	ids=($($LFS getstripe $tf | awk '/lcme_id/ { print $2 }'))
	verify_comp_count $tf 4
	data_id=${ids[1]}
	parity_id=${ids[3]}
	verify_comp_parity $tf $parity_id
	verify_comp_extent $tf $data_id 3145728 EOF
	verify_comp_extent $tf $parity_id 3145728 EOF

	# Non-zero in [0, e_start) so a mistaken prior-component read
	# cannot hide behind a hole. The write instantiates the data
	# component and resync the parity component.
	dd if=/dev/urandom of=$tf bs=1M count=8 conv=fsync ||
		error "write 8M failed"
	$LFS mirror resync $tf || error "resync failed"
	$LFS mirror verify $tf || error "verify failed"

	o=$($LFS getstripe -I$data_id $tf |
		awk '/lmm_stripe_count:/ { print $2 }')
	(( o == 4 )) || error "data stripes $o != 4"

	# Like test_303: only the EC component's own raidset must keep
	# data and parity on distinct OSTs. Prefix or other-set parity
	# may share (extents do not overlap / multi-set reuse).
	dosts=$(get_osts_by_comp $tf $data_id 0 2)
	costs=$(get_osts_by_comp $tf $parity_id 0 2)
	seen=()
	for o in $dosts $costs; do
		seen[$o]=1
	done
	(( ${#seen[@]} == 4 )) || error "raidset 0: [$dosts] + [$costs]"

	# EC extent only: prefix may share an OST with EC data.
	sum=$(dd if=$tf bs=1M skip=3 count=5 2>/dev/null | md5sum)
	o=$(get_osts_by_comp $tf $data_id 1 1)
	ec_deactivate_ost $o
	cancel_lru_locks osc
	got=$(dd if=$tf bs=1M skip=3 count=5 2>/dev/null | md5sum)
	ec_reactivate_ost $o
	[[ "$got" == "$sum" ]] ||
		error "degraded OST$o: $got != $sum"
}
run_test 304 "EC unaligned e_start: zero-fill and parity slot skip"

test_305() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local c wk tk pk layout sum expect_sz prefix_bytes tail sz bytes got
	# write_KiB truncate_KiB layout
	local cases=(
		# expand to a raidset boundary
		"512 1024 -S 1M -c 4 --ec 2+2"
		# shrink before the second component e_start
		"4096 1024 -E 2M -S 1M -c 2 --ec 2+1 -E -1 -S 1M -c 4 --ec 2+2"
		# expand to a data stripe_width boundary
		"3584 4096 -S 1M -c 4 --ec 2+2"
	)

	stack_trap "rm -f $tf"
	for c in "${cases[@]}"; do
		read -r wk tk layout <<< "$c"
		pk=$((wk < tk ? wk : tk))
		echo "write ${wk}K, truncate to ${tk}K: $layout"

		rm -f $tf
		$LFS setstripe $layout $tf || error "setstripe $layout failed"
		dd if=/dev/urandom of=$tf bs=512K count=$((wk / 512)) \
			conv=fsync || error "write ${wk}K failed"
		$LFS mirror resync $tf || error "resync failed"
		sum=$(head -c $((pk * 1024)) $tf | md5sum | awk '{print $1}')

		expect_sz=$((tk * 1024))
		prefix_bytes=$((pk * 1024))
		tail=$((expect_sz - prefix_bytes))
		$TRUNCATE $tf $expect_sz ||
			error "truncate to ${tk}K failed"

		sz=$(stat -c%s $tf)
		(( sz == expect_sz )) ||
			error "size $sz != $expect_sz after truncate"
		bytes=$(cat $tf | wc -c)
		(( bytes == expect_sz )) ||
			error "read $bytes bytes, expected $expect_sz"
		got=$(head -c $prefix_bytes $tf | md5sum | awk '{print $1}')
		[[ "$got" == "$sum" ]] ||
			error "prefix changed by truncate"
		cmp -s -i $prefix_bytes:0 -n $tail $tf /dev/zero ||
			error "extended tail is not zeros"
		$LFS mirror resync $tf ||
			error "resync after truncate failed"
		$LFS mirror verify $tf ||
			error "verify after truncate failed"
	done
}
run_test 305 "EC truncate at raidset and component boundaries"

test_306() {
	(( OSTCOUNT >= 8 )) || skip_env "needs >= 8 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local pa=${TESTNAME}_a
	local pb=${TESTNAME}_b
	local ids a_ost b_ost sum got

	# The first component [0, 5M) has 2 stripes, so its last raid set
	# [4M, 6M) runs past its e_end into the second component, whose raid
	# set [4M, 8M) starts before its e_start 5M and ends after 6M.  A
	# degraded read of [4.5M, 5M) is widened to [4M, 6M), but must not
	# rebuild [5.5M, 6M) of the second component without its data in
	# [6M, 8M).  Separate pools keep the two raid sets on separate OSTs.
	create_pool $FSNAME.$pa || error "create pool $pa failed"
	stack_trap destroy_test_pools
	pool_add_targets $pa 0 2 || error "add OST0-2 to pool $pa failed"
	create_pool $FSNAME.$pb || error "create pool $pb failed"
	pool_add_targets $pb 3 7 || error "add OST3-7 to pool $pb failed"

	stack_trap "rm -f $tf"
	$LFS setstripe -E 5M -S 1M -c 2 --ec 2+1 -p $pa \
		-E -1 -S 1M -c 4 --ec 4+1 -p $pb $tf ||
		error "setstripe failed"
	dd if=/dev/urandom of=$tf bs=1M count=8 conv=fsync ||
		error "write 8M failed"
	$LFS mirror resync $tf || error "resync failed"
	$LFS mirror verify $tf || error "verify failed"
	sum=$(dd if=$tf bs=512K skip=11 count=1 status=none | md5sum)

	ids=($($LFS getstripe $tf | awk '/lcme_id/ { print $2 }'))
	a_ost=$(get_osts_by_comp $tf ${ids[0]} 0 1)
	b_ost=$(get_osts_by_comp $tf ${ids[1]} 1 1)
	ec_deactivate_ost $a_ost
	ec_deactivate_ost $b_ost
	dd if=$tf of=/dev/null bs=512K skip=9 count=1 ||
		error "read of [4.5M, 5M) with OST$a_ost, OST$b_ost down failed"
	# read [5.5M, 6M) with both OSTs still down: from the cache if the
	# read above left pages there, else rebuilt from parity
	got=$(dd if=$tf bs=512K skip=11 count=1 status=none | md5sum)
	[[ "$got" == "$sum" ]] ||
		error "[5.5M, 6M) after a degraded read of [4.5M, 5M) differs"
}
run_test 306 "EC read ending before the raid set of the next component"

test_307a() {
	# ZFS lseek does not report holes of dirty data, see test_12b
	[[ "$ost1_FSTYPE" != "zfs" ]] || skip "ZFS lseek holes (LU-14217)"
	enable_ec

	local tf=$DIR/$tfile
	local mb=$((1024 * 1024))
	# stripe 1 in the next row, and EOF half way through it
	local next=$(((EC_DSTRIPE + 1) * mb))
	local eof=$((next + mb / 2))
	local ost off facet

	# one raid set, data only in stripe 1: [1M, 2M), and half of its
	# chunk in the next row, so EOF is inside the stripe's last chunk
	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=1 seek=1 conv=notrunc ||
		error "dd [1M, 2M) failed"
	dd if=/dev/urandom of=$tf bs=512K count=1 seek=$((next / (mb / 2))) \
		conv=notrunc || error "dd [$next, $eof) failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	ost=$($LFS getstripe $tf | awk '/l_ost_idx:/ { print $5 }' |
		sed -n 2p | tr -d ',')
	facet=ost$((ost + 1))

	# stop the OST of stripe 1, as for an OSS failover
	cancel_lru_locks osc
	stop $facet || error "stop $facet failed"
	stack_trap "facet_up $facet || \
		start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS"
	wait_osc_import_state client $facet "\(DISCONN\|IDLE\)"
	# without the MDS UPDATE lock, the strict SOM size must be fetched
	# again for the EOF
	cancel_lru_locks mdc

	# the stopped stripe is reported as data, other stripes as holes,
	# without waiting for the OST
	local begin=$SECONDS

	off=$(timeout 30 $LUSTRE/tests/lseek_test -d 0 $tf) ||
		error "SEEK_DATA from 0 failed"
	(( off == mb )) || error "SEEK_DATA from 0 = $off, want $mb"
	off=$(timeout 30 $LUSTRE/tests/lseek_test -d $((2 * mb)) $tf) ||
		error "SEEK_DATA from 2M failed"
	(( off == next )) || error "SEEK_DATA from 2M = $off, want $next"
	off=$(timeout 30 $LUSTRE/tests/lseek_test -l 0 $tf) ||
		error "SEEK_HOLE from 0 failed"
	(( off == 0 )) || error "SEEK_HOLE from 0 = $off, want 0"
	off=$(timeout 30 $LUSTRE/tests/lseek_test -l $mb $tf) ||
		error "SEEK_HOLE from 1M failed"
	(( off == 2 * mb )) || error "SEEK_HOLE from 1M = $off, want 2M"
	# EOF in the stopped stripe's chunk is still a hole
	off=$(timeout 30 $LUSTRE/tests/lseek_test -l $next $tf) ||
		error "SEEK_HOLE from $next failed"
	(( off == eof )) || error "SEEK_HOLE from $next = $off, want $eof"
	(( SECONDS - begin < 10 )) ||
		error "lseek took $((SECONDS - begin))s"

	start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS ||
		error "start $facet failed"
	wait_recovery_complete $facet
}
run_test 307a "lseek reports a stopped EC data stripe as data"

test_307b() {
	# ZFS lseek does not report holes of dirty data, see test_12b
	[[ "$ost1_FSTYPE" != "zfs" ]] || skip "ZFS lseek holes (LU-14217)"
	enable_ec

	local tf=$DIR/$tfile
	local mb=$((1024 * 1024))
	local row=$((EC_DSTRIPE * mb))
	local ost off facet

	# one raid set: data in stripe 0 of row 0 and stripe 1 of row 2,
	# row 1 is a hole in every stripe, so in the parity too
	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=1 conv=notrunc ||
		error "dd [0, 1M) failed"
	dd if=/dev/urandom of=$tf bs=1M count=1 \
		seek=$((2 * EC_DSTRIPE + 1)) conv=notrunc ||
		error "dd stripe 1 of row 2 failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	ost=$($LFS getstripe $tf | awk '/l_ost_idx:/ { print $5 }' |
		sed -n 2p | tr -d ',')
	facet=ost$((ost + 1))
	stack_trap "facet_up $facet || \
		start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS"

	cancel_lru_locks osc
	stop $facet || error "stop $facet failed"
	wait_osc_import_state client $facet "\(DISCONN\|IDLE\)"

	# the parity hole in row 1 is a hole in the stopped stripe
	off=$(timeout 30 $LUSTRE/tests/lseek_test -d $row $tf) ||
		error "SEEK_DATA from $row failed"
	(( off == 2 * row + mb )) ||
		error "SEEK_DATA from $row = $off, want $((2 * row + mb))"
	off=$(timeout 30 $LUSTRE/tests/lseek_test -l $((row + mb)) $tf) ||
		error "SEEK_HOLE from $((row + mb)) failed"
	(( off == row + mb )) ||
		error "SEEK_HOLE from $((row + mb)) = $off, want $((row + mb))"
	# parity has data in row 0, so the stopped stripe may have data
	# there, but must not skip its data in row 2
	off=$(timeout 30 $LUSTRE/tests/lseek_test -d $mb $tf) ||
		error "SEEK_DATA from $mb failed"
	(( off >= mb && off <= 2 * row + mb )) ||
		error "SEEK_DATA from $mb = $off > $((2 * row + mb))"

	# with no parity stripe to ask, the stripe is all data again
	local data_osts parity_osts safe_osts pf

	ec_classify_osts $tf
	for pf in ${parity_osts[@]}; do
		(( pf != ost )) || error "parity on stopped OST $ost"
		stop ost$((pf + 1)) || error "stop ost$((pf + 1)) failed"
		stack_trap "facet_up ost$((pf + 1)) || \
			start ost$((pf + 1)) $(ostdevname $((pf + 1))) \
			$OST_MOUNT_OPTS"
		wait_osc_import_state client ost$((pf + 1)) \
			"\(DISCONN\|IDLE\)"
	done
	off=$(timeout 30 $LUSTRE/tests/lseek_test -d $row $tf) ||
		error "SEEK_DATA from $row without parity failed"
	(( off >= row && off <= 2 * row + mb )) ||
		error "no parity: SEEK_DATA $row = $off > $((2 * row + mb))"

	for pf in ${parity_osts[@]}; do
		start ost$((pf + 1)) $(ostdevname $((pf + 1))) \
			$OST_MOUNT_OPTS || error "start ost$((pf + 1)) failed"
	done
	start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS ||
		error "start $facet failed"
	wait_recovery_complete $facet
}
run_test 307b "lseek finds holes of a stopped EC stripe from parity"

test_307c() {
	# ZFS lseek does not report holes of dirty data, see test_12b
	[[ "$ost1_FSTYPE" != "zfs" ]] || skip "ZFS lseek holes (LU-14217)"
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	enable_ec

	local tf=$DIR/$tfile
	local mb=$((1024 * 1024))
	local ost off facet

	# the last row [4M, 6M) of the EC component has no chunk of stripe 2,
	# but its parity has data from stripe 0 there
	$LFS setstripe -E 6M -S 1M -c 4 --ec 4+2 -E eof $tf ||
		error "setstripe --ec 4+2 $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=1 seek=4 conv=notrunc ||
		error "dd [4M, 5M) failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	ost=$($LFS getstripe -I1 $tf | awk '/l_ost_idx:/ { print $5 }' |
		sed -n 3p | tr -d ',')
	facet=ost$((ost + 1))
	stack_trap "facet_up $facet || \
		start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS"

	cancel_lru_locks osc
	stop $facet || error "stop $facet failed"
	wait_osc_import_state client $facet "\(DISCONN\|IDLE\)"

	off=$(timeout 30 $LUSTRE/tests/lseek_test -d 0 $tf) ||
		error "SEEK_DATA from 0 failed"
	(( off == 4 * mb )) ||
		error "SEEK_DATA from 0 = $off, want $((4 * mb))"
	off=$(timeout 30 $LUSTRE/tests/lseek_test -l $((4 * mb)) $tf) ||
		error "SEEK_HOLE from 4M failed"
	(( off == 5 * mb )) ||
		error "SEEK_HOLE from 4M = $off, want $((5 * mb))"

	start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS ||
		error "start $facet failed"
	wait_recovery_complete $facet
}
run_test 307c "lseek of a stopped EC stripe with no chunk in the last row"

test_307d() {
	# ZFS lseek does not report holes of dirty data, see test_12b
	[[ "$ost1_FSTYPE" != "zfs" ]] || skip "ZFS lseek holes (LU-14217)"
	enable_ec

	local tf=$DIR/$tfile
	local mb=$((1024 * 1024))
	local ost off facet

	# data in stripes 0 and 1, EOF at the end of stripe 1
	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=2 conv=notrunc ||
		error "dd [0, 2M) failed"
	$LFS mirror resync $tf || error "resync $tf failed"
	ost=$($LFS getstripe $tf | awk '/l_ost_idx:/ { print $5 }' |
		sed -n 2p | tr -d ',')
	facet=ost$((ost + 1))

	cancel_lru_locks osc
	stop $facet || error "stop $facet failed"
	stack_trap "facet_up $facet || \
		start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS"
	wait_osc_import_state client $facet "\(DISCONN\|IDLE\)"

	# a read in stripe 0 sets i_size to its KMS, 1MiB, below the strict
	# SOM size, which the lseek of the stopped stripe 1 needs as EOF
	off=$(timeout 30 $LUSTRE/tests/lseek_test -r 4096 -d $mb $tf) ||
		error "SEEK_DATA from 1M after a read failed"
	(( off == mb )) || error "SEEK_DATA from 1M = $off, want $mb"

	start $facet $(ostdevname $((ost + 1))) $OST_MOUNT_OPTS ||
		error "start $facet failed"
	wait_recovery_complete $facet
}
run_test 307d "lseek of a stopped EC stripe uses the SOM size after a read"

test_307e() {
	# ZFS lseek does not report holes of dirty data, see test_12b
	[[ "$ost1_FSTYPE" != "zfs" ]] || skip "ZFS lseek holes (LU-14217)"
	enable_ec

	local tf=$DIR/$tfile
	local data_osts parity_osts safe_osts
	local ec_data_id ec_parity_id ec_plain_id
	local osc rc

	# data only in stripe 1, so parity has holes in the other rows
	$LFS setstripe -E eof -S 1M -c $EC_DSTRIPE $EC_ARG $tf ||
		error "setstripe $EC_ARG $tf failed"
	dd if=/dev/urandom of=$tf bs=1M count=1 seek=1 conv=notrunc ||
		error "dd [1M, 2M) failed"
	$LFS mirror resync $tf || error "resync $tf failed"

	identify_ec_mirrors $tf
	[[ -n "$ec_data_id" ]] || error "no EC data mirror in $tf"
	ec_classify_osts $tf
	(( ${#safe_osts[@]} >= 1 )) || skip_env "no data OST without parity"

	# an inactive OSC fails the lock enqueue at once, even without ndelay
	osc="osc.$(ostname_from_index ${safe_osts[0]})-osc-[^M]*.active"
	cancel_lru_locks osc
	$LCTL set_param $osc=0 || error "deactivate $osc failed"
	stack_trap "$LCTL set_param $osc=1"

	# plain lseek reports the stripe from parity, see test_307a
	timeout 30 $LUSTRE/tests/lseek_test -d 0 $tf > /dev/null ||
		error "SEEK_DATA from 0 failed"

	# lfs mirror verify uses a designated mirror lseek, which must see
	# the data mirror only, and fail rather than ask parity or wait.
	# io_scope -l accepts ENXIO, timeout returns 124.
	timeout 30 io_scope -s MIRROR -i $ec_data_id -l $tf
	rc=$?
	(( rc != 124 )) || error "designated SEEK_DATA timed out"
	(( rc != 0 )) || error "designated SEEK_DATA did not fail"
}
run_test 307e "designated-mirror lseek fails on unavailable data OST"

test_310() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	[[ -z "$(filefrag -l 2>&1 | grep "invalid option")" ]] ||
		skip_env "filefrag missing logical ordering"
	[[ "$ost1_FSTYPE" != "zfs" ]] ||
		skip "LU-1941: FIEMAP unimplemented on ZFS"

	enable_ec

	local tf=$DIR/$tfile

	stack_trap "rm -f $tf"
	$LFS setstripe -E -1 -S 1M -c 2 --ec 2+1 $tf ||
		error "setstripe --ec 2+1 failed"
	dd if=/dev/zero of=$tf bs=1M count=2 conv=fsync ||
		error "write 2M failed"
	# parity objects only get data from resync
	$LFS mirror resync $tf || error "mirror resync failed"

	local data_osts=$($LFS getstripe $tf | awk '
		/lcme_flags:/ { p = /parity/ }
		/l_ost_idx:/ && !p { sub(",", "", $5); print $5 }' | sort -nu)
	# 5th ':'-separated field of 'filefrag -ve' is the OST index in hex
	local luns=$(filefrag -ve $tf | awk -F: '
		/^ *[0-9]+:/ { gsub(/[ \t]/, "", $5); print $5 }' |
		while read -r l; do echo $((16#$l)); done | sort -nu)

	[[ "$luns" == "$data_osts" ]] ||
		error "filefrag LUNs '$(echo $luns)' !=" \
			"data '$(echo $data_osts)'"
}
run_test 310 "FIEMAP skips EC parity components"

test_311() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile
	local parity_mirror_id
	# osd-zfs has no dbo_fallocate; keep lseek/truncate coverage there
	local ops=("-l" "-t 3145728")
	local op
	local idx

	stack_trap "rm -f $tf"

	$LFS setstripe -E -1 -c 4 --ec 4+2 $tf ||
		error "create EC file failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 oflag=direct 2>/dev/null ||
		error "write EC file failed"
	$LFS mirror resync $tf || error "resync EC file failed"

	parity_mirror_id=$($LFS getstripe $tf |
		grep -B1 "lcme_flags.*parity" |
		awk '/lcme_mirror_id/ {print $2}')
	[[ -n "$parity_mirror_id" ]] || error "no parity mirror"

	check_fallocate_supported >/dev/null && ops+=("-f")

	# Only read and write use the STRIPE scope index. lseek, truncate
	# and fallocate visit every stripe, so they must succeed for any
	# index, below p (2 here) or not.
	for op in "${ops[@]}"; do
		for idx in 0 1 2 14; do
			io_scope -s STRIPE -i $parity_mirror_id -x $idx \
				$op $tf ||
				error "'$op' idx $idx failed: $?"
		done
	done
}
run_test 311 "STRIPE scope index is ignored by lseek, truncate, fallocate"

test_312() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"

	enable_ec

	local tf=$DIR/$tfile
	local EINVAL=22
	local parity_mirror_id
	local rc

	stack_trap "rm -f $tf"

	$LFS setstripe -E -1 -c 4 --ec 4+2 $tf ||
		error "create EC file failed"
	dd if=/dev/urandom of=$tf bs=1M count=4 oflag=direct 2>/dev/null ||
		error "write EC file failed"
	$LFS mirror resync $tf || error "resync EC file failed"

	parity_mirror_id=$($LFS getstripe $tf |
		awk '/lcme_mirror_id:/ {id=$2}
		     /lcme_flags:.*parity/ {print id; exit}')
	[[ -n "$parity_mirror_id" ]] || error "no parity mirror"

	# A read of RAID10-like parity must name one stripe of the slot,
	# so use the STRIPE scope: a MIRROR scope read is refused for that
	# reason alone.  Drop cache so the read goes through
	# lov_page_init_composite(), not fast read.  Clear O_DIRECT after
	# the scope is set.
	cancel_lru_locks osc
	io_scope -s STRIPE -i $parity_mirror_id -x 0 -b -r $tf
	rc=$?
	(( rc == EINVAL )) ||
		error "buffered parity read: expected $EINVAL, got $rc"

	io_scope -s STRIPE -i $parity_mirror_id -x 0 -r $tf ||
		error "direct parity read failed"
}
run_test 312 "buffered designated parity read is refused"

# Usage: ec_comp_ids <file> <mirror id>
ec_comp_ids() {
	$LFS getstripe $1 | awk -v want=$2 '
		/lcme_id:/ { id = $2 }
		/lcme_mirror_id:/ && $2 == want { print id }'
}

# Usage: ec_comp_stripe_ost <file> <comp id> <stripe>
ec_comp_stripe_ost() {
	$LFS getstripe -I$2 $1 | awk -v want=$3 '
		/l_ost_idx:/ { sub(":", "", $2); sub(",", "", $5);
			       if ($2 == want) print $5 }'
}

# Usage: ec_ost_active <OST index> <0|1>
# Make the MDS and the client both see an OST as unavailable, or available
# again.  lod_qos_statfs_update() marks the OST inactive after 2 * qos_maxage.
ec_ost_active() {
	local ostname=$(ostname_from_index $1)
	local mdts=$(mdts_nodes)
	local wait

	wait=$(do_facet mds1 "$LCTL get_param -n lod.*MDT0000-*.qos_maxage")
	wait=${wait%%[^0-9]*}
	do_nodes $mdts "$LCTL set_param -n osp.$ostname-osc-MDT*.active=$2"
	$LCTL set_param -n osc.$ostname-osc-[^M]*.active=$2
	(( $2 )) || stack_trap "ec_ost_active $1 1"
	sleep $((wait * 2 + 2))
}

# Usage: ec_swap_write <file> <ref> <data comp id> <stripe> <4KiB block>
# Fail the OST of a stripe of a component of 1-data raid sets, write one
# block into it and check that a parity copy was swapped in, then resync
# and compare.
ec_swap_write() {
	local tf=$1
	local ref=$2
	local id=$3
	local stripe=$4
	local blk=$5
	local old_ost
	local new_ost

	old_ost=$(ec_comp_stripe_ost $tf $id $stripe)
	ec_ost_active $old_ost 0

	dd if=/dev/urandom of=$ref bs=4k count=1 seek=$blk conv=notrunc \
		2>/dev/null || error "update $ref failed"
	dd if=$ref of=$tf bs=4k count=1 skip=$blk seek=$blk \
		conv=notrunc,fsync ||
		error "write with OST $old_ost down failed"
	$LFS getstripe $tf

	new_ost=$(ec_comp_stripe_ost $tf $id $stripe)
	(( new_ost != old_ost )) ||
		error "comp $id still on unavailable OST $old_ost"
	ec_classify_osts $tf
	[[ " ${parity_osts[*]} " == *" $old_ost "* ]] ||
		error "OST $old_ost not moved to the parity mirror"
	[[ -n "$($LFS getstripe --component-flags=stale,parity -I $tf)" ]] ||
		error "no stale parity component after write"

	cancel_lru_locks osc
	(( $(stat -c %s $tf) == $(stat -c %s $ref) )) ||
		error "size $(stat -c %s $tf) != $(stat -c %s $ref)"
	cmp $ref $tf || error "data differs with OST $old_ost down"

	ec_ost_active $old_ost 1
	$LFS mirror resync $tf || error "resync after swap failed"
	[[ -z "$($LFS getstripe --component-flags=stale -I $tf)" ]] ||
		error "stale component after resync"
	$LFS mirror verify $tf || error "verify after swap and resync failed"
	cancel_lru_locks osc
	echo 3 > /proc/sys/vm/drop_caches
	cmp $ref $tf || error "data differs after resync"
}

test_313() {
	(( OSTCOUNT >= 3 )) || skip_env "needs >= 3 OSTs"
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 for 1-stripe EC write swap"
	(( CLIENT_VERSION >= $(version_code 2.17.62) )) ||
		skip "need client >= 2.17.62 to trim 1-stripe EC parity"

	enable_ec

	local tf=$DIR/$tfile
	local ref=$TMP/$tfile.ref

	stack_trap "rm -f $tf $ref"

	echo "file size not page aligned"
	$LFS setstripe -c 1 --ec 1+2 $tf || error "setstripe --ec 1+2 failed"
	dd if=/dev/urandom of=$ref bs=1000 count=1001 2>/dev/null ||
		error "create $ref failed"
	cp $ref $tf || error "copy to $tf failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	ec_swap_write $tf $ref $(ec_comp_ids $tf 1 | head -1) 0 7
	rm -f $tf

	echo "sparse tail"
	$LFS setstripe -c 1 --ec 1+2 $tf || error "setstripe --ec 1+2 failed"
	dd if=/dev/urandom of=$ref bs=4k count=1 2>/dev/null ||
		error "create $ref failed"
	$TRUNCATE $ref 2097152 || error "truncate $ref failed"
	cp --sparse=always $ref $tf || error "copy to $tf failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	ec_swap_write $tf $ref $(ec_comp_ids $tf 1 | head -1) 0 2
	rm -f $tf

	# the parity origin of a later component is 0 too
	echo "second PFL component"
	$LFS setstripe -E 1M -S 1M -c 1 -E eof -S 1M -c 1 --ec 1+2 $tf ||
		error "setstripe PFL --ec 1+2 failed"
	dd if=/dev/urandom of=$ref bs=1000 count=3000 2>/dev/null ||
		error "create $ref failed"
	cp $ref $tf || error "copy to $tf failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	ec_swap_write $tf $ref $(ec_comp_ids $tf 1 | tail -1) 0 512
	rm -f $tf

	(( OSTCOUNT >= 6 )) || return 0
	echo "second stripe of a 2-stripe 1+2 component"
	$LFS setstripe -E 1M -S 1M -c 1 -E eof -S 1M -c 2 --ec 1+2 $tf ||
		error "setstripe -c 2 --ec 1+2 failed"
	dd if=/dev/urandom of=$ref bs=1000 count=5000 2>/dev/null ||
		error "create $ref failed"
	cp $ref $tf || error "copy to $tf failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	# RAID0 counts stripes from offset 0, so [3M, 4M) is on stripe 1
	ec_swap_write $tf $ref $(ec_comp_ids $tf 1 | tail -1) 1 832
}
run_test 313 "write a 1-stripe EC file with its data OST unavailable"

test_314() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 for 1-stripe EC write swap"

	enable_ec

	local tf=$DIR/$tfile
	local ref=$TMP/$tfile.ref
	local id
	local ost

	stack_trap "rm -f $tf $ref"
	$LFS setstripe -E 4M -S 1M -c 4 --ec 4+2 -E eof -S 1M -c 1 --ec 1+2 \
		$tf || error "setstripe failed"
	dd if=/dev/urandom of=$ref bs=1M count=6 2>/dev/null ||
		error "create $ref failed"
	cp $ref $tf || error "copy to $tf failed"
	$LFS mirror resync $tf || error "mirror resync failed"

	# EOF is in the 4+2 component, so the resync does not trim the 1+2
	# parity past EOF, whose copies keep [4M, 6M) of the old data
	$TRUNCATE $ref 512000 || error "truncate $ref failed"
	$TRUNCATE $tf 512000 || error "truncate $tf failed"
	$LFS mirror resync $tf || error "resync after truncate failed"

	id=$(ec_comp_ids $tf 1 | tail -1)
	ost=$(ec_comp_stripe_ost $tf $id 0)
	ec_ost_active $ost 0

	# the parity copy is larger than the empty data object, so it must not
	# be swapped in, and the write waits for the OST as before
	dd if=/dev/urandom of=$tf bs=4k count=1 seek=1024 conv=notrunc,fsync \
		2>/dev/null && error "write with OST $ost down succeeded"
	$LFS getstripe $tf
	(( $(ec_comp_stripe_ost $tf $id 0) == ost )) ||
		error "stale parity copy of comp $id swapped in"

	ec_ost_active $ost 1
	cancel_lru_locks osc
	(( $(stat -c %s $tf) == 512000 )) ||
		error "size $(stat -c %s $tf) != 512000"
	cmp $ref $tf || error "data differs after failed write"
}
run_test 314 "a 1-stripe EC parity copy of the wrong size is not swapped in"

test_315() {
	(( OSTCOUNT >= 6 )) || skip_env "needs >= 6 OSTs"
	(( MDS1_VERSION >= $(version_code 2.17.62) )) ||
		skip "need MDS >= 2.17.62 for 1-stripe EC write swap"
	(( CLIENT_VERSION >= $(version_code 2.17.62) )) ||
		skip "need client >= 2.17.62 to trim 1-stripe EC parity"

	enable_ec

	local tf=$DIR/$tfile
	local ref=$TMP/$tfile.ref
	local id

	stack_trap "rm -f $tf $ref"
	# data stripe 1 has its parity copies at parity stripes 2 and 3
	$LFS setstripe -c 2 -S 1M --ec 1+2 $tf ||
		error "setstripe -c 2 --ec 1+2 failed"
	dd if=/dev/urandom of=$ref bs=1000 count=5000 2>/dev/null ||
		error "create $ref failed"
	cp $ref $tf || error "copy to $tf failed"
	$LFS mirror resync $tf || error "mirror resync failed"
	id=$(ec_comp_ids $tf 1 | head -1)

	# The resync after the first swap writes the old data object as a
	# parity copy, and the second swap moves an object of the parity
	# mirror to data stripe 1 again.
	echo "first swap"
	ec_swap_write $tf $ref $id 1 1024
	echo "second swap"
	ec_swap_write $tf $ref $id 1 1100
}
run_test 315 "swap a 1-stripe EC data object twice"

complete_test $SECONDS
check_and_cleanup_lustre
exit_status

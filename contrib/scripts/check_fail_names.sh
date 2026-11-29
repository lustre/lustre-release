#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0

#
# This file is part of Lustre, http://www.lustre.org/
#
# Check the CFS_FAIL_NAMED() failure locations of the source tree:
# - two names must not hash to the same fail_loc ID
# - a name that a test sets with "fail_loc=NAME" must exist in the code
#
# usage: check_fail_names.sh [TOP_SRCDIR]
# Return: 0 if no problem was found, 1 otherwise
#
# This runs on every "make", so it forks a fixed number of processes,
# not one per name.
#

top=${1:-.}

# Read names on stdin, print each canonical NAME once: upper case, without
# an OBD_FAIL_/CFS_FAIL_ prefix
fail_name_canon() {
	tr a-z A-Z | sed -E 's/^(OBD|CFS)_FAIL_(.)/\2/' | sort -u
}

# Set $fail_id to the fail_loc ID of canonical NAME, the same as
# cfs_fail_name_id() in lnet/libcfs/fail.c and fail_loc_id() in
# lustre/tests/test-framework.sh
fail_name_id() {
	local name=$1
	local hash=$((0x811c9dc5))
	local i c

	for ((i = 0; i < ${#name}; i++)); do
		printf -v c "%d" "'${name:i:1}"
		hash=$((((hash ^ c) * 0x01000193) & 0xffffffff))
	done
	hash=$((hash & 0x7fffffff))
	printf -v fail_id "%#x" $(((hash ? hash : 1) << 32))
}

rc=0

# names used in the code: CFS_FAIL_NAMED(NAME), ignoring the macro itself
sp='[[:space:]]*'
named="CFS_FAIL_NAMED\\($sp[A-Za-z_][A-Za-z0-9_]*$sp\\)"
code_names=$(grep -rhoE --include='*.[ch]' "$named" \
		"$top/lnet" "$top/lustre" "$top/include" 2>/dev/null |
	sed -e 's/.*([[:space:]]*//' -e 's/[[:space:]]*)//' | grep -vx name |
	fail_name_canon)

# flag names, as in cfs_fail_flags[] in lnet/libcfs/module.c
flags=" ONCE SKIP SOME RAND USR1 FAULT "

declare -A ids code
for name in $code_names; do
	code[$name]=1
	# lnet/libcfs/module.c:cfs_fail_loc_parse() could never set these
	if [[ "$flags" == *" $name "* || ${#name} -gt 64 ||
	      "$name" == [0-9]* ]]; then
		echo "error: fail_loc name $name is a flag, starts with a" \
		     "digit or is over 64 characters" >&2
		rc=1
		continue
	fi
	fail_name_id $name
	if [[ -n "${ids[$fail_id]}" ]]; then
		echo "error: fail_loc names ${ids[$fail_id]} and $name have" \
		     "ID $fail_id, rename one of them" >&2
		rc=1
	fi
	ids[$fail_id]=$name
done

# names that tests set with "set_param ... fail_loc=NAME[,flag...]",
# skipping values that use variables, comment lines and flag tokens, which
# lnet/libcfs/module.c:cfs_fail_flag() matches before stripping a prefix
test_names=$(grep -rhE --include='*.sh' --include='*.ltsh' \
		"set_param[^|;]*fail_loc=[\"']?[A-Za-z_]" "$top/lustre/tests" \
		2>/dev/null | grep -vE '^[[:space:]]*#' |
	grep -oE "fail_loc=[\"']?[A-Za-z_][A-Za-z0-9_,]*[$]?" | grep -v '[$]$' |
	sed -e "s/^fail_loc=[\"']*//" | tr ',' '\n' | grep -E '^[A-Za-z_]' |
	grep -viE '^(once|skip|some|rand|usr1|fault)$' | fail_name_canon)

for name in $test_names; do
	[[ -n "${code[$name]}" ]] && continue
	echo "error: tests set fail_loc=$name, but no CFS_FAIL_NAMED($name)" \
	     "exists in the code" >&2
	rc=1
done

exit $rc

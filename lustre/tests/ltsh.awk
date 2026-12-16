# SPDX-License-Identifier: GPL-2.0-only
#
# Convert the YAML header in the first comment block of a subtest file
# (see README-ltsh.md) into "path<TAB>value" lines, where path joins the
# nested keys with ".".  A "[a, b]" list becomes "a b", while "- item"
# lists and "|" text keep their lines, joined with "\n".  Problems are
# printed with an "_error" path.  A later header just before a
# test_NNN() function holds the fields of that subtest, printed as
# "subtests.NNN.<path>".
#
# usage: awk -f ltsh.awk $TESTSUITE.d/test_NNN.ltsh
#
# For sanity.d/test_230i.ltsh this prints, with <TAB> between the fields:
#
#   keywords<TAB>lmv dne migrate migrate_dir
#   requires.mdtcount<TAB>2
#   subtests.230i.summary<TAB>lfs migrate -m tolerates trailing slashes
#   subtests.230i.commit<TAB>e110f9ed6ea5 ("LU-7576 ...")\n169738e30a7e ...
#   subtests.230i.requires.mds1_version<TAB>v2_11_55-8-g169738e30a7e
#   subtests.230i.requires.client_version<TAB>v2_11_55-8-g169738e30a7e
#   subtests.230i.requires.reason<TAB>directory migration
#
function trim(s) {
	sub(/^[ \t]+/, "", s)
	sub(/[ \t]+$/, "", s)
	return s
}
function scalar(s,	c, i, out) {
	c = substr(s, 1, 1)
	if (c == "\"") {
		i = index(substr(s, 2), c)
		if (i > 0)
			return substr(s, 2, i - 1)
	} else if (c == squote) {
		# '' is a quote inside a single-quoted value
		s = substr(s, 2)
		while ((i = index(s, squote)) > 0) {
			out = out substr(s, 1, i - 1)
			if (substr(s, i + 1, 1) != squote)
				return out
			out = out squote
			s = substr(s, i + 2)
		}
		return c out s
	}
	sub(/[ \t]+#.*$/, "", s)
	return s
}
# Return why plain value s is not valid YAML, or "" if it is
function needs_quote(s) {
	if (s ~ /^["\047]/)
		return ""
	sub(/[ \t]+#.*$/, "", s)
	if (s ~ /:([ \t]|$)/)
		return "has \": \""
	if (s ~ /^[`*&!%@{|>]/)
		return "starts with \"" substr(s, 1, 1) "\""
	return ""
}
function flow(s,	n, i, a, v, out) {
	n = split(substr(s, 2, length(s) - 2), a, ",")
	for (i = 1; i <= n; i++) {
		v = scalar(trim(a[i]))
		if (v != "")
			out = out (out == "" ? "" : " ") v
	}
	return out
}
function path(	i, p) {
	for (i = 1; i <= depth; i++)
		p = p (i == 1 ? "" : ".") key[i]
	return p
}
function put(p, v) {
	# keep every error found on the same line
	if (p ~ /^_error/ && p in val)
		v = val[p] "; " v
	if (!(p in val))
		order[++count] = p
	val[p] = v
}
# a subtest header is kept until the test_NNN() after it gives its name
function emit(p, v) {
	if (doc == 1) {
		put(p, v)
		return
	}
	if (!(p in pval))
		porder[++pcount] = p
	pval[p] = v
}
function error(msg) {
	put("_error" NR, "line " NR ": " msg)
}
# attach the subtest header ending on line "end" to subtest "id"
function attach(id, end,	i, p) {
	for (p in val)
		if (index(p, "subtests." id ".") == 1 || p == "subtests." id) {
			put("_error" end, "line " end ": test_" id \
			    " already has a header")
			id = ""
			break
		}
	for (i = 1; id != "" && i <= pcount; i++)
		put("subtests." id "." porder[i], pval[porder[i]])
	split("", pval)
	pcount = 0
	pending = 0
}
# start a header; a subtest header is pending until its test_NNN()
function start_doc() {
	if (pending)
		put("_error" pend, "line " pend \
		    ": header not followed by test_NNN()")
	doc++
	state = 1
	cut = 0
	depth = 0
	split("", pval)
	pcount = 0
	pending = doc > 1
}
function flush_block() {
	if (block == "")
		return
	emit(block, text)
	block = ""
}
BEGIN { squote = "\047" }
!/^#/ {
	if (state == 1) {
		# a header ends with "..." or at the end of its comment block
		flush_block()
		state = 2
		pend = NR - 1
		# a "..." in the next comment block shows the blank line was
		# inside the header
		cut = /^[ \t]*$/ ? NR : 0
		cut_seen = 0
	}
	if (/^[ \t]*$/) {
		if (cut_seen)
			cut = 0
		next
	}
	cut = 0
	# a first header just before a test_NNN() without "subtests:" is
	# that subtest's header, so it cannot also hold the file defaults
	if (!code && doc == 1 && /^test_[A-Za-z0-9_]+ *\(\)/) {
		first_test = pend
		for (p in val)
			if (p ~ /^subtests\./)
				first_test = 0
	}
	code = 1
	if (!pending)
		next
	if (match($0, /^test_[A-Za-z0-9_]+ *\(\)/))
		attach(trim(substr($0, 6, index($0, "(") - 6)), pend)
	else
		put("_error" pend, "line " pend \
		    ": header not followed by test_NNN()")
	pending = 0
	next
}
{
	line = $0
	sub(/^# ?/, "", line)
}
state != 1 {
	if (cut && line ~ /^\.\.\.[ \t]*$/) {
		put("_error" cut, "line " cut ": blank line ends the header " \
		    "before \"...\" on line " NR ", use \"#\" instead")
		cut = 0
	}
	cut_seen = cut != 0
	if (line !~ /^---[ \t]*$/)
		next
	# the first header must be in the first comment block
	if (doc == 0 && code)
		next
	start_doc()
	next
}
line ~ /^(---|\.\.\.)[ \t]*$/ {
	flush_block()
	state = 2
	pend = NR
	# "---" ends a header with no "..." and starts the next one
	if (line ~ /^---/) {
		pend = NR - 1
		start_doc()
	}
	next
}
block != "" {
	match(line, /^ */)
	if (line ~ /^[ \t]*$/) {
		blank++
		next
	}
	if (RLENGTH > block_ind) {
		if (dedent < 0)
			dedent = RLENGTH
		if (text != "") {
			# "|" keeps blank lines, ">" makes them a line break
			if (sep == " " && blank)
				text = text "\\n"
			else
				for (i = 0; i <= (sep == " " ? 0 : blank); i++)
					text = text sep
		}
		blank = 0
		text = text substr(line, dedent + 1)
		next
	}
	flush_block()
}
line ~ /^[ \t]*(#.*)?$/ { next }
{
	match(line, /^ */)
	ind = RLENGTH
	s = substr(line, ind + 1)
	if (s ~ /^-([ \t]|$)/) {
		while (depth > 0 && indent[depth] > ind)
			depth--
		sub(/^-[ \t]*/, "", s)
		s = trim(s)
		if ((why = needs_quote(s)) != "")
			error("quote \"" s "\", which " why)
		s = scalar(s)
		p = path()
		# a lookup would add an empty entry, so test with "in" first
		if (doc == 1)
			v = p in val ? val[p] : ""
		else
			v = p in pval ? pval[p] : ""
		emit(p, v != "" ? v "\\n" s : s)
		next
	}
	while (depth > 0 && indent[depth] >= ind)
		depth--
	if (!match(s, /:([ \t]|$)/)) {
		error("expected \"key: value\", not \"" s "\"")
		next
	}
	key[++depth] = scalar(trim(substr(s, 1, RSTART - 1)))
	indent[depth] = ind
	v = trim(substr(s, RSTART + 1))
	if (v ~ /^#/)
		v = ""
	if (v ~ /^\[/)
		sub(/\][ \t]+#.*$/, "]", v)
	if (v == "")
		next
	if (v ~ /^[|>][-+]?$/) {
		block = path()
		block_ind = ind
		dedent = -1
		sep = v ~ /^\|/ ? "\\n" : " "
		text = ""
		blank = 0
	} else if (v ~ /^\[.*\]$/) {
		emit(path(), flow(v))
	} else if (v ~ /^[[{]/) {
		error("unsupported flow value \"" v "\"")
	} else if ((why = needs_quote(v)) != "") {
		error("quote \"" v "\", which " why)
	} else {
		emit(path(), scalar(v))
	}
	depth--
}
END {
	flush_block()
	if (state == 1)
		pend = NR
	if (pending)
		put("_error" pend, "line " pend \
		    ": header not followed by test_NNN()")
	if (doc == 0)
		put("_error", "no YAML header found")
	else if (doc > 1 && first_test)
		put("_error" first_test, "line " first_test \
		    ": missing file header before the first subtest header")
	for (i = 1; i <= count; i++)
		printf("%s\t%s\n", order[i], val[order[i]])
}

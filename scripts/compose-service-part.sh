#!/bin/sh
# compose-service-part.sh <compose file> <service>
#
# Prints the part of a Compose file that defines one service: every top-level
# section but `services:` (the project name, the shared anchors a service
# merges, and the volumes, networks and secrets a build or run names) and that
# service's own block under `services:`. The Makefile hashes this into the
# service's integration image content tag (it-compose-part), so an edit to
# another service's definition does not rename, and rebuild, an image it does
# not touch, while any edit that can change this service still does.
#
# It reads the file line by line, not as YAML, so it accepts one layout only
# and refuses every other with exit status 1 and a reason on stderr, printing
# nothing: a layout it misread could leave a service's change out of its tag,
# and CI would then reuse a stale image on a registry hit. The layout:
#   - a top-level `services:` line with nothing after the colon but a comment;
#   - each service key alone on its line, at one common indentation, plain
#     ([A-Za-z0-9._-]) or quoted with ' or ", its value on the lines below;
#   - no non-comment line between column 0 and that indentation;
#   - each service named once, and the one asked for present;
#   - every alias (*name) the service's block uses refers to an anchor
#     (&name) defined outside the other services' blocks.
# Exit status 2 is a usage error.
set -eu

if [ "$#" -ne 2 ] || [ -z "$2" ]; then
	echo "usage: compose-service-part.sh <compose file> <service>" >&2
	exit 2
fi
if [ ! -r "$1" ]; then
	echo "compose-service-part.sh: cannot read the compose file '$1'" >&2
	exit 2
fi

exec awk -v want="$2" -v file="$1" '
function fail(msg) {
	printf "compose-service-part.sh: %s%s: %s\n", file, (NR ? ":" NR : ""), msg > "/dev/stderr"
	bad = 1
	exit 1
}
# indent returns the number of leading spaces of a line.
function indent(l) {
	match(l, /^ */)
	return RLENGTH
}
# code drops a line comment (a # at the start or after a blank).
function code(l) {
	sub(/^#.*/, "", l)
	sub(/[ \t]#.*/, "", l)
	return l
}
# names adds to set every name in l that follows the sigil c (& or *) at the
# start of a value: after a blank, [, {, or the start of the line.
function names(l, c, set,    rest, n) {
	rest = " " l
	while (match(rest, "[ \t[{,][" c "][A-Za-z0-9_.-]+")) {
		n = substr(rest, RSTART + 2, RLENGTH - 2)
		set[n] = 1
		rest = substr(rest, RSTART + RLENGTH)
	}
}
{
	line = $0
	blank = (line ~ /^[ \t]*(#.*)?$/)
	if (!blank && line !~ /^ /) {
		# A top-level line: it starts or ends the services mapping.
		if (line ~ /^services:/) {
			if (seen_services) fail("a second top-level services: key")
			if (code(line) !~ /^services:[ \t]*$/) fail("services: must hold a block mapping, its value on the lines below")
			seen_services = 1
			in_services = 1
			kept[++nkept] = line
			next
		}
		in_services = 0
		on = 0
	}
	if (!in_services) {
		kept[++nkept] = line
		names(code(line), "&", anchors)
		next
	}
	if (blank) {
		if (on) kept[++nkept] = line
		next
	}
	ind = indent(line)
	if (svc_indent == 0) svc_indent = ind
	if (ind < svc_indent) fail("a line less indented than the service keys")
	if (ind == svc_indent) {
		key = code(substr(line, ind + 1))
		sub(/[ \t]+$/, "", key)
		if (key ~ /^[A-Za-z0-9._-]+:$/) {
			name = substr(key, 1, length(key) - 1)
		} else if (key ~ /^"[^"]+":$/ || key ~ /^\047[^\047]+\047:$/) {
			name = substr(key, 2, length(key) - 3)
		} else {
			fail("an unsupported service key (one plain or quoted name, its value on the lines below): " key)
		}
		if (name in services) fail("the service " name " is named twice")
		services[name] = 1
		on = (name == want)
		if (on) found = 1
	}
	if (on) {
		kept[++nkept] = line
		names(code(line), "&", anchors)
		names(code(line), "*", aliases)
	}
}
END {
	if (bad) exit 1
	if (!seen_services) { NR = 0; fail("no top-level services: key") }
	if (!found) { NR = 0; fail("no service " want " under services:") }
	for (a in aliases) if (!(a in anchors)) { NR = 0; fail("the service " want " uses the alias *" a ", whose anchor is not outside another service") }
	for (i = 1; i <= nkept; i++) print kept[i]
}
' "$1"

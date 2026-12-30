#!/usr/bin/env bash
# backend-stub-pkgs.sh prints the packages make test-backend-stubs runs
# (#3475): every package holding a file built only without a backend tag (a
# `//go:build` line that negates one of the backend tags), and every package
# of the coverage scope whose test binary imports one of them, so the code
# paths a default (no backend tag) build takes are still tested and measured.
#
# Usage: backend-stub-pkgs.sh "<backend tags>" "<go list -tags value>" < scope
#   scope: the coverage scope's import paths, one per line (the list the
#   coverage shards measured before they carried the backend tags).
#   GO (default go) is the go command.
#
# Discovery fails closed: a grep that errors, a tree with no stub file, a
# failing go list, or a package go list reports an error for exits non-zero
# and prints nothing, so the suite never runs on a partial list.
set -u

backend_tags=${1:?backend tags}
list_tags=${2:?go list tags}
GO=${GO:-go}

dirs=()
for d in pkg cmd sdk internal scripts web; do
	[ -d "$d" ] && dirs+=("$d")
done
if [ "${#dirs[@]}" -eq 0 ]; then
	echo "backend-stub-pkgs: no source directory to scan" >&2
	exit 1
fi

alt=$(printf '%s\n' $backend_tags | paste -sd'|' -)
# test/ is left out: its stub files are integration-tagged.
files=$(grep -rlE --include='*.go' "^//go:build .*!($alt)\b" "${dirs[@]}")
rc=$?
if [ "$rc" -gt 1 ]; then
	echo "backend-stub-pkgs: grep failed (exit $rc) scanning ${dirs[*]}" >&2
	exit 1
fi
if [ -z "$files" ]; then
	echo "backend-stub-pkgs: no file is built only without one of: $backend_tags" >&2
	exit 1
fi
stub_dirs=$(printf '%s\n' "$files" | xargs -n1 dirname | LC_ALL=C sort -u | sed 's|^|./|')

scope=$(cat)
if [ -z "$scope" ]; then
	echo "backend-stub-pkgs: empty coverage scope on stdin" >&2
	exit 1
fi

# One go list over the stub directories and the scope: for each package its
# directory (to name the stub packages) and, for its test binary (p.test),
# every package it links (Deps), so a dependent through any import chain,
# test-only imports included, is found.
# shellcheck disable=SC2086 # word splitting of the lists is intended
out=$($GO list -e -test -tags="$list_tags" \
	-f '{{if .Error}}ERROR {{.ImportPath}}: {{.Error}}{{"\n"}}{{end}}{{range .DepsErrors}}ERROR {{.}}{{"\n"}}{{end}}{{if not .ForTest}}{{.ImportPath}}|{{.Dir}}|{{join .Deps " "}}{{"\n"}}{{end}}' \
	$stub_dirs $scope)
rc=$?
if [ "$rc" -ne 0 ]; then
	echo "backend-stub-pkgs: go list failed (exit $rc)" >&2
	exit 1
fi
errs=$(printf '%s\n' "$out" | grep '^ERROR ' || true)
if [ -n "$errs" ]; then
	printf 'backend-stub-pkgs: go list reported errors:\n%s\n' "$errs" >&2
	exit 1
fi

root=$(pwd -P)
printf '%s\n' "$out" | STUB_DIRS="$stub_dirs" ROOT="$root" SCOPE="$scope" awk -F'|' '
BEGIN {
	n = split(ENVIRON["STUB_DIRS"], sd, "\n")
	for (i = 1; i <= n; i++) { d = sd[i]; sub(/^\.\//, "", d); want[ENVIRON["ROOT"] "/" d] = 1 }
	n = split(ENVIRON["SCOPE"], sc, "\n")
	for (i = 1; i <= n; i++) if (sc[i] != "") inscope[sc[i]] = 1
}
$0 == "" { next }
$1 ~ /\.test$/ { tests[substr($1, 1, length($1) - 5)] = $3; next }
($2 in want) { stub[$1] = 1; found[$2] = 1 }
END {
	for (d in want) if (!(d in found)) { print "backend-stub-pkgs: go list named no package in " d > "/dev/stderr"; bad = 1 }
	if (bad) exit 1
	for (p in stub) print p
	for (p in tests) {
		if (!(p in inscope) || (p in stub)) continue
		m = split(tests[p], deps, " ")
		for (i = 1; i <= m; i++) if (deps[i] in stub) { print p; break }
	}
}' | LC_ALL=C sort -u
exit "${PIPESTATUS[1]}"

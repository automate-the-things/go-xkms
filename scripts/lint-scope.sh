#!/usr/bin/env bash
# lint-scope.sh <base> <tip> [nested-module-dir...]
#
# The golangci-lint and go vet scope of a pull request's diff (go-xkms#2801, owner ruling
# 1931): what `make lint` and `make vet` check under LINT_BASE=<base> in place
# of every module. The
# root module's scope is the unit-test selector's output,
# scripts/touched-packages.sh --with-integration (Tenant rulings 1170/1171):
# each changed package plus its direct importers, those under
# test/integration/ included, which the unit-test selection leaves out: vet
# compiles them. This script adds no second package selector; it
# only falls back to ALL wherever that output is not a complete lint scope,
# and names the nested modules a diff reaches. One entry per line, sorted:
#
#   ALL             lint every module, as `make lint` does with no LINT_BASE
#   pkg:<dir>       a root-module package directory the selector printed, or
#                   a test/integration/ directory with a changed _test.go file
#   module:<dir>    a listed nested module (an argument) to lint whole: it
#                   holds a changed file, or one of its files names the
#                   import path of a printed root package or of a nested
#                   module holding a changed file
#
# Nothing printed: no Go code changed (docs, workflows, scripts), so
# golangci-lint has nothing new to report.
#
# ALL when: touched-packages.sh prints ALL (a package does not load) or
# fails; a changed file is at the top level other than *.md (go.mod, go.sum,
# .golangci.yml, the Makefile change every package's result); a changed path
# is a go.mod, go.sum, go.work or .golangci config anywhere; a changed .go
# file of the root module is a test/integration/ helper (the selector does not
# look for its importers) or sits in no directory the selector printed (a
# docs/ file, or a file behind tags the selector does not load); the diff
# cannot be read; or a printed directory holds whitespace. A changed _test.go file under test/integration/ is no reason for
# ALL: no package can import it, so its own directory is all it reaches, and
# each pass lints that directory when its tags build a file there, which is
# what the whole-module pass does with it.
# A changed file under a nested module that is not listed is no lint input
# (no `make lint` pass reaches it). Exit 2 on a bad argument or revision.
set -euo pipefail

usage() {
	echo "usage: $0 <base> <tip> [nested-module-dir...]" >&2
	exit 2
}
[ "$#" -ge 2 ] || usage
base=$1
tip=$2
shift 2
nested=("$@")

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
if ! top=$(git rev-parse --show-toplevel 2>/dev/null); then
	echo "$0: not inside a git repository" >&2
	exit 2
fi
top=$(cd "$top" && pwd -P)
cd "$top"

for rev in "$base" "$tip"; do
	if ! git rev-parse --verify --quiet "${rev}^{commit}" >/dev/null; then
		echo "$0: bad revision: $rev" >&2
		exit 2
	fi
done

all() {
	echo "$0: $1: every module is linted" >&2
	echo ALL
	exit 0
}

# module_path <dir>: the module line of <dir>/go.mod.
module_path() {
	sed -n 's/^module[[:space:]]\{1,\}//p' "$1/go.mod" | head -1 | tr -d '[:space:]'
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# -z: NUL-delimited paths, unquoted; --no-renames lists both sides of a move.
if ! git diff --name-only --no-renames -z "$base" "$tip" >"$tmp/diff"; then
	all "git diff $base $tip failed"
fi

mods=()
root_go=()
itest_dirs=()
while IFS= read -r -d '' f; do
	[ -n "$f" ] || continue
	case "$f" in
	*/*) ;;
	*.md) continue ;;
	*) all "top-level file $f changed" ;;
	esac
	case "/$f" in
	*/go.mod | */go.sum | */go.work | */go.work.sum | */.golangci.yml | */.golangci.yaml | */.golangci.toml | */.golangci.json)
		all "$f changed"
		;;
	esac
	# The nearest go.mod at or above the file, in the tip's tree.
	d=$(dirname "$f")
	while [ "$d" != . ] && [ ! -f "$d/go.mod" ]; do
		d=$(dirname "$d")
	done
	if [ "$d" != . ]; then
		for m in ${nested[@]+"${nested[@]}"}; do
			if [ "$m" = "$d" ]; then mods+=("$d"); fi
		done
		continue
	fi
	case "$f" in
	test/integration/*_test.go)
		if [ -f "$f" ]; then itest_dirs+=("$(dirname "$f")"); fi
		;;
	*.go) if [ -f "$f" ]; then root_go+=("$f"); fi ;;
	esac
done <"$tmp/diff"

if ! sel=$("$here/touched-packages.sh" --with-integration "$base" "$tip"); then
	all "touched-packages.sh failed"
fi
[ "$sel" != ALL ] || all "touched-packages.sh printed ALL"

declare -A printed=()
while IFS= read -r d; do
	[ -n "$d" ] || continue
	case "$d" in *[[:space:]]*) all "package directory [$d] holds whitespace" ;; esac
	printed["$d"]=1
done <<<"$sel"
for f in ${root_go[@]+"${root_go[@]}"}; do
	# Its directory may be printed as an importer of another change; its own
	# importers are not.
	case "$f" in test/integration/*) all "test/integration helper $f changed" ;; esac
	[ -n "${printed[$(dirname "$f")]:-}" ] || all "$f is in no package touched-packages.sh printed"
done
for d in ${itest_dirs[@]+"${itest_dirs[@]}"}; do
	case "$d" in *[[:space:]]*) all "package directory [$d] holds whitespace" ;; esac
done

# A listed nested module that names a printed root package's import path, or
# the module path of a nested module with a changed file, is linted whole:
# its packages import what changed (go.mod replaces the root module and
# sdk/go with the working tree). The match is on the quoted path in any .go
# file under any build tag, so an import behind a tag counts too.
: >"$tmp/want"
if [ -n "$sel" ]; then
	root=$(module_path .)
	while IFS= read -r d; do
		[ -z "$d" ] || printf '"%s/%s"\n' "$root" "$d" >>"$tmp/want"
	done <<<"$sel"
fi
for m in ${mods[@]+"${mods[@]}"}; do
	printf '"%s/\n"%s"\n' "$(module_path "$m")" "$(module_path "$m")" >>"$tmp/want"
done
if [ -s "$tmp/want" ]; then
	for m in ${nested[@]+"${nested[@]}"}; do
		[ -f "$m/go.mod" ] || continue
		# A pathspec's * crosses directories; exit 1 is no match, and any
		# other failure lints the module (fail toward linting).
		rc=0
		git grep -q -F -f "$tmp/want" -- "$m/*.go" 2>/dev/null || rc=$?
		[ "$rc" = 1 ] || mods+=("$m")
	done
fi

{
	while IFS= read -r d; do
		[ -z "$d" ] || printf 'pkg:%s\n' "$d"
	done <<<"$sel"
	for d in ${itest_dirs[@]+"${itest_dirs[@]}"}; do
		printf 'pkg:%s\n' "$d"
	done
	for m in ${mods[@]+"${mods[@]}"}; do
		printf 'module:%s\n' "$m"
	done
} | LC_ALL=C sort -u

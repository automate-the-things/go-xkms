#!/usr/bin/env bash
# nested-module-scope.sh decides whether a pull request's CI runs the tests of
# one nested module (xkey, sdk/go, web/desktop): owner direction, a change to
# the server must not run xkey's tests on every pull request. The merge_group
# run, a push to main and every other event run them all: there is no list of
# changed files, and this exits 0.
#
#   usage: scripts/nested-module-scope.sh <module dir> <changed-files list> [tag set]...
#
# Exit 1 means one thing: the pull request touches nothing the module's tests
# build, so the caller skips them. Every other outcome, a usage error or an
# unexpected failure included, exits 0 and the tests run; a fault here can
# only cost time, never skip a test. Every reason is printed.
#
# The list holds the pull request's changed files, one repository path per
# line (ci.yml's nested-module-test job writes it on a pull request alone).
# Missing, the tests run. The tests run when any changed file
#   - is a go.mod, go.sum, go.work or Makefile anywhere, ci.yml or this
#     script: ci.yml's FULL_TIER_PATTERN files select the full tier, and a
#     leg that skips there would let a green matrix skip its tests;
#   - lies outside every Go package directory of the repository's modules
#     (the Makefile, scripts, configs, fixtures read by path), except a
#     Markdown file;
#   - has as its nearest enclosing package directory one the module's tests
#     build: a package `go list -deps -test` names for any tag set given
#     (each set runs one `go list`, since a build constraint can drop an
#     import as well as add one), or one of the module's own.
# A file under a package directory that is not such a package (another
# command, the server, a different nested module's code) does not run them.
# An embedded subdirectory of a built package belongs to that package, since
# it is not itself a package.
set -euo pipefail
trap 'echo "nested-module-scope: unexpected failure (line $LINENO); the tests run" >&2; exit 0' ERR

usage() {
  echo "usage: $0 <module dir> <changed-files list> [tag set]...; the tests run" >&2
  exit 0
}

[ $# -ge 2 ] || usage
module=${1%/}
list=$2
shift 2
[ -f "$module/go.mod" ] || { echo "nested-module-scope: $module has no go.mod; the tests run" >&2; exit 0; }
if [ ! -f "$list" ]; then
  echo "nested-module-scope: $module: no changed-files list ($list); its tests run"
  exit 0
fi
[ $# -gt 0 ] || set -- ""

root=$(pwd -P)

# Every Go package directory of every module in the repository, relative to
# the root, longest first, so the first match is the nearest.
pkgdirs=$(
  git ls-files '*go.mod' | while IFS= read -r mod; do
    d=$(dirname "$mod")
    (cd "$d" && go list -e -f '{{.Dir}}' ./... 2>/dev/null) || {
      echo "nested-module-scope: go list cannot read the packages of $d" >&2
      exit 1
    }
  done | sed -n "s|^$root/||p; s|^$root\$|.|p" | awk '{ print length($0) " " $0 }' | sort -rn | cut -d' ' -f2- | uniq
) || { echo "nested-module-scope: $module: cannot list the repository's packages; its tests run"; exit 0; }

# The packages the module's tests build, under any of the tag sets.
built=$(
  for tags in "$@"; do
    (cd "$module" && go list -deps -test -tags "$tags" -f '{{.Dir}}' ./...) || exit 1
  done | sed -n "s|^$root/||p; s|^$root\$|.|p" | sort -u
) || { echo "nested-module-scope: $module: go list -deps failed; its tests run"; exit 0; }

while IFS= read -r f; do
  [ -n "$f" ] || continue
  case $f in
    go.mod | go.sum | go.work | */go.mod | */go.sum | */go.work | Makefile | */Makefile | .github/workflows/ci.yml | scripts/nested-module-scope.sh)
      echo "nested-module-scope: $module: $f changed; its tests run"
      exit 0
      ;;
  esac
  dir=$(dirname "$f")
  owner=""
  while IFS= read -r p; do
    if [ "$p" = . ] || [ "$dir" = "$p" ] || [[ $dir == "$p"/* ]]; then
      owner=$p
      break
    fi
  done <<<"$pkgdirs"
  # The root directory's own package claims its .go files alone.
  if [ -z "$owner" ] || { [ "$owner" = . ] && { [ "$dir" != . ] || [[ $f != *.go ]]; }; }; then
    case $f in
      *.md) continue ;;
    esac
    echo "nested-module-scope: $module: $f is in no Go package; its tests run"
    exit 0
  fi
  if grep -qxF -- "$owner" <<<"$built"; then
    echo "nested-module-scope: $module: $f is in $owner, which its tests build; they run"
    exit 0
  fi
done <"$list"

echo "nested-module-scope: $module: no changed file is in a package its tests build; skipped on this pull request (the merge queue runs them)"
exit 1

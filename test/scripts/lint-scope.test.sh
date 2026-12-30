#!/usr/bin/env bash
# Tests for scripts/lint-scope.sh (go-xkms#2801): a pull request's
# golangci-lint and go vet scope, the unit-test selector's packages
# (touched-packages.sh) and the test/integration packages that import a change,
# plus the nested modules the diff reaches, or ALL wherever that is not a
# complete lint scope. Needs git and go; no network.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/lint-scope.sh"
# shellcheck source=test/scripts/touched-lib.sh
. "$ROOT/test/scripts/touched-lib.sh"

# The selector runs from the script's own directory, as in the repository.
mkdir -p "$WORK/bin"
cp "$SCRIPT" "$ROOT/scripts/touched-packages.sh" "$WORK/bin/"
run() { (cd "$REPO" && bash "$WORK/bin/lint-scope.sh" "$@" 2>/dev/null); }

echo "lint-scope.sh"
if [ -x "$SCRIPT" ]; then ok "the script is executable"; else no "the script is executable"; fi

PA=$(commit_file pkg/a/a.go '// a')
eq "a changed package prints itself and its direct importer" \
	"$(printf 'pkg:pkg/a\npkg:pkg/b')" "$(run "$BASE" "$PA" sub)"

put docs/guide.md '# guide'
put .changelog/unreleased/added-x.md '- x'
printf 'more\n' >>"$REPO/README.md"
DOC=$(commit_all docs)
eq "a docs-only change prints nothing" "" "$(run "$PA" "$DOC" sub)"
eq "an empty diff prints nothing" "" "$(run "$DOC" "$DOC" sub)"

WF=$(commit_file .github/workflows/ci.yml 'on: push')
eq "a workflow-only change prints nothing" "" "$(run "$DOC" "$WF" sub)"

MK=$(commit_file Makefile '# more')
eq "a top-level file (the Makefile) prints ALL" "ALL" "$(run "$WF" "$MK" sub)"
GC=$(commit_file .golangci.yml 'version: "2"')
eq "the golangci config prints ALL" "ALL" "$(run "$MK" "$GC" sub)"
SM=$(commit_file sub/go.mod '// sub')
eq "a nested go.mod prints ALL" "ALL" "$(run "$GC" "$SM" sub)"

AT=$(commit_file test/integration/alpha/alpha_test.go '// more')
eq "an integration test file prints its own directory" "pkg:test/integration/alpha" "$(run "$SM" "$AT" sub)"
PT=$(commit_file pkg/a/a.go '// with a test')
eq "an integration test file beside a package change adds its directory" \
	"$(printf 'pkg:pkg/a\npkg:pkg/b\npkg:test/integration/alpha')" "$(run "$SM" "$PT" sub)"
IT=$(commit_file test/integration/alpha/helper.go 'package alpha')
eq "a non-test Go file the selector leaves out (test/integration) prints ALL" "ALL" "$(run "$PT" "$IT" sub)"

PU=$(commit_file pkg/u/u.go '// u')
eq "a root package a listed nested module imports prints the module" \
	"$(printf 'module:sub\npkg:pkg/u')" "$(run "$IT" "$PU" sub)"
eq "a nested module that is not listed is not printed" "pkg:pkg/u" "$(run "$IT" "$PU")"
eq "a root package no nested module imports prints no module" \
	"$(printf 'pkg:pkg/a\npkg:pkg/b')" "$(run "$BASE" "$PA" sub)"

SC=$(commit_file sub/cmd/cli/main.go '// cli')
eq "a changed file of a listed nested module prints the module" "module:sub" "$(run "$PU" "$SC" sub)"
eq "a changed file of an unlisted nested module prints nothing" "" "$(run "$PU" "$SC")"

# A package that fails to load hides its imports: every module is linted.
put pkg/broken/broken.go 'package broken

import "example.com/m/pkg/nosuch"

func Broken() int { return nosuch.N() }'
BR=$(commit_all broken)
PA2=$(commit_file pkg/a/a.go '// broken')
eq "a package-load error prints ALL" "ALL" "$(run "$BR" "$PA2" sub)"

# The test/integration/correlation shape: an integration test with no build
# tag imports a package, so the lint and vet passes compile it.
g rm -q -r pkg/broken
put test/integration/plain/plain_test.go 'package plain

import (
	"testing"

	"example.com/m/pkg/d"
)

func TestPlain(t *testing.T) { _ = d.D() }'
PL=$(commit_all plain)
PD=$(commit_file pkg/d/d.go '// d')
eq "a changed package prints the integration directory that imports it" \
	"$(printf 'pkg:pkg/d\npkg:test/integration/plain')" "$(run "$PL" "$PD" sub)"
eq "the unit-test selection leaves that integration directory out" "pkg/d" \
	"$(cd "$REPO" && bash "$WORK/bin/touched-packages.sh" "$PL" "$PD")"
PH=$(commit_file test/integration/plain/helper.go 'package plain')
eq "a changed helper in an integration directory printed as an importer prints ALL" \
	"ALL" "$(run "$PL" "$PH" sub)"

run "$BASE" no-such-revision >/dev/null
eq "a bad revision exits 2" "2" "$?"
run "$BASE" >/dev/null
eq "a missing argument exits 2" "2" "$?"

finish

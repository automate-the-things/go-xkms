#!/usr/bin/env bash
# Tests for scripts/nested-module-scope.sh on a scratch repository: a root
# module with a command (cmd/tool) and a nested module (sub) whose tests do not
# build that command. A change to the command's Go code skips sub's leg; a
# Makefile anywhere, which selects ci.yml's full tier (FULL_TIER_PATTERN),
# runs it, so a green full-tier matrix means every leg's tests ran (Codex P1
# on #2322).
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/nested-module-scope.sh"
PASS=0
FAIL=0
eq() {
	if [ "$2" = "$3" ]; then
		PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"
	else
		FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2
	fi
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
repo="$WORK/repo"
mkdir -p "$repo/cmd/tool" "$repo/sub"
printf 'module example.com/root\n\ngo 1.22\n' >"$repo/go.mod"
printf 'package main\n\nfunc main() {}\n' >"$repo/cmd/tool/main.go"
printf 'module example.com/sub\n\ngo 1.22\n' >"$repo/sub/go.mod"
printf 'package sub\n\n// One is 1.\nconst One = 1\n' >"$repo/sub/sub.go"
printf 'package sub\n\nimport "testing"\n\nfunc TestOne(t *testing.T) { _ = One }\n' >"$repo/sub/sub_test.go"
git -C "$repo" init -q
git -C "$repo" add -A

# scope <changed file>...: runs the script for sub; prints its exit status.
scope() {
	printf '%s\n' "$@" >"$WORK/changed.txt"
	(cd "$repo" && env GOWORK=off GOFLAGS= GOTOOLCHAIN=local GOPROXY=off \
		bash "$SCRIPT" sub "$WORK/changed.txt" >"$WORK/out" 2>&1)
	echo $?
}

eq "a change to a command sub's tests do not build skips its leg" "1" "$(scope cmd/tool/main.go)"
eq "a change in sub runs its leg" "0" "$(scope sub/sub.go)"
for f in Makefile cmd/tool/Makefile sub/Makefile docs/example/Makefile; do
	eq "a full-tier build file runs the leg: $f" "0" "$(scope cmd/tool/main.go "$f")"
	eq "the reason names $f" "nested-module-scope: sub: $f changed; its tests run" "$(tail -n 1 "$WORK/out")"
done

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

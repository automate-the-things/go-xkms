#!/usr/bin/env bash
#
# Tests for test/integration/web/run-server.sh's startup cleanup: the
# XKMS_E2E_RUNTIME it removes data, storage and ca under must resolve inside
# the disposable fixture directory, so a misconfigured run cannot delete real
# state through parent traversal. The script runs from a copy in a scratch
# tree with XKMS_XKMSD_BIN pointing at a stub, so nothing is built or booted.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/test/integration/web/run-server.sh"
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { [ "$2" = "$3" ] && ok "$1" || no "$1" "$2" "$3"; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# fixture — a scratch repo layout <WORK>/<n>/test/integration/web holding a
# copy of run-server.sh, with real state planted beside it in
# <WORK>/<n>/test/integration/victim.
fixture() {
  local base="$WORK/$1"
  mkdir -p "$base/test/integration/web" "$base/test/integration/victim/data"
  cp "$SCRIPT" "$base/test/integration/web/run-server.sh"
  touch "$base/test/integration/victim/data/keep"
  printf '%s' "$base"
}

run() { # run BASE RUNTIME
  XKMS_XKMSD_BIN=/bin/false XKMS_E2E_RUNTIME="$2" \
    bash "$1/test/integration/web/run-server.sh" >/dev/null 2>&1
  echo $?
}

printf '\nparent traversal is refused before any delete\n'
base=$(fixture traversal)
rc=$(run "$base" ../victim)
[ "$rc" != 0 ] && ok "run-server.sh exits non-zero" || no "run-server.sh exits non-zero" "non-zero" "$rc"
eq "state outside the fixture survives" "present" "$([ -e "$base/test/integration/victim/data/keep" ] && echo present || echo deleted)"

base=$(fixture nested)
rc=$(run "$base" .runtime/../../victim)
eq "nested traversal survives" "present" "$([ -e "$base/test/integration/victim/data/keep" ] && echo present || echo deleted)"

base=$(fixture absolute)
rc=$(run "$base" "$base/test/integration/victim")
eq "an absolute path outside survives" "present" "$([ -e "$base/test/integration/victim/data/keep" ] && echo present || echo deleted)"

printf '\na runtime inside the fixture is cleaned\n'
base=$(fixture inside)
mkdir -p "$base/test/integration/web/.runtime-node/data"
touch "$base/test/integration/web/.runtime-node/data/stale"
rc=$(run "$base" .runtime-node)
eq "stale fixture state is removed" "deleted" "$([ -e "$base/test/integration/web/.runtime-node/data/stale" ] && echo present || echo deleted)"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

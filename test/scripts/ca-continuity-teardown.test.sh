#!/usr/bin/env bash
#
# Tests for the teardown of `make integration-test-ca-continuity` (go-xkms#3061).
# A stack that stays behind keeps the swtpm's and the emulator's state for the
# next run, so a failed `compose down` must be shown and must fail the target,
# and it must never hide the status of the tests. The one before the tests must
# stop the target: the tests would run on what an earlier run left behind.
#
# No Docker: the target runs against a fake `docker` on PATH.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
has() { case "$OUT" in *"$2"*) ok "$1" ;; *) no "$1" "output with: $2" "$OUT" ;; esac; }
hasnt() { case "$OUT" in *"$2"*) no "$1" "output without: $2" "$OUT" ;; *) ok "$1" ;; esac; }
section() { printf '\n%s\n' "$1"; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/bin"

# The fake logs each compose subcommand. The tests' own run exits RUN_RC, and
# signals the recipe's shell first when RUN_SIGNAL is set; the teardown, which
# is the `down` with --remove-orphans, exits DOWN_RC, and the cleanup before
# the tests, the other `down`, exits CLEAN_RC.
cat > "$WORK/bin/docker" <<'EOF'
#!/usr/bin/env bash
case " $* " in
*" run "*)
	echo run >> "$DOCKER_LOG"
	[ -z "${RUN_SIGNAL:-}" ] || kill -s "$RUN_SIGNAL" "$PPID"
	exit "${RUN_RC:-0}" ;;
*" down "*"--remove-orphans"*)
	echo teardown >> "$DOCKER_LOG"
	echo "fake-docker: teardown output" >&2
	exit "${DOWN_RC:-0}" ;;
*" down "*)
	echo cleanup >> "$DOCKER_LOG"
	echo "fake-docker: cleanup output" >&2
	exit "${CLEAN_RC:-0}" ;;
esac
exit 0
EOF
chmod +x "$WORK/bin/docker"

# target ENV... runs the target; RC, OUT and CALLS hold what came of it.
target() {
	: > "$WORK/log"
	OUT=$(env PATH="$WORK/bin:$PATH" DOCKER_LOG="$WORK/log" "$@" \
		make --no-print-directory -C "$ROOT" GOMODAUTH_FILE="$WORK/gomodauth.env" \
		integration-test-ca-continuity 2>&1)
	RC=$?
	CALLS=$(tr '\n' ' ' < "$WORK/log")
}

section "tests pass, teardown succeeds"
target
eq "the target passes" 0 "$RC"
eq "the stack is torn down once" "cleanup run teardown " "$CALLS"
hasnt "a teardown that worked is quiet" "fake-docker: teardown output"
hasnt "a cleanup that worked is quiet" "fake-docker: cleanup output"

section "the cleanup before the tests fails"
target CLEAN_RC=19
eq "the target fails" 2 "$RC"
has "with the cleanup's status" "Error 19"
has "the cleanup's output is shown" "fake-docker: cleanup output"
eq "the tests do not run" "cleanup " "$CALLS"
hasnt "the target does not report success" "integration tests complete"

section "tests pass, teardown fails"
target DOWN_RC=17
eq "the target fails" 2 "$RC"
has "with the teardown's status" "Error 17"
has "the teardown's output is shown" "fake-docker: teardown output"
hasnt "the target does not report success" "integration tests complete"

section "tests fail, teardown succeeds"
target RUN_RC=3
eq "the target fails" 2 "$RC"
has "with the tests' status" "Error 3"
eq "the stack is torn down once" "cleanup run teardown " "$CALLS"

section "tests fail, teardown fails"
target RUN_RC=3 DOWN_RC=17
eq "the target fails" 2 "$RC"
has "with the tests' status" "Error 3"
has "the teardown's output is shown" "fake-docker: teardown output"

section "the run is interrupted"
for sig in "INT 130" "TERM 143"; do
	target RUN_SIGNAL="${sig% *}"
	eq "${sig% *}: the target fails" 2 "$RC"
	has "${sig% *}: with the signal's status" "Error ${sig#* }"
	eq "${sig% *}: the stack is torn down once" "cleanup run teardown " "$CALLS"
done

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

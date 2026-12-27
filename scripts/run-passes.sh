#!/usr/bin/env bash
# run-passes.sh runs the passes of `make lint` and `make vet` (one
# golangci-lint or go vet per module and tag set), at most JOBS at a time.
#
#   scripts/run-passes.sh JOBS LABEL KEY CMD [LABEL KEY CMD ...]
#
# LABEL names the pass in the output and in the failure list, KEY is its tag
# set and CMD is the shell command the pass runs (sh -c, from the caller's
# directory).
#
# JOBS=1 runs the passes one after another in the order given, streaming
# their output, as the targets did before LINT_JOBS/VET_JOBS existed. With
# JOBS>1 each pass writes to its own log, and the logs are printed in the
# order given once every pass has finished, so the output does not
# interleave and reads the same at every JOBS.
#
# Every pass runs, whatever another pass returns; the script exits 1 and
# names every failed pass if any failed.
#
# Optional hooks, run with sh -c:
#   RUN_PASSES_BEFORE  JOBS=1 only: run with $1=KEY before a pass whose KEY
#                      differs from the previous pass's (the LINT_CI
#                      golangci-lint cache clean); a failure stops the run.
#   RUN_PASSES_AFTER   run with $1=LABEL after each pass at JOBS=1, and once
#                      with $1="(all passes)" after the last at JOBS>1 (the
#                      LINT_CI disk-usage report).
set -u

usage() {
	echo "usage: $0 JOBS LABEL KEY CMD [LABEL KEY CMD ...]" >&2
	exit 2
}

[ $# -ge 1 ] || usage
jobs_max=$1
shift
case "$jobs_max" in
'' | *[!0-9]* | 0)
	echo "run-passes.sh: JOBS must be a positive integer, got '$jobs_max'" >&2
	exit 2
	;;
esac
if [ $# -eq 0 ] || [ $(($# % 3)) -ne 0 ]; then
	usage
fi

labels=()
keys=()
cmds=()
while [ $# -gt 0 ]; do
	labels+=("$1")
	keys+=("$2")
	cmds+=("$3")
	shift 3
done
n=${#labels[@]}
failed=()

if [ "$jobs_max" -eq 1 ]; then
	prev=""
	for ((i = 0; i < n; i++)); do
		if [ -n "${RUN_PASSES_BEFORE:-}" ] && [ "$i" -gt 0 ] && [ "${keys[i]}" != "$prev" ]; then
			sh -c "$RUN_PASSES_BEFORE" sh "${keys[i]}" || exit 1
		fi
		prev=${keys[i]}
		echo "  → ${labels[i]}"
		if ! sh -c "${cmds[i]}"; then
			failed+=("${labels[i]}")
		fi
		if [ -n "${RUN_PASSES_AFTER:-}" ]; then
			sh -c "$RUN_PASSES_AFTER" sh "${labels[i]}"
		fi
	done
else
	logdir=$(mktemp -d "${TMPDIR:-/tmp}/run-passes.XXXXXX") || exit 1
	trap 'rm -rf "$logdir"' EXIT
	running=0
	for ((i = 0; i < n; i++)); do
		while [ "$running" -ge "$jobs_max" ]; do
			wait -n
			running=$((running - 1))
		done
		(
			start=$SECONDS
			sh -c "${cmds[i]}" >"$logdir/$i.log" 2>&1
			rc=$?
			echo "$rc $((SECONDS - start))" >"$logdir/$i.rc"
		) &
		running=$((running + 1))
	done
	wait
	for ((i = 0; i < n; i++)); do
		rc=1
		secs='?'
		if [ -f "$logdir/$i.rc" ]; then
			read -r rc secs <"$logdir/$i.rc"
		fi
		echo "  → ${labels[i]} (${secs}s)"
		cat "$logdir/$i.log"
		if [ "$rc" != 0 ]; then
			failed+=("${labels[i]}")
		fi
	done
	if [ -n "${RUN_PASSES_AFTER:-}" ]; then
		sh -c "$RUN_PASSES_AFTER" sh "(all passes)"
	fi
fi

if [ ${#failed[@]} -gt 0 ]; then
	for f in "${failed[@]}"; do
		echo "✗ failed: $f" >&2
	done
	exit 1
fi
exit 0

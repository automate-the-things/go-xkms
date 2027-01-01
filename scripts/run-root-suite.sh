#!/usr/bin/env bash
# Runs a compiled Go test binary as root:
#
#   scripts/run-root-suite.sh <make target> <test binary>
#
# The binary is built beforehand by the normal user, so root runs no go command
# and leaves nothing in the Go caches or the checkout. The binary is removed
# at the end: the next run needs a fresh build, never a stale one. A skipped
# test, or a binary that runs no test, fails the run.
set -euo pipefail

target=${1:?usage: run-root-suite.sh <make target> <test binary>}
binary=${2:?usage: run-root-suite.sh <make target> <test binary>}

if [ "$(id -u)" -ne 0 ]; then
	echo "✗ $target: not root (uid $(id -u)). Run make $target outside the devcontainer, which runs the suite as root in it; or inside it make $target-build, then sudo bash scripts/run-root-suite.sh $target $binary." >&2
	exit 1
fi
if [ ! -x "$binary" ]; then
	echo "✗ $target: no test binary $binary. Build it as the normal user first: make $target-build" >&2
	exit 1
fi

log=$(mktemp)
trap 'rm -f -- "${log:?}" "${binary:?}"' EXIT

"$binary" -test.v -test.timeout 10m 2>&1 | tee "$log"

# A skip as root means the suite proved less than its name says.
if grep -Eq '^[[:space:]]*--- SKIP: ' "$log"; then
	echo "✗ $target: a test was skipped; none may skip as root" >&2
	exit 1
fi
if ! grep -q '^--- PASS: ' "$log"; then
	echo "✗ $target: no test ran" >&2
	exit 1
fi

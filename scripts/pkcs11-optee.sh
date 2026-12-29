#!/usr/bin/env bash
# pkcs11-optee.sh: run an arm64 test program inside the emulated OP-TEE
# machine of go-enclave's fixture image (SPEC row pkcs11-optee-token, #4147).
# It runs in a container of that image (OPTEE_FIXTURE_IMAGE in
# scripts/tool-pins.sh); `make integration-test-pkcs11-optee` starts it.
#
#   pkcs11-optee.sh <test program> [test flags...]
#
# The image carries trusted-firmware's checkout with the machine already
# built; `make optee-run` there boots it with a host directory mounted at
# /mnt/host and exits with the status of the command it ran. This script puts
# the program and an empty storage directory in that directory. In the guest
# the storage directory is mounted over the one tee-supplicant writes to, so
# every run starts with tokens no one has initialized and leaves its storage
# outside the machine, and the program runs as root.
#
# It fails when the image holds no built machine (building one takes tens of
# minutes and several GB, and would test something other than the pin), when
# the guest's status is not 0, when the console has no summary line of the
# test program, so a boot that ran nothing is not a pass, and when the storage
# directory is still empty, because the token then kept its data in the guest.
#
# The tests set OPTEE_CHECKOUTS and OPTEE_CACHE to trees of their own.
set -euo pipefail

: "${OPTEE_CHECKOUTS:=/opt/go-enclave/trusted-firmware}"
: "${OPTEE_CACHE:=/opt/trusted-firmware/optee}"
export OPTEE_CACHE

fail() { echo "pkcs11-optee: $*" >&2; exit 1; }

[ $# -ge 1 ] || { echo "usage: pkcs11-optee.sh <test program> [test flags...]" >&2; exit 2; }
program=$1
shift
[ -f "$program" ] || fail "no test program at $program"

checkout=
for d in "$OPTEE_CHECKOUTS"/*/; do
  [ -f "$d/Makefile" ] || continue
  [ -z "$checkout" ] || fail "more than one checkout under $OPTEE_CHECKOUTS: $checkout and ${d%/}"
  checkout=${d%/}
done
[ -n "$checkout" ] || fail "no trusted-firmware checkout under $OPTEE_CHECKOUTS: this runs in the fixture image"

release=$(make -s -C "$checkout" optee-pin) || fail "$checkout does not name its OP-TEE release"
# optee-run builds the machine when this file is missing.
[ -f "$OPTEE_CACHE/$release/.tfw-built-ta" ] ||
  fail "OP-TEE $release is not built in $OPTEE_CACHE, and this run does not build it"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
share=$work/share
mkdir -p "$share/tee"
# The guest's tee-supplicant writes there as the user tee.
chmod 0777 "$share/tee"
install -m 0755 "$program" "$share/pkcs11-optee.test"
cat > "$share/run.sh" <<'GUEST'
#!/bin/sh
# Runs in the guest, as root. tee-supplicant opens each file of the secure
# storage by its path, so the mount needs no restart of it; a second
# tee-supplicant cannot open the device once the first has run.
set -eu
cd /mnt/host
mount --bind /mnt/host/tee /var/lib/tee
exec ./pkcs11-optee.test "$@"
GUEST

# The guest's shell reads the command, so every flag is quoted for it.
command='sh /mnt/host/run.sh -test.v'
for arg in "$@"; do
  command+=" '${arg//\'/\'\\\'\'}'"
done

status=0
make -C "$checkout" optee-run OPTEE_SHARE="$share" OPTEE_GUEST_CMD="$command" 2>&1 |
  tee "$work/console" || status=$?
[ "$status" = 0 ] || fail "the test program or the machine failed with status $status"

# The console is a serial line and ends its lines with a carriage return.
tr -d '\r' < "$work/console" > "$work/log"
if grep -Eq '^[[:space:]]*--- FAIL:|^FAIL$' "$work/log"; then
  fail "the console shows a failed test"
fi
grep -qx 'PASS' "$work/log" || fail "the console has no summary line of the test program"
grep -Eq '^--- PASS: ' "$work/log" || fail "the test program ran no test"
[ -n "$(ls -A "$share/tee")" ] || fail "the token wrote nothing to the storage directory"
echo "pkcs11-optee: the tests passed on OP-TEE $release"

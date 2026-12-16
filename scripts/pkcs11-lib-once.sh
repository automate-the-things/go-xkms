#!/usr/bin/env bash
# pkcs11-lib-once.sh <make invocation id> [go build flag...]
#
# Builds the PKCS#11 shared library the module suites dlopen,
# build/lib/libxkms_pkcs11.so, from ./cmd/pkcs11-module with
# `go build <flags> -buildmode=c-shared`, once per make invocation.
#
# Every suite run through the Makefile's run_with_server used to build the
# library itself: one CI shard built the same binary, with the same flags,
# ten times (one to two minutes each). The make invocation id
# (PKCS11_LIB_ONCE_ID, set once by the top-level make and exported to its
# sub-makes) names one run of make, in which the sources do not change, so
# a library built earlier in the same invocation with the same GOFIPS140,
# CGO_ENABLED and flags is the binary a new build would produce. The stamp
# beside the library records that key and the library's SHA-256; the build
# is reused only when both match, so a library another target rewrote (a
# FIPS lane, build-pkcs11-module) is built again. A new make invocation, or
# an empty id, always builds.
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: pkcs11-lib-once.sh <make invocation id> [go build flag...]" >&2; exit 2; }
id=$1
shift

out=build/lib/libxkms_pkcs11.so
stamp=build/lib/.libxkms_pkcs11.once
key="id=$id GOFIPS140=${GOFIPS140:-} CGO_ENABLED=${CGO_ENABLED:-} go build $* -buildmode=c-shared ./cmd/pkcs11-module"

if [ -n "$id" ] && [ -f "$out" ] && [ -f "$stamp" ]; then
	want_key=$(sed -n 1p "$stamp")
	want_sum=$(sed -n 2p "$stamp")
	if [ "$want_key" = "$key" ] && [ "$want_sum" = "$(sha256sum "$out" | cut -d' ' -f1)" ]; then
		echo "==> $out: built earlier in this make invocation with the same flags; reused" >&2
		exit 0
	fi
fi

rm -f "$stamp"
mkdir -p build/lib
start=$SECONDS
go build "$@" -buildmode=c-shared -o "$out" ./cmd/pkcs11-module
echo "==> $out: built in $((SECONDS - start)) s" >&2
if [ -n "$id" ]; then
	printf '%s\n%s\n' "$key" "$(sha256sum "$out" | cut -d' ' -f1)" >"$stamp"
fi

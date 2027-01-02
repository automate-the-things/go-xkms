#!/usr/bin/env bash
#
# check-fips-artifacts.sh — fail unless each release binary records the Go
# Cryptographic Module its name promises.
#
# Usage:
#	scripts/check-fips-artifacts.sh BINARY...
#
# A binary whose name ends in -fips must record GOFIPS140=v1.26.0, the module
# the release notes name with its NIST certificate. Every other binary is a
# standard artifact, claims nothing, and must record no module. The record is
# the build information `go version -m` prints. The toolchain writes the
# version with the start of the module's checksum (v1.26.0-cd900eea) and
# writes no line at all when the build selected no module.
#
# Every binary is checked before the script exits. A file that is missing,
# carries no build information, or cannot be read fails like a wrong record.
set -euo pipefail

FIPS_MODULE=v1.26.0

if [ "$#" -eq 0 ]; then
	echo "usage: check-fips-artifacts.sh BINARY..." >&2
	exit 2
fi

failed=0
fail() {
	echo "FAIL: $1: $2" >&2
	failed=1
}

for binary in "$@"; do
	if [ ! -f "$binary" ]; then
		fail "$binary" "no such file"
		continue
	fi
	if ! info=$(go version -m "$binary" 2>&1); then
		fail "$binary" "go version -m: $info"
		continue
	fi
	settings=0
	module=
	# Tab is IFS whitespace, so read drops the tab each line starts with.
	while IFS=$'\t' read -r kind setting _; do
		[ "$kind" = build ] || continue
		settings=$((settings + 1))
		case $setting in GOFIPS140=*) module=${setting#GOFIPS140=} ;; esac
	done <<<"$info"
	if [ "$settings" -eq 0 ]; then
		fail "$binary" "records no build settings"
		continue
	fi
	case $binary in
	*-fips)
		if [[ ! $module =~ ^${FIPS_MODULE//./\\.}(-[0-9a-f]+)?$ ]]; then
			fail "$binary" "records GOFIPS140=${module:-(none)}, want $FIPS_MODULE"
			continue
		fi
		;;
	*)
		if [ -n "$module" ]; then
			fail "$binary" "a standard artifact records GOFIPS140=$module, want none"
			continue
		fi
		;;
	esac
	echo "OK: $binary: GOFIPS140=${module:-(none)}"
done
exit "$failed"

#!/usr/bin/env bash
#
# unit-test-pkgs.sh <exclude-regex> [go list flag]... <pattern>...
#
# Prints the unit-test packages of the go list patterns (flags such as
# -tags=... are passed to go list as given), less the packages
# matching <exclude-regex> (the Makefile's unit_test_list macro: test-go,
# unit-test-pkgs and coverage-unit-shard read its output).
#
# go list's stderr is kept (go-xkms#3191): when go list fails, its error is
# printed to stderr with a "unit-test package list:" prefix and the script
# exits non-zero, so a failing merge group names the cause (network, disk,
# memory) instead of a bare "make: *** Error 1". A module-fetch error (a
# download or module-proxy failure, matched on go's own messages) is retried
# once; any other error fails at once. An empty list after the filter is not
# an error: the callers judge it.
set -uo pipefail

if [ "$#" -lt 2 ]; then
	echo "usage: $0 <exclude-regex> <pattern>..." >&2
	exit 2
fi
exclude="$1"
shift

# Go's own messages for a failed module download or proxy request:
#   dial tcp              - the TCP connect to the proxy/VCS host failed
#                           (includes DNS lookups: "dial tcp: lookup ...")
#   i/o timeout           - a network read/write deadline expired
#   connection reset      - the peer reset the connection mid-transfer
#   TLS handshake timeout - the HTTPS handshake to the proxy timed out
#   unexpected EOF        - a download stream ended early
#   reading https://      - go's prefix for a failed proxy GET
#                           ("reading https://proxy.golang.org/...: 502 ...")
#   5xx status            - the module proxy answered with a server error
FETCH_ERROR_RE='dial tcp|i/o timeout|connection reset|TLS handshake timeout|unexpected EOF|reading https://|[: ]5[0-9][0-9] (Bad Gateway|Service Unavailable|Gateway Timeout|Internal Server Error)'

out=$(mktemp)
err=$(mktemp)
trap 'rm -f "$out" "$err"' EXIT

attempt=1
while :; do
	go list -e "$@" >"$out" 2>"$err"
	rc=$?
	[ "$rc" -eq 0 ] && break
	if [ "$attempt" -eq 1 ] && grep -q -E "$FETCH_ERROR_RE" "$err"; then
		echo "unit-test package list: go list failed (exit $rc) on a module fetch error; retrying once" >&2
		attempt=2
		continue
	fi
	echo "unit-test package list: go list failed (exit $rc):" >&2
	while IFS= read -r line || [ -n "$line" ]; do
		printf 'unit-test package list: %s\n' "$line" >&2
	done <"$err"
	exit "$rc"
done

# go list succeeded: its stderr (e.g. "go: downloading" lines) is dropped, as
# before, so the callers see exactly the output they always saw.
grep -v -E "$exclude" "$out"
grc=$?
# grep exits 1 when it keeps no line: an empty list is the callers' call.
[ "$grc" -le 1 ] || exit "$grc"
exit 0

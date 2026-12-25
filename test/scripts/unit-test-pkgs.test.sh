#!/usr/bin/env bash
#
# Tests for scripts/unit-test-pkgs.sh (go-xkms#3191): a fake `go` on PATH
# plays go list's success, a module fetch error (once, then twice) and a
# non-fetch error, so the retry-once-on-fetch rule and the kept stderr are
# verified without a network or a module cache.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/unit-test-pkgs.sh"
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
section() { printf '\n%s\n' "$1"; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# The fake go: FAKE_GO_FAILS failing calls (counted in FAKE_GO_COUNTER), each
# printing FAKE_GO_ERR to stderr, then success printing four packages.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/go" <<'EOF'
#!/usr/bin/env bash
n=0
[ -f "$FAKE_GO_COUNTER" ] && n=$(cat "$FAKE_GO_COUNTER")
n=$((n + 1))
echo "$n" > "$FAKE_GO_COUNTER"
if [ "$n" -le "${FAKE_GO_FAILS:-0}" ]; then
	printf '%s\n' "$FAKE_GO_ERR" >&2
	exit 1
fi
echo "go: downloading example.com/m v1.0.0" >&2
printf '%s\n' example.com/x/pkg/a example.com/x/pkg/a/mocks example.com/x/pkg/tpm2 example.com/x/cmd/b
EOF
chmod +x "$WORK/bin/go"
EXCLUDE='(pkg/tpm2$|/mocks)'
FETCH_ERR='go: example.com/m@v1.0.0: Get "https://proxy.golang.org/example.com/m/@v/v1.0.0.mod": dial tcp 142.250.0.1:443: i/o timeout'

# run FAILS ERR — runs the script with the fake go; sets OUT, ERR, RC, CALLS.
run() {
	rm -f "$WORK/counter"
	FAKE_GO_COUNTER="$WORK/counter" FAKE_GO_FAILS="$1" FAKE_GO_ERR="$2" PATH="$WORK/bin:$PATH" \
		bash "$SCRIPT" "$EXCLUDE" ./pkg/... ./cmd/... >"$WORK/out" 2>"$WORK/err"
	RC=$?
	OUT=$(cat "$WORK/out")
	ERR=$(cat "$WORK/err")
	CALLS=$(cat "$WORK/counter")
}

section "(a) go list succeeds"
run 0 ""
eq "exits 0" "0" "$RC"
eq "prints the filtered list" "$(printf '%s\n' example.com/x/pkg/a example.com/x/cmd/b)" "$OUT"
eq "calls go once" "1" "$CALLS"
eq "prints nothing to stderr (no retry, go's chatter dropped)" "" "$ERR"

section "(b) a fetch error, then success"
run 1 "$FETCH_ERR"
eq "exits 0" "0" "$RC"
eq "prints the filtered list" "$(printf '%s\n' example.com/x/pkg/a example.com/x/cmd/b)" "$OUT"
eq "calls go twice" "2" "$CALLS"
eq "prints one retry line" "1" "$(grep -c 'retrying once' <<<"$ERR")"

section "(c) a fetch error twice"
run 2 "$FETCH_ERR"
eq "exits non-zero" "1" "$RC"
eq "prints no list" "" "$OUT"
eq "calls go exactly twice" "2" "$CALLS"
eq "prints go's error with the prefix" "1" "$(grep -c '^unit-test package list: go: example.com/m@v1.0.0: .*i/o timeout' <<<"$ERR")"

section "(d) a non-fetch error"
run 1 "go: go.mod:3: unknown directive: modulex"
eq "exits non-zero" "1" "$RC"
eq "calls go exactly once" "1" "$CALLS"
eq "prints no retry line" "0" "$(grep -c 'retrying' <<<"$ERR")"
eq "prints go's error with the prefix" "1" "$(grep -c '^unit-test package list: go: go.mod:3: unknown directive' <<<"$ERR")"
run 1 "go: writing go.sum: write /tmp/go.sum: no space left on device"
eq "a disk error exits non-zero" "1" "$RC"
eq "a disk error calls go exactly once" "1" "$CALLS"

section "each fetch message is retried, a proxy 5xx too"
for msg in 'dial tcp: lookup proxy.golang.org: no such host' 'read tcp 10.0.0.1:1->10.0.0.2:443: i/o timeout' \
	'read: connection reset by peer' 'net/http: TLS handshake timeout' 'unexpected EOF' \
	'reading https://proxy.golang.org/x/@v/list: 502 Bad Gateway' 'go: x@v1: 503 Service Unavailable'; do
	run 1 "$msg"
	eq "retried: $msg" "0 2" "$RC $CALLS"
done

section "an empty filter result is not a failure"
rm -f "$WORK/counter"
FAKE_GO_COUNTER="$WORK/counter" PATH="$WORK/bin:$PATH" bash "$SCRIPT" '.' ./... >"$WORK/out" 2>/dev/null
eq "exits 0 with no packages" "0 " "$? $(cat "$WORK/out")"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?

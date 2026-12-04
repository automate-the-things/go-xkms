#!/usr/bin/env bash
# unseal-barrier.test.sh: regression test for the API stack's entrypoint
# unseal (test/integration/api/scripts/unseal-barrier.sh).
#
# The suite's TestMain (apiharness.Main) and the server entrypoint both unseal
# the same barrier at startup. When the harness wins, the entrypoint's POST is
# refused; the entrypoint must then see the barrier open and carry on, not
# kill its daemon. A refusal that leaves the barrier sealed (a wrong PIN) must
# still fail. Each case runs unseal_barrier against a fake `curl` on PATH that
# answers as the server does after the given interleaving.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

FAKEBIN="$WORK/bin"
mkdir -p "$FAKEBIN"
cat >"$FAKEBIN/curl" <<'EOF'
#!/usr/bin/env bash
# Fake curl: answers each route with STUB_<ROUTE>_CODE (000 = no answer).
url="" out="" fmt="" fail=0 post=0
while [ $# -gt 0 ]; do
	case "$1" in
	-o) out=$2; shift ;;
	-w) fmt=$2; shift ;;
	-X) [ "$2" = POST ] && post=1; shift ;;
	--cacert | -H | --data-binary) shift ;;
	-sf) fail=1 ;;
	-s) ;;
	http*) url=$1 ;;
	esac
	shift
done
[ "$post" = 1 ] && cat >/dev/null
case "${url#https://stub}" in
/v1/barrier/unseal) code=$STUB_UNSEAL_CODE body="unseal refused" ;;
/health) code=$STUB_HEALTH_CODE body="ok" ;;
/v1/barrier/status) code=$STUB_STATUS_CODE body=$STUB_STATUS_BODY ;;
*) code=404 body="" ;;
esac
echo "${url#https://stub} $code" >>"$STUB_LOG"
if [ "$code" = 000 ]; then
	[ -n "$fmt" ] && printf '000'
	exit 7
fi
if [ -n "$out" ]; then printf '%s' "$body" >"$out"; else printf '%s' "$body"; fi
[ -n "$fmt" ] && printf '%s' "$code"
if [ "$fail" = 1 ] && [ "$code" -ge 400 ]; then exit 22; fi
exit 0
EOF
chmod +x "$FAKEBIN/curl"

fails=0
# run NAME WANT UNSEAL HEALTH STATUS STATUS_BODY -- unseal_barrier must return WANT.
run() {
	local name=$1 want=$2 got=0
	: >"$WORK/log"
	PATH="$FAKEBIN:$PATH" STUB_LOG="$WORK/log" \
		STUB_UNSEAL_CODE=$3 STUB_HEALTH_CODE=$4 STUB_STATUS_CODE=$5 STUB_STATUS_BODY=$6 \
		URL=https://stub CA=/dev/null SO_PIN=stub-so-pin \
		bash -c '. "$1/test/integration/api/scripts/unseal-barrier.sh"; unseal_barrier' _ "$ROOT" \
		>"$WORK/out" 2>&1 || got=$?
	if [ "$got" = "$want" ]; then
		echo "ok   $name"
	else
		echo "FAIL $name: unseal_barrier returned $got, want $want; calls: $(tr '\n' ' ' <"$WORK/log") output: $(cat "$WORK/out")"
		fails=$((fails + 1))
	fi
}

run "entrypoint unseals first" 0 204 503 200 '{"sealed":true}'
run "harness unsealed first, server already healthy" 0 409 200 404 ''
run "harness unsealed first, window reports unsealed" 0 400 503 200 '{"sealed":false,"initialized":true}'
run "harness unsealed first, sealed window closed" 0 000 000 000 ''
run "refused and still sealed (wrong PIN)" 1 401 503 200 '{"sealed":true,"initialized":true}'

if [ "$fails" -ne 0 ]; then
	echo "unseal-barrier.test.sh: $fails case(s) failed"
	exit 1
fi
echo "unseal-barrier.test.sh: all cases passed"

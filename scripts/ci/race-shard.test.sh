#!/usr/bin/env bash
# Tests for the race suite's package selection in the Makefile (#3475):
#
#  1. coverage-race-rest carries a race run without the tpm_simulator tag over
#     the packages whose tests are built only without it (`//go:build
#     !tpm_simulator`), so those tests still run under -race somewhere.
#  2. Package discovery fails closed: a failing `go list` fails race-rest-pkgs
#     instead of handing a partial list to the suite, and the shard and
#     race-rest lists together cover the discovered set with no overlap.
#  3. The two parts CI runs coverage-race-rest in (#2837) run every package
#     and every test once: part rest skips exactly the test part core-profile
#     selects, and part core-profile fails when that test did not run.
#
# Run from anywhere: bash scripts/ci/race-shard.test.sh
set -u

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root" || exit 1

fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# --- 1. race run without tpm_simulator -------------------------------------

dry=$(make --no-print-directory -n coverage-race-rest 2>&1)
nosim=$(printf '%s\n' "$dry" | grep -E -- 'test .*-race' | grep -v -- 'tpm_simulator' || true)
if [ -z "$nosim" ]; then
	fail "coverage-race-rest has no -race run without tpm_simulator"
else
	pass "coverage-race-rest has a -race run without tpm_simulator"
fi
case "$nosim" in
*"./pkg/server"*) pass "the run without tpm_simulator includes ./pkg/server" ;;
*) fail "the run without tpm_simulator does not include ./pkg/server" ;;
esac
case "$nosim" in
*TestInitializePlatformStore_TPM2WithoutEnrolledPSRKFailsClosed*)
	pass "the run without tpm_simulator selects the !tpm_simulator tests" ;;
*) fail "the run without tpm_simulator does not select TestInitializePlatformStore_TPM2WithoutEnrolledPSRKFailsClosed" ;;
esac
# Every package holding a !tpm_simulator test file of the root module is in it.
while IFS= read -r f; do
	d="./$(dirname "$f")"
	case "$nosim" in
	*"$d "* | *"$d") ;;
	*) fail "the run without tpm_simulator misses $d ($f)" ;;
	esac
done < <(grep -rlE --include='*_test.go' '^//go:build .*!tpm_simulator' pkg cmd internal 2>/dev/null)

# --- 2. fail-closed discovery ----------------------------------------------

# fakego answers `go list` as the Makefile calls it: the module list for
# ./..., the unit-test scope list otherwise. FAKE_*_FAIL prints a partial
# list and exits 1, as a go list that fails part way does.
cat > "$tmp/fakego" <<'EOF'
#!/usr/bin/env bash
case "$*" in
*" ./...")
	if [ -n "${FAKE_MODULE_FAIL:-}" ]; then echo example.com/m/pkg/a; exit 1; fi
	printf '%s\n' ${FAKE_MODULE} ;;
*)
	if [ -n "${FAKE_SCOPE_FAIL:-}" ]; then echo example.com/m/pkg/a; exit 1; fi
	printf '%s\n' ${FAKE_SCOPE} ;;
esac
EOF
chmod +x "$tmp/fakego"
# scripts/unit-test-pkgs.sh runs a bare go: the fake answers it on PATH too.
mkdir -p "$tmp/bin"
ln -s "$tmp/fakego" "$tmp/bin/go"

module="example.com/m/internal/x example.com/m/pkg/a example.com/m/pkg/b example.com/m/pkg/tpm2"
scope="example.com/m/pkg/a example.com/m/pkg/b example.com/m/pkg/tpm2"

rest() {
	PATH="$tmp/bin:$PATH" make --no-print-directory race-rest-pkgs GO="$tmp/fakego" COVERAGE_DIR="$tmp/cov" \
		FAKE_MODULE="$module" FAKE_SCOPE="$scope" "$@" >"$tmp/out" 2>"$tmp/err"
}

if rest; then
	got=$(tr '\n' ' ' <"$tmp/out")
	if [ "$got" = "example.com/m/internal/x example.com/m/pkg/tpm2 " ]; then
		pass "race-rest-pkgs lists the module less the shards' packages"
	else
		fail "race-rest-pkgs listed '$got'"
	fi
else
	fail "race-rest-pkgs failed on a good go list: $(tr '\n' ' ' <"$tmp/err")"
fi

if rest FAKE_MODULE_FAIL=1; then
	fail "race-rest-pkgs passed although go list ./... failed"
else
	pass "race-rest-pkgs fails when go list ./... fails"
fi

if rest FAKE_SCOPE_FAIL=1; then
	fail "race-rest-pkgs passed although the shards' go list failed"
else
	pass "race-rest-pkgs fails when the shards' go list fails"
fi

if rest FAKE_MODULE=""; then
	fail "race-rest-pkgs passed on an empty module list"
else
	pass "race-rest-pkgs fails on an empty module list"
fi

# A shard package go list ./... does not report: the two lists no longer
# partition the module.
if rest FAKE_SCOPE="$scope example.com/m/pkg/ghost"; then
	fail "race-rest-pkgs passed with a shard package outside the module list"
else
	pass "race-rest-pkgs fails when the shards and race-rest do not partition the module"
fi

# --- 3. the parts rest and core-profile ------------------------------------

# partgo answers go list as fakego does, records each go test and prints the
# core test's RUN line for a -run of it (unless FAKE_NO_RUN is set).
core=TestCoreProfile_StartsAndRefusesOptional
cat > "$tmp/partgo" <<EOF
#!/usr/bin/env bash
if [ "\$1" != test ]; then exec "$tmp/fakego" "\$@"; fi
shift
sel=all pkgs= nosim=1
while [ \$# -gt 0 ]; do
	case "\$1" in
	-run | -skip) sel="\$1 \$2"; shift ;;
	-timeout) shift ;;
	-tags=*tpm_simulator*) nosim= ;;
	-*) ;;
	*) pkgs="\$pkgs \$1" ;;
	esac
	shift
done
[ -n "\$nosim" ] && sel=nosim pkgs=
echo "\$sel|\$pkgs" >> "$tmp/tests"
if [ -z "\${FAKE_NO_RUN:-}" ]; then echo "=== RUN   $core"; fi
EOF
chmod +x "$tmp/partgo"
part() {
	: > "$tmp/tests"
	env -u CI PATH="$tmp/bin:$PATH" make --no-print-directory coverage-race-rest GO="$tmp/partgo" COVERAGE_DIR="$tmp/cov" \
		FAKE_MODULE="$module" FAKE_SCOPE="$scope" "$@" >"$tmp/out" 2>&1
}
expect_part() {
	local name=$1 want=$2 got
	if ! part RACE_REST_PART="$name"; then
		fail "part $name failed: $(tail -3 "$tmp/out")"
		return
	fi
	got=$(cat "$tmp/tests")
	if [ "$got" = "$want" ]; then
		pass "part $name runs what it should"
	else
		fail "part $name ran [$got], want [$want]"
	fi
}
restpkgs="example.com/m/internal/x example.com/m/pkg/tpm2"
expect_part all "all| $restpkgs
nosim|"
expect_part rest "-skip ^$core\$| $restpkgs
nosim|"
expect_part core-profile "-run ^$core\$| ./internal/buildgates"
if part RACE_REST_PART=core-profile FAKE_NO_RUN=1; then
	fail "part core-profile passed although $core did not run"
else
	pass "part core-profile fails when $core did not run"
fi
if part RACE_REST_PART=other || [ -s "$tmp/tests" ]; then
	fail "an unknown RACE_REST_PART is accepted"
else
	pass "an unknown RACE_REST_PART is refused"
fi
# -skip reaches every package, so the name must be declared once, in the
# package part core-profile runs.
decl=$(grep -rlE --include='*_test.go' "^func $core\(" cmd examples internal pkg scripts test 2>/dev/null)
if [ "$decl" = internal/buildgates/core_profile_test.go ]; then
	pass "$core is declared once, in internal/buildgates"
else
	fail "$core is declared in [$decl], want internal/buildgates/core_profile_test.go alone"
fi
if make --no-print-directory -s race-rest-pkgs 2>"$tmp/err" | grep -q '/internal/buildgates$'; then
	pass "race-rest-pkgs holds internal/buildgates, so part rest runs its other tests"
else
	fail "race-rest-pkgs does not list internal/buildgates: $(tail -3 "$tmp/err")"
fi

if [ "$fails" -ne 0 ]; then
	echo "race-shard tests: $fails failed"
	exit 1
fi
echo "race-shard tests: all passed"

#!/usr/bin/env bash
# Tests for the backend stub suite (#3475): the coverage shards carry the
# backend tags, so the files built only without one (`//go:build !pkcs11` and
# the like) run in make test-backend-stubs instead.
#
#  1. Discovery (scripts/ci/backend-stub-pkgs.sh) takes in the packages that
#     import a stub package, not only the stub packages themselves.
#  2. Discovery fails closed: a grep error, a go list failure or a go list
#     package error exits non-zero with nothing printed.
#  3. test-backend-stubs writes a coverprofile, and coverage-total with
#     COVERAGE_STUB_PROFILE=given fails without any one shard's and merges
#     them all, so the stub files stay under the coverage gates.
#  4. CI's shards of the suite (#2837) run every listed package exactly once.
#
# Run from anywhere: bash scripts/ci/backend-stub-pkgs.test.sh
set -u

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root" || exit 1

fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
script="$root/scripts/ci/backend-stub-pkgs.sh"

# --- 1. the real tree: stub packages and their dependents ------------------

list=$(make --no-print-directory -s backend-stub-pkgs 2>"$tmp/real.err")
rc=$?
if [ "$rc" -ne 0 ]; then
	fail "make backend-stub-pkgs failed (rc $rc): $(tail -3 "$tmp/real.err")"
fi
mod=$(go list -m)
for p in pkg/server pkg/pkcs11strategy cmd/xkmsd; do
	if printf '%s\n' "$list" | grep -qx "$mod/$p"; then
		pass "backend-stub-pkgs lists $p"
	else
		fail "backend-stub-pkgs does not list $p"
	fi
done

# --- 4. the shards partition the list (#2837) ------------------------------

shards=4
shard_ok=1
: > "$tmp/shards.pkgs"
for i in $(seq 1 "$shards"); do
	if ! make --no-print-directory -s backend-stub-pkgs BACKEND_STUB_SHARD="$i" BACKEND_STUB_SHARDS="$shards" > "$tmp/shard.pkgs" 2>"$tmp/err" || [ ! -s "$tmp/shard.pkgs" ]; then
		fail "backend stub shard $i of $shards lists no packages: $(tail -3 "$tmp/err")"
		shard_ok=0
	fi
	cat "$tmp/shard.pkgs" >> "$tmp/shards.pkgs"
done
# sort without -u: a package in two shards shows as a difference.
if [ "$shard_ok" = 1 ] && [ -n "$list" ] && [ "$(LC_ALL=C sort "$tmp/shards.pkgs")" = "$(printf '%s\n' "$list" | LC_ALL=C sort)" ]; then
	pass "every backend stub package is in exactly one of $shards shards"
else
	fail "the $shards backend stub shards are not backend-stub-pkgs, each package once"
fi
if make --no-print-directory -s backend-stub-pkgs BACKEND_STUB_SHARD=5 BACKEND_STUB_SHARDS=4 >/dev/null 2>&1; then
	fail "backend stub shard 5 of 4 is accepted"
else
	pass "backend stub shard 5 of 4 is refused"
fi

# --- a fake tree and a fake go for the script --------------------------------

tree="$tmp/tree"
mkdir -p "$tree/pkg/s" "$tree/pkg/a" "$tree/pkg/b" "$tmp/bin"
printf '//go:build !pkcs11\n\npackage s\n' > "$tree/pkg/s/stub.go"
printf 'package a\n' > "$tree/pkg/a/a.go"
printf 'package b\n' > "$tree/pkg/b/b.go"
tree=$(cd "$tree" && pwd)

cat > "$tmp/fakego" <<EOF
#!/usr/bin/env bash
if [ -n "\${FAKE_LIST_FAIL:-}" ]; then echo 'ex/pkg/s|$tree/pkg/s|'; exit 1; fi
if [ -n "\${FAKE_PKG_ERROR:-}" ]; then echo 'ERROR ex/pkg/b: no Go files'; fi
cat <<'OUT'
ex/pkg/s|$tree/pkg/s|
ex/pkg/s.test||ex/pkg/s
ex/pkg/a|$tree/pkg/a|
ex/pkg/a.test||ex/pkg/x ex/pkg/s
ex/pkg/b|$tree/pkg/b|
ex/pkg/b.test||ex/pkg/x
ex/other.test||ex/pkg/s
OUT
EOF
chmod +x "$tmp/fakego"

run() { (cd "$tree" && printf 'ex/pkg/a\nex/pkg/b\n' | GO="$tmp/fakego" "$@" bash "$script" "pkcs8 pkcs11 vault" codec_json); }

out=$(run env 2>"$tmp/err")
rc=$?
want=$(printf 'ex/pkg/a\nex/pkg/s\n')
if [ "$rc" -eq 0 ] && [ "$out" = "$want" ]; then
	pass "the script lists the stub package and its in-scope dependent only"
else
	fail "the script printed [$out] rc $rc, want [$want] rc 0: $(cat "$tmp/err")"
fi

# --- 2. fail-closed discovery ----------------------------------------------

expect_fail() {
	local name=$1
	shift
	local o r
	o=$(run "$@" 2>"$tmp/err")
	r=$?
	if [ "$r" -ne 0 ] && [ -z "$o" ]; then
		pass "$name fails discovery"
	else
		fail "$name: rc $r, printed [$o]"
	fi
}

cat > "$tmp/bin/grep" <<'EOF'
#!/usr/bin/env bash
echo "grep: pkg/x: Input/output error" >&2
exit 2
EOF
chmod +x "$tmp/bin/grep"
expect_fail "a grep error" env PATH="$tmp/bin:$PATH"
expect_fail "a failing go list" env FAKE_LIST_FAIL=1
expect_fail "a go list package error" env FAKE_PKG_ERROR=1
rm "$tree/pkg/s/stub.go"
expect_fail "a tree with no stub file" env

# --- 3. the stub profile is under the coverage gates -----------------------

if make --no-print-directory -n test-backend-stubs BACKEND_STUB_SHARD=2 BACKEND_STUB_SHARDS=4 2>&1 | grep -q -- '-coverprofile=build/coverage/backend-stubs-2.out'; then
	pass "test-backend-stubs writes its shard's build/coverage/backend-stubs-2.out"
else
	fail "test-backend-stubs writes no coverprofile"
fi

cov="$tmp/cov"
mkdir -p "$cov/shards"
f="$mod/pkg/server/backend_awskms_stub.go"
printf '%s\n' "$mod/pkg/server" > "$cov/shards/all-1.pkgs"
cp "$cov/shards/all-1.pkgs" "$cov/shards/shard-1.pkgs"
printf 'mode: atomic\n%s\n' "$mod/pkg/server/server.go:1.1,1.2 1 1" > "$cov/shards/shard-1.out"
# MAKE=true: a passing total starts the non-blocking per-package report in a
# sub-make, which runs real test suites for minutes and judges nothing here.
total() { make --no-print-directory coverage-total MAKE=true COVERAGE_DIR="$cov" COVERAGE_SHARDS=1 COVERAGE_THRESHOLD=0 COVERAGE_LANE_PROFILES= COVERAGE_STUB_PROFILE=given BACKEND_STUB_SHARDS=2 > "$tmp/total.log" 2>&1; }
if total; then
	fail "coverage-total passes without the backend stub profiles"
else
	pass "coverage-total fails without the backend stub profiles"
fi
# One of the two missing, whichever it is, fails naming the missing one.
for i in 1 2; do
	rm -f "$cov"/backend-stubs-*.out
	printf 'mode: atomic\n%s\n' "$f:$i.1,$i.2 1 1" > "$cov/backend-stubs-$i.out"
	if ! total && grep -q "backend-stubs-$((3 - i)).out is missing" "$tmp/total.log"; then
		pass "coverage-total fails without backend stub profile $((3 - i))"
	else
		fail "coverage-total does not refuse a missing backend stub profile $((3 - i)): $(tail -5 "$tmp/total.log")"
	fi
done
printf 'mode: atomic\n%s\n' "$f:1.1,1.2 1 1" > "$cov/backend-stubs-1.out"
if total && grep -qF "$f:1.1,1.2 1 1" "$cov/coverage.out" && grep -qF "$f:2.1,2.2 1 1" "$cov/coverage.out"; then
	pass "coverage-total merges every backend stub profile"
else
	fail "coverage-total does not merge every backend stub profile: $(tail -5 "$tmp/total.log")"
fi
cp "$cov/backend-stubs-1.out" "$cov/backend-stubs-3.out"
if ! total && grep -q 'beyond BACKEND_STUB_SHARDS' "$tmp/total.log"; then
	pass "coverage-total refuses a stub profile beyond BACKEND_STUB_SHARDS"
else
	fail "coverage-total accepts a stub profile beyond BACKEND_STUB_SHARDS"
fi
rm "$cov/backend-stubs-3.out"
printf 'mode: set\n%s\n' "$f:2.1,2.2 1 1" > "$cov/backend-stubs-2.out"
if ! total && grep -q 'backend-stubs-2.out is missing, empty or not mode: atomic' "$tmp/total.log"; then
	pass "coverage-total refuses a stub profile that is not mode: atomic"
else
	fail "coverage-total accepts a stub profile that is not mode: atomic"
fi

if [ "$fails" -ne 0 ]; then
	echo "$fails backend stub test(s) failed"
	exit 1
fi
echo "backend stub tests passed"

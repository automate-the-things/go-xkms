#!/bin/sh
#
# Tests for scripts/assert-build-tags.sh (go-xkms#3071): a fake `go` on PATH
# plays each go list the script runs, so a go list that fails is seen to fail
# the check, without a module cache.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SCRIPT="$ROOT/scripts/assert-build-tags.sh"
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
has() { case "$3" in *"$2"*) ok "$1" ;; *) no "$1" "a line with: $2" "$3" ;; esac; }

WORK=$(mktemp -d)
trap 'rm -rf "${WORK:?}"' EXIT

# The fake go names each call: "deps" for go list -deps, else "tags=" and the
# -tags value. It fails the call FAKE_GO_FAIL names. The tags a and b each
# select a file, any other tag selects none.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/go" <<'EOF'
#!/bin/sh
call="tags="
case "$2" in
-deps) call=deps ;;
-tags) call="tags=$3" ;;
esac
if [ "$call" = "${FAKE_GO_FAIL:-}" ]; then
	echo "go: fake failure" >&2
	exit 1
fi
if [ "$call" = deps ]; then
	printf '%s\n' example.com/x ${FAKE_GO_DEP:-}
	exit 0
fi
echo example.com/x/main.go
for t in ${call#tags=}; do
	case "$t" in a | b) echo "example.com/x/$t.go" ;; esac
done
EOF
chmod +x "$WORK/bin/go"

# run TAGS FAIL [DEP]: runs the script with the fake go; sets OUT and RC.
run() {
	OUT=$(GO_BUILD_TAGS="$1" FAKE_GO_FAIL="$2" FAKE_GO_DEP="${3:-}" PATH="$WORK/bin:$PATH" sh "$SCRIPT" 2>&1)
	RC=$?
}

echo "every go list succeeds"
run "" none
eq "no tags: exits 0" 0 "$RC"
run "a b" none
eq "tags that select code: exits 0" 0 "$RC"
run "a typo" none
eq "a tag that selects nothing: exits 1" 1 "$RC"
has "a tag that selects nothing: is named" "build tag 'typo' selects nothing" "$OUT"
run "" none k8s.io/kms
eq "a k8s.io package in the default build: exits 1" 1 "$RC"
has "a k8s.io package in the default build: is named" "k8s.io/kms" "$OUT"

echo "a go list that fails"
# In order: the default build's packages, the untagged files, the tagged
# files, the files with one tag removed.
for call in "deps" "tags=" "tags=a b" "tags=b "; do
	run "a b" "$call"
	eq "[$call] exits 1" 1 "$RC"
	has "[$call] says go list failed" "::error::go list" "$OUT"
	has "[$call] keeps go's own error" "go: fake failure" "$OUT"
done

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

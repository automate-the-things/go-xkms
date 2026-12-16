#!/usr/bin/env bash
# Tests for scripts/ci/race-shard.sh against the real weights file and a fixed
# package list (every weighted package plus some unlisted ones).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
shard="$here/race-shard.sh"
weights="$here/race-weights.txt"
module=$(awk '$1 == "module" { print $2; exit }' "$here/../../go.mod")
parts=4

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

# The fixed input: every package in the weights file, plus unlisted ones.
{
	awk -v mod="$module" '!/^[ \t]*(#|$)/ { print mod "/" $1 }' "$weights"
	for p in pkg/unlisted/a pkg/unlisted/b pkg/unlisted/c internal/unlisted/d cmd/unlisted-e; do
		echo "$module/$p"
	done
	echo "$module"
} >"$work/in"

for p in $(seq 1 "$parts"); do
	"$shard" "$p" "$parts" <"$work/in" >"$work/part$p" || fail "part $p exited non-zero"
	[ -s "$work/part$p" ] || fail "part $p is empty"
done

# Union equals the input; no package in two parts.
cat "$work"/part* | LC_ALL=C sort >"$work/union"
LC_ALL=C sort "$work/in" >"$work/in.sorted"
[ "$(cat "$work/union")" = "$(cat "$work/in.sorted")" ] || fail "union of the parts differs from the input"
dups=$(uniq -d "$work/union")
[ -z "$dups" ] || fail "packages in more than one part: $dups"
echo "ok: $(wc -l <"$work/in") packages, each in exactly one of $parts parts"

# The three heaviest packages land in three different parts.
part_of() {
	local p
	for p in $(seq 1 "$parts"); do
		if awk -v want="$module/$1" '$0 == want { found = 1 } END { exit !found }' "$work/part$p"; then
			echo "$p"
			return
		fi
	done
	fail "$1 is in no part"
}
a=$(part_of internal/buildgates)
b=$(part_of pkg/ca)
c=$(part_of pkg/pkcs11/module)
[ "$a" != "$b" ] && [ "$a" != "$c" ] && [ "$b" != "$c" ] ||
	fail "internal/buildgates ($a), pkg/ca ($b), pkg/pkcs11/module ($c) share a part"
echo "ok: internal/buildgates, pkg/ca, pkg/pkcs11/module in parts $a, $b, $c"

# The heaviest part weighs at most 30% of the total.
weigh() {
	awk -v mod="$module" '
		NR == FNR { if ($0 !~ /^[ \t]*(#|$)/) w[mod "/" $1] = $2; next }
		{ s += ($0 in w) ? w[$0] : 3 }
		END { print s + 0 }
	' "$weights" "$1"
}
total=$(weigh "$work/in")
max=0
for p in $(seq 1 "$parts"); do
	t=$(weigh "$work/part$p")
	echo "part $p: ${t}s"
	[ "$t" -gt "$max" ] && max=$t
done
[ $((max * 100)) -le $((total * 30)) ] || fail "heaviest part ${max}s is above 30% of ${total}s"
echo "ok: heaviest part ${max}s of ${total}s total (<= 30%)"

# Deterministic: a second run, from shuffled input, gives identical output.
for p in $(seq 1 "$parts"); do
	LC_ALL=C sort -r "$work/in" | "$shard" "$p" "$parts" >"$work/again$p"
	[ "$(cat "$work/part$p")" = "$(cat "$work/again$p")" ] || fail "part $p differs between runs"
done
echo "ok: two runs give identical output"

# Bad arguments and empty input fail.
for args in "0 4" "5 4" "x 4" "1"; do
	# shellcheck disable=SC2086 # split the argument pairs on purpose
	if "$shard" $args <"$work/in" >/dev/null 2>&1; then
		fail "race-shard.sh $args succeeded"
	fi
done
if "$shard" 1 4 </dev/null >/dev/null 2>&1; then
	fail "race-shard.sh succeeded on empty input"
fi
# A part left with no package fails.
if echo "$module/pkg/ca" | "$shard" 2 4 >/dev/null 2>&1; then
	fail "race-shard.sh succeeded on an empty part"
fi
echo "ok: bad part number, empty input and empty part fail"
echo "PASS: race-shard.sh"

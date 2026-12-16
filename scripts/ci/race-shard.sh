#!/bin/sh
# race-shard.sh <part> <parts>: print the packages of one Race Detector part.
#
# Reads full import paths, one per line, on stdin (the output of `go list`),
# strips the module path from go.mod so they match scripts/ci/race-weights.txt,
# and assigns them by greedy longest-processing-time: heaviest first (ties by
# name), each to the part with the smallest running total (ties to the lowest
# part number). Prints the full import paths of <part>, sorted by weight.
#
# Every input package lands in exactly one part; a package missing from the
# weights file weighs 3 seconds; a weights entry absent from the input is
# ignored. The output is deterministic.
#
# Overrides (tests): RACE_WEIGHTS (weights file), RACE_GOMOD (go.mod).
# POSIX shell, awk and sort only: it runs in the toolchain image and natively.
set -eu

usage() {
	echo "usage: $0 <part> <parts> < packages" >&2
	exit 2
}

[ "$#" -eq 2 ] || usage
part=$1
parts=$2
case $part in '' | *[!0-9]*) echo "race-shard: part '$part' is not a number" >&2; exit 2 ;; esac
case $parts in '' | *[!0-9]*) echo "race-shard: parts '$parts' is not a number" >&2; exit 2 ;; esac
if [ "$parts" -lt 1 ] || [ "$part" -lt 1 ] || [ "$part" -gt "$parts" ]; then
	echo "race-shard: part $part is outside 1..$parts" >&2
	exit 2
fi

here=$(dirname "$0")
weights=${RACE_WEIGHTS:-$here/race-weights.txt}
gomod=${RACE_GOMOD:-$here/../../go.mod}
[ -r "$weights" ] || { echo "race-shard: cannot read weights file $weights" >&2; exit 1; }
[ -r "$gomod" ] || { echo "race-shard: cannot read $gomod" >&2; exit 1; }

module=$(awk '$1 == "module" { print $2; exit }' "$gomod")
[ -n "$module" ] || { echo "race-shard: no module line in $gomod" >&2; exit 1; }

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT HUP INT TERM

# weight <TAB> relative path <TAB> full import path, one line per distinct package.
awk -v mod="$module" '
	BEGIN { OFS = "\t" }
	NR == FNR {
		if ($0 ~ /^[ \t]*(#|$)/) next
		w[$1] = $2 + 0
		next
	}
	{
		full = $0
		gsub(/^[ \t]+|[ \t\r]+$/, "", full)
		if (full == "" || seen[full]++) next
		rel = full
		if (full == mod) rel = "."
		else if (index(full, mod "/") == 1) rel = substr(full, length(mod) + 2)
		print ((rel in w) ? w[rel] : 3), rel, full
	}
' "$weights" - >"$tmp"

if [ ! -s "$tmp" ]; then
	echo "race-shard: no packages on stdin" >&2
	exit 1
fi

out=$(LC_ALL=C sort -t "$(printf '\t')" -k1,1nr -k2,2 "$tmp" | awk -F '\t' -v part="$part" -v parts="$parts" '
	BEGIN { for (i = 1; i <= parts; i++) total[i] = 0 }
	{
		best = 1
		for (i = 2; i <= parts; i++) if (total[i] < total[best]) best = i
		total[best] += $1
		if (best == part) print $3
	}
')

if [ -z "$out" ]; then
	echo "race-shard: part $part of $parts has no packages" >&2
	exit 1
fi
printf '%s\n' "$out"

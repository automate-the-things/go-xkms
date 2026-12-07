#!/usr/bin/env bash
# xkey-coverage-gate.sh <profile-dir>
#
# Merges the xkey cover profiles in <profile-dir> (relative to xkey/, one
# per go test line of CI's xkey test step, all -covermode=atomic), prints
# the go tool cover -func total, and fails when it is below xkey/Makefile's
# COVERAGE_THRESHOLD. Run from the repository root. On failure it prints the
# ten least covered functions.
set -euo pipefail

if [ "$#" -ne 1 ]; then
	echo "usage: $0 <profile-dir relative to xkey/>" >&2
	exit 2
fi
dir=$1

threshold=$(make -s -C xkey print-coverage-threshold)
case "$threshold" in
'' | *[!0-9]*)
	echo "xkey coverage gate: bad threshold from xkey/Makefile: '$threshold'" >&2
	exit 2
	;;
esac

cd xkey
shopt -s nullglob
profiles=("$dir"/*.out)
if [ "${#profiles[@]}" -eq 0 ]; then
	echo "xkey coverage gate: no cover profiles in xkey/$dir" >&2
	exit 1
fi

merged=$(mktemp)
funcs=$(mktemp)
trap 'rm -f "$merged" "$funcs"' EXIT
echo "mode: atomic" >"$merged"
for p in "${profiles[@]}"; do
	read -r mode <"$p" || mode=
	if [ "$mode" != "mode: atomic" ]; then
		echo "xkey coverage gate: $p is '$mode', want 'mode: atomic'" >&2
		exit 1
	fi
	tail -n +2 "$p" >>"$merged"
done

go tool cover -func="$merged" >"$funcs"
read -r _ _ total < <(tail -n 1 "$funcs")
total=${total%\%}

# go tool cover prints one decimal: compare in tenths of a percent.
whole=${total%.*}
frac=0
if [ "$whole" != "$total" ]; then
	frac=${total#*.}
	frac=${frac:0:1}
fi
if [ $((10#$whole * 10 + 10#$frac)) -lt $((threshold * 10)) ]; then
	echo "xkey coverage ${total}% is below the threshold ${threshold}% (xkey/Makefile COVERAGE_THRESHOLD)" >&2
	echo "Least covered functions:" >&2
	head -n -1 "$funcs" | sort -t$'\t' -k3 -g | head -n 10 >&2 || true
	exit 1
fi
echo "xkey coverage ${total}% meets the threshold ${threshold}%"

#!/usr/bin/env bash
# unit-shards.sh: the unit suite's package partition and coverage merge
# (DS-11234, CI Wave 1). The Makefile's UNIT_SHARD_PATTERNS is the one place
# the partition is defined; this script only applies it.
#
#   unit-shards.sh list <n> <module> <pattern>...   packages of shard <n>
#   unit-shards.sh check <module> <pattern>...      prove the partition
#   unit-shards.sh merge <out> <scope-file> <profile>...
#
# list and check read `go list` import paths on stdin. Each pattern is an
# extended regex over the module-relative path (the module root is "."); a
# package belongs to the FIRST shard whose pattern matches, and the last
# shard (number = patterns + 1) takes every package no pattern matched, so
# the shards are disjoint and cover the list by construction. check still
# recomputes every shard on its own and fails unless their union equals the
# input with no package twice and no shard empty.
#
# merge concatenates `go test -coverprofile` text profiles (one mode line)
# into <out>, keeping only blocks whose package is listed in <scope-file>
# (one import path per line: the coverage gate's scope). A package is tested
# in exactly one shard, so no block appears in two profiles.
set -euo pipefail

usage() {
	echo "usage: $0 list <n> <module> <pattern>... | check <module> <pattern>... | merge <out> <scope-file> <profile>..." >&2
	exit 2
}

shard_of() { # <relative-path>
	local i
	for i in "${!pats[@]}"; do
		if [[ $1 =~ ${pats[$i]} ]]; then
			echo $((i + 1))
			return
		fi
	done
	echo $((${#pats[@]} + 1))
}

rel_of() { # <import-path>
	local r=${1#"$mod"}
	r=${r#/}
	echo "${r:-.}"
}

select_shard() { # <n> <file of import paths>
	local p
	while IFS= read -r p; do
		[ -n "$p" ] || continue
		if [ "$(shard_of "$(rel_of "$p")")" = "$1" ]; then
			echo "$p"
		fi
	done <"$2"
}

[ $# -ge 1 ] || usage
cmd=$1
shift
case $cmd in
list)
	[ $# -ge 2 ] || usage
	n=$1 mod=$2
	shift 2
	pats=("$@")
	in=$(mktemp)
	trap 'rm -f "$in"' EXIT
	cat >"$in"
	select_shard "$n" "$in"
	;;
check)
	[ $# -ge 1 ] || usage
	mod=$1
	shift
	pats=("$@")
	in=$(mktemp)
	got=$(mktemp)
	trap 'rm -f "$in" "$got"' EXIT
	while IFS= read -r p; do
		[ -z "$p" ] || echo "$p"
	done | sort >"$in"
	if [ ! -s "$in" ]; then
		echo "unit-shards: empty package list" >&2
		exit 1
	fi
	count=$((${#pats[@]} + 1))
	bad=0
	for n in $(seq 1 "$count"); do
		s=$(select_shard "$n" "$in")
		k=0
		[ -z "$s" ] || k=$(printf '%s\n' "$s" | wc -l)
		echo "unit shard $n: $k packages"
		if [ "$k" -eq 0 ]; then
			echo "unit-shards: shard $n selects no package" >&2
			bad=1
		fi
		[ -z "$s" ] || printf '%s\n' "$s" >>"$got"
	done
	dups=$(sort "$got" | uniq -d)
	if [ -n "$dups" ]; then
		echo "unit-shards: packages in more than one shard:" >&2
		echo "$dups" >&2
		bad=1
	fi
	if ! diff <(sort -u "$got") "$in" >&2; then
		echo "unit-shards: the shards' union differs from the package list (< shards, > list)" >&2
		bad=1
	fi
	[ "$bad" -eq 0 ] || exit 1
	echo "unit shards: $count shards cover $(wc -l <"$in") packages, each once"
	;;
merge)
	[ $# -ge 3 ] || usage
	out=$1 scope=$2
	shift 2
	mode=""
	for f in "$@"; do
		m=$(head -n 1 "$f")
		case $m in mode:*) ;; *)
			echo "unit-shards: $f is not a coverage profile" >&2
			exit 1
			;;
		esac
		if [ -n "$mode" ] && [ "$m" != "$mode" ]; then
			echo "unit-shards: $f has '$m', expected '$mode'" >&2
			exit 1
		fi
		mode=$m
	done
	{
		echo "$mode"
		awk 'NR == FNR { if ($0 != "") keep[$0] = 1; next }
			FNR == 1 { next }
			{ file = $0; sub(/:.*/, "", file); pkg = file; sub(/\/[^\/]*$/, "", pkg); if (pkg in keep) print }' "$scope" "$@"
	} >"$out"
	echo "merged $# profiles into $out ($(($(wc -l <"$out") - 1)) blocks in scope)"
	;;
*)
	usage
	;;
esac

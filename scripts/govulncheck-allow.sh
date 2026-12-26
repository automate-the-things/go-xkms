#!/usr/bin/env bash
# govulncheck-allow.sh: run govulncheck and fail on any reached vulnerability
# that the checked-in allowlist does not cover.
#
# govulncheck has no ignore flag, so this gate runs it with -format json and
# reads the OSV ids of the Symbol Results (findings whose trace reaches a
# function). It fails when:
#   - a reached id is not in the allowlist;
#   - an allowlist entry has passed its expiry date (UTC);
#   - an allowlist entry is no longer reached (remove stale entries);
#   - an allowlist line is malformed, or govulncheck itself fails.
# For every reached finding, allowlisted or not, it prints each place that
# reaches the vulnerable symbol: position, package and function.
#
# Allowlist (.govulncheck-allow at the repository root): one entry per line,
#   <OSV id> <expiry YYYY-MM-DD> <tracking issue URL>
# Blank lines and lines starting with # are ignored. An entry holds through
# its expiry day.
#
# Usage: scripts/govulncheck-allow.sh [--allow-file PATH] [--today YYYY-MM-DD]
#                                     [govulncheck flags] [packages]
#   (default packages: ./...)
# --allow-file and --today exist for the script's own tests only: make vuln
# passes neither, so the gate reads the checked-in allowlist and the current
# UTC date. No environment variable can replace either.
# Environment:
#   GOVULNCHECK_BIN        govulncheck binary (default: govulncheck on PATH,
#                          else $HOME/go/bin/govulncheck)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
allow_file="$root/.govulncheck-allow"
today="$(date -u +%F)"
bin="${GOVULNCHECK_BIN:-$(command -v govulncheck 2>/dev/null || echo "$HOME/go/bin/govulncheck")}"

die() { echo "govulncheck-allow: $*" >&2; exit 1; }

# is_date YYYY-MM-DD: true only for a real calendar date.
is_date() {
	[[ "$1" =~ ^([0-9]{4})-([0-9]{2})-([0-9]{2})$ ]] || return 1
	local y=$((10#${BASH_REMATCH[1]})) m=$((10#${BASH_REMATCH[2]})) d=$((10#${BASH_REMATCH[3]})) days
	((m >= 1 && m <= 12)) || return 1
	case $m in
	2) if ((y % 4 == 0 && (y % 100 != 0 || y % 400 == 0))); then days=29; else days=28; fi ;;
	4 | 6 | 9 | 11) days=30 ;;
	*) days=31 ;;
	esac
	((d >= 1 && d <= days))
}

# is_issue_url URL: an https URL with a dotted host and a nonempty path.
is_issue_url() {
	[[ "$1" =~ ^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}(:[0-9]+)?/[^[:space:]/][^[:space:]]*$ ]]
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	--allow-file)
		[ "$#" -ge 2 ] || die "--allow-file needs a path"
		allow_file="$2"
		shift 2
		;;
	--today)
		[ "$#" -ge 2 ] || die "--today needs a date"
		today="$2"
		shift 2
		;;
	*) break ;;
	esac
done

command -v jq >/dev/null 2>&1 || die "jq is required to read govulncheck JSON"
[ -x "$bin" ] || command -v "$bin" >/dev/null 2>&1 || die "govulncheck not found ($bin)"
is_date "$today" || die "today '$today' is not a calendar date (YYYY-MM-DD)"
[ -f "$allow_file" ] || die "allowlist $allow_file not found"

# Read the allowlist.
declare -A expiry=() issue=()
lineno=0
while IFS= read -r line || [ -n "$line" ]; do
	lineno=$((lineno + 1))
	line="${line%%$'\r'}"
	[[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
	read -r id date url extra <<<"$line"
	if [ -z "${url:-}" ] || [ -n "${extra:-}" ] ||
		! [[ "$id" =~ ^[A-Z]+-[0-9]{4}-[0-9]+$ ]] ||
		! is_date "$date" || ! is_issue_url "$url"; then
		die "$allow_file:$lineno: malformed entry (want '<OSV id> <YYYY-MM-DD> <issue URL>'): $line"
	fi
	[ -z "${expiry[$id]:-}" ] || die "$allow_file:$lineno: duplicate entry $id"
	expiry[$id]="$date"
	issue[$id]="$url"
done <"$allow_file"

[ "$#" -gt 0 ] || set -- ./...

scan="$(mktemp)"
trap 'rm -f "$scan"' EXIT
"$bin" -format json "$@" >"$scan" || die "govulncheck failed (exit $?)"

# Symbol Results: the first trace frame names a function.
reached="$(jq -r 'select(.finding != null and (.finding.trace[0].function // "") != "") | .finding.osv' "$scan" | sort -u)" ||
	die "cannot parse govulncheck JSON output"

# Where each finding is reached, one "<OSV id> reached at ..." line per place.
# A trace runs from the vulnerable symbol to an entry point of the scanned
# module, so the place is the first frame that belongs to the entry point's
# module: the scanned code nearest to the vulnerable symbol. These lines only
# inform; the ids above decide the result.
places="$(jq -r '
	def symbol: (.package // "unknown package") + "."
		+ (if (.receiver // "") != "" then "(\(.receiver))." else "" end)
		+ (.function // "unknown function");
	def place: if (.position.filename // "") != ""
		then "\(.position.filename):\(.position.line // 0):\(.position.column // 0)"
		else "an unknown position" end;
	select(.finding != null and (.finding.trace[0].function // "") != "") | .finding
	| .trace as $trace
	| (first($trace[] | select(.module == $trace[-1].module))) as $at
	| "\(.osv) reached at \($at | place) in \($at | symbol)"
		+ (if $at == $trace[0] then "" else ", reaches \($trace[0] | symbol)" end)
' "$scan" | sort -u)" || die "cannot read the traces in govulncheck JSON output"

status=0
declare -A seen=()
for id in $reached; do
	seen[$id]=1
	if [ -z "${expiry[$id]:-}" ]; then
		echo "govulncheck-allow: $id is reached and not allowlisted (https://pkg.go.dev/vuln/$id)" >&2
		status=1
	fi
	while IFS= read -r place; do
		if [[ "$place" == "$id reached at "* ]]; then
			echo "govulncheck-allow: $place" >&2
		fi
	done <<<"$places"
done
for id in $(printf '%s\n' "${!expiry[@]}" | sort); do
	if [[ "$today" > "${expiry[$id]}" ]]; then
		echo "govulncheck-allow: $id expired on ${expiry[$id]} (${issue[$id]}); fix it or renew the entry" >&2
		status=1
	elif [ -z "${seen[$id]:-}" ]; then
		echo "govulncheck-allow: $id is allowlisted but no longer reached; remove it from $(basename "$allow_file") (${issue[$id]})" >&2
		status=1
	else
		echo "govulncheck-allow: allowlisted $id until ${expiry[$id]} (${issue[$id]})"
	fi
done

if [ "$status" -ne 0 ]; then
	echo "govulncheck-allow: FAIL" >&2
	exit 1
fi
echo "govulncheck-allow: no reached vulnerability outside the allowlist"

#!/usr/bin/env bash
#
# Unit tests for scripts/release-alpha.sh: the pure functions directly, and
# the fetch/checkout/commit/push flow end to end against a throwaway fixture
# repository with its own bare "dev" remote (go-xkms#419/#211 rewrote this
# script to fetch and prepare a pull request rather than publish directly, so
# a fixture with no remote at all can no longer exercise it).
#
# scripts/release-tag.sh -- the tagging, signature confirmation and atomic
# push that used to live here -- has its own suite,
# test/scripts/release-tag.test.sh, which sources this file's pure functions
# the same way the script itself does.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
RELEASE_ALPHA_LIB=1 . "$ROOT/scripts/release-alpha.sh"
set +e

PASS=0
FAIL=0

ok() {
	PASS=$((PASS + 1))
	printf '  ok   %s\n' "$1"
}

no() {
	FAIL=$((FAIL + 1))
	printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2
}

eq() { # eq <name> <want> <got>
	[ "$2" = "$3" ] && ok "$1" || no "$1" "$2" "$3"
}

true_() { # true_ <name> <command...>
	local name=$1
	shift
	"$@" && ok "$name" || no "$name" "true" "false"
}

false_() { # false_ <name> <command...>
	local name=$1
	shift
	"$@" && no "$name" "false" "true" || ok "$name"
}

section() { printf '\n%s\n' "$1"; }

# --- next_version: defect 1, PATCH-only bumping -----------------------------

section "next_version"
eq "patch bumps PATCH" "v0.8.1-alpha" "$(next_version v0.8.0-alpha patch)"
eq "minor bumps MINOR and zeroes PATCH" "v0.9.0-alpha" "$(next_version v0.8.4-alpha minor)"
eq "major bumps MAJOR and zeroes both" "v1.0.0-alpha" "$(next_version v0.8.4-alpha major)"
# The carry case the old awk recipe got right by accident and the string
# handling can get wrong: 9 -> 10, not 9 -> 91 or a truncated 1.
eq "patch carries 9 -> 10" "v0.7.10-alpha" "$(next_version v0.7.9-alpha patch)"
eq "minor carries 9 -> 10" "v0.10.0-alpha" "$(next_version v0.9.4-alpha minor)"
eq "patch carries 19 -> 20" "v0.7.20-alpha" "$(next_version v0.7.19-alpha patch)"
# A leading zero must not be read as octal, which would make 08 a syntax error
# rather than eight.
eq "an 08 field is decimal, not octal" "v0.9.0-alpha" "$(next_version v0.8.9-alpha minor)"
eq "a v-less input is accepted" "v0.8.1-alpha" "$(next_version 0.8.0-alpha patch)"
false_ "an unknown bump level is refused" next_version v0.8.0-alpha sideways

# --- version_gt -------------------------------------------------------------

section "version_gt"
true_  "PATCH greater" version_gt v0.8.1-alpha v0.8.0-alpha
false_ "PATCH lesser" version_gt v0.8.0-alpha v0.8.1-alpha
false_ "equal is not greater" version_gt v0.8.0-alpha v0.8.0-alpha
true_  "MINOR outranks PATCH" version_gt v0.9.0-alpha v0.8.99-alpha
true_  "MAJOR outranks MINOR" version_gt v1.0.0-alpha v0.99.0-alpha
# Lexical comparison says v0.9.10 < v0.9.9; numeric comparison is the point.
true_  "0.9.10 is greater than 0.9.9" version_gt v0.9.10-alpha v0.9.9-alpha
false_ "0.9.9 is not greater than 0.9.10" version_gt v0.9.9-alpha v0.9.10-alpha

# --- is_alpha_semver --------------------------------------------------------

section "is_alpha_semver"
true_  "a well-formed alpha version" is_alpha_semver v0.9.1-alpha
false_ "a bare glob match is not a version" is_alpha_semver vfoo
false_ "a two-field version" is_alpha_semver v0.9-alpha
false_ "a date-shaped tag" is_alpha_semver v2026-08-21
false_ "a non-alpha release" is_alpha_semver v0.9.1
false_ "a different prerelease" is_alpha_semver v0.9.1-beta
false_ "trailing text after alpha" is_alpha_semver v0.9.1-alpha.1
false_ "the empty string" is_alpha_semver ""

# --- max_version ------------------------------------------------------------

section "max_version"
eq "picks the greatest" "v0.10.0-alpha" "$(printf 'v0.9.1-alpha\nv0.10.0-alpha\nv0.9.9-alpha\n' | max_version)"
eq "discards malformed tags rather than coercing them" "v0.9.1-alpha" \
	"$(printf 'v0.9.1-alpha\nvfoo\nv2026-08-21\n' | max_version)"
eq "no well-formed input yields nothing" "" "$(printf 'vfoo\n\n' | max_version)"
eq "empty input yields nothing" "" "$(printf '' | max_version)"

# --- changelog_has_heading: the anchored preflight --------------------------

section "changelog_has_heading"
CL=$(mktemp)
printf '# Changelog\n\n## [0.9.2-alpha]\n\n### Fixed\n' >"$CL"
true_  "an anchored heading is found" changelog_has_heading "$CL" 0.9.2-alpha
false_ "a version with no section is refused" changelog_has_heading "$CL" 0.9.3-alpha
# The workflow's matcher is anchored (grep -qE "^## \[$VERSION\]"). An
# unanchored preflight accepts this file and the workflow then rejects the tag
# -- after it has been published and become permanent.
printf '# Changelog\n\nsee ## [0.9.2-alpha] below\n' >"$CL"
false_ "an embedded heading does not satisfy the preflight" changelog_has_heading "$CL" 0.9.2-alpha
false_ "a missing CHANGELOG is refused" changelog_has_heading "$CL.absent" 0.9.2-alpha
rm -f "$CL"

# --- pin_version: require pins vs replace directives ------------------------

section "pin_version"
FIX=$(mktemp -d)
cat >"$FIX/go.mod" <<'EOF'
module github.com/jeremyhahn/go-xkms/xkey

replace (
	github.com/jeremyhahn/go-xkms => ../
	github.com/jeremyhahn/go-xkms/sdk/go => ../sdk/go
)

require (
	github.com/jeremyhahn/go-xkms v0.9.1-alpha
	github.com/jeremyhahn/go-xkms/sdk/go v0.9.1-alpha // indirect
)
EOF
# xkey/go.mod really does put its replace block first, and a replace entry is
# indented and begins with the module path exactly like a require entry -- so a
# matcher anchored on the path alone reads "=>" as the version and refuses
# every release.
eq "a replace block above the require is skipped" "v0.9.1-alpha" \
	"$(pin_version "$FIX/go.mod" github.com/jeremyhahn/go-xkms)"
eq "an indirect pin keeps its version" "v0.9.1-alpha" \
	"$(pin_version "$FIX/go.mod" github.com/jeremyhahn/go-xkms/sdk/go)"
# The bare path must not swallow the /sdk/go and /xkey lines beneath it.
eq "an absent module has no pin" "" \
	"$(pin_version "$FIX/go.mod" github.com/jeremyhahn/go-xkms/xkey)"
eq "a missing file has no pin" "" "$(pin_version "$FIX/absent.mod" github.com/jeremyhahn/go-xkms)"

# --- rewrite_pin + require_pins_at over a declared edge set -----------------

section "rewrite_pin and require_pins_at"
PIN_EDGES=(
	"go.mod:github.com/jeremyhahn/go-xkms"
	"go.mod:github.com/jeremyhahn/go-xkms/sdk/go"
)
true_ "a consistent edge set validates at its version" \
	require_pins_at "$FIX" v0.9.1-alpha test

rewrite_pin "$FIX" go.mod github.com/jeremyhahn/go-xkms v0.9.1-alpha v0.9.2-alpha
eq "the rewritten pin moved" "v0.9.2-alpha" \
	"$(pin_version "$FIX/go.mod" github.com/jeremyhahn/go-xkms)"
eq "the sibling pin was NOT swallowed by the bare path" "v0.9.1-alpha" \
	"$(pin_version "$FIX/go.mod" github.com/jeremyhahn/go-xkms/sdk/go)"
false_ "a half-rewritten edge set is refused" \
	require_pins_at "$FIX" v0.9.2-alpha test 2>/dev/null

rewrite_pin "$FIX" go.mod github.com/jeremyhahn/go-xkms/sdk/go v0.9.1-alpha v0.9.2-alpha
true_ "the fully rewritten edge set validates" \
	require_pins_at "$FIX" v0.9.2-alpha test
true_ "the '// indirect' comment survived the rewrite" \
	grep -q 'sdk/go v0.9.2-alpha // indirect' "$FIX/go.mod"
true_ "the versionless replace directives were left alone" \
	grep -q 'github.com/jeremyhahn/go-xkms => \.\./' "$FIX/go.mod"

# A DELETED edge is the case a count-of-pins comparison fails open on: it is
# absent from the before total and the after total alike, so the two match.
sed -i '/go-xkms\/sdk\/go v0/d' "$FIX/go.mod"
false_ "a deleted reciprocal edge is refused, not silently skipped" \
	require_pins_at "$FIX" v0.9.2-alpha test 2>/dev/null
eq "the deleted edge is named as removed" "1" \
	"$(require_pins_at "$FIX" v0.9.2-alpha test 2>&1 >/dev/null | grep -c 'has no require pin')"

# A STALE edge is the other: still counted at neither version.
PIN_EDGES=("go.mod:github.com/jeremyhahn/go-xkms")
sed -i 's|go-xkms v0.9.2-alpha|go-xkms v0.9.1-alpha|' "$FIX/go.mod"
false_ "a stale reciprocal edge is refused" \
	require_pins_at "$FIX" v0.9.2-alpha test 2>/dev/null
eq "the stale edge is named with both versions" "1" \
	"$(require_pins_at "$FIX" v0.9.2-alpha test 2>&1 >/dev/null | grep -c 'is at v0.9.1-alpha, want v0.9.2-alpha')"

PIN_EDGES=("absent/go.mod:github.com/jeremyhahn/go-xkms")
false_ "a declared edge whose file is gone is refused" \
	require_pins_at "$FIX" v0.9.2-alpha test 2>/dev/null

rm -rf "$FIX"

# --- escape_dots ------------------------------------------------------------

section "escape_dots"
eq "dots are escaped for a BRE" 'v0\.9\.1-alpha' "$(escape_dots v0.9.1-alpha)"
eq "a module path is escaped" 'github\.com/jeremyhahn/go-xkms' "$(escape_dots github.com/jeremyhahn/go-xkms)"

# --- bump_level: the growth gate's trigger, derived rather than declared ----
#
# go-xkms#419's incident shipped nine new exported symbols with NO --bump flag
# at all, so the growth gate cannot gate on the flag being present -- it has
# to derive the same answer --bump would have declared, from the two versions
# alone.

section "bump_level"
eq "a patch-only difference" "patch" "$(bump_level v0.9.1-alpha v0.9.2-alpha)"
eq "a multi-patch jump is still patch" "patch" "$(bump_level v0.9.1-alpha v0.9.9-alpha)"
eq "a minor difference" "minor" "$(bump_level v0.9.4-alpha v0.10.0-alpha)"
eq "minor outranks a simultaneous patch difference" "minor" "$(bump_level v0.9.4-alpha v0.10.1-alpha)"
eq "a major difference" "major" "$(bump_level v0.9.4-alpha v1.0.0-alpha)"
eq "major outranks minor and patch together" "major" "$(bump_level v0.9.4-alpha v1.1.1-alpha)"

# --- forge_repo_url: the forge the pull request is opened on -----------------
#
# Host and repository path both come from the one remote URL the release
# branch is pushed through, in each shape the fleet's remotes use.

section "forge_repo_url"
# The fixtures name a neutral forge HTTP port, so GITEA_HTTP_PORT is set to it
# for every case below; the unset default is checked by shape only.
eq "an unset GITEA_HTTP_PORT still maps to an HTTP port" "1" \
	"$( (unset GITEA_HTTP_PORT; forge_repo_url 'ssh://git@192.0.2.50:22/jeremyhahn/go-xkms.git') | grep -cE '^http://192\.0\.2\.50:[0-9]+/jeremyhahn/go-xkms$')"
export GITEA_HTTP_PORT=3000
eq "an ssh:// remote maps its SSH port to the forge's HTTP port" \
	"http://192.0.2.50:3000/jeremyhahn/go-xkms" \
	"$(forge_repo_url 'ssh://git@192.0.2.50:22/jeremyhahn/go-xkms.git')"
eq "an ssh:// remote with no user or port" "http://forge.example.com:3000/jeremyhahn/go-xkms" \
	"$(forge_repo_url 'ssh://forge.example.com/jeremyhahn/go-xkms')"
eq "an ssh:// remote honours GITEA_HTTP_PORT" "http://192.0.2.50:8080/jeremyhahn/go-xkms" \
	"$(GITEA_HTTP_PORT=8080 forge_repo_url 'ssh://git@192.0.2.50:22/jeremyhahn/go-xkms.git')"
eq "an scp-like remote" "http://192.0.2.50:3000/jeremyhahn/go-xkms" \
	"$(forge_repo_url 'git@192.0.2.50:jeremyhahn/go-xkms.git')"
eq "an scp-like remote with no user" "http://forge.example.com:3000/jeremyhahn/go-xkms" \
	"$(forge_repo_url 'forge.example.com:jeremyhahn/go-xkms.git')"
eq "an scp-like remote with no user honours GITEA_HTTP_PORT" "http://forge.example.com:8080/jeremyhahn/go-xkms" \
	"$(GITEA_HTTP_PORT=8080 forge_repo_url 'forge.example.com:jeremyhahn/go-xkms')"
eq "a local path with a colon after a slash names no forge" "" \
	"$(forge_repo_url './srv:jeremyhahn/go-xkms')"
eq "an scp-like remote with no host names no forge" "" "$(forge_repo_url ':jeremyhahn/go-xkms')"
eq "an http remote keeps its host and port" "http://192.0.2.50:3000/jeremyhahn/go-xkms" \
	"$(forge_repo_url 'http://192.0.2.50:3000/jeremyhahn/go-xkms.git')"
eq "an https remote drops its credentials" "https://forge.example.com/jeremyhahn/go-xkms" \
	"$(forge_repo_url 'https://agent:secret@forge.example.com/jeremyhahn/go-xkms')"
eq "a trailing slash is not part of the repository" "http://192.0.2.50:3000/jeremyhahn/go-xkms" \
	"$(forge_repo_url 'http://192.0.2.50:3000/jeremyhahn/go-xkms/')"
eq "a local path names no forge" "" "$(forge_repo_url '/srv/git/go-xkms.git')"
eq "a file:// URL names no forge" "" "$(forge_repo_url 'file:///srv/git/jeremyhahn/go-xkms.git')"
eq "a URL with no owner names no repository" "" "$(forge_repo_url 'http://192.0.2.50:3000/go-xkms.git')"
eq "a URL nested deeper than owner/repo names no repository" "" \
	"$(forge_repo_url 'http://192.0.2.50:3000/a/b/go-xkms')"
eq "a URL with no host names no forge" "" "$(forge_repo_url 'ssh:///jeremyhahn/go-xkms')"
eq "the empty string names no forge" "" "$(forge_repo_url '')"
# GitHub (r323: development moved there) serves HTTPS on its default port,
# whatever shape the remote takes, so no Gitea port mapping applies.
eq "a GitHub scp-like remote maps to https://github.com" \
	"https://github.com/jeremyhahn/go-xkms" \
	"$(forge_repo_url 'git@github.com:jeremyhahn/go-xkms.git')"
eq "a GitHub ssh:// remote maps to https://github.com" \
	"https://github.com/jeremyhahn/go-xkms" \
	"$(forge_repo_url 'ssh://git@github.com/jeremyhahn/go-xkms.git')"
eq "a GitHub https remote is kept" \
	"https://github.com/jeremyhahn/go-xkms" \
	"$(forge_repo_url 'https://x-access-token:secret@github.com/jeremyhahn/go-xkms.git')"

# --- forge_api_url: the REST root the pull request is opened through ----------
#
# Gitea serves its API under the forge's own origin; GitHub serves it on a
# separate host with no /api/v1 prefix.

section "forge_api_url"
eq "a Gitea forge's API is under /api/v1/repos" \
	"http://192.0.2.50:3000/api/v1/repos/jeremyhahn/go-xkms" \
	"$(forge_api_url 'http://192.0.2.50:3000/jeremyhahn/go-xkms')"
eq "GitHub's API is api.github.com/repos" \
	"https://api.github.com/repos/jeremyhahn/go-xkms" \
	"$(forge_api_url 'https://github.com/jeremyhahn/go-xkms')"
eq "a non-GitHub host merely containing github.com stays Gitea-shaped" \
	"https://github.com.example.com/api/v1/repos/jeremyhahn/go-xkms" \
	"$(forge_api_url 'https://github.com.example.com/jeremyhahn/go-xkms')"

# --- pr_html_url: the pull request the forge says it opened -------------------
#
# Gitea links a pull request under /pulls/<n>, GitHub under /pull/<n>; the
# user and repository objects in either response carry html_urls of their own.

section "pr_html_url"
PRRESP=$(mktemp)
printf '{"number":7,"user":{"html_url":"http://192.0.2.50:3000/example-bot"},"html_url":"http://192.0.2.50:3000/jeremyhahn/go-xkms/pulls/7"}' >"$PRRESP"
eq "a Gitea response yields its /pulls/<n> URL" \
	"http://192.0.2.50:3000/jeremyhahn/go-xkms/pulls/7" "$(pr_html_url "$PRRESP")"
printf '{"url":"https://api.github.com/repos/jeremyhahn/go-xkms/pulls/9","html_url":"https://github.com/jeremyhahn/go-xkms/pull/9","number":9,"user":{"html_url":"https://github.com/example-bot"},"head":{"repo":{"html_url":"https://github.com/jeremyhahn/go-xkms"}}}' >"$PRRESP"
eq "a GitHub response yields its /pull/<n> URL" \
	"https://github.com/jeremyhahn/go-xkms/pull/9" "$(pr_html_url "$PRRESP")"
printf '{"user":{"html_url":"https://github.com/example-bot"}}' >"$PRRESP"
eq "a response with no pull request URL yields nothing" "" "$(pr_html_url "$PRRESP")"
printf '{\n  "number": 9,\n  "user": {\n    "html_url": "https://github.com/example-bot"\n  },\n  "html_url": "https://github.com/owner/repo/pull/9"\n}\n' >"$PRRESP"
eq "a whitespace-formatted response yields its /pull/<n> URL" \
	"https://github.com/owner/repo/pull/9" "$(pr_html_url "$PRRESP")"
rm -f "$PRRESP"

section "json_string"
eq "plain text is quoted" '"chore(release): v0.2.0-alpha"' "$(json_string 'chore(release): v0.2.0-alpha')"
eq "quotes and backslashes are escaped" '"a\"b\\c"' "$(json_string 'a"b\c')"

# --- the declared edge set matches the repository ---------------------------
#
# The edge set is declared rather than discovered, which is what makes it
# bounded -- and what makes it able to drift. This is the check that turns a
# new module, or a removed reciprocal require, into a failing test at the
# commit that introduces it rather than into a silently incomplete release.

section "the declared edge set covers the repository"
unset PIN_EDGES
RELEASE_ALPHA_LIB=1 . "$ROOT/scripts/release-alpha.sh"
set +e

DECLARED=$(printf '%s\n' "${PIN_EDGES[@]}" | sort)
ACTUAL=$(cd "$ROOT" && git ls-tree -r --name-only HEAD | grep 'go\.mod$' | while read -r f; do
	grep -oE '^[[:space:]]+github\.com/jeremyhahn/go-xkms(/[a-z/]+)?[[:space:]]+v[0-9]' "$ROOT/$f" |
		awk -v f="$f" '{print f ":" $1}'
done | sort)
eq "every reciprocal require in the repository is a declared edge" "$ACTUAL" "$DECLARED"

# RELEASE_FILES is what the release commit stages. A file that carries an edge
# but is not staged would be rewritten, validated, and then left out of the
# commit -- a release that passes every check and ships a stale pin.
DECLARED_FILES=$(printf '%s\n' "${PIN_EDGES[@]}" | cut -d: -f1 | sort -u)
STAGED_FILES=$(printf '%s\n' "${RELEASE_FILES[@]}" | grep -v '^VERSION$' | sort -u)
eq "every file carrying an edge is staged by the release commit" "$DECLARED_FILES" "$STAGED_FILES"
true_ "VERSION is staged by the release commit" \
	grep -qx VERSION <<<"$(printf '%s\n' "${RELEASE_FILES[@]}")"

VERSION_FILE=$(tr -d ' \t\n' <"$ROOT/VERSION")
true_ "the VERSION file holds a well-formed alpha version" is_alpha_semver "v$VERSION_FILE"
true_ "the repository's pins are all at the VERSION file's version" \
	require_pins_at "$ROOT" "v$VERSION_FILE" "the checked-out tree"
# A dependency bump must never move a reciprocal edge: the edges move only
# together, through release-alpha, to the VERSION file's version. One distinct
# version across the whole edge set, or the tree is inconsistent.
PIN_VERSIONS=$(for edge in "${PIN_EDGES[@]}"; do pin_version "$ROOT/${edge%%:*}" "${edge#*:}"; echo; done | sort -u)
eq "every reciprocal pin in the tree sits at one version" "v$VERSION_FILE" "$PIN_VERSIONS"
# go-luks2 v1.0.0-rc.4 and go-quicraft v0.22.0-alpha were re-tagged upstream
# after a history rewrite: the Go proxy keeps the original bits, the forge
# serves new ones, so the toolchain image's direct `go mod download` fails
# go.sum's checksum. No go.mod may require either again.
MOVED_TAGS=$(cd "$ROOT" && git ls-tree -r --name-only HEAD | grep 'go\.mod$' | while read -r f; do
	grep -hE '^[[:space:]]+github\.com/jeremyhahn/(go-luks2 v1\.0\.0-rc\.4|go-quicraft v0\.22\.0-alpha)([[:space:]]|$)' "$ROOT/$f"
done | wc -l | tr -d ' ')
eq "no go.mod requires an in-house tag that was moved upstream" "0" "$MOVED_TAGS"

# ---------------------------------------------------------------------------


# --- changelog_entries_pending: the pipefail/SIGPIPE regression (go-xkms#388) --
CEP=$(mktemp -d)
mkdir -p "$CEP/none" "$CEP/readme" "$CEP/one" "$CEP/many"
printf 'r\n' > "$CEP/readme/README.md"
printf -- '- a\n' > "$CEP/one/fixed-a-1.md"
for i in 1 2 3 4 5; do printf -- '- e%s\n' "$i" > "$CEP/many/fixed-e$i.md"; done
printf 'r\n' > "$CEP/many/README.md"
if changelog_entries_pending "$CEP/missing"; then no "missing dir reported pending"; else ok "missing dir: not pending"; fi
if changelog_entries_pending "$CEP/none";    then no "empty dir reported pending";   else ok "empty dir: not pending"; fi
if changelog_entries_pending "$CEP/readme";  then no "README-only reported pending"; else ok "README only: not pending"; fi
if changelog_entries_pending "$CEP/one";     then ok "one entry: pending";            else no "one entry: not detected"; fi
if changelog_entries_pending "$CEP/many";    then ok "five entries under pipefail: pending"; else no "five entries: assembler would be SKIPPED (SIGPIPE 141)"; fi
rm -rf "$CEP"


# --- fetch/checkout/commit/push against a real tree (end to end) -----------
#
# go-xkms#419/#211 rewrote release-alpha.sh to fetch --remote/--branch and
# read VERSION, the pins and CHANGELOG.md from that fetched tip rather than
# from whatever is checked out locally, and to stop at a pushed branch
# instead of tagging and publishing. Every fixture below therefore carries
# its own bare "dev" remote: a repository with none can no longer exercise
# this script at all, which is itself part of what changed.
#
# Git runs against every fixture with the host's global and system config
# disabled, so the result is a property of the script rather than of
# whoever's machine runs the suite. The only network these tests reach is a
# bare repository under mktemp -d beside the fixture -- nothing external.

section "--dry-run against a real tree (end to end)"

FXROOT=$(mktemp -d)

FX_SSH_URL=ssh://git@forge.example.invalid:22/jeremyhahn/go-xkms.git
FX_HTTP_URL=http://forge.example.invalid:3000/jeremyhahn/go-xkms.git
FX_FORGE=http://forge.example.invalid:3000/jeremyhahn/go-xkms
FX_API=http://forge.example.invalid:3000/api/v1/repos/jeremyhahn/go-xkms

# The forge API is reached through $CURL. This fake records each request as
# "<method> <url> <auth header>" then the request body on the next line, and
# answers the repository read with FAKE_GET_CODE and the pull request with
# FAKE_POST_CODE (default 200 and 201), never touching the network.
cat >"$FXROOT/curl-fake" <<'FAKE'
#!/usr/bin/env bash
out="" method="" url="" auth="" data=""
while [ $# -gt 0 ]; do
	case $1 in
	-o) out=$2; shift 2 ;;
	-w) shift 2 ;;
	-X) method=$2; shift 2 ;;
	-H) case $2 in @*) auth=$(cat "${2#@}") ;; esac; shift 2 ;;
	--data-binary) data=$2; shift 2 ;;
	-*) shift ;;
	*) url=$1; shift ;;
	esac
done
printf '%s %s %s\n%s\n' "$method" "$url" "$auth" "$data" >>"$CURLLOG"
if [ "$method" = POST ]; then
	printf '{"number":7,"user":{"html_url":"http://forge.example.invalid:3000/example-bot"},"html_url":"http://forge.example.invalid:3000/jeremyhahn/go-xkms/pulls/7"}' >"$out"
	printf '%s' "${FAKE_POST_CODE:-201}"
else
	printf '{}' >"$out"
	printf '%s' "${FAKE_GET_CODE:-200}"
fi
FAKE
chmod +x "$FXROOT/curl-fake"
CURLLOG="$FXROOT/curl-calls"
: >"$CURLLOG"
export CURL="$FXROOT/curl-fake" CURLLOG FORGE_TOKEN=test-forge-token

fxgit() { # fxgit <repo> <args...>
	local r=$1
	shift
	GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$r" "$@"
}

fxmod() { # fxmod <repo> <path> <module> <required...>
	local r=$1 path=$2 self=$3 m
	shift 3
	mkdir -p "$r/$(dirname "$path")"
	{
		printf 'module %s\n\ngo 1.24\n\nrequire (\n' "$self"
		for m in "$@"; do printf '\t%s v0.1.0-alpha\n' "$m"; done
		printf ')\n'
	} >"$r/$path"
}

# mkbare creates a fresh bare repository under FXROOT and prints its path.
mkbare() {
	local b
	b=$(mktemp -d -p "$FXROOT")/bare.git
	GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git init -q --bare -b main "$b" >/dev/null
	printf '%s' "$b"
}

# mkfixture builds a throwaway repository at $1 carrying the shape the script
# demands -- VERSION, every declared pin edge, a CHANGELOG with an Unreleased
# heading, pending entries, copies of both scripts plus exportsurface (the
# growth gate shells out to `go build` on it) -- commits it, tags the commit
# v0.1.0-alpha (the baseline the growth gate's tests compare against), adds a
# "dev" remote and pushes main to it. Prints the bare remote's path.
#
# The dev remote is configured with a forge URL -- $2, default FX_SSH_URL --
# and an insteadOf rewrite routes that URL to a bare repository beside the
# fixture: the script derives the forge from the configured URL while every
# fetch and push stays local.
mkfixture() {
	local r=$1 url=${2:-$FX_SSH_URL} x=github.com/jeremyhahn/go-xkms bare
	mkdir -p "$r/scripts/exportsurface" "$r/.changelog/unreleased"
	printf '0.1.0-alpha\n' >"$r/VERSION"
	fxmod "$r" go.mod "$x" "$x/sdk/go" "$x/xkey"
	fxmod "$r" sdk/go/go.mod "$x/sdk/go" "$x" "$x/xkey"
	fxmod "$r" xkey/go.mod "$x/xkey" "$x" "$x/sdk/go"
	printf '# Changelog\n\n## [Unreleased]\n\n## [0.1.0-alpha] - 2026-01-01\n\n### Fixed\n\n- old entry\n' \
		>"$r/CHANGELOG.md"
	printf -- '- **thing** one ([#1](x))\n' >"$r/.changelog/unreleased/fixed-one-1.md"
	printf -- '- **thing** two ([#2](x))\n' >"$r/.changelog/unreleased/added-two-2.md"
	printf 'contributor notes\n' >"$r/.changelog/unreleased/README.md"
	cp "$ROOT/scripts/release-alpha.sh" "$ROOT/scripts/changelog-assemble.sh" "$r/scripts/"
	cp "$ROOT/scripts/exportsurface/main.go" "$r/scripts/exportsurface/main.go"
	fxgit "$r" init -q -b main
	fxgit "$r" add -A
	fxgit "$r" -c user.name=test -c user.email=test@example.invalid \
		-c commit.gpgsign=false commit -q -m "fixture"
	fxgit "$r" tag v0.1.0-alpha
	bare=$(mkbare)
	fxgit "$r" remote add dev "$url"
	fxgit "$r" config "url.$bare.insteadOf" "$url"
	fxgit "$r" push -q dev main
	printf '%s' "$bare"
}

# fxmanifest is the tree-identity assertion: the index and worktree state git
# reports, plus a content hash of every file the changelog steps can touch. A
# deletion, a rewrite and a staging all change it. It deliberately does not
# look at refs or branches -- a fetch updating remote-tracking refs is not a
# working-tree mutation and must not fail this check.
fxmanifest() { # fxmanifest <repo>
	fxgit "$1" status --porcelain
	(cd "$1" && find CHANGELOG.md .changelog -type f -exec sha256sum {} + 2>&1 | LC_ALL=C sort)
}

fxrelease() { # fxrelease <repo> <args...>
	local r=$1
	shift
	(cd "$r" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
		bash scripts/release-alpha.sh "$@" 2>&1)
}

# The script reaches git through $GIT, which makes "a dry run writes nothing"
# answerable directly rather than only by its effects: every subcommand is
# recorded and the write verbs must not appear. A tree-identity check alone
# cannot see a write whose content happened to match. A dry run DOES read the
# network now (fetch, fetch --tags), which is the point of go-xkms#211 -- only
# the write verbs are forbidden.
cat >"$FXROOT/git-wrap" <<'WRAP'
#!/usr/bin/env bash
printf '%s\n' "${1:-}" >>"$GITLOG"
exec git "$@"
WRAP
chmod +x "$FXROOT/git-wrap"

FX="$FXROOT/dry"
mkfixture "$FX" >/dev/null
BEFORE=$(fxmanifest "$FX")
GITLOG="$FXROOT/git-calls"
: >"$GITLOG"
export GITLOG GIT="$FXROOT/git-wrap"
OUT=$(fxrelease "$FX" --version 0.2.0-alpha --bump minor --dry-run)
RC=$?
unset GIT
AFTER=$(fxmanifest "$FX")

eq "the dry run succeeds" "0" "$RC"
eq "the working tree is byte-identical after a dry run" "$BEFORE" "$AFTER"
eq "the checked-out branch is unchanged after a dry run" "main" "$(fxgit "$FX" symbolic-ref --short HEAD)"
eq "no local branch was created by a dry run" "" "$(fxgit "$FX" branch --list 'release/*')"
eq "no changelog entry was consumed" "2" \
	"$(find "$FX/.changelog/unreleased" -name '*.md' ! -name README.md | wc -l | tr -d ' ')"
eq "the index is empty after a dry run" "" "$(fxgit "$FX" status --porcelain)"
true_ "the git wrapper observed the dry run" test -s "$GITLOG"
eq "a dry run runs no git write subcommand" "" \
	"$(grep -xE 'add|commit|push|reset|checkout|stash|rm|mv' "$GITLOG")"
false_ "CHANGELOG.md gained no section on disk" \
	grep -q '## \[0.2.0-alpha\]' "$FX/CHANGELOG.md"
# The rehearsal is only worth running if it still shows the operator what the
# release would look like -- including the changelog, which is the part that
# used to be shown by mutating it.
true_ "the preview prints the pin diff" \
	grep -qE '^\+[[:space:]]*github\.com/jeremyhahn/go-xkms/sdk/go v0\.2\.0-alpha' <<<"$OUT"
true_ "the preview prints the assembled changelog section" grep -q '^+## \[0.2.0-alpha\]' <<<"$OUT"
true_ "the preview prints the assembled entry text" grep -q '^+- \*\*thing\*\* one' <<<"$OUT"
true_ "the preview names the entry files a real cut would consume" \
	grep -q 'would remove .changelog/unreleased/fixed-one-1.md' <<<"$OUT"
true_ "the preview names the release branch, not a tag" \
	grep -q 'push release/v0.2.0-alpha to dev' <<<"$OUT"
false_ "the preview never mentions tagging -- that is release-tag.sh's job now" \
	grep -q 'sdk/go/v0.2.0-alpha' <<<"$OUT"
true_ "the preview names the pull request title and the forge the ssh remote names" \
	grep -qF "\"chore(release): v0.2.0-alpha\" on $FX_FORGE" <<<"$OUT"
eq "a dry run reads the repository through the forge API with the token" \
	"GET $FX_API Authorization: token test-forge-token" "$(grep '^GET ' "$CURLLOG")"
eq "a dry run opens no pull request" "" "$(grep '^POST ' "$CURLLOG")"

# Error handling: a release that could not open its pull request is refused
# before anything is fetched or written, in a dry run and a real cut alike.
section "the forge preconditions"

FXFORGE="$FXROOT/forge"
mkfixture "$FXFORGE" >/dev/null
fxgit "$FXFORGE" config user.name test
fxgit "$FXFORGE" config user.email test@example.invalid
fxgit "$FXFORGE" config commit.gpgsign false

OUT=$(FORGE_TOKEN= fxrelease "$FXFORGE" --version 0.2.0-alpha --dry-run)
RC=$?
eq "a missing FORGE_TOKEN is refused" "1" "$RC"
true_ "the refusal names FORGE_TOKEN" grep -q 'FORGE_TOKEN is not set' <<<"$OUT"

fxgit "$FXFORGE" remote add local /srv/git/go-xkms.git
OUT=$(fxrelease "$FXFORGE" --version 0.2.0-alpha --remote local --dry-run)
RC=$?
eq "a remote that names no forge is refused" "1" "$RC"
true_ "the refusal names the remote and its URL" \
	grep -qF "remote 'local' (/srv/git/go-xkms.git) names no forge repository" <<<"$OUT"

OUT=$(fxrelease "$FXFORGE" --version 0.2.0-alpha --remote nosuch --dry-run)
RC=$?
eq "an unknown remote is refused" "1" "$RC"
true_ "the refusal names the remote" grep -q "no git remote named 'nosuch'" <<<"$OUT"

OUT=$(FAKE_GET_CODE=401 fxrelease "$FXFORGE" --version 0.2.0-alpha --bump minor)
RC=$?
eq "a token the forge rejects refuses a real cut" "1" "$RC"
true_ "the refusal names the forge and the HTTP status" \
	grep -qF "cannot read $FX_FORGE through the forge API (HTTP 401)" <<<"$OUT"
eq "a refused real cut created no release branch" "" "$(fxgit "$FXFORGE" branch --list 'release/*')"
false_ "a refused real cut pushed nothing" \
	fxgit "$FXFORGE" ls-remote --exit-code --heads dev release/v0.2.0-alpha

# Error handling: pr_html_url reads the forge's answer with jq. A host without
# jq must be refused before the script runs git, pushes or calls the forge --
# not after it has pushed a branch and opened a pull request it cannot report.
# The PATH below is the caller's PATH with every tool but jq on it.
section "a missing tool is refused before any side effect"

NOJQ="$FXROOT/nojq-bin"
mkdir -p "$NOJQ"
IFS=: read -ra PATHDIRS <<<"$PATH"
for d in "${PATHDIRS[@]}"; do
	[ -d "$d" ] || continue
	for f in "$d"/*; do
		n=${f##*/}
		[ "$n" != jq ] && [ ! -e "$NOJQ/$n" ] && [ -f "$f" ] && [ -x "$f" ] && ln -s "$f" "$NOJQ/$n"
	done
done
true_ "the fixture PATH has no jq" test ! -e "$NOJQ/jq"

FXNOJQ="$FXROOT/nojq"
mkfixture "$FXNOJQ" >/dev/null
fxgit "$FXNOJQ" config user.name test
fxgit "$FXNOJQ" config user.email test@example.invalid
fxgit "$FXNOJQ" config commit.gpgsign false
: >"$GITLOG"
: >"$CURLLOG"
OUT=$(PATH="$NOJQ" GIT="$FXROOT/git-wrap" fxrelease "$FXNOJQ" --version 0.2.0-alpha --bump minor)
RC=$?
eq "a real cut without jq is refused" "1" "$RC"
true_ "the refusal names jq" grep -qF "'jq' is not installed" <<<"$OUT"
eq "no git command ran before the refusal" "" "$(cat "$GITLOG")"
eq "no forge API call was made before the refusal" "" "$(cat "$CURLLOG")"
eq "no release branch was created" "" "$(fxgit "$FXNOJQ" branch --list 'release/*')"
false_ "nothing was pushed" \
	fxgit "$FXNOJQ" ls-remote --exit-code --heads dev release/v0.2.0-alpha

# Error handling: a malformed entry name must fail the rehearsal, and must
# fail it without having consumed anything either. The bad entry is pushed to
# the fixture's own remote -- a fetch-based script cannot be tripped by an
# unpushed local commit it will never read.
FXBAD="$FXROOT/bad"
mkfixture "$FXBAD" >/dev/null
printf -- '- oops\n' >"$FXBAD/.changelog/unreleased/typo-section-3.md"
fxgit "$FXBAD" add -A
fxgit "$FXBAD" -c user.name=test -c user.email=test@example.invalid \
	-c commit.gpgsign=false commit -q -m "bad entry"
fxgit "$FXBAD" push -q dev main
BEFORE=$(fxmanifest "$FXBAD")
OUT=$(fxrelease "$FXBAD" --version 0.2.0-alpha --bump minor --dry-run)
RC=$?
eq "a malformed entry name fails the dry run" "1" "$RC"
true_ "the failure names the assembler" grep -q 'changelog-assemble failed' <<<"$OUT"
eq "a failed dry run is byte-identical too" "$BEFORE" "$(fxmanifest "$FXBAD")"

# --- prepare reads the fetched remote tip, never the local checkout --------
#
# The whole point of go-xkms#211's "fetch-and-assert": a local checkout that
# has never seen a version published upstream must still be unable to
# republish it, because every read comes from what was JUST fetched.

section "prepare reads the fetched remote tip, not a stale local checkout (go-xkms#211)"

FXSTALE="$FXROOT/stale"
mkfixture "$FXSTALE" >/dev/null
BARE=$(fxgit "$FXSTALE" remote get-url dev)
FXPUSHER="$FXROOT/pusher"
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git clone -q "$BARE" "$FXPUSHER"
printf '0.1.5-alpha\n' >"$FXPUSHER/VERSION"
fxgit "$FXPUSHER" add -A
fxgit "$FXPUSHER" -c user.name=test -c user.email=test@example.invalid \
	-c commit.gpgsign=false commit -q -m "someone else's release"
fxgit "$FXPUSHER" push -q origin main

# $FXSTALE has never fetched the commit FXPUSHER just made. If prepare
# trusted the local checkout, it would validate 0.1.5-alpha against the STALE
# 0.1.0-alpha still on disk here and accept a version already superseded.
OUT=$(fxrelease "$FXSTALE" --version 0.1.5-alpha --dry-run)
RC=$?
eq "a version already published upstream is refused, though the local checkout has never seen it" \
	"1" "$RC"
true_ "the refusal compares against the just-fetched version, not the stale local one" \
	grep -q 'is not greater than the current version v0.1.5-alpha' <<<"$OUT"

# --- prepare refuses a release branch that already exists on the remote ----

section "prepare refuses a duplicate release branch (go-xkms#419)"

FXDUP="$FXROOT/dup"
mkfixture "$FXDUP" >/dev/null
fxgit "$FXDUP" push -q dev "HEAD:refs/heads/release/v0.1.1-alpha"
OUT=$(fxrelease "$FXDUP" --version 0.1.1-alpha --dry-run)
RC=$?
eq "a release branch already on the remote is refused" "1" "$RC"
true_ "the refusal names the branch" grep -q 'release/v0.1.1-alpha' <<<"$OUT"

# --- the exported-API growth gate (go-xkms#419/#421) ------------------------

section "the exported-API growth gate"

FXGROW="$FXROOT/growth"
mkfixture "$FXGROW" >/dev/null
mkdir -p "$FXGROW/pkg/foo"
printf 'package foo\n\nfunc Exported() string { return "x" }\n' >"$FXGROW/pkg/foo/foo.go"
fxgit "$FXGROW" add -A
fxgit "$FXGROW" -c user.name=test -c user.email=test@example.invalid \
	-c commit.gpgsign=false commit -q -m "add pkg/foo, unreleased"
fxgit "$FXGROW" push -q dev main

OUT=$(fxrelease "$FXGROW" --version 0.1.1-alpha --dry-run)
RC=$?
eq "an implied PATCH bump that grew the API is refused" "1" "$RC"
true_ "the refusal names the added symbol" grep -q '\.:pkg/foo\.Exported' <<<"$OUT"
true_ "the refusal suggests the fix" grep -q -- '--bump minor' <<<"$OUT"

OUT=$(fxrelease "$FXGROW" --version 0.2.0-alpha --bump minor --dry-run)
RC=$?
eq "the same growth is allowed under a MINOR bump" "0" "$RC"

OUT=$(fxrelease "$FXGROW" --version 0.1.1-alpha --bump patch --dry-run)
RC=$?
eq "an explicit --bump patch is refused exactly like an implied one" "1" "$RC"

# fxbreak <repo> <old source> <new source> tags the old source of pkg/foo as
# the current release v0.1.0-alpha and pushes the new one to the remote's main.
fxbreak() {
	local r=$1
	mkfixture "$r" >/dev/null
	mkdir -p "$r/pkg/foo"
	printf 'package foo\n\n%s\n' "$2" >"$r/pkg/foo/foo.go"
	fxgit "$r" add -A
	fxgit "$r" -c user.name=test -c user.email=test@example.invalid \
		-c commit.gpgsign=false commit -q -m "pkg/foo, released"
	fxgit "$r" tag -f v0.1.0-alpha >/dev/null
	printf 'package foo\n\n%s\n' "$3" >"$r/pkg/foo/foo.go"
	fxgit "$r" add -A
	fxgit "$r" -c user.name=test -c user.email=test@example.invalid \
		-c commit.gpgsign=false commit -q -m "pkg/foo, unreleased"
	fxgit "$r" push -q dev main
}

FXREMOVE="$FXROOT/api-removed"
fxbreak "$FXREMOVE" 'func Kept() {}
func Gone() {}
func AlsoGone() {}' 'func Kept() {}'
OUT=$(fxrelease "$FXREMOVE" --version 0.1.1-alpha --dry-run)
RC=$?
eq "a PATCH that removed exported API is refused" "1" "$RC"
true_ "the refusal names the first removed symbol" grep -qxF '  - .:pkg/foo.AlsoGone' <<<"$OUT"
true_ "the refusal names the second removed symbol" grep -qxF '  - .:pkg/foo.Gone' <<<"$OUT"
false_ "the refusal does not name a kept symbol" grep -q 'pkg/foo\.Kept' <<<"$OUT"
true_ "the refusal of a removal suggests the fix" grep -q -- '--bump minor' <<<"$OUT"

FXCHANGE="$FXROOT/api-changed"
fxbreak "$FXCHANGE" 'func Same(a int) {}
func Changed(a int) {}' 'func Same(renamed int) {}
func Changed(a string) {}'
OUT=$(fxrelease "$FXCHANGE" --version 0.1.1-alpha --bump patch --dry-run)
RC=$?
eq "a PATCH that changed exported API is refused" "1" "$RC"
true_ "the refusal names the changed symbol with both forms" \
	grep -qxF '  ~ .:pkg/foo.Changed: func(int) -> func(string)' <<<"$OUT"
false_ "a renamed parameter is no change" grep -q 'pkg/foo\.Same' <<<"$OUT"

FXSAME="$FXROOT/api-same"
fxbreak "$FXSAME" 'func Same(a int) {}' '// Same is documented now.
func Same(renamed int) { _ = renamed }'
OUT=$(fxrelease "$FXSAME" --version 0.1.1-alpha --bump patch --dry-run)
RC=$?
eq "a PATCH with the same exported API is allowed" "0" "$RC"

FXBOTH="$FXROOT/api-both"
fxbreak "$FXBOTH" 'func Gone() {}
func Changed(a int) {}' 'func Changed(a string) {}'
OUT=$(fxrelease "$FXBOTH" --version 0.2.0-alpha --bump minor --dry-run)
RC=$?
eq "a MINOR that removed and changed exported API is allowed" "0" "$RC"
OUT=$(fxrelease "$FXBOTH" --version 0.1.1-alpha --dry-run)
RC=$?
eq "the same removal and change are refused under a PATCH" "1" "$RC"
true_ "the refusal names the removed symbol beside a changed one" grep -qxF '  - .:pkg/foo.Gone' <<<"$OUT"
true_ "the refusal names the changed symbol beside a removed one" grep -qF '  ~ .:pkg/foo.Changed: ' <<<"$OUT"

# --- a real cut prepares a pull request branch, and stops (end to end) -----

section "a real cut prepares a pull request branch, and stops"

FXREAL="$FXROOT/real"
BARE=$(mkfixture "$FXREAL" "$FX_HTTP_URL")
fxgit "$FXREAL" config user.name test
fxgit "$FXREAL" config user.email test@example.invalid
fxgit "$FXREAL" config commit.gpgsign false
STARTHEAD=$(fxgit "$FXREAL" rev-parse HEAD)

: >"$CURLLOG"
OUT=$(fxrelease "$FXREAL" --version 0.2.0-alpha --bump minor)
RC=$?

eq "a real cut succeeds" "0" "$RC"
eq "local main is unchanged -- the release commit lands on a new branch" \
	"$STARTHEAD" "$(fxgit "$FXREAL" rev-parse main)"
eq "the operator is left on the release branch" "release/v0.2.0-alpha" \
	"$(fxgit "$FXREAL" symbolic-ref --short HEAD)"
on_remote_branch() { fxgit "$FXREAL" ls-remote --exit-code --heads dev release/v0.2.0-alpha >/dev/null; }
true_ "the release branch was pushed to the remote" on_remote_branch
eq "remote main is unchanged -- nothing was published to it" "$STARTHEAD" \
	"$(GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$BARE" rev-parse refs/heads/main)"
# v0.1.0-alpha is mkfixture's baseline tag; v0.2.0-alpha and its lockstep
# namespaces are the ones a real cut must NOT create -- that is
# release-tag.sh's job, run only after this branch's pull request merges.
eq "no new tag was created -- that is release-tag.sh's job" "v0.1.0-alpha" \
	"$(fxgit "$FXREAL" tag --list 'v*' | tr '\n' ' ' | sed 's/ $//')"
true_ "the changelog was assembled" grep -q '^## \[0.2.0-alpha\]' "$FXREAL/CHANGELOG.md"
eq "the entry files were consumed" "0" \
	"$(find "$FXREAL/.changelog/unreleased" -name '*.md' ! -name README.md | wc -l | tr -d ' ')"
true_ "the entries README survived" test -f "$FXREAL/.changelog/unreleased/README.md"
true_ "the pins moved" grep -q 'go-xkms/sdk/go v0.2.0-alpha' "$FXREAL/go.mod"
eq "the commit message is the release commit" "chore(release): v0.2.0-alpha" \
	"$(fxgit "$FXREAL" log -1 --format=%s)"
eq "the pull request is opened on the forge the http remote names, with the token" \
	"POST $FX_API/pulls Authorization: token test-forge-token" "$(grep '^POST ' "$CURLLOG")"
eq "the pull request is titled exactly as the release commit, from the release branch into main" \
	'{"title":"chore(release): v0.2.0-alpha","head":"release/v0.2.0-alpha","base":"main",' \
	"$(grep -A1 '^POST ' "$CURLLOG" | tail -n 1 | grep -oE '^\{"title":[^,]*,"head":[^,]*,"base":[^,]*,')"
true_ "the run prints the opened pull request's URL" \
	grep -qF "opened pull request \"chore(release): v0.2.0-alpha\": http://forge.example.invalid:3000/jeremyhahn/go-xkms/pulls/7" <<<"$OUT"
true_ "the run names release-tag as the next step" \
	grep -q 'make release-tag VERSION=0.2.0-alpha' <<<"$OUT"

# Preparing the same version again is refused: the branch now exists both
# locally and on the remote.
OUT2=$(fxrelease "$FXREAL" --version 0.2.0-alpha --bump minor)
RC2=$?
eq "preparing an already-prepared version is refused" "1" "$RC2"
true_ "the refusal names the existing local branch" \
	grep -q "local branch 'release/v0.2.0-alpha' already exists" <<<"$OUT2"

# Error handling: the forge refusing the pull request (here 409, one already
# open) fails the run, after the push, with the way to open it by hand.
FXPRFAIL="$FXROOT/prfail"
mkfixture "$FXPRFAIL" >/dev/null
fxgit "$FXPRFAIL" config user.name test
fxgit "$FXPRFAIL" config user.email test@example.invalid
fxgit "$FXPRFAIL" config commit.gpgsign false
OUT=$(FAKE_POST_CODE=409 fxrelease "$FXPRFAIL" --version 0.2.0-alpha --bump minor)
RC=$?
eq "a refused pull request fails the run" "1" "$RC"
true_ "the failure gives the status, the title and the compare URL" \
	grep -qF "(HTTP 409) although release/v0.2.0-alpha is pushed. Open it by hand, titled 'chore(release): v0.2.0-alpha': $FX_FORGE/compare/main...release/v0.2.0-alpha" <<<"$OUT"

rm -rf "$FXROOT"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

#!/usr/bin/env bash
#
# End-to-end tests for scripts/release-on-push.sh, the per-push -alpha tagger
# run by .github/workflows/release-on-push.yml. Every fixture is a throwaway
# git repository under mktemp -d with its own bare "origin" remote, and gh is
# a stub that records its arguments: the script's job is choosing the version,
# refusing what it must, pushing two tags and dispatching one workflow, and
# each of those is observable here without a forge.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/release-on-push.sh"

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

has() { # has <name> <needle> <haystack>
	case "$3" in *"$2"*) ok "$1" ;; *) no "$1" "contains '$2'" "$3" ;; esac
}

section() { printf '\n%s\n' "$1"; }

FXROOT=$(mktemp -d)
trap 'rm -rf "$FXROOT"' EXIT

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid

# The gh stub appends its arguments, one line per call, to $GH_LOG.
GH_STUB="$FXROOT/gh"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >>"$GH_LOG"\n' >"$GH_STUB"
chmod +x "$GH_STUB"

# mkfixture <name> creates a repository with two commits, "old" and HEAD, and
# a bare origin with main pushed. Prints the repository's path.
mkfixture() {
	local r="$FXROOT/$1" b="$FXROOT/$1.git"
	git init -q --bare -b main "$b"
	git init -q -b main "$r"
	git -C "$r" -c commit.gpgsign=false commit -q --allow-empty -m old
	git -C "$r" tag old
	git -C "$r" -c commit.gpgsign=false commit -q --allow-empty -m head
	git -C "$r" remote add origin "$b"
	git -C "$r" push -q origin main
	printf '%s' "$r"
}

# tagold <repo> <tag...> puts lightweight tags on the "old" commit, locally
# and on origin (a checkout with fetch-depth: 0 has both).
tagold() {
	local r=$1 t
	shift
	for t in "$@"; do
		git -C "$r" tag "$t" old
		git -C "$r" push -q origin "refs/tags/$t"
	done
}

# run <repo> runs the script in <repo> on HEAD; sets OUT, RC and SUMMARY.
run() { run_sha "$1" "$(git -C "$1" rev-parse HEAD)"; }

# run_sha <repo> <sha> runs the script in <repo> (HEAD left where it is)
# with HEAD_SHA=<sha>; sets OUT, RC and SUMMARY (what the run appended to its
# step summary, a file of the fixture's own even when this suite runs in CI).
run_sha() {
	local r=$1 sum="$1.summary.md"
	GH_LOG="$r.gh.log"
	: >"$GH_LOG"
	: >"$sum"
	OUT=$(cd "$r" && GH_LOG="$GH_LOG" GH="$GH_STUB" HEAD_SHA="$2" GITHUB_STEP_SUMMARY="$sum" \
		bash "$SCRIPT" 2>&1)
	RC=$?
	SUMMARY=$(cat "$sum")
}

remote_tags() { git -C "$1" ls-remote --tags --refs origin | while read -r _ ref; do printf '%s ' "${ref#refs/tags/}"; done; }
# peeled <repo> <tag> prints the commit a tag on origin names: the ^{} line
# of an annotated tag (listed last), or the ref itself for a lightweight one.
peeled() {
	local sha _ last=""
	while read -r sha _; do last=$sha; done < <(git -C "$1" ls-remote origin "refs/tags/$2" "refs/tags/$2^{}")
	printf '%s' "$last"
}

# ---------------------------------------------------------------------------

section "highest v* tag, PATCH bumped, -alpha appended"

R=$(mkfixture bump)
tagold "$R" v0.67.0-alpha sdk/go/v0.67.0-alpha
run "$R"
eq "exit 0" 0 "$RC"
HEAD=$(git -C "$R" rev-parse HEAD)
eq "v0.67.1-alpha pushed on HEAD" "$HEAD" "$(peeled "$R" v0.67.1-alpha)"
eq "sdk/go/v0.67.1-alpha pushed on HEAD" "$HEAD" "$(peeled "$R" sdk/go/v0.67.1-alpha)"
eq "v0.67.1-alpha is annotated" tag "$(git -C "$R" cat-file -t v0.67.1-alpha)"
eq "sdk/go/v0.67.1-alpha is annotated" tag "$(git -C "$R" cat-file -t sdk/go/v0.67.1-alpha)"
eq "release.yml dispatched once with the tag" \
	"workflow run release.yml --ref main -f tag=v0.67.1-alpha -f per_push=true" "$(cat "$GH_LOG")"

section "version sort, not string sort; a final version above its pre-releases"

R=$(mkfixture sort-numeric)
tagold "$R" v0.9.0-alpha v0.10.0-alpha v0.2.0-alpha
run "$R"
eq "v0.10.0-alpha is the highest" "v0.10.1-alpha" "$(git -C "$R" tag --points-at HEAD --list 'v*')"

R=$(mkfixture sort-final)
tagold "$R" v0.68.0-alpha v0.68.0-alpha.1 v0.68.0 v0.67.9-alpha
run "$R"
eq "exit 0" 0 "$RC"
eq "v0.68.0 is the highest" "v0.68.1-alpha" "$(git -C "$R" tag --points-at HEAD --list 'v*')"

R=$(mkfixture sort-suffix)
tagold "$R" v0.68.0-alpha v0.68.0-alpha.1
run "$R"
eq "v0.68.0-alpha.1 bumps to v0.68.1-alpha" "v0.68.1-alpha" "$(git -C "$R" tag --points-at HEAD --list 'v*')"

section "a commit a v* tag already points at is not tagged twice"

R=$(mkfixture already)
tagold "$R" v0.67.0-alpha
git -C "$R" tag v0.67.0 HEAD
run "$R"
eq "exit 0" 0 "$RC"
has "notice names the tag" "v0.67.0" "$OUT"
eq "no tag pushed" "v0.67.0-alpha " "$(remote_tags "$R")"
eq "no dispatch" "" "$(cat "$GH_LOG")"
has "summary names the commit" "$(git -C "$R" rev-parse HEAD)" "$SUMMARY"
has "summary says it is already tagged" "already tagged (v0.67.0)" "$SUMMARY"

OUT=$(cd "$R" && env -u GITHUB_STEP_SUMMARY GH_LOG="$GH_LOG" GH="$GH_STUB" \
	HEAD_SHA="$(git rev-parse HEAD)" bash "$SCRIPT" 2>&1)
RC=$?
eq "GITHUB_STEP_SUMMARY unset: exit 0" 0 "$RC"

section "tag pushed, dispatch failed, job run again: the summary says how to dispatch"

R=$(mkfixture redispatch)
tagold "$R" v0.67.0-alpha
GH_FAIL="$FXROOT/gh-fail"
printf '#!/usr/bin/env bash\nexit 1\n' >"$GH_FAIL"
chmod +x "$GH_FAIL"
OUT=$(cd "$R" && GH="$GH_FAIL" HEAD_SHA="$(git rev-parse HEAD)" bash "$SCRIPT" 2>&1)
RC=$?
DISPATCH="gh workflow run release.yml --ref main -f tag=v0.67.1-alpha -f per_push=true"
eq "failed dispatch: exit 1" 1 "$RC"
has "failed dispatch: prints the command" "$DISPATCH" "$OUT"
run "$R"
eq "second run: exit 0" 0 "$RC"
has "second run: summary has the command" "$DISPATCH" "$SUMMARY"
eq "second run: does not dispatch" "" "$(cat "$GH_LOG")"
eq "second run: no further tag" "sdk/go/v0.67.1-alpha v0.67.0-alpha v0.67.1-alpha " "$(remote_tags "$R")"

section "a commit a v* tag already contains publishes nothing"

R=$(mkfixture contained)
MID=$(git -C "$R" rev-parse HEAD)
git -C "$R" -c commit.gpgsign=false commit -q --allow-empty -m newer
git -C "$R" tag v0.67.0-alpha
git -C "$R" push -q origin main refs/tags/v0.67.0-alpha
run_sha "$R" "$MID"
eq "exit 0" 0 "$RC"
has "prints a notice" "::notice::" "$OUT"
has "notice names the commit" "$MID" "$OUT"
has "notice names the containing tag" "v0.67.0-alpha" "$OUT"
eq "no tag created" "" "$(git -C "$R" tag --points-at "$MID")"
eq "no tag pushed" "v0.67.0-alpha " "$(remote_tags "$R")"
eq "no dispatch" "" "$(cat "$GH_LOG")"
has "summary names the commit" "$MID" "$SUMMARY"
has "summary names the containing tag" "v0.67.0-alpha" "$SUMMARY"

# The commit after the last tag is still released.
git -C "$R" -c commit.gpgsign=false commit -q --allow-empty -m newest
git -C "$R" push -q origin main
run "$R"
eq "a commit after the last tag: exit 0" 0 "$RC"
eq "a commit after the last tag: tagged" "$(git -C "$R" rev-parse HEAD)" "$(peeled "$R" v0.67.1-alpha)"
eq "a commit after the last tag: no summary" "" "$SUMMARY"

R=$(mkfixture between)
tagold "$R" v0.67.0-alpha
MID=$(git -C "$R" rev-parse HEAD)
git -C "$R" -c commit.gpgsign=false commit -q --allow-empty -m newer
git -C "$R" tag v0.67.1-alpha
git -C "$R" push -q origin main refs/tags/v0.67.1-alpha
run_sha "$R" "$MID"
eq "between two tags: exit 0" 0 "$RC"
has "between two tags: names the later one" "v0.67.1-alpha" "$OUT"
eq "between two tags: no tag pushed" "v0.67.0-alpha v0.67.1-alpha " "$(remote_tags "$R")"
eq "between two tags: no dispatch" "" "$(cat "$GH_LOG")"

# The highest tag is on an older commit and does not contain this one; a
# lower one does.
R=$(mkfixture not-highest)
MID=$(git -C "$R" rev-parse HEAD)
git -C "$R" -c commit.gpgsign=false commit -q --allow-empty -m newer
git -C "$R" tag v0.67.1-alpha
git -C "$R" push -q origin main refs/tags/v0.67.1-alpha
tagold "$R" v0.68.0
run_sha "$R" "$MID"
eq "contained by a lower tag only: exit 0" 0 "$RC"
has "contained by a lower tag only: names it" "v0.67.1-alpha" "$OUT"
eq "contained by a lower tag only: no tag pushed" "v0.67.1-alpha v0.68.0 " "$(remote_tags "$R")"
eq "contained by a lower tag only: no dispatch" "" "$(cat "$GH_LOG")"

# git failing to answer is not "no tag contains it".
R=$(mkfixture contains-error)
tagold "$R" v0.67.0-alpha
GIT_STUB="$FXROOT/git-contains-fails"
printf '#!/usr/bin/env bash\n[ "$1 $2" = "tag --contains" ] && exit 128\nexec git "$@"\n' >"$GIT_STUB"
chmod +x "$GIT_STUB"
: >"$R.gh.log"
OUT=$(cd "$R" && GIT="$GIT_STUB" GH_LOG="$R.gh.log" GH="$GH_STUB" \
	HEAD_SHA="$(git rev-parse HEAD)" bash "$SCRIPT" 2>&1)
RC=$?
eq "a git error: exit 1" 1 "$RC"
eq "a git error: no tag pushed" "v0.67.0-alpha " "$(remote_tags "$R")"
eq "a git error: no dispatch" "" "$(cat "$R.gh.log")"

section "refused when the next version is not above every sdk/go/ tag"

R=$(mkfixture sdk-ahead)
tagold "$R" v0.67.0-alpha sdk/go/v0.67.5-alpha
run "$R"
eq "exit 1" 1 "$RC"
has "names the sdk/go tag" "sdk/go/v0.67.5-alpha" "$OUT"
eq "no tag created" "" "$(git -C "$R" tag --points-at HEAD)"
eq "no tag pushed" "sdk/go/v0.67.5-alpha v0.67.0-alpha " "$(remote_tags "$R")"
eq "no dispatch" "" "$(cat "$GH_LOG")"

R=$(mkfixture sdk-equal)
tagold "$R" v0.67.0-alpha sdk/go/v0.67.1
run "$R"
eq "an equal sdk/go core is refused" 1 "$RC"

section "an existing tag is refused and never moved"

R=$(mkfixture exists-local)
tagold "$R" v0.67.0-alpha
git -C "$R" tag sdk/go/v0.67.1-alpha old
run "$R"
eq "exit 1" 1 "$RC"
has "says it exists" "sdk/go/v0.67.1-alpha already exists" "$OUT"
eq "no tag on HEAD" "" "$(git -C "$R" tag --points-at HEAD)"
eq "no dispatch" "" "$(cat "$GH_LOG")"

# Only on the remote: the local checks pass and the push itself refuses.
R=$(mkfixture exists-remote)
tagold "$R" v0.67.0-alpha
OLD=$(git -C "$R" rev-parse old)
git -C "$R" push -q origin "$OLD:refs/tags/v0.67.1-alpha"
run "$R"
eq "exit 1" 1 "$RC"
has "says the push was refused" "refused" "$OUT"
eq "remote tag not moved" "$OLD" "$(peeled "$R" v0.67.1-alpha)"
eq "atomic: sdk/go tag not pushed" "" "$(peeled "$R" sdk/go/v0.67.1-alpha)"
eq "no dispatch" "" "$(cat "$GH_LOG")"

section "run from a newer main checkout, an older HEAD_SHA on main is tagged"

R=$(mkfixture older-on-main)
tagold "$R" v0.67.0-alpha sdk/go/v0.67.0-alpha
MID=$(git -C "$R" rev-parse HEAD)
git -C "$R" -c commit.gpgsign=false commit -q --allow-empty -m newer
git -C "$R" push -q origin main
run_sha "$R" "$MID"
eq "exit 0" 0 "$RC"
eq "v0.67.1-alpha pushed on the older commit" "$MID" "$(peeled "$R" v0.67.1-alpha)"
eq "sdk/go/v0.67.1-alpha pushed on the older commit" "$MID" "$(peeled "$R" sdk/go/v0.67.1-alpha)"
eq "the newer HEAD is not tagged" "" "$(git -C "$R" tag --points-at HEAD)"
eq "release.yml dispatched once with the tag" \
	"workflow run release.yml --ref main -f tag=v0.67.1-alpha -f per_push=true" "$(cat "$GH_LOG")"

# The clone lacks origin/main: the script fetches that branch and tags.
R=$(mkfixture fetch-main)
tagold "$R" v0.67.0-alpha
git -C "$R" update-ref -d refs/remotes/origin/main
run "$R"
eq "origin/main fetched when missing: exit 0" 0 "$RC"
eq "origin/main fetched when missing: tagged" "v0.67.1-alpha" "$(git -C "$R" tag --points-at HEAD --list 'v*')"

section "a HEAD_SHA not on origin/main is refused"

R=$(mkfixture off-main)
tagold "$R" v0.67.0-alpha
git -C "$R" checkout -q -b side old
git -C "$R" -c commit.gpgsign=false commit -q --allow-empty -m side
SIDE=$(git -C "$R" rev-parse HEAD)
git -C "$R" checkout -q main
run_sha "$R" "$SIDE"
eq "exit 1" 1 "$RC"
has "says it is not on origin/main" "is not on origin/main" "$OUT"
eq "no tag created" "" "$(git -C "$R" tag --points-at "$SIDE")"
eq "no tag pushed" "v0.67.0-alpha " "$(remote_tags "$R")"
eq "no dispatch" "" "$(cat "$GH_LOG")"

section "inputs"

R=$(mkfixture no-tags)
run "$R"
eq "no v* tag: exit 1" 1 "$RC"
eq "no v* tag: no dispatch" "" "$(cat "$GH_LOG")"

R=$(mkfixture malformed)
tagold "$R" v9-garbage
run "$R"
eq "malformed highest tag: exit 1" 1 "$RC"

OUT=$(cd "$R" && GH="$GH_STUB" HEAD_SHA= bash "$SCRIPT" 2>&1)
RC=$?
eq "empty HEAD_SHA: exit 1" 1 "$RC"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

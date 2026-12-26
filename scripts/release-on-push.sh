#!/usr/bin/env bash
#
# release-on-push.sh -- tag one green push to main with the next -alpha
# version and dispatch the release workflow for it. Run by
# .github/workflows/release-on-push.yml after CI succeeds on a push to main;
# every input arrives as an environment variable, never interpolated into
# the workflow's shell text.
#
#	HEAD_SHA      REQUIRED. The commit CI passed on (workflow_run.head_sha).
#	              It is resolved with git rev-parse and never checked out:
#	              the workflow runs this script from main's own revision, so
#	              the logic that runs is main's, whatever commit is tagged.
#	REMOTE        Remote the tags are pushed to (default: origin).
#	DISPATCH_REF  Branch the release workflow is dispatched from (default: main).
#	GIT, GH       The git and gh commands (default: git, gh).
#	GH_TOKEN      Read by gh for the release question and the dispatch.
#	GITHUB_STEP_SUMMARY
#	              When set, the reason a run published nothing (1 and 2 below)
#	              is appended to this file.
#
# What it does, in order, stopping at the first refusal:
#
#	0. HEAD_SHA must be an ancestor of $REMOTE/$DISPATCH_REF (fetched, that
#	   branch only, when the clone lacks it): a commit not on main is never
#	   tagged.
#	1. A v* tag already points at HEAD_SHA: a hand-cut release owns this
#	   commit, or an earlier run of this script tagged it, so it is not
#	   tagged twice. Notice, exit 0, no tag, no dispatch. GitHub is asked
#	   (read-only) whether the tag has a release. When it has none, as after
#	   a run that failed between the tag push and the dispatch, the summary
#	   gives the command that dispatches it, with per_push=true only when the
#	   tag has this script's own annotation (5); any other tag is hand-cut
#	   and release.yml must check it in full. When GitHub does not answer,
#	   the summary says that this could not be checked and gives no command.
#	2. A v* tag on $REMOTE/$DISPATCH_REF contains HEAD_SHA: CI runs finish
#	   out of order, so a newer commit was tagged first and that tag already
#	   has this commit. A higher version on it would publish older code.
#	   Notice, exit 0, no tag, no dispatch. A tag whose commit is not on
#	   that branch does not count.
#	3. The next version is the highest v* tag, wherever it points (git's
#	   version sort with versionsort.suffix=-), with PATCH bumped and the
#	   -alpha suffix (v0.68.0-alpha -> v0.68.1-alpha, v0.68.0 -> v0.68.1-alpha).
#	4. That version must be strictly greater than every tag in every lockstep
#	   namespace with a module here ("" and sdk/go/), and taken in none.
#	5. Annotated tags v<next> and sdk/go/v<next> are created on HEAD_SHA and
#	   pushed atomically with an explicit refspec and no force: a tag that
#	   already exists on the remote fails the push and is never moved.
#	6. release.yml is dispatched with tag=v<next> per_push=true (a tag
#	   pushed with the workflow token starts no workflow by itself).
set -euo pipefail

GIT=${GIT:-git}
GH=${GH:-gh}
REMOTE=${REMOTE:-origin}
DISPATCH_REF=${DISPATCH_REF:-main}

# The lockstep namespaces with a module in this repository. xkey/ is a
# lockstep namespace of scripts/release-alpha.sh but has no module here.
TAG_NAMESPACES=("" "sdk/go/")

die() {
	printf 'release-on-push: %s\n' "$1" >&2
	exit 1
}

# summary appends one paragraph to the run's step summary, when there is one.
summary() {
	[ -n "${GITHUB_STEP_SUMMARY:-}" ] || return 0
	printf '%s\n\n' "$1" >>"$GITHUB_STEP_SUMMARY"
}

# tag_message prints the annotation this script gives tag $1.
tag_message() {
	printf '%s: green push to %s' "$1" "$DISPATCH_REF"
}

# made_here is true when this script made tag $1: an annotated tag with the
# script's own annotation. For a lightweight tag git answers with the commit's
# message, so the object type is compared too. A tag git cannot read is not
# known to be the script's, and counts as hand-cut.
made_here() {
	local found
	found=$($GIT for-each-ref --format='%(objecttype) %(contents:subject)' "refs/tags/$1") || return 1
	[ "$found" = "tag $(tag_message "$1")" ]
}

# dispatch_command prints the command that dispatches the release of tag $1.
# per_push=true is for the script's own tags only: with it release.yml does not
# hold the tag to VERSION, CHANGELOG and the pins, as it must a hand-cut one.
dispatch_command() {
	printf 'gh workflow run release.yml --ref %s -f tag=%s' "$DISPATCH_REF" "$1"
	if made_here "$1"; then
		printf ' -f per_push=true'
	fi
}

# release_state prints "published" when GitHub has a published release for tag
# $1 and "none" when it has none (a draft is not published). It fails when
# GitHub gives no answer, which is never "none": the GraphQL query answers a
# missing release with null and success, where REST answers 404 both for a
# missing release and for a repository the token cannot read. Read-only.
release_state() {
	local query filter state
	query="query(\$owner: String!, \$name: String!, \$tag: String!) { repository(owner: \$owner, name: \$name) { release(tagName: \$tag) { isDraft } } }"
	filter='.data.repository | if . == null then error("no repository in the answer") elif .release == null or .release.isDraft then "none" else "published" end'
	state=$($GH api graphql -F 'owner={owner}' -F 'name={repo}' -f "tag=$1" \
		-f "query=$query" --jq "$filter" </dev/null) || return 1
	case $state in
	published | none) printf '%s' "$state" ;;
	*) return 1 ;;
	esac
}

# parse_version prints "MAJOR MINOR PATCH" for vMAJOR.MINOR.PATCH with an
# optional -prerelease suffix, and fails for anything else.
parse_version() {
	[[ $1 =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$ ]] || return 1
	printf '%d %d %d' "$((10#${BASH_REMATCH[1]}))" "$((10#${BASH_REMATCH[2]}))" "$((10#${BASH_REMATCH[3]}))"
}

# core_gt is true when the MAJOR.MINOR.PATCH of $1 is strictly above that of
# $2. Equal cores are never "greater", whatever their suffixes: the next
# version is always a fresh PATCH, so a tag sharing its core means the
# version is taken or behind.
core_gt() {
	local a1 a2 a3 b1 b2 b3
	read -r a1 a2 a3 <<<"$(parse_version "$1")"
	read -r b1 b2 b3 <<<"$(parse_version "$2")"
	if ((a1 != b1)); then return $((a1 > b1 ? 0 : 1)); fi
	if ((a2 != b2)); then return $((a2 > b2 ? 0 : 1)); fi
	((a3 > b3))
}

[ -n "${HEAD_SHA:-}" ] || die "HEAD_SHA is not set"
SHA=$($GIT rev-parse --verify --quiet "${HEAD_SHA}^{commit}") ||
	die "HEAD_SHA '$HEAD_SHA' is not a commit in this clone"

# The checkout is main's revision, not HEAD_SHA, so nothing else guarantees
# HEAD_SHA is on main: refuse any commit that is not.
BRANCH_REF="refs/remotes/${REMOTE}/${DISPATCH_REF}"
if ! $GIT rev-parse --verify --quiet "${BRANCH_REF}^{commit}" >/dev/null; then
	$GIT fetch --quiet --no-tags "$REMOTE" "+refs/heads/${DISPATCH_REF}:${BRANCH_REF}" ||
		die "could not fetch ${DISPATCH_REF} from $REMOTE"
fi
$GIT merge-base --is-ancestor "$SHA" "$BRANCH_REF" ||
	die "$SHA is not on ${REMOTE}/${DISPATCH_REF}; only a commit on ${DISPATCH_REF} is tagged"

POINTING=$($GIT -c versionsort.suffix=- tag --points-at "$SHA" --list 'v*' --sort=-v:refname) ||
	die "could not list the tags on $SHA"
if [ -n "$POINTING" ]; then
	printf '::notice::release-on-push: %s is already tagged (%s); it is not tagged twice\n' \
		"$SHA" "${POINTING//$'\n'/, }"
	# One tag with a release is enough: the commit is released. Otherwise a tag
	# GitHub did not answer for decides, because it may have one.
	RELEASED=""
	UNKNOWN=""
	while IFS= read -r tag; do
		if ! STATE=$(release_state "$tag"); then
			UNKNOWN=${UNKNOWN:-$tag}
		elif [ "$STATE" = published ]; then
			RELEASED=$tag
			break
		fi
	done <<<"$POINTING"
	if [ -n "$RELEASED" ]; then
		summary "Nothing published: $SHA is already tagged (${POINTING//$'\n'/, }) and released in $RELEASED."
	elif [ -n "$UNKNOWN" ]; then
		printf '::warning::release-on-push: could not check whether %s has a release\n' "$UNKNOWN"
		summary "Nothing published: $SHA is already tagged (${POINTING//$'\n'/, })."
		summary "Whether $UNKNOWN has a release could not be checked: GitHub did not answer. Check it by hand: \`gh release view $UNKNOWN\`"
	else
		summary "Nothing published: $SHA is already tagged (${POINTING//$'\n'/, })."
		summary "${POINTING%%$'\n'*} has no release. Unless a release.yml run for it is still under way, dispatch it by hand: \`$(dispatch_command "${POINTING%%$'\n'*}")\`"
	fi
	exit 0
fi

# Any containing tag on the branch counts, hand-cut ones included and not only
# the highest: whichever of them has this commit, a new version on it would be
# a higher number with older code. A tag on a side branch (--merged leaves it
# out) is no release of the branch and holds nothing back here; the version
# choice below still reads every tag, so its version is never taken again.
CONTAINING=$($GIT tag --contains "$SHA" --merged "$BRANCH_REF" --list 'v*') ||
	die "could not list the tags that contain $SHA"
if [ -n "$CONTAINING" ]; then
	printf '::notice::release-on-push: %s is already contained in %s; nothing is published for it\n' \
		"$SHA" "${CONTAINING%%$'\n'*}"
	summary "Nothing published: $SHA is already contained in ${CONTAINING%%$'\n'*}."
	exit 0
fi

# The same order `make release-alpha` documents: versionsort.suffix=- sorts
# a pre-release below its final version.
SORTED=$($GIT -c versionsort.suffix=- tag --list 'v*' --sort=-v:refname)
HIGHEST=${SORTED%%$'\n'*}
[ -n "$HIGHEST" ] || die "no v* tag exists to bump from"
FIELDS=$(parse_version "$HIGHEST") ||
	die "the highest v* tag '$HIGHEST' is not a vX.Y.Z version"
read -r MAJOR MINOR PATCH <<<"$FIELDS"
NEXT="v${MAJOR}.${MINOR}.$((PATCH + 1))-alpha"

for ns in "${TAG_NAMESPACES[@]}"; do
	label=${ns:-root}
	if $GIT rev-parse --verify --quiet "refs/tags/${ns}${NEXT}" >/dev/null; then
		die "tag ${ns}${NEXT} already exists; it is never moved"
	fi
	while IFS= read -r tag; do
		[ -n "$tag" ] || continue
		v=${tag#"$ns"}
		parse_version "$v" >/dev/null || continue
		core_gt "$NEXT" "$v" ||
			die "$NEXT is not greater than ${tag} in the $label namespace"
	done < <($GIT tag --list "${ns}v*")
done

TAGS=()
for ns in "${TAG_NAMESPACES[@]}"; do
	$GIT tag -a -m "$(tag_message "${ns}${NEXT}")" "${ns}${NEXT}" "$SHA" ||
		die "could not create tag ${ns}${NEXT}"
	TAGS+=("refs/tags/${ns}${NEXT}:refs/tags/${ns}${NEXT}")
done

# Explicit refspecs, no --force, all or nothing: an existing remote tag
# refuses the push and nothing is published.
$GIT push --atomic "$REMOTE" "${TAGS[@]}" ||
	die "pushing ${TAGS[*]} to $REMOTE was refused; no tag was moved"
printf 'release-on-push: tagged %s with %s\n' "$SHA" "$NEXT"

$GH workflow run release.yml --ref "$DISPATCH_REF" -f "tag=$NEXT" -f per_push=true ||
	die "the tags are pushed but dispatching release.yml for $NEXT failed; dispatch it by hand: $(dispatch_command "$NEXT")"
printf 'release-on-push: dispatched release.yml for %s\n' "$NEXT"

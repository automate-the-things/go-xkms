#!/usr/bin/env bash
# integration-images-key.sh: print the content key of the Integration images
# (#2690), the hash of every input `make integration-images` builds from.
#
# The CI integration-images job keys its registry cache on it
# (scripts/ci-registry.sh handoff find/save): a merge queue group whose
# inputs equal an earlier run's reuses that run's images, and any input
# change gives a new key, so the job builds them again.
#
# The inputs are every tracked file of the checkout, as the index records it
# (mode, blob hash and path), except three trees no image build reads: docs/,
# .changelog/ and .github/ (the root .dockerignore drops docs/, .github/ and
# the .changelog *.md entries from the repository-root build context, and no
# other build context lies under them). That covers each Dockerfile, every
# build context, the compose files, the Makefile, scripts/ and go.mod/go.sum.
# An uncommitted or untracked change to them counts too, as for IT_CI_IMAGE.
# The build settings the workflow passes in are hashed as well: GO_BUILD_TAGS,
# APK_INDEX_SUM (the Alpine package index) and IT_IMAGE (itself
# content-addressed). Bump KEY_VERSION when the key's meaning changes.
set -euo pipefail

KEY_VERSION=1

die() {
  echo "integration-images-key: $*" >&2
  exit 1
}

git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "not inside a git work tree"
cd "$(git rev-parse --show-toplevel)"

pathspec=(. ':(exclude)docs' ':(exclude).changelog' ':(exclude).github')

{
  printf 'integration-images-key v%s\n' "$KEY_VERSION"
  printf 'GO_BUILD_TAGS=%s\n' "${GO_BUILD_TAGS:-}"
  printf 'APK_INDEX_SUM=%s\n' "${APK_INDEX_SUM:-}"
  printf 'IT_IMAGE=%s\n' "${IT_IMAGE:-}"
  git ls-files -s -z -- "${pathspec[@]}" | tr '\0' '\n'
  git diff HEAD --binary -- "${pathspec[@]}"
  git ls-files -oz --exclude-standard -- "${pathspec[@]}" | LC_ALL=C sort -z | xargs -0r sha256sum
} | sha256sum | cut -c1-32

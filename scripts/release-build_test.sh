#!/usr/bin/env bash
# Exercise the real release build on the native pure-Go leg.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

version=$(<VERSION)
commit=$(git rev-parse HEAD)
build_date=$(date -u -d "@$(git log -1 --format=%ct)" +%Y-%m-%dT%H:%M:%SZ)

TZ=UTC bash scripts/release-build.sh amd64 fips "$tmp/a"
(
    umask 077
    TZ=Pacific/Honolulu bash scripts/release-build.sh amd64 fips "$tmp/b"
)

for binary in xkmsctl xkmsd xkms-kubernetes-kms; do
    cmp "$tmp/a/$binary" "$tmp/b/$binary"
    metadata=$(go version -m "$tmp/a/$binary")
    [[ "$metadata" == *"-trimpath=true"* ]]
    [[ "$metadata" != *"vcs.revision="* ]]
    [[ "$metadata" != *"vcs.time="* ]]
done

cli_version=$("$tmp/a/xkmsctl" version)
[[ "$cli_version" == *"xkmsctl version $version"* ]]
[[ "$cli_version" == *"Git commit: $commit"* ]]
[[ "$cli_version" == *"Build date: $build_date"* ]]

server_version=$("$tmp/a/xkmsd" --version)
[[ "$server_version" == *"Version:    $version"* ]]
[[ "$server_version" == *"Git Commit: $commit"* ]]
[[ "$server_version" == *"Built:      $build_date"* ]]

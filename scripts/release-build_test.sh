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

# Reintroduce wall-clock stamping in a real CLI build and make sure the
# comparison rejects it, even though both builds use the same commit.
mkdir "$tmp/clock-a" "$tmp/clock-b"
name="xkmsctl-$version-linux-amd64"
build_clock_cli() {
    local output=$1 now
    now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFIPS140=v1.0.0 go build \
        -trimpath -buildvcs=false -tags=pkcs8,awskms,gcpkms,azurekv,vault,gms_pure_go \
        -ldflags="-X main.Version=$version -X main.GitCommit=$commit -X main.BuildDate=$now -s -w" \
        -o "$output/$name" ./cmd/xkmsctl
}
build_clock_cli "$tmp/clock-a"
sleep 1
build_clock_cli "$tmp/clock-b"
if result=$(bash scripts/repro-compare.sh "$tmp/clock-a" "$tmp/clock-b" 2>&1); then
    echo "Comparison accepted wall-clock stamps" >&2
    exit 1
fi
[[ "$result" == *"differing asset: $name"* ]]

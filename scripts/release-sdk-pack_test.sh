#!/usr/bin/env bash
# Rebuild the committed SDK in two different checkout paths and environments.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
root=$PWD
. scripts/tool-pins.sh
[[ "$(node --version)" == "$NODE_VERSION" ]]
[[ "$(npm --version)" == "$NPM_VERSION" ]]
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
version=$(<VERSION)
for leg in a b; do
    mkdir "$tmp/source-$leg"
    git archive HEAD sdk/ts | tar -xf - -C "$tmp/source-$leg"
    (
        cd "$tmp/source-$leg/sdk/ts"
        if [[ "$leg" == b ]]; then umask 077; export TZ=Pacific/Honolulu; else export TZ=UTC; fi
        export npm_config_cache="$tmp/npm-cache-$leg"
        bash "$root/scripts/release-sdk-pack.sh" "$version" "$tmp/$leg"
    )
done
bash scripts/repro-compare.sh "$tmp/a" "$tmp/b"

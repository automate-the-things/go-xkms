#!/usr/bin/env bash
# Run from sdk/ts in a disposable checkout.
set -euo pipefail
if [[ $# != 2 || -z "$1" || ! "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]+$ ]]; then
    echo "Usage: SOURCE_DATE_EPOCH=commit-time $0 version output-dir" >&2
    exit 2
fi
version=$1
output=$2
# npm pack preserves generated file permissions. Make the SDK readable
# and byte-identical under the two builders' different umasks.
umask 022
npm ci --ignore-scripts --no-audit --no-fund
npm pkg set "version=$version"
npm run build
mkdir -p "$output"
npm pack --pack-destination "$output"
cd "$output"
tgz="go-xkms-sdk-$version.tgz"
listing=$(tar -tzf "$tgz")
grep -qx 'package/dist/index.js' <<<"$listing"
packed=$(tar -xzOf "$tgz" package/package.json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).version))')
[[ "$packed" == "$version" ]]
sha256sum "$tgz" > "$tgz.sha256"

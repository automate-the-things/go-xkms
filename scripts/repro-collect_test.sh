#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
script="$PWD/scripts/repro-collect.sh"
# The workflow step that runs this test sets it for the real collection.
unset RELEASE_SOURCE
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
version=1.0.0
for leg in a b; do
    for arch in amd64 arm64; do
        for variant in standard fips; do
            dir="$tmp/repro-leg-$leg-$arch-$variant"
            mkdir -p "$dir/assets"
            printf '%s\n' "/checkout-$leg" "/home/builder-$leg" "builder-$leg" "host-$leg" > "$dir/builder.txt"
            suffix=
            [[ "$variant" != fips ]] || suffix=-fips
            for binary in xkmsctl xkmsd xkms-kubernetes-kms xkms-kubernetes-signer; do
                name="$binary-$version-linux-$arch$suffix"
                printf '\177ELF%s' "$name" > "$dir/assets/$name"
                (cd "$dir/assets"; sha256sum "$name" > "$name.sha256")
            done
        done
    done
    dir="$tmp/repro-leg-$leg-sdk/assets"
    mkdir -p "$dir"
    name="go-xkms-sdk-$version.tgz"
    printf 'sdk' > "$dir/$name"
    (cd "$dir"; sha256sum "$name" > "$name.sha256")
done

bash "$script" "$tmp" "$version" "$tmp/verified"
(cd "$tmp/verified"; sha256sum -c checksums.txt)
[[ -f "$tmp/verified/xkms-kubernetes-kms-$version-linux-arm64-fips" ]]
[[ -f "$tmp/verified/xkms-kubernetes-signer-$version-linux-arm64-fips" ]]

# A commit without the signer's directory has no signer assets. One that has
# it, or a source that is no source tree, must bring them.
mkdir -p "$tmp/old/cmd/xkmsd" "$tmp/new/cmd/xkms-kubernetes-signer" "$tmp/nosource" "$tmp/held"
if result=$(RELEASE_SOURCE="$tmp/old" bash "$script" "$tmp" "$version" "$tmp/refused" 2>&1); then
    echo "Accepted a signer the commit does not have" >&2
    exit 1
fi
[[ "$result" == *"unexpected asset xkms-kubernetes-signer-$version-linux-amd64"* ]]
for dir in "$tmp"/repro-leg-*-*-*/assets; do
    leg=${dir%/assets}
    mkdir "$tmp/held/${leg##*/}"
    mv "$dir"/xkms-kubernetes-signer-* "$tmp/held/${leg##*/}/"
done
RELEASE_SOURCE="$tmp/old" bash "$script" "$tmp" "$version" "$tmp/verified-old"
[[ -f "$tmp/verified-old/xkms-kubernetes-kms-$version-linux-arm64-fips" ]]
for source in "" "$tmp/new" "$tmp/nosource"; do
    if result=$(RELEASE_SOURCE="$source" bash "$script" "$tmp" "$version" "$tmp/refused" 2>&1); then
        echo "Accepted a missing signer with RELEASE_SOURCE='$source'" >&2
        exit 1
    fi
    [[ "$result" == *"missing regular asset xkms-kubernetes-signer-$version-linux-amd64"* ]]
done
for dir in "$tmp"/held/*; do
    mv "$dir"/* "$tmp/${dir##*/}/assets/"
done

asset="$tmp/repro-leg-b-amd64-standard/assets/xkmsctl-$version-linux-amd64"
mv "$asset" "$tmp/missing"
if result=$(bash "$script" "$tmp" "$version" "$tmp/verified" 2>&1); then
    echo "Accepted missing asset" >&2
    exit 1
fi
[[ "$result" == *"${asset##*/}"* ]]
mv "$tmp/missing" "$asset"

extra="$tmp/repro-leg-b-amd64-fips/assets/unexpected"
printf 'extra' > "$extra"
if result=$(bash "$script" "$tmp" "$version" "$tmp/verified" 2>&1); then
    echo "Accepted extra asset" >&2
    exit 1
fi
[[ "$result" == *"unexpected asset unexpected"* ]]
rm "$extra"

sidecar="$asset.sha256"
cp "$sidecar" "$tmp/checksum"
(cd "$(dirname "$asset")"; sha256sum "xkmsd-$version-linux-amd64" > "${sidecar##*/}")
if result=$(bash "$script" "$tmp" "$version" "$tmp/verified" 2>&1); then
    echo "Accepted a checksum for the wrong file" >&2
    exit 1
fi
[[ "$result" == *"incorrect checksum: ${sidecar##*/}"* ]]
mv "$tmp/checksum" "$sidecar"

printf 'changed' >> "$asset"
(cd "$(dirname "$asset")"; sha256sum "${asset##*/}" > "${asset##*/}.sha256")
if result=$(bash "$script" "$tmp" "$version" "$tmp/verified" 2>&1); then
    echo "Accepted differing asset" >&2
    exit 1
fi
[[ "$result" == *"differing asset: ${asset##*/}"* ]]

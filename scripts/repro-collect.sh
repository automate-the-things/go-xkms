#!/usr/bin/env bash
# Verify both complete release matrices, produce and compare master checksums,
# and leave leg A in the requested output directory for publication.
# RELEASE_SOURCE, when set, is a checkout of the released commit:
# xkms-kubernetes-signer is not expected when its cmd/ lacks that binary's
# directory. Unset, or without cmd/, it excuses nothing.
set -euo pipefail
shopt -s nullglob dotglob
if [[ $# != 3 || -z "$2" || "$2" == */* ]]; then
    echo "Usage: $0 downloaded-artifacts version output-directory" >&2
    exit 2
fi
root=$1
version=$2
output=$3
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
markers=()
binaries=(xkmsctl xkmsd xkms-kubernetes-kms)
if [[ -n "${RELEASE_SOURCE:-}" && -d "$RELEASE_SOURCE/cmd" && ! -d "$RELEASE_SOURCE/cmd/xkms-kubernetes-signer" ]]; then
    echo "not expecting xkms-kubernetes-signer: the released commit has no cmd/xkms-kubernetes-signer"
else
    binaries+=(xkms-kubernetes-signer)
fi

collect() {
    local artifact=$1 destination=$2
    shift 2
    local files=("$artifact/assets/"*)
    local name file found failed=0
    for name in "$@"; do
        if [[ ! -f "$artifact/assets/$name" || -L "$artifact/assets/$name" ]]; then
            echo "$artifact: missing regular asset $name" >&2
            failed=1
        else
            cp "$artifact/assets/$name" "$destination/$name"
        fi
    done
    for file in "${files[@]}"; do
        found=0
        for name in "$@"; do
            if [[ "${file##*/}" == "$name" ]]; then found=1; break; fi
        done
        if [[ "$found" == 0 ]]; then
            echo "$artifact: unexpected asset ${file##*/}" >&2
            failed=1
        fi
    done
    return "$failed"
}

for leg in a b; do
    mkdir "$work/$leg"
    for arch in amd64 arm64; do
        for variant in standard fips; do
            suffix=
            [[ "$variant" != fips ]] || suffix=-fips
            artifact="$root/repro-leg-$leg-$arch-$variant"
            names=()
            for binary in "${binaries[@]}"; do
                name="$binary-$version-linux-$arch$suffix"
                names+=("$name" "$name.sha256")
            done
            collect "$artifact" "$work/$leg" "${names[@]}"
            mapfile -t builder < "$artifact/builder.txt"
            if [[ ${#builder[@]} != 4 ]]; then
                echo "$artifact: expected four builder strings" >&2
                exit 1
            fi
            for marker in "${builder[@]}"; do
                markers+=(--forbid "$marker")
            done
        done
    done
    sdk="go-xkms-sdk-$version.tgz"
    collect "$root/repro-leg-$leg-sdk" "$work/$leg" "$sdk" "$sdk.sha256"
    (
        cd "$work/$leg"
        for sidecar in *.sha256; do
            expected=$(sha256sum -- "${sidecar%.sha256}")
            if ! cmp -s "$sidecar" <(printf '%s\n' "$expected"); then
                echo "incorrect checksum: $sidecar" >&2
                exit 1
            fi
        done
        LC_ALL=C sort -k2 -- *.sha256 > checksums.txt
        sha256sum -c checksums.txt
    )
done

bash "$script_dir/repro-compare.sh" "$work/a" "$work/b" "${markers[@]}"
mkdir -p "$output"
cp "$work/a/"* "$output/"

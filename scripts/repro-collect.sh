#!/usr/bin/env bash
# Verify both complete release matrices, produce and compare master checksums,
# and leave leg A in the requested output directory for publication.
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

collect() {
    local artifact=$1 destination=$2
    shift 2
    local files=("$artifact/assets/"*)
    local name
    for name in "$@"; do
        if [[ ! -f "$artifact/assets/$name" || -L "$artifact/assets/$name" ]]; then
            echo "$artifact: missing regular asset $name" >&2
            return 1
        fi
        cp "$artifact/assets/$name" "$destination/$name"
    done
    if [[ ${#files[@]} != $# ]]; then
        for file in "${files[@]}"; do
            if [[ ! -f "$destination/${file##*/}" ]]; then
                echo "$artifact: unexpected asset ${file##*/}" >&2
            fi
        done
        return 1
    fi
}

for leg in a b; do
    mkdir "$work/$leg"
    for arch in amd64 arm64; do
        for variant in standard fips; do
            suffix=
            [[ "$variant" != fips ]] || suffix=-fips
            artifact="$root/repro-leg-$leg-$arch-$variant"
            names=()
            for binary in xkmsctl xkmsd xkms-kubernetes-kms; do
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
        LC_ALL=C sort -k2 -- *.sha256 > checksums.txt
        sha256sum -c checksums.txt
    )
done

bash "$script_dir/repro-compare.sh" "$work/a" "$work/b" "${markers[@]}"
mkdir -p "$output"
cp "$work/a/"* "$output/"

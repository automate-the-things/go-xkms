#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/a" "$tmp/b"
compare=("$PWD/scripts/repro-compare.sh" "$tmp/a" "$tmp/b")

printf 'same bytes' > "$tmp/a/sdk.tgz"
cp "$tmp/a/sdk.tgz" "$tmp/b/sdk.tgz"
bash "${compare[@]}"

expect_failure() {
    local result
    if result=$(bash "${compare[@]}" "$@" 2>&1); then
        echo "Expected comparison to fail" >&2
        exit 1
    fi
    printf '%s\n' "$result"
}

printf 'changed byte' > "$tmp/b/sdk.tgz"
printf 'missing' > "$tmp/a/missing asset"
printf 'extra' > "$tmp/b/extra.sha256"
result=$(expect_failure)
[[ "$result" == *"sdk.tgz"* ]]
[[ "$result" == *"missing asset"* ]]
[[ "$result" == *"extra.sha256"* ]]

cp "$tmp/a/sdk.tgz" "$tmp/b/sdk.tgz"
rm "$tmp/a/missing asset" "$tmp/b/extra.sha256"
for marker in /workspace/unique-checkout /home/unique-builder unique-user unique-host; do
    printf '\177ELF%s' "$marker" > "$tmp/a/xkmsctl"
    cp "$tmp/a/xkmsctl" "$tmp/b/xkmsctl"
    result=$(expect_failure --forbid "$marker")
    [[ "$result" == *"xkmsctl"* ]]
    [[ "$result" == *"$marker"* ]]
done

# The paths of the image build stages and the Go toolchain are refused without
# being named, by the image scan's own rules.
for path in /build/cmd/leak.go /root/go/leak.go /usr/local/go/src/leak.go /home/any/go/pkg/mod/leak.go; do
    printf '\177ELFclean%s' "$path" > "$tmp/a/xkmsctl"
    cp "$tmp/a/xkmsctl" "$tmp/b/xkmsctl"
    result=$(expect_failure)
    [[ "$result" == *"$tmp/a/xkmsctl: contains builder string"* ]]
    [[ "$result" == *"$tmp/b/xkmsctl: contains builder string"* ]]
done
printf '\177ELF\0go/build/build.go\0/pki/root/sign-self-issued' > "$tmp/a/xkmsctl"
cp "$tmp/a/xkmsctl" "$tmp/b/xkmsctl"
bash "${compare[@]}"

rm "$tmp/a/xkmsctl" "$tmp/b/xkmsctl"
ln -s sdk.tgz "$tmp/b/link"
result=$(expect_failure)
[[ "$result" == *"link"* ]]
rm "$tmp/b/link"

result=$(expect_failure --forbid "")
[[ "$result" == *"empty"* ]]
rm "$tmp/a/sdk.tgz" "$tmp/b/sdk.tgz"
result=$(expect_failure)
[[ "$result" == *"empty"* ]]

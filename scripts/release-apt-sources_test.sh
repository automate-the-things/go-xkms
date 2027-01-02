#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
a=$(TZ=UTC sh scripts/release-apt-sources.sh 1704067200)
b=$(TZ=Pacific/Honolulu sh scripts/release-apt-sources.sh 1704067200)
[[ "$a" == "$b" ]]
[[ "$a" == *"https://snapshot.debian.org/archive/debian/20240101T000000Z/"* ]]
[[ "$a" == *"https://snapshot.debian.org/archive/debian-security/20240101T000000Z/"* ]]
[[ "$a" == *"Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg"* ]]
[[ "$a" == *"Check-Valid-Until: no"* ]]
if sh scripts/release-apt-sources.sh invalid >/dev/null 2>&1; then
    echo "Accepted invalid source date" >&2
    exit 1
fi

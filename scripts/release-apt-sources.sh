#!/bin/sh
# Emit signed Debian sources at a commit's timestamp. Historical snapshots
# deliberately lack a current Valid-Until date; archive signatures still
# have to validate against the Debian keyring.
set -eu
if [ "$#" -ne 1 ]; then
    echo "Usage: $0 source-date-epoch" >&2
    exit 2
fi
case "$1" in
    ''|*[!0-9]*) echo "Invalid source-date-epoch: $1" >&2; exit 2 ;;
esac
timestamp=$(date -u -d "@$1" +%Y%m%dT%H%M%SZ)
printf '%s\n' \
    "Types: deb" \
    "URIs: https://snapshot.debian.org/archive/debian/$timestamp/" \
    "Suites: bookworm bookworm-updates" \
    "Components: main" \
    "Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg" \
    "Check-Valid-Until: no" \
    "" \
    "Types: deb" \
    "URIs: https://snapshot.debian.org/archive/debian-security/$timestamp/" \
    "Suites: bookworm-security" \
    "Components: main" \
    "Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg" \
    "Check-Valid-Until: no"

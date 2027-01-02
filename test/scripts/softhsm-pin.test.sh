#!/usr/bin/env bash
#
# Tests for the SoftHSM pin (go-xkms#1418).
#
# scripts/build-softhsm.sh is the one place SoftHSM's version and archive
# checksum are pinned. These tests prove the script refuses an archive that
# does not hash to the pin before anything is extracted or built, and that no
# image, compose file, workflow or script in the repository installs the
# distribution's SoftHSM package (2.6.1, which answers an AES-GCM tag mismatch
# with the ambiguous CKR_GENERAL_ERROR) instead of building the pinned
# release. Nothing here downloads or compiles SoftHSM; every image build does
# that, and the PKCS#11 suites run against the result.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/build-softhsm.sh"
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { [ "$2" = "$3" ] && ok "$1" || no "$1" "$2" "$3"; }
section() { printf '\n%s\n' "$1"; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# A PATH whose tar, make and curl only record that they were called, so a
# test can prove the script stopped before extracting, building or fetching.
FAKEBIN="$WORK/bin"
mkdir -p "$FAKEBIN"
for tool in tar make curl wget; do
	cat >"$FAKEBIN/$tool" <<EOF
#!/bin/sh
echo "$tool" >>"$WORK/called"
exit 0
EOF
	chmod +x "$FAKEBIN/$tool"
done

pinned=$(sed -n 's/^SOFTHSM_SHA256=//p' "$SCRIPT")
version=$(sed -n 's/^SOFTHSM_VERSION=//p' "$SCRIPT")

# is_sha256 VALUE -- exactly 64 lowercase hex digits, nothing else.
is_sha256() { [[ "$1" =~ ^[0-9a-f]{64}$ ]]; }

section "the pin"
eq "the pinned version is at least 2.7.0" "2.7.0" "$(printf '%s\n2.7.0\n' "$version" | sort -V | head -1)"
if is_sha256 "$pinned"; then ok "the pinned checksum is a SHA-256 digest"; else no "the pinned checksum is a SHA-256 digest" "64 hex digits" "$pinned"; fi
if is_sha256 "${pinned:0:4}z${pinned:5}"; then no "a non-hex digit anywhere is not a digest" "rejected" "accepted"; else ok "a non-hex digit anywhere is not a digest"; fi
if is_sha256 "${pinned}0"; then no "a 65-digit value is not a digest" "rejected" "accepted"; else ok "a 65-digit value is not a digest"; fi

section "an archive that does not match the pin is refused before anything runs"
printf 'not the SoftHSM release\n' >"$WORK/bogus.tar.gz"
: >"$WORK/called"
out=$(PATH="$FAKEBIN:$PATH" SOFTHSM_ARCHIVE="$WORK/bogus.tar.gz" sh "$SCRIPT" 2>&1)
rc=$?
eq "exit 1" 1 "$rc"
case "$out" in
*"pinned ${pinned}"*) ok "the error names the pinned checksum" ;;
*) no "the error names the pinned checksum" "pinned ${pinned}" "$out" ;;
esac
eq "nothing was fetched, extracted or built" "" "$(cat "$WORK/called")"

section "the download retries every HTTP error and falls back to codeload"
# A PATH whose curl records each call's arguments, refuses the github.com
# archive URL as an HTTP error (exit 22) and serves a bogus body from any
# other URL; tar, make and wget only record that they were called.
FETCHBIN="$WORK/fetchbin"
mkdir -p "$FETCHBIN"
cp "$FAKEBIN/tar" "$FAKEBIN/make" "$FAKEBIN/wget" "$FETCHBIN/"
cat >"$FETCHBIN/curl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$CURL_LOG"
out=""
url=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	-o) out=$2; shift ;;
	http*) url=$1 ;;
	esac
	shift
done
case "$url" in
*github.com/softhsm/SoftHSMv2/archive/*) exit 22 ;;
esac
printf 'not the SoftHSM release\n' >"$out"
EOF
chmod +x "$FETCHBIN/curl"
export CURL_LOG="$WORK/curl-args"
: >"$CURL_LOG"
: >"$WORK/called"
out=$(PATH="$FETCHBIN:$PATH" sh "$SCRIPT" 2>&1)
rc=$?
first=$(sed -n 1p "$CURL_LOG")
second=$(sed -n 2p "$CURL_LOG")
case " $first " in
*" --retry-all-errors "*) ok "curl retries on any HTTP error" ;;
*) no "curl retries on any HTTP error" "--retry-all-errors" "$first" ;;
esac
retries=$(printf '%s\n' "$first" | sed -n 's/.*--retry \([0-9][0-9]*\).*/\1/p')
if [ -n "$retries" ] && [ "$retries" -ge 3 ]; then ok "curl retries at least 3 times"; else no "curl retries at least 3 times" "--retry >= 3" "$first"; fi
case "$first" in
*"https://github.com/softhsm/SoftHSMv2/archive/refs/tags/${version}.tar.gz"*) ok "the first fetch is the github.com archive" ;;
*) no "the first fetch is the github.com archive" "github.com archive URL" "$first" ;;
esac
case "$second" in
*"https://codeload.github.com/softhsm/SoftHSMv2/tar.gz/refs/tags/${version}"*) ok "a failed first fetch falls back to codeload" ;;
*) no "a failed first fetch falls back to codeload" "codeload URL" "$second" ;;
esac
eq "a bogus fallback archive exits 1" 1 "$rc"
case "$out" in
*"pinned ${pinned}"*) ok "the fallback archive is held to the pinned checksum" ;;
*) no "the fallback archive is held to the pinned checksum" "pinned ${pinned}" "$out" ;;
esac
eq "nothing was extracted or built from the fallback" "" "$(cat "$WORK/called")"

section "SOFTHSM_ARCHIVE skips every download"
: >"$CURL_LOG"
: >"$WORK/called"
PATH="$FETCHBIN:$PATH" SOFTHSM_ARCHIVE="$WORK/bogus.tar.gz" sh "$SCRIPT" >/dev/null 2>&1
eq "curl is never called" "" "$(cat "$CURL_LOG")"
eq "wget is never called" "" "$(cat "$WORK/called")"

section "without curl, wget falls back to codeload and is held to the pin"
# An isolated PATH with no curl: only the tools the script needs up to the
# checksum check, a wget that records each call's arguments, refuses the
# github.com archive URL (exit 8, a server error) and serves a bogus body from
# any other URL, and tar and make that only record that they were called.
WGETBIN="$WORK/wgetbin"
mkdir -p "$WGETBIN"
for tool in mktemp rm cp sha256sum cut cat nproc; do
	if p=$(command -v "$tool"); then ln -s "$p" "$WGETBIN/$tool"; fi
done
cp "$FAKEBIN/tar" "$FAKEBIN/make" "$WGETBIN/"
cat >"$WGETBIN/wget" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$WGET_LOG"
out=""
url=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	-O) out=$2; shift ;;
	http*) url=$1 ;;
	esac
	shift
done
case "$url" in
*github.com/softhsm/SoftHSMv2/archive/*) exit 8 ;;
esac
printf 'not the SoftHSM release\n' >"$out"
EOF
chmod +x "$WGETBIN/wget"
export WGET_LOG="$WORK/wget-args"
: >"$WGET_LOG"
: >"$WORK/called"
shbin=$(command -v sh)
out=$(PATH="$WGETBIN" "$shbin" "$SCRIPT" 2>&1)
rc=$?
first=$(sed -n 1p "$WGET_LOG")
second=$(sed -n 2p "$WGET_LOG")
eq "the isolated PATH has no curl" "" "$(PATH="$WGETBIN" command -v curl)"
case "$first" in
*"https://github.com/softhsm/SoftHSMv2/archive/refs/tags/${version}.tar.gz"*) ok "wget first fetches the github.com archive" ;;
*) no "wget first fetches the github.com archive" "github.com archive URL" "$first" ;;
esac
case "$second" in
*"https://codeload.github.com/softhsm/SoftHSMv2/tar.gz/refs/tags/${version}"*) ok "a failed wget fetch falls back to codeload" ;;
*) no "a failed wget fetch falls back to codeload" "codeload URL" "$second" ;;
esac
eq "a bogus wget fallback archive exits 1" 1 "$rc"
case "$out" in
*"pinned ${pinned}"*) ok "the wget fallback archive is held to the pinned checksum" ;;
*) no "the wget fallback archive is held to the pinned checksum" "pinned ${pinned}" "$out" ;;
esac
eq "nothing was extracted or built from the wget fallback" "" "$(cat "$WORK/called")"

section "the random staging directory is mapped out of every build"
# A PATH that gets past the pin without the release: sha256sum accepts any
# archive, tar lays out a source tree whose configure records its directory and
# compiler flags, and make installs a softhsm2-util that reports the version.
BUILDBIN="$WORK/buildbin"
mkdir -p "$BUILDBIN"
printf '#!/bin/sh\nexit 0\n' >"$BUILDBIN/sha256sum"
cat >"$BUILDBIN/tar" <<'EOF'
#!/bin/sh
while [ "$#" -gt 0 ]; do
	if [ "$1" = -C ]; then dir=$2; fi
	shift
done
src="$dir/SoftHSMv2-$FAKE_VERSION"
mkdir -p "$src"
: >"$src/autogen.sh"
cat >"$src/configure" <<'EOS'
#!/bin/sh
printf '%s\n' "${PWD%/*}" "${CFLAGS-}" "${CXXFLAGS-}" >"$CONFIGURE_LOG"
EOS
chmod +x "$src/configure"
EOF
cat >"$BUILDBIN/make" <<'EOF'
#!/bin/sh
for arg in "$@"; do
	case "$arg" in
	DESTDIR=*)
		mkdir -p "${arg#DESTDIR=}/usr/bin"
		printf '#!/bin/sh\necho %s\n' "$FAKE_VERSION" >"${arg#DESTDIR=}/usr/bin/softhsm2-util"
		chmod +x "${arg#DESTDIR=}/usr/bin/softhsm2-util"
		;;
	esac
done
EOF
chmod +x "$BUILDBIN/sha256sum" "$BUILDBIN/tar" "$BUILDBIN/make"
export CONFIGURE_LOG="$WORK/configure-env"

# mapped NAME CFLAGS CXXFLAGS [VAR=VALUE...] -- the script builds with the
# given environment, and configure gets those flags and the prefix map.
mapped() {
	local name=$1 cflags=$2 cxxflags=$3 out rc dir
	shift 3
	: >"$CONFIGURE_LOG"
	out=$(env -u SOURCE_DATE_EPOCH -u CFLAGS -u CXXFLAGS "$@" PATH="$BUILDBIN:$PATH" FAKE_VERSION="$version" \
		DESTDIR="$WORK/stage" SOFTHSM_ARCHIVE="$WORK/bogus.tar.gz" sh "$SCRIPT" 2>&1)
	rc=$?
	eq "$name: the stand-in build succeeds" "0" "$rc${out##*installed under "$WORK/stage/usr"}"
	dir=$(sed -n 1p "$CONFIGURE_LOG")
	if [ -n "$dir" ]; then ok "$name: configure ran in a staging directory"; else no "$name: configure ran in a staging directory" "a directory" "none"; fi
	eq "$name: CFLAGS" "$cflags -ffile-prefix-map=$dir=/usr/src" "$(sed -n 2p "$CONFIGURE_LOG")"
	eq "$name: CXXFLAGS" "$cxxflags -ffile-prefix-map=$dir=/usr/src" "$(sed -n 3p "$CONFIGURE_LOG")"
}
mapped "without SOURCE_DATE_EPOCH" "-g -O2" "-g -O2"
mapped "with SOURCE_DATE_EPOCH" "-g -O2" "-g -O2" SOURCE_DATE_EPOCH=1
mapped "with the caller's flags" "-O1" "-O3" CFLAGS=-O1 CXXFLAGS=-O3

section "usage"
out=$(sh "$SCRIPT" /usr /extra 2>&1)
rc=$?
eq "two arguments is usage, exit 2" 2 "$rc"

section "no distribution SoftHSM package is installed anywhere"
# A package token: softhsm2, libsofthsm2 or libsofthsm2-dev, optionally with
# an :arch suffix, standing alone (softhsm2-util, softhsm2.conf and paths do
# not match). Comment lines are ignored.
pkg='(^|[[:space:]"'\''=])(lib)?softhsm2(-dev)?(:[a-z0-9]+)?([[:space:]\\"'\'']|$)'
hits=$(cd "$ROOT" && git ls-files -- 'Dockerfile*' '*/Dockerfile*' '*.yml' '*.yaml' '*.sh' 'Makefile' '*/Makefile' |
	grep -v '^test/scripts/softhsm-pin.test.sh$' |
	while read -r f; do
		grep -nE "$pkg" "$f" | grep -vE '^[0-9]+:[[:space:]]*#' | sed "s|^|$f:|"
	done)
eq "no install names softhsm2/libsofthsm2" "" "$hits"

# Alpine's and other distributions' package is plain "softhsm", a word that
# also names users, groups and directories, so it is only an install when it
# is a package token in a package-manager command. Continuation lines are
# joined first, so a package on its own line of a multi-line RUN is caught.
installs='(apk add|apt-get install|apt install|dnf install|yum install|apt-deps\.sh|EXTRA_APT_PACKAGES)'
alpine='(^|[[:space:]"'\''=])softhsm(-dev)?([[:space:]\\"'\'']|$)'
hits=$(cd "$ROOT" && git ls-files -- 'Dockerfile*' '*/Dockerfile*' '*.yml' '*.yaml' '*.sh' 'Makefile' '*/Makefile' |
	grep -v '^test/scripts/softhsm-pin.test.sh$' |
	while read -r f; do
		awk '/^[[:space:]]*#/ { next } { line = line $0 } /\\$/ { sub(/\\$/, " ", line); next } { print FILENAME ": " line; line = "" }' "$f"
	done | grep -E "$installs" | grep -E "$alpine")
eq "no package manager installs softhsm" "" "$hits"

section "every image that carries SoftHSM builds the pinned release"
missing=$(cd "$ROOT" && git ls-files -- 'Dockerfile*' '*/Dockerfile*' |
	while read -r f; do
		if grep -vE '^[[:space:]]*#' "$f" | grep -qi 'softhsm' && ! grep -q 'build-softhsm.sh' "$f"; then
			echo "$f"
		fi
	done)
eq "no Dockerfile uses SoftHSM without scripts/build-softhsm.sh" "" "$missing"

section "every workflow that initializes a token builds the pinned release"
# A workflow that runs its commands in the toolchain image
# (scripts/in-toolchain-image.sh) gets SoftHSM from that image, which the
# Dockerfile check above holds to the pin.
missing=$(cd "$ROOT" && git ls-files -- '.github/workflows/*.yml' |
	while read -r f; do
		if grep -q 'softhsm2-util' "$f" && ! grep -qE 'scripts/(build-softhsm|in-toolchain-image)\.sh' "$f"; then
			echo "$f"
		fi
	done)
eq "no workflow runs softhsm2-util outside the pinned release" "" "$missing"

section "every curl fetch of the toolchain and integration images retries any HTTP error"
# The toolchain and integration images (ci-registry.sh builds them on a PR
# runner when main has not published the content tag) are built from the
# devcontainer Dockerfile. A fetch there without --retry-all-errors fails the
# whole image on one refused request, as the SoftHSM fetch did (DS-10777).
DEVCONTAINER="$ROOT/build/docker/devcontainer/Dockerfile"
fetches=$(grep -vE '^[[:space:]]*#' "$DEVCONTAINER" | grep -E 'curl -[a-zA-Z]*f[a-zA-Z]* ')
if [ -n "$fetches" ]; then ok "the devcontainer Dockerfile has curl fetches to check"; else no "the devcontainer Dockerfile has curl fetches to check" "curl -f... lines" "none"; fi
bare=$(printf '%s\n' "$fetches" | grep -v -e '--retry-all-errors')
eq "every curl fetch retries on any HTTP error" "" "$bare"
few=$(printf '%s\n' "$fetches" | while read -r line; do
	n=$(printf '%s\n' "$line" | sed -n 's/.*--retry \([0-9][0-9]*\).*/\1/p')
	if [ -z "$n" ] || [ "$n" -lt 3 ]; then printf '%s\n' "$line"; fi
done)
eq "every curl fetch retries at least 3 times" "" "$few"

printf '\npassed %d, failed %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

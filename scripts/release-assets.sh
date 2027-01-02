#!/usr/bin/env bash
#
# release-assets.sh — the release workflow's view of a GitHub or Gitea release's assets.
#
# Usage:
#	scripts/release-assets.sh list
#	scripts/release-assets.sh expected        VERSION
#	scripts/release-assets.sh sdk             VERSION
#	scripts/release-assets.sh sboms           VERSION modules|all
#	scripts/release-assets.sh hashed          VERSION
#	scripts/release-assets.sh verify          VERSION [NAME...]
#	scripts/release-assets.sh verify-complete VERSION [NAME...]
#	scripts/release-assets.sh verify-hashes   VERSION
#	scripts/release-assets.sh verify-images   VERSION IMAGE...
#	scripts/release-assets.sh download        DIR [GLOB]
#	scripts/release-assets.sh upload          FILE...
#
# Environment (all required except DRY_RUN and PER_PUSH;
# nothing else is read; verify-images reads only PER_PUSH):
#	RELEASE_API   API root (github.api_url): https://api.github.com on GitHub,
#	              e.g. http://forge.example.invalid/api/v1 on Gitea
#	RELEASE_REPO  owner/repo (github.repository)
#	RELEASE_TAG   the tag whose release is addressed, e.g. v0.11.0-alpha
#	RELEASE_TOKEN a token allowed to read and write that release's assets
#	DRY_RUN       when 1, upload prints its decisions and changes nothing
#	PER_PUSH      when true, the repair command verify-images prints carries
#	              per_push=true, as release.yml needs for a per-push tag
# The forge and the upload root are derived from RELEASE_API: the root
# https://api.github.com is GitHub (uploads to https://uploads.github.com),
# every other root is a Gitea (uploads under RELEASE_API).
#
# Why this exists (#447). The generic release action deletes an existing asset
# and re-uploads it, and Gitea answers the re-upload with 404, so a workflow
# re-run failed on every leg that had ALREADY succeeded while succeeding on
# the leg that had flaked. One flaked matrix leg therefore cost a release its
# master checksums for good, because a tag cannot be re-cut. Here an upload is
# idempotent: an asset that is already present with the same SHA-256 is left
# alone, one with a different digest is replaced, one that is absent is added.
# `verify` states the complete asset set the build matrix produces, so the
# checksums job can fail on what is genuinely missing rather than on how many
# runs it took to get there.
#
# Every command is a closed question against the release as it IS, read
# through the API, never against what this run happens to have built.
set -euo pipefail

usage() { sed -n '3,30p' "$0" >&2; exit 2; }

need_env() {
	local v
	for v in RELEASE_API RELEASE_REPO RELEASE_TAG RELEASE_TOKEN; do
		if [ -z "${!v:-}" ]; then
			echo "release-assets: $v is not set" >&2
			exit 2
		fi
	done
	release_forge
}

# release_forge sets FORGE to github or gitea, and upload_root to where
# GitHub takes uploads, from RELEASE_API alone, by the rule release-alpha.sh's
# forge_repo_url / forge_api_url apply: GitHub is github.com (whose API host
# is api.github.com), every other host is a Gitea. No environment variable
# overrides either.
FORGE=
upload_root=
release_forge() {
	local host
	host=${RELEASE_API#*://}
	host=${host%%/*}
	host=${host##*@}
	host=${host%%:*}
	if [[ $host == api.github.com ]]; then
		FORGE=github
		upload_root=https://uploads.github.com
	else
		FORGE=gitea
		upload_root=$RELEASE_API
	fi
}

api() {
	# api METHOD PATH [curl args...] — authenticated call against RELEASE_API.
	local method="$1" path="$2"; shift 2
	curl -sS --fail-with-body -X "$method" \
		-H "Authorization: token ${RELEASE_TOKEN}" \
		"${RELEASE_API}${path}" "$@"
}

release_json() {
	api GET "/repos/${RELEASE_REPO}/releases/tags/${RELEASE_TAG}"
}

# release_assets prints one line per asset: id TAB name TAB size TAB url
release_assets() {
	release_json | python3 -c '
import json, sys
r = json.load(sys.stdin)
for a in sorted(r.get("assets", []), key=lambda a: a["name"]):
    print("\t".join(str(a[k]) for k in ("id", "name", "size", "browser_download_url")))
'
}

release_id() {
	release_json | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])'
}

# SIGNER_SINCE — the first version whose release has xkms-kubernetes-signer.
# release.yml repairs an older tag with the current copy of this script, so
# the versions before it stay repairable without the signer.
readonly SIGNER_SINCE=0.70.192

# signer_absent VERSION — true when VERSION is older than SIGNER_SINCE. The
# version alone decides. One that is not MAJOR.MINOR.PATCH, with or without a
# suffix, excuses nothing: the signer stays expected.
signer_absent() {
	local re='^([0-9]+)\.([0-9]+)\.([0-9]+)([-+].*)?$' i
	local -a have since
	[[ $1 =~ $re ]] || return 1
	have=("${BASH_REMATCH[@]:1:3}")
	IFS=. read -r -a since <<<"$SIGNER_SINCE"
	for i in 0 1 2; do
		if ((10#${have[i]} != 10#${since[i]})); then
			((10#${have[i]} < 10#${since[i]}))
			return
		fi
	done
	return 1
}

# note_signer_absent VERSION prints a line when the expected set leaves the
# signer out.
note_signer_absent() {
	if signer_absent "$1"; then
		echo "not expecting xkms-kubernetes-signer: releases have it from ${SIGNER_SINCE} on, this is $1"
	fi
}

# expected VERSION — the asset names the build matrix produces. This is the
# one statement of the matrix outside the workflow; keep it in step with the
# `include:` list of build-binaries in .github/workflows/release.yml and with
# the binaries its "for binary in" loop renames and uploads (every matrix leg
# builds all four). test/scripts/release-assets.test.sh checks the binaries.
cmd_expected() {
	local version="$1" arch binary variant
	for arch in amd64 arm64; do
		for binary in xkmsctl xkmsd xkms-kubernetes-kms xkms-kubernetes-signer; do
			if [ "$binary" = xkms-kubernetes-signer ] && signer_absent "$version"; then
				continue
			fi
			for variant in "" "-fips"; do
				echo "${binary}-${version}-linux-${arch}${variant}"
				echo "${binary}-${version}-linux-${arch}${variant}.sha256"
			done
		done
	done
}

# sdk_tarball VERSION — the name `npm pack` gives sdk/ts (@go-xkms/sdk) at
# VERSION: the scope without its @, a dash, the package name.
sdk_tarball() { echo "go-xkms-sdk-$1.tgz"; }

# sdk VERSION — the assets release.yml's pack-sdk job uploads: the TypeScript
# SDK tarball and its .sha256 (handbook gui-projects.md §4). They are not part
# of the build matrix: the workflow passes them to verify and verify-complete
# as extra expected names.
cmd_sdk() {
	sdk_tarball "$1"
	echo "$(sdk_tarball "$1").sha256"
}

# sboms VERSION modules|all — expected CycloneDX documents and detached
# signatures. Image SBOMs cover both architectures of both published images.
cmd_sboms() {
	local version="$1" scope="$2" name image arch
	case "$scope" in
	modules|all) ;;
	*) usage ;;
	esac
	for name in "go-xkms-$version" "go-xkms-sdk-go-$version"; do
		echo "$name.cdx.json"
		echo "$name.cdx.json.sig"
	done
	if [ "$scope" = all ]; then
		for image in xkms-server xkms-cli; do
			for arch in amd64 arm64; do
				name="$image-$version-linux-$arch"
				echo "$name.cdx.json"
				echo "$name.cdx.json.sig"
			done
		done
	fi
}

# hashed VERSION — the assets a consumer pins by SHA-256 (handbook
# gui-projects.md §3/§4): the console's e2e job downloads the server binary
# and the SDK tarball and checks each against its .sha256.
cmd_hashed() {
	local version="$1"
	sdk_tarball "$version"
	echo "xkmsd-${version}-linux-amd64"
	echo "xkmsctl-${version}-linux-amd64"
}

cmd_list() {
	need_env
	release_assets
}

# verify VERSION [NAME...] — exit 1 naming every expected asset the release
# lacks; each NAME is expected on top of the build matrix.
cmd_verify() {
	need_env
	note_signer_absent "$1"
	local missing=0 name
	local present
	present="$(release_assets | cut -f2)"
	while read -r name; do
		if ! grep -qx -- "$name" <<<"$present"; then
			echo "missing: $name"
			missing=$((missing + 1))
		fi
	done < <(expected_with "$@")
	if [ "$missing" -gt 0 ]; then
		echo "release ${RELEASE_TAG} is missing ${missing} asset(s)" >&2
		return 1
	fi
	echo "release ${RELEASE_TAG}: all $(expected_with "$@" | wc -l) expected assets present"
}

# expected_with VERSION [NAME...] — the build matrix plus each NAME.
expected_with() {
	cmd_expected "$1"
	shift
	[ $# -eq 0 ] || printf '%s\n' "$@"
}

# verify-complete VERSION — the final-gate form of `verify` (go-xkms#1026): a
# release is complete only when it carries EXACTLY the build matrix's assets
# PLUS the master `checksums.txt` create-checksums adds afterward -- no
# fewer (a flaked leg) and no more (a stray or misnamed upload). `verify`
# itself cannot require checksums.txt: create-checksums calls `verify` BEFORE
# checksums.txt exists, to decide whether it is safe to create it at all, so
# baking that requirement into `cmd_expected` would make that call fail
# every single run. This is deliberately the one caller that adds it. Each
# NAME after VERSION is expected too (release.yml passes the `sdk` pair).
cmd_verify_complete() {
	need_env
	note_signer_absent "$1"
	local name rc=0
	local present expected
	present="$(release_assets | cut -f2 | sort)"
	expected="$( { expected_with "$@"; echo "checksums.txt"; } | sort)"
	while IFS= read -r name; do
		[ -n "$name" ] || continue
		if ! grep -qx -- "$name" <<<"$present"; then
			echo "missing: $name"
			rc=1
		fi
	done <<<"$expected"
	while IFS= read -r name; do
		[ -n "$name" ] || continue
		if ! grep -qx -- "$name" <<<"$expected"; then
			echo "unexpected: $name"
			rc=1
		fi
	done <<<"$present"
	local want have
	want="$(wc -l <<<"$expected" | tr -d ' ')"
	have="$(wc -l <<<"$present" | tr -d ' ')"
	if [ "$rc" -ne 0 ]; then
		echo "release ${RELEASE_TAG}: ${have} asset(s) present, ${want} expected (name mismatch listed above)" >&2
		return 1
	fi
	if [ "$have" != "$want" ]; then
		# Every name matched 1:1 above, so equal sets with unequal counts
		# means a duplicate name reached the API twice -- state that
		# explicitly rather than let it pass silently.
		echo "release ${RELEASE_TAG}: ${have} asset(s) present but names are a 1:1 match against ${want} expected -- duplicate asset name" >&2
		return 1
	fi
	echo "release ${RELEASE_TAG}: complete -- exactly the expected ${want} asset(s) (matrix + checksums.txt), no extras"
}

# verify-hashes VERSION — download each pinned asset (cmd_hashed) and its
# .sha256 from the release as it is, and check the asset against it with
# `sha256sum -c`. Exit 1 naming every asset that is missing, whose .sha256 is
# missing or not in sha256sum format, or whose content does not match.
cmd_verify_hashes() {
	need_env
	local version="$1" name rc=0 dir id aname size url
	local line
	dir="$(mktemp -d)"
	local -A ids=() urls=()
	while IFS=$'\t' read -r id aname size url; do
		ids[$aname]=$id
		urls[$aname]=$url
	done < <(release_assets)
	while IFS= read -r name; do
		if [ -z "${ids[$name]:-}" ]; then
			echo "missing: $name"; rc=1; continue
		fi
		if [ -z "${ids[$name.sha256]:-}" ]; then
			echo "missing: $name.sha256"; rc=1; continue
		fi
		download_asset "${ids[$name]}" "${urls[$name]}" "${dir}/${name}"
		download_asset "${ids[$name.sha256]}" "${urls[$name.sha256]}" "${dir}/${name}.sha256"
		line="$(cat "${dir}/${name}.sha256")"
		if [[ $line == *$'\n'* ]] || ! [[ $line =~ ^[0-9a-f]{64}\ [\ *](.+)$ ]] || [ "${BASH_REMATCH[1]}" != "$name" ]; then
			echo "malformed: $name.sha256 is not one sha256sum line for $name"; rc=1; continue
		fi
		if ! (cd "$dir" && sha256sum --quiet -c "${name}.sha256"); then
			echo "mismatch: $name does not match $name.sha256"; rc=1; continue
		fi
		echo "ok: $name"
	done < <(cmd_hashed "$version")
	rm -rf "$dir"
	if [ "$rc" -ne 0 ]; then
		echo "release ${RELEASE_TAG}: a pinned asset is missing or does not match its .sha256 (listed above)" >&2
		return 1
	fi
	echo "release ${RELEASE_TAG}: every pinned asset matches its .sha256"
}

# The platforms release.yml's build-docker and build-docker-cli push;
# internal/buildgates/release_images_test.go fails when they differ.
IMAGE_PLATFORMS=(linux/amd64 linux/arm64)
# Attempts per image, and the seconds one attempt may take. The waits between
# attempts are 5 s and 10 s, so an image costs at most 105 s and the pair
# stays well inside the 10 minutes of verify-release-assets.
IMAGE_ATTEMPTS=3
IMAGE_TIMEOUT=30

# image_platforms — reads an image index on stdin and prints its platforms,
# one os/arch per line. Exit 1 with the reason on stderr when stdin is not
# JSON or not an image index.
image_platforms() {
	python3 -c '
import json, sys
try:
    index = json.load(sys.stdin)
except ValueError:
    sys.exit("not JSON")
entries = index.get("manifests") if isinstance(index, dict) else None
if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
    sys.exit("JSON, but not a multi-platform image index")
for e in entries:
    p = e.get("platform")
    if isinstance(p, dict):
        print("{}/{}".format(p.get("os"), p.get("architecture")))
'
}

# verify_image REF — ask the registry for REF. Prints one line per finding
# and returns 1 unless REF is there for every platform. Only the registry's
# own "REF: not found" counts as a missing image; every other failure is
# retried and then named as an error, never read as present or as missing.
verify_image() {
	local ref="$1" attempt=0 rc problem platform platforms dir
	dir="$(mktemp -d)"
	while :; do
		attempt=$((attempt + 1))
		rc=0
		timeout "$IMAGE_TIMEOUT" docker buildx imagetools inspect --raw "$ref" \
			>"${dir}/out" 2>"${dir}/err" || rc=$?
		if [ "$rc" -eq 0 ]; then
			if platforms="$(image_platforms <"${dir}/out" 2>"${dir}/err")"; then
				break
			fi
			problem="unreadable answer from the registry ($(tail -n 1 "${dir}/err"))"
		elif [ "$rc" -eq 124 ]; then
			problem="no answer from the registry within ${IMAGE_TIMEOUT}s"
		elif grep -qF -- "${ref}: not found" "${dir}/err"; then
			rm -rf "$dir"
			echo "missing: ${ref}"
			return 1
		else
			problem="registry error (exit ${rc}): $(tail -n 1 "${dir}/err")"
		fi
		if [ "$attempt" -ge "$IMAGE_ATTEMPTS" ]; then
			rm -rf "$dir"
			echo "error: ${ref}: ${problem}; ${attempt} attempts, image state unknown"
			return 1
		fi
		sleep $((attempt * 5))
	done
	rm -rf "$dir"
	rc=0
	for platform in "${IMAGE_PLATFORMS[@]}"; do
		if ! grep -qx -- "$platform" <<<"$platforms"; then
			echo "missing: ${ref} ${platform}"
			rc=1
		fi
	done
	[ "$rc" -ne 0 ] || echo "ok: ${ref} (${IMAGE_PLATFORMS[*]})"
	return "$rc"
}

# verify-images VERSION IMAGE... — exit 1 naming every IMAGE (registry/owner/
# name) the registry lacks at VERSION, or lacks for one of IMAGE_PLATFORMS.
# It asks the registry and not the job results: a job cancelled after its
# push has published its image.
cmd_verify_images() {
	local version="$1" image rc=0 per_push=""
	shift
	for image in "$@"; do
		verify_image "${image}:${version}" || rc=1
	done
	if [ "$rc" -ne 0 ]; then
		[ "${PER_PUSH:-false}" != true ] || per_push=" -f per_push=true"
		cat >&2 <<-EOF
			release v${version}: a container image is missing or could not be checked (listed above)
			after an "error:" line alone, re-run this job first; to build and push the images again:
			  gh workflow run release.yml --ref main -f tag=v${version}${per_push}
			that run also moves the images' "latest" tag to ${version}: if a newer release exists, dispatch the newest one again afterwards
		EOF
		return 1
	fi
	echo "release v${version}: every container image is in the registry for ${IMAGE_PLATFORMS[*]}"
}

download_asset() {
	# download_asset ID URL DEST — on Gitea the download URL honours the
	# token header; on GitHub a private asset's browser URL does not, so it
	# is read from the API by asset id as application/octet-stream (curl
	# drops the Authorization header on the redirect to the storage host).
	local id="$1" url="$2" dest="$3"
	if [ "$FORGE" = github ]; then
		curl -sS --fail -L -H "Authorization: token ${RELEASE_TOKEN}" \
			-H "Accept: application/octet-stream" -o "$dest" \
			"${RELEASE_API}/repos/${RELEASE_REPO}/releases/assets/${id}"
		return
	fi
	curl -sS --fail -L -H "Authorization: token ${RELEASE_TOKEN}" -o "$dest" "$url"
}

# delete_asset RELEASE_ID ASSET_ID — GitHub addresses an asset by its id
# alone, Gitea under its release.
delete_asset() {
	local rid="$1" id="$2"
	if [ "$FORGE" = github ]; then
		api DELETE "/repos/${RELEASE_REPO}/releases/assets/${id}" >/dev/null
		return
	fi
	api DELETE "/repos/${RELEASE_REPO}/releases/${rid}/assets/${id}" >/dev/null
}

# upload_asset RELEASE_ID NAME FILE — GitHub takes the raw file as the body
# on its uploads host, Gitea a multipart form on the API host.
upload_asset() {
	local rid="$1" name="$2" file="$3"
	if [ "$FORGE" = github ]; then
		curl -sS --fail-with-body -X POST \
			-H "Authorization: token ${RELEASE_TOKEN}" \
			-H "Content-Type: application/octet-stream" \
			--data-binary "@${file}" \
			"${upload_root}/repos/${RELEASE_REPO}/releases/${rid}/assets?name=${name}" >/dev/null
		return
	fi
	api POST "/repos/${RELEASE_REPO}/releases/${rid}/assets?name=${name}" -F "attachment=@${file}" >/dev/null
}

# download DIR [GLOB] — every asset (or those matching GLOB) into DIR.
cmd_download() {
	need_env
	local dir="$1" glob="${2:-*}" id name size url
	mkdir -p "$dir"
	while IFS=$'\t' read -r id name size url; do
		# shellcheck disable=SC2254
		case "$name" in
		$glob) download_asset "$id" "$url" "${dir}/${name}"; echo "downloaded ${name} (${size} bytes)" ;;
		esac
	done < <(release_assets)
}

sha256_of() { sha256sum "$1" | cut -d' ' -f1; }

# plan_upload FILE — prints one of: skip | replace ASSET_ID | add
plan_upload() {
	local file="$1" name id aname size url tmp
	name="$(basename "$file")"
	while IFS=$'\t' read -r id aname size url; do
		[ "$aname" = "$name" ] || continue
		tmp="$(mktemp)"
		download_asset "$id" "$url" "$tmp"
		if [ "$(sha256_of "$tmp")" = "$(sha256_of "$file")" ]; then
			rm -f "$tmp"; echo "skip"; return 0
		fi
		rm -f "$tmp"; echo "replace $id"; return 0
	done < <(release_assets)
	echo "add"
}

# upload FILE... — idempotent; see the header.
cmd_upload() {
	need_env
	local rid file name plan action id
	rid="$(release_id)"
	for file in "$@"; do
		[ -f "$file" ] || { echo "release-assets: no such file: $file" >&2; return 1; }
		name="$(basename "$file")"
		plan="$(plan_upload "$file")"
		action="${plan%% *}"
		case "$action" in
		skip)
			echo "${name}: already present with the same SHA-256, skipped" ;;
		replace)
			id="${plan#replace }"
			echo "${name}: present with a different SHA-256, replacing asset ${id}"
			if [ "${DRY_RUN:-0}" != 1 ]; then
				delete_asset "$rid" "$id"
				upload_asset "$rid" "$name" "$file"
			fi ;;
		add)
			echo "${name}: absent, uploading"
			if [ "${DRY_RUN:-0}" != 1 ]; then
				upload_asset "$rid" "$name" "$file"
			fi ;;
		esac
	done
}

[ $# -ge 1 ] || usage
cmd="$1"; shift
case "$cmd" in
list)            cmd_list "$@" ;;
expected)        [ $# -eq 1 ] || usage; cmd_expected "$@" ;;
sdk)             [ $# -eq 1 ] || usage; cmd_sdk "$@" ;;
sboms)           [ $# -eq 2 ] || usage; cmd_sboms "$@" ;;
verify)          [ $# -ge 1 ] || usage; cmd_verify "$@" ;;
verify-complete) [ $# -ge 1 ] || usage; cmd_verify_complete "$@" ;;
verify-hashes)   [ $# -eq 1 ] || usage; cmd_verify_hashes "$@" ;;
verify-images)   [ $# -ge 2 ] || usage; cmd_verify_images "$@" ;;
hashed)          [ $# -eq 1 ] || usage; cmd_hashed "$@" ;;
download)        [ $# -ge 1 ] || usage; cmd_download "$@" ;;
upload)          [ $# -ge 1 ] || usage; cmd_upload "$@" ;;
*) usage ;;
esac

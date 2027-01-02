#!/usr/bin/env bash
# ci-registry.sh hands the CI images from the ci-images job to every job that
# runs a stage in them. CUSTOMIZE (go-xkms, ruling 169; the go-qrdb #1135
# pattern, handbook ci-standard.md §9).
#
#   ci-registry.sh publish toolchain|it    push to main: prints <registry>/<namespace>/<name>@sha256:<hex>
#   ci-registry.sh resolve toolchain|it    any other event: prints main's digest reference, or ""
#   ci-registry.sh use toolchain|it <ref>  prints <FAMILY>_IMAGE= and <FAMILY>_HOLD= for $GITHUB_ENV
#   ci-registry.sh release <hold>...       removes the holds
#   ci-registry.sh retain toolchain|it     push to main: removes all but the newest two local generations
#   ci-registry.sh handoff publish|use|find|release  the integration-images job's per-run handoff (below)
#   ci-registry.sh cache-login             logs in for the integration-images layer cache, prints its repository
#   ci-registry.sh cache-save <image:tag>...  push to main, after check-run-images: saves the layer cache
#   ci-registry.sh cache-handoff           prints the handoff repository whose queue cache tags builds read
#   ci-registry.sh queue-cache             push to main, before any build: moves the queue cache tags (below)
#   ci-registry.sh buildcache restore|save <builder>  the xkms-server image's Go build cache (below)
#
# Each image is named by its content: the Makefile's tag (`make -s
# toolchain-image`, `make -s it-image`) carries a hash of its inputs, and the
# registry copy is <registry>/<namespace>/go-xkms-ci-<family>:<hash>-main.
#
#   - A push to main (CI_PUBLISH=true): ci-images runs on the release runner
#     and publishes each image, building and pushing it only when main has
#     not published that hash yet. Every consumer pulls the printed digest; a
#     consumer that cannot pull it, or gets no digest, builds the image on
#     its own runner (DS-9239) rather than fail.
#   - Any other event (a pull request, the schedule, a dispatch): ci-images
#     resolves <hash>-main to a digest. When main published the same content,
#     every consumer pulls it by digest; when it did not, or the registry
#     cannot be read, the reference is empty and each consumer builds the
#     image on its own runner with no push.
#
# The registry is the forge the run belongs to, derived from GITHUB_SERVER_URL:
# ghcr.io on GitHub, the forge's own host[:port] on Gitea; no address is
# written here or in ci.yml. The namespace is CI_REGISTRY_OWNER, which
# ci.yml's workflow env sets on the forge from the repository variable of the
# same name: the release
# runner's public user: Gitea 1.27 lets only a user namespace's owner or an
# admin write it (go-xkms #1730, ruling 217). On GHCR, where the run's token
# pushes, it is GITHUB_REPOSITORY_OWNER. A lookup speaks the registry API
# with curl on GITHUB_SERVER_URL's scheme, so it reaches a forge registry
# served over plain http; docker reaches it through the daemon's own
# registry configuration.
#
# Credentials. No new identity or token exists for this (ruling 169):
#   - A push to the forge's registry runs on the release runner alone and
#     reads that runner's credential contract and nothing else (ruling 173):
#     RELEASE_REGISTRY (host[:port]), RELEASE_REGISTRY_USER and
#     RELEASE_REGISTRY_TOKEN. A push to GHCR uses the run's token.
#   - A read (resolve, use) on the forge is anonymous: the namespace is
#     public (ruling 217). resolve asks the forge's token endpoint for an
#     anonymous pull token (Gitea 1.27 refuses an Actions task token there),
#     and use runs `docker pull` by digest with no login.
#   - A read on GHCR, where a package is private when published, takes the
#     run's token, CI_REGISTRY_USER and CI_REGISTRY_TOKEN, under the job's
#     `packages: read`: resolve answers GHCR's challenge with it and use logs
#     in before `docker pull`. A step with no token, or a refused login,
#     reads anonymously.
# No credential value is ever printed: an empty name fails naming the
# variable. Every docker call lives in a private DOCKER_CONFIG deleted on
# exit, so a login reaches no other job on the same Docker host, and the
# host's own credentials are never used.
#
# A hold is a container created from the image and never started, named
# <CI_STACK_PREFIX>hold-<run>-<attempt>-<family>-<random>: `docker image rm`
# refuses an image a container uses, and the reaper keeps any image a
# container uses, so neither it nor a concurrent job's cache trim can remove
# the image before the job's teardown releases the hold. A hold a dead job
# leaves is a stale container, which the reaper removes like any other. A
# locally built image is held, and run, by its image ID.
#
# CI_REGISTRY_BACKOFF is the seconds between pull attempts, times the attempt
# number (default 10: at most 10 s + 20 s of waiting across 3 attempts).
set -euo pipefail

readonly attempts=3
readonly ref_re='^[^@ ]+@sha256:[0-9a-f]{64}$'
readonly host_re='^[A-Za-z0-9.-]+(:[0-9]+)?$'
# forge_service is the service the forge's registry issues its tokens for
# (Gitea's "container_registry").
readonly forge_service=container_registry

# Temporary files and directories, removed on exit. Nothing that adds to it
# runs in a subshell, or its entry would be lost.
cleanup=()
trap '[ "${#cleanup[@]}" -eq 0 ] || rm -rf -- "${cleanup[@]}"' EXIT

die() {
  echo "::error::ci-registry: $*" >&2
  exit 1
}

warn() {
  echo "::warning::ci-registry: $*" >&2
}

# registry_host prints the registry of the forge at GITHUB_SERVER_URL: GHCR on
# GitHub; on Gitea the registry shares the web UI's host[:port].
registry_host() {
  local url=${GITHUB_SERVER_URL:-} host
  [ -n "$url" ] || die "GITHUB_SERVER_URL is empty: the registry is derived from it, never written down"
  host=${url#*://}
  host=${host%%/*}
  [[ $host =~ $host_re ]] || die "GITHUB_SERVER_URL does not name a registry host"
  host=${host,,}
  case $host in github.com) host=ghcr.io ;; esac
  printf '%s\n' "$host"
}

# push_host prints the registry a push goes to: GHCR on GitHub; on the forge,
# RELEASE_REGISTRY, the release runner's own (ruling 173).
push_host() {
  local host
  host=$(registry_host)
  if [ "$host" = ghcr.io ]; then
    printf '%s\n' "$host"
    return 0
  fi
  host=${RELEASE_REGISTRY:-}
  [ -n "$host" ] || die "RELEASE_REGISTRY is empty: the release runner's credential is not in the job's environment"
  [[ $host =~ $host_re ]] || die "RELEASE_REGISTRY does not name a registry host"
  printf '%s\n' "${host,,}"
}

# registry_scheme prints the scheme that reaches registry host $1. The
# forge's own registry answers on GITHUB_SERVER_URL's scheme, plain http on
# a forge served over http; any other registry, a RELEASE_REGISTRY
# elsewhere, is https. An https registry's certificate is always verified.
registry_scheme() {
  local scheme=${GITHUB_SERVER_URL:-}
  scheme=${scheme%%://*}
  if [ "$1" != "$(registry_host)" ]; then
    printf 'https\n'
    return 0
  fi
  case ${scheme,,} in
    http | https) printf '%s\n' "${scheme,,}" ;;
    *) die "GITHUB_SERVER_URL's scheme is neither http nor https" ;;
  esac
}

# registry_name names the registry at host $1 in a message.
registry_name() {
  case $1 in
    ghcr.io) printf 'GHCR\n' ;;
    *) printf 'the Gitea registry\n' ;;
  esac
}

# registry_owner prints the namespace main's images live under:
# CI_REGISTRY_OWNER when the workflow sets it (the forge's CI images
# namespace), else GITHUB_REPOSITORY_OWNER.
registry_owner() {
  local var=GITHUB_REPOSITORY_OWNER owner
  [ -z "${CI_REGISTRY_OWNER:-}" ] || var=CI_REGISTRY_OWNER
  owner=${!var:-}
  owner=${owner,,}
  [[ $owner =~ ^[a-z0-9][a-z0-9._-]*$ ]] || die "$var does not name a registry owner"
  printf '%s\n' "$owner"
}

check_ref() {
  [[ $1 =~ $ref_re ]] || die "'$1' is not a digest reference (<registry>/<owner>/<name>@sha256:<64 hex>)"
}

check_family() {
  case $1 in
    toolchain | it) ;;
    *) die "family '$1' is neither toolchain nor it" ;;
  esac
}

# content_tag prints family $1's content-hash tag, the name the Makefile
# builds it under.
content_tag() {
  local tag tag_re
  case $1 in
    toolchain) tag_re='^go-xkms-toolchain:[0-9a-f]{16}$' ;;
    it) tag_re='^go-xkms-ci-it:[0-9a-f]{16}$' ;;
  esac
  tag=$(env -u TOOLCHAIN_IMAGE -u IT_IMAGE make -s --no-print-directory "$1-image")
  [[ $tag =~ $tag_re ]] || die "'$tag' is not a content-hash tag of the $1 family"
  printf '%s\n' "$tag"
}

# main_repo prints family $1's repository at registry host $2. Its caller's
# command substitution does not inherit errexit, so a namespace that does not
# resolve exits here.
main_repo() {
  local namespace
  namespace=$(registry_owner) || exit 1
  printf '%s/%s/go-xkms-ci-%s\n' "$2" "$namespace" "$1"
}

# private_config points DOCKER_CONFIG at a new directory removed on exit, so
# a login reaches no other job and the host's credentials are never read.
# The CLI plugins, buildx among them, stay reachable.
#
# #2243 Codex round 3 P1-1: pull_ref runs inside an if, where errexit is off,
# so a failed mktemp must not leave DOCKER_CONFIG empty (Docker would read the
# runner's config). make_private_config creates the directory and reports
# failure; a caller runs it, checking its status, before private_config.
private_cfg=""
make_private_config() {
  [ -z "$private_cfg" ] || return 0
  local plugins=${DOCKER_CONFIG:-${HOME:-/nonexistent}/.docker}/cli-plugins dir
  if ! dir=$(mktemp -d 2>/dev/null) || [ -z "$dir" ] || [ ! -d "$dir" ]; then
    echo "==> cannot create a private Docker config" >&2
    return 1
  fi
  private_cfg=$dir
  cleanup+=("$private_cfg")
  [ ! -d "$plugins" ] || ln -s "$plugins" "$private_cfg/cli-plugins" || true
}
private_config() {
  make_private_config || return 1
  DOCKER_CONFIG=$private_cfg
  export DOCKER_CONFIG
}

# push_login logs in to host $1 to push: the release runner's credential on
# the forge (ruling 173), the run's token on GHCR. It sets writer to the
# credential's name and user and token to the names of its variables, and a
# failed login fails naming its case; the output of `docker login` is never
# printed.
push_login() {
  local host=$1 out
  user=RELEASE_REGISTRY_USER token=RELEASE_REGISTRY_TOKEN writer="the release runner's credential"
  if [ "$host" = ghcr.io ]; then
    user=CI_REGISTRY_USER token=CI_REGISTRY_TOKEN writer="the run's token"
  fi
  [ -n "${!user:-}" ] || die "$user is empty: $writer is not in the job's environment"
  [ -n "${!token:-}" ] || die "$token is empty: $writer is not in the job's environment"
  if ! out=$(printf '%s' "${!token}" | docker login "$host" -u "${!user}" --password-stdin 2>&1); then
    case $(failure_case "$out") in
      refused) die "$(registry_name "$host") refused the login: $writer cannot push $(registry_owner)'s container packages" ;;
      unreachable) die "$(registry_name "$host") did not answer the login with $writer" ;;
      *) die "$(registry_name "$host") gave an unexpected reply to the login with $writer" ;;
    esac
  fi
  echo "==> logged in to $(registry_name "$host") at $host with $writer" >&2
}

# read_credential sets user and token to the names of the run's token
# variables for a read of host $1, or to "" for an anonymous read. The
# forge's namespace is public (ruling 217), so a forge read is anonymous. A
# GHCR package is private when published, so a GHCR read takes the run's
# token under the job's `packages: read`, and only a step with no token at
# all reads it anonymously.
read_credential() {
  local host=$1
  user="" token=""
  [ "$host" = ghcr.io ] || return 0
  if [ -z "${CI_REGISTRY_USER:-}" ] && [ -z "${CI_REGISTRY_TOKEN:-}" ]; then
    echo "==> no run token in the step's environment; reading $(registry_name "$host") anonymously" >&2
    return 0
  fi
  [ -n "${CI_REGISTRY_USER:-}" ] || die "CI_REGISTRY_USER is empty: the run's token is in the job's environment without its user"
  [ -n "${CI_REGISTRY_TOKEN:-}" ] || die "CI_REGISTRY_TOKEN is empty: the run's token is not in the job's environment"
  user=CI_REGISTRY_USER token=CI_REGISTRY_TOKEN
}

# read_login logs in to host $1 to read with the credential read_credential
# names, and does nothing for an anonymous read. When the registry refuses
# the run's token, the read is anonymous.
read_login() {
  local host=$1 user token
  read_credential "$host"
  [ -n "$user" ] || return 0
  if ! printf '%s' "${!token}" | docker login "$host" -u "${!user}" --password-stdin >/dev/null; then
    warn "$(registry_name "$host") refused the run's token (packages: read); reading anonymously"
  fi
}

# failure_case names why a `docker login` failed, from its output $1:
# refused (401/403), unreachable (the registry did not answer) or
# unexpected (any other reply).
failure_case() {
  case ${1,,} in
    *"connection refused"* | *"connection reset"* | *"no such host"* | *"no route to host"* | *"network is unreachable"* | *timeout* | *"deadline exceeded"*)
      printf 'unreachable\n' ;;
    *unauthorized* | *forbidden* | *denied*) printf 'refused\n' ;;
    *) printf 'unexpected\n' ;;
  esac
}

# lookup_rc is remote_digest's return code for each failure case.
declare -rA lookup_rc=([missing]=1 [refused]=2 [unreachable]=3 [unexpected]=4)

# manifest_types are the manifests a lookup accepts: an OCI index or
# manifest, a Docker manifest list or v2 manifest.
declare -ra manifest_types=(
  application/vnd.oci.image.index.v1+json
  application/vnd.oci.image.manifest.v1+json
  application/vnd.docker.distribution.manifest.list.v2+json
  application/vnd.docker.distribution.manifest.v2+json
)

# request_failure prints remote_digest's code for curl's exit code $1: no
# answer (6 the host does not resolve, 7 no connection, 28 a timeout, 52 an
# empty reply, 55/56 a broken connection), or an unexpected reply for any
# other failure, a TLS failure among them.
request_failure() {
  case $1 in
    6 | 7 | 28 | 52 | 55 | 56) printf '%s\n' "${lookup_rc[unreachable]}" ;;
    *) printf '%s\n' "${lookup_rc[unexpected]}" ;;
  esac
}

# request_error sets reply to the last line curl wrote to $dir/error. A
# failed request's stdout carries only the write-out's "000", not the cause.
request_error() {
  reply=$(<"$dir/error")
  reply=${reply##*$'\n'}
}

# auth_config prints the Authorization header of a registry request as a
# curl config line, for curl to read with `-K -` from a pipe, so no
# credential reaches a command line (printf is a builtin). The caller
# declares authorization: "Basic <user:token>", "Bearer <token>" or "" for
# none. Neither a base64 credential nor a token (token_re) holds a quote.
auth_config() {
  [ -z "$authorization" ] || printf 'header = "Authorization: %s"\n' "$authorization"
}

# header_value prints the value of response header $1 (lowercase) from the
# headers remote_digest saved.
header_value() {
  local line
  while IFS= read -r line; do
    line=${line%$'\r'}
    case ${line,,} in
      "$1:"*)
        line=${line#*:}
        printf '%s\n' "${line#"${line%%[! ]*}"}"
        return 0
        ;;
    esac
  done <"$dir/headers"
}

# manifest_get GETs manifest URL $1 (OCI Distribution Spec v1.1.1, "Pulling
# manifests"), or HEADs it when $2 is -I ("Checking if content exists in the
# registry"), into $dir/manifest, its headers into $dir/headers, and sets
# status. When no answer comes it sets reply to curl's error and returns
# remote_digest's code for it.
manifest_get() {
  local url=$1 accept out rc=0
  shift
  accept=$(IFS=,; printf '%s' "${manifest_types[*]}")
  out=$(auth_config | curl -sS --max-time 60 "$@" -o "$dir/manifest" -D "$dir/headers" -H "Accept: $accept" -K - -w '%{http_code}' "$url" 2>"$dir/error") || rc=$?
  if [ "$rc" -ne 0 ]; then
    request_error
    return "$(request_failure "$rc")"
  fi
  status=$out
}

# token_get answers Bearer challenge $1 (Distribution "Token Authentication
# Specification", "How to authenticate"): it asks the challenge's realm for a
# token for its service and scopes with token_request: the space-separated
# scopes $2 when given (manifest_copy asks for push), else the challenge's.
token_get() {
  local challenge=${1#* } realm="" service="" scope=""
  local param_re='([A-Za-z_]+)="([^"]*)"'
  while [[ $challenge =~ $param_re ]]; do
    case ${BASH_REMATCH[1],,} in
      realm) realm=${BASH_REMATCH[2]} ;;
      service) service=${BASH_REMATCH[2]} ;;
      scope) scope=${BASH_REMATCH[2]} ;;
    esac
    challenge=${challenge#*"${BASH_REMATCH[0]}"}
  done
  token_request "$realm" "$service" "${2:-${scope:-repository:$name:pull}}"
}

# token_request asks token service $1 for a token for service $2 and the
# space-separated scopes $3 ("Requesting a Token"), with the basic credential
# when there is one, and sets authorization to it ("Using the Bearer
# token"). The token is never printed or written. A token service reached
# over plain http serves an http registry alone.
token_request() {
  local realm=$1 service=$2 scopes s answer code rc=0 args=(--get)
  local token_re='"(access_)?token"[[:space:]]*:[[:space:]]*"([^"]+)"'
  case $realm in
    https://*) ;;
    http://*)
      if [ "$scheme" != http ]; then
        reply="a challenge that sends the credential to a token service over plain http"
        return "${lookup_rc[unexpected]}"
      fi
      ;;
    *)
      reply="a challenge that names no token service"
      return "${lookup_rc[unexpected]}"
      ;;
  esac
  [ -z "$service" ] || args+=(--data-urlencode "service=$service")
  read -ra scopes <<<"$3"
  for s in "${scopes[@]}"; do
    args+=(--data-urlencode "scope=$s")
  done
  authorization=${basic:+"Basic $basic"}
  answer=$(auth_config | curl -sS --max-time 60 -K - -w '\n%{http_code}' "${args[@]}" "$realm" 2>"$dir/error") || rc=$?
  if [ "$rc" -ne 0 ]; then
    request_error
    return "$(request_failure "$rc")"
  fi
  code=${answer##*$'\n'}
  case $code in
    200) ;;
    401 | 403)
      reply="the token service answered HTTP $code"
      return "${lookup_rc[refused]}"
      ;;
    *)
      reply="the token service answered HTTP $code"
      return "${lookup_rc[unexpected]}"
      ;;
  esac
  if [[ $answer =~ $token_re ]]; then
    authorization="Bearer ${BASH_REMATCH[2]}"
    return 0
  fi
  reply="a token service answer that names no token"
  return "${lookup_rc[unexpected]}"
}

# remote_digest looks up reference $1 (<host>/<name>:<tag>) over scheme $2
# with the credential in the variables named $3 (user) and $4 (token), or
# anonymously when they are absent. It speaks the registry API (OCI
# Distribution Spec v1.1.1) rather than `docker buildx imagetools`, which
# speaks https alone and so never reaches a forge registry served over
# http. An anonymous read on the forge is forge_digest. Any other GETs the
# tag's manifest ("Pulling manifests") anonymously; a 401 carrying a Bearer
# challenge is answered with a token, a Basic one with the credential, and
# the GET is retried once. Its digest is the sha256 of the manifest
# returned, since the Docker-Content-Digest header is optional.
# It sets digest and returns 0, or sets reply to what the registry said and
# returns lookup_rc's code: 404 not published, 401/403 refused, no answer,
# or anything else unexpected. The caller declares digest and reply.
remote_digest() {
  local host=${1%%/*} name=${1#*/} tag scheme=$2 basic="" authorization="" dir status challenge
  tag=${name##*:} name=${name%:*}
  digest="" reply=""
  dir=$(mktemp -d)
  cleanup+=("$dir")
  if [ $# -eq 2 ] && [ "$host" != ghcr.io ]; then
    forge_digest "$scheme://$host"
    return
  fi
  [ $# -eq 2 ] || basic=$(printf '%s:%s' "${!3}" "${!4}" | base64 | tr -d '\n')
  manifest_get "$scheme://$host/v2/$name/manifests/$tag" || return $?
  if [ "$status" = 401 ]; then
    challenge=$(header_value www-authenticate)
    case ${challenge,,} in
      "bearer "*) token_get "$challenge" || return $? ;;
      *) authorization=${basic:+"Basic $basic"} ;;
    esac
    if [ -n "$authorization" ]; then
      manifest_get "$scheme://$host/v2/$name/manifests/$tag" || return $?
    fi
  fi
  manifest_status || return $?
  digest=$(sha256sum "$dir/manifest")
  digest=sha256:${digest%% *}
}

# forge_digest is remote_digest's anonymous read of the forge's registry at
# base URL $1, the flow Infrastructure verified on the runners (go-xkms
# #1727, ruling 217). Gitea 1.27 refuses an Actions task token at
# /v2/token, and its challenge's realm is the forge's configured URL, so it
# asks the registry's own token endpoint for an anonymous pull token
# ("Requesting a Token"; the namespace is public) and HEADs the tag with it
# (OCI Distribution Spec v1.1.1, "Checking if content exists in the
# registry"). The digest is the answer's Docker-Content-Digest header.
forge_digest() {
  token_request "$1/v2/token" "$forge_service" "repository:$name:pull" || return $?
  manifest_get "$1/v2/$name/manifests/$tag" -I || return $?
  manifest_status || return $?
  digest=$(header_value docker-content-digest)
  if [[ ! $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then
    digest=""
    reply="an answer that names no digest"
    return "${lookup_rc[unexpected]}"
  fi
}

# manifest_status checks the answer manifest_get recorded: a 200 carrying a
# manifest, or reply and lookup_rc's code for anything else.
manifest_status() {
  local ctype
  case $status in
    200) ;;
    404)
      reply="HTTP 404"
      return "${lookup_rc[missing]}"
      ;;
    401 | 403)
      reply="HTTP $status"
      return "${lookup_rc[refused]}"
      ;;
    *)
      reply="HTTP $status"
      return "${lookup_rc[unexpected]}"
      ;;
  esac
  # The client SHOULD ignore Content-Type parameters ("Pulling manifests").
  ctype=$(header_value content-type)
  ctype=${ctype%%;*}
  ctype=${ctype,,}
  case " ${manifest_types[*]} " in
    *" $ctype "*) ;;
    *)
      reply="an answer that is not a manifest (Content-Type '$ctype')"
      return "${lookup_rc[unexpected]}"
      ;;
  esac
}

# lookup_failure names failed lookup $1 (remote_digest's code) of reference
# $2 at host $3 by reader $4, from the registry's reply $5.
lookup_failure() {
  local registry
  registry=$(registry_name "$3")
  case $1 in
    "${lookup_rc[missing]}") printf 'main has not published %s (not found)\n' "$2" ;;
    "${lookup_rc[refused]}") printf "%s refused %s's read of %s (401/403): %s\n" "$registry" "$4" "$2" "$5" ;;
    "${lookup_rc[unreachable]}") printf '%s did not answer the read of %s (%s)\n' "$registry" "$2" "$5" ;;
    *) printf '%s gave an unexpected reply to the read of %s (%s)\n' "$registry" "$2" "$5" ;;
  esac
}

# stage_modauth writes the module credentials the image build reads as its
# gomodauth BuildKit secret to the private file $1. Nothing prints it.
stage_modauth() {
  (
    umask 077
    : >"$1"
    local v
    for v in GOPRIVATE GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0; do
      [ -z "${!v:-}" ] || printf '%s=%s\n' "$v" "${!v}" >>"$1"
    done
  )
}

# build_local builds family $1's image under its content-hash tag $2 on this
# runner's daemon, unless the daemon holds it already. It never pushes.
build_local() {
  local family=$1 tag=$2 modauth
  modauth=$(mktemp "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/gomodauth.XXXXXX")
  cleanup+=("$modauth")
  stage_modauth "$modauth"
  case $family in
    toolchain) env -u TOOLCHAIN_IMAGE make --no-print-directory docker-build-toolchain MODULE_ENV_FILE="$modauth" >&2 ;;
    it) env -u IT_IMAGE make --no-print-directory docker-build-it IT_IMAGE="$tag" MODULE_ENV_FILE="$modauth" >&2 ;;
  esac || die "cannot build $tag on this runner"
}

publish() {
  [ $# -eq 1 ] || die "usage: publish toolchain|it"
  check_family "$1"
  [ "${CI_PUBLISH:-}" = true ] || die "publish runs on a push to main alone, and CI_PUBLISH is not true"
  local family=$1 tag host scheme repo target writer user token digest reply d rc=0
  tag=$(content_tag "$family")
  host=$(push_host)
  repo=$(main_repo "$family" "$host")
  target=$repo:${tag##*:}-main
  if [ "$host" != "$(registry_host)" ]; then
    warn "publish: RELEASE_REGISTRY ($host) is not the forge's registry ($(registry_host)), which pull requests resolve against: they will not find this image and build their own"
  fi
  scheme=$(registry_scheme "$host")
  private_config || die "cannot create a private Docker config for the push"
  push_login "$host"
  remote_digest "$target" "$scheme" "$user" "$token" || rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "==> $target is published already as $digest; nothing to build" >&2
  else
    # Anything but not-found is a warning, and the push goes on: the push
    # itself shows whether the credential can write the package.
    if [ "$rc" -eq "${lookup_rc[missing]}" ]; then
      echo "==> $(lookup_failure "$rc" "$target" "$host" "$writer" "$reply"); building and pushing it" >&2
    else
      warn "publish: $(lookup_failure "$rc" "$target" "$host" "$writer" "$reply"); building and pushing it"
    fi
    build_local "$family" "$tag"
    docker tag "$tag" "$target" || die "cannot tag $tag as $target"
    docker push "$target" >&2 || die "$(registry_name "$host") refused the push of $target"
    digest=""
    while IFS= read -r d; do
      case $d in "$repo@"*) digest=${d#"$repo@"} ;; esac
    done < <(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$target")
    [ -n "$digest" ] || die "the push of $target reported no digest"
    echo "==> pushed $target as $digest" >&2
  fi
  check_ref "$repo@$digest"
  printf '%s@%s\n' "$repo" "$digest"
}

resolve() {
  [ $# -eq 1 ] || die "usage: resolve toolchain|it"
  check_family "$1"
  local family=$1 tag host scheme repo target user token reader="an anonymous pull" digest reply rc=0
  tag=$(content_tag "$family")
  host=$(registry_host)
  scheme=$(registry_scheme "$host")
  repo=$(main_repo "$family" "$host")
  target=$repo:${tag##*:}-main
  read_credential "$host"
  if [ -n "$user" ]; then
    reader="the run's token"
    remote_digest "$target" "$scheme" "$user" "$token" || rc=$?
  else
    remote_digest "$target" "$scheme" || rc=$?
  fi
  if [ "$rc" -ne 0 ]; then
    warn "resolve: $(lookup_failure "$rc" "$target" "$host" "$reader" "$reply"); each consumer builds the $family image on its runner, with no push"
    printf '\n'
    return 0
  fi
  check_ref "$repo@$digest"
  echo "==> main published $target as $digest; the consumers pull it" >&2
  printf '%s@%s\n' "$repo" "$digest"
}

# hold_name prints a hold's name for family $1, unique to this job.
# #2299: the in-network registry of the self-hosted docker pool, from the
# CI_IMAGE_REGISTRY secret (host[:port][/path]). It is never printed: every
# message names the image as go-xkms-ci-<family>:<hash> alone.
pool_registry() {
  local reg=${CI_IMAGE_REGISTRY:-}
  reg=${reg%/}
  [ -n "$reg" ] || die "CI_IMAGE_REGISTRY is empty: the pool registry secret is not in the job's environment"
  [[ $reg =~ ^[A-Za-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)*$ ]] || die "CI_IMAGE_REGISTRY does not name a registry"
  # #2302 Codex round 4: Docker reads a single-label first component as a
  # Docker Hub namespace, so the pool host has a dot or a port, or is
  # localhost, as lan_ref requires.
  local host=${reg%%/*}
  [[ $host == *[.:]* || $host == localhost ]] || die "CI_IMAGE_REGISTRY is a single-label name: Docker would read it as a Docker Hub namespace"
  printf '%s\n' "$reg"
}

# pool toolchain|it: on a same-repo pull request whose content main has not
# published, ci-images builds the image once on the pool, always (an image
# already under the tag is never reused), pushes
# <CI_IMAGE_REGISTRY>/go-xkms-ci-<family>:<hash>, and prints the digest of
# the image this run pushed as
# go-xkms-ci-<family>@<digest> with no registry in it: a job output that
# holds a secret is dropped, so each consumer's `use` adds the registry back.
pool() {
  [ $# -eq 1 ] || die "usage: pool toolchain|it"
  check_family "$1"
  [ "${CI_POOL:-}" = true ] || die "pool runs on a same-repo pull request alone, and CI_POOL is not true"
  local family=$1 tag reg name label target digest="" d
  tag=$(content_tag "$family")
  reg=$(pool_registry)
  name=go-xkms-ci-$family
  label=$name:${tag##*:}
  target=$reg/$label
  # The pool registry is read and written anonymously: a private client
  # config keeps the runner's stored credentials and helpers out of it.
  private_config || die "cannot create a private Docker config for the pool registry"
  # #2302 Codex round 5: the content tag is predictable and anyone who can
  # write the pool registry can pre-populate it, so a tag already there is
  # never trusted: this run always builds and pushes, and the digest printed
  # is the one of the image it pushed.
  echo "==> building $label on the pool and pushing it" >&2
  build_local "$family" "$tag"
  docker tag "$tag" "$target" || die "cannot tag $tag as the pool image $label"
  docker push "$target" >&2 || die "the pool registry refused the push of $label"
  while IFS= read -r d; do
    case $d in "$reg/$name@"*) digest=${d#"$reg/$name@"} ;; esac
  done < <(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$target")
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || die "the pool image $label has no digest"
  echo "==> pool image $label is $digest" >&2
  printf '%s@%s\n' "$name" "$digest"
}

hold_name() {
  local prefix=${CI_STACK_PREFIX:-} run=${GITHUB_RUN_ID:-} attempt=${GITHUB_RUN_ATTEMPT:-1}
  [[ $prefix =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || die "CI_STACK_PREFIX does not name this repository's CI resources"
  [[ $run =~ ^[0-9]+$ ]] || die "GITHUB_RUN_ID is not a run id"
  [[ $attempt =~ ^[0-9]+$ ]] || die "GITHUB_RUN_ATTEMPT is not a run attempt"
  printf '%shold-%s-%s-%s-%s\n' "$prefix" "$run" "$attempt" "$1" "$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
}

# pull_ref pulls digest reference $1 from main's namespace in this run's
# registry, with the run's token on GHCR and anonymously on the forge
# (read_login), and holds it as $2, in at most $attempts attempts.
# check_main_ref dies unless $1 is a digest reference under the publishing
# namespace of this run's registry. use calls it before the CI_IMAGE_REGISTRY
# path too, so a LAN hit is no way around it (#2243, Codex round 2 P1-1).
check_main_ref() {
  local ref=$1 host owner
  check_ref "$ref"
  host=$(registry_host) || exit 1
  [ "${ref%%/*}" = "$host" ] || die "'$ref' is not in this run's registry, $host"
  owner=$(registry_owner) || exit 1
  [[ $ref == "$host/$owner/"* ]] || die "'$ref' is not under $host/$owner/, where main publishes"
}

pull_ref() {
  local ref=$1 hold=$2 host repos
  check_main_ref "$ref"
  host=$(registry_host) || exit 1
  repos=$host/$(registry_owner)/
  [[ $ref == "$repos"* ]] || die "'$ref' is not under $repos, where main publishes"
  # make_private_config is checked first, so private_config cannot fail here.
  make_private_config || return 1
  private_config
  read_login "$host"
  pull_hold "$ref" "$hold"
}

# #2299: the pool image ci-images pushed on a same-repo pull request; the
# pool runners reach the pool registry with no login.
pull_pool() {
  local ref=$1 hold=$2
  check_ref "$ref"
  [[ $ref == "$(pool_registry)/go-xkms-ci-"* ]] || die "the reference is not a pool image"
  make_private_config || die "cannot create a private Docker config for the pool pull"
  private_config
  pull_hold "$ref" "$hold"
}

pull_hold() {
  local ref=$1 hold=$2 backoff=${CI_REGISTRY_BACKOFF:-10} n
  [[ $backoff =~ ^[0-9]+$ ]] || die "CI_REGISTRY_BACKOFF is not a number of seconds"
  for ((n = 1; n <= attempts; n++)); do
    if docker pull --quiet "$ref" >/dev/null; then
      docker rm -f "$hold" >/dev/null 2>&1 || true
      # A concurrent reap can remove the image between the pull and the
      # hold; the next attempt pulls it again.
      if docker create --pull never --name "$hold" "$ref" true >/dev/null; then
        echo "==> $hold holds $ref until the job's teardown" >&2
        return 0
      fi
    fi
    [ "$n" -lt "$attempts" ] || break
    echo "==> pull of $ref failed (attempt $n of $attempts); retrying" >&2
    sleep $((n * backoff))
  done
  # DS-9239: the caller falls back to a build on this runner.
  return 1
}

# hold_local builds or reuses family $1's image on this runner, holds it as
# $2 by its image ID and sets image to that ID.
hold_local() {
  local family=$1 hold=$2 tag id n
  tag=$(content_tag "$family")
  for ((n = 1; n <= 2; n++)); do
    build_local "$family" "$tag"
    # A concurrent reap or trim can drop the tag before the hold; the next
    # attempt builds it again.
    id=$(docker image inspect -f '{{.Id}}' "$tag" 2>/dev/null) || continue
    [[ $id =~ ^sha256:[0-9a-f]{64}$ ]] || die "$tag has no image ID ('$id')"
    docker rm -f "$hold" >/dev/null 2>&1 || true
    if docker create --pull never --name "$hold" "$id" true >/dev/null; then
      echo "==> $hold holds $tag ($id) until the job's teardown" >&2
      image=$id
      return 0
    fi
  done
  die "$tag was removed before $hold could hold it"
}

# CI_IMAGE_REGISTRY (#2243, ruling 752): a LAN registry, plain HTTP and no
# auth, that the runner env of some pools sets. `use` pulls
# <CI_IMAGE_REGISTRY>/<content tag> before anything else and tags it to the
# local content tag, so a pulled image is the one the build would make. A
# miss builds (or pulls main's) as without it, then pushes. No credential is
# used. The probe, the pull and the push are bounded (CI_IMAGE_TIMEOUT
# seconds, default 900, for the transfers), and none of them fails the job.
# lan_pull returns 0 on a hit, 2 on a miss, 1 when the registry is not used.
lan_ref() {
  local reg=${CI_IMAGE_REGISTRY:-}
  [[ $reg =~ ^[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]+)?$ ]] || return 1
  # #2243 round 2 P1-3: Docker reads a single-label name as a Docker Hub
  # namespace, so a registry host has a dot or a port, or is localhost.
  [[ $reg == *[.:]* || $reg == localhost ]] || return 1
  printf '%s/%s\n' "$reg" "$(content_tag "$1")"
}

lan_timeout() {
  local t=${CI_IMAGE_TIMEOUT:-900}
  [[ $t =~ ^[1-9][0-9]*$ ]] || t=900
  printf '%s\n' "$t"
}

# lan_config: an empty private Docker config for the CI_IMAGE_REGISTRY pull
# and push (no auth, so no credential of the runner's or the run's is ever
# offered to it: #2243 Codex P1-2), made once, removed at exit. Only the
# runner's CLI plugins are linked in.
lan_cfg=""
lan_config() {
  [ -z "$lan_cfg" ] || return 0
  local plugins=${DOCKER_CONFIG:-${HOME:-/nonexistent}/.docker}/cli-plugins
  local dir
  # #2243 round 2 P1-2: with no private dir, DOCKER_CONFIG would be empty and
  # Docker would read the runner's credentials; the caller skips the LAN.
  if ! dir=$(mktemp -d 2>/dev/null) || [ -z "$dir" ] || [ ! -d "$dir" ]; then
    echo "==> cannot create a private Docker config for CI_IMAGE_REGISTRY; not used" >&2
    return 1
  fi
  lan_cfg=$dir
  cleanup+=("$lan_cfg")
  [ ! -d "$plugins" ] || ln -s "$plugins" "$lan_cfg/cli-plugins" || true
}

# lan_pull <family> <hold> [ref]: 0 on a hit held, 1 when the registry is not
# used, 2 on a miss. The hit must be the digest of the ref (#2243 Codex
# P1-1); any other image is a miss, and its pulled name is dropped. With no
# digest ref the registry is not used: nothing vouches for what it serves.
lan_pull() {
  local family=$1 hold=$2 ref=${3:-} lanref tag digest id want=""
  [[ $ref != *@sha256:* ]] || want=${ref##*@}
  if [[ ${CI_IMAGE_REGISTRY} =~ ^[A-Za-z0-9-]+$ && ${CI_IMAGE_REGISTRY} != localhost ]]; then
    echo "::warning::ci-registry: CI_IMAGE_REGISTRY is a single-label name, which Docker reads as a Docker Hub namespace; not used" >&2
    return 1
  fi
  if ! lanref=$(lan_ref "$family"); then
    echo "==> CI_IMAGE_REGISTRY is not a host[:port]; not used" >&2
    return 1
  fi
  # #2243 Codex: the LAN registry is unauthenticated HTTP, so the digest it
  # serves proves nothing; a hit is taken only when it matches main's digest
  # read from the forge. Without that digest the job pulls from the forge or
  # builds on this runner.
  [ -n "$want" ] || { echo "==> no digest of main's for $family; $CI_IMAGE_REGISTRY not used" >&2; return 1; }
  if ! curl -fsS --max-time 5 -o /dev/null "http://${CI_IMAGE_REGISTRY}/v2/" 2>/dev/null; then
    echo "==> CI_IMAGE_REGISTRY does not answer; not used" >&2
    return 1
  fi
  tag=${lanref#"$CI_IMAGE_REGISTRY"/}
  lan_config || return 1
  [ -n "$lan_cfg" ] || return 1
  timeout "$(lan_timeout)" env DOCKER_CONFIG="$lan_cfg" docker pull --quiet "$lanref" >/dev/null 2>&1 || return 2
  digest=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$lanref" 2>/dev/null |
    while IFS= read -r d; do [[ $d != "${lanref%:*}@"* ]] || { echo "${d##*@}"; break; }; done)
  if [ "$digest" != "$want" ]; then
    echo "==> $lanref is ${digest:-of no digest}, not the digest of $ref; not used" >&2
    docker image rm "$lanref" >/dev/null 2>&1 || true
    return 2
  fi
  # #2243 Codex round 3 P1-2: the tags are mutable (a concurrent lan_push or a
  # rebuild can move them); the image ID is read once, from the checked
  # digest, and every later step names that ID.
  [ -n "$digest" ] || { echo "==> $lanref has no digest; not used" >&2; return 2; }
  id=$(docker image inspect -f '{{.Id}}' "${lanref%:*}@$digest" 2>/dev/null) || return 2
  [[ $id =~ ^sha256:[0-9a-f]{64}$ ]] || return 2
  docker tag "$id" "$tag" || return 2
  docker rm -f "$hold" >/dev/null 2>&1 || true
  docker create --pull never --name "$hold" "$id" true >/dev/null || return 2
  image=$id
  echo "==> pulled $lanref $digest" >&2
  echo "==> $hold holds $tag ($id) until the job's teardown" >&2
}

lan_push() {
  local family=$1 src=$2 lanref what="built"
  lanref=$(lan_ref "$family") || return 0
  [ "$src" = "${lanref#"$CI_IMAGE_REGISTRY"/}" ] || what="pulled from the forge"
  if ! lan_config || [ -z "$lan_cfg" ]; then
    echo "==> miss, $what, push failed" >&2
    return 0
  fi
  if docker tag "$src" "$lanref" && timeout "$(lan_timeout)" env DOCKER_CONFIG="$lan_cfg" docker push "$lanref" >/dev/null 2>&1; then
    echo "==> miss, $what and pushed $lanref" >&2
  else
    echo "==> miss, $what, push failed" >&2
  fi
  return 0
}

use() {
  [ $# -eq 2 ] || die "usage: use toolchain|it <ref>"
  check_family "$1"
  local family=$1 ref=$2 hold var=TOOLCHAIN lan_rc=1
  [ "$family" = toolchain ] || var=IT
  hold=$(hold_name "$family")
  image=""
  # #2299: ci-images outputs a pool image with no registry in it (a job
  # output that holds a secret is dropped); the secret supplies it here.
  if [ -n "$ref" ] && [ "${CI_POOL:-}" = true ] && [[ $ref == "go-xkms-ci-$family@"* ]]; then
    # Codex round 3 on #2302: the pool registry is on the LAN; a hosted
    # runner's pull would time out, so name the workflow fault at once.
    [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ] ||
      die "a pool image reference on a GitHub-hosted runner, which cannot reach the pool registry: ci-images hands one only when preflight puts every consumer on the pool"
    ref=$(pool_registry)/$ref
    pull_pool "$ref" "$hold" ||
      die "cannot pull the pool $family image after $attempts attempts; a consumer never rebuilds the image ci-images built on the pool"
    image=$ref
    printf '%s_IMAGE=%s\n%s_HOLD=%s\n' "$var" "$image" "$var" "$hold"
    return 0
  fi
  if [ -z "$ref" ] && [ "${CI_PUBLISH:-}" != true ] && [ "${CI_POOL:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
    die "no $family image reference on a same-repo pull request: ci-images builds it once on the pool, and a consumer never builds its own"
  fi
  if [ -z "$ref" ] && [ "${CI_PUBLISH:-}" = true ]; then
    # DS-9239: a missing reference never turns the job red.
    echo "::warning::ci-registry: no $family image reference on a push to main; building it on this runner" >&2
  fi
  [ -z "$ref" ] || check_main_ref "$ref"
  # #2243: CI_IMAGE_REGISTRY comes before the forge pull and the build.
  if [ -n "${CI_IMAGE_REGISTRY:-}" ]; then
    lan_pull "$family" "$hold" "$ref" && lan_rc=0 || lan_rc=$?
  fi
  if [ "$lan_rc" -ne 0 ]; then
    if [ -n "$ref" ] && pull_ref "$ref" "$hold"; then
      image=$ref
    elif [ -n "$ref" ]; then
      echo "==> cannot pull $ref; building it on this runner" >&2
      ref=""
      hold_local "$family" "$hold"
    else
      echo "==> no $family image of main's for this content; building it on this runner" >&2
      hold_local "$family" "$hold"
    fi
    [ "$lan_rc" -ne 2 ] || lan_push "$family" "${ref:-$(content_tag "$family")}"
  fi
  printf '%s_IMAGE=%s\n%s_HOLD=%s\n' "$var" "$image" "$var" "$hold"
}

release() {
  local hold
  for hold in "$@"; do
    [ -z "$hold" ] || docker rm -f "$hold" >/dev/null 2>&1 || true
  done
}

# image_held succeeds when the daemon holds image $1.
image_held() {
  docker image inspect -f '{{.Id}}' "$1" >/dev/null 2>&1
}

# tag_content tags image $1 as the content tag $2. Shards on one host tag the
# same content tag at once, and the daemon can refuse the loser ("failed to
# create an image"); that is success when $2 now names $1's image.
tag_content() {
  local want got
  docker tag "$1" "$2" && return 0
  want=$(docker image inspect -f '{{.Id}}' "$1" 2>/dev/null) || return 1
  got=$(docker image inspect -f '{{.Id}}' "$2" 2>/dev/null) || return 1
  [ -n "$want" ] && [ "$want" = "$got" ] || return 1
  echo "==> $2 was tagged by a concurrent job; it names the same image" >&2
}

# The integration images built from their own inputs alone, never the source
# tree, each named by a hash of those inputs (the Makefile's
# INTEGRATION_CONTENT_TAGS): image go-xkms-<family> has the content tag
# go-xkms-ci-<family>:<16 hex>, and main's copy in the handoff repository is
# <family>-<16 hex>-main.
content_re='^go-xkms-ci-(dev|softhsm|swtpm):[0-9a-f]{16}$'
# #3189: the image part of a merge_group run's handoff tag (handoff publish).
handoff_name_re='^[a-z0-9][a-z0-9._-]*$'

# content_tag_of prints the content tag INTEGRATION_CONTENT_TAGS gives image
# $1 (a repository name, no tag), or nothing when it has none.
content_tag_of() {
  local t family
  for t in ${INTEGRATION_CONTENT_TAGS:-}; do
    family=${t%%:*}
    family=${family#go-xkms-ci-}
    if [ "$1" = "go-xkms-$family" ]; then
      printf '%s\n' "$t"
      return 0
    fi
  done
}

# content_ref_of prints the digest reference INTEGRATION_CONTENT_REFS (the
# <image>=<ref> pairs `handoff find` looked up) gives image $1, or nothing.
content_ref_of() {
  local pair
  for pair in ${INTEGRATION_CONTENT_REFS:-}; do
    if [ "${pair%%=*}" = "$1" ]; then
      printf '%s\n' "${pair#*=}"
      return 0
    fi
  done
}

# content_main_tag prints main's tag in the handoff repository for content
# tag $1: go-xkms-ci-<family>:<hash> -> <family>-<hash>-main.
content_main_tag() {
  local family=${1%%:*}
  printf '%s-%s-main\n' "${family#go-xkms-ci-}" "${1##*:}"
}

# handoff publish <image:tag>... | handoff use <image=ref>... | handoff release
#
# #2525: the integration-images job builds the integration images once per
# run and hands them to the integration shards, which run on other pool
# hosts, through the registry. publish pushes each image under
# go-xkms-ci-handoff:run-<run id>-<attempt>-<n> (a merge_group run:
# mq-<run id>-<attempt>-<tree>-<image>, #3189) and prints <image>=<digest
# ref>, one per line (the image without its tag). use pulls each ref by digest,
# unless this host holds that digest already, and tags it
# <image>:$XKMS_IMAGE_TAG, the per-shard tag the suites start; with
# INTEGRATION_PULL_IMAGES set (make integration-images-pull sets it to the
# images of the shard's suites), only the images it names. The handoff's
# INTEGRATION_SERVER_ALIASES are checked against the local go-xkms-server
# image ID and receive that image's published digest without another push.
# release, the last step of a job that ran use, takes the shared names of the
# images use took off this host again (#3838, handoff_release).
#
# The images built from their own inputs alone, never the source tree (the
# devcontainer image go-xkms-dev, from the toolchain inputs; go-xkms-softhsm
# and go-xkms-swtpm, from their Dockerfiles, the scripts they read and the
# Alpine package index), are also named by their content:
# INTEGRATION_CONTENT_TAGS, go-xkms-ci-<family>:<hash> each (`make -s
# integration-content-images`). find looks one up in the handoff repository
# as <family>-<hash>-main and prints its digest reference, or nothing when it
# is not there (the integration-images job then builds that image). publish,
# on a push to main alone, also pushes each such image it built as
# <family>-<hash>-main, so the next run of the same inputs pulls it instead
# of building it; any other run (a pull request, a merge_group run) only
# reads what main published, as with the toolchain's <hash>-main. An image
# the run pulled by its content (INTEGRATION_CONTENT_REFS, find's results) is
# handed over by that same reference, never pushed again, and also when the
# daemon no longer holds it or publish's arguments do not name it (#4828). Any
# other image the daemon does not hold, and any name of INTEGRATION_IMAGE_NAMES
# that publish would not hand over, fails publish before its first push, by
# name. publish and use tag
# each image locally as its content tag as well, so the runner host keeps
# its layers across runs and the next pull of the same digest downloads
# nothing; scripts/reap-stale-ci-stacks.sh removes a content tag no job has
# tagged for REAP_IMAGE_MIN_AGE.
# handoff_push pushes image $1 to the handoff repository as $2 and prints
# <image>=<repo>@<digest>, with handoff publish's variables (repo, attempts,
# backoff) in scope. handoff publish runs one per image in the
# background; a failure exits that subshell alone, naming the image.
handoff_push() {
  local image=$1 target=$2 try d digest="" content ct
  docker tag "$image" "$target" || die "cannot tag $image as $target"
  # #2773: GHCR refused the seventh of a run's pushes once, after six
  # had gone through with the same login: a transient refusal is
  # retried with the use side's backoff before the run fails.
  # #3838: images of equal content share one digest reference, so another
  # job's handoff release on this daemon can remove it between the push and
  # the read of the digest: the push is then made again, which restores it.
  for ((try = 1; ; try++)); do
    if docker push "$target" >&2; then
      while IFS= read -r d; do
        case $d in "$repo@"*) digest=${d#"$repo@"} ;; esac
      done < <(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$target")
      [ -z "$digest" ] || break
      [ "$try" -lt "$attempts" ] || die "the push of $target reported no digest"
      echo "==> the push of $target left no digest (attempt $try of $attempts); retrying" >&2
    else
      [ "$try" -lt "$attempts" ] || die "$(registry_name "${repo%%/*}") refused the push of $target after $attempts attempts"
      echo "==> push of $target failed (attempt $try of $attempts); retrying" >&2
    fi
    sleep $((try * backoff))
  done
  # Untag the handoff name only; the image keeps its run tag.
  docker rmi "$target" >/dev/null 2>&1 || true
  check_ref "$repo@$digest"
  echo "==> handed over $image as $repo@$digest" >&2
  printf '%s=%s@%s\n' "${image%:*}" "$repo" "$digest"
  # A content-named image this run built is saved under its content for
  # the next run of the same inputs, from a push to main alone. A
  # failed save costs the next run a build, never this run its images.
  ct=$(content_tag_of "${image%:*}")
  if [ -n "$ct" ]; then
    if [ "${GITHUB_EVENT_NAME:-}" = push ] && [ "${GITHUB_REF:-}" = refs/heads/main ]; then
      content=$repo:$(content_main_tag "$ct")
      if docker tag "$image" "$content" && docker push "$content" >&2; then
        echo "==> saved $image as $content" >&2
      else
        warn "handoff publish: cannot push $content; the next run of these inputs builds ${image%:*}"
      fi
      docker rmi "$content" >/dev/null 2>&1 || true
    else
      echo "==> only a push to main saves $image under its content; this ${GITHUB_EVENT_NAME:-local} run reads it" >&2
    fi
  fi
}

# handoff_take makes this host hold image $1 as $2, its digest reference, and
# tags it <image>:$tag, the per-shard tag the suites start, with handoff
# use's variables (tag, attempts, backoff) in scope. handoff use runs
# one per image in the background; a failure exits that subshell alone,
# naming the image.
#
# A digest this host already holds is not pulled again: the image is looked
# up by its digest reference, never by a tag, so only the exact content
# counts. A miss pulls. The image also gets a host tag, <prefix>handoff:
# <digest hex>. This job's handoff release removes it with the digest
# reference (#3838). After a job killed before that step
# scripts/reap-stale-ci-stacks.sh finds the host tag, and removes it with the
# digest reference once no job has tagged it for REAP_IMAGE_MIN_AGE; the
# killed job's own <image>:<job tag> it finds by the tag's prefix. Look-up,
# pull and tags are one step: the reaper, or the release of another job on
# this host that took the same digest, can remove the digest reference
# between them, so when either tag fails the look-up starts over and pulls.
# Every job tags its own <image>:<job tag>, so concurrent runs never share a
# name the suites start, and no other job's release removes the image under
# them.
handoff_take() {
  local image=$1 ref=$2 keep try how start ct
  keep=${CI_STACK_PREFIX:-go-xkms-ci-}handoff:${ref##*@sha256:}
  for ((try = 1; ; try++)); do
    start=$SECONDS
    if docker image inspect --format '{{.Id}}' "$ref" >/dev/null 2>&1; then
      how="on this host"
    elif docker pull --quiet "$ref" >/dev/null; then
      how="pulled"
    else
      how=""
    fi
    [ -n "$how" ] && docker tag "$ref" "$image:$tag" && docker tag "$ref" "$keep" && break
    [ "$try" -lt "$attempts" ] || die "cannot pull and tag $ref as $image:$tag after $attempts attempts"
    echo "==> pull and tag of $ref failed (attempt $try of $attempts); retrying" >&2
    sleep $((try * backoff))
  done
  echo "==> $image: $how in $((SECONDS - start)) s" >&2
  echo "==> $image:$tag is $ref" >&2
  # A content-named image keeps its content tag on this host, so the next
  # run's pull of the same digest downloads nothing.
  ct=$(content_tag_of "$image")
  if [ -n "$ct" ]; then
    tag_content "$image:$tag" "$ct" || die "cannot tag $image:$tag as $ct"
  fi
}

# handoff_record prints the path of the file that lists the digest references
# the job of tag $1 took, one per line: handoff use writes it, handoff release
# reads it. It is under the runner's per-job RUNNER_TEMP (a local run: the
# temporary directory), and the job tag in its name keeps two jobs apart where
# a host gives both the same directory.
handoff_record() {
  [[ $1 =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] || die "XKMS_IMAGE_TAG '$1' is not an image tag"
  printf '%s/%shandoff-%s.refs\n' "${RUNNER_TEMP:-${TMPDIR:-/tmp}}" "${CI_STACK_PREFIX:-go-xkms-ci-}" "$1"
}

# handoff_note adds digest reference $2 to record $1. handoff use calls it in
# its own shell before it starts the take, so the parallel takes write nothing
# and a job that dies in a pull has its reference on record. A record that
# cannot be written costs the release, never the job: the reaper removes the
# image by its age.
handoff_note() {
  if [ -L "$1" ] || ! { printf '%s\n' "$2" >>"$1"; } 2>/dev/null; then
    warn "handoff use: cannot record $2; this job's release leaves it to the reaper"
  fi
}

# handoff_release removes from this host, for each digest reference the job of
# tag $1 recorded, the two names jobs share: the digest reference and the host
# tag (#3838). The job's own <image>:<job tag> went with its teardown, so the
# image goes with its last name, unless a content tag or another job still
# names it: a removal by name, never forced, only untags such an image. After
# a teardown that failed the job tag is the reaper's.
#
# The host tag goes last: whatever stops the release before it leaves the
# reaper its handle. A name already gone is done. An image in use, or any
# other refusal, is a warning. The closing line counts the names Docker removed
# apart from those it refused and those already gone. One removal gets CI_IMAGE_TIMEOUT seconds, 60 at
# most; when the daemon does not answer in that time the rest is the reaper's.
#
# The whole release gets HANDOFF_RELEASE_BUDGET seconds, 200 by default, as
# REAP_BUDGET bounds the reaper: it starts no removal once they have passed and
# cuts a removal's limit to what is left of them. The names it leaves are one
# warning, never a failure. The budget and the last removal's kill delay end
# before the step's timeout-minutes, which would fail the job
# (internal/buildgates, TestHandoffReleaseEndsBeforeItsStep).
handoff_release() {
  local record line ref name out rc limit left n=0 i removed=0 refused=0 gone=0 start=$SECONDS budget=${HANDOFF_RELEASE_BUDGET:-200}
  local -a lines=() taken=()
  local -A seen=()
  [[ $budget =~ ^(0|[1-9][0-9]{0,5})$ ]] || budget=200
  record=$(handoff_record "$1")
  if [ ! -e "$record" ] && [ ! -L "$record" ]; then
    echo "==> handoff release: this job took no handed-over image" >&2
    return 0
  fi
  if [ -L "$record" ] || [ ! -f "$record" ] || [ ! -O "$record" ]; then
    warn "handoff release: this job's record is not a file of its own; its images are left to the reaper"
    return 0
  fi
  mapfile -t lines <"$record"
  for line in "${lines[@]}"; do
    n=$((n + 1))
    if ! (check_ref "$line") 2>/dev/null; then
      warn "handoff release: line $n of this job's record is not a digest reference; skipped"
      continue
    fi
    ref=$line
    [ -z "${seen[$ref]:-}" ] || continue
    seen[$ref]=1
    taken+=("$ref" "${CI_STACK_PREFIX:-go-xkms-ci-}handoff:${ref##*@sha256:}")
  done
  for ((i = 0; i < ${#taken[@]}; i++)); do
    name=${taken[i]}
    limit=$(lan_timeout)
    [ "$limit" -le 60 ] || limit=60
    left=$((budget - (SECONDS - start)))
    [ "$left" -gt 0 ] || break
    [ "$limit" -le "$left" ] || limit=$left
    rc=0
    out=$(timeout -k 5 "$limit" docker rmi "$name" 2>&1) || rc=$?
    case $rc in
      0)
        removed=$((removed + 1))
        continue
        ;;
      124 | 137)
        # A removal the budget cut short is one of the names left.
        [ "$limit" -lt "$left" ] || break
        warn "handoff release: the removal of $name did not answer within $limit s; the rest is left to the reaper"
        rm -f -- "$record"
        return 0
        ;;
    esac
    case $out in
      *[Nn]"o such image"* | *"reference does not exist"*) gone=$((gone + 1)) ;;
      *)
        refused=$((refused + 1))
        warn "handoff release: cannot remove $name: ${out//$'\n'/ }"
        ;;
    esac
  done
  rm -f -- "$record"
  if [ "$i" -lt "${#taken[@]}" ]; then
    warn "handoff release: the $budget s budget is spent; $((${#taken[@]} - i)) name(s) are left to the reaper"
    return 0
  fi
  echo "==> handoff release: released $removed reference(s); $refused refused, $gone already gone" >&2
}

handoff() {
  [ $# -ge 1 ] || die "usage: handoff publish <image:tag>... | handoff use <image=ref>... | handoff find <go-xkms-ci-<family>:hash> | handoff release"
  local cmd=$1 host repo run attempt n=0 image target d digest ref pair tag try backoff=${CI_REGISTRY_BACKOFF:-10}
  local keep how start ct tree="" key name
  local scheme reply rc user token
  local jobs=${CI_REGISTRY_PUSH_JOBS:-4} results record i=0 k rc
  local pull_jobs=${CI_REGISTRY_PULL_JOBS:-8} names=${INTEGRATION_IMAGE_NAMES:-} wanted=${INTEGRATION_PULL_IMAGES:-}
  local server_aliases=${INTEGRATION_SERVER_ALIASES:-} server="" server_id alias alias_ref alias_id server_index=""
  local -a pids=() handed=() aliases=() listed=() missing=()
  shift
  [[ $backoff =~ ^[0-9]+$ ]] || die "CI_REGISTRY_BACKOFF is not a number of seconds"
  for ct in ${INTEGRATION_CONTENT_TAGS:-}; do
    [[ $ct =~ $content_re ]] || die "INTEGRATION_CONTENT_TAGS names '$ct', which is not go-xkms-ci-<dev|softhsm|swtpm>:<16 hex>"
  done
  for pair in ${INTEGRATION_CONTENT_REFS:-}; do
    [ -n "$(content_tag_of "${pair%%=*}")" ] || die "INTEGRATION_CONTENT_REFS names '${pair%%=*}', which INTEGRATION_CONTENT_TAGS gives no content tag"
  done
  case $cmd in
    find)
      [ $# -eq 1 ] && [[ $1 =~ $content_re ]] || die "usage: handoff find go-xkms-ci-<dev|softhsm|swtpm>:<16 hex>"
      image=${1%%:*}
      image=go-xkms-${image#go-xkms-ci-}
      host=$(registry_host)
      scheme=$(registry_scheme "$host")
      repo=$(main_repo handoff "$host")
      target=$repo:$(content_main_tag "$1")
      read_credential "$host"
      rc=0
      if [ -n "$user" ]; then
        remote_digest "$target" "$scheme" "$user" "$token" || rc=$?
      else
        remote_digest "$target" "$scheme" || rc=$?
      fi
      if [ "$rc" -eq "${lookup_rc[missing]}" ]; then
        echo "==> no $target yet; this run builds $image" >&2
        return 0
      fi
      if [ "$rc" -ne 0 ]; then
        warn "handoff find: $(lookup_failure "$rc" "$target" "$host" "the run's token" "$reply"); this run builds $image"
        return 0
      fi
      check_ref "$repo@$digest"
      echo "==> $target is $digest; this run pulls it instead of building it" >&2
      printf '%s@%s\n' "$repo" "$digest"
      ;;
    publish)
      run=${GITHUB_RUN_ID:-} attempt=${GITHUB_RUN_ATTEMPT:-}
      [[ $run =~ ^[0-9]+$ && $attempt =~ ^[0-9]+$ ]] || die "handoff publish needs GITHUB_RUN_ID and GITHUB_RUN_ATTEMPT"
      [[ $jobs =~ ^[1-9][0-9]*$ ]] || die "CI_REGISTRY_PUSH_JOBS is not a positive number"
      [ -z "${INTEGRATION_IMAGE_NAMES+set}" ] || [ -n "${names//[[:space:]]/}" ] ||
        die "handoff publish: INTEGRATION_IMAGE_NAMES is set and names no image"
      host=$(push_host)
      repo=$(main_repo handoff "$host")
      # #4828: the set is complete before the first push. The arguments are
      # what the daemon listed, so an image it lost is not among them. One the
      # run found by its content needs no daemon: its reference is handed
      # over. Any other one is missing, and each is named.
      for pair in ${INTEGRATION_CONTENT_REFS:-}; do
        image=${pair%%=*} ref=${pair#*=}
        check_ref "$ref"
        [ "${ref%%@*}" = "$repo" ] || die "INTEGRATION_CONTENT_REFS gives $image '$ref', which is not in $repo"
      done
      for image in "$@"; do
        [[ $image == *:* ]] || die "handoff publish: '$image' carries no tag"
        listed+=("${image%:*}")
        [ -z "$(content_ref_of "${image%:*}")" ] || continue
        image_held "$image" || missing+=("${image%:*}")
      done
      for image in $names; do
        [[ " ${listed[*]} " != *" $image "* ]] || continue
        [ -n "$(content_ref_of "$image")" ] || missing+=("$image")
      done
      [ "${#missing[@]}" -eq 0 ] ||
        die "handoff publish: the daemon does not hold ${missing[*]}, and the run has no content reference for it; nothing is handed over"
      [ $# -ge 1 ] || die "handoff publish: no image to hand over"
      tag=${1##*:}
      for pair in ${INTEGRATION_CONTENT_REFS:-}; do
        image=${pair%%=*}
        [[ " ${listed[*]} " == *" $image "* ]] || set -- "$@" "$image:$tag"
      done
      # #3189: a merge_group run keys its images to its run and to the tree
      # it built, mq-<run id>-<attempt>-<tree>-<image>, so the push to main
      # of that tree finds them (queue-cache); every other run keys them
      # run-<run id>-<attempt>-<n>, which no run reads by name. Neither tag
      # is one a later run reads as a layer cache: only queue-cache, on a
      # push to main, moves one.
      if [ "${GITHUB_EVENT_NAME:-}" = merge_group ] && ! tree=$(git rev-parse --verify -q 'HEAD^{tree}'); then
        tree=""
        warn "handoff publish: cannot read this merge group run's tree; its images go out as run-$run-$attempt-<n>, which no push to main finds"
      fi
      # CI tags the root Dockerfile's one build for six other services.
      # Require every alias to be present and have the canonical image's
      # full ID before any push. Only that image needs a registry manifest;
      # the other service names will carry its exact digest.
      if [ -n "$server_aliases" ]; then
        for image in "$@"; do
          if [ "${image%:*}" = go-xkms-server ]; then
            [ -z "$server" ] || die "handoff publish: more than one canonical server image"
            server=$image
          fi
        done
        [ -n "$server" ] || die "handoff publish: server aliases require go-xkms-server"
        server_id=$(docker image inspect -f '{{.Id}}' "$server") ||
          die "handoff publish: cannot inspect $server"
        [[ $server_id =~ ^sha256:[0-9a-f]{64}$ ]] || die "handoff publish: invalid image ID for $server"
        for alias in $server_aliases; do
          [[ $alias =~ $handoff_name_re && $alias != go-xkms-server ]] ||
            die "handoff publish: invalid server alias '$alias'"
          [ -z "$(cache_tag_of "$alias")$(content_tag_of "$alias")" ] ||
            die "handoff publish: a cache or content image cannot be a server alias: $alias"
          alias_ref=$alias:${server##*:}
          [[ " $* " == *" $alias_ref "* ]] || die "handoff publish: missing server alias $alias_ref"
          for image in "$@"; do
            if [ "${image%:*}" = "$alias" ] && [ "$image" != "$alias_ref" ]; then
              die "handoff publish: unexpected tag on server alias $image"
            fi
          done
          alias_id=$(docker image inspect -f '{{.Id}}' "$alias_ref") ||
            die "handoff publish: cannot inspect $alias_ref"
          [ "$alias_id" = "$server_id" ] || die "handoff publish: $alias_ref does not name the checked server image $server"
        done
      fi
      private_config
      push_login "$host"
      results=$(mktemp -d)
      cleanup+=("$results")
      # The pushes run in parallel, CI_REGISTRY_PUSH_JOBS at a time (each
      # compresses and uploads its own layers); the refs are printed in the
      # order of the arguments, and the first push that fails fails the
      # publish after the refs before it.
      for image in "$@"; do
        i=$((i + 1))
        if [[ " $server_aliases " == *" ${image%:*} "* ]]; then
          aliases[i]=${image%:*}
          continue
        fi
        [ "$image" != "$server" ] || server_index=$i
        ct=$(content_tag_of "${image%:*}")
        if [ -n "$ct" ]; then
          # The run pulled this image by its content (find): the shards
          # take that same digest, which a runner host that ran an earlier
          # run of these inputs already holds. This host's content tag needs
          # the image here; the reference does not (#4828).
          ref=$(content_ref_of "${image%:*}")
          if [ -n "$ref" ] && ! image_held "$image"; then
            echo "==> $image is no longer on this daemon; its content reference is handed over without it" >&2
          elif ! tag_content "$image" "$ct"; then
            if [ -z "$ref" ] || image_held "$image"; then
              die "cannot tag $image as $ct"
            fi
            echo "==> $image is no longer on this daemon; its content reference is handed over without it" >&2
          fi
          if [ -n "$ref" ]; then
            echo "==> handed over $image as $ref (its content, $ct)" >&2
            printf '%s=%s\n' "${image%:*}" "$ref" >"$results/$i"
            pids[i]=""
            continue
          fi
        fi
        n=$((n + 1))
        while [ "$(jobs -rp | wc -l)" -ge "$jobs" ]; do
          wait -n || true
        done
        key=run-$run-$attempt-$n
        name=${image%:*}
        name=${name#go-xkms-}
        [ -z "$tree" ] || ! [[ $name =~ $handoff_name_re ]] || key=mq-$run-$attempt-$tree-$name
        handoff_push "$image" "$repo:$key" >"$results/$i" &
        pids[i]=$!
      done
      if [ -n "$server_index" ]; then
        if ! wait "${pids[server_index]}"; then
          wait || true
          exit 1
        fi
        pids[server_index]=""
        ref=$(<"$results/$server_index")
        ref=${ref#*=}
        check_ref "$ref"
      fi
      for ((k = 1; k <= i; k++)); do
        if [ -n "${aliases[k]:-}" ]; then
          printf '%s=%s\n' "${aliases[k]}" "$ref"
          continue
        fi
        if [ -n "${pids[k]}" ] && ! wait "${pids[k]}"; then
          wait || true
          exit 1
        fi
        cat "$results/$k"
      done
      ;;
    use)
      tag=${XKMS_IMAGE_TAG:-}
      [ -n "$tag" ] || die "handoff use needs XKMS_IMAGE_TAG, the tag this job's suites start"
      [[ $pull_jobs =~ ^[1-9][0-9]*$ ]] || die "CI_REGISTRY_PULL_JOBS is not a positive number"
      record=$(handoff_record "$tag")
      host=$(registry_host)
      private_config
      read_login "$host"
      results=$(mktemp -d)
      cleanup+=("$results")
      start=$SECONDS
      # Every pair is checked before any pull: a handed-over image that
      # INTEGRATION_IMAGE_NAMES (the Makefile's list of what
      # integration-images builds) does not name fails the shard, so no
      # image reaches the shards without a suite declaration that can name
      # it. An image of the list that INTEGRATION_PULL_IMAGES (the images of
      # this shard's suites) does not name is not pulled; an image it names
      # that was not handed over fails the shard.
      for pair in "$@"; do
        image=${pair%%=*} ref=${pair#*=}
        [ -n "$image" ] && [ "$image" != "$pair" ] || die "'$pair' is not <image>=<ref>"
        check_ref "$ref"
        [ "${ref%%/*}" = "$host" ] || die "'$ref' is not in this run's registry, $host"
        if [ -n "$names" ] && [[ " $names " != *" $image "* ]]; then
          die "handed over $image, which INTEGRATION_IMAGE_NAMES does not name: add it there and to the IT_IMAGES.<suite> of each suite that starts it"
        fi
        handed+=("$image")
      done
      # go-xkms-dev excepted: a handoff without it (a run before #2690)
      # leaves it to make integration-images-pull, which builds it.
      for image in $wanted; do
        [ "$image" != go-xkms-dev ] || continue
        [[ " ${handed[*]} " == *" $image "* ]] || die "this shard's suites start $image, which the integration-images job did not hand over"
      done
      # The pulls run in parallel, CI_REGISTRY_PULL_JOBS at a time: the
      # daemon fetches the layers the images share once.
      for pair in "$@"; do
        image=${pair%%=*} ref=${pair#*=}
        if [ -n "$wanted" ] && [[ " $wanted " != *" $image "* ]]; then
          echo "==> $image: not started by this shard's suites; not pulled" >&2
          continue
        fi
        i=$((i + 1))
        while [ "$(jobs -rp | wc -l)" -ge "$pull_jobs" ]; do
          wait -n || true
        done
        handoff_note "$record" "$ref"
        handoff_take "$image" "$ref" >"$results/$i" 2>&1 &
        pids[i]=$!
      done
      rc=0
      for ((k = 1; k <= i; k++)); do
        wait "${pids[k]}" || rc=1
        cat "$results/$k" >&2
      done
      [ "$rc" -eq 0 ] || exit 1
      echo "==> handoff use: $i of $# handed-over images in $((SECONDS - start)) s" >&2
      ;;
    release)
      [ $# -eq 0 ] || die "usage: handoff release (it takes no argument: it reads this job's record)"
      [ -n "${XKMS_IMAGE_TAG:-}" ] || die "handoff release needs XKMS_IMAGE_TAG, the tag handoff use ran with"
      handoff_release "$XKMS_IMAGE_TAG"
      ;;
    *) die "usage: handoff publish <image:tag>... | handoff use <image=ref>... | handoff find <go-xkms-ci-<family>:hash> | handoff release" ;;
  esac
}

# buildcache restore|save <builder>
#
# The xkms-server image (the root Dockerfile) compiles xkmsd and the module
# with its Go build cache and module download in two BuildKit cache mounts,
# go-xkms-server-gocache and go-xkms-server-gomodcache. CI builds it on a
# per-job builder, <builder>, removed with the job, so without these the
# mounts start empty and every run compiles everything. restore, before the
# build, fills both mounts from the handoff repository's gocache-<key>-main;
# save, after it, pushes them back there as gocache-<key>-main (one layer
# each, so an unchanged module download uploads nothing). Only a push to main
# saves, as with the toolchain's <hash>-main: pull request and merge_group
# runs read what main compiled and never write what the next run reads. <key>
# hashes the Dockerfile's FROM lines: a new Go image starts a new cache.
#
# A cache is never a gate: a missing one is a cold build; a lookup, pull or
# restore that fails is a warning and a cold build (the build itself never
# skips anything); a save that fails is a warning, and the next run reads the
# cache an earlier run saved.
buildcache() {
  [ $# -eq 2 ] || die "usage: buildcache restore|save <builder>"
  local cmd=$1 builder=$2 key base host scheme repo target dir user token digest reply rc=0
  # buildx keeps its builders under the Docker config's buildx directory, so
  # the private config links the runner's (the builder the job set up).
  local buildx_state=${DOCKER_CONFIG:-${HOME:-/nonexistent}/.docker}/buildx
  local mounts='--mount=type=cache,id=go-xkms-server-gocache,target=/gocache,uid=1000,gid=1000 --mount=type=cache,id=go-xkms-server-gomodcache,target=/gomodcache,uid=1000,gid=1000'
  [[ $builder =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || die "buildcache: '$builder' is not a buildx builder name"
  [ -f Dockerfile ] || die "buildcache runs at the repository root, where the xkms-server Dockerfile is"
  key=$(grep -E '^FROM ' Dockerfile | sha256sum | cut -c1-16)
  base=$(awk '/^FROM /{print $2; exit}' Dockerfile)
  [ -n "$base" ] || die "buildcache: the Dockerfile names no base image"
  dir=$(mktemp -d)
  cleanup+=("$dir")
  case $cmd in
    restore)
      host=$(registry_host)
      scheme=$(registry_scheme "$host")
      repo=$(main_repo handoff "$host")
      target=$repo:gocache-$key-main
      read_credential "$host"
      if [ -n "$user" ]; then
        remote_digest "$target" "$scheme" "$user" "$token" || rc=$?
      else
        remote_digest "$target" "$scheme" || rc=$?
      fi
      if [ "$rc" -eq "${lookup_rc[missing]}" ]; then
        echo "==> no $target yet; the xkms-server image compiles cold" >&2
        return 0
      fi
      if [ "$rc" -ne 0 ]; then
        warn "buildcache restore: $(lookup_failure "$rc" "$target" "$host" "the run's token" "$reply"); the xkms-server image compiles cold"
        return 0
      fi
      check_ref "$repo@$digest"
      private_config
      [ ! -d "$buildx_state" ] || ln -s "$buildx_state" "$DOCKER_CONFIG/buildx"
      read_login "$host"
      printf '%s\n' "FROM $repo@$digest AS cache" "FROM $base" \
        "RUN --mount=type=bind,from=cache,target=/seed $mounts cp -a /seed/gocache/. /gocache/ && cp -a /seed/gomodcache/. /gomodcache/ && chown -R 1000:1000 /gocache /gomodcache" >"$dir/Dockerfile"
      if docker buildx build --builder "$builder" --output type=cacheonly "$dir" >&2; then
        echo "==> restored the Go build cache from $repo@$digest into $builder" >&2
      else
        warn "buildcache restore: cannot load $repo@$digest into $builder; the xkms-server image compiles cold"
      fi
      ;;
    save)
      if [ "${GITHUB_EVENT_NAME:-}" != push ] || [ "${GITHUB_REF:-}" != refs/heads/main ]; then
        echo "==> only a push to main saves the Go build cache; this ${GITHUB_EVENT_NAME:-local} run reads it" >&2
        return 0
      fi
      host=$(push_host)
      repo=$(main_repo handoff "$host")
      target=$repo:gocache-$key-main
      private_config
      [ ! -d "$buildx_state" ] || ln -s "$buildx_state" "$DOCKER_CONFIG/buildx"
      # push_login dies on a refused login; here that is a warning.
      if ! (push_login "$host"); then
        warn "buildcache save: no login to $(registry_name "$host"); the next run reads the cache an earlier run saved"
        return 0
      fi
      printf '%s\n' "FROM $base AS dump" \
        "RUN $mounts mkdir /out && cp -a /gomodcache /out/gomodcache && cp -a /gocache /out/gocache" \
        "FROM scratch" "COPY --from=dump /out/gomodcache /gomodcache" "COPY --from=dump /out/gocache /gocache" >"$dir/Dockerfile"
      if docker buildx build --builder "$builder" --no-cache --provenance=false \
        --output "type=image,name=$target,push=true,oci-mediatypes=true,compression=zstd" "$dir" >&2; then
        echo "==> saved the Go build cache of $builder as $target" >&2
      else
        warn "buildcache save: cannot push $target; the next run reads the cache an earlier run saved"
      fi
      ;;
    *) die "usage: buildcache restore|save <builder>" ;;
  esac
}

# retain keeps the newest two generations of family $1 on the release
# runner's daemon and removes the older ones (#1789): every main commit leaves
# a new IT generation under its local and registry names, and nothing else
# removes them there. A generation is one image ID, whatever names it has; an
# image a container uses is kept, and `docker rmi` runs without -f, by name,
# since it refuses an ID with several names. A failed removal or inspect is a
# warning and retain goes on. It reads the local daemon alone and prints
# nothing on stdout.
retain() {
  [ $# -eq 1 ] || die "usage: retain toolchain|it"
  check_family "$1"
  [ "${CI_PUBLISH:-}" = true ] || die "retain runs on the release runner on a push to main alone, and CI_PUBLISH is not true"
  local family=$1 local_repo listing repo tag id created generations name users tags n=0
  local -A names=()
  case $family in
    toolchain) local_repo=go-xkms-toolchain ;;
    it) local_repo=go-xkms-ci-it ;;
  esac
  if ! listing=$(docker images --no-trunc --format '{{.Repository}} {{.Tag}} {{.ID}}'); then
    warn "retain: cannot list the $family images; nothing removed"
    return 0
  fi
  while read -r repo tag id; do
    case $repo in
      "$local_repo" | */go-xkms-ci-"$family") ;;
      *) continue ;;
    esac
    [ "$tag" != "<none>" ] || continue
    names[$id]+="$repo:$tag "
  done <<<"$listing"
  generations=$(
    for id in "${!names[@]}"; do
      if created=$(docker image inspect -f '{{.Created}}' "$id"); then
        printf '%s %s\n' "$created" "$id"
      else
        warn "retain: cannot inspect $id; it is kept"
      fi
    done | sort -r
  )
  while read -r created id; do
    [ -n "$id" ] || continue
    n=$((n + 1))
    [ "$n" -gt 2 ] || continue
    if ! users=$(docker ps -aq --filter "ancestor=$id"); then
      warn "retain: cannot list the containers of $id; it is kept"
      continue
    fi
    if [ -n "$users" ]; then
      echo "==> retain: ${names[$id]% } ($id) is used by a container; it is kept" >&2
      continue
    fi
    read -ra tags <<<"${names[$id]}"
    for name in "${tags[@]}"; do
      docker rmi "$name" >&2 || warn "retain: cannot remove $name"
    done
  done <<<"$generations"
}

# The job-scoped Docker config (DOCKER_CONFIG) a login may write to: never the
# runner user's own, which every later job on the runner reads.
job_config() {
  local cfg=${DOCKER_CONFIG:-}
  [ -n "$cfg" ] && [ -d "$cfg" ] || die "$1 needs DOCKER_CONFIG, a job-scoped Docker config directory"
  [ "$(cd "$cfg" && pwd -P)" != "$(cd "${HOME:-/nonexistent}/.docker" 2>/dev/null && pwd -P)" ] ||
    die "$1: DOCKER_CONFIG is the runner user's own config"
}

# The cache tag of each image the integration-images job saves as the layer
# cache (#2690): test/integration/cache/*.cache-from.yml read these tags.
cache_tag_of() {
  case $1 in
    go-xkms-server) echo server ;;
    go-xkms-softhsm) echo softhsm ;;
    go-xkms-swtpm) echo swtpm ;;
    go-xkms-integration-suite) echo suite ;;
    go-xkms-integration-suite-softhsm) echo suite-softhsm ;;
  esac
}

# #3189: the queue cache tag of each image, queue-<cache tag> (queue-dev for
# the devcontainer image), in the handoff repository:
# test/integration/cache/*.cache-from.yml read these tags (IT_CACHE_HANDOFF)
# next to main's cache tags. Only queue-cache, on a push to main, moves one,
# to the image the merge group run that built main's tree handed to its
# shards: until main's push has saved the cache of a changed image input,
# that run's images are the only warm layers there are.
queue_images='go-xkms-dev go-xkms-server go-xkms-softhsm go-xkms-swtpm go-xkms-integration-suite go-xkms-integration-suite-softhsm'
queue_tag_of() {
  local t
  case $1 in
    go-xkms-dev) echo queue-dev ;;
    *)
      t=$(cache_tag_of "$1")
      [ -z "$t" ] || echo "queue-$t"
      ;;
  esac
}

# cache-save <image:tag>...: #2690, writes the integration-images layer cache.
# Each image with a cache tag (cache_tag_of) is pushed from the daemon to the
# cache repository under that tag. The images carry their layer cache inline
# (test/integration/cache/*.cache-to.yml, cache_to type=inline, which holds
# only the final image's layers), so nothing leaves the host but the images
# themselves, and the job runs this only after check-run-images passed on
# them (Ruling 888): no intermediate stage and no unchecked layer is pushed.
# Only a push to main writes the cache (Tenant 02:32Z (a)); any other run is
# refused here as well as by the workflow step's condition. A failed push
# warns and leaves the old cache: the next run builds with less cache.
cache_save() {
  [ $# -ge 1 ] || die "usage: cache-save <image:tag>..."
  [ "${GITHUB_EVENT_NAME:-}" = push ] && [ "${GITHUB_REF:-}" = refs/heads/main ] ||
    die "cache-save: only a push to main writes the layer cache, not this ${GITHUB_EVENT_NAME:-local} run"
  local i name tag host repo n=0
  job_config cache-save
  for i in "$@"; do
    [[ $i == go-xkms-*:* ]] || die "cache-save: '$i' is not a go-xkms image:tag"
  done
  host=$(push_host) || exit 1
  repo=$(main_repo buildcache "$host") || exit 1
  push_login "$host"
  for i in "$@"; do
    name=${i%%:*}
    tag=$(cache_tag_of "$name")
    [ -n "$tag" ] || continue
    if ! docker image inspect "$i" >/dev/null 2>&1; then
      echo "::warning::cache-save: no image $i in the daemon; its layer cache stays as it was"
      continue
    fi
    if docker tag "$i" "$repo:$tag" && docker push -q "$repo:$tag" >/dev/null; then
      n=$((n + 1))
      echo "==> saved the layer cache of $i as $repo:$tag" >&2
    else
      echo "::warning::cache-save: the push of $i as $repo:$tag failed; its layer cache stays as it was"
    fi
    docker image rm "$repo:$tag" >/dev/null 2>&1 || true
  done
  echo "==> cache-save: $n layer cache images saved" >&2
}

# cache-login: logs in to the run registry for the integration-images job's
# layer cache (#2690) and prints the cache repository, next to the handoff
# repository in the registry owner's namespace. The login lands in the
# caller's DOCKER_CONFIG, which must be a job-scoped directory (job_config).
cache_login() {
  [ $# -eq 0 ] || die "usage: cache-login"
  local host
  job_config cache-login
  host=$(push_host) || exit 1
  push_login "$host"
  main_repo buildcache "$host"
}

# cache-handoff: #3189, prints the handoff repository whose queue-<tag> images
# (queue_tag_of) the integration-images builds read as a second layer cache
# source. It reads and writes nothing: cache-login's login covers the same
# host, and only queue-cache, on a push to main, moves those tags.
cache_handoff() {
  [ $# -eq 0 ] || die "usage: cache-handoff"
  local host
  host=$(push_host) || exit 1
  main_repo handoff "$host"
}


# tag_list reads the tag list of repository $1 (<host>/<name>) over scheme $2
# as remote_digest reads a manifest: anonymously, then once more with a token
# for a Bearer challenge or the credential in the variables named $3 (user)
# and $4 (token) for a Basic one. It follows the registry's Link header
# ("Listing Tags"), at most 100 pages of 1000 tags. It sets tag_pages to
# the pages' bodies and returns 0, or sets reply to what the registry said and
# returns lookup_rc's code. The caller declares tag_pages and reply.
tag_list() {
  local host=${1%%/*} name=${1#*/} scheme=$2 basic="" authorization="" dir status challenge url next page
  local link_re='<([^>]+)>[^,]*rel="?next'
  tag_pages="" reply=""
  dir=$(mktemp -d)
  cleanup+=("$dir")
  [ $# -eq 2 ] || basic=$(printf '%s:%s' "${!3}" "${!4}" | base64 | tr -d '\n')
  url="$scheme://$host/v2/$name/tags/list?n=1000"
  for ((page = 1; page <= 100; page++)); do
    tags_get "$url" || return $?
    if [ "$status" = 401 ] && [ -z "$authorization" ]; then
      challenge=$(header_value www-authenticate)
      case ${challenge,,} in
        "bearer "*) token_get "$challenge" || return $? ;;
        *) authorization=${basic:+"Basic $basic"} ;;
      esac
      if [ -n "$authorization" ]; then
        tags_get "$url" || return $?
      fi
    fi
    case $status in
      200) ;;
      404)
        reply="HTTP 404"
        return "${lookup_rc[missing]}"
        ;;
      401 | 403)
        reply="HTTP $status"
        return "${lookup_rc[refused]}"
        ;;
      *)
        reply="HTTP $status"
        return "${lookup_rc[unexpected]}"
        ;;
    esac
    tag_pages+=$(<"$dir/tags")$'\n'
    next=$(header_value link)
    [[ $next =~ $link_re ]] || return 0
    next=${BASH_REMATCH[1]}
    case $next in
      /v2/*) url="$scheme://$host$next" ;;
      "$scheme://$host/v2/"*) url=$next ;;
      *)
        reply="a Link header to another registry"
        return "${lookup_rc[unexpected]}"
        ;;
    esac
  done
  reply="more than 100 pages of tags"
  return "${lookup_rc[unexpected]}"
}

# tags_get GETs one tag list page, with tag_list's variables in scope.
tags_get() {
  local out rc=0
  out=$(auth_config | curl -sS --max-time 60 -o "$dir/tags" -D "$dir/headers" -K - -w '%{http_code}' "$1" 2>"$dir/error") || rc=$?
  if [ "$rc" -ne 0 ]; then
    request_error
    return "$(request_failure "$rc")"
  fi
  status=$out
}

# manifest_copy points tag $3 of repository $1 (<host>/<name>) at the
# manifest tag $2 names, over scheme $4, by the registry API alone (OCI
# Distribution Spec v1.1.1, "Pulling manifests" and "Pushing manifests"): a
# GET of $2's manifest and a PUT of the same bytes, with the Content-Type the
# registry served, under $3. The layers it names are in the same repository,
# so no layer moves and nothing builds. (Not buildx imagetools, which speaks
# https alone.) It authenticates as tag_list does: anonymously, then with a
# token for pull and push for a Bearer challenge, or the credential in the
# variables named $5 (user) and $6 (token) for a Basic one. It returns 0 when
# the registry stored the manifest, or sets reply to what the registry said
# and returns lookup_rc's code. The caller declares reply.
manifest_copy() {
  local host=${1%%/*} name=${1#*/} src=$2 dst=$3 scheme=$4 basic="" authorization="" dir status challenge url ctype out rc=0
  reply=""
  dir=$(mktemp -d)
  cleanup+=("$dir")
  [ $# -eq 4 ] || basic=$(printf '%s:%s' "${!5}" "${!6}" | base64 | tr -d '\n')
  url="$scheme://$host/v2/$name/manifests/$src"
  manifest_get "$url" || return $?
  if [ "$status" = 401 ] && [ -z "$authorization" ]; then
    challenge=$(header_value www-authenticate)
    case ${challenge,,} in
      "bearer "*) token_get "$challenge" "repository:$name:pull,push" || return $? ;;
      *) authorization=${basic:+"Basic $basic"} ;;
    esac
    if [ -n "$authorization" ]; then
      manifest_get "$url" || return $?
    fi
  fi
  case $status in
    200) ;;
    404)
      reply="HTTP 404 for $src"
      return "${lookup_rc[missing]}"
      ;;
    401 | 403)
      reply="HTTP $status for $src"
      return "${lookup_rc[refused]}"
      ;;
    *)
      reply="HTTP $status for $src"
      return "${lookup_rc[unexpected]}"
      ;;
  esac
  ctype=$(header_value content-type)
  ctype=${ctype%%;*}
  if [[ " ${manifest_types[*]} " != *" $ctype "* ]] || [ ! -s "$dir/manifest" ]; then
    reply="a reply for $src that is no manifest (Content-Type '$ctype')"
    return "${lookup_rc[unexpected]}"
  fi
  out=$(auth_config | curl -sS --max-time 60 -X PUT -H "Content-Type: $ctype" --data-binary "@$dir/manifest" -o /dev/null -D "$dir/headers" -K - -w '%{http_code}' "$scheme://$host/v2/$name/manifests/$dst" 2>"$dir/error") || rc=$?
  if [ "$rc" -ne 0 ]; then
    request_error
    return "$(request_failure "$rc")"
  fi
  case $out in
    201 | 200) return 0 ;;
    401 | 403)
      reply="HTTP $out for the PUT of $dst"
      return "${lookup_rc[refused]}"
      ;;
    *)
      reply="HTTP $out for the PUT of $dst"
      return "${lookup_rc[unexpected]}"
      ;;
  esac
}

# queue-cache: #3189, the integration-images job's first step on a push to
# main, before any build. It points each queue cache tag (queue_tag_of) of
# the handoff repository at the image the merge group run that built this
# commit's tree handed to its shards. A merge_group run hands its images over
# as mq-<run id>-<attempt>-<tree>-<image> (handoff publish), keyed to its run
# and to the tree it built. This reads the handoff repository's tag list
# (the registry API, with the run's token, which the job's packages
# permission lets read) and takes the newest run and attempt whose tags
# carry HEAD^{tree}: the merge queue fast-forwards main to the commit its
# group run tested, so that run built exactly this tree. Each tag moves by a
# registry retag (manifest_copy: the run's manifest written again under the
# queue tag, by the registry API; no layer moves and nothing builds). No such run
# (a push that did not come through the queue, a group whose images were
# all pulled by their content), a tag list or login the registry refuses, or
# a failed retag warns and leaves the tags as they were; it never fails the
# run. Any other run moves nothing. So only a push to main writes a tag a
# queue run reads, and only to images of the tree main now holds: a group
# that failed or was evicted never became main's tree and seeds no run.
queue_cache() {
  [ $# -eq 0 ] || die "usage: queue-cache"
  local host scheme repo tree tag_pages reply user token t r a run="" attempt="" found="" img qt src n=0
  local tag_re
  if [ "${GITHUB_EVENT_NAME:-}" != push ] || [ "${GITHUB_REF:-}" != refs/heads/main ]; then
    echo "==> queue-cache: only a push to main moves the queue cache tags; this ${GITHUB_EVENT_NAME:-local} run moves none" >&2
    return 0
  fi
  if ! tree=$(git rev-parse --verify -q 'HEAD^{tree}'); then
    warn "queue-cache: cannot read this commit's tree; the queue cache tags stay as they were"
    return 0
  fi
  host=$(push_host) || exit 1
  scheme=$(registry_scheme "$host") || exit 1
  repo=$(main_repo handoff "$host") || exit 1
  read_credential "$host"
  if [ -n "$user" ]; then
    tag_list "$repo" "$scheme" "$user" "$token" || {
      warn "queue-cache: cannot list the tags of $repo ($reply); the queue cache tags stay as they were"
      return 0
    }
  else
    tag_list "$repo" "$scheme" || {
      warn "queue-cache: cannot list the tags of $repo ($reply); the queue cache tags stay as they were"
      return 0
    }
  fi
  tag_re="^mq-([0-9]+)-([0-9]+)-$tree-"
  while read -r t; do
    [[ $t =~ $tag_re ]] || continue
    found+="$t "
    r=${BASH_REMATCH[1]} a=${BASH_REMATCH[2]}
    if [ -z "$run" ] || [ "$r" -gt "$run" ] || { [ "$r" -eq "$run" ] && [ "$a" -gt "$attempt" ]; }; then
      run=$r attempt=$a
    fi
  done < <(printf '%s' "$tag_pages" | grep -oE "\"mq-[0-9]+-[0-9]+-$tree-[a-z0-9._-]+\"" | tr -d '"')
  if [ -z "$run" ]; then
    warn "queue-cache: no merge group run handed over images of this tree ($tree); the queue cache tags stay as they were"
    return 0
  fi
  echo "==> queue-cache: merge group run $run (attempt $attempt) built this tree ($tree)" >&2
  for img in $queue_images; do
    qt=$(queue_tag_of "$img")
    src=mq-$run-$attempt-$tree-${img#go-xkms-}
    if [[ " $found " != *" $src "* ]]; then
      echo "==> queue-cache: run $run handed over no $img under its run (pulled by its content, or not built); $repo:$qt stays as it was" >&2
      continue
    fi
    if manifest_copy "$repo" "$src" "$qt" "$scheme" ${user:+"$user" "$token"}; then
      n=$((n + 1))
      echo "==> queue-cache: $repo:$qt is $repo:$src" >&2
    else
      warn "queue-cache: cannot point $repo:$qt at $repo:$src ($reply); it stays as it was"
    fi
  done
  echo "==> queue-cache: $n queue cache tags point at merge group run $run" >&2
}

main() {
  [ $# -ge 1 ] || die "usage: ci-registry.sh publish|resolve|pool|use|release|retain|handoff|cache-login|cache-handoff|queue-cache|cache-save|buildcache ..."
  local cmd=$1
  shift
  case $cmd in
    publish) publish "$@" ;;
    resolve) resolve "$@" ;;
    pool) pool "$@" ;;
    use) use "$@" ;;
    release) release "$@" ;;
    retain) retain "$@" ;;
    handoff) handoff "$@" ;;
    cache-login) cache_login "$@" ;;
    cache-handoff) cache_handoff "$@" ;;
    queue-cache) queue_cache "$@" ;;
    cache-save) cache_save "$@" ;;
    buildcache) buildcache "$@" ;;
    *) die "unknown command '$cmd'" ;;
  esac
}

main "$@"

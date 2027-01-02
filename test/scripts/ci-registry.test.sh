#!/bin/bash
# Shell-level tests for scripts/ci-registry.sh (ruling 169; the go-qrdb #1135
# pattern): the CI image handoff from the ci-images job to every consumer.
#
# These pin what the script may do with a registry and a credential: the
# registry is the forge's (or GHCR on GitHub), a forge push reads the release
# runner's RELEASE_REGISTRY* names alone (ruling 173), a forge read is
# anonymous, a GHCR read takes the run's token, a failed read degrades to a
# local build, a consumer never rebuilds an image main
# published, every reference is a digest, and no credential is ever printed.
#
# No Docker daemon or registry is involved: a fake `docker`, a fake `make` and
# a fake `curl` on PATH record every invocation and answer from FAKE_*
# variables. The fake curl is the registry: it serves the registry API (OCI
# Distribution Spec v1.1.1, the Distribution token flow) on one scheme,
# FAKE_SERVES, as a forge does. DOCKER_HOST points at a closed port, so a
# PATH mistake fails loudly.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT_UNDER_TEST="$REPO_ROOT/scripts/ci-registry.sh"
# GO_CACHE_ENV: the caller's Go cache settings, each only when the caller set
# it, so the env -i make never falls back to $HOME/go (#2295).
GO_CACHE_ENV=()
for v in GOMODCACHE GOPATH GOFLAGS GOPROXY GOSUMDB GOCACHE; do
  if [ -n "${!v+x}" ]; then GO_CACHE_ENV+=("$v=${!v}"); fi
done

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

FAKE_BIN="$WORK_DIR/bin"
CALL_LOG="$WORK_DIR/calls.log"
mkdir -p "$FAKE_BIN" "$WORK_DIR/home" "$WORK_DIR/tmp"

DIGEST="sha256:$(printf '%064d' 7)"
IMAGE_ID="sha256:$(printf 'a%.0s' {1..64})"
TOOLCHAIN_TAG="go-xkms-toolchain:0123456789abcdef"
IT_TAG="go-xkms-ci-it:fedcba9876543210"
FORGE="forge.invalid:3000"
SECRET="s3cr3t"-"run-token"
RELEASE_SECRET="s3cr3t"-"release-token"
BEARER_SECRET="s3cr3t"-"bearer-token"
# The manifest the fake registry serves, ending in a newline: its digest is
# the sha256 of these exact bytes, the newline included.
MANIFEST=$'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}\n'
MANIFEST_DIGEST="sha256:$(printf '%s' "$MANIFEST" | sha256sum | cut -d' ' -f1)"

cat >"$FAKE_BIN/docker" <<'FAKE'
#!/bin/bash
# Fake docker: record each invocation and answer from FAKE_* variables.
echo "docker $*" >>"$FAKE_LOG"
# A pull or push records whether the Docker client config it would read holds
# a stored credential (auths or a credential helper), as the real client would
# send it: "creds stored" or "creds none".
case "$1" in
  pull | push)
    cfg=${DOCKER_CONFIG:-$HOME/.docker}/config.json
    if [ -s "$cfg" ] && grep -Eq '"(auths|credsStore|credHelpers)"' "$cfg"; then
      echo "creds stored $1" >>"$FAKE_LOG"
    else
      echo "creds none $1" >>"$FAKE_LOG"
    fi
    ;;
esac
# The Docker config each pull and push ran with (#2243 P1-2): its directory and
# the names in it, never their contents.
case "$1" in
  pull | push) echo "docker-cfg $1 ${*: -1} ${DOCKER_CONFIG:-unset} files=$(ls -A "${DOCKER_CONFIG:-/nonexistent}" 2>/dev/null | tr '\n' ' ')" >>"$FAKE_LOG" ;;
esac
case "$1" in
  login)
    stdin=$(cat)
    echo "login-stdin-bytes ${#stdin}" >>"$FAKE_LOG"
    case "${FAKE_LOGIN:-ok}" in
      ok)
        # As the real CLI does, persist dummy auths in the config it ran with
        # (#2243 lane-verify Codex P1-B), so a reused login config shows up.
        cfg=${DOCKER_CONFIG:-$HOME/.docker}
        mkdir -p "$cfg"
        printf '{"auths":{"%s":{"auth":"%s"}}}\n' "$2" "$(printf 'stub:%s' "$$" | base64)" >"$cfg/config.json"
        echo "login-cfg $cfg" >>"$FAKE_LOG"
        echo "Login Succeeded"
        ;;
      refused) echo "Error response from daemon: login attempt to https://$2/v2/ failed with status: 401 Unauthorized" >&2; exit 1 ;;
      unreachable) echo "Error response from daemon: Get \"https://$2/v2/\": dial tcp: lookup $2: no such host" >&2; exit 1 ;;
      *) echo "Error response from daemon: something went wrong" >&2; exit 1 ;;
    esac
    ;;
  image)
    # FAKE_ABSENT: the images this daemon does not hold.
    case " ${FAKE_ABSENT:-} " in *" ${*: -1} "*) echo "Error: No such image: ${*: -1}" >&2; exit 1 ;; esac
    # handoff use's look-up by digest (--format): FAKE_PRESENT lists the
    # digest references this host holds; any other is absent.
    # Once FAKE_TAG_GONE's marker exists, another job's release took every name
    # away: only a pull brings the digest back.
    if [ "$3" = --format ] && [ "$4" = '{{.Id}}' ]; then
      [ -z "${FAKE_TAG_GONE:-}" ] || [ ! -e "$FAKE_TAG_GONE" ] || FAKE_PRESENT=""
      case " ${FAKE_PRESENT:-} " in *" $5 "*) echo "$FAKE_IMAGE_ID"; exit 0 ;; esac
      echo "Error: No such image: $5" >&2
      exit 1
    fi
    case "$4" in
      *RepoDigests*)
        # FAKE_DIGEST_GONE: a marker file; the first read after a push finds
        # the digest reference removed (another job's release took it) and
        # creates the marker; "always" makes every read find it removed.
        if [ "${FAKE_DIGEST_GONE:-}" = always ]; then exit 0; fi
        if [ -n "${FAKE_DIGEST_GONE:-}" ] && [ ! -e "$FAKE_DIGEST_GONE" ]; then
          : >"$FAKE_DIGEST_GONE"
          exit 0
        fi
        case "${FAKE_REPO_DIGEST:-pushed}" in
          pushed)
            # FAKE_LAN_DIGEST: the digest an image pulled from FAKE_LAN reports.
            d=$FAKE_DIGEST
            # FAKE_TARGET_DIGESTS: "<ref>=<digest>" pairs, the digest a push
            # of that ref reported.
            for pair in ${FAKE_TARGET_DIGESTS:-}; do
              [ "${pair%%=*}" != "$5" ] || d=${pair#*=}
            done
            if [ -n "${FAKE_LAN:-}" ]; then
              case "$5" in "$FAKE_LAN/"*) d=${FAKE_LAN_DIGEST:-$FAKE_DIGEST} ;; esac
            fi
            echo "${5%:*}@$d"
            ;;
          elsewhere) echo "elsewhere.invalid/jeremyhahn/go-xkms-ci-toolchain@$FAKE_DIGEST" ;;
          short) echo "${5%:*}@sha256:abc" ;;
        esac
        ;;
      '{{.Id}}')
        case " ${FAKE_INSPECT_FAIL:-} " in *" $5 "*) exit 1 ;; esac
        for pair in ${FAKE_IMAGE_IDS:-}; do
          if [ "${pair%%=*}" = "$5" ]; then echo "${pair#*=}"; exit 0; fi
        done
        case "$5" in
          *@sha256:*) echo "$FAKE_IMAGE_ID" ;;
          *) echo "${FAKE_RETAG_ID:-$FAKE_IMAGE_ID}" ;;
        esac
        ;;
      *Created*)
        case " ${FAKE_INSPECT_FAIL:-} " in *" $5 "*) echo "Error: No such image: $5" >&2; exit 1 ;; esac
        printf '%s\n' "${FAKE_IMAGES:-}" | while read -r _ _ i c; do
          [ "$i" != "$5" ] || { echo "$c"; break; }
        done
        ;;
      *)
        # FAKE_RETAG_ID: a tag (not a digest-pinned ref) now names another
        # image, as after a concurrent push or rebuild of the content tag.
        case "${*: -1}" in
          *@sha256:*) echo "$FAKE_IMAGE_ID" ;;
          *) echo "${FAKE_RETAG_ID:-$FAKE_IMAGE_ID}" ;;
        esac
        ;;
    esac
    ;;
  # FAKE_IMAGES: one "<repository> <tag> <id> <created>" line per name.
  images) printf '%s\n' "${FAKE_IMAGES:-}" | cut -d' ' -f1-3 ;;
  ps) case " ${FAKE_IN_USE:-} " in *" ${4#ancestor=} "*) echo c0ffee000000 ;; esac ;;
  # FAKE_RMI_GONE: the names this host no longer has. FAKE_RMI_SLEEP: a name
  # whose removal never answers on its own. FAKE_RMI_DELAY: the seconds every
  # removal takes before it answers.
  rmi)
    [ -z "${FAKE_RMI_DELAY:-}" ] || sleep "$FAKE_RMI_DELAY"
    case " ${FAKE_RMI_GONE:-} " in *" $2 "*) echo "Error response from daemon: No such image: $2" >&2; exit 1 ;; esac
    [ "${FAKE_RMI_SLEEP:-}" != "$2" ] || exec sleep 30
    case " ${FAKE_RMI_FAIL:-} " in *" $2 "*) echo "Error response from daemon: conflict: unable to remove $2" >&2; exit 1 ;; esac
    echo "Untagged: $2"
    ;;
  pull)
    # FAKE_LAN: the CI_IMAGE_REGISTRY a case sets; its pulls answer FAKE_LAN_PULL_RC.
    if [ -n "${FAKE_LAN:-}" ]; then
      # FAKE_LAN_PULL_SLEEP: a stalled pull that never answers on its own.
      case "$*" in *" $FAKE_LAN/"*)
        [ -z "${FAKE_LAN_PULL_SLEEP:-}" ] || exec sleep "$FAKE_LAN_PULL_SLEEP"
        exit "${FAKE_LAN_PULL_RC:-0}" ;;
      esac
    fi
    exit "${FAKE_PULL_RC:-0}"
    ;;
  push)
    # FAKE_PUSH_SLEEP: a stalled push that never answers on its own.
    [ -z "${FAKE_PUSH_SLEEP:-}" ] || exec sleep "$FAKE_PUSH_SLEEP"
    # FAKE_PUSH_FAIL: the refs whose push the registry refuses.
    case " ${FAKE_PUSH_FAIL:-} " in *" $2 "*) echo "denied: push of $2" >&2; exit 1 ;; esac
    # FAKE_PUSH_FLAKY: a marker file; the first push is refused and creates it.
    if [ -n "${FAKE_PUSH_FLAKY:-}" ] && [ ! -e "$FAKE_PUSH_FLAKY" ]; then
      : >"$FAKE_PUSH_FLAKY"
      echo "denied: push of $2" >&2
      exit 1
    fi
    exit "${FAKE_PUSH_RC:-0}"
    ;;
  # FAKE_TAG_GONE: a marker file; the first tag finds its source removed (a
  # concurrent consumer untagged it after this pull) and creates the marker;
  # "always" makes every tag find its source removed. FAKE_TAG_GONE_AT: only
  # the tag of this target finds it removed.
  tag)
    case " ${FAKE_ABSENT:-} " in *" $2 "*) echo "Error response from daemon: No such image: $2" >&2; exit 1 ;; esac
    # FAKE_TAG_RACE: a target name a concurrent job tags first (the daemon
    # refuses this tag; the name then names the same image).
    if [ -n "${FAKE_TAG_RACE:-}" ] && [ "$3" = "$FAKE_TAG_RACE" ]; then
      echo "Error response from daemon: failed to create an image $3: already exists" >&2
      exit 1
    fi
    if [ -n "${FAKE_TAG_GONE_AT:-}" ] && [ "$3" != "$FAKE_TAG_GONE_AT" ]; then exit 0; fi
    if [ "${FAKE_TAG_GONE:-}" = always ] || { [ -n "${FAKE_TAG_GONE:-}" ] && [ ! -e "$FAKE_TAG_GONE" ]; }; then
      [ "$FAKE_TAG_GONE" = always ] || : >"$FAKE_TAG_GONE"
      echo "Error response from daemon: No such image: $2" >&2
      exit 1
    fi
    ;;
  create) exit "${FAKE_CREATE_RC:-0}" ;;
  # FAKE_BUILDX_RC: the exit code of every `docker buildx` call.
  buildx) exit "${FAKE_BUILDX_RC:-0}" ;;
esac
exit 0
FAKE

cat >"$FAKE_BIN/make" <<'FAKE'
#!/bin/bash
# Fake make: the content-hash tags as the Makefile prints them (a caller's
# TOOLCHAIN_IMAGE or IT_IMAGE overrides them, as on the real Makefile), and
# the image builds, which record the module file's mode and contents' names.
case " $* " in
  *" toolchain-image "*) echo "${TOOLCHAIN_IMAGE:-$FAKE_TOOLCHAIN_TAG}"; exit 0 ;;
  *" it-image "*) echo "${IT_IMAGE:-$FAKE_IT_TAG}"; exit 0 ;;
esac
echo "make $*" >>"$FAKE_LOG"
for a in "$@"; do
  case $a in
    MODULE_ENV_FILE=*)
      f=${a#MODULE_ENV_FILE=}
      echo "modauth-mode $(stat -c %a "$f")" >>"$FAKE_LOG"
      echo "modauth-names $(cut -d= -f1 "$f" | tr '\n' ' ')" >>"$FAKE_LOG"
      echo "$f" >"$FAKE_MODAUTH_PATH"
      ;;
  esac
done
exit "${FAKE_BUILD_RC:-0}"
FAKE
cat >"$FAKE_BIN/curl" <<'FAKE'
#!/bin/bash
# The CI_IMAGE_REGISTRY probe (#2243): FAKE_LAN_CURL_RC answers it (7 = closed port).
if [ -n "${FAKE_LAN:-}" ]; then
  case " $* " in *" http://$FAKE_LAN/v2/ "*) echo "curl $*" >>"$FAKE_LOG"; exit "${FAKE_LAN_CURL_RC:-0}" ;; esac
fi
# Fake curl: a registry on every host, served over FAKE_SERVES (https by
# default). It records each request with the credential it carried named,
# never its value, and answers from FAKE_* variables:
#   FAKE_AUTH      the manifest endpoint's challenge: bearer (default), basic, none
#   FAKE_REALM     the Bearer challenge's realm: served (default), http, none
#   FAKE_TOKEN     the token service: ok (default), access, refused, forbidden, error, notoken
#   FAKE_MANIFEST  the tag: found (default), missing, denied, forbidden, error, html
#   FAKE_CTYPE     the found manifest's Content-Type
#   FAKE_DCD       the found manifest's Docker-Content-Digest: its digest
#                  (default), none, or this value
#   FAKE_DOWN      "<manifest|token> <curl exit code>": that endpoint gives no answer
#   FAKE_TAGS      the tag list's tags (#3189), space-separated
#   FAKE_TAGS_PAGE2  a second page of tags, which the first links to (Link: rel="next")
#   FAKE_TAG_LIST  the tag list endpoint: ok (default), forbidden, error
#   FAKE_PUT       a manifest PUT (#3189 queue-cache): ok (default, 201), forbidden, error
# A PUT logs its Content-Type and body (curl-put-type, curl-put-body).
# The Authorization header comes from a curl config on stdin (-K -) alone.
out="" dump="" write="" url="" header="" query="" accept="" method=GET ptype="" pbody=""
while [ $# -gt 0 ]; do
  case $1 in
    -sS | --get) ;;
    -I) method=HEAD ;;
    -K)
      [ "$2" = - ] || { echo "curl: config '$2' is not stdin" >&2; exit 2; }
      while IFS= read -r line; do
        case $line in
          'header = "'*'"') header=${line#'header = "'} header=${header%'"'} ;;
          *) echo "curl: unexpected config line" >&2; exit 2 ;;
        esac
      done
      shift
      ;;
    --max-time) shift ;;
    -o) out=$2; shift ;;
    -D) dump=$2; shift ;;
    -w) write=$2; shift ;;
    --data-urlencode) query+="&$2"; shift ;;
    -X) method=$2; shift ;;
    --data-binary)
      case $2 in
        @*) pbody=$(<"${2#@}") ;;
        *) echo "curl: --data-binary '$2' is not a file" >&2; exit 2 ;;
      esac
      shift
      ;;
    -H)
      case $2 in
        Accept:*) accept=${2#Accept: } ;;
        Content-Type:*) ptype=${2#Content-Type: } ;;
        *) echo "curl: header '$2' outside the pipe" >&2; exit 2 ;;
      esac
      shift
      ;;
    -*) echo "curl: unexpected option $1" >&2; exit 2 ;;
    *) url=$1 ;;
  esac
  shift
done
scheme=${url%%://*} rest=${url#*://}
host=${rest%%/*} path=/${rest#*/}

# Who the request is: none, "basic <user>" (a credential this run holds) or
# "basic <user> wrong", "bearer" (the token this registry issued) or
# "bearer wrong".
who=none
case $header in
  "Authorization: Basic "*)
    pair=$(printf '%s' "${header#Authorization: Basic }" | base64 -d)
    who="basic ${pair%%:*}"
    if [ "$pair" != "${CI_REGISTRY_USER:-}:${CI_REGISTRY_TOKEN:-}" ] &&
      [ "$pair" != "${RELEASE_REGISTRY_USER:-}:${RELEASE_REGISTRY_TOKEN:-}" ]; then
      who+=" wrong"
    fi
    ;;
  "Authorization: Bearer "*)
    who=bearer
    [ "${header#Authorization: Bearer }" = "$FAKE_BEARER" ] || who+=" wrong"
    ;;
esac
echo "curl $method $url${query:+?${query#&}} auth=$who" >>"$FAKE_LOG"
[ -z "$accept" ] || echo "curl-accept $accept" >>"$FAKE_LOG"
if [ "$method" = PUT ]; then
  echo "curl-put-type $ptype" >>"$FAKE_LOG"
  echo "curl-put-body $pbody" >>"$FAKE_LOG"
fi

# respond <status> <content-type> <body> [header...]
respond() {
  local status=$1 ctype=$2 body=$3 h w
  shift 3
  if [ -n "$dump" ]; then
    {
      printf 'HTTP/1.1 %s Fake\r\n' "$status"
      [ -z "$ctype" ] || printf 'Content-Type: %s\r\n' "$ctype"
      for h in "$@"; do printf '%s\r\n' "$h"; done
      printf '\r\n'
    } >"$dump"
  fi
  if [ -n "$out" ]; then printf '%s' "$body" >"$out"; else printf '%s' "$body"; fi
  w=${write//\\n/$'\n'}
  printf '%s' "${w//'%{http_code}'/$status}"
  exit 0
}

# fail <exit code> <message>: no HTTP answer. Like curl, the message goes to
# stderr and the write-out still prints, with status 000.
fail() {
  local w=${write//\\n/$'\n'}
  echo "curl: ($1) $2" >&2
  printf '%s' "${w//'%{http_code}'/000}"
  exit "$1"
}

endpoint=manifest
[ "$path" != /v2/token ] || endpoint=token
case ${FAKE_DOWN:-} in
  "$endpoint "*)
    case ${FAKE_DOWN#* } in
      6) fail 6 "Could not resolve host: $host" ;;
      28) fail 28 "Operation timed out after 60001 milliseconds with 0 bytes received" ;;
      *) fail 7 "Failed to connect to ${host%:*} port 3000 after 0 ms: Couldn't connect to server" ;;
    esac
    ;;
esac
served=${FAKE_SERVES:-https}
if [ "$scheme" != "$served" ]; then
  [ "$scheme" = https ] || respond 400 text/html "The plain HTTP request was sent to HTTPS port"
  fail 35 "OpenSSL/3.0.13: error:0A00010B:SSL routines::wrong version number"
fi

if [ "$endpoint" = token ]; then
  case ${FAKE_TOKEN:-ok} in
    forbidden) respond 403 application/json '{"errors":[{"code":"DENIED"}]}' ;;
    error) respond 500 text/plain "internal error" ;;
    notoken) respond 200 application/json '{"expires_in":60}' ;;
    refused) [ "$who" = none ] || respond 401 application/json '{"errors":[{"code":"UNAUTHORIZED"}]}' ;;
  esac
  case $who in *wrong) respond 401 application/json '{"errors":[{"code":"UNAUTHORIZED"}]}' ;; esac
  field=token
  [ "${FAKE_TOKEN:-ok}" != access ] || field=access_token
  respond 200 application/json "{\"$field\": \"$FAKE_BEARER\", \"expires_in\": 60}"
fi

name=${path#/v2/}
name=${name%/manifests/*}
name=${name%/tags/list*}
case ${FAKE_AUTH:-bearer} in
  bearer)
    if [ "$who" != bearer ]; then
      case ${FAKE_REALM:-served} in
        served) realm="realm=\"$served://$host/v2/token\"," ;;
        http) realm="realm=\"http://$host/v2/token\"," ;;
        none) realm="" ;;
      esac
      respond 401 application/json '{"errors":[{"code":"UNAUTHORIZED"}]}' \
        "Www-Authenticate: Bearer ${realm}service=\"container_registry\",scope=\"repository:$name:pull\""
    fi
    ;;
  basic)
    case $who in
      "basic "*wrong | none | bearer*) respond 401 application/json '{"errors":[{"code":"UNAUTHORIZED"}]}' 'WWW-Authenticate: Basic realm="registry"' ;;
    esac
    ;;
esac
case $path in
  */tags/list*)
    case ${FAKE_TAG_LIST:-ok} in
      forbidden) respond 403 application/json '{"errors":[{"code":"DENIED"}]}' ;;
      error) respond 500 text/plain "internal error" ;;
    esac
    page=${FAKE_TAGS:-} link=()
    case $path in
      *last=*) page=${FAKE_TAGS_PAGE2:-} ;;
      *) [ -z "${FAKE_TAGS_PAGE2:-}" ] || link=("Link: </v2/$name/tags/list?n=1000&last=p1>; rel=\"next\"") ;;
    esac
    list=""
    for t in $page; do list+="${list:+,}\"$t\""; done
    respond 200 application/json "{\"name\":\"$name\",\"tags\":[$list]}" "${link[@]}"
    ;;
esac
if [ "$method" = PUT ]; then
  case ${FAKE_PUT:-ok} in
    forbidden) respond 403 application/json '{"errors":[{"code":"DENIED"}]}' ;;
    error) respond 500 text/plain "internal error" ;;
  esac
  respond 201 "" ""
fi
case ${FAKE_MANIFEST:-found} in
  missing) respond 404 application/json '{"errors":[{"code":"MANIFEST_UNKNOWN"}]}' ;;
  denied) respond 401 application/json '{"errors":[{"code":"UNAUTHORIZED"}]}' ;;
  forbidden) respond 403 application/json '{"errors":[{"code":"DENIED"}]}' ;;
  error) respond 500 text/plain "internal error" ;;
  html) respond 200 "text/html; charset=utf-8" "<html>sign in</html>" ;;
esac
dcd="Docker-Content-Digest: ${FAKE_DCD:-$FAKE_MANIFEST_DIGEST}"
[ "${FAKE_DCD:-}" != none ] || dcd=""
respond 200 "${FAKE_CTYPE:-application/vnd.oci.image.index.v1+json}" "$FAKE_MANIFEST_BODY" ${dcd:+"$dcd"}
FAKE
chmod +x "$FAKE_BIN/docker" "$FAKE_BIN/make" "$FAKE_BIN/curl"

FAILURES=0

start_case() { echo "--- $1"; }
fail() { echo "    FAIL: $1" >&2; FAILURES=$((FAILURES + 1)); }
pass() { echo "    ok: $1"; }

# run_script <expected-exit> <args...> [-- VAR=VALUE ...]
# Runs the script on a forge run of a pull request by default; VAR=VALUE
# pairs after -- override or add to that environment.
run_script() {
  local expected_exit="$1"
  shift
  local args=() envs=()
  while [ $# -gt 0 ] && [ "$1" != -- ]; do args+=("$1"); shift; done
  [ $# -eq 0 ] || { shift; envs=("$@"); }
  : >"$CALL_LOG"
  (
    cd "$REPO_ROOT" || exit 99
    env -i \
      PATH="$FAKE_BIN:/usr/bin:/bin" \
      HOME="$WORK_DIR/home" \
      DOCKER_HOST="tcp://127.0.0.1:1" \
      RUNNER_TEMP="$WORK_DIR/tmp" \
      GITHUB_SERVER_URL="https://$FORGE" \
      GITHUB_REPOSITORY_OWNER=JeremyHahn \
      GITHUB_RUN_ID=42 \
      GITHUB_RUN_ATTEMPT=1 \
      CI_STACK_PREFIX=go-xkms-ci- \
      CI_REGISTRY_BACKOFF=0 \
      GOPRIVATE=example.com/private \
      FAKE_LOG="$CALL_LOG" \
      FAKE_DIGEST="$DIGEST" \
      FAKE_IMAGE_ID="$IMAGE_ID" \
      FAKE_TOOLCHAIN_TAG="$TOOLCHAIN_TAG" \
      FAKE_IT_TAG="$IT_TAG" \
      FAKE_MODAUTH_PATH="$WORK_DIR/modauth-path" \
      FAKE_BEARER="$BEARER_SECRET" \
      FAKE_MANIFEST_BODY="$MANIFEST" \
      FAKE_MANIFEST_DIGEST="$MANIFEST_DIGEST" \
      CI_REGISTRY_OWNER=example-ci-images \
      "${GO_CACHE_ENV[@]}" \
      "${envs[@]}" \
      bash "$SCRIPT_UNDER_TEST" "${args[@]}" >"$WORK_DIR/stdout" 2>"$WORK_DIR/stderr"
  )
  local actual=$?
  if [ "$actual" -ne "$expected_exit" ]; then
    fail "expected exit $expected_exit, got $actual"
    sed 's/^/      /' "$WORK_DIR/stderr" >&2
  fi
}

stdout_is() {
  if [ "$(cat "$WORK_DIR/stdout")" = "$1" ]; then
    pass "prints '$1'"
  else
    fail "printed '$(cat "$WORK_DIR/stdout")', want '$1'"
  fi
}

stderr_has() {
  if grep -qF -- "$1" "$WORK_DIR/stderr"; then
    pass "says '$1'"
  else
    fail "stderr lacks '$1'"
    sed 's/^/      /' "$WORK_DIR/stderr" >&2
  fi
}

called() {
  if grep -qF -- "$1" "$CALL_LOG"; then
    pass "ran '$1'"
  else
    fail "never ran '$1'"
  fi
}

not_called() {
  if grep -qF -- "$1" "$CALL_LOG"; then
    fail "ran '$1'"
  else
    pass "never ran '$1'"
  fi
}

no_secret_printed() {
  if grep -qF -e "$SECRET" -e "$RELEASE_SECRET" -e "$BEARER_SECRET" "$WORK_DIR/stdout" "$WORK_DIR/stderr" "$CALL_LOG"; then
    fail "a credential value reached the output or a command line"
  else
    pass "no credential value printed or passed as an argument"
  fi
}

# warnings_are <n>: the run printed exactly n ::warning:: lines.
warnings_are() {
  local n
  n=$(grep -c '^::warning::' "$WORK_DIR/stderr")
  if [ "$n" -eq "$1" ]; then
    pass "$1 warning line(s)"
  else
    fail "$n warning lines, want $1"
    sed 's/^/      /' "$WORK_DIR/stderr" >&2
  fi
}

# stdout_is_digest_ref: what the script printed is one digest reference, the
# shape ci.yml's Validate step and `use` accept.
stdout_is_digest_ref() {
  if grep -qxE '[^@ ]+@sha256:[0-9a-f]{64}' "$WORK_DIR/stdout" && [ "$(wc -l <"$WORK_DIR/stdout")" -eq 1 ]; then
    pass "prints one digest reference"
  else
    fail "printed '$(cat "$WORK_DIR/stdout")', not one digest reference"
  fi
}

RUN_TOKEN=(CI_REGISTRY_USER=runner "CI_REGISTRY_TOKEN=$SECRET")
RELEASE=(CI_PUBLISH=true "RELEASE_REGISTRY=$FORGE" RELEASE_REGISTRY_USER=releaser "RELEASE_REGISTRY_TOKEN=$RELEASE_SECRET")
TOOLCHAIN_REPO="$FORGE/example-ci-images/go-xkms-ci-toolchain"

# --------------------------------------------------------------------------
MANIFEST_PATH="example-ci-images/go-xkms-ci-toolchain/manifests/0123456789abcdef-main"
TOKEN_QUERY="service=container_registry&scope=repository:example-ci-images/go-xkms-ci-toolchain:pull"
ACCEPT="application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.docker.distribution.manifest.v2+json"
HTTP_FORGE=("GITHUB_SERVER_URL=http://$FORGE" FAKE_SERVES=http)

start_case "resolve: main's image of the same content, by digest, read anonymously from example-ci-images over https"
run_script 0 resolve toolchain
stdout_is "$TOOLCHAIN_REPO@$MANIFEST_DIGEST"
called "curl GET https://$FORGE/v2/token?$TOKEN_QUERY auth=none"
called "curl HEAD https://$FORGE/v2/$MANIFEST_PATH auth=bearer"
called "curl-accept $ACCEPT"
not_called "curl GET https://$FORGE/v2/$MANIFEST_PATH"
stderr_has "==> main published $TOOLCHAIN_REPO:0123456789abcdef-main as $MANIFEST_DIGEST; the consumers pull it"
warnings_are 0
not_called "docker login"
not_called "docker buildx"
no_secret_printed

start_case "resolve: a forge served over plain http is read over http"
run_script 0 resolve toolchain -- "${HTTP_FORGE[@]}"
stdout_is "$TOOLCHAIN_REPO@$MANIFEST_DIGEST"
called "curl GET http://$FORGE/v2/token?$TOKEN_QUERY auth=none"
called "curl HEAD http://$FORGE/v2/$MANIFEST_PATH auth=bearer"
not_called "https://"
warnings_are 0
no_secret_printed

start_case "resolve: the namespace is CI_REGISTRY_OWNER, else the repository's owner"
run_script 0 resolve toolchain -- CI_REGISTRY_OWNER=Other-Org
stdout_is "$FORGE/other-org/go-xkms-ci-toolchain@$MANIFEST_DIGEST"
run_script 0 resolve toolchain -- CI_REGISTRY_OWNER=
stdout_is "$FORGE/jeremyhahn/go-xkms-ci-toolchain@$MANIFEST_DIGEST"
run_script 1 resolve toolchain -- "CI_REGISTRY_OWNER=-bad/owner"
stderr_has "CI_REGISTRY_OWNER does not name a registry owner"
run_script 1 resolve toolchain -- CI_REGISTRY_OWNER= GITHUB_REPOSITORY_OWNER=
stderr_has "GITHUB_REPOSITORY_OWNER does not name a registry owner"

start_case "resolve: GHCR on GitHub answers the registry's challenge with the run's token, since a GHCR package is private"
run_script 0 resolve it -- "${RUN_TOKEN[@]}" GITHUB_SERVER_URL=https://github.com CI_REGISTRY_OWNER=
stdout_is "ghcr.io/jeremyhahn/go-xkms-ci-it@$MANIFEST_DIGEST"
called "curl GET https://ghcr.io/v2/jeremyhahn/go-xkms-ci-it/manifests/fedcba9876543210-main auth=none"
called "curl GET https://ghcr.io/v2/token?service=container_registry&scope=repository:jeremyhahn/go-xkms-ci-it:pull auth=basic runner"
called "curl GET https://ghcr.io/v2/jeremyhahn/go-xkms-ci-it/manifests/fedcba9876543210-main auth=bearer"
not_called "auth=basic runner wrong"
warnings_are 0
no_secret_printed

start_case "resolve: GHCR with no run token in the step reads anonymously"
run_script 0 resolve it -- GITHUB_SERVER_URL=https://github.com CI_REGISTRY_OWNER=
stdout_is "ghcr.io/jeremyhahn/go-xkms-ci-it@$MANIFEST_DIGEST"
called "curl GET https://ghcr.io/v2/token?service=container_registry&scope=repository:jeremyhahn/go-xkms-ci-it:pull auth=none"
not_called "auth=basic"
stderr_has "==> no run token in the step's environment; reading GHCR anonymously"

start_case "resolve: a GHCR read with half the run's token fails naming the missing half"
run_script 1 resolve it -- CI_REGISTRY_USER=runner GITHUB_SERVER_URL=https://github.com CI_REGISTRY_OWNER=
stderr_has "CI_REGISTRY_TOKEN is empty: the run's token is not in the job's environment"
not_called "curl"
run_script 1 resolve it -- "CI_REGISTRY_TOKEN=$SECRET" GITHUB_SERVER_URL=https://github.com CI_REGISTRY_OWNER=
stderr_has "CI_REGISTRY_USER is empty: the run's token is in the job's environment without its user"
not_called "curl"
no_secret_printed

start_case "resolve: the content tag ignores a caller's TOOLCHAIN_IMAGE"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" TOOLCHAIN_IMAGE=other:tag
stdout_is "$TOOLCHAIN_REPO@$MANIFEST_DIGEST"

GHCR=(GITHUB_SERVER_URL=https://github.com CI_REGISTRY_OWNER=)
start_case "resolve: the forge's public namespace is read anonymously, never with the run's token"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}"
stdout_is "$TOOLCHAIN_REPO@$MANIFEST_DIGEST"
called "curl GET https://$FORGE/v2/token?$TOKEN_QUERY auth=none"
not_called "auth=basic"
warnings_are 0
no_secret_printed

start_case "resolve: a GHCR Basic challenge is answered with the run's token, and refused without it"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" "${GHCR[@]}" FAKE_AUTH=basic
stdout_is "ghcr.io/jeremyhahn/go-xkms-ci-toolchain@$MANIFEST_DIGEST"
called "curl GET https://ghcr.io/v2/jeremyhahn/go-xkms-ci-toolchain/manifests/0123456789abcdef-main auth=basic runner"
warnings_are 0
no_secret_printed
run_script 0 resolve toolchain -- "${GHCR[@]}" FAKE_AUTH=basic
stdout_is ""
stderr_has "::warning::ci-registry: resolve: GHCR refused an anonymous pull's read of ghcr.io/jeremyhahn/go-xkms-ci-toolchain:0123456789abcdef-main (401/403): HTTP 401"
not_called "auth=basic"
warnings_are 1

start_case "resolve: an open registry is read with no challenge"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" "${GHCR[@]}" FAKE_AUTH=none
stdout_is "ghcr.io/jeremyhahn/go-xkms-ci-toolchain@$MANIFEST_DIGEST"
not_called "/v2/token"
not_called "auth=basic"

start_case "resolve: a token under access_token, and a Content-Type with parameters"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" FAKE_TOKEN=access
stdout_is "$TOOLCHAIN_REPO@$MANIFEST_DIGEST"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" "FAKE_CTYPE=application/vnd.docker.distribution.manifest.list.v2+json; charset=utf-8"
stdout_is "$TOOLCHAIN_REPO@$MANIFEST_DIGEST"

start_case "resolve: the forge's digest is the one its answer names"
run_script 0 resolve toolchain -- "FAKE_DCD=$DIGEST"
stdout_is "$TOOLCHAIN_REPO@$DIGEST"

PENDING="$TOOLCHAIN_REPO:0123456789abcdef-main"
BUILDS="each consumer builds the toolchain image on its runner"

# Each case resolves to "" (the consumers build) and says why in one warning.
start_case "resolve: main has not published this content (404)"
for over in "" "${HTTP_FORGE[*]}"; do
  # shellcheck disable=SC2086 # $over is a list of VAR=VALUE words
  run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" FAKE_MANIFEST=missing $over
  stdout_is ""
  stderr_has "::warning::ci-registry: resolve: main has not published $PENDING (not found); $BUILDS"
  warnings_are 1
done

start_case "resolve: a refused read (401/403) names the reader"
for manifest in denied forbidden; do
  run_script 0 resolve toolchain -- FAKE_MANIFEST=$manifest
  stdout_is ""
  stderr_has "::warning::ci-registry: resolve: the Gitea registry refused an anonymous pull's read of $PENDING (401/403): HTTP"
  stderr_has "$BUILDS"
  warnings_are 1
done
stderr_has "(401/403): HTTP 403"
run_script 0 resolve toolchain -- FAKE_TOKEN=forbidden
stdout_is ""
stderr_has "::warning::ci-registry: resolve: the Gitea registry refused an anonymous pull's read of $PENDING (401/403): the token service answered HTTP 403"
warnings_are 1

start_case "resolve: a registry or token service that does not answer"
for down in "manifest 7" "manifest 28" "manifest 6" "token 7"; do
  run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" "FAKE_DOWN=$down"
  stdout_is ""
  stderr_has "::warning::ci-registry: resolve: the Gitea registry did not answer the read of $PENDING (curl: ("
  stderr_has "$BUILDS"
  warnings_are 1
done
stderr_has "(curl: (7) Failed to connect to ${FORGE%:*} port 3000 after 0 ms: Couldn't connect to server)"

start_case "resolve: an unexpected reply"
UNEXPECTED="::warning::ci-registry: resolve: the Gitea registry gave an unexpected reply to the read of $PENDING"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" FAKE_MANIFEST=error
stdout_is ""
stderr_has "$UNEXPECTED (HTTP 500); $BUILDS"
warnings_are 1
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" FAKE_MANIFEST=html
stdout_is ""
stderr_has "$UNEXPECTED (an answer that is not a manifest (Content-Type 'text/html'))"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" FAKE_TOKEN=error
stdout_is ""
stderr_has "$UNEXPECTED (the token service answered HTTP 500)"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" FAKE_TOKEN=notoken
stdout_is ""
stderr_has "$UNEXPECTED (a token service answer that names no token)"
not_called "curl HEAD"
for dcd in none sha256:abc; do
  run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" "FAKE_DCD=$dcd"
  stdout_is ""
  stderr_has "$UNEXPECTED (an answer that names no digest)"
  warnings_are 1
done
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" "${GHCR[@]}" FAKE_REALM=none
stdout_is ""
stderr_has "GHCR gave an unexpected reply to the read of ghcr.io/jeremyhahn/go-xkms-ci-toolchain:0123456789abcdef-main (a challenge that names no token service)"
warnings_are 1

start_case "resolve: an https forge is never read over plain http"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" FAKE_SERVES=http
stdout_is ""
stderr_has "$UNEXPECTED (curl: (35) OpenSSL/3.0.13: error:0A00010B:SSL routines::wrong version number)"
not_called "http://"
warnings_are 1

start_case "resolve: an https registry's token service is never asked over plain http"
run_script 0 resolve toolchain -- "${RUN_TOKEN[@]}" "${GHCR[@]}" FAKE_REALM=http
stdout_is ""
stderr_has "(a challenge that sends the credential to a token service over plain http)"
not_called "/v2/token"
warnings_are 1
no_secret_printed

start_case "resolve: an unknown family"
run_script 1 resolve debian -- "${RUN_TOKEN[@]}"
stderr_has "family 'debian' is neither toolchain nor it"

start_case "resolve: no forge URL, no registry"
run_script 1 resolve toolchain -- GITHUB_SERVER_URL=
stderr_has "GITHUB_SERVER_URL is empty"

# --------------------------------------------------------------------------
start_case "publish: only on a push to main"
run_script 1 publish toolchain -- "${RUN_TOKEN[@]}"
stderr_has "CI_PUBLISH is not true"
not_called "docker login"

start_case "publish: the forge push builds, pushes and prints the digest with the release runner's credential"
run_script 0 publish toolchain -- "${RELEASE[@]}" "${RUN_TOKEN[@]}" FAKE_MANIFEST=missing
stdout_is "$TOOLCHAIN_REPO@$DIGEST"
stdout_is_digest_ref
if [ "$(grep -c '^docker login ' "$CALL_LOG")" -eq 1 ] && grep -qx "docker login $FORGE -u releaser --password-stdin" "$CALL_LOG"; then
  pass "one login, exactly 'docker login <RELEASE_REGISTRY> -u <RELEASE_REGISTRY_USER> --password-stdin'"
else
  fail "the login is not the one stdin-fed login: $(grep '^docker login' "$CALL_LOG")"
fi
called "login-stdin-bytes ${#RELEASE_SECRET}"
stderr_has "==> logged in to the Gitea registry at $FORGE with the release runner's credential"
called "curl GET https://$FORGE/v2/token?$TOKEN_QUERY auth=basic releaser"
stderr_has "==> main has not published $TOOLCHAIN_REPO:0123456789abcdef-main (not found); building and pushing it"
stderr_has "==> pushed $TOOLCHAIN_REPO:0123456789abcdef-main as $DIGEST"
warnings_are 0
not_called "-u runner"
called "make --no-print-directory docker-build-toolchain MODULE_ENV_FILE="
called "docker tag $TOOLCHAIN_TAG $TOOLCHAIN_REPO:0123456789abcdef-main"
called "docker push $TOOLCHAIN_REPO:0123456789abcdef-main"
called "modauth-mode 600"
called "modauth-names GOPRIVATE"
if [ -e "$(cat "$WORK_DIR/modauth-path")" ]; then
  fail "the staged module credential file outlived the script"
else
  pass "the staged module credential file is removed"
fi
no_secret_printed

start_case "publish: content main published already is not rebuilt"
run_script 0 publish toolchain -- "${RELEASE[@]}"
stdout_is "$TOOLCHAIN_REPO@$MANIFEST_DIGEST"
stderr_has "==> $TOOLCHAIN_REPO:0123456789abcdef-main is published already as $MANIFEST_DIGEST; nothing to build"
not_called "make "
not_called "docker push"

start_case "publish: the integration image builds under its content tag"
run_script 0 publish it -- "${RELEASE[@]}" FAKE_MANIFEST=missing
called "docker-build-it IT_IMAGE=$IT_TAG"

start_case "publish: GHCR pushes with the run's token"
run_script 0 publish toolchain -- CI_PUBLISH=true "${RUN_TOKEN[@]}" "${GHCR[@]}" FAKE_MANIFEST=missing
called "docker login ghcr.io -u runner --password-stdin"
called "curl GET https://ghcr.io/v2/token?service=container_registry&scope=repository:jeremyhahn/go-xkms-ci-toolchain:pull auth=basic runner"
called "docker push ghcr.io/jeremyhahn/go-xkms-ci-toolchain:0123456789abcdef-main"

start_case "publish: a missing release credential names its source"
run_script 1 publish toolchain -- CI_PUBLISH=true "RELEASE_REGISTRY=$FORGE" "RELEASE_REGISTRY_TOKEN=$RELEASE_SECRET" "${RUN_TOKEN[@]}"
stderr_has "RELEASE_REGISTRY_USER is empty: the release runner's credential is not in the job's environment"
not_called "docker login"
no_secret_printed
run_script 1 publish toolchain -- CI_PUBLISH=true "RELEASE_REGISTRY=$FORGE" RELEASE_REGISTRY_USER=releaser "${RUN_TOKEN[@]}"
stderr_has "RELEASE_REGISTRY_TOKEN is empty: the release runner's credential is not in the job's environment"
not_called "docker login"
no_secret_printed
run_script 1 publish toolchain -- CI_PUBLISH=true "${RUN_TOKEN[@]}"
stderr_has "RELEASE_REGISTRY is empty"
not_called "docker login"
run_script 1 publish toolchain -- CI_PUBLISH=true "RELEASE_REGISTRY=https://$FORGE" RELEASE_REGISTRY_USER=releaser "RELEASE_REGISTRY_TOKEN=$RELEASE_SECRET"
stderr_has "RELEASE_REGISTRY does not name a registry host"
not_called "docker login"
no_secret_printed

start_case "publish: a refused login names the registry"
run_script 1 publish toolchain -- "${RELEASE[@]}" FAKE_LOGIN=refused
stderr_has "the Gitea registry refused the login: the release runner's credential cannot push example-ci-images's container packages"
not_called "docker push"
no_secret_printed

start_case "publish: a login that gets no answer, or an unexpected one, names the case"
run_script 1 publish toolchain -- "${RELEASE[@]}" FAKE_LOGIN=unreachable
stderr_has "the Gitea registry did not answer the login with the release runner's credential"
not_called "docker push"
run_script 1 publish toolchain -- "${RELEASE[@]}" FAKE_LOGIN=odd
stderr_has "the Gitea registry gave an unexpected reply to the login with the release runner's credential"
not_called "docker push"
no_secret_printed

start_case "publish: a lookup that fails other than not-found says so, then pushes"
run_script 0 publish toolchain -- "${RELEASE[@]}" FAKE_MANIFEST=forbidden
stderr_has "::warning::ci-registry: publish: the Gitea registry refused the release runner's credential's read of $TOOLCHAIN_REPO:0123456789abcdef-main (401/403): HTTP 403"
called "docker push $TOOLCHAIN_REPO:0123456789abcdef-main"
stdout_is_digest_ref

start_case "publish: a release registry other than the forge's warns that pull requests will not find the image"
run_script 0 publish toolchain -- "${RELEASE[@]}" RELEASE_REGISTRY=registry.invalid:5000
stderr_has "::warning::ci-registry: publish: RELEASE_REGISTRY (registry.invalid:5000) is not the forge's registry ($FORGE), which pull requests resolve against"
stdout_is "registry.invalid:5000/example-ci-images/go-xkms-ci-toolchain@$MANIFEST_DIGEST"
warnings_are 1

start_case "publish: a forge served over plain http is looked up over http; any other registry over https"
run_script 0 publish toolchain -- "${RELEASE[@]}" "${HTTP_FORGE[@]}"
stdout_is "$TOOLCHAIN_REPO@$MANIFEST_DIGEST"
called "curl GET http://$FORGE/v2/token?$TOKEN_QUERY auth=basic releaser"
not_called "https://"
run_script 0 publish toolchain -- "${RELEASE[@]}" RELEASE_REGISTRY=registry.invalid:5000 "GITHUB_SERVER_URL=http://$FORGE"
stdout_is "registry.invalid:5000/example-ci-images/go-xkms-ci-toolchain@$MANIFEST_DIGEST"
called "curl GET https://registry.invalid:5000/v2/example-ci-images/go-xkms-ci-toolchain/manifests/0123456789abcdef-main auth=bearer"
not_called "http://"
no_secret_printed

start_case "publish: a push that reports no digest fails"
for repo_digest in none elsewhere; do
  run_script 1 publish toolchain -- "${RELEASE[@]}" FAKE_MANIFEST=missing FAKE_REPO_DIGEST=$repo_digest
  stderr_has "the push of $TOOLCHAIN_REPO:0123456789abcdef-main reported no digest"
  stdout_is ""
done
run_script 1 publish toolchain -- "${RELEASE[@]}" FAKE_MANIFEST=missing FAKE_REPO_DIGEST=short
stderr_has "'$TOOLCHAIN_REPO@sha256:abc' is not a digest reference"
stdout_is ""

start_case "publish: a failed build pushes nothing"
run_script 1 publish toolchain -- "${RELEASE[@]}" FAKE_MANIFEST=missing FAKE_BUILD_RC=2
stderr_has "cannot build $TOOLCHAIN_TAG"
not_called "docker push"

# --------------------------------------------------------------------------
start_case "use: on the forge, pulls the digest anonymously, with no login, and holds it until the teardown"
run_script 0 use toolchain "$TOOLCHAIN_REPO@$DIGEST" -- "${RUN_TOKEN[@]}"
called "docker pull --quiet $TOOLCHAIN_REPO@$DIGEST"
called "docker create --pull never --name go-xkms-ci-hold-42-1-toolchain-"
if grep -qE "^TOOLCHAIN_IMAGE=$TOOLCHAIN_REPO@$DIGEST\$" "$WORK_DIR/stdout" &&
  grep -qE '^TOOLCHAIN_HOLD=go-xkms-ci-hold-42-1-toolchain-[0-9a-f]{8}$' "$WORK_DIR/stdout"; then
  pass "prints TOOLCHAIN_IMAGE and TOOLCHAIN_HOLD for \$GITHUB_ENV"
else
  fail "printed '$(cat "$WORK_DIR/stdout")'"
fi
not_called "make "
not_called "docker login"
no_secret_printed
run_script 0 use toolchain "$TOOLCHAIN_REPO@$DIGEST" -- "${HTTP_FORGE[@]}"
called "docker pull --quiet $TOOLCHAIN_REPO@$DIGEST"
not_called "docker login"

GHCR_REPO=ghcr.io/jeremyhahn/go-xkms-ci-toolchain
start_case "use: on GHCR, logs in with the run's token before the pull, since a GHCR package is private"
run_script 0 use toolchain "$GHCR_REPO@$DIGEST" -- "${RUN_TOKEN[@]}" "${GHCR[@]}"
called "docker login ghcr.io -u runner --password-stdin"
called "docker pull --quiet $GHCR_REPO@$DIGEST"
if grep -qx "TOOLCHAIN_IMAGE=$GHCR_REPO@$DIGEST" "$WORK_DIR/stdout"; then
  pass "prints the GHCR TOOLCHAIN_IMAGE"
else
  fail "printed '$(cat "$WORK_DIR/stdout")'"
fi
warnings_are 0
no_secret_printed

start_case "use: a refused GHCR login is a warning, and the pull goes on anonymously"
run_script 0 use toolchain "$GHCR_REPO@$DIGEST" -- "${RUN_TOKEN[@]}" "${GHCR[@]}" FAKE_LOGIN=refused
called "docker pull --quiet $GHCR_REPO@$DIGEST"
stderr_has "::warning::ci-registry: GHCR refused the run's token (packages: read); reading anonymously"
warnings_are 1
no_secret_printed

start_case "use: a GHCR pull with no run token in the step is anonymous"
run_script 0 use toolchain "$GHCR_REPO@$DIGEST" -- "${GHCR[@]}"
called "docker pull --quiet $GHCR_REPO@$DIGEST"
not_called "docker login"
stderr_has "==> no run token in the step's environment; reading GHCR anonymously"

start_case "use: a GHCR pull with the token's user and no token fails before any login or pull"
run_script 1 use toolchain "$GHCR_REPO@$DIGEST" -- CI_REGISTRY_USER=runner "${GHCR[@]}"
stderr_has "CI_REGISTRY_TOKEN is empty: the run's token is not in the job's environment"
not_called "docker login"
not_called "docker pull"

start_case "use: a reference outside example-ci-images is refused before any pull"
run_script 1 use toolchain "$FORGE/jeremyhahn/go-xkms-ci-toolchain@$DIGEST"
stderr_has "'$FORGE/jeremyhahn/go-xkms-ci-toolchain@$DIGEST' is not under $FORGE/example-ci-images/, where main publishes"
not_called "docker pull"
run_script 1 use toolchain "$FORGE/example-ci-images-x/go-xkms-ci-toolchain@$DIGEST"
stderr_has "is not under $FORGE/example-ci-images/"
not_called "docker pull"

start_case "use: a bad digest reference is refused before any pull"
run_script 1 use toolchain "$TOOLCHAIN_REPO:latest" -- "${RUN_TOKEN[@]}"
stderr_has "is not a digest reference"
not_called "docker pull"
run_script 1 use toolchain "$TOOLCHAIN_REPO@sha256:abc" -- "${RUN_TOKEN[@]}"
stderr_has "is not a digest reference"

start_case "use: a reference in another registry is refused"
run_script 1 use toolchain "ghcr.io/jeremyhahn/go-xkms-ci-toolchain@$DIGEST" -- "${RUN_TOKEN[@]}"
stderr_has "is not in this run's registry, $FORGE"
not_called "docker pull"

start_case "use: a failed pull tries three times, then builds on this runner (DS-9239)"
run_script 0 use toolchain "$TOOLCHAIN_REPO@$DIGEST" -- "${RUN_TOKEN[@]}" FAKE_PULL_RC=1
stderr_has "failed (attempt 2 of 3)"
stderr_has "cannot pull $TOOLCHAIN_REPO@$DIGEST; building it on this runner"
called "docker-build-toolchain"
if [ "$(grep -c '^docker pull ' "$CALL_LOG")" -eq 3 ]; then
  pass "three pull attempts"
else
  fail "$(grep -c '^docker pull ' "$CALL_LOG") pull attempts, want 3"
fi
called "make --no-print-directory docker-build-toolchain"

start_case "use: no reference on a pull request builds locally, with no push, held by image ID"
run_script 0 use it "" -- "${RUN_TOKEN[@]}"
called "docker-build-it IT_IMAGE=$IT_TAG"
called "docker create --pull never --name go-xkms-ci-hold-42-1-it-"
not_called "docker push"
not_called "docker login"
if grep -qx "IT_IMAGE=$IMAGE_ID" "$WORK_DIR/stdout" && grep -q '^IT_HOLD=go-xkms-ci-hold-42-1-it-' "$WORK_DIR/stdout"; then
  pass "prints IT_IMAGE as the image ID and IT_HOLD"
else
  fail "printed '$(cat "$WORK_DIR/stdout")'"
fi

POOL_REF="go-xkms-ci-toolchain@$DIGEST"
POOL_ENV=(CI_POOL=true CI_IMAGE_REGISTRY=reg.example:5000/ci)

start_case "use: a pool reference on a GitHub-hosted runner fails with a clear message, with no pull and no build (#2302 Codex round 3)"
run_script 1 use toolchain "$POOL_REF" -- "${RUN_TOKEN[@]}" "${POOL_ENV[@]}" RUNNER_ENVIRONMENT=github-hosted
stderr_has "pool image reference on a GitHub-hosted runner"
not_called "docker pull"
not_called "make "

start_case "use: no reference on a same-repo pull request on a GitHub-hosted runner builds locally (the pool step did not run)"
run_script 0 use toolchain "" -- "${RUN_TOKEN[@]}" "${POOL_ENV[@]}" RUNNER_ENVIRONMENT=github-hosted
called "docker-build-toolchain"
not_called "docker push"

start_case "use: no reference on a same-repo pull request on a pool runner still fails rather than rebuild"
run_script 1 use toolchain "" -- "${RUN_TOKEN[@]}" "${POOL_ENV[@]}" RUNNER_ENVIRONMENT=self-hosted
stderr_has "same-repo pull request"
not_called "make "

# A same-repo Dependabot pull request reads no repository secret: ci.yml sets
# CI_POOL false for it and CI_IMAGE_REGISTRY is empty (#2302 Codex round 2 P1).
DEPENDABOT_ENV=(CI_POOL=false CI_IMAGE_REGISTRY= GITHUB_ACTOR=dependabot[bot])
start_case "use: no reference on a same-repo Dependabot pull request, with no registry secret, builds locally on any runner"
for runner in self-hosted github-hosted; do
  run_script 0 use toolchain "" -- "${RUN_TOKEN[@]}" "${DEPENDABOT_ENV[@]}" "RUNNER_ENVIRONMENT=$runner"
  called "docker-build-toolchain"
  not_called "docker push"
  not_called "reg.example"
done
start_case "pool: a Dependabot run (CI_POOL false) never takes the pool path"
run_script 1 pool toolchain -- "${DEPENDABOT_ENV[@]}"
stderr_has "CI_POOL is not true"
not_called "docker"

# #2302 Codex round 4 P1: Docker reads a single-label first component as a
# Docker Hub namespace, so the pool path refuses it before any pull or push.
for reg in registry registry/ci; do
  start_case "pool: a single-label CI_IMAGE_REGISTRY ($reg) is refused with no pull or push"
  run_script 1 pool toolchain -- CI_POOL=true CI_IMAGE_REGISTRY="$reg"
  stderr_has "CI_IMAGE_REGISTRY is a single-label name"
  not_called "docker pull"
  not_called "docker push"
  not_called "make "
done
start_case "pool: CI_IMAGE_REGISTRY=localhost/ci is a registry host"
run_script 0 pool toolchain -- CI_POOL=true CI_IMAGE_REGISTRY=localhost/ci
called "docker push localhost/ci/go-xkms-ci-toolchain:0123456789abcdef"

start_case "use: the pool reference on a self-hosted forge runner pulls the pool digest, with no build (#2302 Codex round 4)"
run_script 0 use toolchain "$POOL_REF" -- "${RUN_TOKEN[@]}" "${POOL_ENV[@]}" RUNNER_ENVIRONMENT=self-hosted
called "docker pull --quiet reg.example:5000/ci/$POOL_REF"
not_called "make "

# A runner's own Docker config with a stored credential for the pool registry
# and a credential helper: pool operations are anonymous and must not read it
# (#2302 Codex round 5).
HOST_DOCKER="$WORK_DIR/host-docker"
mkdir -p "$HOST_DOCKER"
# The stored credential is encoded at run time, so no credential-shaped
# literal sits in the source for a secret scanner to flag.
HOST_AUTH=$(printf 'host:%s' "$SECRET" | base64)
printf '{"auths":{"reg.example:5000":{"auth":"%s"}},"credsStore":"desktop"}\n' "$HOST_AUTH" >"$HOST_DOCKER/config.json"

start_case "use: the pool pull ignores the runner's stored Docker credentials (#2302 Codex round 5)"
run_script 0 use toolchain "$POOL_REF" -- "${RUN_TOKEN[@]}" "${POOL_ENV[@]}" RUNNER_ENVIRONMENT=self-hosted DOCKER_CONFIG="$HOST_DOCKER"
called "docker pull --quiet reg.example:5000/ci/$POOL_REF"
called "creds none pull"
not_called "creds stored"

start_case "pool: an image already under the pool tag is never trusted; it is rebuilt and pushed (#2302 Codex round 5)"
run_script 0 pool toolchain -- "${POOL_ENV[@]}" DOCKER_CONFIG="$HOST_DOCKER"
not_called "docker pull"
called "make "
called "docker push reg.example:5000/ci/go-xkms-ci-toolchain:0123456789abcdef"
called "creds none push"
not_called "creds stored"

start_case "pool: a missing pool image is built and pushed without the runner's stored Docker credentials (#2302 Codex round 5)"
run_script 0 pool toolchain -- "${POOL_ENV[@]}" DOCKER_CONFIG="$HOST_DOCKER" FAKE_PULL_RC=1
called "docker push reg.example:5000/ci/go-xkms-ci-toolchain:0123456789abcdef"
called "creds none push"
not_called "creds stored"

start_case "pool: with no DOCKER_CONFIG, the runner's ~/.docker credentials are not read either"
mkdir -p "$WORK_DIR/home/.docker"
cp "$HOST_DOCKER/config.json" "$WORK_DIR/home/.docker/config.json"
run_script 0 pool toolchain -- "${POOL_ENV[@]}" FAKE_PULL_RC=1
called "creds none push"
not_called "creds stored"
rm -rf "$WORK_DIR/home/.docker"

start_case "use: a pool reference whose pull fails every attempt fails rather than rebuild"
run_script 1 use toolchain "$POOL_REF" -- "${RUN_TOKEN[@]}" "${POOL_ENV[@]}" RUNNER_ENVIRONMENT=self-hosted CI_REGISTRY_BACKOFF=0 FAKE_PULL_RC=1
stderr_has "cannot pull the pool toolchain image"
not_called "make "

start_case "use: no reference on a push to main with CI_POOL set still builds on this runner (DS-9239)"
run_script 0 use toolchain "" -- CI_PUBLISH=true CI_POOL=true RUNNER_ENVIRONMENT=self-hosted
called "docker-build-toolchain"
not_called "docker push"

# DS-9239 (ruling 752): a consumer never turns a job red because no image of
# main's can be had; a missing ref on a push to main, or a forge pull that
# fails every attempt, falls back to a build on this runner.
FB_LAN=lan.invalid:5000
FB_REF="$TOOLCHAIN_REPO@sha256:$(printf '%064d' 0 | tr 0 a)"

start_case "use (e): CI_PUBLISH=true, empty ref, no CI_IMAGE_REGISTRY: builds on this runner"
run_script 0 use toolchain "" -- CI_PUBLISH=true
called "docker-build-toolchain"
stderr_has "building it on this runner"
not_called "docker push"

start_case "use (f): CI_PUBLISH=true, empty ref, CI_IMAGE_REGISTRY set: not used, builds on this runner"
run_script 0 use toolchain "" -- CI_PUBLISH=true CI_IMAGE_REGISTRY="$FB_LAN" FAKE_LAN="$FB_LAN"
stderr_has "no digest of main's for toolchain; $FB_LAN not used"
not_called "docker pull --quiet $FB_LAN/"
not_called "docker push"
called "docker-build-toolchain"

start_case "use (g): the forge pull fails every attempt: builds on this runner"
run_script 0 use toolchain "$FB_REF" -- "GITHUB_SERVER_URL=https://$FORGE" CI_REGISTRY_BACKOFF=0 FAKE_PULL_RC=1
stderr_has "cannot pull $FB_REF; building it on this runner"
called "docker-build-toolchain"

start_case "use (h): CI_IMAGE_REGISTRY misses and the forge pull fails: builds on this runner"
run_script 0 use toolchain "$FB_REF" -- "GITHUB_SERVER_URL=https://$FORGE" CI_REGISTRY_BACKOFF=0 FAKE_PULL_RC=1 CI_IMAGE_REGISTRY="$FB_LAN" FAKE_LAN="$FB_LAN" FAKE_LAN_PULL_RC=1
stderr_has "cannot pull $FB_REF; building it on this runner"
called "docker-build-toolchain"

start_case "use: no CI_STACK_PREFIX, no hold name"
run_script 1 use toolchain "$TOOLCHAIN_REPO@$DIGEST" -- CI_STACK_PREFIX=
stderr_has "CI_STACK_PREFIX does not name"
not_called "docker pull"

# --------------------------------------------------------------------------
start_case "release: removes each hold and skips an empty name"
run_script 0 release go-xkms-ci-hold-42-1-toolchain-0a0b0c0d ""
called "docker rm -f go-xkms-ci-hold-42-1-toolchain-0a0b0c0d"
if [ "$(grep -c '^docker rm' "$CALL_LOG")" -eq 1 ]; then
  pass "one removal"
else
  fail "$(grep -c '^docker rm' "$CALL_LOG") removals, want 1"
fi

# --------------------------------------------------------------------------
# retain (#1789): four IT generations, each under its local and registry
# names, one older toolchain generation and an unrelated image.
gen_id() { printf 'sha256:%064d' "$1"; }
IT_REPO="$FORGE/example-ci-images/go-xkms-ci-it"
RETAIN_IMAGES=""
for g in 1 2 3 4; do
  RETAIN_IMAGES+="go-xkms-ci-it ${g}${g}${g}${g}000000000000 $(gen_id "$g") 2026-10-2${g}T10:00:00.5Z"$'\n'
  RETAIN_IMAGES+="$IT_REPO ${g}${g}${g}${g}000000000000-main $(gen_id "$g") 2026-10-2${g}T10:00:00.5Z"$'\n'
done
RETAIN_IMAGES+="go-xkms-toolchain 0123456789abcdef $(gen_id 5) 2026-01-01T00:00:00Z"$'\n'
RETAIN_IMAGES+="$FORGE/example-ci-images/go-xkms-ci-toolchain 0123456789abcdef-main $(gen_id 5) 2026-01-01T00:00:00Z"$'\n'
RETAIN_IMAGES+="postgres 16 $(gen_id 6) 2025-01-01T00:00:00Z"

start_case "retain: removes all but the newest two generations, by every name"
run_script 0 retain it -- CI_PUBLISH=true FAKE_IMAGES="$RETAIN_IMAGES"
for g in 1 2; do
  called "docker rmi go-xkms-ci-it:${g}${g}${g}${g}000000000000"
  called "docker rmi $IT_REPO:${g}${g}${g}${g}000000000000-main"
done
for g in 3 4; do
  not_called "docker rmi go-xkms-ci-it:${g}${g}${g}${g}"
  not_called "docker rmi $IT_REPO:${g}${g}${g}${g}"
done
not_called "docker rmi -f"
not_called "docker rmi sha256:"
not_called "docker rmi go-xkms-toolchain"
not_called "docker rmi $FORGE/example-ci-images/go-xkms-ci-toolchain"
not_called "docker rmi postgres"
not_called "docker login"
stdout_is ""
warnings_are 0

start_case "retain: keeps an old generation a container uses"
run_script 0 retain it -- CI_PUBLISH=true FAKE_IMAGES="$RETAIN_IMAGES" FAKE_IN_USE="$(gen_id 1)"
called "docker ps -aq --filter ancestor=$(gen_id 1)"
not_called "docker rmi go-xkms-ci-it:1111"
not_called "docker rmi $IT_REPO:1111"
called "docker rmi go-xkms-ci-it:2222000000000000"
stderr_has "($(gen_id 1)) is used by a container; it is kept"

start_case "retain: a failed removal warns and retain goes on"
run_script 0 retain it -- CI_PUBLISH=true FAKE_IMAGES="$RETAIN_IMAGES" FAKE_RMI_FAIL="go-xkms-ci-it:1111000000000000"
stderr_has "cannot remove go-xkms-ci-it:1111000000000000"
called "docker rmi $IT_REPO:1111000000000000-main"
called "docker rmi go-xkms-ci-it:2222000000000000"
warnings_are 1

start_case "retain: an image it cannot inspect is kept"
run_script 0 retain it -- CI_PUBLISH=true FAKE_IMAGES="$RETAIN_IMAGES" FAKE_INSPECT_FAIL="$(gen_id 1)"
not_called "docker rmi go-xkms-ci-it:1111"
called "docker rmi go-xkms-ci-it:2222000000000000"
warnings_are 1

start_case "retain: the other family's generations are its own"
run_script 0 retain toolchain -- CI_PUBLISH=true FAKE_IMAGES="$RETAIN_IMAGES"
not_called "docker rmi"

start_case "retain: refuses unless CI_PUBLISH is true"
run_script 1 retain it -- FAKE_IMAGES="$RETAIN_IMAGES"
stderr_has "CI_PUBLISH is not true"
not_called "docker"

start_case "retain: an unknown family"
run_script 1 retain bogus -- CI_PUBLISH=true FAKE_IMAGES="$RETAIN_IMAGES"
stderr_has "family 'bogus' is neither toolchain nor it"
not_called "docker"

HANDOFF_REF="$FORGE/example-ci-images/go-xkms-ci-handoff@$DIGEST"

# handoff publish: each image is tagged and pushed as
# <repo>:run-<id>-<attempt>-<n> and printed as <image>=<repo>@<digest>, the
# digest taken from the pushed ref's RepoDigests entry in <repo>.
HANDOFF_REPO="$FORGE/example-ci-images/go-xkms-ci-handoff"
HANDOFF_T1="$HANDOFF_REPO:run-42-3-1"
HANDOFF_T2="$HANDOFF_REPO:run-42-3-2"
HANDOFF_D1="sha256:$(printf '%064d' 1)"
# #3189: a merge_group run keys its images mq-<id>-<attempt>-<tree>-<image>.
TREE=$(git -C "$REPO_ROOT" rev-parse 'HEAD^{tree}')
OTHER_TREE=$(printf '%040d' 7)
HANDOFF_D2="sha256:$(printf '%064d' 2)"
HANDOFF_DIGESTS=(FAKE_TARGET_DIGESTS="$HANDOFF_T1=$HANDOFF_D1 $HANDOFF_T2=$HANDOFF_D2")

stdout_lines_are() {
  local got
  got=$(wc -l <"$WORK_DIR/stdout")
  if [ "$got" -eq "$1" ]; then
    pass "prints $1 line(s)"
  else
    fail "printed $got line(s), want $1"
  fi
}

start_case "handoff publish: two images, each handed over at its own digest"
run_script 0 handoff publish go-xkms-ci-it:ci go-xkms-ci-tpm:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}"
stdout_lines_are 2
stdout_is "go-xkms-ci-it=$HANDOFF_REPO@$HANDOFF_D1
go-xkms-ci-tpm=$HANDOFF_REPO@$HANDOFF_D2"
called "docker tag go-xkms-ci-it:ci $HANDOFF_T1"
called "docker tag go-xkms-ci-tpm:ci $HANDOFF_T2"
called "docker push $HANDOFF_T1"
called "docker push $HANDOFF_T2"

start_case "handoff publish: server aliases are handed over at the one checked server digest"
run_script 0 handoff publish go-xkms-integration-test:ci go-xkms-server:ci go-xkms-bootstrap-zone-generator:ci -- "${RELEASE[@]}" GITHUB_EVENT_NAME=merge_group INTEGRATION_SERVER_ALIASES="go-xkms-integration-test go-xkms-bootstrap-zone-generator"
stdout_is "go-xkms-integration-test=$HANDOFF_REPO@$DIGEST
go-xkms-server=$HANDOFF_REPO@$DIGEST
go-xkms-bootstrap-zone-generator=$HANDOFF_REPO@$DIGEST"
called "docker push $HANDOFF_REPO:mq-42-1-$TREE-server"
not_called "docker push $HANDOFF_REPO:mq-42-1-$TREE-integration-test"
not_called "docker push $HANDOFF_REPO:mq-42-1-$TREE-bootstrap-zone-generator"

start_case "handoff publish: a different image ID cannot be handed over as a server alias"
run_script 1 handoff publish go-xkms-server:ci go-xkms-integration-test:ci -- "${RELEASE[@]}" INTEGRATION_SERVER_ALIASES=go-xkms-integration-test FAKE_IMAGE_IDS="go-xkms-integration-test:ci=$DIGEST"
not_called "docker push"
stdout_lines_are 0

start_case "handoff publish: missing or unreadable server aliases fail before any push"
run_script 1 handoff publish go-xkms-server:ci -- "${RELEASE[@]}" INTEGRATION_SERVER_ALIASES=go-xkms-integration-test
not_called "docker push"
run_script 1 handoff publish go-xkms-server:ci go-xkms-integration-test:ci -- "${RELEASE[@]}" INTEGRATION_SERVER_ALIASES=go-xkms-integration-test FAKE_INSPECT_FAIL=go-xkms-integration-test:ci
not_called "docker push"
run_script 1 handoff publish go-xkms-integration-test:ci -- "${RELEASE[@]}" INTEGRATION_SERVER_ALIASES=go-xkms-integration-test
not_called "docker push"

start_case "handoff publish: malformed or ambiguous alias inputs fail before any push"
run_script 1 handoff publish go-xkms-server:ci go-xkms-integration-test:ci -- "${RELEASE[@]}" INTEGRATION_SERVER_ALIASES='go-xkms-integration-test:ci'
not_called "docker push"
run_script 1 handoff publish go-xkms-server:ci go-xkms-softhsm:ci -- "${RELEASE[@]}" INTEGRATION_SERVER_ALIASES=go-xkms-softhsm
not_called "docker push"
run_script 1 handoff publish go-xkms-server:ci go-xkms-server:other go-xkms-integration-test:ci -- "${RELEASE[@]}" INTEGRATION_SERVER_ALIASES=go-xkms-integration-test
not_called "docker push"
run_script 1 handoff publish go-xkms-server:ci go-xkms-integration-test:ci go-xkms-integration-test:other -- "${RELEASE[@]}" INTEGRATION_SERVER_ALIASES=go-xkms-integration-test
not_called "docker push"
run_script 1 handoff publish go-xkms-server:ci go-xkms-integration-test:ci -- "${RELEASE[@]}" INTEGRATION_SERVER_ALIASES=go-xkms-integration-test FAKE_IMAGE_IDS=go-xkms-server:ci=malformed
not_called "docker push"

start_case "handoff publish: failed canonical push returns no alias digest"
run_script 1 handoff publish go-xkms-integration-test:ci go-xkms-server:ci -- "${RELEASE[@]}" GITHUB_EVENT_NAME=merge_group INTEGRATION_SERVER_ALIASES=go-xkms-integration-test FAKE_PUSH_FAIL="$HANDOFF_REPO:mq-42-1-$TREE-server"
stdout_lines_are 0

start_case "handoff publish: a refused later push fails after the first image only"
run_script 1 handoff publish go-xkms-ci-it:ci go-xkms-ci-tpm:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" FAKE_PUSH_FAIL="$HANDOFF_T2"
stdout_lines_are 1
stdout_is "go-xkms-ci-it=$HANDOFF_REPO@$HANDOFF_D1"
stderr_has "refused the push of $HANDOFF_T2 after 3 attempts"
if [ "$(grep -c "^docker push $HANDOFF_T2\$" "$CALL_LOG")" -eq 3 ]; then
  pass "the refused push was tried 3 times"
else
  fail "the refused push was not tried 3 times"
fi

start_case "handoff publish: a push refused once is retried and goes through"
rm -f "$WORK_DIR/push-flaky"
run_script 0 handoff publish go-xkms-ci-it:ci go-xkms-ci-tpm:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" FAKE_PUSH_FLAKY="$WORK_DIR/push-flaky"
stdout_lines_are 2
stdout_is "go-xkms-ci-it=$HANDOFF_REPO@$HANDOFF_D1
go-xkms-ci-tpm=$HANDOFF_REPO@$HANDOFF_D2"
# The pushes run in parallel, so either one may be the one refused once.
if grep -qE "push of $HANDOFF_REPO:run-42-3-[12] failed \(attempt 1 of 3\); retrying" "$WORK_DIR/stderr"; then
  pass "one push was refused once and retried"
else
  fail "no push was retried"
fi

start_case "handoff publish: no RepoDigests entry in the handoff repository"
run_script 1 handoff publish go-xkms-ci-it:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 FAKE_REPO_DIGEST=elsewhere
stdout_lines_are 0
stderr_has "the push of $HANDOFF_REPO:run-42-3-1 reported no digest"

# pushes_are <n> <ref>: ref was pushed exactly n times.
pushes_are() {
  local n
  n=$(grep -cxF "docker push $2" "$CALL_LOG")
  if [ "$n" -eq "$1" ]; then pass "pushed $2 $1 time(s)"; else fail "pushed $2 $n time(s), want $1"; fi
}

# #3838: another job's release removes the digest reference between this
# job's push and its read of the digest.
start_case "handoff publish: a digest reference gone after the first push is pushed again"
rm -f "$WORK_DIR/digest-gone"
run_script 0 handoff publish go-xkms-ci-it:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" FAKE_DIGEST_GONE="$WORK_DIR/digest-gone"
stdout_is "go-xkms-ci-it=$HANDOFF_REPO@$HANDOFF_D1"
pushes_are 2 "$HANDOFF_T1"
stderr_has "the push of $HANDOFF_T1 left no digest (attempt 1 of 3); retrying"

start_case "handoff publish: a digest reference gone after every push fails"
run_script 1 handoff publish go-xkms-ci-it:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" FAKE_DIGEST_GONE=always
stdout_lines_are 0
pushes_are 3 "$HANDOFF_T1"
stderr_has "the push of $HANDOFF_T1 reported no digest"

start_case "handoff publish: refuses without GITHUB_RUN_ID"
run_script 1 handoff publish go-xkms-ci-it:ci -- "${RELEASE[@]}" GITHUB_RUN_ID= GITHUB_RUN_ATTEMPT=3
stdout_lines_are 0
stderr_has "handoff publish needs GITHUB_RUN_ID and GITHUB_RUN_ATTEMPT"
not_called "docker push"

HANDOFF_KEEP="go-xkms-ci-handoff:${DIGEST#sha256:}"
start_case "handoff use: a missing digest is pulled, tagged for the job and kept on the host"
run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}"
called "docker image inspect --format {{.Id}} $HANDOFF_REF"
called "docker pull --quiet $HANDOFF_REF"
called "docker tag $HANDOFF_REF go-xkms-ci-it:ci"
called "docker tag $HANDOFF_REF $HANDOFF_KEEP"
not_called "docker rmi"
stderr_has "go-xkms-ci-it: pulled in"

start_case "handoff use: a digest this host holds is not pulled again"
run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" FAKE_PRESENT="$HANDOFF_REF"
not_called "docker pull"
called "docker tag $HANDOFF_REF go-xkms-ci-it:ci"
called "docker tag $HANDOFF_REF $HANDOFF_KEEP"
stderr_has "go-xkms-ci-it: on this host in"

start_case "handoff use: a tag naming the image is not proof; only the digest reference is looked up"
run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" FAKE_PRESENT="go-xkms-ci-it:ci $HANDOFF_KEEP"
called "docker pull --quiet $HANDOFF_REF"

start_case "handoff use: a concurrent consumer untags the reference between pull and tag"
rm -f "$WORK_DIR/tag-gone"
run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" FAKE_TAG_GONE="$WORK_DIR/tag-gone"
if [ "$(grep -c "^docker pull --quiet $HANDOFF_REF\$" "$CALL_LOG")" -eq 2 ]; then
  pass "pulled again after the tag found no source"
else
  fail "pulled $(grep -c "^docker pull" "$CALL_LOG") time(s), want 2"
fi
if [ "$(grep -c "^docker tag $HANDOFF_REF go-xkms-ci-it:ci\$" "$CALL_LOG")" -eq 2 ]; then
  pass "tagged again after the second pull"
else
  fail "tagged $(grep -c "^docker tag" "$CALL_LOG") time(s), want 2"
fi
stdout_is ""

start_case "handoff use: gives up when the reference keeps disappearing"
run_script 1 handoff use "go-xkms-ci-it=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" FAKE_TAG_GONE=always
stderr_has "cannot pull and tag $HANDOFF_REF"

HANDOFF_REF2="$HANDOFF_REPO@sha256:$(printf '%064d' 8)"
HANDOFF_NAMES="INTEGRATION_IMAGE_NAMES=go-xkms-ci-it go-xkms-ci-tpm"
start_case "handoff use: only the images of the shard's suites are pulled"
run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" "go-xkms-ci-tpm=$HANDOFF_REF2" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" "$HANDOFF_NAMES" INTEGRATION_PULL_IMAGES=go-xkms-ci-tpm
called "docker pull --quiet $HANDOFF_REF2"
called "docker tag $HANDOFF_REF2 go-xkms-ci-tpm:ci"
not_called "docker pull --quiet $HANDOFF_REF"
not_called "docker tag $HANDOFF_REF go-xkms-ci-it:ci"
stderr_has "go-xkms-ci-it: not started by this shard's suites; not pulled"
stderr_has "handoff use: 1 of 2 handed-over images in"

start_case "handoff use: every image the suites start is pulled, in parallel"
run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" "go-xkms-ci-tpm=$HANDOFF_REF2" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" "$HANDOFF_NAMES" "INTEGRATION_PULL_IMAGES=go-xkms-ci-it go-xkms-ci-tpm"
called "docker tag $HANDOFF_REF go-xkms-ci-it:ci"
called "docker tag $HANDOFF_REF2 go-xkms-ci-tpm:ci"
stderr_has "handoff use: 2 of 2 handed-over images in"

start_case "handoff use: a handed-over image INTEGRATION_IMAGE_NAMES does not name fails before any pull"
run_script 1 handoff use "go-xkms-ci-it=$HANDOFF_REF" "go-xkms-ci-new=$HANDOFF_REF2" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" "$HANDOFF_NAMES" INTEGRATION_PULL_IMAGES=go-xkms-ci-it
stderr_has "handed over go-xkms-ci-new, which INTEGRATION_IMAGE_NAMES does not name"
not_called "docker pull"

start_case "handoff use: an image the suites start that was not handed over fails before any pull"
run_script 1 handoff use "go-xkms-ci-it=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" "$HANDOFF_NAMES" "INTEGRATION_PULL_IMAGES=go-xkms-ci-it go-xkms-ci-tpm"
stderr_has "this shard's suites start go-xkms-ci-tpm, which the integration-images job did not hand over"
not_called "docker pull"

start_case "handoff use: one failed pull of several fails the shard"
run_script 1 handoff use "go-xkms-ci-it=$HANDOFF_REF" "go-xkms-ci-tpm=$HANDOFF_REF2" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" "$HANDOFF_NAMES" "INTEGRATION_PULL_IMAGES=go-xkms-ci-it go-xkms-ci-tpm" FAKE_TAG_GONE=always
stderr_has "cannot pull and tag"

# #3838: another job on the same daemon may hold the same digest, and its
# release takes the shared names (the digest reference and the host tag) away
# between this job's look-up and either of its tags. Each step then starts
# over: the look-up misses and the image is pulled again.
for at in go-xkms-ci-it:ci "$HANDOFF_KEEP"; do
  start_case "handoff use: an image on this host is released by another job before the tag $at"
  rm -f "$WORK_DIR/tag-gone"
  run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" FAKE_PRESENT="$HANDOFF_REF" FAKE_TAG_GONE="$WORK_DIR/tag-gone" FAKE_TAG_GONE_AT="$at"
  if [ "$(grep -c "^docker pull --quiet $HANDOFF_REF\$" "$CALL_LOG")" -eq 1 ]; then
    pass "pulled after the tag found no source"
  else
    fail "pulled $(grep -c "^docker pull" "$CALL_LOG") time(s), want 1"
  fi
  if [ "$(grep -E '^docker (pull|tag) ' "$CALL_LOG" | tail -n 3)" = "docker pull --quiet $HANDOFF_REF
docker tag $HANDOFF_REF go-xkms-ci-it:ci
docker tag $HANDOFF_REF $HANDOFF_KEEP" ]; then
    pass "both tags were made after the pull"
  else
    fail "the pull was not followed by both tags"
  fi
done

# #3838: handoff release, the job's last step, removes the shared names of
# every image this job took, and nothing else.
HANDOFF_KEEP2="go-xkms-ci-handoff:${HANDOFF_REF2##*@sha256:}"
HANDOFF_RECORD="$WORK_DIR/tmp/go-xkms-ci-handoff-ci.refs"
# removals_are <name>...: the docker rmi calls, in order, are exactly these
# names; no other call removed or pruned anything.
removals_are() {
  local want="" name
  for name in "$@"; do want+="docker rmi $name"$'\n'; done
  if [ "$(grep -E '^docker (rmi|rm|image rm|image prune|system|builder) ?' "$CALL_LOG")" = "${want%$'\n'}" ]; then
    pass "removed exactly $# name(s)"
  else
    fail "removals differ from the $# wanted name(s):"
    grep -E '^docker (rmi|rm|image|system|builder) ' "$CALL_LOG" | sed 's/^/      /' >&2
  fi
}
record_gone() {
  if [ -e "$HANDOFF_RECORD" ]; then fail "the record is still there"; else pass "the record is gone"; fi
}

start_case "handoff release: removes the digest reference and the host tag of each image this job took"
rm -f "$HANDOFF_RECORD"
run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" "go-xkms-ci-tpm=$HANDOFF_REF2" "go-xkms-ci-new=$HANDOFF_REPO@sha256:$(printf '%064d' 9)" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" "INTEGRATION_PULL_IMAGES=go-xkms-ci-it go-xkms-ci-tpm"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci
removals_are "$HANDOFF_REF" "$HANDOFF_KEEP" "$HANDOFF_REF2" "$HANDOFF_KEEP2"
warnings_are 0
record_gone

start_case "handoff release: two uses of one job, and images of one digest, are released once each"
run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}"
run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" "go-xkms-ci-tpm=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci
removals_are "$HANDOFF_REF" "$HANDOFF_KEEP"
warnings_are 0

start_case "handoff release: another job's record on the same host stays"
run_script 0 handoff use "go-xkms-ci-it=$HANDOFF_REF" -- XKMS_IMAGE_TAG=other "${RUN_TOKEN[@]}"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci
removals_are
run_script 0 handoff release -- XKMS_IMAGE_TAG=other
removals_are "$HANDOFF_REF" "$HANDOFF_KEEP"

start_case "handoff release: a reference is recorded before its pull, so a failed use is released too"
run_script 1 handoff use "go-xkms-ci-it=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" FAKE_PULL_RC=1
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci FAKE_RMI_GONE="$HANDOFF_REF $HANDOFF_KEEP"
removals_are "$HANDOFF_REF" "$HANDOFF_KEEP"
warnings_are 0

start_case "handoff release: no record is nothing to do"
rm -f "$HANDOFF_RECORD"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci
removals_are
warnings_are 0
stderr_has "this job took no handed-over image"

start_case "handoff release: an image already gone is no warning"
printf '%s\n' "$HANDOFF_REF" "$HANDOFF_REF2" >"$HANDOFF_RECORD"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci FAKE_RMI_GONE="$HANDOFF_REF $HANDOFF_KEEP"
removals_are "$HANDOFF_REF" "$HANDOFF_KEEP" "$HANDOFF_REF2" "$HANDOFF_KEEP2"
warnings_are 0

start_case "handoff release: an image in use is a warning, and the others still go"
printf '%s\n' "$HANDOFF_REF" "$HANDOFF_REF2" >"$HANDOFF_RECORD"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci FAKE_RMI_FAIL="$HANDOFF_KEEP"
removals_are "$HANDOFF_REF" "$HANDOFF_KEEP" "$HANDOFF_REF2" "$HANDOFF_KEEP2"
warnings_are 1
stderr_has "cannot remove $HANDOFF_KEEP"

start_case "handoff release: the count holds only the references Docker removed"
printf '%s\n' "$HANDOFF_REF" "$HANDOFF_REF2" >"$HANDOFF_RECORD"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci FAKE_RMI_FAIL="$HANDOFF_KEEP" FAKE_RMI_GONE="$HANDOFF_REF2"
removals_are "$HANDOFF_REF" "$HANDOFF_KEEP" "$HANDOFF_REF2" "$HANDOFF_KEEP2"
stderr_has "released 2 reference(s); 1 refused, 1 already gone"
printf '%s\n' "$HANDOFF_REF" >"$HANDOFF_RECORD"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci FAKE_RMI_FAIL="$HANDOFF_KEEP" FAKE_RMI_GONE="$HANDOFF_REF"
stderr_has "released 0 reference(s); 1 refused, 1 already gone"

start_case "handoff release: a bad line in the record reaches no docker call, and the others still go"
printf '%s\n' "redis:7" "" "--force" "$HANDOFF_REPO@sha256:abc" "$HANDOFF_REF x" "$HANDOFF_REF" >"$HANDOFF_RECORD"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci
removals_are "$HANDOFF_REF" "$HANDOFF_KEEP"
warnings_are 5
stderr_has "line 1 of this job's record is not a digest reference"

start_case "handoff release: a record that is a link is not read"
printf '%s\n' "$HANDOFF_REF" >"$WORK_DIR/elsewhere.refs"
ln -s "$WORK_DIR/elsewhere.refs" "$HANDOFF_RECORD"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci
removals_are
warnings_are 1
rm -f "$HANDOFF_RECORD"

start_case "handoff release: a removal that does not answer ends at the time limit and leaves the rest"
printf '%s\n' "$HANDOFF_REF" "$HANDOFF_REF2" >"$HANDOFF_RECORD"
SECONDS=0
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci CI_IMAGE_TIMEOUT=1 FAKE_RMI_SLEEP="$HANDOFF_REF"
if [ "$SECONDS" -lt 15 ]; then pass "ended in ${SECONDS}s"; else fail "took ${SECONDS}s: the removal was not bounded"; fi
removals_are "$HANDOFF_REF"
warnings_are 1

# Each removal answers within its own limit, and together they take longer
# than the budget. The first call (3 s) ends inside the 5 s, and the second is
# cut to what is left, 2 s or less, so it cannot end: 3 of the 4 names are left.
start_case "handoff release: slow removals use up the budget; the release stops, warns once and passes"
printf '%s\n' "$HANDOFF_REF" "$HANDOFF_REF2" >"$HANDOFF_RECORD"
SECONDS=0
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci HANDOFF_RELEASE_BUDGET=5 FAKE_RMI_DELAY=3
if [ "$SECONDS" -lt 10 ]; then pass "ended in ${SECONDS}s"; else fail "took ${SECONDS}s: the release has no overall limit"; fi
not_called "docker rmi $HANDOFF_REF2"
warnings_are 1
stderr_has "the 5 s budget is spent; 3 name(s) are left to the reaper"
record_gone

start_case "handoff release: a budget spent before the first call removes nothing"
printf '%s\n' "$HANDOFF_REF" "$HANDOFF_REF2" >"$HANDOFF_RECORD"
run_script 0 handoff release -- XKMS_IMAGE_TAG=ci HANDOFF_RELEASE_BUDGET=0
removals_are
warnings_are 1
stderr_has "the 0 s budget is spent; 4 name(s) are left to the reaper"
record_gone

start_case "handoff release: a budget that is no number of seconds is the default"
for bad in 5s -1 08 ""; do
  printf '%s\n' "$HANDOFF_REF" >"$HANDOFF_RECORD"
  run_script 0 handoff release -- XKMS_IMAGE_TAG=ci HANDOFF_RELEASE_BUDGET="$bad"
  removals_are "$HANDOFF_REF" "$HANDOFF_KEEP"
  warnings_are 0
done

start_case "handoff release: refuses arguments, a missing job tag and a job tag that is a path"
run_script 1 handoff release "$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci
stderr_has "usage: handoff release"
run_script 1 handoff release
stderr_has "handoff release needs XKMS_IMAGE_TAG"
run_script 1 handoff release -- XKMS_IMAGE_TAG=../ci
stderr_has "is not an image tag"
not_called "docker rmi"

start_case "handoff use: parallel takes record every reference"
rm -f "$HANDOFF_RECORD"
many=() many_refs=""
for n in $(seq 100 139); do
  ref="$HANDOFF_REPO@sha256:$(printf '%064d' "$n")"
  many+=("go-xkms-ci-n$n=$ref")
  many_refs+="$ref"$'\n'
done
run_script 0 handoff use "${many[@]}" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" CI_REGISTRY_PULL_JOBS=40
if [ "$(sort "$HANDOFF_RECORD")" = "${many_refs%$'\n'}" ]; then
  pass "the record holds all 40 references, whole"
else
  fail "the record holds $(sort -u "$HANDOFF_RECORD" | wc -l) distinct line(s), want the 40 references"
fi
rm -f "$HANDOFF_RECORD"

start_case "an unknown command"
run_script 1 push toolchain
stderr_has "unknown command 'push'"

# #2243 (ruling 752): CI_IMAGE_REGISTRY, a LAN registry with no auth, serves
# the content-hash tag; a hit is pulled instead of built, a miss is built and
# pushed, and neither a failed pull nor a failed push turns the job red.
LAN=lan.invalid:5000
LAN_TC="$LAN/$TOOLCHAIN_TAG"
LAN_REF="$TOOLCHAIN_REPO@$DIGEST"
# A forge pull that fails every attempt, so a LAN miss builds on this runner.
NO_FORGE=(FAKE_PULL_RC=1 CI_REGISTRY_BACKOFF=0)

start_case "use: CI_IMAGE_REGISTRY hit pulls the content tag, tags it locally, builds nothing"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN"
stderr_has "pulled $LAN_TC $DIGEST"
called "docker pull --quiet $LAN_TC"
called "docker tag $IMAGE_ID $TOOLCHAIN_TAG"
not_called "docker-build-toolchain"
not_called "docker push"
not_called "docker login"
if grep -qx "TOOLCHAIN_IMAGE=$IMAGE_ID" "$WORK_DIR/stdout" && grep -q '^TOOLCHAIN_HOLD=go-xkms-ci-hold-42-1-toolchain-' "$WORK_DIR/stdout"; then
  pass "prints TOOLCHAIN_IMAGE as the image ID and TOOLCHAIN_HOLD"
else
  fail "printed '$(cat "$WORK_DIR/stdout")'"
fi

# #2243 Codex: the LAN registry is unauthenticated HTTP; with no digest of
# main's from the forge nothing vouches for its image, so it is not used.
start_case "use: with no ref, CI_IMAGE_REGISTRY is not used: no LAN pull or push, builds on this runner"
run_script 0 use toolchain "" -- CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" GITHUB_SERVER_URL=
stderr_has "no digest of main's for toolchain; $LAN not used"
not_called "docker pull"
not_called "docker push"
not_called "$LAN/"
called "docker-build-toolchain"
# Codex round 2 P1-1: a ref is checked against GITHUB_SERVER_URL's registry
# before the CI_IMAGE_REGISTRY path, so with no GITHUB_SERVER_URL it is refused.
start_case "use: a ref with no GITHUB_SERVER_URL is refused before any CI_IMAGE_REGISTRY pull"
run_script 1 use toolchain "$FORGE/example-ci-images/go-xkms-ci-toolchain@$DIGEST" -- CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" GITHUB_SERVER_URL=
stderr_has "GITHUB_SERVER_URL is empty"
not_called "docker pull"

start_case "use: CI_IMAGE_REGISTRY miss builds, tags and pushes the content tag"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" "${NO_FORGE[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" FAKE_LAN_PULL_RC=1
called "docker pull --quiet $LAN_TC"
called "docker-build-toolchain"
called "docker tag $TOOLCHAIN_TAG $LAN_TC"
called "docker push $LAN_TC"
stderr_has "miss, built and pushed $LAN_TC"
not_called "docker login"

start_case "use: CI_IMAGE_REGISTRY push failure is one line and the job stays green"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" "${NO_FORGE[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" FAKE_LAN_PULL_RC=1 FAKE_PUSH_RC=1
called "docker-build-toolchain"
called "docker push $LAN_TC"
stderr_has "miss, built, push failed"
if grep -qx "TOOLCHAIN_IMAGE=$IMAGE_ID" "$WORK_DIR/stdout"; then
  pass "prints TOOLCHAIN_IMAGE after a failed push"
else
  fail "printed '$(cat "$WORK_DIR/stdout")'"
fi

# Codex round 4 P1-2: the transfers are bounded by CI_IMAGE_TIMEOUT. A fake
# pull or push that stalls for 30 s must end at the 1 s timeout; without the
# timeout wrapper the case takes 30 s and fails its elapsed check.
ended_within() {
  if [ "$1" -lt 15 ]; then pass "ended in ${1}s"; else fail "took ${1}s: the transfer was not bounded"; fi
}

start_case "use: a stalled CI_IMAGE_REGISTRY pull ends at CI_IMAGE_TIMEOUT and builds on this runner"
SECONDS=0
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" "${NO_FORGE[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" CI_IMAGE_TIMEOUT=1 FAKE_LAN_PULL_SLEEP=30
ended_within "$SECONDS"
called "docker pull --quiet $LAN_TC"
called "docker-build-toolchain"
if grep -qx "TOOLCHAIN_IMAGE=$IMAGE_ID" "$WORK_DIR/stdout"; then
  pass "prints TOOLCHAIN_IMAGE after a stalled pull"
else
  fail "printed '$(cat "$WORK_DIR/stdout")'"
fi

start_case "use: a stalled CI_IMAGE_REGISTRY push ends at CI_IMAGE_TIMEOUT and the job stays green"
SECONDS=0
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" "${NO_FORGE[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" FAKE_LAN_PULL_RC=1 CI_IMAGE_TIMEOUT=1 FAKE_PUSH_SLEEP=30
ended_within "$SECONDS"
called "docker push $LAN_TC"
stderr_has "miss, built, push failed"
if grep -qx "TOOLCHAIN_IMAGE=$IMAGE_ID" "$WORK_DIR/stdout"; then
  pass "prints TOOLCHAIN_IMAGE after a stalled push"
else
  fail "printed '$(cat "$WORK_DIR/stdout")'"
fi

start_case "use: CI_IMAGE_REGISTRY unset builds as before, with no pull and no push"
run_script 0 use toolchain "" -- FAKE_LAN="$LAN"
called "docker-build-toolchain"
not_called "docker pull"
not_called "docker push"
not_called "$LAN"

start_case "use: CI_IMAGE_REGISTRY on a closed port builds as before, with no pull and no push"
# #2243 Codex round 2 P1: a valid digest ref, so lan_pull passes its
# missing-digest guard and reaches the probe the closed port answers.
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" "${NO_FORGE[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" FAKE_LAN_CURL_RC=7
called "curl -fsS --max-time 5 -o /dev/null http://$LAN/v2/"
stderr_has "CI_IMAGE_REGISTRY does not answer; not used"
called "docker-build-toolchain"
not_called "docker pull --quiet $LAN_TC"
not_called "docker tag $TOOLCHAIN_TAG $LAN_TC"
not_called "docker push"
if grep -qx "TOOLCHAIN_IMAGE=$IMAGE_ID" "$WORK_DIR/stdout"; then
  pass "prints TOOLCHAIN_IMAGE from the fallback build"
else
  fail "printed '$(cat "$WORK_DIR/stdout")'"
fi

# #2243 Codex P1-1: a LAN image is accepted for a ref only when its digest is
# the ref's; otherwise use pulls the ref from the forge (and builds, DS-9239).
OTHER_DIGEST="sha256:$(printf '%064d' 9)"
LAN_REF="$TOOLCHAIN_REPO@$DIGEST"
start_case "use: a CI_IMAGE_REGISTRY hit whose digest is not the ref's is refused; the forge pull of the ref is used"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" FAKE_LAN_DIGEST="$OTHER_DIGEST"
called "docker pull --quiet $LAN_TC"
stderr_has "$LAN_TC is $OTHER_DIGEST, not the digest of $LAN_REF; not used"
not_called "docker tag $LAN_TC $TOOLCHAIN_TAG"
called "docker pull --quiet $LAN_REF"
not_called "docker-build-toolchain"
if grep -qx "TOOLCHAIN_IMAGE=$LAN_REF" "$WORK_DIR/stdout"; then
  pass "prints the ref as TOOLCHAIN_IMAGE"
else
  fail "printed '$(cat "$WORK_DIR/stdout")', want TOOLCHAIN_IMAGE=$LAN_REF"
fi
called "docker push $LAN_TC"

start_case "use: a refused CI_IMAGE_REGISTRY hit and a failed forge pull build on this runner (DS-9239)"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" FAKE_LAN_DIGEST="$OTHER_DIGEST" FAKE_PULL_RC=1
stderr_has "not the digest of $LAN_REF; not used"
not_called "docker tag $LAN_TC $TOOLCHAIN_TAG"
called "docker-build-toolchain"
if grep -qx "TOOLCHAIN_IMAGE=$IMAGE_ID" "$WORK_DIR/stdout"; then
  pass "prints the local build's image ID"
else
  fail "printed '$(cat "$WORK_DIR/stdout")'"
fi

start_case "use: a CI_IMAGE_REGISTRY hit whose digest is the ref's is used"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN"
stderr_has "pulled $LAN_TC $DIGEST"
called "docker tag $IMAGE_ID $TOOLCHAIN_TAG"
not_called "docker pull --quiet $LAN_REF"
not_called "docker-build-toolchain"

# #2243 Codex P1-2: every CI_IMAGE_REGISTRY pull and push runs with an empty
# private Docker config, never the runner's (its auths and credsStore).
RUNNER_CFG="$WORK_DIR/runner-docker"
mkdir -p "$RUNNER_CFG"
printf '{"auths":{"%s":{"auth":"%s"}},"credsStore":"desktop"}\n' "$LAN" "$(printf 'runner:%s' "$SECRET" | base64)" >"$RUNNER_CFG/config.json"
# lan_cfg_private <pull|push>: each LAN <op> ran with a private, empty config.
lan_cfg_private() {
  local lines line bad=0
  lines=$(grep -F "docker-cfg $1 $LAN/" "$CALL_LOG")
  [ -n "$lines" ] || { fail "no CI_IMAGE_REGISTRY $1 recorded"; return; }
  while IFS= read -r line; do
    case $line in
      *" $RUNNER_CFG files="* | *" unset files="* | *config.json*) bad=1 ;;
      *" files=" | *" files=cli-plugins ") ;;
      *) bad=1 ;;
    esac
  done <<<"$lines"
  if [ "$bad" = 0 ]; then
    pass "every CI_IMAGE_REGISTRY $1 ran with an empty private DOCKER_CONFIG"
  else
    fail "a CI_IMAGE_REGISTRY $1 saw the runner's Docker config: $lines"
  fi
}
start_case "use: a CI_IMAGE_REGISTRY pull never sees the runner's Docker config"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" "${NO_FORGE[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" DOCKER_CONFIG="$RUNNER_CFG"
lan_cfg_private pull
not_called "docker login"
start_case "use: a CI_IMAGE_REGISTRY miss's pull and push never see the runner's Docker config"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" "${NO_FORGE[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" FAKE_LAN_PULL_RC=1 DOCKER_CONFIG="$RUNNER_CFG"
lan_cfg_private pull
lan_cfg_private push
start_case "use: after a forge pull, the CI_IMAGE_REGISTRY push never sees the run's login config"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" FAKE_LAN_PULL_RC=1 DOCKER_CONFIG="$RUNNER_CFG"
called "docker pull --quiet $LAN_REF"
lan_cfg_private push
no_secret_printed
# The forge read above is anonymous, so no login ran there. On GHCR the pull
# logs in, and the login stub writes auths into its DOCKER_CONFIG: the LAN
# push after it must run with a config that holds none.
start_case "use: after a GHCR login and pull, the CI_IMAGE_REGISTRY push sees no auths"
run_script 0 use toolchain "$GHCR_REPO@$DIGEST" -- "${RUN_TOKEN[@]}" "${GHCR[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" FAKE_LAN_PULL_RC=1 DOCKER_CONFIG="$RUNNER_CFG"
called "docker login ghcr.io -u runner --password-stdin"
called "docker pull --quiet $GHCR_REPO@$DIGEST"
lan_cfg_private push
login_cfg=$(grep '^login-cfg ' "$CALL_LOG" | cut -d' ' -f2-)
if [ -n "$login_cfg" ] && ! grep -qF "docker-cfg push $LAN/" <(grep -F " $login_cfg files=" "$CALL_LOG"); then
  pass "the LAN push did not run with the login's DOCKER_CONFIG"
else
  fail "login config '$login_cfg' reused: $(grep -F 'docker-cfg push' "$CALL_LOG")"
fi
no_secret_printed

# #2243 Codex round 2, P1-1: a CI_IMAGE_REGISTRY hit is no way around the ref
# checks; a ref pull_ref would refuse is refused before any LAN pull.
start_case "use: a ':latest' ref with a CI_IMAGE_REGISTRY hit is refused before any pull"
run_script 1 use toolchain "$TOOLCHAIN_REPO:latest" -- "${RUN_TOKEN[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN"
stderr_has "is not a digest reference"
not_called "docker pull"
not_called "docker tag $LAN_TC"
start_case "use: a ref outside the publishing namespace with a CI_IMAGE_REGISTRY hit is refused before any pull"
run_script 1 use toolchain "$FORGE/jeremyhahn/go-xkms-ci-toolchain@$DIGEST" -- "${RUN_TOKEN[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN"
stderr_has "is not under $FORGE/example-ci-images/, where main publishes"
not_called "docker pull"
not_called "docker tag $LAN_TC"
start_case "use: a ref in another registry with a CI_IMAGE_REGISTRY hit is refused before any pull"
run_script 1 use toolchain "ghcr.io/jeremyhahn/go-xkms-ci-toolchain@$DIGEST" -- "${RUN_TOKEN[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN"
stderr_has "is not in this run's registry, $FORGE"
not_called "docker pull"
not_called "docker tag $LAN_TC"

# P1-2: with no private config dir (mktemp fails), no LAN docker call runs.
start_case "use: no private Docker config for CI_IMAGE_REGISTRY: no LAN pull or push, builds on this runner"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" "${NO_FORGE[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" DOCKER_CONFIG="$RUNNER_CFG" TMPDIR="$WORK_DIR/no-such-tmp"
not_called "docker pull --quiet $LAN/"
not_called "docker push"
called "docker-build-toolchain"
if grep -F "$LAN/" "$CALL_LOG" | grep -q '^docker-cfg'; then
  fail "a CI_IMAGE_REGISTRY call ran: $(grep -F "docker-cfg" "$CALL_LOG")"
else
  pass "no CI_IMAGE_REGISTRY docker call ran without a private config"
fi

# P1-3: a single-label CI_IMAGE_REGISTRY would be read by Docker as a Docker Hub
# namespace; it is rejected with a warning and treated as unset.
start_case "use: a single-label CI_IMAGE_REGISTRY is rejected and treated as unset"
run_script 0 use toolchain "" -- CI_IMAGE_REGISTRY=registry FAKE_LAN=registry
stderr_has "CI_IMAGE_REGISTRY is a single-label name"
not_called "registry/go-xkms-toolchain"
not_called "docker pull"
not_called "docker push"
called "docker-build-toolchain"
start_case "use: CI_IMAGE_REGISTRY=localhost is a registry host"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" CI_IMAGE_REGISTRY=localhost FAKE_LAN=localhost
called "docker pull --quiet localhost/$TOOLCHAIN_TAG"
not_called "docker-build-toolchain"

# #2243 Codex round 3 P1-1: pull_ref runs inside an if, where errexit is off;
# a failed private config must stop it before any login or pull, which would
# otherwise read the runner's Docker config.
start_case "use: no private Docker config for the forge pull: no pull, no login, builds on this runner"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" DOCKER_CONFIG="$RUNNER_CFG" TMPDIR="$WORK_DIR/no-such-tmp"
not_called "docker pull"
not_called "docker login"
called "docker-build-toolchain"
start_case "use: no private Docker config for a GHCR pull: no login, no pull, builds on this runner"
run_script 0 use toolchain "$GHCR_REPO@$DIGEST" -- "${RUN_TOKEN[@]}" "${GHCR[@]}" DOCKER_CONFIG="$RUNNER_CFG" TMPDIR="$WORK_DIR/no-such-tmp"
not_called "docker login"
not_called "docker pull"
called "docker-build-toolchain"
no_secret_printed

# Round 3 P1-2: the image whose digest was checked is the one held and run;
# a retag of the content tag after the check changes nothing.
RETAG_ID="sha256:$(printf '%064d' 0 | tr 0 b)"
start_case "use: a CI_IMAGE_REGISTRY hit is held by the checked digest's image ID, never re-read from a tag"
run_script 0 use toolchain "$LAN_REF" -- "${RUN_TOKEN[@]}" CI_IMAGE_REGISTRY="$LAN" FAKE_LAN="$LAN" FAKE_RETAG_ID="$RETAG_ID"
called "docker image inspect -f {{.Id}} $LAN/go-xkms-toolchain@$DIGEST"
called "docker tag $IMAGE_ID $TOOLCHAIN_TAG"
called "docker create --pull never --name go-xkms-ci-hold-42-1-toolchain-"
not_called "$RETAG_ID"
if grep -qx "TOOLCHAIN_IMAGE=$IMAGE_ID" "$WORK_DIR/stdout"; then
  pass "prints the checked image's ID as TOOLCHAIN_IMAGE"
else
  fail "printed '$(cat "$WORK_DIR/stdout")', want TOOLCHAIN_IMAGE=$IMAGE_ID"
fi

# handoff find/publish of the content-named images: main's copy,
# <family>-<hash>-main, is read by every run and written by a push to main
# alone.
DEV_TAG="go-xkms-ci-dev:0123456789abcdef"
start_case "handoff find: reads main's dev-<hash>-main"
run_script 0 handoff find "$DEV_TAG" -- "${RUN_TOKEN[@]}"
called "/v2/example-ci-images/go-xkms-ci-handoff/manifests/dev-0123456789abcdef-main"
stdout_lines_are 1

start_case "handoff find: a miss prints nothing; the run builds"
run_script 0 handoff find "$DEV_TAG" -- "${RUN_TOKEN[@]}" FAKE_MANIFEST=missing
stdout_lines_are 0
stderr_has "no $HANDOFF_REPO:dev-0123456789abcdef-main yet"

for ev in pull_request merge_group; do
  start_case "handoff publish: a $ev run never writes dev-<hash>-main"
  run_script 0 handoff publish go-xkms-dev:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" INTEGRATION_CONTENT_TAGS="$DEV_TAG" GITHUB_EVENT_NAME=$ev GITHUB_REF=refs/heads/main
  not_called "docker push $HANDOFF_REPO:dev-"
  stderr_has "only a push to main saves go-xkms-dev:ci under its content"
done

start_case "handoff publish: a push to main saves dev-<hash>-main"
run_script 0 handoff publish go-xkms-dev:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" INTEGRATION_CONTENT_TAGS="$DEV_TAG" GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main
called "docker push $HANDOFF_REPO:dev-0123456789abcdef-main"

start_case "handoff use: a concurrent job that tagged the dev content tag first is not a failure"
DEV_CT="go-xkms-ci-dev:0123456789abcdef"
run_script 0 handoff use "go-xkms-dev=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" INTEGRATION_CONTENT_TAGS="$DEV_CT" FAKE_TAG_RACE="$DEV_CT"
stderr_has "$DEV_CT was tagged by a concurrent job; it names the same image"

SOFTHSM_TAG="go-xkms-ci-softhsm:fedcba9876543210"
SWTPM_TAG="go-xkms-ci-swtpm:00112233445566ff"
start_case "handoff find: reads main's softhsm-<hash>-main"
run_script 0 handoff find "$SOFTHSM_TAG" -- "${RUN_TOKEN[@]}"
called "/v2/example-ci-images/go-xkms-ci-handoff/manifests/softhsm-fedcba9876543210-main"
stdout_lines_are 1

start_case "handoff find: a softhsm miss names the image the run builds"
run_script 0 handoff find "$SOFTHSM_TAG" -- "${RUN_TOKEN[@]}" FAKE_MANIFEST=missing
stdout_lines_are 0
stderr_has "no $HANDOFF_REPO:softhsm-fedcba9876543210-main yet; this run builds go-xkms-softhsm"

start_case "handoff find: refuses a content tag of no known family"
run_script 1 handoff find "go-xkms-ci-server:0123456789abcdef" -- "${RUN_TOKEN[@]}"
stderr_has "usage: handoff find go-xkms-ci-<dev|softhsm|swtpm>:<16 hex>"

start_case "handoff publish: a push to main saves each content-named image under its own family"
run_script 0 handoff publish go-xkms-softhsm:ci go-xkms-swtpm:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" INTEGRATION_CONTENT_TAGS="$DEV_TAG $SOFTHSM_TAG $SWTPM_TAG" GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main
called "docker push $HANDOFF_REPO:softhsm-fedcba9876543210-main"
called "docker push $HANDOFF_REPO:swtpm-00112233445566ff-main"
not_called "docker push $HANDOFF_REPO:dev-"

start_case "handoff publish: an image pulled by its content is handed over by that reference, never pushed"
run_script 0 handoff publish go-xkms-softhsm:ci go-xkms-swtpm:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" INTEGRATION_CONTENT_TAGS="$SOFTHSM_TAG $SWTPM_TAG" INTEGRATION_CONTENT_REFS="go-xkms-softhsm=$HANDOFF_REF" GITHUB_EVENT_NAME=merge_group GITHUB_REF=refs/heads/main
not_called "docker push $HANDOFF_REPO:run-42-3-1 go-xkms-softhsm"
stderr_has "handed over go-xkms-softhsm:ci as $HANDOFF_REF (its content, $SOFTHSM_TAG)"
if grep -qx "go-xkms-softhsm=$HANDOFF_REF" "$WORK_DIR/stdout"; then
  pass "prints the content reference for go-xkms-softhsm"
else
  fail "printed '$(cat "$WORK_DIR/stdout")', want go-xkms-softhsm=$HANDOFF_REF"
fi
called "docker push $HANDOFF_REPO:mq-42-3-$TREE-swtpm"
not_called "$HANDOFF_REPO:mq-42-3-$TREE-softhsm"

# #4828: the set handed over is complete whatever the daemon still holds. The
# arguments are what the daemon listed; INTEGRATION_IMAGE_NAMES is what the
# run must hand over.
LOST=("${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" INTEGRATION_CONTENT_TAGS="$DEV_TAG $SOFTHSM_TAG $SWTPM_TAG" INTEGRATION_CONTENT_REFS="go-xkms-softhsm=$HANDOFF_REF" INTEGRATION_IMAGE_NAMES="go-xkms-server go-xkms-softhsm go-xkms-swtpm")

start_case "handoff publish: a content-named image missing from the listing is handed over by its reference"
run_script 0 handoff publish go-xkms-server:ci go-xkms-swtpm:ci -- "${LOST[@]}" FAKE_ABSENT="go-xkms-softhsm:ci"
stdout_is "go-xkms-server=$HANDOFF_REPO@$HANDOFF_D1
go-xkms-swtpm=$HANDOFF_REPO@$HANDOFF_D2
go-xkms-softhsm=$HANDOFF_REF"
stderr_has "go-xkms-softhsm:ci is no longer on this daemon; its content reference is handed over without it"
not_called "docker tag go-xkms-softhsm:ci"

start_case "handoff publish: a content-named image lost after the listing is handed over by its reference"
run_script 0 handoff publish go-xkms-softhsm:ci go-xkms-server:ci go-xkms-swtpm:ci -- "${LOST[@]}" FAKE_ABSENT="go-xkms-softhsm:ci"
stdout_is "go-xkms-softhsm=$HANDOFF_REF
go-xkms-server=$HANDOFF_REPO@$HANDOFF_D1
go-xkms-swtpm=$HANDOFF_REPO@$HANDOFF_D2"
stderr_has "go-xkms-softhsm:ci is no longer on this daemon"

start_case "handoff publish: a content-named image that is there and cannot be tagged fails"
run_script 1 handoff publish go-xkms-softhsm:ci go-xkms-server:ci go-xkms-swtpm:ci -- "${LOST[@]}" FAKE_TAG_GONE=always FAKE_TAG_GONE_AT="$SOFTHSM_TAG" FAKE_IMAGE_IDS="go-xkms-softhsm:ci=$DIGEST"
stderr_has "cannot tag go-xkms-softhsm:ci as $SOFTHSM_TAG"
stdout_lines_are 0

start_case "handoff publish: a built image missing from the listing fails by name before any push"
run_script 1 handoff publish go-xkms-server:ci go-xkms-softhsm:ci -- "${LOST[@]}" FAKE_ABSENT="go-xkms-swtpm:ci"
stderr_has "the daemon does not hold go-xkms-swtpm,"
stdout_lines_are 0
not_called "docker push"

start_case "handoff publish: built images lost after the listing fail by name before any push"
run_script 1 handoff publish go-xkms-server:ci go-xkms-softhsm:ci go-xkms-swtpm:ci -- "${LOST[@]}" FAKE_ABSENT="go-xkms-server:ci go-xkms-swtpm:ci"
stderr_has "the daemon does not hold go-xkms-server go-xkms-swtpm,"
stdout_lines_are 0
not_called "docker push"

start_case "handoff publish: an empty listing names every built image; an empty required set is refused"
run_script 1 handoff publish -- "${LOST[@]}"
stderr_has "the daemon does not hold go-xkms-server go-xkms-swtpm,"
run_script 1 handoff publish go-xkms-server:ci -- "${LOST[@]}" INTEGRATION_IMAGE_NAMES=
stderr_has "INTEGRATION_IMAGE_NAMES is set and names no image"
not_called "docker push"

start_case "handoff publish: a content reference outside the handoff repository fails before any push"
run_script 1 handoff publish go-xkms-server:ci go-xkms-swtpm:ci -- "${LOST[@]}" INTEGRATION_CONTENT_REFS="go-xkms-softhsm=$FORGE/example-ci-images/other@$DIGEST"
stderr_has "INTEGRATION_CONTENT_REFS gives go-xkms-softhsm"
stdout_lines_are 0
not_called "docker push"

start_case "handoff publish: refuses a content tag of no known family"
run_script 1 handoff publish go-xkms-softhsm:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" INTEGRATION_CONTENT_TAGS="go-xkms-ci-server:0123456789abcdef"
stderr_has "INTEGRATION_CONTENT_TAGS names 'go-xkms-ci-server:0123456789abcdef'"
not_called "docker push"

start_case "handoff publish: refuses a content reference for an image with no content tag"
run_script 1 handoff publish go-xkms-softhsm:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" INTEGRATION_CONTENT_TAGS="$SOFTHSM_TAG" INTEGRATION_CONTENT_REFS="go-xkms-swtpm=$HANDOFF_REF"
stderr_has "INTEGRATION_CONTENT_REFS names 'go-xkms-swtpm'"
not_called "docker push"

start_case "handoff use: a content-named image keeps its content tag on the host"
run_script 0 handoff use "go-xkms-softhsm=$HANDOFF_REF" -- XKMS_IMAGE_TAG=ci "${RUN_TOKEN[@]}" INTEGRATION_CONTENT_TAGS="$SOFTHSM_TAG"
called "docker tag go-xkms-softhsm:ci $SOFTHSM_TAG"

# #3189: a merge_group run hands its images over keyed to its run and the
# tree it built (mq-<id>-<attempt>-<tree>-<image>) and moves no tag; only the
# queue-cache step of a push to main points the queue-<tag> tags a queue run
# reads as a cache source (test/integration/cache/*.cache-from.yml,
# IT_CACHE_HANDOFF), and only at the images of the tree main now holds.
start_case "handoff publish: a merge_group run hands over mq-<run>-<tree>-<image>, moves no tag"
run_script 0 handoff publish go-xkms-dev:ci go-xkms-server:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" INTEGRATION_CONTENT_TAGS="$DEV_TAG" GITHUB_EVENT_NAME=merge_group GITHUB_REF=refs/heads/gh-readonly-queue/main/pr-1
called "docker push $HANDOFF_REPO:mq-42-3-$TREE-dev"
called "docker push $HANDOFF_REPO:mq-42-3-$TREE-server"
not_called "$HANDOFF_REPO:queue-"
not_called "$HANDOFF_REPO:run-42-3-"
not_called "go-xkms-ci-buildcache"
not_called "docker push $HANDOFF_REPO:dev-"
not_called "docker buildx"
stdout_lines_are 2

for ev in pull_request push schedule; do
  start_case "handoff publish: a $ev run hands over run-<id>-<n>, moves no tag"
  run_script 0 handoff publish go-xkms-dev:ci go-xkms-server:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" INTEGRATION_CONTENT_TAGS="$DEV_TAG" GITHUB_EVENT_NAME=$ev GITHUB_REF=refs/heads/main
  called "docker push $HANDOFF_REPO:run-42-3-1"
  called "docker push $HANDOFF_REPO:run-42-3-2"
  not_called "$HANDOFF_REPO:queue-"
  not_called "$HANDOFF_REPO:mq-"
  not_called "docker buildx"
done

# queue-cache: the tag list of a main push whose tree run 41 and run 42 (two
# attempts) built; run 40 built another tree.
MQ_TAGS="run-42-3-1 mq-40-1-$OTHER_TREE-server mq-41-1-$TREE-dev mq-41-1-$TREE-server mq-42-1-$TREE-server mq-42-2-$TREE-dev mq-42-2-$TREE-server mq-42-2-$TREE-softhsm mq-42-2-$TREE-swtpm mq-42-2-$TREE-integration-suite mq-42-2-$TREE-integration-suite-softhsm"
MAIN_PUSH=(GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main)

# retagged <repo> <queue tag> <source tag>: queue-cache read the source tag's
# manifest and PUT the same bytes, with the Content-Type the registry served,
# under the queue tag, with the bearer token the registry issued for pull and
# push: a registry retag by the API alone (no docker, no buildx imagetools).
retagged() {
  local host=${1%%/*} name=${1#*/}
  if grep -qE "^curl GET https?://$host/v2/$name/manifests/$3 auth=bearer\$" "$CALL_LOG" &&
    grep -qE "^curl PUT https?://$host/v2/$name/manifests/$2 auth=bearer\$" "$CALL_LOG"; then
    pass "retagged $1:$2 to $1:$3"
  else
    fail "did not retag $1:$2 to $1:$3"
  fi
}

for ev in merge_group pull_request schedule; do
  start_case "queue-cache: a $ev run moves no tag"
  run_script 0 queue-cache -- "${RELEASE[@]}" GITHUB_EVENT_NAME=$ev GITHUB_REF=refs/heads/main FAKE_TAGS="$MQ_TAGS"
  stderr_has "only a push to main moves the queue cache tags; this $ev run moves none"
  not_called "docker"
  not_called "curl"
done

start_case "queue-cache: a push to another branch moves no tag"
run_script 0 queue-cache -- "${RELEASE[@]}" GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/release FAKE_TAGS="$MQ_TAGS"
not_called "docker"
not_called "curl"

start_case "queue-cache: a main push of the tree a merge group run built retags its images"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="$MQ_TAGS"
called "/v2/example-ci-images/go-xkms-ci-handoff/tags/list"
stderr_has "merge group run 42 (attempt 2) built this tree ($TREE)"
for pair in dev:dev server:server softhsm:softhsm swtpm:swtpm suite:integration-suite suite-softhsm:integration-suite-softhsm; do
  retagged "$HANDOFF_REPO" "queue-${pair%%:*}" "mq-42-2-$TREE-${pair#*:}"
done
called "repository:example-ci-images/go-xkms-ci-handoff:pull,push"
called "curl-put-type application/vnd.oci.image.index.v1+json"
called "curl-put-body ${MANIFEST%$'\n'}"
not_called "mq-41-"
not_called "mq-42-1-"
not_called "mq-40-"
not_called "docker buildx"
not_called "docker push"
not_called "docker login"
stderr_has "6 queue cache tags point at merge group run 42"
warnings_are 0
if grep -q "$SECRET" "$WORK_DIR/stdout" "$WORK_DIR/stderr"; then
  fail "queue-cache printed the secret"
else
  pass "queue-cache prints no secret"
fi

start_case "queue-cache: the run's own token on GHCR lists and retags"
run_script 0 queue-cache -- "${RUN_TOKEN[@]}" "${GHCR[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="$MQ_TAGS"
retagged ghcr.io/jeremyhahn/go-xkms-ci-handoff queue-server "mq-42-2-$TREE-server"
called "auth=basic runner"
warnings_are 0

start_case "queue-cache: follows the tag list's next page"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="mq-41-1-$TREE-server" FAKE_TAGS_PAGE2="mq-43-1-$TREE-server"
called "last=p1"
retagged "$HANDOFF_REPO" queue-server "mq-43-1-$TREE-server"
not_called "mq-41-1-"

start_case "queue-cache: an image the run did not hand over keeps its tag"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="mq-42-2-$TREE-server"
retagged "$HANDOFF_REPO" queue-server "mq-42-2-$TREE-server"
not_called "manifests/queue-dev"
stderr_has "run 42 handed over no go-xkms-dev under its run"
stderr_has "1 queue cache tags point at merge group run 42"
warnings_are 0

start_case "queue-cache: a main push of a tree no merge group run built moves nothing and warns"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="run-42-3-1 mq-40-1-$OTHER_TREE-server mq-40-1-$OTHER_TREE-dev"
stderr_has "::warning::ci-registry: queue-cache: no merge group run handed over images of this tree ($TREE); the queue cache tags stay as they were"
not_called "docker"
warnings_are 1

start_case "queue-cache: a main push with no hand-off images at all moves nothing and warns"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}"
stderr_has "no merge group run handed over images of this tree"
not_called "docker"
warnings_are 1

start_case "queue-cache: a refused tag list warns; the push run goes on"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="$MQ_TAGS" FAKE_TAG_LIST=forbidden
stderr_has "::warning::ci-registry: queue-cache: cannot list the tags of $HANDOFF_REPO (HTTP 403); the queue cache tags stay as they were"
not_called "docker"

start_case "queue-cache: a failed tag list warns; the push run goes on"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="$MQ_TAGS" FAKE_TAG_LIST=error
stderr_has "cannot list the tags of $HANDOFF_REPO (HTTP 500)"
not_called "docker"

start_case "queue-cache: a refused retag warns; the push run goes on"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="$MQ_TAGS" FAKE_PUT=forbidden
stderr_has "::warning::ci-registry: queue-cache: cannot point $HANDOFF_REPO:queue-server at $HANDOFF_REPO:mq-42-2-$TREE-server (HTTP 403 for the PUT of queue-server); it stays as it was"
stderr_has "0 queue cache tags point at merge group run 42"
warnings_are 6

start_case "queue-cache: a failed retag warns; the push run goes on"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="$MQ_TAGS" FAKE_PUT=error
stderr_has "(HTTP 500 for the PUT of queue-server); it stays as it was"
stderr_has "0 queue cache tags point at merge group run 42"

start_case "queue-cache: a source manifest the registry no longer has moves no tag"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="$MQ_TAGS" FAKE_MANIFEST=missing
stderr_has "(HTTP 404 for mq-42-2-$TREE-server); it stays as it was"
not_called "curl PUT"
stderr_has "0 queue cache tags point at merge group run 42"

start_case "queue-cache: a source reply that is no manifest moves no tag"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="$MQ_TAGS" FAKE_MANIFEST=html
stderr_has "is no manifest (Content-Type 'text/html')"
not_called "curl PUT"

start_case "queue-cache: a token service that refuses warns; the push run goes on"
run_script 0 queue-cache -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" FAKE_TAGS="$MQ_TAGS" FAKE_TOKEN=forbidden
stderr_has "cannot list the tags of $HANDOFF_REPO"
not_called "curl PUT"

start_case "queue-cache: refuses arguments"
run_script 1 queue-cache extra -- "${RELEASE[@]}" "${MAIN_PUSH[@]}"
stderr_has "usage: queue-cache"

start_case "cache-handoff: prints the handoff repository, logs in to nothing, writes nothing"
run_script 0 cache-handoff -- "${RELEASE[@]}"
stdout_is "$HANDOFF_REPO"
not_called "docker"
run_script 0 cache-handoff -- "${RUN_TOKEN[@]}" "${GHCR[@]}"
stdout_is "ghcr.io/jeremyhahn/go-xkms-ci-handoff"

# The layer cache's write side: only a push to main saves it, so a queue run
# that read the last queue handoff above leaves the cache repository as it was.
mkdir -p "$WORK_DIR/job-cfg"
for ev in merge_group pull_request; do
  start_case "cache-save: a $ev run writes no layer cache"
  run_script 1 cache-save go-xkms-server:ci -- "${RELEASE[@]}" DOCKER_CONFIG="$WORK_DIR/job-cfg" GITHUB_EVENT_NAME=$ev GITHUB_REF=refs/heads/main
  stderr_has "cache-save: only a push to main writes the layer cache, not this $ev run"
  not_called "docker push"
  not_called "docker login"
done

start_case "cache-save: an image the daemon lost is a warning; the others are saved"
run_script 0 cache-save go-xkms-softhsm:ci go-xkms-server:ci -- "${RELEASE[@]}" "${MAIN_PUSH[@]}" DOCKER_CONFIG="$WORK_DIR/job-cfg" FAKE_ABSENT="go-xkms-softhsm:ci"
if grep -qF "::warning::cache-save: no image go-xkms-softhsm:ci in the daemon" "$WORK_DIR/stdout"; then
  pass "warns of the lost image"
else
  fail "no warning names the lost image"
fi
stderr_has "cache-save: 1 layer cache images saved"

# --------------------------------------------------------------------------
# buildcache: the xkms-server image's Go build cache, gocache-<key> in the
# handoff repository, restored into the job's builder before the build and
# saved after it by a merge_group run or a push to main alone.
CACHE_KEY=$(cd "$REPO_ROOT" && grep -E '^FROM ' Dockerfile | sha256sum | cut -c1-16)
CACHE_TARGET="$HANDOFF_REPO:gocache-$CACHE_KEY-main"

start_case "buildcache restore: a hit loads the cache image into the job's builder"
run_script 0 buildcache restore xkms-img-1 -- "${RUN_TOKEN[@]}"
called "/v2/example-ci-images/go-xkms-ci-handoff/manifests/gocache-$CACHE_KEY-main"
called "docker buildx build --builder xkms-img-1 --output type=cacheonly"
stderr_has "restored the Go build cache from $HANDOFF_REPO@"
stdout_lines_are 0

start_case "buildcache restore: a miss is a cold build, nothing loaded"
run_script 0 buildcache restore xkms-img-1 -- "${RUN_TOKEN[@]}" FAKE_MANIFEST=missing
stderr_has "no $CACHE_TARGET yet; the xkms-server image compiles cold"
not_called "docker buildx"

start_case "buildcache restore: an unreadable registry warns and builds cold"
run_script 0 buildcache restore xkms-img-1 -- "${RUN_TOKEN[@]}" FAKE_MANIFEST=error
stderr_has "::warning::ci-registry: buildcache restore:"
not_called "docker buildx"

start_case "buildcache restore: a failed load warns and builds cold"
run_script 0 buildcache restore xkms-img-1 -- "${RUN_TOKEN[@]}" FAKE_BUILDX_RC=1
stderr_has "cannot load $HANDOFF_REPO@"

for ev in pull_request merge_group; do
  start_case "buildcache save: a $ev run never writes the cache"
  run_script 0 buildcache save xkms-img-1 -- "${RELEASE[@]}" GITHUB_EVENT_NAME=$ev GITHUB_REF=refs/heads/main
  stderr_has "only a push to main saves the Go build cache"
  not_called "docker buildx"
  not_called "docker login"
done

start_case "buildcache save: a push to main pushes the cache from the job's builder"
run_script 0 buildcache save xkms-img-1 -- "${RELEASE[@]}" GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main
called "docker buildx build --builder xkms-img-1 --no-cache --provenance=false --output type=image,name=$CACHE_TARGET,push=true"
stderr_has "saved the Go build cache of xkms-img-1 as $CACHE_TARGET"

start_case "buildcache save: a refused push warns; the run goes on"
run_script 0 buildcache save xkms-img-1 -- "${RELEASE[@]}" GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main FAKE_BUILDX_RC=1
stderr_has "cannot push $CACHE_TARGET; the next run reads the cache an earlier run saved"

start_case "buildcache: refuses a builder name that is not one"
run_script 1 buildcache restore 'x;y' -- "${RUN_TOKEN[@]}"
stderr_has "is not a buildx builder name"

start_case "handoff publish: CI_REGISTRY_PUSH_JOBS=1 pushes one at a time, same refs in order"
run_script 0 handoff publish go-xkms-ci-it:ci go-xkms-ci-tpm:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 "${HANDOFF_DIGESTS[@]}" CI_REGISTRY_PUSH_JOBS=1
stdout_is "go-xkms-ci-it=$HANDOFF_REPO@$HANDOFF_D1
go-xkms-ci-tpm=$HANDOFF_REPO@$HANDOFF_D2"

start_case "handoff publish: refuses a CI_REGISTRY_PUSH_JOBS that is not a positive number"
run_script 1 handoff publish go-xkms-ci-it:ci -- "${RELEASE[@]}" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=3 CI_REGISTRY_PUSH_JOBS=0
stderr_has "CI_REGISTRY_PUSH_JOBS is not a positive number"
not_called "docker push"

# --------------------------------------------------------------------------
if [ "$FAILURES" -eq 0 ]; then
  echo "PASS: ci-registry.sh hands the CI images over by digest"
  exit 0
fi
echo "FAILED: $FAILURES assertion(s)" >&2
exit 1

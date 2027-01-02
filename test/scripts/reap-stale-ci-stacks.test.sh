#!/usr/bin/env bash
# Tests for scripts/reap-stale-ci-stacks.sh: the image reclaim.
#
# #2243 (Codex P1-3): a CI_IMAGE_REGISTRY hit leaves two toolchain aliases,
# <registry>/go-xkms-toolchain:<hash> and go-xkms-toolchain:<hash>. Once no
# hold uses them and they are old enough, the reaper with the workflow's
# go-xkms-ci- prefix removes both; it keeps an image a live hold uses and
# touches nothing outside its scope.
#
# No Docker daemon is involved: a fake `docker` on PATH answers from a state
# file and records every removal. DOCKER_HOST points at a closed port, so a
# PATH mistake fails loudly.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT_UNDER_TEST="$REPO_ROOT/scripts/reap-stale-ci-stacks.sh"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
FAKE_BIN="$WORK_DIR/bin"
CALL_LOG="$WORK_DIR/calls.log"
STATE="$WORK_DIR/images"
mkdir -p "$FAKE_BIN"

cat >"$FAKE_BIN/docker" <<'FAKE'
#!/bin/bash
# Fake docker. FAKE_STATE: one "<repository> <tag> <digest> <created> <last-tag-unix>"
# line per image name; FAKE_USED: the names a container (a live hold) uses.
echo "docker $*" >>"$FAKE_LOG"
removed() { grep -qxF "rm $1" "$FAKE_LOG.rm" 2>/dev/null; }
case "$1 $2" in
  "ps -a")
    # FAKE_HUNG: the id of a go-xkms-ci-tc-1 container outside compose whose
    # lock a `docker cp` holds, so its inspect does not answer.
    case "$4" in "name=^"*) [ -z "${FAKE_HUNG:-}" ] || echo "$FAKE_HUNG go-xkms-ci-tc-1 " ;; esac
    exit 0
    ;;
  "inspect -f")
    [ -z "${FAKE_HUNG:-}" ] || [ "${*: -1}" != "$FAKE_HUNG" ] || exec sleep 600
    exit 1
    ;;
  "ps -aq")
    case "$4" in
      ancestor=*) case " ${FAKE_USED:-} " in *" ${4#ancestor=} "*) echo c0ffee000000 ;; esac ;;
    esac
    exit 0
    ;;
  "images --filter")
    # Every reference= filter counts, as docker ORs them.
    wants=" "
    for a in "$@"; do case $a in reference=*) wants+="${a#reference=} " ;; esac; done
    while read -r repo tag _ _ _; do
      case $wants in *" $repo "*) ;; *) continue ;; esac
      removed "$repo:$tag" || echo "$repo:$tag"
    done <"$FAKE_STATE"
    exit 0
    ;;
  "images --format")
    while read -r repo tag _ _ _; do
      removed "$repo:$tag" || echo "$repo $tag"
    done <"$FAKE_STATE"
    exit 0
    ;;
  "images --digests")
    while read -r repo tag digest _ _; do
      removed "$repo:$tag" || removed "$repo@$digest" || echo "$repo $tag $digest"
    done <"$FAKE_STATE"
    exit 0
    ;;
  "image inspect")
    ref=${*: -1}
    # FAKE_HUNG_IMAGE: the image whose tag-time inspect does not answer.
    [ "$3" != -f ] || [ -z "${FAKE_HUNG_IMAGE:-}" ] || [ "$ref" != "$FAKE_HUNG_IMAGE" ] || exec sleep 600
    removed "$ref" && exit 1
    while read -r repo tag digest created tagged; do
      # An image with no tag is named by its digest reference alone.
      [ "$repo:$tag" = "$ref" ] || { [ "$tag" = "<none>" ] && [ "$repo@$digest" = "$ref" ]; } || continue
      case "$3 $4" in
        "-f "*RepoDigests*) [ "$digest" = "<none>" ] || echo "$digest" ;;
        "-f "*) echo "$created $tagged" ;;
      esac
      exit 0
    done <"$FAKE_STATE"
    exit 1
    ;;
  "image rm")
    # FAKE_RM_FAIL: a name the daemon refuses to remove.
    case " ${FAKE_USED:-} ${FAKE_RM_FAIL:-} " in *" $3 "*) echo "Error: conflict: image is in use" >&2; exit 1 ;; esac
    echo "rm $3" >>"$FAKE_LOG.rm"
    exit 0
    ;;
esac
exit 0
FAKE
chmod +x "$FAKE_BIN/docker"

FAILURES=0
start_case() { echo "--- $1"; }
fail() { echo "    FAIL: $1" >&2; FAILURES=$((FAILURES + 1)); }
pass() { echo "    ok: $1"; }

# run_reaper <prefix> [VAR=VALUE ...]: the reaper against $STATE.
run_reaper() {
  local prefix=$1
  shift
  : >"$CALL_LOG"
  : >"$CALL_LOG.rm"
  env -i PATH="$FAKE_BIN:/usr/bin:/bin" DOCKER_HOST="tcp://127.0.0.1:1" \
    FAKE_LOG="$CALL_LOG" FAKE_STATE="$STATE" "$@" \
    bash "$SCRIPT_UNDER_TEST" "$prefix" >"$WORK_DIR/stdout" 2>"$WORK_DIR/stderr"
  local rc=$?
  [ "$rc" -eq 0 ] || { fail "reaper exited $rc"; sed 's/^/      /' "$WORK_DIR/stderr" >&2; }
}
removed() {
  if grep -qxF "rm $1" "$CALL_LOG.rm"; then pass "removed $1"; else fail "kept $1"; fi
}
kept() {
  if grep -qxF "rm $1" "$CALL_LOG.rm"; then fail "removed $1"; else pass "kept $1"; fi
}

LAN=lan.invalid:5000
OLD=2020-01-01T00:00:00Z
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
NOW_UNIX=$(date +%s)
cat >"$STATE" <<EOF
$LAN/go-xkms-toolchain 0123456789abcdef <none> $OLD 1577836800
go-xkms-toolchain 0123456789abcdef <none> $OLD 1577836800
$LAN/go-xkms-toolchain 1111111111111111 <none> $OLD 1577836800
go-xkms-toolchain 1111111111111111 <none> $OLD 1577836800
$LAN/go-xkms-toolchain 2222222222222222 <none> $NOW $NOW_UNIX
go-xkms-toolchain 2222222222222222 <none> $NOW $NOW_UNIX
$LAN/team/go-xkms-toolchain 0123456789abcdef <none> $OLD 1577836800
team/go-xkms-toolchain 0123456789abcdef <none> $OLD 1577836800
registry.example:5000/go-xkms-toolchain 0123456789abcdef <none> $OLD 1577836800
localhost/go-xkms-toolchain 0123456789abcdef <none> $OLD 1577836800
other-toolchain 0123456789abcdef <none> $OLD 1577836800
go-xkms-toolchain-x 0123456789abcdef <none> $OLD 1577836800
redis 7 <none> $OLD 1577836800
EOF
HELD="$LAN/go-xkms-toolchain:1111111111111111 go-xkms-toolchain:1111111111111111"

start_case "reap: a released CI_IMAGE_REGISTRY hit's two toolchain aliases are removed"
run_reaper go-xkms-ci- FAKE_USED="$HELD"
removed "$LAN/go-xkms-toolchain:0123456789abcdef"
removed "go-xkms-toolchain:0123456789abcdef"
removed "registry.example:5000/go-xkms-toolchain:0123456789abcdef"
removed "localhost/go-xkms-toolchain:0123456789abcdef"

# Codex round 4 P1-1: a first path element with no "." or ":" and not
# "localhost" is a Docker Hub owner namespace, not a registry host.
start_case "reap: a Docker Hub owner's toolchain image is not an alias"
kept "team/go-xkms-toolchain:0123456789abcdef"

start_case "reap: the aliases of an image a live hold uses are kept"
kept "$LAN/go-xkms-toolchain:1111111111111111"
kept "go-xkms-toolchain:1111111111111111"

start_case "reap: aliases tagged within REAP_IMAGE_MIN_AGE are kept"
kept "$LAN/go-xkms-toolchain:2222222222222222"
kept "go-xkms-toolchain:2222222222222222"

start_case "reap: nothing outside the prefix's scope is touched"
kept "$LAN/team/go-xkms-toolchain:0123456789abcdef"
kept "other-toolchain:0123456789abcdef"
kept "go-xkms-toolchain-x:0123456789abcdef"
kept "redis:7"

start_case "reap: a prefix that names no CI images touches no toolchain alias"
run_reaper other-ci-
kept "$LAN/go-xkms-toolchain:0123456789abcdef"
kept "go-xkms-toolchain:0123456789abcdef"

start_case "reap: REAP_DRY_RUN=1 removes nothing"
run_reaper go-xkms-ci- REAP_DRY_RUN=1
kept "go-xkms-toolchain:0123456789abcdef"
if grep -qF "dry   docker image rm go-xkms-toolchain:0123456789abcdef" "$WORK_DIR/stdout"; then
  pass "says what it would remove"
else
  fail "no dry line for go-xkms-toolchain:0123456789abcdef"
fi

# v5: merge queue runs 48243503866, 48242085749 and 48270619089 timed out in
# this step: the inspect of a go-xkms-ci-tc-* container blocked while a
# `docker cp` held its lock.
start_case "reap: a container whose inspect does not answer is kept, and the reap finishes"
SECONDS=0
run_reaper go-xkms-ci- FAKE_HUNG=deadbeef0001 FAKE_USED="$HELD" REAP_CMD_TIMEOUT=1
if [ "$SECONDS" -lt 30 ]; then pass "finished in ${SECONDS}s"; else fail "took ${SECONDS}s"; fi
if grep -qF "warn  container deadbeef0001 kept" "$WORK_DIR/stdout"; then
  pass "says it kept the container"
else
  fail "no keep line for the hung container"
fi
if grep -qxF "docker rm -v deadbeef0001" "$CALL_LOG"; then fail "removed the hung container"; else pass "kept the hung container"; fi
removed "go-xkms-toolchain:0123456789abcdef"

# #2735: an image whose tag-time inspect times out has no age to judge, so it
# is kept and the loop goes on to the next image.
start_case "reap: an image whose tag-time inspect does not answer is kept, and the reap finishes"
SECONDS=0
run_reaper go-xkms-ci- FAKE_HUNG_IMAGE="$LAN/go-xkms-toolchain:0123456789abcdef" FAKE_USED="$HELD" REAP_CMD_TIMEOUT=1
if [ "$SECONDS" -lt 30 ]; then pass "finished in ${SECONDS}s"; else fail "took ${SECONDS}s"; fi
kept "$LAN/go-xkms-toolchain:0123456789abcdef"
removed "go-xkms-toolchain:0123456789abcdef"

start_case "reap: a spent REAP_BUDGET stops the reap with a warning and exit 0"
run_reaper go-xkms-ci- FAKE_USED="$HELD" REAP_BUDGET=0
kept "go-xkms-toolchain:0123456789abcdef"
if grep -qF "::warning::reaper: the 0s budget is spent" "$WORK_DIR/stdout"; then
  pass "warns once the budget is spent"
else
  fail "no budget warning"
fi

# A handed-over image's host tag (scripts/ci-registry.sh handoff use): reaped
# with its digest reference once no job tagged it for REAP_IMAGE_MIN_AGE,
# kept while fresh or in use.
HO=ghcr.io/example/go-xkms-ci-handoff
HA=$(printf 'a%.0s' {1..64}) HB=$(printf 'b%.0s' {1..64}) HC=$(printf 'c%.0s' {1..64})
cat >"$STATE" <<EOF
go-xkms-ci-handoff $HA $HO@sha256:$HA $OLD 1577836800
go-xkms-ci-handoff $HB $HO@sha256:$HB $NOW $NOW_UNIX
go-xkms-ci-handoff $HC $HO@sha256:$HC $OLD 1577836800
EOF
start_case "reap: a stale handoff host tag goes with its digest reference; a fresh or used one stays"
run_reaper go-xkms-ci- FAKE_USED="go-xkms-ci-handoff:$HC"
removed "go-xkms-ci-handoff:$HA"
removed "$HO@sha256:$HA"
kept "go-xkms-ci-handoff:$HB"
kept "$HO@sha256:$HB"
kept "go-xkms-ci-handoff:$HC"
kept "$HO@sha256:$HC"

# #3838: a job killed between its pull and its tags leaves a handed-over
# image with its digest reference alone. The same rules reach it.
HD=$(printf 'd%.0s' {1..64})
cat >"$STATE" <<EOF
$HO <none> sha256:$HA $OLD -62135596800
$HO <none> sha256:$HB $NOW -62135596800
$HO <none> sha256:$HC $OLD -62135596800
$HO run-1-1-1 sha256:$HD $OLD 1577836800
ghcr.io/example/other-go-xkms-ci-handoff <none> sha256:$HA $OLD -62135596800
ghcr.io/example/go-xkms-ci-handoff-x <none> sha256:$HA $OLD -62135596800
ghcr.io/example/other-ci-handoff <none> sha256:$HA $OLD -62135596800
EOF
start_case "reap: an old handed-over image with a digest reference alone goes"
run_reaper go-xkms-ci- FAKE_USED="$HO@sha256:$HC"
removed "$HO@sha256:$HA"

start_case "reap: a young one, one in use and one of another repository stay"
kept "$HO@sha256:$HB"
kept "$HO@sha256:$HC"
kept "ghcr.io/example/other-go-xkms-ci-handoff@sha256:$HA"
kept "ghcr.io/example/go-xkms-ci-handoff-x@sha256:$HA"
kept "ghcr.io/example/other-ci-handoff@sha256:$HA"

start_case "reap: a handoff name with a tag, a push on its way, is not a digest-only image"
kept "$HO:run-1-1-1"
kept "$HO@sha256:$HD"

start_case "reap: a spent REAP_BUDGET leaves a digest-only image"
run_reaper go-xkms-ci- REAP_BUDGET=0
kept "$HO@sha256:$HA"

# The content tags of the images that read no source tree
# (scripts/ci-registry.sh handoff): reaped once no job tagged them for
# REAP_IMAGE_MIN_AGE, kept while fresh or in use.
cat >"$STATE" <<EOF
go-xkms-ci-softhsm 0123456789abcdef <none> $OLD 1577836800
go-xkms-ci-swtpm 0123456789abcdef <none> $NOW $NOW_UNIX
go-xkms-ci-dev 0123456789abcdef <none> $OLD 1577836800
EOF
start_case "reap: a stale softhsm or dev content tag goes; a fresh swtpm one stays"
run_reaper go-xkms-ci-
removed "go-xkms-ci-softhsm:0123456789abcdef"
kept "go-xkms-ci-swtpm:0123456789abcdef"
removed "go-xkms-ci-dev:0123456789abcdef"

# #3838: a job killed before its teardown leaves <image>:<job tag>. It goes
# when the repository is on the Makefile's XKMS_IMAGE_REPOS and the tag starts
# with the prefix; neither bound alone is ownership.
JOB=go-xkms-ci-7-1-3
cat >"$STATE" <<EOF
go-xkms-server $JOB <none> $OLD 1577836800
go-xkms/tool $JOB <none> $OLD 1577836800
go-quicbaas-server $JOB <none> $OLD 1577836800
go-xkms-softhsm $JOB <none> $OLD $NOW_UNIX
go-xkms-swtpm $JOB <none> $NOW $NOW_UNIX
go-xkms-dev $JOB <none> $OLD 1577836800
redis $JOB <none> $OLD 1577836800
other-go-xkms-server $JOB <none> $OLD 1577836800
go-quicbaas-server-x $JOB <none> $OLD 1577836800
go-xkms-team/server $JOB <none> $OLD 1577836800
registry.example:5000/go-xkms-server $JOB <none> $OLD 1577836800
go-xkms-server latest <none> $OLD 1577836800
go-xkms-server dev <none> $OLD 1577836800
go-xkms-server go-xkms-7 <none> $OLD 1577836800
go-xkms-server x-$JOB <none> $OLD 1577836800
go-xkms-server <none> <none> $OLD 1577836800
EOF
start_case "reap: a killed job's own images, <our image>:<prefix>..., go once they are old"
run_reaper go-xkms-ci- FAKE_USED="go-xkms-dev:$JOB"
removed "go-xkms-server:$JOB"
removed "go-xkms/tool:$JOB"
removed "go-quicbaas-server:$JOB"

start_case "reap: one tagged or built lately and one in use stay"
kept "go-xkms-softhsm:$JOB"
kept "go-xkms-swtpm:$JOB"
kept "go-xkms-dev:$JOB"

# A job may start the image of its last suite hours after it tagged it, and
# holds no lease on it: the containers' minimum age counts, not the 2 h one.
start_case "reap: a job image older than REAP_IMAGE_MIN_AGE and younger than the job timeout stays"
AGED=$(date -u -d "@$((NOW_UNIX - 9000))" +%Y-%m-%dT%H:%M:%SZ)
cp "$STATE" "$WORK_DIR/images.all"
echo "go-xkms-server $JOB <none> $AGED $((NOW_UNIX - 9000))" >"$STATE"
run_reaper go-xkms-ci-
kept "go-xkms-server:$JOB"
cp "$WORK_DIR/images.all" "$STATE"
run_reaper go-xkms-ci- FAKE_USED="go-xkms-dev:$JOB"

start_case "reap: another repository with such a tag stays"
kept "redis:$JOB"
kept "other-go-xkms-server:$JOB"
kept "go-quicbaas-server-x:$JOB"
kept "go-xkms-team/server:$JOB"
kept "registry.example:5000/go-xkms-server:$JOB"

start_case "reap: our repository with a tag that is no job's stays"
kept "go-xkms-server:latest"
kept "go-xkms-server:dev"
kept "go-xkms-server:go-xkms-7"
kept "go-xkms-server:x-$JOB"
kept "go-xkms-server:<none>"
if grep -qE '^docker (.*prune|rmi|(image )?rm .*-(f|-force)( |$))' "$CALL_LOG"; then fail "forced or pruned"; else pass "no force, no prune"; fi

start_case "reap: a job image whose removal fails is a warning, and the others still go"
run_reaper go-xkms-ci- FAKE_RM_FAIL="go-xkms-server:$JOB"
kept "go-xkms-server:$JOB"
removed "go-quicbaas-server:$JOB"
if grep -qF "warn  image go-xkms-server:$JOB not removed" "$WORK_DIR/stdout"; then pass "warns"; else fail "no warning for the failed removal"; fi

start_case "reap: a job image whose inspect does not answer is kept"
run_reaper go-xkms-ci- FAKE_HUNG_IMAGE="go-xkms-server:$JOB" REAP_CMD_TIMEOUT=1
kept "go-xkms-server:$JOB"
removed "go-quicbaas-server:$JOB"

start_case "reap: REAP_DRY_RUN=1 and a spent REAP_BUDGET leave a job image"
run_reaper go-xkms-ci- REAP_DRY_RUN=1
kept "go-xkms-server:$JOB"
if grep -qF "dry   docker image rm go-xkms-server:$JOB" "$WORK_DIR/stdout"; then pass "says what it would remove"; else fail "no dry line for go-xkms-server:$JOB"; fi
run_reaper go-xkms-ci- REAP_BUDGET=0
kept "go-xkms-server:$JOB"

start_case "reap: another repository's prefix takes no job image"
run_reaper other-ci-
kept "go-xkms-server:$JOB"

# Without the Makefile's list there is no proof of ownership.
start_case "reap: a script with no XKMS_IMAGE_REPOS to read warns and leaves the job images"
mkdir -p "$WORK_DIR/bare/scripts"
cp "$SCRIPT_UNDER_TEST" "$WORK_DIR/bare/scripts/"
SCRIPT_UNDER_TEST="$WORK_DIR/bare/scripts/reap-stale-ci-stacks.sh" run_reaper go-xkms-ci-
kept "go-xkms-server:$JOB"
if grep -qF "XKMS_IMAGE_REPOS" "$WORK_DIR/stdout"; then pass "says why"; else fail "no word on the missing list"; fi

if [ "$FAILURES" -ne 0 ]; then
  echo "FAILED: $FAILURES assertion(s)"
  exit 1
fi
echo "PASS: reap-stale-ci-stacks.sh reclaims the toolchain aliases in its scope"

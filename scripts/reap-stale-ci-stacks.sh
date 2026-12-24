#!/usr/bin/env bash
# Remove this repo's stopped CI leftovers on the runner host.
#
#   usage: scripts/reap-stale-ci-stacks.sh <prefix> [min-age-seconds]
#
# v1 (ci-template v1.18, 2026-10-12); v2 and v3 below. An integration job's
# `if: always()` teardown runs only while the job process lives. When the host
# or its Docker daemon dies mid-job, the job is gone and so is its teardown: the
# compose stack stays behind, exited, with its networks and volumes (11 stacks
# on two runner hosts after the 2026-10-11/12 restarts). Nothing else
# removes them, so the first step of every integration job runs this.
#
# What it removes, on the Docker host the job talks to:
#   - a compose project (label com.docker.compose.project) whose name starts
#     with <prefix>, when EVERY container in it is stale; then the project's
#     networks and volumes (same label);
#   - a container outside compose whose name starts with <prefix>, when stale,
#     with its anonymous volumes.
# v2 (ci-template v1.23, Company Agent m674 item 3, 2026-10-18; the go-qrdb
# #814 pattern): images too. The integration image is named by its content,
# <prefix>it:<hash> (`make -s it-image`, ci-standard.md §9), and every job and
# run of that tree on this runner reuses it, so no job removes it. This
# removes a <prefix>it image created at least REAP_IMAGE_MIN_AGE seconds ago,
# default 7200 (2 h: the longest full-tier run plus headroom), so an image a
# run still needs is not old enough. `docker image rm` without force refuses
# an image a container (running or stopped) uses, so a live stack's image is
# never removed. Age alone does not protect a reused image older than that,
# so every job that needs the image holds a lease on it: a created, never
# started container named <prefix>lease-<run>-..., removed at its Tear down
# (ci.yml). A lease a dead job leaves is stale like any other container
# outside compose, and goes after <min-age-seconds>; its image goes on the
# reap after that.
# v3 (ci-template v1.23.1, 2026-10-19): an image's age runs
# from the later of its `.Created` and its last tag time
# (`.Metadata.LastTagTime`). A rebuild from a full cache keeps the old
# `.Created` but re-tags the image, so v2 saw a just-rebuilt image as stale and
# a parallel job's reaper removed it between its build and its lease
# (go-quicraft main runs 57389 and 57484).
# v4 (go-xkms, ruling 169): the registry-named CI images too, and no image an
# existing container uses, a job's hold included (the block at the end).
# #3838 (go-xkms): and the images a killed job tagged for itself,
# <our image>:<prefix>... (the block before it).
#
# Stale: exited or dead and finished at least <min-age-seconds> ago, or
# created and never started at least that long ago. A project with any
# container running, paused, restarting or removing is never touched.
#
# <min-age-seconds> defaults to 11100: the runners' 3h job timeout plus 5 min,
# so no job that could still own the stack is alive. Pass the job's own
# timeout-minutes * 60 plus a margin only if you know every runner's timeout.
#
# The prefix is the repo's own (`qrdb-int`, `recountly-ci-`): the name the job
# gives its compose project, without the run id. Never a prefix another repo's
# projects could start with.
#
# v5 (go-xkms, merge queue runs 48243503866, 48242085749, 48270619089): the
# reaper is bounded. `docker inspect` waits on a container's lock, and
# scripts/in-toolchain-image.sh holds a go-xkms-ci-tc-* container's lock for
# the whole `docker cp` of the checkout into it, which took up to 40 minutes
# on a host under I/O pressure; the inspect blocked that long and the step hit
# its 15-minute timeout, failing the job. Now every docker call runs under
# REAP_CMD_TIMEOUT seconds (default 30), and the reaper starts no new item
# once REAP_BUDGET seconds (default 300) have passed since it started. A
# container whose inspect does not answer in time is kept, like a live one;
# an item the budget leaves is the next job's reap. Either is a warning,
# never a failure.
#
# A failed removal is reported and skipped: the reaper never fails the job.
# REAP_DRY_RUN=1 prints what would be removed and removes nothing.
set -u

prefix=${1:-}
min_age=${2:-11100}
case $prefix in
  '' | *[!A-Za-z0-9_.-]*) echo "usage: $0 <prefix [A-Za-z0-9_.-]> [min-age-seconds]" >&2; exit 2 ;;
esac
case $min_age in
  '' | *[!0-9]*) echo "min-age-seconds must be a number: $min_age" >&2; exit 2 ;;
esac
image_min_age=${REAP_IMAGE_MIN_AGE:-7200}
case $image_min_age in
  '' | *[!0-9]*) echo "REAP_IMAGE_MIN_AGE must be a number: $image_min_age" >&2; exit 2 ;;
esac

cmd_timeout=${REAP_CMD_TIMEOUT:-30}
case $cmd_timeout in
  '' | 0 | *[!0-9]*) echo "REAP_CMD_TIMEOUT must be a positive number: $cmd_timeout" >&2; exit 2 ;;
esac
budget=${REAP_BUDGET:-300}
case $budget in
  '' | *[!0-9]*) echo "REAP_BUDGET must be a number: $budget" >&2; exit 2 ;;
esac

now=$(date +%s)

# dk <args...>: docker under the per-call bound (v5); a call that does not
# answer in time fails like any other failed call.
dk() { timeout -k 5 "$cmd_timeout" docker "$@"; }

# in_budget: 0 while REAP_BUDGET lasts; else a warning, once, and 1.
budget_spent=0
in_budget() {
  [ "$SECONDS" -lt "$budget" ] && return 0
  if [ "$budget_spent" = 0 ]; then
    echo "::warning::reaper: the ${budget}s budget is spent; what is left goes on the next job's reap"
    budget_spent=1
  fi
  return 1
}

# run <command...>: the command under the per-call bound, or only its echo
# under REAP_DRY_RUN=1.
run() {
  if [ "${REAP_DRY_RUN:-0}" = 1 ]; then echo "dry   $*"; else timeout -k 5 "$cmd_timeout" "$@" >/dev/null; fi
}

# stale <container>: 0 when the container is stale (as above), 1 otherwise.
stale() {
  local out state finished created t
  if ! out=$(dk inspect -f '{{.State.Status}} {{.State.FinishedAt}} {{.Created}}' "$1" 2>/dev/null); then
    echo "warn  container $1 kept (inspect failed or did not answer within ${cmd_timeout}s)"
    return 1
  fi
  read -r state finished created <<<"$out" || return 1
  case $state in
    exited | dead) t=$finished ;;
    created) t=$created ;;
    *) return 1 ;;
  esac
  t=$(date -d "$t" +%s 2>/dev/null) || return 1
  [ $((now - t)) -ge "$min_age" ]
}

# in_use <image>: 0, with a keep line, when a container (a job's hold or
# lease included) uses the image, or when the containers cannot be listed;
# 1 otherwise.
in_use() {
  local users
  if ! users=$(dk ps -aq --filter "ancestor=$1" 2>/dev/null); then
    echo "keep  image $1 (cannot list the containers that use it)"
    return 0
  fi
  [ -n "$users" ] || return 1
  echo "keep  image $1 (used by a container)"
}

# image_repos: the repositories this harness builds, XKMS_IMAGE_REPOS of the
# Makefile beside this script's directory, the one place that names them
# (#3838). Empty when it cannot be read there.
image_repos=()
while IFS= read -r line; do
  case $line in "XKMS_IMAGE_REPOS := "*) read -ra image_repos <<<"${line#*:= }" ;; esac
done < <(cat "$(dirname "$0")/../Makefile" 2>/dev/null)

# our_repo <repository>: 0 when it matches one of image_repos, read as docker
# reads a reference pattern: a "*" stands for any characters but "/".
our_repo() {
  local p
  for p in "${image_repos[@]}"; do
    p=${p//\'/}
    [[ $p =~ ^[a-z0-9][a-z0-9._/*-]*$ ]] || continue
    p=${p//./\\.}
    p=${p//\*/[^/]*}
    [[ $1 =~ ^$p$ ]] && return 0
  done
  return 1
}

reaped=0

# Compose projects.
for project in $(dk ps -a --filter label=com.docker.compose.project \
    --format '{{.Label "com.docker.compose.project"}}' | sort -u); do
  case $project in "$prefix"*) ;; *) continue ;; esac
  in_budget || break
  ids=$(dk ps -aq --filter "label=com.docker.compose.project=$project") || continue
  keep=0
  for id in $ids; do
    if ! in_budget || ! stale "$id"; then keep=1; break; fi
  done
  if [ "$keep" = 1 ]; then
    echo "keep  $project (a container is live or stopped within ${min_age}s)"
    continue
  fi
  # shellcheck disable=SC2086 # one id per word
  set -- $ids
  echo "reap  $project: $# container(s)"
  run docker rm -v "$@" || echo "warn  $project: container removal failed"
  for net in $(dk network ls -q --filter "label=com.docker.compose.project=$project"); do
    run docker network rm "$net" || echo "warn  $project: network $net not removed"
  done
  for vol in $(dk volume ls -q --filter "label=com.docker.compose.project=$project"); do
    run docker volume rm "$vol" || echo "warn  $project: volume $vol not removed"
  done
  reaped=$((reaped + 1))
done

# Containers outside compose.
while read -r id name project; do
  [ -z "$project" ] || continue
  case $name in "$prefix"*) ;; *) continue ;; esac
  in_budget || break
  if stale "$id"; then
    echo "reap  container $name"
    run docker rm -v "$id" || echo "warn  container $name not removed"
  fi
done < <(dk ps -a --filter "name=^$prefix" \
  --format '{{.ID}} {{.Names}} {{.Label "com.docker.compose.project"}}')

# Content-addressed integration images (v2, above). CUSTOMIZE (go-xkms): and
# the content tags of the integration images that read no source tree,
# <prefix>dev:, <prefix>softhsm: and <prefix>swtpm:<hash>, and a handed-over
# image's host tag, <prefix>handoff:<digest hex> (all scripts/ci-registry.sh
# handoff), under the same age rule. A job removes the handed-over images it
# took in its last step (#3838); after a job killed before it, the host tag
# finds the names jobs share. A handed-over image also carries the digest
# reference it was pulled by, which is removed with its host tag. The killed
# job's own tag, <image>:<job tag>, is the next loop's: the layers go with the
# last of these names.
images=0
for ref in $(dk images --filter "reference=${prefix}it" --filter "reference=${prefix}dev" --filter "reference=${prefix}softhsm" --filter "reference=${prefix}swtpm" --filter "reference=${prefix}handoff" --format '{{.Repository}}:{{.Tag}}'); do
  case $ref in "${prefix}it:"* | "${prefix}dev:"* | "${prefix}softhsm:"* | "${prefix}swtpm:"* | "${prefix}handoff:"*) ;; *) continue ;; esac
  in_budget || break
  # The inspect's own exit status decides: an image whose inspect fails or
  # does not answer in time is kept, like a container whose inspect fails.
  if ! info=$(dk image inspect -f '{{.Created}} {{.Metadata.LastTagTime.Unix}}' "$ref" 2>/dev/null); then
    echo "warn  image $ref kept (inspect failed or did not answer within ${cmd_timeout}s)"
    continue
  fi
  read -r created tagged <<<"$info" || continue
  t=$(date -d "$created" +%s 2>/dev/null) || continue
  # A never-tagged image reports the zero time, a large negative number.
  case $tagged in ''|*[!0-9]*) ;; *) [ "$tagged" -le "$t" ] || t=$tagged ;; esac
  if [ $((now - t)) -lt "$image_min_age" ]; then
    echo "keep  image $ref (created or tagged within ${image_min_age}s)"
    continue
  fi
  in_use "$ref" && continue
  digests=""
  case $ref in
    "${prefix}handoff:"*)
      if ! digests=$(dk image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" 2>/dev/null); then
        echo "warn  image $ref kept (its digest references cannot be read)"
        continue
      fi
      ;;
  esac
  echo "reap  image $ref"
  if run docker image rm "$ref"; then
    images=$((images + 1))
    for d in $digests; do
      in_budget || break
      run docker image rm "$d" || echo "warn  image $d not removed (in use?)"
    done
  else
    echo "warn  image $ref not removed (in use?)"
  fi
done

# #3838, CUSTOMIZE (go-xkms): a job's own images, <image>:<job tag>, for
# example go-xkms-server:<prefix><run>-<attempt>-<shard>. The job's teardown
# removes them (make clean-run-images); a job killed before it leaves them,
# and each keeps its layers whatever else is untagged. The selection is bounded
# twice, as there: the repository is one this harness builds (our_repo) and the
# tag starts with the prefix; either bound alone is not ownership. The rules
# are those of the loop above, but for the age: a job tags these once, at its
# start, and holds no lease on them, so a running job can still need one that
# is REAP_IMAGE_MIN_AGE old for a suite it has not reached. The age is the
# longer of that and <min-age-seconds>, by default the runners' 3h job
# timeout plus 5 min.
job_image_min_age=$image_min_age
[ "$min_age" -le "$job_image_min_age" ] || job_image_min_age=$min_age
[ "${#image_repos[@]}" -gt 0 ] || echo "warn  no XKMS_IMAGE_REPOS in the Makefile: the images of killed jobs are kept"
while read -r repo tag; do
  case $tag in "$prefix"*) ;; *) continue ;; esac
  our_repo "$repo" || continue
  ref=$repo:$tag
  in_budget || break
  if ! info=$(dk image inspect -f '{{.Created}} {{.Metadata.LastTagTime.Unix}}' "$ref" 2>/dev/null); then
    echo "warn  image $ref kept (inspect failed or did not answer within ${cmd_timeout}s)"
    continue
  fi
  read -r created tagged <<<"$info" || continue
  t=$(date -d "$created" +%s 2>/dev/null) || continue
  case $tagged in ''|*[!0-9]*) ;; *) [ "$tagged" -le "$t" ] || t=$tagged ;; esac
  if [ $((now - t)) -lt "$job_image_min_age" ]; then
    echo "keep  image $ref (created or tagged within ${job_image_min_age}s)"
    continue
  fi
  in_use "$ref" && continue
  echo "reap  image $ref"
  if run docker image rm "$ref"; then images=$((images + 1)); else echo "warn  image $ref not removed (in use?)"; fi
done < <(dk images --format '{{.Repository}} {{.Tag}}')

# v4, CUSTOMIZE (go-xkms, ruling 169; the go-qrdb #1135 pattern): the CI
# images in the forge's registry are <registry>/<owner>/<prefix>toolchain
# and <registry>/<owner>/<prefix>it (scripts/ci-registry.sh), named by tag
# on the release runner that pushed them and by digest alone where a job
# pulled them. The same age rule applies to each name, and an image a job's
# hold (a created, never-started container) uses keeps every name: in_use is
# asked before any of them is removed, because `docker image rm` of one of
# several names only untags it, in use or not, and the name it drops can be
# the digest reference the holding job runs. A pull by digest records no tag
# time, so an unheld pulled image ages from its build; a job holds what it
# pulls, and its pull retries if a reap wins the race between the two.
#
# #2243 (Codex P1-3): a CI_IMAGE_REGISTRY hit leaves the toolchain under its
# content tag, <registry>/<name>toolchain:<hash> and <name>toolchain:<hash>,
# where <name> is the prefix without its trailing "ci-" (go-xkms-ci- ->
# go-xkms-toolchain). Both are reclaimed by the same rules; a name under an
# owner path (<registry>/<owner>/...) or a Docker Hub owner (<owner>/...) is
# not one of them.
#
# #3838, CUSTOMIZE (go-xkms): a handed-over image, <registry>/<owner>/
# <prefix>handoff, whose job died between its pull and its host tag has a
# digest reference and no host tag, so the first image loop never sees it (the
# job tag, if the job got that far, is the second's). The reference goes by
# the same rules. A handoff name with a tag is a push on its way
# (handoff publish removes it) and is not touched.
alias=""
case $prefix in *ci-) alias=${prefix%ci-}toolchain ;; esac
while read -r repo tag digest; do
  case $repo in
    */"${prefix}it" | */"${prefix}toolchain") ;;
    */"${prefix}handoff") [ "$tag" = '<none>' ] || continue ;;
    *)
      [ -n "$alias" ] || continue
      case $repo in "$alias" | */"$alias") ;; *) continue ;; esac
      [[ ${repo%/*} != */* ]] || continue
      # Codex round 4 P1-1: the first element must be a registry host (a "."
      # or ":" in it, or localhost), as lan_ref in scripts/ci-registry.sh
      # checks; else it is a Docker Hub owner namespace, not our alias.
      if [ "$repo" != "$alias" ]; then
        case ${repo%/*} in *.* | *:* | localhost) ;; *) continue ;; esac
      fi
      ;;
  esac
  refs=()
  [ "$tag" = '<none>' ] || refs+=("$repo:$tag")
  [ "$digest" = '<none>' ] || refs+=("$repo@$digest")
  [ "${#refs[@]}" -gt 0 ] || continue
  in_budget || break
  if ! info=$(dk image inspect -f '{{.Created}} {{.Metadata.LastTagTime.Unix}}' "${refs[0]}" 2>/dev/null); then
    echo "warn  image ${refs[0]} kept (inspect failed or did not answer within ${cmd_timeout}s)"
    continue
  fi
  read -r created tagged <<<"$info" || continue
  t=$(date -d "$created" +%s 2>/dev/null) || continue
  case $tagged in ''|*[!0-9]*) ;; *) [ "$tagged" -le "$t" ] || t=$tagged ;; esac
  if [ $((now - t)) -lt "$image_min_age" ]; then
    echo "keep  image ${refs[0]} (created or tagged within ${image_min_age}s)"
    continue
  fi
  in_use "${refs[0]}" && continue
  for ref in "${refs[@]}"; do
    # Removing the tag can remove the image, and its digest name with it.
    dk image inspect "$ref" >/dev/null 2>&1 || continue
    echo "reap  image $ref"
    if run docker image rm "$ref"; then images=$((images + 1)); else echo "warn  image $ref not removed (in use?)"; fi
  done
done < <(dk images --digests --format '{{.Repository}} {{.Tag}} {{.Digest}}')

if [ "${REAP_DRY_RUN:-0}" = 1 ]; then done_as="would be removed"; else done_as=removed; fi
echo "reaper: $reaped compose project(s) and $images image(s) $done_as for prefix '$prefix'"
exit 0

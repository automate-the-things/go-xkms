#!/usr/bin/env bash
# Run a command in the toolchain image against a COPY of the checkout.
#
#   usage: scripts/in-toolchain-image.sh <image> <command...>
#   e.g.   scripts/in-toolchain-image.sh go-enclave-toolchain:abc make build
#
# in-toolchain-template: v10 (v9 was go-xkms #3336; v8 was ci-template v1.85.3; v7 was v1.85.0; v6 was v1.36; v5 was v1.34.1).
# v10: two host bounds, as go-quicbaas has carried them. IN_IMAGE_CPUS_MAX
#   (default 8) caps --cpus, GOMAXPROCS and -p: a runner unit with no CPU
#   quota otherwise gives the stage every core of the host, and a few jobs at
#   once overload it. CI_CGROUP_PARENT (default ci.slice) is the container's
#   --cgroup-parent, so the host's CI slice bounds all stages together.
#   go-xkms's own: on a GitHub-hosted runner (RUNNER_ENVIRONMENT), which has
#   no ci.slice, the default is empty.
# v9: a `pr` or `mq` volume is no longer seeded from main's (go-xkms #3336).
#   v8's `cp -a ... 2>/dev/null || true` hid a copy cut off partway, which
#   left root directories of mode 700 that the root-only chown check
#   skipped, so every later job on the volume failed with "permission
#   denied". Now a new volume starts empty, only its top directory is given
#   to IN_IMAGE_UID, and the first job fills it. A volume whose top
#   directory has another owner (or is root's and not empty) is refused by
#   name. SEED_MIN_KIB is gone. A pr or mq set is named per job uid
#   (<prefix>cache-<class>-u<uid>-locked<kind>, #3356), so a uid change gets
#   new empty volumes. `main` is unchanged.
# v8: a `pr` or `mq` volume that is nearly empty is seeded too, not only an
#   empty one: each kind (gobuild, golangci, gomod) is copied from main's
#   when the class's holds less than SEED_MIN_KIB (512 MiB) and less than a
#   quarter of main's, so a volume a cancelled or failed first run left with
#   a few files no longer runs cold (a go-quicbaas lint ran 29 minutes on an
#   81 MiB pr volume). The quarter keeps a seeded volume from being copied
#   again until main's grows fourfold.
# v7 (Tenant Agent, ruling 1906 and the cache trust split):
# - CI_CACHE_CLASS takes `mq` for a merge_group run beside `main` (a push or
#   a schedule on main) and `pr` (everything else). A merge group is about
#   to become main, so it never shares the `pr` caches a pull request
#   writes. A `pr` or `mq` volume that is still empty is seeded once from
#   main's, which the helper mounts read-only: both read main's cache, write
#   only their own, and no class but main ever writes main's.
# - CI_GO_CACHE_DIR (a GitHub-hosted job's restored Actions cache, ci.yml
#   v1.85.0): when set, the stage binds <dir>/gobuild, <dir>/golangci and,
#   on a bridge stage, <dir>/gomod in place of the named volumes, owned by
#   IN_IMAGE_UID for the run. The job saves the directory only on main. Ships beside ci.yml; copy it to
# scripts/ with the workflow. From go-quicraft's scripts/in-toolchain-image.sh
# (a141c3c), with the container prefix and uid taken from the environment.
#
# How CI runs a stage in the devcontainer image (handbook ci-standard.md §2). A
# CI runner reaches its Docker daemon through a socket, so a bind mount would
# resolve on the daemon's host, where the checkout does not exist. This
# creates the container, streams the checkout into it (`.git` included: the
# releasability tests read it) owned by the image's non-root user, then starts
# it and returns the command's exit status. It works the same against a local
# daemon; on a workstation `make docker-run CMD=...` (bind mount) is the
# shorter path.
#
# The container keeps the integration service's posture where a copy-in allows
# it: every capability dropped, no-new-privileges, the same ulimits and pid
# bound, a non-root user, no network. The root filesystem is writable only
# because `docker cp` cannot write into a read-only one.
#
# IN_IMAGE_COPY_OUT (CUSTOMIZE, go-xkms coverage split) names a directory
# under the checkout that the command writes, e.g. build/coverage/shards. The
# container works on a copy, so after a successful run that directory is
# copied back into the runner's checkout, where a later step can upload it.
# It must be a relative path with no `..`. Unset, nothing is copied back.
#
# IN_IMAGE_NETWORK=bridge gives the container a network, for the stages that
# must reach one: `make deps-check` asks the module proxy for the newest
# releases, and `make security` fetches the vulnerability databases. Only then
# are GOPROXY reopened, a writable module cache mounted (below; /tmp/gomodcache
# with CI_CACHE=off), and the forge credentials passed through, by NAME from
# this environment (the four variables dependency-resolution.md §6 has the
# runner inject), so no token ever appears on a command line.
#
# v2 (ci-template v1.22, Tenant Agent m616 item 2): the caches live in named
# volumes on the daemon's host (ci-standard.md §6), never in the container's
# writable layer or its 3 GB /tmp: GOCACHE at /cache/gobuild and
# GOLANGCI_LINT_CACHE at /cache/golangci for every stage, and, for a bridge
# stage, GOMODCACHE at /cache/gomod (a no-network stage keeps the image's own
# read-only module cache, so it still proves the image works offline). The
# volumes are <CI_STACK_PREFIX>cache-main-locked{gobuild,golangci,gomod} and,
# for pr and mq (v9), <CI_STACK_PREFIX>cache-<class>-u<uid>-locked{gobuild,
# golangci,gomod}: `locked`, because every stage holds the cache lock of each
# volume it mounts until it ends (#2309, below); gomod only on a bridge stage.
# There is one set per repo, trust class (and job uid) and daemon host, kept across jobs. CI_CACHE_CLASS
# (default pr) is `main` only for a push to main, so a pull request never
# writes a cache that main's build reads. A new volume's root is given to
# IN_IMAGE_UID by a helper container holding CHOWN and nothing else.
# scripts/trim-ci-caches.sh bounds their size. CI_CACHE=off mounts none (v1).
#
# v3 (ci-template v1.22.2, Tenant Agent m641 item 2 and m646 item 3): the
# stage runs in this sibling container, so the sibling holds the job slot's
# CPU bound. The job container's cgroup cpu.max gives it (rounded up; nproc
# when the job has no quota; IN_IMAGE_CPUS overrides), and the sibling gets
# --cpus N with GOMAXPROCS=N and GOFLAGS=-p=N. golangci-lint's default
# concurrency follows the container CPU quota, so lint takes N with no flag.
# A 4-CPU runner slot gives 4. From v10 the number is never above
# IN_IMAGE_CPUS_MAX.
#
# v4 (ci-template v1.29.4, ruling 261(c); claude-agents #379
# comment 157032):
# - The sibling holds the job slot's memory bound the same way (go-qrdb, from
#   dept-infra #1337; go-trusted-platform #1182). The job container's cgroup
#   memory.max (8g when the job has no limit; IN_IMAGE_MEMORY, a size such as
#   12g, overrides) becomes --memory, and --memory-swap is set to the same
#   size, so the stage gets no swap: a stage that outgrows it is OOM-killed and
#   fails, instead of swapping the shared runner host. A 16g job slot gives 16g.
# - Go's build and link scratch is on disk, not the 3 GB /tmp tmpfs (go-xkms
#   #1733, 6d40166): `make coverage` links cgo test binaries in $WORK and filled
#   /tmp (ENOSPC "final link failed") in 8 go-xkms Devcontainer jobs on
#   2026-10-26. An anonymous volume on the image's /var/tmp (IN_IMAGE_SCRATCH
#   overrides the path) is TMPDIR and GOTMPDIR; it is on the daemon's data disk,
#   and cleanup's `docker rm -v` removes it. A scratch directory the image
#   lacks, or the run's user cannot write, fails the stage by name. go-xkms's
#   copy held this before v4, and its TRIVY_CACHE_DIR is on the same volume.
# - A bridge stage's GOPROXY puts DEVCACHE_GOPROXY (Athens, devops.md §2a)
#   first when the runner sets it: <DEVCACHE_GOPROXY>|https://proxy.golang.org,
#   so a miss or an unreachable cache falls through to the public proxy.
#   GOPRIVATE travels with it, so a private path never reaches either proxy.
#   Unset, the chain is https://proxy.golang.org. There is no `direct` entry
#   (v5, dependency-resolution.md, "No direct fetch, anywhere"); a private
#   path is fetched by GOPRIVATE/GONOPROXY, never through GOPROXY.
# - v6 (ci-template v1.36): a bridge stage also takes TRIVY_DB_REPOSITORY,
#   TRIVY_JAVA_DB_REPOSITORY and TRIVY_INSECURE when the runner sets them (the
#   self-hosted pools name the dev-cache ghcr mirror first, the public
#   repositories after), so trivy's databases come from the LAN.
#
# The container is named <CI_STACK_PREFIX>tc-<pid>-<random>, under the prefix
# scripts/reap-stale-ci-stacks.sh reaps (default <checkout dir>-ci-, which in CI
# is <repo>-ci-), and is removed on every exit. IN_IMAGE_UID is the non-root
# uid the command runs as (default 10001; devcontainer.md §5: any non-root uid).
set -euo pipefail

# v9: hands a pr or mq volume's top directory to the job, in a root
# container holding CHOWN only:
#   sh -c "$CLAIM_SH" claim <uid> <volume dir> <volume name prefix> <class> <kind...>
# A top directory the job uid owns is used as it is. A new volume (top
# directory owned by root and empty) has its top directory, and nothing
# else, given to the job uid. Anything else is refused by name: nothing is
# copied into a volume, so a half copy can never be trusted again.
# shellcheck disable=SC2016 # expands in the container, not here
CLAIM_SH='set -eu
uid=$1 c=$2 vols=$3 class=$4
shift 4
for k in "$@"; do
  d=$c/$k/.
  o=$(stat -c %u:%g "$d")
  [ "$o" = "$uid:$uid" ] && continue
  if [ "$o" = 0:0 ] && [ -z "$(ls -A "$d")" ]; then
    chown "$uid:$uid" "$d"
    continue
  fi
  echo "in-toolchain-image: the $class cache volume $vols$k is owned by $o, not the job'"'"'s $uid:$uid, and is not a new empty volume; remove it (docker volume rm $vols$k) and the next job starts it empty" >&2
  exit 1
done'

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <image> <command...>" >&2
  exit 2
fi
image=$1
shift
network=${IN_IMAGE_NETWORK:-none}
case $network in
  none | bridge) ;;
  *) echo "IN_IMAGE_NETWORK must be none or bridge: $network" >&2; exit 2 ;;
esac

uid=${IN_IMAGE_UID:-10001}
case $uid in
  "" | 0 | *[!0-9]*) echo "IN_IMAGE_UID must be a non-root numeric uid: $uid" >&2; exit 2 ;;
esac
prefix=${CI_STACK_PREFIX:-$(basename "$PWD")-ci-}
name="${prefix}tc-$$-${RANDOM}"
cache=${CI_CACHE:-on}
case $cache in
  on | off) ;;
  *) echo "CI_CACHE must be on or off: $cache" >&2; exit 2 ;;
esac
class=${CI_CACHE_CLASS:-pr}
case $class in
  pr | mq | main) ;;
  *) echo "CI_CACHE_CLASS must be pr, mq or main: $class" >&2; exit 2 ;;
esac
cpus=${IN_IMAGE_CPUS:-}
if [ -z "$cpus" ]; then
  quota=max period=100000
  if [ -r /sys/fs/cgroup/cpu.max ]; then read -r quota period < /sys/fs/cgroup/cpu.max; fi
  case $quota in
    max | "" | *[!0-9]*) cpus=$(nproc) ;;
    *) cpus=$(((quota + period - 1) / period)) ;;
  esac
fi
# require_cpu_count exits 2 unless $2 is a decimal integer from 1 to 999999
# with no leading zero: a longer value would make the -gt below fail quietly.
require_cpu_count() {
  if ! [[ $2 =~ ^[1-9][0-9]{0,5}$ ]]; then
    echo "$1 must be a positive integer from 1 to 999999: $2" >&2
    exit 2
  fi
}
require_cpu_count IN_IMAGE_CPUS "$cpus"
# v10: the cap holds whatever the cgroup, nproc or IN_IMAGE_CPUS gives.
cpus_max=${IN_IMAGE_CPUS_MAX:-8}
require_cpu_count IN_IMAGE_CPUS_MAX "$cpus_max"
if [ "$cpus" -gt "$cpus_max" ]; then cpus=$cpus_max; fi
# The daemon refuses --cpus above its own CPU count, and the job container can
# see more CPUs than the daemon that runs the stage (a pooled runner host), so
# the bound is capped at the daemon's NCPU when the daemon reports one.
daemon_cpus=$(docker info --format '{{.NCPU}}' 2>/dev/null || true)
case $daemon_cpus in
  "" | 0 | *[!0-9]*) ;;
  *) if [ "$cpus" -gt "$daemon_cpus" ]; then cpus=$daemon_cpus; fi ;;
esac
memory=${IN_IMAGE_MEMORY:-}
if [ -z "$memory" ]; then
  limit=max
  if [ -r /sys/fs/cgroup/memory.max ]; then read -r limit < /sys/fs/cgroup/memory.max; fi
  case $limit in
    max | "" | *[!0-9]*) memory=8g ;;
    *) memory=$limit ;;
  esac
fi
if ! [[ $memory =~ ^[1-9][0-9]*[mg]?$ ]]; then
  echo "IN_IMAGE_MEMORY must be a size in bytes, m or g, e.g. 16g: $memory" >&2
  exit 2
fi
# The stage's disk-backed scratch in the container: TMPDIR, GOTMPDIR and
# TRIVY_CACHE_DIR (below). IN_IMAGE_SCRATCH overrides the default /var/tmp.
scratch=${IN_IMAGE_SCRATCH:-/var/tmp}
case $scratch in
  /*) ;;
  *) echo "IN_IMAGE_SCRATCH must be an absolute path: $scratch" >&2; exit 2 ;;
esac
# v10: set CI_CGROUP_PARENT empty to pass no --cgroup-parent. A GitHub-hosted
# runner has no ci.slice.
cgroup_default=ci.slice
if [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]; then cgroup_default=; fi
cgroup_parent=${CI_CGROUP_PARENT-$cgroup_default}
# What the daemon takes depends on its cgroup driver, and it says so only at
# `docker create`, after the cache helpers ran, so the driver is asked here.
# - systemd: the parent is a slice unit name. Docker refuses a name that does
#   not end in .slice or has nothing before the suffix; the runtime then
#   expands the name at each dash (ci-builds.slice is inside ci.slice) and
#   refuses a slash and an empty part (a--b.slice, ci-.slice). Docker hands
#   the runtime slice:prefix:name, so a colon in the name makes that invalid.
# - cgroupfs, or none (a rootless daemon without cgroup control): Docker takes
#   the parent as a path, so a name or a path is right. Each /-separated part
#   starts with a letter, a digit or an underscore, so an empty, dot or
#   dash-led part is refused.
# - no driver reported, or one not known here: the slice rule. A Linux daemon
#   always reports a driver, so the answer is missing because the question
#   failed; Docker's default on a systemd host with cgroup v2 is systemd, and
#   a slice name is the one form that both drivers take.
if [ -n "$cgroup_parent" ]; then
  cgroup_driver=$(docker info --format '{{.CgroupDriver}}' 2>/dev/null || true)
  case $cgroup_driver in
    cgroupfs | none)
      cgroup_want="a cgroup name or path such as ci.slice or /ci/builds"
      cgroup_parent_re='^/?[A-Za-z0-9_][A-Za-z0-9_.@:-]*(/[A-Za-z0-9_][A-Za-z0-9_.@:-]*)*$' ;;
    *)
      cgroup_want="a slice name such as ci.slice or ci-builds.slice"
      cgroup_parent_re='^[A-Za-z0-9_][A-Za-z0-9_.@]*(-[A-Za-z0-9_.@]+)*\.slice$' ;;
  esac
  if ! [[ $cgroup_parent =~ $cgroup_parent_re ]]; then
    echo "CI_CGROUP_PARENT must be $cgroup_want with the daemon's cgroup driver (${cgroup_driver:-not reported}), or empty: $cgroup_parent" >&2
    exit 2
  fi
fi
args=(
  --name "$name"
  --cpus "$cpus"
  --env GOMAXPROCS="$cpus"
  --env GOFLAGS="${GOFLAGS:+$GOFLAGS }-p=$cpus"
  --init
  --cap-drop ALL
  --security-opt no-new-privileges:true
  --pids-limit 16384
  --memory "$memory"
  --memory-swap "$memory"
  --ulimit memlock=67108864:67108864
  --ulimit core=1048576:1048576
  --ulimit nofile=65536:65536
  --tmpfs "/tmp:rw,exec,nosuid,nodev,size=3g,mode=1777"
  # Go's build and link scratch ($WORK, go-link-*) on disk, not the 3 GB
  # /tmp tmpfs: `make coverage` links cgo test binaries there and filled it
  # (ENOSPC "final link failed") in 8 Devcontainer jobs on 2026-10-26, on
  # every self-hosted runner (Company Agent m1417, ruling 219(9);
  # ruling 108). An anonymous volume on the image's /var/tmp (mode 1777) is
  # on the daemon's data disk, and cleanup's `docker rm -v` removes it.
  # trivy's cache (vulnerability and Java DBs) lives there too, not in
  # $HOME/.cache on the tmpfs; TMPDIR already holds its OCI download, whose
  # Java DB filled /tmp on main runs 66181 and 68251.
  -v "$scratch"
  --env TMPDIR="$scratch"
  --env GOTMPDIR="$scratch"
  --env TRIVY_CACHE_DIR="$scratch/trivy"
  --network "$network"
  --user "$uid:$uid"
  --workdir /src
  --env HOME=/tmp
  --env CI="${CI:-}"
)
if [ -n "$cgroup_parent" ]; then args+=(--cgroup-parent "$cgroup_parent"); fi
modcache=/tmp/gomodcache
if [ "$cache" = on ] && [ -n "${CI_GO_CACHE_DIR:-}" ]; then
  # v7: the hosted Actions cache directory, bound in place of the volumes.
  case $CI_GO_CACHE_DIR in
    /*) ;;
    *) echo "CI_GO_CACHE_DIR must be an absolute path: $CI_GO_CACHE_DIR" >&2; exit 2 ;;
  esac
  mkdir -p "$CI_GO_CACHE_DIR/gobuild" "$CI_GO_CACHE_DIR/golangci" "$CI_GO_CACHE_DIR/gomod"
  docker run --rm --network none --cap-drop ALL --cap-add CHOWN \
    --security-opt no-new-privileges:true --user 0:0 -v "$CI_GO_CACHE_DIR:/c" \
    "$image" chown -R "$uid:$uid" /c/gobuild /c/golangci /c/gomod >/dev/null
  args+=(
    -v "$CI_GO_CACHE_DIR/gobuild:/cache/gobuild" --env GOCACHE=/cache/gobuild
    -v "$CI_GO_CACHE_DIR/golangci:/cache/golangci" --env GOLANGCI_LINT_CACHE=/cache/golangci
  )
  if [ "$network" = bridge ]; then
    args+=(-v "$CI_GO_CACHE_DIR/gomod:/cache/gomod")
    modcache=/cache/gomod
  fi
elif [ "$cache" = on ]; then
  # The locked generation: every stage that mounts these volumes holds their
  # cache lock (below). Older revisions mount the volumes without `locked` in
  # their name, and without a lock, so they keep those volumes, which
  # scripts/trim-ci-caches.sh never trims inside, and never share a volume a
  # trim may clean.
  # v9 (#3356): a pr or mq volume set is per job uid,
  # <prefix>cache-<class>-u<uid>-locked<kind>, so a change of IN_IMAGE_UID
  # starts a new empty set instead of reusing one the previous uid owns (which
  # the new uid could not write, nor traverse into its mode-700 entries). The
  # old set is never chowned or emptied under a job that may still use it;
  # scripts/trim-ci-caches.sh removes it once unused. CLAIM_SH still refuses
  # a set whose top directory another uid owns.
  vols="${prefix}cache-${class}"
  if [ "$class" != main ]; then vols="$vols-u$uid"; fi
  vols="$vols-locked"
  # The shared module cache only for a bridge stage: a no-network stage uses
  # the image's baked module cache, so it neither creates, mounts nor locks
  # the gomod volume, and never keeps it in use for the trim.
  cvols=(gobuild golangci)
  if [ "$network" = bridge ]; then cvols+=(gomod); fi
  vargs=()
  for v in "${cvols[@]}"; do vargs+=(-v "$vols$v:/c/$v"); done
  if [ "$class" = main ]; then
    docker run --rm --network none --cap-drop ALL --cap-add CHOWN \
      --security-opt no-new-privileges:true --user 0:0 "${vargs[@]}" \
      "$image" sh -c "for d in /c/*; do [ \"\$(stat -c %u:%g \"\$d\")\" = $uid:$uid ] || chown -R $uid:$uid \"\$d\"; done" >/dev/null
  else
    # v9: nothing is seeded from main's (one slower first job is cheaper
    # than a shared copy that can break many): CLAIM_SH, above.
    docker run --rm --network none --cap-drop ALL --cap-add CHOWN \
      --security-opt no-new-privileges:true --user 0:0 "${vargs[@]}" \
      "$image" sh -c "$CLAIM_SH" claim "$uid" /c "$vols" "$class" "${cvols[@]}" >/dev/null
  fi
  # Each cache volume's lock, held shared until this script exits (the whole
  # stage): scripts/trim-ci-caches.sh takes it exclusively before it cleans or
  # unlinks anything in an in-use volume, so it never evicts an entry a running
  # build has already resolved. The lock lives in the volume itself,
  # <volume>/.ci-cache.lock, so the trim in another job container on this
  # daemon reaches the same inode; a one-shot holder container mounting the
  # volume (after the helper above, so the lock file is the build uid's) takes
  # it and keeps it until its stdin, this script's fd, closes at exit. A lock
  # that cannot be taken (mktemp, mkfifo, flock or the holder failing) never
  # blocks the build: it warns and the stage runs on private caches.
  # The trim takes the lock in the same container that deletes (its
  # under_lock), so only stages use a separate holder.
  # shellcheck disable=SC2016
  hold='command -v flock >/dev/null || exit 0
{ exec 3>>"$1/.ci-cache.lock"; } 2>/dev/null || exit 0
flock "$2" 3 || { echo held; exit 0; }
echo locked
read -r _ || :'
  lockfifo=$(mktemp -d 2>/dev/null) || lockfifo=
  lockfds=()
  lockpids=()
  for v in "${cvols[@]}"; do
    state=
    if [ -n "$lockfifo" ] && mkfifo "$lockfifo/$v.in" "$lockfifo/$v.out" 2>/dev/null; then
      docker run -i --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
        --user "$uid:$uid" -v "$vols$v:/c" --entrypoint sh "$image" -c "$hold" ci-cache-lock /c -sn \
        <"$lockfifo/$v.in" >"$lockfifo/$v.out" 2>/dev/null &
      lockpids+=("$!")
      exec {lockfd}>"$lockfifo/$v.in"
      lockfds+=("$lockfd")
      read -r state <"$lockfifo/$v.out" || state=
    fi
    if [ "$state" != locked ]; then
      echo "in-toolchain-image: warn: cache lock in volume $vols$v not taken; using private caches" >&2
      cache=private
    fi
  done
  [ -z "$lockfifo" ] || rm -rf "$lockfifo"
  if [ "$cache" = private ]; then
    # A shared volume without its lock is open to a trim's eviction: release
    # the locks taken and mount none, as with CI_CACHE=off.
    for fd in ${lockfds[@]+"${lockfds[@]}"}; do exec {fd}>&-; done
    [ -z "${lockpids[*]:-}" ] || wait "${lockpids[@]}" 2>/dev/null || true
    lockfds=()
    lockpids=()
  else
    args+=(
      -v "${vols}gobuild:/cache/gobuild" --env GOCACHE=/cache/gobuild
      -v "${vols}golangci:/cache/golangci" --env GOLANGCI_LINT_CACHE=/cache/golangci
    )
    lockdirs="/cache/gobuild /cache/golangci"
    if [ "$network" = bridge ]; then
      args+=(-v "${vols}gomod:/cache/gomod")
      modcache=/cache/gomod
      lockdirs="$lockdirs /cache/gomod"
    fi
    # The stage container takes the same shared locks itself (stagelock,
    # below) and holds them for its command's lifetime, so losing a holder
    # container after it acknowledged never leaves the build unlocked.
    args+=(--env "CI_CACHE_LOCK_DIRS=$lockdirs")
  fi
fi
if [ "$network" = bridge ]; then
  # The baked module cache is read-only to the run's user and holds only the
  # root module's build list; the nested modules deps-check walks fetch more.
  # Athens first when the runner sets DEVCACHE_GOPROXY (v4, above).
  args+=(--env "GOPROXY=${DEVCACHE_GOPROXY:+$DEVCACHE_GOPROXY|}https://proxy.golang.org" --env "GOMODCACHE=$modcache")
  # ci-template v1.36: the Trivy database repositories the runner sets (the
  # dev-cache ghcr mirror on the LAN first, the public ones after) travel
  # with the stage, so `make security` and `trivy image` fetch the vulnerability
  # and Java databases from the LAN instead of the internet.
  # TRIVY_INSECURE travels too: a mirror on HTTP or a private CA needs it.
  for v in GOPRIVATE GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 \
    TRIVY_DB_REPOSITORY TRIVY_JAVA_DB_REPOSITORY TRIVY_INSECURE; do
    if [ -n "${!v:-}" ]; then args+=(--env "$v"); fi
  done
fi
# make check-public-literals (alone or under make lint-gates) refuses without
# its pattern input, on every network: the private pattern list and the fork
# opt-out travel by name only, so the value never reaches the command line.
for v in RELEASABILITY_PATTERNS PUBLIC_LITERALS_SKIP; do
  if [ -n "${!v:-}" ]; then args+=(--env "$v"); fi
done

cleanup() {
  docker rm -f -v "$name" >/dev/null 2>&1 || true
  # Release the cache-volume locks: each holder exits at the end of its stdin.
  local fd
  for fd in ${lockfds[@]+"${lockfds[@]}"}; do exec {fd}>&-; done
  [ -z "${lockpids[*]:-}" ] || wait "${lockpids[@]}" 2>/dev/null || true
}
trap cleanup EXIT

# A scratch directory the image lacks, or the run's user cannot write, fails
# the stage here by name, not later as a tool's ENOSPC or EACCES.
# shellcheck disable=SC2016 # expands in the container, not here
guard='[ -d "$TMPDIR" ] && [ -w "$TMPDIR" ] || { echo "in-toolchain-image: scratch directory $TMPDIR is missing or not writable" >&2; exit 2; }'
# The stage's own shared cache locks, held by its shell (and inherited by the
# command) until the command ends: a trim's exclusive lock is refused for as
# long as the build runs, whatever becomes of the holder containers above.
# A lock the stage cannot take moves its caches to private directories on
# the scratch volume before the command starts.
# shellcheck disable=SC2016 # expands in the container, not here
stagelock='if [ -n "${CI_CACHE_LOCK_DIRS:-}" ]; then
  n=7 ok=1
  command -v flock >/dev/null || ok=
  for d in $CI_CACHE_LOCK_DIRS; do
    [ -n "$ok" ] || break
    if ( exec 3>>"$d/.ci-cache.lock" ) 2>/dev/null; then
      eval "exec $n>>\"\$d/.ci-cache.lock\""
      flock -s -n "$n" || ok=
    else
      ok=
    fi
    n=$((n + 1))
  done
  if [ -z "$ok" ]; then
    echo "in-toolchain-image: warn: stage cache locks not taken; using private caches" >&2
    export GOCACHE="$TMPDIR/gocache" GOLANGCI_LINT_CACHE="$TMPDIR/golangci"
    case " $CI_CACHE_LOCK_DIRS " in *" /cache/gomod "*) export GOMODCACHE=/tmp/gomodcache ;; esac
  fi
fi'
docker create "${args[@]}" "$image" sh -c "$guard; $stagelock; $*" >/dev/null
tar -C "$PWD" --owner="$uid" --group="$uid" --numeric-owner -cf - . |
  docker cp -a - "$name:/src"
docker start -a "$name"
# CUSTOMIZE (go-xkms coverage split): IN_IMAGE_COPY_OUT, above. set -e has
# already exited on a failed command, so only a successful run copies back.
if [ -n "${IN_IMAGE_COPY_OUT:-}" ]; then
  case $IN_IMAGE_COPY_OUT in
    /* | *..*) echo "in-toolchain-image: IN_IMAGE_COPY_OUT must be a relative path inside the checkout, not $IN_IMAGE_COPY_OUT" >&2; exit 2 ;;
  esac
  mkdir -p "$PWD/$IN_IMAGE_COPY_OUT"
  docker cp "$name:/src/$IN_IMAGE_COPY_OUT/." "$PWD/$IN_IMAGE_COPY_OUT/"
fi

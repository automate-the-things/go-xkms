#!/usr/bin/env bash
# Bound the size of this repo's CI cache volumes on the runner host.
#
#   usage: scripts/trim-ci-caches.sh <prefix> <image> [max-gib]
#   e.g.   scripts/trim-ci-caches.sh go-enclave-ci- "$TOOLCHAIN_IMAGE"
#
# v1 (ci-template v1.22, Tenant Agent m616 item 2). in-toolchain-image.sh v2
# keeps the build, golangci-lint and module caches in named volumes,
# <prefix>cache-main-locked{gobuild,golangci,gomod} and, for pr and mq, one set
# per job uid, <prefix>cache-<class>-u<uid>-locked{gobuild,golangci,gomod}
# (pre-lock revisions: the same names without `locked`, and before v9 without
# -u<uid>), on the Docker host the job talks to (ci-standard.md §6). Go trims its build cache of entries unused for
# five days, but nothing trims the module cache, so the volumes would grow
# without bound. This measures them and, while their total is over <max-gib>,
# removes the largest one no container is using. A removed volume comes back
# empty at the next stage, which costs one cold build, never a wrong one.
#
# Sizes are measured by `du` in <image> (the toolchain image the job just
# built: it has du, and it is already on the host), run as the volume's owner
# (the uid in its name, else IN_IMAGE_UID, default 10001) with no network, no capability and the volume
# read-only. A volume any container (running or
# stopped) mounts is never removed; `docker volume rm` refuses one in use in any
# case.
#
# When the total is still over the bound with only in-use volumes left (Tenant
# Agent ruling 966 (4): one host's gobuild volume reached 57G), they are
# trimmed inside, largest first, by a one-shot <image> container with the same
# limits mounting the volume read-write, by whole cache entries:
#   gobuild   the entry files inside the xx/ hash buckets, oldest file mtime
#             first across all buckets, until under the bound (buckets stay);
#             `go clean -cache` when the volume alone is over the bound;
#   golangci  emptied whole, as `golangci-lint cache clean` does;
#   gomod     never trimmed inside (no per-file age trims of the module cache):
#             reported, and removed whole only once no container uses it.
#
# Only the job's own set, of its trust class (CI_CACHE_CLASS, default pr) and,
# for pr and mq, its uid, is trimmed inside: another class's or uid's in-use
# volumes are only reported. A set an earlier uid left is removed whole, like
# any other, once no container uses it; no volume is ever chowned here.
#
# <max-gib> defaults to CI_CACHE_MAX_GIB, else 32: the bound for this repo's
# volumes, all trust classes and uids together, on one host.
#
# A failed measurement or removal is reported and skipped: this never fails
# the job. REAP_DRY_RUN=1 prints what would be removed and removes nothing.
set -u

prefix=${1:-}
image=${2:-}
max_gib=${3:-${CI_CACHE_MAX_GIB:-32}}
case $prefix in
  '' | *[!A-Za-z0-9_.-]*) echo "usage: $0 <prefix [A-Za-z0-9_.-]> <image> [max-gib]" >&2; exit 2 ;;
esac
if [ -z "$image" ]; then
  echo "usage: $0 <prefix> <image> [max-gib]" >&2
  exit 2
fi
case $max_gib in
  '' | *[!0-9]*) echo "max-gib must be a number: $max_gib" >&2; exit 2 ;;
esac
max_kib=$((max_gib * 1024 * 1024))
uid=${IN_IMAGE_UID:-10001}
case $uid in
  "" | 0 | *[!0-9]*) echo "IN_IMAGE_UID must be a non-root numeric uid: $uid" >&2; exit 2 ;;
esac
# The job's own trust class (as in scripts/in-toolchain-image.sh): <image> is
# this job's toolchain image, built from code of this class, so it mounts
# read-write (lock holder, trim inside) only this class's volumes. Another
# class's in-use volume is only reported: a pull request's image never gets
# write access to a volume main's build reads; main's own jobs trim main's.
class=${CI_CACHE_CLASS:-pr}
case $class in
  pr | mq | main) ;;
  *) echo "CI_CACHE_CLASS must be pr, mq or main: $class" >&2; exit 2 ;;
esac
# The job's own volumes: main's set, or the pr or mq set of the job's uid.
own="${prefix}cache-${class}"
if [ "$class" != main ]; then own="$own-u$uid"; fi
own="$own-locked"

# owner <volume>: the uid that owns the volume's entries, from the -u<uid>- in
# a pr or mq volume's name, else the job's.
owner() {
  local u=${1#"${prefix}cache-"}
  case $u in
    pr-u[1-9]*-* | mq-u[1-9]*-*) u=${u#*-u} u=${u%%-*} ;;
    *) u= ;;
  esac
  case $u in
    '' | *[!0-9]*) echo "$uid" ;;
    *) echo "$u" ;;
  esac
}

# size <volume>: the volume's size in KiB, or nothing when it cannot be read.
# It is read as the volume's owner: another uid cannot enter its mode-700
# entries, so du would miss them and the bound would not see an old uid's set.
size() {
  local o
  o=$(owner "$1")
  docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
    --user "$o:$o" -v "$1:/c:ro" --entrypoint du "$image" -sk /c 2>/dev/null | awk '{print $1}'
}

list=$(mktemp)
trap 'rm -f "$list"' EXIT
total=0
for vol in $(docker volume ls -q --filter "name=${prefix}cache-"); do
  case $vol in "${prefix}cache-"*) ;; *) continue ;; esac
  kib=$(size "$vol")
  case $kib in
    '' | *[!0-9]*) echo "warn  $vol: size not read"; continue ;;
  esac
  echo "$kib $vol" >> "$list"
  total=$((total + kib))
done
echo "caches: $((total / 1024 / 1024)) GiB of ${max_gib} GiB for prefix '$prefix'"

dry=${REAP_DRY_RUN:-0}
removed=0
inuse=$(mktemp)
trap 'rm -f "$list" "$inuse"' EXIT
while read -r kib vol; do
  [ "$total" -gt "$max_kib" ] || break
  if [ -n "$(docker ps -aq --filter "volume=$vol")" ]; then
    echo "$kib $vol" >> "$inuse"
    continue
  fi
  if [ "$dry" = 1 ]; then
    echo "dry   docker volume rm $vol ($((kib / 1024)) MiB)"
  elif docker volume rm "$vol" >/dev/null 2>&1; then
    echo "trim  $vol ($((kib / 1024)) MiB)"
  else
    echo "warn  $vol not removed"
    continue
  fi
  total=$((total - kib))
  removed=$((removed + 1))
done < <(sort -rn "$list")

# In-use volumes (ruling 966 (4)): a volume a container mounts cannot be
# removed, so while the total is still over the bound trim inside it, through a
# one-shot container of <image> mounting it read-write, by whole cache entries.

# Delete build-cache entries, the files inside the xx/ hash buckets (two hex
# digits), oldest file mtime first across all buckets, until <need> KiB are
# freed. A bucket holds many unrelated entries and reading an entry does not
# touch the bucket's mtime, so a bucket's own mtime never decides; the bucket
# directories stay, so a concurrent build can still write into them. Prints
# the KiB freed.
# shellcheck disable=SC2016 # expanded by the in-volume shell, not here
gobuild_trim='dir=$1 need=$2
cd "$dir" || exit 1
buckets=
for d in [0-9a-f][0-9a-f]; do [ -d "$d" ] && buckets="$buckets $d"; done
[ -n "$buckets" ] || { echo 0; exit 0; }
find $buckets -type f -exec stat -c "%Y %s %n" {} + | sort -n | {
  freed=0
  while read -r _ bytes f; do
    [ "$freed" -lt "$need" ] || break
    rm -f "$f" || continue
    freed=$((freed + (bytes + 1023) / 1024))
  done
  echo "$freed"
}'
# golangci-lint cache clean: the whole cache directory's content goes, but
# for the volume's lock file (below), which a holder may have open.
# shellcheck disable=SC2016
golangci_clean='find "$1" -mindepth 1 -maxdepth 1 ! -name .ci-cache.lock -exec rm -rf {} + && echo cleaned'

# in_volume <volume> <args...>: run <args> in <image> with <volume> on /c, read-write.
in_volume() {
  local vol=$1
  shift
  docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true \
    --user "$uid:$uid" -v "$vol:/c" "$@" 2>/dev/null
}

# Cache volumes are shared by every job of this repo, trust class and uid on the
# host, so an in-use volume can belong to another job that is compiling or
# linking from it. Each volume's lock lives in the volume itself,
# <volume>/.ci-cache.lock: the jobs are separate containers that reach the
# volumes only through the daemon, so a lock file in a job's own filesystem
# would exclude nothing across jobs, while every container mounting the
# volume sees the same inode. scripts/in-toolchain-image.sh holds each
# mounted volume's lock shared for its whole stage. The container that cleans
# or unlinks takes the lock itself, exclusively and without waiting, before it
# deletes anything, and holds it until its deletion exits: no separate holder
# can exit while the deletion still runs. A held volume is skipped and keeps
# its size in the total. A lock that cannot be taken (no flock in the image,
# an unwritable volume) means nothing in use is trimmed inside. A dry run only
# reports and takes no lock. Only the locked generation is trimmed inside: the
# pre-lock volumes, <prefix>cache-<class>-{gobuild,golangci,gomod} and
# <prefix>cache-<class>-u<uid>-{gobuild,golangci,gomod}, are mounted by older revisions' stages without the
# lock, so in use they are only reported, and they go whole once no container
# uses them.
# Any job in the same trust class can replace .ci-cache.lock: the lock only orders cooperating jobs.
# under_lock, run as sh -c "$under_lock" trim-ci-cache /c <script> [args...]:
# takes /c's lock exclusively without waiting on fd 3, then execs <script>
# with /c [args...]: the deletion and every process it starts hold fd 3, so the
# lock is released only when the last of them exits. Prints held when a build holds the lock, nolock
# when no lock can be taken; otherwise <script>'s output.
# shellcheck disable=SC2016
under_lock='command -v flock >/dev/null || { echo nolock; exit 0; }
{ exec 3>>"$1/.ci-cache.lock"; } 2>/dev/null || { echo nolock; exit 0; }
flock -nx 3 || { echo held; exit 0; }
dir=$1 script=$2
shift 2
exec sh -c "$script" trim-ci-cache "$dir" "$@"'
# go clean -cache of the gobuild volume on /c.
# shellcheck disable=SC2016
gobuild_clean='GOCACHE=$1 go clean -cache >/dev/null && echo cleaned'
# locked_in_volume <volume> <script> [args...]: <script> under the volume's
# lock, in one container (see under_lock).
locked_in_volume() {
  local vol=$1
  shift
  in_volume "$vol" -e GOCACHE=/c --entrypoint sh "$image" -c "$under_lock" trim-ci-cache /c "$@"
}
# lock_refused <volume> <output>: report and succeed when <output> says the
# lock was not taken (held or none), so the caller skips the volume.
lock_refused() {
  case $2 in
    held) echo "skip  $1: a build holds it" ;;
    nolock) echo "warn  $1: no cache lock; not trimmed inside" ;;
    *) return 1 ;;
  esac
}

trimmed=0
while read -r kib vol; do
  [ "$total" -gt "$max_kib" ] || break
  need=$((total - max_kib))
  # Only the locked generation is trimmed inside: older revisions mount
  # volumes without `locked` in their name and take no lock, so a free lock there
  # proves nothing about a build compiling or linking from the volume.
  case $vol in
    "$own"*) ;;
    "${prefix}cache-"*-locked*)
      echo "keep  $vol ($((kib / 1024)) MiB, in use; another trust class's or uid's cache, never mounted writable by this job's image)"
      continue
      ;;
    *)
      echo "keep  $vol ($((kib / 1024)) MiB, in use by a build without the cache lock; not trimmed inside)"
      continue
      ;;
  esac
  case $vol in
    *-lockedgobuild)
      if [ "$kib" -gt "$max_kib" ]; then
        if [ "$dry" = 1 ]; then
          echo "dry   go clean -cache in $vol ($((kib / 1024)) MiB, in use)"
          freed=$kib
        else
          out=$(locked_in_volume "$vol" "$gobuild_clean")
          ! lock_refused "$vol" "$out" || continue
          if [ "$out" != cleaned ]; then
            echo "warn  go clean -cache in $vol failed"
            continue
          fi
          echo "trim  go clean -cache in $vol ($((kib / 1024)) MiB, in use)"
          freed=$kib
        fi
      elif [ "$dry" = 1 ]; then
        echo "dry   trim oldest entries in $vol ($((need / 1024)) MiB of $((kib / 1024)) MiB, in use)"
        freed=$need
      else
        freed=$(locked_in_volume "$vol" "$gobuild_trim" "$need")
        ! lock_refused "$vol" "$freed" || continue
        case $freed in
          '' | *[!0-9]*) echo "warn  $vol: trim inside failed"; continue ;;
        esac
        echo "trim  oldest entries in $vol ($((freed / 1024)) MiB freed, in use)"
      fi
      ;;
    *-lockedgolangci)
      if [ "$dry" = 1 ]; then
        echo "dry   golangci-lint cache clean in $vol ($((kib / 1024)) MiB, in use)"
      else
        out=$(locked_in_volume "$vol" "$golangci_clean")
        ! lock_refused "$vol" "$out" || continue
        if [ "$out" != cleaned ]; then
          echo "warn  $vol: cache clean failed"
          continue
        fi
        echo "trim  golangci-lint cache clean in $vol ($((kib / 1024)) MiB, in use)"
      fi
      freed=$kib
      ;;
    *)
      # The module cache is never trimmed per file: only removed whole, unused.
      echo "keep  $vol ($((kib / 1024)) MiB, in use; not trimmed inside)"
      continue
      ;;
  esac
  # A concurrent build can refill a cleaned volume: remeasure it and count what
  # is left, not what the clean meant to free, before trimming further. A dry
  # run never remeasures and previews by what the clean would free; a failed
  # remeasure keeps the volume's previous size, as nothing proves it shrank.
  if [ "$dry" = 1 ]; then
    total=$((total - freed))
  else
    left=$(size "$vol")
    case $left in
      '' | *[!0-9]*) echo "warn  $vol: remeasure failed; counting its previous size" ;;
      *) total=$((total - kib + left)) ;;
    esac
  fi
  trimmed=$((trimmed + 1))
done < <(sort -rn "$inuse")

echo "trim: $removed volume(s) removed, $trimmed trimmed inside, $((total / 1024 / 1024)) GiB left for prefix '$prefix'"
exit 0

#!/bin/bash
# Tear down the docker resources this repo's integration suites create.
#
# SCOPE: this run's compose projects, and nothing else.
#
# The previous version of this script matched containers by NAME SUBSTRING
# ("swtpm", "vault", "floci", ...) and by PUBLISHED HOST PORT, then killed
# whatever it found. Both are host-global searches, so on a shared CI runner
# it happily destroyed the containers of other jobs that happened to be
# running a similarly named service -- including concurrent runs of this very
# suite. It also pruned images and build cache out from under them.
#
# Every stack is now namespaced per run (Makefile: COMPOSE_NS ->
# COMPOSE_PROJECT_NAME=go-xkms-$GITHUB_RUN_ID-<lane>), so `compose down`
# against each compose file with this run's project name removes exactly the
# containers, networks and volumes this run created and provably cannot touch
# another job's. Nothing here may search the host by name, port or image.
#
# The per-lane suites only. Three projects are deliberately NOT touched here:
#
#   devcontainer  `make integration-test` runs this script as its first
#                 prerequisite, and a developer's devcontainer is a long-lived
#                 shell that must survive that. CI tears it down separately
#                 with `make devcontainer-clean` in its if:always() step.
#   root          the docker-compose.yml dev stack -- `make compose-clean`.
#   emulators     docker-compose.emulators.yml -- `make emulator-stop`.
#
# Each is owned by the target that starts it, and each CI job cleans up
# exactly the projects it created.

set -u

COMPOSE_RUN_ID="${COMPOSE_RUN_ID:-${GITHUB_RUN_ID:-local}}"
REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"

echo "Cleaning up integration test stacks for run '${COMPOSE_RUN_ID}'..."

# lane name == the compose file's directory, matching $(call compose,<lane>)
# in the Makefile. Keep the two in step: a lane cleaned under the wrong
# project name is simply not cleaned.
down_lane() {
    compose_file="$1"
    lane="$2"
    [ -f "${compose_file}" ] || return 0
    project="go-xkms-${COMPOSE_RUN_ID}-${lane}"
    # -p as well as the env var: -p outranks a compose file's top-level
    # `name:`, which the env var does not reliably do across versions.
    COMPOSE_PROJECT_NAME="${project}" \
        docker compose -p "${project}" -f "${compose_file}" \
        down -v --remove-orphans >/dev/null 2>&1 || true
}

for compose_file in "${REPO_ROOT}"/test/integration/*/docker-compose.yml; do
    [ -f "${compose_file}" ] || continue
    lane="$(basename "$(dirname "${compose_file}")")"
    echo "  ${lane}"
    down_lane "${compose_file}" "${lane}"
done

# Nested lanes (e.g. tpm2/idevid, tpm2/tpm_operations, pkcs11/module). The
# lane name joins the path segments with '-', again matching the Makefile.
for compose_file in "${REPO_ROOT}"/test/integration/*/*/docker-compose.yml; do
    [ -f "${compose_file}" ] || continue
    dir="$(dirname "${compose_file}")"
    lane="$(basename "$(dirname "${dir}")")-$(basename "${dir}")"
    echo "  ${lane}"
    down_lane "${compose_file}" "${lane}"
done

for compose_file in "${REPO_ROOT}"/xkey/test/integration/*/docker-compose.yml; do
    [ -f "${compose_file}" ] || continue
    lane="xkey-$(basename "$(dirname "${compose_file}")")"
    echo "  ${lane}"
    down_lane "${compose_file}" "${lane}"
done

# No prune of any kind, on CI or off it. On Docker 29 with the containerd
# image store, every `docker image prune` (the dangling-only form included)
# first deletes the lease of every pull in progress on the daemon, so one
# shard's cleanup failed its neighbours' pulls with "lease does not exist".
# `docker builder prune` reaches the whole host's build cache the same way.
# The runner host's housekeeping reclaims dangling images and cache; this
# script removes only what this run's compose projects own.

echo "Cleanup complete!"

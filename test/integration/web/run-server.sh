#!/usr/bin/env bash
# Boot a clean-state xkmsd, with the embedded web UI, for the live web-console
# E2E tier (test/integration/web). Modeled on
# test/integration/webauthn-browser/run-server.sh: Playwright's webServer hook
# invokes this and waits for /health, which the daemon serves once this script
# has initialized and unsealed its barrier. The data directory is wiped on
# every run for a deterministic first-boot.
#
# XKMSD_BIN may point at a prebuilt binary (with the "ui" tag and web/dist
# already embedded) to skip the build step entirely. Otherwise:
#   1. the SPA is built and staged to web/dist (`make build-web`), unless
#      XKMS_SKIP_WEB_BUILD=1 and web/dist/index.html already exists — the
#      embed is compile-time (`//go:embed all:dist` in web/embed.go), so a
#      stale or missing web/dist silently ships a stale or UI-less binary.
#   2. xkmsd is built with the "ui" tag plus the software-only tag set the
#      webauthn-browser test uses (no pkcs11/HSM dependency; the SPA doesn't
#      need it).
#
# XKMS_E2E_CONFIG (default config.yaml), XKMS_E2E_PORT (default 18463) and
# XKMS_E2E_RUNTIME (default .runtime) select the daemon a Playwright config
# boots; playwright.node.config.ts uses config-node.yaml on its own port and
# state directory.
set -euo pipefail

cd "$(dirname "$0")"
REPO_ROOT="$(cd ../../.. && pwd)"
CONFIG="$(pwd)/${XKMS_E2E_CONFIG:-config.yaml}"
PORT="${XKMS_E2E_PORT:-18463}"
RUNTIME="${XKMS_E2E_RUNTIME:-.runtime}"

# The data, storage and ca directories under RUNTIME are removed below: the
# resolved runtime must sit strictly inside this fixture directory, so a
# misconfigured run cannot delete real state through parent traversal.
FIXTURE_DIR="$(pwd -P)"
RUNTIME_DIR="$(realpath -m -- "./${RUNTIME}")"
case "${RUNTIME_DIR}" in
  "${FIXTURE_DIR}"/?*) ;;
  *)
    echo "[run-server] XKMS_E2E_RUNTIME=${RUNTIME} resolves outside ${FIXTURE_DIR}; refusing to clean it" >&2
    exit 1
    ;;
esac

XKMSD_BIN="${XKMS_XKMSD_BIN:-}"
BUILD_TAGS="ui pkcs8 frost webauthn fido2 codec_cbor codec_json codec_msgpack"

if [[ -z "${XKMSD_BIN}" ]]; then
  if [[ "${XKMS_SKIP_WEB_BUILD:-}" != "1" || ! -f "${REPO_ROOT}/web/dist/index.html" ]]; then
    echo "[run-server] staging web UI (make build-web)..." >&2
    ( cd "${REPO_ROOT}" && make build-web )
  fi
  test -f "${REPO_ROOT}/web/dist/index.html" || {
    echo "[run-server] web/dist/index.html missing after build-web; the UI would not be embedded" >&2
    exit 1
  }

  echo "[run-server] building xkmsd (ui + software-only tags)..." >&2
  XKMSD_BIN="./${RUNTIME}/xkmsd"
  mkdir -p "./${RUNTIME}"
  ( cd "${REPO_ROOT}" && CGO_ENABLED=1 go build -tags "${BUILD_TAGS}" \
      -o "test/integration/web/${RUNTIME}/xkmsd" ./cmd/xkmsd/ )
fi

# Clean keystore/CA/audit state for a deterministic run.
rm -rf "./${RUNTIME}/data" "./${RUNTIME}/storage" "./${RUNTIME}/ca"
mkdir -p "./${RUNTIME}/data/software" "./${RUNTIME}/ca"

# Initialize the barrier as an operator does before a first boot: the SO PIN
# becomes its passphrase and travels in the environment, never in the config.
SO_PIN="${XKMS_TEST_SO_PIN:-e2e-web-console-so-pin}"
XKMS_SO_PIN="${SO_PIN}" "${XKMSD_BIN}" init --config "${CONFIG}" \
  --data-dir "$(pwd)/${RUNTIME}/storage" --hostname localhost --admin-factor mtls >&2

echo "[run-server] launching ${XKMSD_BIN} on https://localhost:${PORT} (UI at /ui/)" >&2
env -u XKMS_SO_PIN XKMS_CONFIG="${CONFIG}" "${XKMSD_BIN}" &
server=$!
trap 'kill "${server}" 2>/dev/null || true' EXIT INT TERM

# The daemon boots sealed; open its barrier through the sealed window with the
# helper that unseals the compose xkms-server.
XKMS_SERVER_WINDOW_URL="https://localhost:${PORT}" \
  XKMS_SERVER_STATE_DIR="$(pwd)/${RUNTIME}" \
  XKMS_SERVER_BARRIER_SECRET="${SO_PIN}" \
  bash "${REPO_ROOT}/build/docker/devcontainer/scripts/open-server-barrier.sh" >&2
wait "${server}"

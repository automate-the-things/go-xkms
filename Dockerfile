# Multi-stage Dockerfile for go-xkms integration testing
# Supports PKCS#11 (SoftHSM2), TPM 2.0 (SWTPM), and quantum-safe cryptography (ML-DSA, ML-KEM)

# Stage 1: Builder stage - compile dependencies and prepare environment
FROM golang:1.27.5-bookworm AS builder
# Ruling 888: the pool's LAN apt cache, the BuildKit secret apt_proxy (in no
# layer and no history entry), empty on a hosted runner. With a proxy set,
# apt's history log, which records the command line, goes to /dev/null.

# Allow Go to automatically download the required toolchain version
ENV GOTOOLCHAIN=auto

# Install build essentials and required packages for PKCS#11 and TPM testing
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { aptx1() { if [ "$1" = update ]; then timeout 300 apt-get $p "$@"; else timeout 300 apt-get $p -d "$@" && apt-get $p "$@"; fi; }; aptx1 "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || aptx1 update || return; aptx1 "$@"; }; \
    aptx update && aptx install -y --no-install-recommends \
    build-essential \
    pkg-config \
    opensc \
    swtpm \
    swtpm-tools \
    libtss2-dev \
    libtss2-esys-3.0.2-0 \
    libtss2-tcti-device0 \
    libtss2-tcti-swtpm0 \
    ca-certificates \
    git \
    automake \
    autoconf \
    libtool \
    libgnutls28-dev \
    libtasn1-6-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Build libtpms v0.10.1 from source to fix TPM_RC_RETRY issue
# See: https://github.com/stefanberger/libtpms/commit/37779b49
WORKDIR /build
RUN git clone https://github.com/stefanberger/libtpms.git && \
    cd libtpms && \
    git checkout v0.10.1 && \
    ./autogen.sh --prefix=/usr --with-openssl --with-tpm2 && \
    make -j$(nproc) && \
    make install DESTDIR=/build/libtpms-install

# SoftHSM 2.7.0 from its pinned, checksum-verified release
# (scripts/build-softhsm.sh) instead of Debian's 2.6.1, which answers an AES-GCM
# tag mismatch with the ambiguous CKR_GENERAL_ERROR so PKCS#11 tamper could not
# be classified as types.ErrSealedDataAuthentication (go-xkms#1418).
# The softhsm stage is the same in every Dockerfile that has it, instruction for
# instruction, so BuildKit compiles SoftHSM once per builder and reuses it for
# the other images (go-xkms#3947; internal/buildgates/softhsm_stage_test.go).
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS softhsm
RUN printf 'Acquire::Retries "5";\nAcquire::http::Timeout "30";\n' > /etc/apt/apt.conf.d/80-retries
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { aptx1() { if [ "$1" = update ]; then timeout 300 apt-get $p "$@"; else timeout 300 apt-get $p -d "$@" && apt-get $p "$@"; fi; }; aptx1 "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || aptx1 update || return; aptx1 "$@"; }; \
    aptx update && aptx install -y --no-install-recommends \
    autoconf automake libtool libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/build-softhsm.sh /build/build-softhsm.sh
RUN DESTDIR=/build/softhsm-install sh /build/build-softhsm.sh

# Stage 2: Test runtime environment
FROM golang:1.27.5-bookworm
# Ruling 888: the pool's LAN apt cache, the BuildKit secret apt_proxy (in no
# layer and no history entry), empty on a hosted runner. With a proxy set,
# apt's history log, which records the command line, goes to /dev/null.

LABEL maintainer="go-xkms"
LABEL description="Integration testing environment for go-xkms with PKCS#11 and TPM 2.0 support"

# Allow Go to automatically download the required toolchain version
ENV GOTOOLCHAIN=auto

# Install runtime dependencies. libusb-1.0-0-dev/libicu-dev are cgo build
# deps of the module graph itself (google/gousb, dolthub/go-icu-regex via
# go-qrdb), not gated by any backend tag -- this stage is also where the
# module builds/tests below run. jq is for the script tests of `make test`,
# which the compose test-runner service runs in this image.
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { aptx1() { if [ "$1" = update ]; then timeout 300 apt-get $p "$@"; else timeout 300 apt-get $p -d "$@" && apt-get $p "$@"; fi; }; aptx1 "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || aptx1 update || return; aptx1 "$@"; }; \
    aptx update && aptx install -y --no-install-recommends \
    opensc \
    swtpm \
    swtpm-tools \
    libtss2-dev \
    libtss2-esys-3.0.2-0 \
    libtss2-tcti-device0 \
    libtss2-tcti-swtpm0 \
    ca-certificates \
    libgnutls30 \
    libtasn1-6 \
    libssl3 \
    libusb-1.0-0-dev \
    libicu-dev \
    jq \
    && rm -rf /var/lib/apt/lists/*

# Remove old libtpms installed by swtpm-libs package
RUN DPKG_ARCH=$(dpkg --print-architecture) && \
    case "${DPKG_ARCH}" in \
        amd64) ARCH=x86_64 ;; \
        arm64) ARCH=aarch64 ;; \
        armhf) ARCH=arm ;; \
        *) ARCH=${DPKG_ARCH} ;; \
    esac && \
    rm -f /usr/lib/${ARCH}-linux-gnu/libtpms.so* /lib/${ARCH}-linux-gnu/libtpms.so*

# SoftHSM 2.7.0 from the softhsm stage: /usr/lib/softhsm/libsofthsm2.so, the
# softhsm2-* utilities and /etc/softhsm. Its only runtime dependencies,
# libssl3 and the C++ runtime, are already present.
COPY --from=softhsm /build/softhsm-install/ /

# Copy built libtpms v0.10.1 from builder stage
# This version fixes TPM_RC_RETRY issue in CheckLockedOut
COPY --from=builder /build/libtpms-install/usr /usr

# Create symlinks in the directory where SWTPM expects to find libtpms
RUN DPKG_ARCH=$(dpkg --print-architecture) && \
    case "${DPKG_ARCH}" in \
        amd64) ARCH=x86_64 ;; \
        arm64) ARCH=aarch64 ;; \
        armhf) ARCH=arm ;; \
        *) ARCH=${DPKG_ARCH} ;; \
    esac && \
    mkdir -p /lib/${ARCH}-linux-gnu && \
    ln -sf /usr/lib/libtpms.so.0.10.1 /lib/${ARCH}-linux-gnu/libtpms.so.0.10.1 && \
    ln -sf /lib/${ARCH}-linux-gnu/libtpms.so.0.10.1 /lib/${ARCH}-linux-gnu/libtpms.so.0 && \
    ln -sf /lib/${ARCH}-linux-gnu/libtpms.so.0.10.1 /lib/${ARCH}-linux-gnu/libtpms.so

# Update library cache to recognize new libtpms
RUN ldconfig

# Create non-root user for security best practices
RUN groupadd -r testuser -g 1000 && \
    useradd -r -u 1000 -g testuser -m -s /bin/bash testuser

# Create required directories with proper structure.
# /data/storage/tenant-volumes is the default qrdb volume pool the embedded
# node is given under configs/xkmsd-integration.yaml's datastore path
# (pkg/embeddednode); qrdb opens the pool but does not create it. A fresh
# named volume mounted at /data is seeded from this directory tree.
RUN mkdir -p /workspace \
    /var/lib/softhsm/tokens \
    /var/lib/swtpm \
    /etc/softhsm \
    /etc/xkms \
    /data/storage/tenant-volumes \
    /app/build/bin \
    /var/run/xkms \
    /tmp/go-cache \
    && chown -R testuser:testuser /workspace \
    && chown -R testuser:testuser /tmp/go-cache \
    && chown -R testuser:testuser /var/lib/softhsm \
    && chown -R testuser:testuser /var/lib/swtpm \
    && chown -R testuser:testuser /etc/softhsm \
    && chown -R testuser:testuser /etc/xkms \
    && chown -R testuser:testuser /data \
    && chown -R testuser:testuser /app \
    && chown -R testuser:testuser /var/run/xkms

# Switch to non-root user
USER testuser

# Set working directory
WORKDIR /workspace

# Configure SoftHSM2
# Create SoftHSM configuration file pointing to our token directory
RUN echo "directories.tokendir = /var/lib/softhsm/tokens" > /etc/softhsm/softhsm2.conf && \
    echo "objectstore.backend = file" >> /etc/softhsm/softhsm2.conf && \
    echo "log.level = INFO" >> /etc/softhsm/softhsm2.conf

# Set SoftHSM2 configuration environment variable
ENV SOFTHSM2_CONF=/etc/softhsm/softhsm2.conf

# Initialize SoftHSM token for testing
# Token: xkms-test, SO PIN: 1234, User PIN: 1234, Slot: 0
RUN softhsm2-util --init-token --slot 0 --label "xkms-test" --so-pin 1234 --pin 1234

# Configure SWTPM environment
ENV SWTPM_STATE_DIR=/var/lib/swtpm
ENV TPM2TOOLS_TCTI=swtpm:path=/var/lib/swtpm/swtpm-sock

# Setup SWTPM state directory with proper permissions
RUN mkdir -p ${SWTPM_STATE_DIR}/state

# Copy go module files first for better layer caching
COPY --chown=testuser:testuser go.mod go.sum ./

# Copy the SDK module files before go mod download (required for replace directive)
COPY --chown=testuser:testuser sdk/go/go.mod sdk/go/go.sum ./sdk/go/

# In-house modules resolve from Gitea tags (dependency-resolution.md §6) — no
# build-time workspace and no sibling contexts. The fetch token arrives as a
# BuildKit secret, NOT a build arg or an ENV: a build arg is recorded in image
# metadata, while a secret is mounted on tmpfs for this RUN alone and never
# becomes a layer. It is sourced rather than exported so the value never
# appears in a command line either. The mount is optional by design: with no
# secret supplied these modules resolve from the public proxy once tags are
# mirrored (§7), so the same Dockerfile builds on both hosts.
#
# The download goes to a BuildKit cache mount, /gomodcache, which CI restores
# from and saves to the registry (scripts/ci-registry.sh buildcache), so a
# module already fetched is not fetched again. The image's own module cache,
# which the suites' `go test` reads, is then filled from that download over
# the file proxy (GONOPROXY=none: in-house modules too), with every module
# checked against go.sum as before; no network is used for it.
RUN --mount=type=secret,id=gomodauth,uid=1000 \
    --mount=type=cache,id=go-xkms-server-gomodcache,target=/gomodcache,uid=1000,gid=1000 \
    set -eu; \
    if [ -f /run/secrets/gomodauth ]; then . /run/secrets/gomodauth; fi; \
    GOMODCACHE=/gomodcache go mod download; \
    GOPROXY=file:///gomodcache/cache/download GONOPROXY=none go mod download

# Copy the entire source code
COPY --chown=testuser:testuser . .

# Switch back to root to create entrypoint script in system location
USER root

# Create helper script to start SWTPM and run tests
RUN echo '#!/bin/bash\n\
set -e\n\
\n\
# Start SWTPM in background\n\
echo "Starting SWTPM simulator..."\n\
swtpm socket --tpmstate dir=${SWTPM_STATE_DIR}/state \\\n\
  --tpm2 \\\n\
  --ctrl type=unixio,path=${SWTPM_STATE_DIR}/swtpm-sock \\\n\
  --flags startup-clear \\\n\
  --log level=1 &\n\
\n\
SWTPM_PID=$!\n\
sleep 2\n\
\n\
# Verify SWTPM is running\n\
if ! kill -0 ${SWTPM_PID} 2>/dev/null; then\n\
  echo "ERROR: SWTPM failed to start"\n\
  exit 1\n\
fi\n\
\n\
echo "SWTPM started with PID: ${SWTPM_PID}"\n\
\n\
# Verify SoftHSM token\n\
echo "Verifying SoftHSM token..."\n\
softhsm2-util --show-slots\n\
\n\
# Trap to cleanup on exit\n\
trap "kill ${SWTPM_PID} 2>/dev/null || true" EXIT\n\
\n\
# Run the command passed as arguments, default to integration tests\n\
if [ $# -eq 0 ]; then\n\
  echo "Running: make integration-test-local"\n\
  make integration-test-local\n\
else\n\
  echo "Running: $@"\n\
  exec "$@"\n\
fi\n' > /usr/local/bin/entrypoint.sh && chmod +x /usr/local/bin/entrypoint.sh

# Bake the integration-test server config into the image so the compose
# xkms-server service (build/docker/devcontainer/compose.yaml) does not depend on
# a host bind mount for it. A relative bind-mount source
# (../configs/xkmsd-integration.yaml) resolves against the Gitea Actions job
# container's filesystem, not the actual docker daemon host backing that
# job, and fails outright there once the service is actually started:
# "Error response from daemon: error while creating mount source path
# '/workspace/.../xkmsd-integration.yaml': mkdir /workspace: file exists"
# (task 3771). The full source tree is already COPYed into /workspace above,
# so this just relocates the one file the XKMS_CONFIG env var points at.
RUN mkdir -p /etc/xkms && cp /workspace/configs/xkmsd-integration.yaml /etc/xkms/xkmsd.yaml

# Switch back to non-root user for security
USER testuser

# Build the server binary with all backends enabled. The Go build cache is a
# BuildKit cache mount, never a layer: the image's own GOCACHE is
# /tmp/go-cache (below), so a cache in the layer only made the image larger.
# CI restores it from and saves it to the registry (scripts/ci-registry.sh
# buildcache), so an unchanged package is not compiled again.
RUN --mount=type=cache,id=go-xkms-server-gocache,target=/gocache,uid=1000,gid=1000 \
    mkdir -p /app && \
    GOCACHE=/gocache CGO_ENABLED=1 go build -buildvcs=false -tags "pkcs8,tpm2,awskms,gcpkms,azurekv,pkcs11,frost,gms_pure_go,codec_cbor,codec_json,codec_msgpack" \
    -o /app/xkmsd ./cmd/xkmsd/

# Validate that the server binary exists
RUN test -f /app/xkmsd || (echo "ERROR: Server binary not built" && exit 1)

# Build the application with all backends enabled
RUN --mount=type=cache,id=go-xkms-server-gocache,target=/gocache,uid=1000,gid=1000 \
    GOCACHE=/gocache go build -buildvcs=false -tags "pkcs8,tpm2,awskms,gcpkms,azurekv,pkcs11,frost,gms_pure_go,codec_cbor,codec_json,codec_msgpack" -v ./... 2>&1 | grep -v "build constraints exclude all Go files" || true

# Health check to verify SoftHSM is accessible
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD softhsm2-util --show-slots || exit 1

# Set the entrypoint to our helper script for test mode
# ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

# Default command runs integration tests
CMD ["/usr/local/bin/entrypoint.sh"]

# Expose any ports if needed (e.g., for debugging or metrics)
# EXPOSE 8080

# Volume mounts for persistent data if needed during development
VOLUME ["/var/lib/softhsm/tokens", "/var/lib/swtpm"]

# Environment variables for test configuration
ENV CGO_ENABLED=1
ENV GOCACHE=/tmp/go-cache
ENV GOFLAGS="-buildvcs=false"

# Labels for documentation and metadata
LABEL org.opencontainers.image.source="https://github.com/jeremyhahn/go-xkms"
LABEL org.opencontainers.image.description="Integration testing environment with SoftHSM2, SWTPM, and quantum-safe cryptography"
LABEL org.opencontainers.image.vendor="go-xkms"

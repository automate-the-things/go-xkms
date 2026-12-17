# Lightweight builder for go-xkms server and library builds
# Provides all CGO dependencies (libusb, PKCS#11) for portable binaries
FROM golang:1.27.5-bookworm

ENV GOTOOLCHAIN=auto
ENV GOFLAGS="-buildvcs=false"

# Install build dependencies
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { aptx1() { if [ "$1" = update ]; then timeout 300 apt-get $p "$@"; else timeout 300 apt-get $p -d "$@" && apt-get $p "$@"; fi; }; aptx1 "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || aptx1 update || return; aptx1 "$@"; }; \
    aptx update && aptx install -y --no-install-recommends \
    build-essential \
    pkg-config \
    ca-certificates \
    git \
    # USB support (google/gousb → phone backend)
    libusb-1.0-0-dev \
    # ICU regex (dolthub/go-icu-regex via the qrdb SQL engine)
    libicu-dev \
    # PKCS#11 tooling. No SoftHSM: this image only builds, and PKCS#11
    # modules are dlopen()ed at run time (go-xkms#1418).
    opensc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace

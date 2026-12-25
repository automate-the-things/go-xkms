FROM golang:1.27.5-bookworm

# Install dependencies
RUN --mount=type=secret,id=apt_proxy,env=APT_PROXY \
    p=${APT_PROXY:+-o Acquire::http::Proxy=$APT_PROXY -o Acquire::http::Timeout=30 -o Acquire::Retries=3 -o Dir::Log::History=/dev/null}; \
    aptx() { aptx1() { if [ "$1" = update ]; then timeout 300 apt-get $p "$@"; else timeout 300 apt-get $p -d "$@" && apt-get $p "$@"; fi; }; aptx1 "$@" && return 0; rc=$?; [ -n "$p" ] || return $rc; echo 'apt: the proxy failed, retrying upstream' >&2; p=; [ "$1" = update ] || aptx1 update || return; aptx1 "$@"; }; \
    aptx update && aptx install -y \
    ca-certificates \
    netcat-openbsd \
    build-essential \
    libssl-dev \
    tpm2-tools \
    libtss2-dev \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

ENV CGO_ENABLED=1
ENV GOTOOLCHAIN=auto
ENV GOPROXY=direct
ENV GOSUMDB=off

WORKDIR /app

# Copy go modules first for caching
COPY go.mod go.sum* ./
RUN go mod download || true

# Copy the entire project
COPY . .

# Create test bootstrap script that provisions TPM before running tests
RUN echo '#!/bin/bash\n\
set -e\n\
\n\
echo "=== TPM Operations Test Suite ==="\n\
echo "Waiting for TPM simulator..."\n\
for i in $(seq 1 60); do\n\
    if nc -z ${TPM2_SIMULATOR_HOST:-tpm-simulator} ${TPM2_SIMULATOR_PORT:-2421}; then\n\
        echo "TPM simulator is ready"\n\
        break\n\
    fi\n\
    if [ $i -eq 60 ]; then\n\
        echo "Timeout waiting for TPM simulator"\n\
        exit 1\n\
    fi\n\
    sleep 1\n\
done\n\
\n\
echo "Running TPM operations tests with coverage..."\n\
mkdir -p /app/coverage\n\
\n\
# Run tests for HashSequence, SignValidate, CreateIDevID flows\n\
go test -v -p 1 -tags="integration tpm2 tpmops codec_cbor codec_json codec_msgpack" -timeout=30m \\\n\
    -coverprofile=/app/coverage/tpm_operations.out \\\n\
    -covermode=atomic \\\n\
    -coverpkg=github.com/jeremyhahn/go-tpm/tpm2 \\\n\
    ./test/integration/tpm_operations/...\n\
\n\
if [ -f /app/coverage/tpm_operations.out ]; then\n\
    echo "TPM operations test coverage:"\n\
    go tool cover -func=/app/coverage/tpm_operations.out | tail -1\n\
fi\n\
' > /app/run_tpm_ops_tests.sh && chmod +x /app/run_tpm_ops_tests.sh

CMD ["/app/run_tpm_ops_tests.sh"]

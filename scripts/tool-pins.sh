# shellcheck shell=sh disable=SC2034
#
# Tool pins: the one place every tool version and download checksum lives
# (handbook ci-standard.md). The Makefile includes this file and the
# devcontainer Dockerfile (build/docker/devcontainer/Dockerfile) sources it,
# so the image CI runs and the tools `make` installs on a host never drift.
#
# Plain KEY=value lines only: no quotes, no spaces, no shell expansion. Make
# and sh must both read the same values. A version bump changes the matching
# SHA-256 in the same commit; every download is checked against it.

# Release tooling contract: the binary build stamps the caller's release version.
RELEASE_TOOLING_VERSION=1

# Base image: the Go toolchain, pinned by digest.
GO_IMAGE=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
RELEASE_RUNTIME_IMAGE=debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587

# The emulated Armv8-A machine with OP-TEE that make
# integration-test-pkcs11-optee boots: the public image go-enclave publishes,
# tag v0.4.2-alpha-optee-4.11.0, by its manifest digest. It holds
# trusted-firmware's checkout with the machine already built; nothing here
# builds one.
OPTEE_FIXTURE_IMAGE=ghcr.io/jeremyhahn/go-enclave-optee-fixture@sha256:107175c7463eddbe14bd9feca741e9ba6b29a18d5412cd04e92bdbf7a7d6a012

# Go-installed gate tools (module proxy checksums cover them).
GOLANGCI_VERSION=v2.14.0
ACTIONLINT_VERSION=v1.7.12
GOSEC_VERSION=v2.30.0
XTOOLS_VERSION=v0.53.0
GOVULNCHECK_VERSION=v1.8.0
PROTOBUF_GO_VERSION=v1.36.12
PROTOC_GEN_GO_GRPC_VERSION=v1.6.2
# grpcurl is built from source against GRPCURL_GRPC_VERSION: its release
# binaries carry the grpc and Go releases they were built with.
GRPCURL_VERSION=1.9.4
GRPCURL_GRPC_VERSION=v1.85.0
# go-jose 4.1.4, which grpcurl's go.mod names, carries a HIGH finding fixed
# in 4.1.6 that Trivy refuses in the toolchain image (DS-11403).
GRPCURL_GO_JOSE_VERSION=v4.1.6
# golang.org/x/net raised in the gosec, grpcurl and trivy builds (Trivy HIGH
# fixes).
XNET_VERSION=v0.65.0
# trivy is built from source with GO_IMAGE's Go and XNET_VERSION: the v0.77.0
# release binary fails the trivy publish gate (#3176).
TRIVY_VERSION=v0.77.0

# Go-installed devcontainer conveniences.
DELVE_VERSION=v1.27.2
GOPLS_VERSION=v0.24.0
GOMODIFYTAGS_VERSION=v1.17.0
GOTESTS_VERSION=v1.9.0
IMPL_VERSION=v1.5.0
STATICCHECK_VERSION=v0.8.2

# Release binaries.
# actionlint runs shellcheck over every run: script, and its findings differ by
# release: bookworm's apt shellcheck (0.9.0) reports an SC2015 that 0.11.0 does
# not, in the fleet's code-review.yml (#1558). The image carries this release.
SHELLCHECK_VERSION=v0.11.0
SHELLCHECK_SHA256_LINUX_AMD64=8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198
SHELLCHECK_SHA256_LINUX_ARM64=12b331c1d2db6b9eb13cfca64306b1b157a86eb69db83023e261eaa7e7c14588
# The devcontainer's docker CLI, which the Kubernetes harness and the suites
# drive over the host's socket: the static client of download.docker.com.
# bookworm's apt docker.io is 20.10 (API 1.41), which a Docker 29 daemon
# (minimum API 1.44) refuses; this client negotiates the API version with
# daemons from Docker 25 (API 1.44) to 29. *_SHA256 is that of
# docker-${DOCKER_CLI_VERSION}.tgz.
DOCKER_CLI_VERSION=29.10.2
DOCKER_CLI_SHA256_LINUX_AMD64=6813af07af22b513006ef8c5a06ce9de8e19342274fdd300999ebd11ef5501d9
DOCKER_CLI_SHA256_LINUX_ARM64=99b00c61e432feedd1c723fb95c9d8b639e7d46948d527346764f467611d205f
NODE_VERSION=v26.14.0
NODE_SHA256_LINUX_AMD64=9d71dc178e15eb59247e7acfc863b1ad501d0c8feffbec81ff775d43cfb0e8f1
NODE_SHA256_LINUX_ARM64=99064162db575e6a4cf77a6c34ea278b41d535808078766ec6ebd833915e872b
# The npm the image installs over the one bundled with NODE_VERSION, whose
# own dependencies lag. NPM_SHA256 is the sha256 of the registry tarball
# npm-${NPM_VERSION}.tgz (its sha512 matches the registry dist.integrity).
NPM_VERSION=11.21.3
NPM_SHA256=ee5fc68e724c4bdba38db9d96d9c661d4e736e4be7001ae44d2fbbaa52159514

# apksigner, from the Android SDK build-tools, which the Android signing suite
# runs (test/integration/pkcs11/androidsigning). The SHA-256 is that of
# build-tools_${ANDROID_BUILD_TOOLS_VERSION}_linux.zip; only the zip's
# architecture-independent lib/apksigner.jar goes into the image.
ANDROID_BUILD_TOOLS_VERSION=r36
ANDROID_BUILD_TOOLS_SHA256=5d9ac77fb6ff43d9da518a337b4fcf8f9097113df531d99ccefe80ef7ce8250b

# Native libraries built from source (release tarballs).
LIBFIDO2_VERSION=1.16.0
LIBFIDO2_SHA256=8c2b6fb279b5b42e9ac92ade71832e485852647b53607c43baaafbbcecea04e4
LIBTPMS_VERSION=0.10.1
LIBTPMS_SHA256=ebc24f3191d90f6cf0b4d4200cd876db4bd224b3c565708bbea0a82ee275e0fb
PKCS11_PROVIDER_OSSL3_VERSION=0.6
PKCS11_PROVIDER_OSSL3_SHA256=f20e85c1e1ae819ddb440bdba47fa3b44943aaebaf05e59b04630126497a6ed6
PKCS11_PROVIDER_OSSL4_VERSION=1.2.0
PKCS11_PROVIDER_OSSL4_SHA256=36a2f13859f3e2a9c74d1d4064f8d406689b0201e25968aba952010ed73bfec2
OPENSSL_VERSION=4.0.1
OPENSSL_SHA256=2db3f3a0d6ea4b59e1f094ace2c8cd536dffb87cdc39084c5afa1e6f7f37dd09
OPENSSH_VERSION=10.4p1
OPENSSH_SHA256=ef6026dd2aea8d56059638d5d3262902c892ceba9f88395835e0d06d3fb63238

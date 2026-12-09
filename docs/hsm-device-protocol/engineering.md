# HSM Device Protocol — Engineering

> **Status: NORMATIVE** · Feature: `hsm-device-protocol` · Repo: `go-xkms` · Last verified: 2026-12-09

## Device node configuration

A device node is configured as any xkmsd that requires client
certificates (`pkg/config/config.go:406-407`) and authenticates its callers
by them. This is the configuration the slice 2 tests run
(`startHSMDeviceNode`, `pkg/server/hsm_device_node_test.go`):

```yaml
auth:
  enabled: true
  type: mtls
tls:
  enabled: true
  server_cn: localhost
  include_localhost_sans: true
  client_auth: require_and_verify
  client_cas:
    - /etc/xkms/device-clients-ca.pem
```

- `auth.type: mtls` makes the client certificate the caller's credential
  (`buildAuthenticator`, `pkg/server/server.go:1490-1501`). With go-qrdb's
  user store, the identity is the go-qrdb user the certificate's SPKI
  thumbprint is bound to (`userIdentity`, `pkg/auth/mtls.go:238`). A
  certificate the listener verifies but that is bound to no user completes
  the handshake and is refused every key operation
  (`TestHSMDeviceNode_PeerCertificateAloneGrantsNoKeyAccess`).
- `tls.server_cn` has the node's own CA issue its server certificate. On
  that path the CA's bundle joins the client-CA pool beside `client_cas`
  (`upgradeUnifiedTLSCert`, `pkg/server/unified_tls.go:175-209`, called at
  `pkg/server/server.go:2388`), so the certificate first boot issues to the
  administrator authenticates. With a static `tls.cert_file`/`tls.key_file`
  and no `server_cn`, the CA's bundle never joins the pool, and that
  administrator certificate is refused by the listener (`unknown certificate
  authority`); the peers' CA must then be named in `client_cas`.

- `client_auth: require_and_verify` maps to
  `tls.RequireAndVerifyClientCert` on both listener builders
  (`pkg/server/server.go:3614-3615`, `pkg/server/unified_tls.go:144-147`).
  `pkg/config/tls.go:100-113` maps `require` to `tls.RequireAnyClientCert`
  instead, so a device configuration names `require_and_verify`, which
  means the same in every builder.
- The certificate and the client CA that signs the peers come from
  go-trusted-platform's provisioning (see
  [architecture.md](architecture.md#seams)); go-xkms adds no key and no
  setting for it.

## Device build

The device runs linux/arm64 (i.MX 95, Cortex-A55). The headless xkmsd for
it is `make release-server-noui`, whose arm64 leg is
`GOOS=linux GOARCH=arm64 CGO_ENABLED=1 CC=aarch64-linux-gnu-gcc` with
`$(SERVER_BUILD_TAGS) noui`, output `xkmsd-noui-linux-arm64`
(`Makefile:1052-1060`). That leg ends in `|| echo`, so a failed
cross-compile prints a warning and the target still succeeds; slice 3 of
[plans/1573.md](../plans/1573.md) adds a `build-hsm-device` target without
the fallback and a CI job that runs it.

The release workflow's `build-binaries` matrix already cross-compiles
linux/arm64, standard and FIPS
([release-engineering/engineering.md](../release-engineering/engineering.md),
§build-binaries). The device build uses the Go standard library FIPS module
as every xkmsd build does; the row adds no cryptographic code.

## Tests

| Test | Package | State |
|---|---|---|
| `TestHSMDeviceNode_ServiceAPIOverMTLS`: the bound peer creates an ECDSA P-256 key, signs and verifies over the REST service API | `pkg/server` | passes (default and `GODEBUG=fips140=on`) |
| `TestHSMDeviceNode_RefusesPeerWithoutCertificate` | `pkg/server` | passes |
| `TestHSMDeviceNode_RefusesCertificateOfUnknownCA` | `pkg/server` | passes |
| `TestHSMDeviceNode_PeerCertificateAloneGrantsNoKeyAccess`: a peer of the configured client CA bound to no go-qrdb user is refused sign and read of the node's key | `pkg/server` | passes |
| `make build-hsm-device` in CI, and the four tests above under arm64 emulation | `Makefile`, CI | owed, slice 3 |
| `TestHSMDeviceHardware_ServiceAPIOverMTLS` (`hsm_device_hardware` tag, on the board) | `pkg/server` | blocked on trusted-imx95#24 and go-trusted-platform provisioning |

The row is marked shipped only after the hardware run.

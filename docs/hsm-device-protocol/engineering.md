# HSM Device Protocol — Engineering

> **Status: NORMATIVE** · Feature: `hsm-device-protocol` · Repo: `go-xkms` · Last verified: 2026-12-09

## Device node configuration

A device node is configured as any xkmsd that requires client
certificates (`pkg/config/config.go:405-406`):

```yaml
tls:
  enabled: true
  client_auth: require_and_verify
  client_cas:
    - /etc/xkms/device-clients-ca.pem
```

- `client_auth: require_and_verify` maps to
  `tls.RequireAndVerifyClientCert` on both listener builders
  (`pkg/server/server.go:3612-3614`, `pkg/server/unified_tls.go:143-146`).
  `pkg/config/tls.go:99-112` maps `require` to `tls.RequireAnyClientCert`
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
(`Makefile:1052-1059`). That leg ends in `|| echo`, so a failed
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
| `TestHSMDeviceNode_ServiceAPIOverMTLS` | `pkg/server` | owed, slice 2 |
| `TestHSMDeviceNode_RefusesPeerWithoutCertificate` | `pkg/server` | owed, slice 2 |
| `TestHSMDeviceNode_RefusesCertificateOfUnknownCA` | `pkg/server` | owed, slice 2 |
| `TestHSMDeviceNode_TenantFromPeerCertificate` | `pkg/server` | owed, slice 2 |
| `make build-hsm-device` in CI, and the four tests above under arm64 emulation | `Makefile`, CI | owed, slice 3 |
| `TestHSMDeviceHardware_ServiceAPIOverMTLS` (`hsm_device_hardware` tag, on the board) | `pkg/server` | blocked on trusted-imx95#24 and go-trusted-platform provisioning |

The row is marked shipped only after the hardware run.

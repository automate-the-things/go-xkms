# HSM Device Protocol — Architecture

> **Status: NORMATIVE** · Feature: `hsm-device-protocol` · Repo: `go-xkms` · Last verified: 2026-12-27

The contract is the SPEC row `hsm-device-protocol` ([SPEC.md](../SPEC.md)),
issue #1573. The build plan is
[plans/1573.md](../plans/1573.md).

## The model: an HSM device is a go-xkms node

- xkmsd runs in the device's Linux portion. The NXP FRDM-IMX95-PRO is the
  first device.
- xkmsd and the device speak the existing go-xkms service API over mTLS.
  There is no second wire protocol and no device-only subset of the API.
- The same holds for a direct-attached HSM and for a network HSM over 10G
  or 1G: the link changes, the protocol does not.
- Third-party network HSMs that are not go-xkms nodes are not this row.
  They are reached through KMIP: rows `kmip-backend` and `kmip-server`.

## What go-xkms provides

Nothing device-specific. The device node is an ordinary xkmsd:

- The TLS listener and its client certificate mode come from the `tls`
  section of the xkmsd configuration: `client_auth` and `client_cas`
  (`pkg/config/config.go:428-429`). `require_and_verify` (and its alias
  `require`) sets `tls.RequireAndVerifyClientCert` on the listener
  (`buildTLSConfig`, `pkg/server/server.go:4393-4394`;
  `parseClientAuthMode`, `pkg/server/unified_tls.go:145-148`).
- The client CAs the listener trusts are `tls.ca_file`, `tls.client_cas`
  and the init ceremony root bundle (`configuredClientCAs`,
  `pkg/server/tls_pool.go:86`).
- The tenant of an mTLS peer is resolved by go-qrdb,
  `qrdbsdk.TenantFromClientCert` (the SPIFFE SAN and the first subject OU must name the same tenant),
  called by `certIdentity` (`pkg/auth/mtls.go:288-289`); a peer bound to a
  go-qrdb user is identified by its SPKI thumbprint (`userIdentity`,
  `pkg/auth/mtls.go:238`). Every call is then decided by `auth.Authorizer`
  (`pkg/auth/authorize.go:39`), as on every other transport.
- The headless build: the `noui` tag drops the embedded web console
  (`TestUI_NoUIBuildServesNoConsole`,
  `pkg/api/rest/server_ui_embed_noui_test.go:28`).

## What go-xkms does not do

- Nothing for the device firmware, secure world or secure key handling.
  trusted-imx95 implements the device side (seam trusted-imx95#24).
- No provisioning or attestation of the device. go-trusted-platform
  provisions and attests the device; it reaches go-xkms only through
  go-quicbaas.
- No key backend for the device's secure key handling: that is its own row.

## Seams

| Seam | Side | What crosses it |
|---|---|---|
| trusted-imx95#24 | provides | the device's Linux portion that runs xkmsd, and its secure key handling |
| go-trusted-platform | provides | the device node's mTLS certificate (provisioning) and its attestation |
| `kmip-backend`, `kmip-server` | sibling rows | third-party HSMs that are not go-xkms nodes |
| `hsm-self-defence` | consumes | this row: the responses run on the device node |
| `ele-cross-domain-lock` | consumes | this row |

## Planned

- A host xkmsd uses a device node's keys through a key backend, `hsmdevice`,
  that calls the device node's service API over mutual TLS
  ([plans/1573.md](../plans/1573.md), slice 2).
- The device node's address is configuration, for a network and a
  direct-attached device alike. There is no discovery.
- The device node's certificate comes from go-trusted-platform row
  `hsm-device-lifecycle` (automate-the-things/go-trusted-platform#886).

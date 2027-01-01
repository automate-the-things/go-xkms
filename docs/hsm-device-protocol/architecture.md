# HSM Device Protocol — Architecture

> **Status: NORMATIVE** · Feature: `hsm-device-protocol` · Repo: `go-xkms` · Last verified: 2026-12-27

The contract is the SPEC row `hsm-device-protocol` ([SPEC.md](../SPEC.md)),
issue #1573. The build plan is
[plans/1573.md](../plans/1573.md).

## The model: an HSM device is a go-xkms node

- xkmsd runs in the device's Linux portion. The NXP FRDM-IMX95-PRO is the
  first device.
- A host's go-xkms uses the device's keys by KMIP, the OASIS standard, over
  mutual TLS 1.3 (the project owner's decision, company ruling 2431). The
  device serves it (row `kmip-server`), and the host names the device as a key
  store of its KMIP key backend (row `kmip-backend`). There is no protocol of
  this project for it.
- The same holds over a network, 10G or 1G, and over USB: the link changes, the
  protocol does not. On USB no network interface is made on either side.
- An HSM of another maker that serves KMIP is used through the same backend.
- KMIP carries keys. The device is administered by go-xkms's own API (the project
  owner's decision, company ruling 2433). On a device with no network port open
  it is a second service on the USB link, on its own stream and with its own
  administrator certificates: the attached server's key certificate administers
  nothing. An administrator's connection can pass through the attached server,
  which can block it and can neither read nor change it.

## What go-xkms provides

The USB link with its two services, the relay on the attached server and the hand-over
of an image update ([plans/1573.md](../plans/1573.md), slices 2 to 6), and nothing
else that is specific to a device. The device node is an ordinary
xkmsd:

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
| `kmip-server`, `kmip-backend` | consumes | the protocol: served by the device, spoken by the host |
| `hsm-self-defence` | consumes | this row: the responses run on the device node |
| `ele-cross-domain-lock` | consumes | this row |

## Open

None.

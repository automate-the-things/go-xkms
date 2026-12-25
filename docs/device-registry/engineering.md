# Device registry — Engineering Contract

> **Status: NORMATIVE** · Feature: `device-registry` · Repo: `go-xkms` · Last verified: 2026-12-23
> The detail behind the `device-registry` row of [SPEC.md](../SPEC.md); the design is [architecture.md](architecture.md).

## device-registry

### Local mode

`PhoneService.Connect` (`go-xkey/pkg/gui/services/phone_service.go:1160`) refuses a name with no `pairing.PairedDevice` record (`go-xkey/pkg/pairing/device.go:39`) and pins the session to the record's Noise key (`:1206`, `:1242`); a session with no pinned key is refused (`go-xkey/pkg/phone/phone.go:375`).

Tests: `TestPhoneService_Connect_DeviceNotFound` (`go-xkey/pkg/gui/services/phone_service_test.go:364`), `TestTCPPairingServer_RemoteKeyMismatchAbortsHandshake` (`go-xkey/pkg/phone/tcp_e2e_test.go:256`), `TestNewPhoneKeyBackendWithTransport_UntrustedDeviceClosesTransport` (`go-xkey/pkg/phone/phone_error_paths_test.go:80`).

### Backend mode

`devicereg.Registry` (`pkg/devicereg/registry.go:119`) keys every record by tenant (`tenantPrefix`, `:253`); `Pair` (`:156`) and `Revoke` (`:217`) are the authority's writes.

The verifier: `Server.RegisterPhoneBackend` (`pkg/server/backend_phone.go:82`) accepts a phone only through `checkPhoneDevice` (`:203`), called at registration (`:152`, via `registryGuardedSender.check`, `:188`) and again on every request (`SendRequest`, `:193`); it refuses a phone whose record (`backends.phone.tenant`/`device_id`) is missing, revoked, or bound to an identity key other than its Noise static key, and an empty tenant, empty device id or non-X25519 identity key.

Tests: `TestRegisterPhoneBackend_RegistryRefusesDevice` (`pkg/server/backend_phone_test.go:178`; unpaired, wrong key, other tenant, revoked, empty tenant, empty device id, non-X25519 key), `TestRegisterPhoneBackend_RefusesOtherPeer` (`:246`), `TestRegisterPhoneBackend_RevokeAfterRegister` (`:294`), `TestRegisterPhoneBackend_DatastoreRegistry` (`:320`), `TestTenantIsolation` (`pkg/devicereg/registry_test.go:369`), `TestEmptyTenantRefused` (`:390`), `TestRevoke` (`:318`).

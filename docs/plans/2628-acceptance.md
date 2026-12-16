# Acceptance: device-policy-source (#2628)

Judged on `row/2628-device-policy-source` after main was merged in.
xkey moved to its own repository (go-xkey, #2982): every `go-xkey/`
path below is in that repository.

Row text: xkey reads its device-share policy from the go-xkms backend in
remote mode and from its local store in embedded mode. The host applies
the stricter of its SO-sealed local policy (the `policy:` section) and the
go-xkms policy, which it caches signed for offline use.

## Items

1. The host applies the stricter of the SO-sealed local policy and the
   backend policy. MET.
   - `DeviceSharePolicy` (`go-xkey/pkg/config/device_share_policy.go:29`),
     read from a sealed section by `VerifiedPolicy.DeviceSharePolicy`
     (`:44`), merged by `Stricter` (`:70`). The backend caps the host's
     answer through `CapUnattestablePairing` (`:83`), `CapSecretExport`
     (`:89`) and `CapApplicationPolicy` (`:97`).
   - CLI: `loadPairingAttestationTrust`, `allowUnattestablePairing`,
     `allowPhoneSyncExport` and the seam `backendDeviceSharePolicy`
     (`go-xkey/cmd/xkey/cmd/device_pairing_policy_shared.go:122`, `:216`,
     `:246`, `:268`), used by `xkey device pair`
     (`device_pair.go:204`), `listen` (`device_listen.go:123`) and
     `relay` (`device_relay.go:105`).
   - GUI: `PhoneService.allowUnattestablePairing` and
     `ResolvedApplicationPolicy`
     (`go-xkey/pkg/gui/services/phone_service.go:991`, `:2341`).
   - Tests: `go-xkey/pkg/config/device_share_policy_test.go:34`, `:63`,
     `:85`, `:238`; `device_share_policy_cap_test.go:26`, `:41`;
     `TestDeviceShareDecisions_BackendPolicyTakesTheStricterAnswer`
     (`go-xkey/cmd/xkey/cmd/device_pair_trust_test.go:96`);
     `TestPhoneService_BackendDeviceSharePolicyCapsThePairingDecisions`
     (`go-xkey/pkg/gui/services/phone_service_backend_policy_test.go:37`).
2. The host caches the backend policy signed for offline use. MET.
   - `DeviceSharePolicyStatement` and `SignedDeviceSharePolicy`
     (`go-xkey/pkg/config/device_share_policy_cache.go:35`, `:46`), verified
     on save and on every load (`:96`, `:124`), never rolled back to an
     older statement.
   - The trust anchor `device_share_policy_key` and
     `device_share_policy_tenant` (`PolicySection.DeviceSharePolicyAnchor`,
     `go-xkey/pkg/config/device_share_policy_source.go:29`);
     `ResolveBackendDeviceSharePolicy` (`:60`) fails closed with
     `ErrDeviceSharePolicyUnavailable`.
   - Tests: `go-xkey/pkg/config/device_share_policy_cache_test.go:60`, `:78`,
     `:87`, `:130`, `:151`; `device_share_policy_source_test.go:28`,
     `:34`, `:71`; `TestBackendDeviceSharePolicy_ReadsTheAnchoredCache`
     (`go-xkey/cmd/xkey/cmd/device_share_backend_test.go:33`).
3. xkey reads the policy from the go-xkms backend in remote mode. UNMET.
   - Host side done: `DeviceSharePolicySource` and
     `RefreshDeviceSharePolicyCache`
     (`go-xkey/pkg/config/device_share_policy_source.go:77`, `:90`); the GUI
     refreshes on every connect (`App.refreshDeviceSharePolicyOnConnect`,
     `go-xkey/pkg/gui/device_share_policy.go:34`, called from
     `go-xkey/pkg/gui/app.go:2762`). Tests:
     `go-xkey/pkg/config/device_share_policy_refresh_test.go:48`,
     `TestApplyConnectionEvent_ConnectRefreshesTheBackendDeviceSharePolicy`
     (`go-xkey/pkg/gui/device_share_policy_test.go:48`).
   - Missing: go-xkms serves no policy. No tenant policy store, no
     Ed25519 signing key, no route on REST, QUIC or MCP and no SDK method
     `FetchDeviceSharePolicy`, so no real client implements the source.
     The #2617 plan (`docs/plans/2617.md`) defines `device:*` permissions
     and verbs only; its permission family is on main
     (`devicePermissions`, `pkg/apimodule/module_grants.go`), its verbs
     are not. Who builds the server side is an owner question.
   - The CLI (`xkey device pair`, `listen`, `relay`) reads the cache but
     does not refresh it; it can once the SDK method exists.
4. xkey reads the policy from its local store in embedded mode. UNMET.
   No embedded store keeps a device-share policy; it waits on the same
   server-side design (where the store keeps the policy and which key
   signs it).

ROW OPEN: items 3, 4 unmet.

## Owner question (blocks items 3 and 4)

- Blocks: go-xkms keeps no device-share policy. Row device-share-policy
  (#2617) put its `device:*` verbs on main (`DevicePair`, `DeviceRevoke`,
  `DeviceShare`, `DeviceUnshare`, `DeviceSync`,
  `pkg/xkms/servicer_devices.go`; routes and clients by #3147, #3163).
  Its plan ends with slice 5, which marks the row shipped. `DeviceSync`
  carries the device records only, with no policy document, no store
  and no signing key: the #2617 plan (slice 4 on its branch) leaves the
  document to this question. Embedded mode is the same go-xkms service in
  process (`xkmssdk.NewEmbedded`, `App.initLocalKeyStore`,
  `go-xkey/pkg/gui/app.go:1447`), so it needs the same server side.
- Options:
  - (a) #2617 is reopened, or followed up, to add the tenant policy
    document (stored per tenant beside `devicereg`), written under
    `device:share`, and this row adds
    its Ed25519 signing key, the read route on REST, QUIC and MCP, and
    the SDK method `FetchDeviceSharePolicy` on the remote and embedded
    clients.
  - (b) This row builds the document, the store, the key and the
    routes beside #2617's verbs, which are now on main.
  - (c) The row drops the backend source and keeps the SO-sealed policy
    with the anchored cache as shipped.
- Recommendation: (a). The policy is #2617's (the row text names it),
  and the signing key's custody is a security decision that belongs with
  the policy's writer.

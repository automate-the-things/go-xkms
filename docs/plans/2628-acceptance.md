# Acceptance: device-policy-source (#2628)

Row `docs/SPEC.md:175`, judged on main at 641922fa2 (slice #2701 merged).
The issue's own checklist could not be read from the lane (`gh` has no
credentials in the container), so the items below come from the row text
and `docs/plans/2628.md`; the coordinator should add any issue checklist
item missing here.

| # | Item (row clause) | State | Evidence |
|---|---|---|---|
| 1 | xkey reads its device-share policy from the go-xkms backend in remote mode. | UNMET | No go-xkms endpoint, `sdk/go` call or go-qrdb call serves a device-share policy value: outside `xkey/` no Go code names one. The device-share-policy row (`docs/SPEC.md:90`, #2617) is planned and defines only the `device:*` permission family (`pkg/apimodule/module_grants.go:241`), not a policy document. |
| 2 | xkey reads it from its local store in embedded mode. | UNMET | The only device-share source xkey has is the SO-sealed `policy:` section (item 6). No embedded-mode store holds a device-share policy, and there is no remote/embedded switch to pick a source. |
| 3 | The host applies the stricter of its SO-sealed local policy and the go-xkms policy. | UNMET (merge function MET) | The merge exists: `DeviceSharePolicy.Stricter` `xkey/pkg/config/device_share_policy.go:70`, tested by `TestDeviceSharePolicy_StricterTakesTheNarrowerAnswer` `xkey/pkg/config/device_share_policy_test.go:84` and `TestDeviceSharePolicy_StricterNeverAllowsWhatEitherSideRefuses` `:238`. Nothing applies it: there is no go-xkms side (item 1). |
| 4 | The host caches the go-xkms policy signed, for offline use. | UNMET | Needs item 1's value and a backend signature over it; neither exists. |
| 5 | Ships: the device-share policy as one value. | MET | `DeviceSharePolicy` `xkey/pkg/config/device_share_policy.go:29`; `TestDeviceSharePolicy_FromSealedVerifiedPolicy` `xkey/pkg/config/device_share_policy_test.go:34`. |
| 6 | Ships: its SO-sealed local source, reading the device-share fields of a sealed, verified `policy:` section and reporting no SO policy for an unsealed one. | MET | `VerifiedPolicy.DeviceSharePolicy` `xkey/pkg/config/device_share_policy.go:44`; `TestDeviceSharePolicy_FromSealedVerifiedPolicy` `device_share_policy_test.go:34`, `TestDeviceSharePolicy_NoSOPolicyWithoutASealedSection` `:62`. |
| 7 | Ships: `Stricter` allows a permission only when both sides do and keeps only the applications and pinned digests both allow. | MET | `device_share_policy.go:70`, `intersectApplications` `:134`; tests `device_share_policy_test.go:84`, `:238`. |
| 8 | Routing pairing and phone sync through the merged policy. | UNMET | Pairing and phone sync still read the sealed section's fields directly, under its `lock_*` flags: `allowUnattestablePairing` `xkey/cmd/xkey/cmd/device_pairing_policy_shared.go:203` → `attestation.AllowUnattestablePairing` `xkey/pkg/attestation/policy.go:78`; `attestation.ResolveApplicationPolicy` `policy.go:119`; `allowPhoneSyncExport` `device_pairing_policy_shared.go:230` (callers `device_listen.go:123`, `device_relay.go:105`); GUI `PhoneService.allowUnattestablePairing` `xkey/pkg/gui/services/phone_service.go:987`. |

## Why items 1-4 and 8 stay open on this branch

- Items 1, 2 and 4 need a go-xkms device-share policy value and a call that
  serves it. The row names none and the lane may add no endpoint, so they
  wait on the device-share-policy row (#2617) shipping that value.
- Item 8 has nothing to merge until item 1 lands: with the SO side alone the
  stricter-of is the SO policy, which is what the enforcement points apply
  today. Routing them through `DeviceSharePolicy` now would also change
  behaviour: `DeviceSharePolicy` carries no `lock_*` flags, so a sealed but
  unlocked field, which today leaves the choice to the user, would start to
  bind. Whether an unlocked SO field takes part in the merge is an owner
  decision the row does not settle.

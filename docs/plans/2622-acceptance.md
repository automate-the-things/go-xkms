# Acceptance: kms-dek-lifecycle (#2622)

Row: `docs/SPEC.md:114` on main. Issue #2622 has no checklist; its acceptance is the row text. One item per clause, judged on main plus `row/2622-kms-dek-lifecycle-c1`. The pinned go-qrdb's `DEKClient` has one unnamed keyring per tenant, with Status, Rotate, Retire, Encrypt, Decrypt and Rewrap; named keys are on go-qrdb's main (row `dek-named-lifecycle`) and in no release yet. Line numbers are 1-based.

| # | Item (row clause) | State | Evidence |
|---|---|---|---|
| 1 | Named DEKs per tenant | UNMET | go-qrdb `DEKClient` keeps one unnamed keyring per tenant; no request type carries a name (`sdk/go/dek.go:22-52` aliases go-qrdb's types unchanged). Needs go-qrdb. |
| 2 | Create a DEK under a KEK | UNMET (KEK part MET) | No create call in go-qrdb `DEKClient`. The KEK go-xkms supplies is met, see item 9. A named create needs go-qrdb. |
| 3 | Get | MET for the unnamed keyring | `TenantDEKStatus` re-exported as `DEKClient` (`sdk/go/dek.go:22`, `DEKStatusResponse` `:49`); tests `TestDEKReexportsAreGoQRDBTypes`, `TestDEKMetadataCarriesNoKeyMaterial` (`sdk/go/dek_test.go:25`, `:86`). No get by name: item 1. |
| 4 | Rotate | MET for the unnamed keyring | `TenantDEKRotate` through `DEKClient` (`sdk/go/dek.go:22`); test `TestDEKClientAcceptsGoQRDBClient` (`sdk/go/dek_test.go:52`). |
| 5 | Rewrap | MET | `TenantDEKRewrap`, `DEKRewrapRequest` (`sdk/go/dek.go:43`); test `TestDEKRewrapReturnsNoPlaintext` (`sdk/go/dek_test.go:101`). |
| 6 | Disable | UNMET | go-qrdb `DEKClient` has no disable call. Needs go-qrdb. |
| 7 | Destroy | MET for a key version, UNMET for a named key | `TenantDEKRetire` destroys an old version's key (`DEKRetireRequest`, `sdk/go/dek.go:28`). Destroying a named key needs item 1. |
| 8 | SafetyReport counts them | MET | `XKMSService.SafetyReport` counts the caller's live versions (`pkg/xkms/servicer_keymgmt.go:672`); a caller without `dek:status` gets zero DEKs, not a refusal. Wired in xkmsd: `Server.wireDEKStatus` (`pkg/server/dek_status.go:22`). Wired in the embedded service: `EmbeddedServiceConfig.DEKs` (`sdk/go/embedded.go:57`). Tests: `pkg/xkms/servicer_keymgmt_test.go:475`, `:500`, `:513`, `:525`; `pkg/server/dek_status_test.go:29`, `:43`; `sdk/go/embedded_dek_test.go:40`, `:65`. |
| 9 | go-xkms supplies the KEK | MET (wiring); new versions not yet on it | `xkms.KeyWrapProvider` wraps under the key-service key named by its key reference (`pkg/xkms/keywrap.go`, `NewKeyWrapProvider` `:79`). xkmsd registers it on its node through `WithKeyWrapProvider` (`pkg/server/keywrap.go:29`) and binds it (`:36`). Tests: `pkg/xkms/keywrap_test.go:48`, `:66`, `:100`, `:122`; `TestKeyWrap_NodeBackupWrapsUnderTheXKMSKEK` (`pkg/server/keywrap_test.go:69`). Open: xkmsd passes the node options that name the provider and the tenant's KEK (docs/plans/2622.md, slices 1 and 2). |
| 10 | `GenerateDataKey` stays the unnamed one-shot call | MET | Unchanged by the row: `XKMSService.GenerateDataKey` (`pkg/xkms/servicer_cryptoutil.go:181`; the row cites `:184`, which is stale). |
| 11 | The named DEK lifecycle stays in go-qrdb `DEKClient`; go-xkms re-exports it in sdk/go | MET (re-export) | `sdk/go/dek.go:20-52`; test `TestDEKReexportsAreGoQRDBTypes` (`sdk/go/dek_test.go:25`). go-xkms adds no lifecycle of its own. |
| 12 | Seam: tenant scope | MET | DEK requests name no tenant, so go-qrdb answers for the caller's tenant (`TestDEKRequestsAreTenantScoped`, `sdk/go/dek_test.go:62`). The KEK applies the key service's tenant scope (`TestKeyWrapProvider_TenantScope`, `pkg/xkms/keywrap_test.go:100`). |
| 13 | Seam: go-qrdb DEKClient KEK hook | PARTIAL | The node-level hook exists and is used (item 9). go-qrdb's node options `WithDEKProviderID` and `WithDEKKeyRef` forward the keyring's provider and key reference; xkmsd passes them with slice 2 of docs/plans/2622.md. |

## Open

Items 1, 2, 6 and 7 (by name) wait for a go-qrdb release that carries row `dek-named-lifecycle` (docs/plans/2622.md, slice 3). Items 9 and 13 are slices 1 and 2 of that page and wait for nothing. The row stays `in progress`.

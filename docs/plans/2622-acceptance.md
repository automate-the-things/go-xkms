# Acceptance: kms-dek-lifecycle (#2622)

Row: `docs/SPEC.md:114` on main. Issue #2622 has no checklist; its acceptance is the row text. One item per clause, judged on main plus `row/2622-kms-dek-lifecycle-c1`. go-qrdb is pinned at v0.58.7-alpha (`go.mod:40-41`), the latest go-qrdb release. Its `DEKClient` is the same as v0.58.5-alpha: one unnamed keyring per tenant, with Status, Rotate, Retire, Encrypt, Decrypt and Rewrap. Line numbers are 1-based.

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
| 9 | go-xkms supplies the KEK | MET (wiring); new versions not yet on it | `xkms.KeyWrapProvider` wraps under the key-service key named by its key reference (`pkg/xkms/keywrap.go`, `NewKeyWrapProvider` `:79`). xkmsd registers it on its node through `WithKeyWrapProvider` (`pkg/server/keywrap.go:29`) and binds it (`:36`). Tests: `pkg/xkms/keywrap_test.go:48`, `:66`, `:100`, `:122`; `TestKeyWrap_NodeBackupWrapsUnderTheXKMSKEK` (`pkg/server/keywrap_test.go:69`). Open: go-qrdb's node builder does not pass a DEK provider ID, so new keyring versions stay on `software` (docs/plans/2622.md, later slices (1)). |
| 10 | `GenerateDataKey` stays the unnamed one-shot call | MET | Unchanged by the row: `XKMSService.GenerateDataKey` (`pkg/xkms/servicer_cryptoutil.go:181`; the row cites `:184`, which is stale). |
| 11 | The named DEK lifecycle stays in go-qrdb `DEKClient`; go-xkms re-exports it in sdk/go | MET (re-export) | `sdk/go/dek.go:20-52`; test `TestDEKReexportsAreGoQRDBTypes` (`sdk/go/dek_test.go:25`). go-xkms adds no lifecycle of its own. |
| 12 | Seam: tenant scope | MET | DEK requests name no tenant, so go-qrdb answers for the caller's tenant (`TestDEKRequestsAreTenantScoped`, `sdk/go/dek_test.go:62`). The KEK applies the key service's tenant scope (`TestKeyWrapProvider_TenantScope`, `pkg/xkms/keywrap_test.go:100`). |
| 13 | Seam: go-qrdb DEKClient KEK hook | PARTIAL | The node-level hook exists and is used (item 9). The DEK keyring's own provider-ID option is not forwarded by go-qrdb's node builder. Needs go-qrdb. |

## Open

Items 1, 2, 6 and 7 (by name) and 13 need go-qrdb: a named DEK keyring with create, get, disable and destroy, and the node builder forwarding a DEK provider ID and key ref. v0.58.7-alpha, the latest go-qrdb release, has neither, so this branch cannot meet them with existing SDK and go-qrdb calls. The row stays `in progress`.

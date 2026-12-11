# Acceptance: kms-dek-lifecycle (#2622)

Row: `docs/SPEC.md:112`, status in progress. Judged against main at
641922fa27ed13631df23a0172cea58f0ca6cb1f with go-qrdb v0.58.7-alpha (go.mod).
Merged slices: #2687.

Issue #2622's own checklist could not be read from this lane (no forge
credentials in the container); the items below are the row text's clauses.
The coordinator adds any checklist item the issue carries beyond them.

## go-qrdb v0.58.7-alpha `DEKClient`

`TenantDEKStatus`, `TenantDEKRotate`, `TenantDEKRetire`, `TenantDEKEncrypt`,
`TenantDEKDecrypt`, `TenantDEKRewrap`. Every request carries only `TenantID`
(empty = the caller's own tenant; any other tenant is refused, from the system
tenant too). It is ONE unnamed AES-256-GCM keyring per tenant: no DEK name, no
KEK parameter or hook, no disable. Named DEKs need the go-qrdb seams the row
names ("DEKClient KEK hook and tenant scope"); go-xkms cannot build them with
existing go-qrdb calls.

## Items

| # | Clause | Status | Evidence |
|---|--------|--------|----------|
| 1 | Named data-encryption keys per tenant | UNMET | go-qrdb `TenantDEKRequest` has no name; the keyring is one per tenant. Needs go-qrdb named DEKs. |
| 2 | Create a named DEK under a KEK | UNMET | No create call and no KEK parameter in go-qrdb `DEKClient`. Needs the go-qrdb KEK hook. |
| 3 | Get a named DEK | UNMET | Only `TenantDEKStatus` for the unnamed keyring (re-export `sdk/go/dek.go:22`, `DEKStatusResponse` `sdk/go/dek.go:49`). Named get needs item 1. |
| 4 | Rotate | UNMET as named; met for the unnamed keyring | `TenantDEKRotate` through the re-exported `DEKClient` (`sdk/go/dek.go:22`); test `sdk/go/dek_test.go:25`. Named rotate needs item 1. |
| 5 | Rewrap | UNMET as named; met for the unnamed keyring | `TenantDEKRewrap`, `DEKRewrapRequest`/`DEKRewrapResponse` (`sdk/go/dek.go:43`, `sdk/go/dek.go:46`); test `sdk/go/dek_test.go:25`. Named rewrap needs item 1. |
| 6 | Disable | UNMET | No disable call in go-qrdb `DEKClient`. Needs go-qrdb. |
| 7 | Destroy | UNMET as named; met per version for the unnamed keyring | `TenantDEKRetire` destroys an old version's key (`DEKRetireRequest` `sdk/go/dek.go:28`); test `sdk/go/dek_test.go:25`. Named destroy needs item 1. |
| 8 | SafetyReport counts them | MET in `pkg/xkms`; UNMET in xkmsd and the embedded service | `DEKStatusSource` `pkg/xkms/service.go:67-72`, `SetDEKStatusSource` `pkg/xkms/service.go:330`, `SafetyReport` `pkg/xkms/servicer_keymgmt.go:568` counts live versions at `:595`; `TotalDEKs` `pkg/api/transport/types_keymgmt.go:322-328`, gRPC `pkg/api/grpc/pbconv/keymgmt.go:350,364`. Tests `pkg/xkms/servicer_keymgmt_test.go:473` (counts live versions), `:498` (status error fails the report), `:508` (no source = 0). Nothing calls `SetDEKStatusSource` outside tests, so a running xkmsd reports 0. See "Wiring" below. |
| 9 | `GenerateDataKey` stays the unnamed one-shot call | MET | `pkg/xkms/servicer_cryptoutil.go:181` (the row's `:184` cite is 3 lines stale); tests `pkg/xkms/servicer_cryptoutil_test.go:162`, `:192`. |
| 10 | The named DEK lifecycle stays in go-qrdb `DEKClient` | MET | go-xkms keeps no DEK store; `sdk/go/dek.go:22` is a type alias of go-qrdb `transport.DEKClient`. |
| 11 | go-xkms re-exports it in sdk/go | MET | `sdk/go/dek.go:20-52` (client and every request/response type as aliases); test `sdk/go/dek_test.go:25`. |
| 12 | go-xkms supplies the KEK | UNMET | No KEK hook in go-qrdb `DEKClient` to supply one to. Needs the go-qrdb KEK hook. |

## Wiring (item 8)

Both datastore modes hand xkmsd a go-qrdb `*sdk.Client` (`pkg/datastore/datastore.go:70`),
whose `DEK()` satisfies `DEKStatusSource`. This lane did not wire it, because of
the row's "tenant scope" seam. Over the remote transports a go-qrdb DEK call
acts for the transport's authenticated principal (xkmsd's datastore identity),
not the KMS caller. An empty `TenantDEKRequest` would then count the wrong
tenant's keyring, and naming the caller's tenant is refused (from the system
tenant too). Any refusal fails the whole SafetyReport (test `:498`), so wiring
it before go-qrdb settles tenant scope would break SafetyReport in a running
xkmsd. The wiring waits on that seam.

## Result

ROW OPEN: items 1, 2, 3, 6 and 12 are unmet; items 4, 5 and 7 are met only for
the tenant's unnamed keyring; item 8 is met in `pkg/xkms` but not wired into
xkmsd. Everything left needs go-qrdb: named DEKs, a `DEKClient` KEK hook, a
disable call, and a tenant-scope rule for DEK calls go-xkms makes on behalf of
its callers. go-xkms cannot close any of them with existing go-qrdb calls.

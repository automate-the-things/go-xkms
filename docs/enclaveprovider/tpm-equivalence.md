# TPM equivalence: go-xkms enclave provider vs go-enclave `backends/tpm`

> **Status: NORMATIVE** · Feature: `confidential-vm-provider` · Repo: `go-xkms` · Last verified: 2026-12-25 at commit `64db9343c1`

This proof is PARTIAL: row 28 is a GAP. It compares go-enclave's `backends/tpm`
module with [`pkg/enclaveprovider/tpm`](../../pkg/enclaveprovider/tpm/protector.go),
the provider its `Open` returns. go-enclave keeps its module until no row here is
a GAP.

What is left:

- **Row 28.** `TestOpen_UnsupportedPlatform` is built only off Linux, and no CI
  job runs it. The row stays a GAP until the test has run on such a system.
- **Row 1.** No test opens a blob that go-enclave's own module sealed.
- **The result.** go-enclave issue #264 is still to be told what this proof found.

What was compared is this repository's code and tests against the behaviour the
[inventory](#inventory) lists for go-enclave. go-enclave's source was not
re-read for this document. The inventory's go-enclave line numbers do not all
match this code, so it may describe another version of the module than the one
that moved here. A behaviour of go-enclave that the inventory does not list is
not compared.

## Import path

The replacement is `github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/tpm`. It
is a package of the go-xkms root module, not a module of its own, and no other
package imports it by default.

## Construction

[`tpm.Open(path, opts...)`](../../pkg/enclaveprovider/tpm/protector.go)
(protector.go:101) returns a `*tpm.KeyProtector`, which is an
`enclave.KeyProtector` for `enclave.ModePerOperation` only.

- `path` is a TPM device file. An empty path is `/dev/tpmrm0`, the kernel's
  resource manager. `unix:<path>` and `tcp:<host:port>` name a TPM simulator's
  command socket (row 27).
- `tpm.WithRetry(attempts, backoff)` (protector.go:90) is the one option (row 14).
- The device stays open until `Close` (rows 19 and 23).
- `Open` works on Linux only (row 28).

```go
tp, err := tpm.Open("") // /dev/tpmrm0
if err != nil {
	return err
}
defer tp.Close()
sealer, err := enclave.NewSealer(enclave.WithKeyProtector(tp))
```

[`TestProviderConformance_OnSWTPM`](../../pkg/enclaveprovider/tpm/conformance_swtpm_test.go)
runs go-enclave's provider suite over what `Open` returns.

## Design differences that are not gaps

None is known between the two TPM providers: the parent's label, the key sizes
and the verdict on a refused TPM2_Unseal are as the inventory lists them (rows 6,
10 and 13).

go-xkms has a second provider,
[`enclaveprovider.NewKeyProtector`](../../pkg/enclaveprovider/provider.go)
(provider.go:50), over any `types.Sealer`, `pkg/tpm2` among them. It is not the
replacement for go-enclave's module, and no row describes it. It differs by
design:

- **Parent binding.** `pkg/tpm2` seals under a persistent SRK, not under a
  transient primary bound to a label. The purpose is bound by an AAD sealed with
  the secret (`bindSealAAD`, pkg/tpm2/sealed_data_authentication.go:118) and by a
  tag over the envelope (`envelopeTag`, pkg/enclaveprovider/envelope.go:241).
- **Key size.** It protects keys of `enclave.RootKeyBytes` only; any other length
  is `ErrInvalidKeyLength` (provider.go:67).
- **Unseal authorization failures.** `pkg/tpm2` does not report BAD_AUTH,
  AUTH_FAIL or POLICY_FAIL on TPM2_Unseal as sealed-data authentication: its
  objects carry the caller's UserAuth or a PCR policy, so these codes say that
  the environment changed, not that the blob was forged
  (`classifyUnsealError`, pkg/tpm2/sealed_data_authentication.go:223).

## Inventory

The go-enclave columns are a list made from go-enclave's source and handed to
this repository; they were not checked against that source here. The go-xkms
columns are from code read and tests run on this branch. Every go-xkms test
cited passed under the gates in the last line, except the one row 28 names as
not run.

| # | go-enclave item (backends/tpm file:line) | go-enclave test | go-xkms code (file:line) | go-xkms test (name, file) | status | reason |
|---|---|---|---|---|---|---|
| 1 | Blob format: tpmBlobVersion=1 blob.go:12, label blob.go:26, encodeBlob blob.go:89 | TestBlob_RoundTrip blob_test.go:50 | tpmBlobVersion blob.go:12, label blob.go:26, encodeBlob blob.go:90 | TestBlob_RoundTrip blob_test.go:62; TestBlob_EncodeRefusesOverLongField :87; TestEnclaveBlobGolden_TPMReadsAndFramesTheCommittedBlob blob_golden_test.go:96 | EQUIVALENT | version byte 1, then the public and the private area, each behind a 16-bit size; a committed blob pins the framing byte for byte. That blob was framed here, not sealed by go-enclave: no test opens a blob go-enclave made |
| 2 | parseBlob refusals (bad version, size past end, trailing bytes, private > maxPrivateBytes=254) blob.go:103, sized blob.go:129, maxPrivateBytes blob.go:22 | TestBlob_Truncation :83, TestBlob_Refused :93, TestBlob_PrivateAtBound :118, TestSized blob_fields_test.go:13 | parseBlob blob.go:108, sized blob.go:134, maxPrivateBytes blob.go:22 | TestBlob_Truncation blob_test.go:118; TestBlob_Refused :128; TestBlob_PrivateAtBound :153; TestSized blob_fields_test.go:13; TestKeySizeBounds_OnSWTPM conformance_swtpm_test.go:300 | EQUIVALENT | every truncation, another version, a size past the end, trailing bytes and a private area over 254 bytes are refused as ErrSealedAuthentication; 254 bytes, the size the TPM makes for a 128-byte key, are accepted |
| 3 | checkPublic: KeyedHash type, 32-byte unique, exact template blob.go:142 | TestCheckPublic blob_fields_test.go:48, TestBlob_TemplateFieldChanged :129 | checkPublic blob.go:147 | TestCheckPublic blob_fields_test.go:48; TestBlob_TemplateFieldChanged blob_test.go:164 | EQUIVALENT | another type, a unique that is not 32 bytes and any other change to the template are refused before the device |
| 4 | parseBlob aliases and never writes the blob | TestBlob_ParseDoesNotWriteTheBlob blob_test.go:72 | parseBlob blob.go:108 | TestBlob_ParseDoesNotWriteTheBlob blob_test.go:107; FuzzParseBlob blob_fuzz_test.go:28 | EQUIVALENT | both areas are the blob's own bytes at their offsets, and the blob is unchanged; the fuzz target checks both |
| 5 | Fuzzed blob parser | FuzzParseBlob blob_fuzz_test.go:28 | parseBlob blob.go:108 | FuzzParseBlob blob_fuzz_test.go:28 | EQUIVALENT | no panic, a refusal matches ErrSealedAuthentication, and an accepted blob is the framing of its two areas; 30 s of fuzzing found nothing |
| 6 | Label-bound parent: parentTemplate unique.x = SHA-256(label) blob.go:30 | TestBlob_ParentTemplateBindsTheLabel blob_test.go:166 | parentTemplate blob.go:30, storageTemplate blob.go:37 | TestBlob_ParentTemplatePinsTheLabel blob_test.go:222; TestBlob_ParentTemplateBindsTheLabel :201; TestProviderConformance_OnSWTPM conformance_swtpm_test.go:50 | EQUIVALENT | unique.x is the SHA-256 of the label, pinned as a constant; a key sealed under the same template without the label is refused by the TPM (the suite's Forge) |
| 7 | Sealed object attributes FixedTPM/FixedParent/UserWithAuth/NoDA, sealedTemplate blob.go:70 | TestBlob_TemplateFieldChanged :129 | sealedTemplate blob.go:70, checkPublic blob.go:147 | TestBlob_TemplateFieldChanged blob_test.go:164; TestEnclaveBlobGolden_TPMReadsAndFramesTheCommittedBlob blob_golden_test.go:96; TestProviderConformance_OnSWTPM conformance_swtpm_test.go:50 | EQUIVALENT | FixedTPM, FixedParent, UserWithAuth and NoDA are set; with NoDA taken out of the template the first two tests fail; Unprotect accepts what the TPM returned only if it is this template |
| 8 | Ended ctx refused before any device work protector.go:131/177 | TestKeyProtector_RefusesBeforeDeviceWork protector_test.go:742 | Protect protector.go:136, Unprotect protector.go:185 | TestProtector_RefusesBeforeDeviceWork protector_test.go:742 | EQUIVALENT | both calls return the context's error and the device sees no command |
| 9 | Malformed blob refused before the device (parseBlob first in Unprotect) protector.go:177 | TestKeyProtector_RefusesBeforeDeviceWork :742 | Unprotect protector.go:188 | TestProtector_RefusesBeforeDeviceWork protector_test.go:742 | EQUIVALENT | bad framing and a private area over the bound are refused, and the device sees no command |
| 10 | Key size 1..128 bytes, KeySizeError errors.go:90-104, maxKeyBytes blob.go:15 | TestKeyProtector_RefusesBeforeDeviceWork :742 (empty/129) | Protect protector.go:139, KeySizeError errors.go:93, maxKeyBytes blob.go:15 | TestProtector_RefusesBeforeDeviceWork protector_test.go:742; TestKeySizeBounds_OnSWTPM conformance_swtpm_test.go:300 | EQUIVALENT | 0 and 129 bytes are refused as ErrKeySize before the device; keys of 1 and 128 bytes seal and open |
| 11 | Length mismatch is authentication; key written only on success, last | TestKeyProtector_LengthMismatchIsAuthentication protector_test.go:793 | Unprotect protector.go:220 (length), :223 (the write) | TestProtector_LengthMismatchIsAuthentication protector_test.go:839; TestProtector_FlushFailsAfterUnseal :383 | EQUIVALENT | another length is ErrSealedAuthentication with key unwritten and no handle left; key is written last, so a failed flush leaves it as it was |
| 12 | Tampered or foreign blob is ErrSealedAuthentication: authError errors.go:115, classify Load errors.go:179 | TestErrorContract_Sentinels errors_contract_test.go:172; TestMapResult errors_test.go:32; TestProviderConformance_OnSWTPM conformance_swtpm_test.go:50 | classify errors.go:179, authError errors.go:115, checkPublic blob.go:147 | TestMapResult errors_test.go:32; TestCheckPublic blob_fields_test.go:48; TestProviderConformance_OnSWTPM conformance_swtpm_test.go:50 | EQUIVALENT | TPM_RC_INTEGRITY and a refused parameter 1 or 2 of TPM2_Load are ErrSealedAuthentication and nothing else; on swtpm the TPM refuses a blob sealed under another parent |
| 13 | Unseal BAD_AUTH/AUTH_FAIL/POLICY_FAIL classified as authentication, classify errors.go:179 | TestMapResult errors_test.go:32 | classify errors.go:205 | TestMapResult errors_test.go:32 | EQUIVALENT | BAD_AUTH, AUTH_FAIL and POLICY_FAIL on TPM2_Unseal are authentication; the same codes on another command are the provider's failure |
| 14 | RETRY/YIELDED/TESTING retried, LOCKOUT a failure: WithRetry protector.go:90, call.do :324, defaults :27-30 | TestKeyProtector_Retry protector_test.go:823 | WithRetry protector.go:90, call.do :331, defaults :28-29 | TestProtector_BackoffDoubles backoff_test.go:37; TestProtector_ContextEndsDuringBackoff :57; TestProtector_Retry protector_test.go:869; TestProtector_RetryOnUnprotect :890; TestRetryOnUnprotect_OnSWTPM conformance_swtpm_test.go:266; TestMapResult errors_test.go:32 | EQUIVALENT | RETRY, YIELDED and TESTING are sent again, five attempts with waits of 20, 40, 80 and 160 ms (the test fails on a constant wait); LOCKOUT is a failure at once |
| 15 | Locked transients: key in and out in mlock + MADV_DONTDUMP + MADV_DONTFORK memory, wiped then freed: lockedAllocator transport_linux.go:90-135, free protector.go:307 | TestLockedAllocator_ExcludesFromDumpAndFork alloc_linux_test.go:22, _FailsClosedWhenAnExclusionIsRefused :43, _TransientNotInForkedChild :112, TestLockedAllocator_Free transport_linux_test.go:234 | lockedAllocator transport_linux.go:90, alloc :97, free :123; KeyProtector.free protector.go:314 | TestLockedAllocator_ExcludesFromDumpAndFork alloc_linux_test.go:22; TestLockedAllocator_FailsClosedWhenAnExclusionIsRefused :43; TestLockedAllocator_TransientNotInForkedChild :112; TestLockedAllocator_Free transport_linux_test.go:234; TestProtector_CancelMidCommand protector_test.go:323 | EQUIVALENT | the kernel's flags show the mapping locked, out of dumps and out of children; a refused exclusion fails the call; each transient is wiped before it is freed, also after a cancel |
| 16 | No plaintext copy left in process memory: hand-marshalled TPM2_Create/TPM2_Unseal in locked buffers unseal.go:15-108 | TestTPMDevice_UnsealLeavesNoCopy residue_linux_test.go:291, _CreateLeavesNoCopy :311 | tpmDevice.create unseal.go:33, tpmDevice.unseal unseal.go:79, tpmDevice.execute unseal.go:108 | TestTPMDevice_UnsealLeavesNoCopy residue_linux_test.go:315; TestTPMDevice_CreateLeavesNoCopy :335 | EQUIVALENT | after each command the process's readable anonymous and writable mappings are searched for the key, and no copy is found; mappings of 1 GiB or more are not searched |
| 17 | No handle residue: cleanup flushes every held handle newest-first protector.go:408 | TestReclaimAfterInterrupt_OnSWTPM conformance_swtpm_test.go:185; TestKeyProtector_CancelMidCommand protector_test.go:323 (no loaded handles) | call.cleanup protector.go:415 | TestReclaimAfterInterrupt_OnSWTPM conformance_swtpm_test.go:185; TestProtector_CancelMidCommand protector_test.go:323 | EQUIVALENT | handles are flushed newest first; after 40 interrupted calls swtpm holds as many transient objects and sessions as before them |
| 18 | Cancellation between commands: ctx error returned, key untouched, transients wiped and flushed: protect protector.go:142, call.do :324 | TestKeyProtector_CancelMidCommand protector_test.go:323 | call.do protector.go:331, Protect's and Unprotect's result :166 and :213, call.cleanup :415 | TestProtector_CancelMidCommand protector_test.go:323 | EQUIVALENT | a cancel in any command of either sequence returns context.Canceled, only flushes follow, key is untouched, the transients are wiped and no handle is left |
| 19 | Interrupt of an in-flight command on a silent TPM; Close interrupts a stuck call: send via context.AfterFunc protector.go:634, interrupt :674, reopen :684, Close :234 | TestKeyProtector_ContextEndsOnSilentTPM cancel_linux_test.go:118, _CloseInterruptsStuckCall :154 | streamTransport.send protector.go:641, interrupt :681, reopen :691, Close :241 | TestKeyProtector_ContextEndsOnSilentTPM cancel_linux_test.go:118; TestKeyProtector_CloseInterruptsStuckCall :154; TestStreamWithoutDeadlines_FinishesItsCommandFirst no_deadline_test.go:33 | EQUIVALENT | shown on a socket: the end of the context and Close both end a call on a TPM that never answers. Limit: a device file without deadlines finishes its command first, and neither the context nor Close returns the call before then; the third test pins that. No test here runs on a kernel TPM device |
| 20 | A refused flush fails the call; handle kept in p.left and flushed by the next call: cleanup protector.go:408, flushLeft :457 | TestKeyProtector_FlushFailsAfterUnseal protector_test.go:383, _FlushLostAfterUnseal :482, _ReclaimAfterLostResponse :530 | call.cleanup protector.go:415, flushLeft :464, closeLeft :265 | TestProtector_FlushFailsAfterUnseal protector_test.go:383; TestProtector_FlushLostAfterUnseal :482; TestProtector_ReclaimAfterLostResponse :530 | EQUIVALENT | a refused or lost flush fails the call with key unwritten; the next call, or Close, flushes the kept handle first and leaves a handle the provider did not make |
| 21 | Handle baseline and reclaim: begin recover.go:28, reclaim :46, listType :128, maxListedHandles :24 | TestListType response_test.go:220, TestBeginBaselineKeepsHandles :393, FuzzListType :560 | call.begin recover.go:28, reclaim :46, listType :128, maxListedHandles :24 | TestListType response_test.go:220; TestBeginBaselineKeepsHandles :393; FuzzListType :560; TestReclaimAfterInterrupt_OnSWTPM conformance_swtpm_test.go:185 | EQUIVALENT | at most 256 handles of a type are listed, over several pages; a listing out of order or without progress is refused, so no handle found before the call is taken for the call's own. Handles past the 256th are not listed |
| 22 | Calls serialized by a one-slot semaphore; a waiting call honours ctx: KeyProtector protector.go:53, acquire :273 | TestKeyProtector_WaitingCallHonorsContext protector_test.go:809 | KeyProtector.sem protector.go:56, acquire :280 | TestProtector_ConcurrentCallsAreSerialized serialize_test.go:173; TestProtector_ConcurrentCallsShareOneStream :293; TestProtector_WaitingCallHonorsContext protector_test.go:855 | EQUIVALENT | concurrent Protect and Unprotect calls reach the device as whole command sequences, one after the other: while one call's command is held, a second call sends nothing (the first test fails with a two-slot semaphore); a waiting call returns its context's error and sends nothing. Health takes no part in this (row 24) |
| 23 | Call after Close refused (ErrClosed errors.go:111); second Close nil: Close protector.go:234 | TestKeyProtector_CloseRefusesQueuedCall cancel_linux_test.go:187, _CloseAndHealth protector_test.go:840 | Close protector.go:241, acquire :284, ErrClosed errors.go:111 | TestKeyProtector_CloseRefusesQueuedCall cancel_linux_test.go:187; TestProtector_CloseAndHealth protector_test.go:947 | EQUIVALENT | a call queued when Close starts and a call after Close return ErrClosed; a second Close returns nil |
| 24 | Health returns nil protector.go:221 | TestKeyProtector_CloseAndHealth :840 | Health protector.go:228 | TestProtector_CloseAndHealth protector_test.go:947; TestProtector_HealthDoesNotWaitForTheDevice serialize_test.go:239 | EQUIVALENT | Health returns nil, sends nothing and does not wait for a call in progress; it says nothing about the TPM's state |
| 25 | Salted session with AES-128 parameter encryption: parentAndSession protector.go:381 | TestProviderConformance_OnSWTPM :50 | parentAndSession protector.go:388, startSession :557 | TestSessionProtectsTheKey_OnSWTPM session_swtpm_test.go:82 | EQUIVALENT | on the wire each call starts one session, salted to the transient parent, with AES-128-CFB, and the key crosses in the clear in neither direction; the test fails when the salt is dropped and when the parameter encryption is |
| 26 | Hand-written response parser: execute unseal.go:108, cut2B :175, putSize16 :166, readResponse protector.go:705, streamTransport :598, maxResponseBytes :24 | TestExecute_MalformedResponses response_test.go:115, _WellFormedResponse :162, TestSend_GuaranteesHeader :184, TestReadResponse read_response_test.go:87, TestStreamTransport protector_test.go:881, FuzzExecuteResponse :434, FuzzCut2B :474, FuzzReadResponse read_response_test.go:129 | execute unseal.go:108, putSize16 :166, cut2B :175, newStreamTransport protector.go:618, send :641, readResponse :717, maxResponseBytes :24 | TestExecute_MalformedResponses response_test.go:115; TestExecute_WellFormedResponse :162; TestSend_GuaranteesHeader :184; TestReadResponse read_response_test.go:87; TestStreamTransport protector_test.go:988; FuzzExecuteResponse response_test.go:434; FuzzCut2B :474; FuzzReadResponse read_response_test.go:129 | EQUIVALENT | a short, oversized, truncated or trailing response is an error with no result, before the session validates it; 30 s of fuzzing each target found nothing |
| 27 | Device open: DefaultPath protector.go:20, openDevice transport_linux.go:20, resourceManaged :38, dialDevice :48, openCharDevice :61 | TestOpenDevice_RefusesPath transport_linux_test.go:20, _CharacterDevice :54, TestResourceManaged :66, TestDialDevice :127, TestOpenCharDevice :188 | DefaultPath protector.go:20, Open :101, openDevice transport_linux.go:20, resourceManaged :38, dialDevice :48, openCharDevice :61 | TestOpen_EmptyPathIsDefaultPath transport_linux_test.go:316; TestOpenDevice_RefusesPath :20; TestOpenDevice_CharacterDevice :54; TestResourceManaged :66; TestDialDevice :127; TestOpenCharDevice :188 | EQUIVALENT | an empty path is /dev/tpmrm0; a relative path and a path that is not a character device are refused; unix: and tcp: sockets are dialled and count as having no resource manager |
| 28 | ErrUnsupportedPlatform/PlatformError errors.go:14-28, transport_other.go | TestErrors_Match errors_test.go:118 | PlatformError errors.go:17, openDevice transport_other.go:8 | TestErrors_Match errors_test.go:118; TestErrors_Contract :138 | GAP | the error's text and match are shown. That Open returns it off Linux is read, not run: TestOpen_UnsupportedPlatform transport_other_test.go:13 compiles for macOS and has not run on a system other than Linux |
| 29 | Typed errors DeviceError/CommandError/KeySizeError errors.go:32-104, command String :134-161, mapResult :216 | TestErrorContract_Types errors_contract_test.go:119, _Complete :242, TestErrors_Contract errors_test.go:138, _Unwrap :213, TestCommand_String :242, TestMapResult_KeepsTheResponseCode :107 | DeviceError errors.go:35, CommandError :66, KeySizeError :93, command.String :145, mapResult :216 | TestErrorContract_Types errors_contract_test.go:119; TestErrorContract_Sentinels :172; TestErrorContract_Complete :242; TestErrors_Contract errors_test.go:138; TestErrors_Unwrap :213; TestCommand_String :242; TestMapResult_KeepsTheResponseCode :107 | EQUIVALENT | each type matches its one sentinel and unwraps to its cause; the TPM's response code stays reachable with errors.As; an exported error without a contract row fails the suite |
| 30 | Provider conformance on a real TPM | TestProviderConformance_OnSWTPM conformance_swtpm_test.go:50, TestBlobLength_OnSWTPM :65 | Open protector.go:101, Protect :132, Unprotect :181 | TestProviderConformance_OnSWTPM conformance_swtpm_test.go:50; TestBlobLength_OnSWTPM :65 | EQUIVALENT | go-enclave's provider suite passes on swtpm with its residue sweep run; a 32-byte key seals into 209 bytes. swtpm is a software TPM: no test here runs on a hardware one |
| 31 | Conformance over the construction shipped to callers | TestProviderConformance_OnSWTPM :50 | Open protector.go:101 | TestProviderConformance_OnSWTPM conformance_swtpm_test.go:50 | EQUIVALENT | the suite runs over what Open returns, the constructor callers use, with no wrapper around it |

Unprefixed go-xkms paths are in `pkg/enclaveprovider/tpm/`.

EQUIVALENT: 30, GAP: 1, N/A: 0

Last verified: 2026-12-25 at commit `64db9343c1`, whose code the go-xkms columns
cite, with go-enclave v0.13.0-alpha's provider suite. Gates:
`go test -race ./pkg/enclaveprovider/...`, `make test-enclaveprovider-swtpm`, 30 s
of each fuzz target rows 4, 5, 21 and 26 cite, and, for row 28,
`GOOS=darwin go vet ./pkg/enclaveprovider/tpm/`, which compiles and does not run.

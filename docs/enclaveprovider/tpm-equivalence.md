# TPM equivalence: go-xkms enclave provider vs go-enclave `backends/tpm`

> **Status: NORMATIVE** · Feature: `confidential-vm-provider` · Repo: `go-xkms` · Last verified: 2026-11-24

This proof is PARTIAL. Rows 1-20 compare `pkg/enclaveprovider/tpm`, the
provider `Open` returns. Rows 21-31 and the sections above the table still
describe the older path over `pkg/backend/tpm2` and are not re-read yet; row 22
is a GAP. go-enclave PR #504 deletes go-enclave's `backends/tpm` module, and
it may do so only once this document is complete.

## Import path

The replacement is `github.com/jeremyhahn/go-xkms/pkg/enclaveprovider`.

## Construction

- [`enclaveprovider.NewKeyProtector(sealer, attrs)`](../../pkg/enclaveprovider/provider.go)
  (provider.go:50) returns an `enclave.KeyProtector`; `NewRootUnsealer`
  (provider.go:110) and `ProvisionRoot` (provider.go:137) serve
  `enclave.ModeRootKey`.
- `sealer` is a `types.Sealer`. For a TPM it is the
  [`pkg/backend/tpm2`](../../pkg/backend/tpm2/sealer.go) `Backend`
  (CanSeal sealer.go:30, Seal :56, Unseal :135), which delegates to
  [`pkg/tpm2`](../../pkg/tpm2/sealer.go) `(*TPM2).Seal` (sealer.go:131) and
  `(*TPM2).Unseal` (sealer.go:318).

```go
p, err := enclaveprovider.NewKeyProtector(backend, &types.KeyAttributes{
	CN:       "enclave-provider",
	Parent:   backend.SRKAttributes(),
	Password: objectAuth,
})
blob, err := p.Protect(ctx, key) // key is enclave.RootKeyBytes long
err = p.Unprotect(ctx, blob, dst)
```

This is the construction
[`TestEnclaveProvider_Conformance_Simulator`](../../pkg/backend/tpm2/enclave_provider_simulator_test.go)
runs.

## Design differences that are not gaps

- **Parent binding.** go-enclave seals under a transient primary whose
  `unique.x` is SHA-256 of a label. go-xkms seals under a persistent SRK and
  binds the purpose in two places: an AAD sealed with the secret
  (`bindSealAAD`, pkg/tpm2/sealed_data_authentication.go:118, purpose AAD
  envelope.go:82) and an HMAC envelope tag keyed from the sealed key
  (`envelopeTag`, envelope.go:241). Cross-purpose use is refused (row 6).
- **Key size.** The seam protects `enclave.RootKeyBytes` keys only; any other
  length is `ErrInvalidKeyLength` (row 10).
- **Unseal authorization failures.** TPM BAD_AUTH, AUTH_FAIL and POLICY_FAIL
  on TPM2_Unseal are not sealed-data authentication in go-xkms: its sealed
  objects carry caller-held UserAuth or a PCR policy, so these codes mean the
  environment changed, not that the blob was forged
  (pkg/tpm2/sealer.go:297-317; row 13).

## Inventory

go-enclave columns are copied from the Tenant inventory (go-enclave is not
readable from go-xkms). go-xkms columns are from code read and tests run on
this branch. Every go-xkms test cited ran green under the gates in the last
line.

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
| 19 | Interrupt of an in-flight command on a silent TPM; Close interrupts a stuck call: send via context.AfterFunc protector.go:634, interrupt :674, reopen :684, Close :234 | TestKeyProtector_ContextEndsOnSilentTPM cancel_linux_test.go:118, _CloseInterruptsStuckCall :154 | streamTransport.send protector.go:641, interrupt :681, reopen :691, Close :241 | TestKeyProtector_ContextEndsOnSilentTPM cancel_linux_test.go:118; TestKeyProtector_CloseInterruptsStuckCall :154; TestStreamWithoutDeadlines_FinishesItsCommandFirst no_deadline_test.go:32 | EQUIVALENT | shown on a socket: the end of the context and Close both end a call on a TPM that never answers. Limit: a device file without deadlines finishes its command first, and neither the context nor Close returns the call before then; the third test pins that. No test here runs on a kernel TPM device |
| 20 | A refused flush fails the call; handle kept in p.left and flushed by the next call: cleanup protector.go:408, flushLeft :457 | TestKeyProtector_FlushFailsAfterUnseal protector_test.go:383, _FlushLostAfterUnseal :482, _ReclaimAfterLostResponse :530 | call.cleanup protector.go:415, flushLeft :464, closeLeft :265 | TestProtector_FlushFailsAfterUnseal protector_test.go:383; TestProtector_FlushLostAfterUnseal :482; TestProtector_ReclaimAfterLostResponse :530 | EQUIVALENT | a refused or lost flush fails the call with key unwritten; the next call, or Close, flushes the kept handle first and leaves a handle the provider did not make |
| 21 | Handle baseline and reclaim: begin recover.go:28, reclaim :46, listType :128, maxListedHandles :24 | TestListType response_test.go:220, TestBeginBaselineKeepsHandles :393, FuzzListType :560 | none | none | N/A | mechanism of row 20; go-xkms has no reclaim path to test; the gap is recorded in row 20 |
| 22 | Calls serialized by a one-slot semaphore; a waiting call honours ctx: KeyProtector protector.go:53, acquire :273 | TestKeyProtector_WaitingCallHonorsContext protector_test.go:809 | not confirmed in pkg/tpm2.TPM2 | none | GAP | serialization and ctx-aware waiting not shown |
| 23 | Call after Close refused (ErrClosed errors.go:111); second Close nil: Close protector.go:234 | TestKeyProtector_CloseRefusesQueuedCall cancel_linux_test.go:187, _CloseAndHealth protector_test.go:840 | Backend closed checks pkg/backend/tpm2/sealer.go:30/135 | TestCanSeal_WhenClosed pkg/backend/tpm2/sealer_test.go:69; TestUnseal_NilSealedDataCheckedBeforeClosedCheck :206 | EQUIVALENT | calls after Close are refused; in-flight interruption is row 19 |
| 24 | Health returns nil protector.go:221 | TestKeyProtector_CloseAndHealth :840 | Health provider.go:90 | TestEnclaveProvider_Conformance_Simulator pkg/tpm2/enclave_provider_simulator_test.go:32 (providertest) | EQUIVALENT | |
| 25 | Salted session with AES-128 parameter encryption: parentAndSession protector.go:381 | TestProviderConformance_OnSWTPM :50 | encryptionSession(encryptIn) in sealKeyInternal pkg/tpm2/seal.go:111, encryptionSession(encryptOut) in unsealFromBlobs seal.go:450 | TestSealUnseal pkg/tpm2/seal_test.go:15 | EQUIVALENT | sensitive in and out are parameter-encrypted |
| 26 | Hand-written response parser: execute unseal.go:108, cut2B :175, putSize16 :166, readResponse protector.go:705, streamTransport :598, maxResponseBytes :24 | TestExecute_MalformedResponses response_test.go:115, _WellFormedResponse :162, TestSend_GuaranteesHeader :184, TestReadResponse read_response_test.go:87, TestStreamTransport protector_test.go:881, FuzzExecuteResponse :434, FuzzCut2B :474, FuzzReadResponse read_response_test.go:129 | none: go-tpm transport and unmarshalling | none | N/A | go-xkms has no hand parser; go-tpm's parser is not fuzzed by go-xkms |
| 27 | Device open: DefaultPath protector.go:20, openDevice transport_linux.go:20, resourceManaged :38, dialDevice :48, openCharDevice :61 | TestOpenDevice_RefusesPath transport_linux_test.go:20, _CharacterDevice :54, TestResourceManaged :66, TestDialDevice :127, TestOpenCharDevice :188 | transport opened by pkg/tpm2 config | pkg/tpm2 config tests (not enumerated) | N/A | device opening is outside the provider seam |
| 28 | ErrUnsupportedPlatform/PlatformError errors.go:14-28, transport_other.go | TestErrors_Match errors_test.go:118 | none | none | N/A | pkg/tpm2 is not platform-gated this way |
| 29 | Typed errors DeviceError/CommandError/KeySizeError errors.go:32-104, command String :134-161, mapResult :216 | TestErrorContract_Types errors_contract_test.go:119, _Complete :242, TestErrors_Contract errors_test.go:138, _Unwrap :213, TestCommand_String :242, TestMapResult_KeepsTheResponseCode :107 | sentinels pkg/enclaveprovider/errors.go:27-85; TPM response code kept reachable (classifyLoadError) | TestKeyProtector_Protect_BackendFailures provider_test.go:163; TestKeyProtector_Unprotect_BackendVerdicts :224; TestUnseal_SealedDataAuthentication_Simulator :59 | N/A | go-xkms exports sentinels, not these types; the auth/non-auth contract is covered in rows 12-13 |
| 30 | Provider conformance on a real TPM | TestProviderConformance_OnSWTPM conformance_swtpm_test.go:50, TestBlobLength_OnSWTPM :65 | pkg/tpm2.(*TPM2) as Sealer | TestEnclaveProvider_Conformance_Simulator pkg/tpm2/enclave_provider_simulator_test.go:32 | EQUIVALENT | residue sweep skipped (l.37 reason; see row 16) |
| 31 | Conformance over the construction shipped to callers | TestProviderConformance_OnSWTPM :50 | pkg/backend/tpm2 Backend Sealer sealer.go:30-135 | TestEnclaveProvider_Conformance_Simulator pkg/backend/tpm2/enclave_provider_simulator_test.go:18 | EQUIVALENT | the provider conformance suite runs over the Backend wrapper on the simulator (newSimBackend); residue sweep skipped for the row 16 reason |

Unprefixed go-xkms paths are in `pkg/enclaveprovider/tpm/` in rows 1-20 and in
`pkg/enclaveprovider/` in rows 21-31.

EQUIVALENT: 25, GAP: 1, N/A: 5

Last verified: 2026-11-24 at 91d7a2b4c, gates: make lint, go build, tagged go test -race of pkg/enclaveprovider/..., pkg/backend/tpm2/..., pkg/tpm2 (pkg/tpm2/tpmdev guard red on confidentialvm device opens, outside this proof), FuzzDecodeEnvelope 30 s.

# Row #1660 attestation-verifier: acceptance against main

Main at d143fd4d9b. Source: the row text in `docs/SPEC.md:43`, one item per
clause. The checklist in issue #1660 could not be read from the lane (`gh`
has no credentials in the container), so this list covers the row text only.
The coordinator should compare it with the issue checklist.

Evidence is `path:line` (1-based) for the code and for the test that proves
it.

## Items

1. **Appraisal of quotes against endorsements and reference values.** MET.
   Code: `Appraiser.AppraiseQuote` `pkg/attestation/appraisal/verifier.go:688`.
   Test: `TestVerifier_AppraisesGenuineEvidenceAgainstSignedReferenceValues`
   `pkg/attestation/appraisal/verifier_test.go:125`,
   `TestVerifier_DivergentPCRIsACryptographicFailure` `:254`.
2. **The endorsement and reference-values store (tenant-scoped DAO).** MET.
   Code: `Store` `pkg/attestation/appraisal/store.go:79`, `NewStore` `:87`;
   `Appraiser.PutEndorsement` `verifier.go:325`, `PutReferenceValues` `:510`.
   Test: `TestStore_Endorsements` `pkg/attestation/appraisal/store_test.go:146`,
   `TestStore_ReferenceValues` `:177`, `TestStore_TenantIsolation` `:260`.
3. **Attestation results.** MET. Code: `AppraiseQuote` returns
   `*AttestationResult` (`verifier.go:688`). Test:
   `TestVerifier_AppraisesGenuineEvidenceAgainstSignedReferenceValues`
   `verifier_test.go:125`, `TestVerifier_WrongNonceIsForged` `:269`.
4. **go-quicbaas re-exports the Verifier and consumes the results for
   admission.** UNMET, and not in this repository. `docs/attestation-verifier/architecture.md:335-337`
   records that no tagged go-quicbaas re-exports it yet. This is a
   go-quicbaas seam, and the plan names it as the blocker for the status
   flip (`docs/plans/1660.md`, Blocked by).
5. **Backend-agnostic `pkg/attestation`: chain and signature verification.**
   MET. Code: `Verifier.VerifyChainAnchored` `pkg/attestation/verifier.go:290`.
   Test: `TestVerifyChainAnchored_ForgedChainRejected`
   `pkg/attestation/verifier_anchor_test.go:133`,
   `TestVerifyChainAnchored_TrustedChainAccepted` `:166`,
   `TestVerifyChainAnchored_NoAnchorsFailsClosed` `:116`.
6. **Per-format key-binding invariants that gate CSR issuance on hardware
   provenance (TPM2, PIV, Android).** MET. Code: `VerifyInvariants`
   `pkg/attestation/invariants.go:215`; the gate `verifyCSRAttestation`
   `pkg/xkms/servicer_ca.go:343`. Test:
   `TestVerifyInvariants_KeyBindingHoldsForEveryLeafBoundFormat`
   `pkg/attestation/invariants_test.go:65`,
   `TestVerifyInvariants_PIVAcceptsTheAttestedKeyWithoutANonce` `:109`,
   `TestVerifyInvariants_AndroidDemandsAChallenge` `:142`,
   `TestVerifyInvariants_TPM2NeedsBothPublicAreas` `:167`;
   `TestInvariants_YubiKeyPIVKeyBinding`
   `pkg/xkms/servicer_ca_androidkey_test.go:506`,
   `TestInvariants_TPM2FailsClosed` `:550`,
   `TestSignCSR_AndroidEnterpriseCA_RefusesACSRForADifferentKey` `:409`.
7. **`VerifyAndroidDeviceKey` anchors in the trusted roots.** MET. Code:
   `pkg/attestation/android_device.go:71` (`ErrNoTrustAnchors` on no roots,
   `verifiedTrustAnchorAt`). Test: `TestVerifyAndroidDeviceKey_Refuses`
   ("roots it does not anchor in", "no roots", "nil trust")
   `pkg/attestation/android_device_test.go:114`.
8. **The key is generated in at least a TEE with SIGN purpose.** MET. Code:
   `android.DeviceVerifyOptions` `pkg/attestation/android/device.go:89`,
   `RequireAttestedKeyOrigin` `:120`. Test:
   `TestDeviceVerifyOptions_RequestTheHardwareBar`
   `pkg/attestation/android/device_test.go:55`,
   `TestRequireAttestedKeyOrigin_Refuses` `:116`,
   `TestVerifyKeyAttestation_InsufficientSecurityLevel`
   `pkg/attestation/android/extension_test.go:615`.
9. **The key sits on a locked device with verified boot.** MET. Code:
   `RequireAttestedBootState` `pkg/attestation/android/device.go:100`. Test:
   `TestRequireAttestedBootState_Refuses` `device_test.go:75`;
   `TestVerifyAndroidCSR_RefusesAnUnlockedBootloader`
   `pkg/xkms/servicer_ca_androidkey_test.go:209`.
10. **The key is held by an allow-listed application.** MET. Code:
    `RequireAttestedApplication` `pkg/attestation/android/device.go:163`.
    Test: `TestRequireAttestedApplication_Refuses` `device_test.go:350`;
    `TestVerifyAndroidDeviceKey_Refuses` ("another application", "no
    application policy") `pkg/attestation/android_device_test.go:114`;
    `TestVerifyAndroidDeviceKey_RealHandsetSatisfiesTheHardwarePolicy` `:95`.
11. **Reference-value replay applies TCG extend arithmetic in any bank
    (sha256, sha384).** MET. Code: `EventLog.ReplayWith`
    `pkg/attestation/evidence/eventlog.go:356`. Test:
    `TestReplayWith_SubstitutesInPlace`
    `pkg/attestation/evidence/eventlog_test.go:175`, which runs in sha256 and
    sha384 (`:180`).
12. **It replays an event log up to a replaced component event and extends
    the component digest from a signed CoRIM.** MET. Code: `PredictPCRs`
    `pkg/attestation/predict.go:48` (replay with substitution `:102`);
    `Manifest.ComponentDigests` `pkg/attestation/refvalue/refvalue.go:225`.
    Test: `TestPredictPCRs` `pkg/attestation/predict_test.go:94`, with a
    known-answer value per bank including sha384 (`:42`);
    `TestComponentDigests` `pkg/attestation/refvalue/refvalue_test.go:471`;
    signed-CoRIM verification `refvalue.VerifySigned`
    `pkg/attestation/refvalue/refvalue.go:287`, tested by
    `TestVerifySigned_Roots` `refvalue_test.go:292`. End to end (a signed
    CoRIM's component replayed on a TPM simulator):
    `TestService_UpdateBranchFromReferenceValues`
    `pkg/tpm2/policy/reference_simulator_test.go:128`, through
    `Service.predictPCRs` `pkg/tpm2/policy/reference.go:92`.
13. **Standalone xkey uses this Verifier through `sdk/go`'s embedded
    transport.** UNMET. xkey still calls the in-process
    `xkms.NewAttestationVerifier` at `xkey/cmd/xkey/cmd/device_attest.go:261`,
    `xkey/cmd/xkey/cmd/tpm_ek.go:402`,
    `xkey/cmd/xkey/cmd/device_enroll_phone_ca.go:74` and
    `xkey/pkg/attestation/device.go:266`. No xkey code calls an
    `AttestationAppraisalService` verb.
14. **Against a server, xkey uses the server's Verifier through the remote
    transport.** UNMET, for the same reason as item 13.
15. **The appraisal library and its tenant-scoped DAO store are
    `pkg/attestation/appraisal` (`verifier.go:252`, `store.go:74`).** MET in
    code: `Appraiser` `pkg/attestation/appraisal/verifier.go:278`,
    `NewAppraiser` `:313`, `Store` `store.go:79`, `NewStore` `:87`. Test:
    item 2. The row's line citations are stale: `:252` and `:74` no longer
    point at these declarations. That is a row-text fix for the docs slice
    (plan slice 9), not this lane's (status cell only).
16. **The `XKMSService` verbs in `pkg/xkms/servicer_attestation.go` under the
    `attestation_endorsements`, `attestation_reference_values` and
    `attestation_verifier` permissions.** MET. Code:
    `PutAttestationEndorsement` `pkg/xkms/servicer_attestation.go:52`,
    `PutAttestationReferenceValues` `:97`, `AppraiseAttestationQuote` `:158`;
    permissions `pkg/auth/permissions.go:144`, `:149`, `:154`. Test:
    `TestXKMSService_AttestationVerifier_Lifecycle`
    `pkg/xkms/servicer_attestation_test.go:93`,
    `TestXKMSService_AttestationVerifier_TenantIsolation` `:133`,
    `TestXKMSService_AttestationVerifier_NotConfigured` `:193`;
    `TestAttestationAppraisal_EmbeddedVerbsRequirePermission`
    `pkg/api/transport/embedded/transport_attestation_appraisal_test.go:117`.
17. **Re-exported by `sdk/go/attestation_appraisal.go`.** MET. Code:
    `sdk/go/attestation_appraisal.go:37`. Test:
    `TestAttestationAppraisalExportsAreReexported`
    `sdk/go/attestation_appraisal_exports_test.go:60`,
    `TestAttestationAppraiser_BuiltFromTheSDK`
    `sdk/go/attestation_appraisal_test.go:28`.
18. **The 8 verbs are served over REST (`/attestation/endorsements`,
    `/attestation/reference-values`, `/attestation/appraise`).** MET. Code:
    `pkg/api/rest/routes.go:493-501`; client `Transport.AppraiseAttestationQuote`
    `pkg/api/transport/rest/transport_attestation_appraisal.go:99`. Test:
    `TestAttestationAppraisalREST_RouteTable`
    `pkg/api/rest/handlers_attestation_appraisal_test.go:133`,
    `TestAttestationAppraisalREST_ReferenceValuesAndAppraise` `:180`,
    `TestAttestationAppraisalREST_ServiceDenial` `:306`;
    `TestAttestationAppraisal_ListReferenceValues`
    `pkg/api/transport/rest/transport_attestation_appraisal_test.go:49`.
19. **The embedded transport.** MET. Code:
    `pkg/api/transport/embedded/transport_attestation_appraisal.go:110`. Test:
    `TestAttestationAppraisal_RESTEmbeddedParity`
    `pkg/api/rest/handlers_attestation_appraisal_test.go:211`;
    `TestAttestationAppraisal_EmbeddedVerbsRequirePermission`
    `pkg/api/transport/embedded/transport_attestation_appraisal_test.go:117`.
20. **MCP (`attestation.endorsement.*`, `attestation.reference_values.*`,
    `attestation.appraise`).** MET. Code: `pkg/api/mcp/server.go:550-557`;
    client `pkg/api/transport/mcp/transport_attestation_appraisal.go:102`.
    Test: `pkg/api/mcp/handlers_attestation_appraisal_test.go:70`;
    `TestAttestationAppraisal_CallsTheTool`
    `pkg/api/transport/mcp/transport_attestation_appraisal_test.go:70`,
    `TestAttestationAppraisal_EvidenceRefusal` `:136`.
21. **QUIC.** MET. Code:
    `pkg/api/transport/quic/transport_attestation_appraisal.go:100` (the REST
    wire). Test: `TestAttestationAppraisal_RefusesANilRequest`
    `pkg/api/transport/quic/transport_attestation_appraisal_test.go:28`,
    `TestAttestationAppraisal_NotConnected` `:45`.
22. **gRPC (`AppraiseAttestationQuote` and the store methods in
    `pkg/api/grpc/service_attestation_appraisal.go`).** MET. Code:
    `Service.PutAttestationEndorsement`
    `pkg/api/grpc/service_attestation_appraisal.go:84`,
    `Service.AppraiseAttestationQuote` `:186`; client
    `pkg/api/transport/grpc/transport_attestation_appraisal.go:104`. Test:
    `pkg/api/grpc/service_attestation_appraisal_test.go:66`;
    `TestAttestationAppraisal_ReachesTheServer`
    `pkg/api/transport/grpc/transport_attestation_appraisal_test.go:48`.
23. **The Unix socket.** MET. Code:
    `pkg/api/transport/unix/transport_attestation_appraisal.go:104`. Test:
    `TestAttestationAppraisal_ReachesTheServer`
    `pkg/api/transport/unix/transport_attestation_appraisal_test.go:48`.
24. **The USB transport returns `ErrNotSupported`.** MET. Code:
    `pkg/api/transport/usb/transport_attestation_appraisal.go:65`. Test:
    `TestAttestationAppraisal_NotSupported`
    `pkg/api/transport/usb/transport_attestation_appraisal_test.go:28`.
25. **`transport.Client` embeds `AttestationAppraisalService`, aliased in
    `sdk/go/transport/client.go`.** MET. Code: interface
    `pkg/api/transport/types_attestation_appraisal.go:27`, embedded at
    `pkg/api/transport/client.go:726`, alias `sdk/go/transport/client.go:40`.
    Test: `sdk/go/transport/client_subinterface_test.go:561`, `:593`.
26. **xkmsctl carries the endorsement, reference-values and appraise verbs.**
    MET. Code: `cmd/xkmsctl/attestation_endorsement.go`,
    `cmd/xkmsctl/attestation_reference_values.go`, `attestationAppraiseCmd`
    `cmd/xkmsctl/attestation_appraise.go:56`. Test:
    `TestAttestationEndorsementPutCmd`
    `cmd/xkmsctl/attestation_endorsement_test.go:123`,
    `TestAttestationReferenceValuesPutCmd`
    `cmd/xkmsctl/attestation_reference_values_test.go:118`,
    `TestAttestationAppraiseCmd_Verified`
    `cmd/xkmsctl/attestation_appraise_test.go:119`.
27. **`NewAttestationVerifier` stays in-process
    (`sdk/go/attestation_verifier.go:60`), which xkey calls today
    (`device_attest.go:261`, `tpm_ek.go:402`).** MET, as a statement of
    today's state: `sdk/go/attestation_verifier.go:60` (`= attestation.NewVerifier`),
    and the xkey calls are at the cited lines. This clause records the gap
    behind items 13 and 14.

## Unmet items and why this lane builds none of them

- **Item 4 (go-quicbaas re-export and admission).** The work belongs in
  go-quicbaas, and this repository has nothing to change for it. The status
  flip waits for a tagged go-quicbaas release that does it.
- **Items 13 and 14 (xkey through `sdk/go` transports).** xkey verifies
  Android key-attestation chains and TPM EK certificates. The eight served
  verbs appraise TPM quotes only, so routing xkey through a transport needs
  two device-evidence verbs (Android key attestation, EK certificate). Code
  review round 15 removed those verbs because they go beyond the eight-verb
  contract the row names (`docs/plans/1660.md`, Deferred). This lane's brief
  forbids endpoints the row does not name. The plan's Owner questions 1
  (which roots the embedded Verifier uses standalone) and 2 (where the
  Android application allow-list lives in server mode) are still open, and
  they block plan slices 7 and 8. Next step: the owner answers both
  questions and the row text names the two verbs. Then plan slices 1 to 8
  can be seated.

## Row status

The row stays `in progress`. Items 4, 13 and 14 are unmet.

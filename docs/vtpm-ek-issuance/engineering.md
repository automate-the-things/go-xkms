# vTPM EK issuance

> **Status: NORMATIVE** · Feature: `vtpm-ek-issuance` · Repo: `go-xkms` · Last verified: 2026-12-27

The endorsement intermediate CA issues an endorsement key (EK) certificate for
a virtual TPM. It does so only when the host running the virtual machine has a
fresh, affirming attestation result and both keys are proved to live in their
TPMs. SPEC row: [vtpm-ek-issuance](../SPEC.md). The issuing hierarchy:
[certificate-authority](../certificate-authority/architecture.md).

This is a Go API in `pkg/ca` (`tcg_vtpm_ek.go`). No transport, CLI command or
`sdk/go` export calls it.

## Flow

1. `(*CA).NewVTPMEKIssuer(VTPMEKIssuerConfig)` makes the issuer. `Signer` and
   `Certificate` are optional: with both nil the CA's own endorsement
   intermediate signs. If one is set the other must be too, and the certificate
   must certify the signer's key and carry the tcg-kp-EKCertificate extended key
   usage. `HostResults` is required; it is the source of host attestation
   results. `MaxResultAge` defaults to five minutes.
2. `Begin(ctx, *VTPMEKRequest)` checks the host result and returns two
   credential challenges: one for the vTPM's EK and one for the host's EK.
3. The caller activates both credentials in the two TPMs.
4. `Complete(ctx, challengeID, activatedSecret, hostActivatedSecret, tenantID)`
   checks both secrets, checks the host result again, and returns the
   certificate. A challenge is used once and only by the tenant that began it.

`VTPMEKRequest` carries the tenant, the VM ID, the public EK and activation key
of the host and of the vTPM, and the TPM manufacturer, model, version and
specification level and revision.

## The certificate

It follows the TCG EK Credential Profile. Its subject is
`vm:<id>@host:<host EK digest>`, and it carries the virtual-TPM policy OID
`evidence.OIDVirtualTPMPolicy`, so a verifier can tell it from a hardware TPM's
certificate.

## Refusals

| Error | Cause |
|---|---|
| `ErrVTPMEKInvalidRequest` | A request field is missing or malformed |
| `ErrVTPMEKNotConfigured` | The issuer has no host result source, no endorsement intermediate, or a `Signer` and `Certificate` that are incomplete or not an endorsement issuer's |
| `ErrVTPMEKVirtualPolicyMissing` | The certificate would lack the virtual-TPM policy; it is not signed |
| `ErrVTPMHostResultMissing` | No result for the host |
| `ErrVTPMHostResultUnavailable` | The result source failed |
| `ErrVTPMHostResultStale` | The result has expired, is not valid yet, or is older than `MaxResultAge` |
| `ErrVTPMHostResultNotAffirming` | The result is not an affirming boot-layer result |
| `ErrTCGActivationSecretRequired` | `Complete` got no challenge ID or an empty secret |
| `ErrTCGActivationSecretMismatch` | An activated secret is wrong |
| `ErrTCGEnrollmentNotFound`, `ErrTCGEnrollmentExpired` | The challenge is unknown, used or too old |

## Tests

`pkg/ca/tcg_vtpm_ek_test.go` and `pkg/ca/tcg_vtpm_ek_simulator_test.go`.

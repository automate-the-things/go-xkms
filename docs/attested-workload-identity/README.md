# Attested workload identity

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The workload identity of a unit instance, the x509-SVID `spiffe://<tenant>/svc/<name>.<namespace>` that workload-identity defines, is issued to the node agent for one instance only when the node's current attestation result is affirming and its evidence log contains that release's launch measurement. The certificate carries a reference to the attestation result, lives for hours, and each renewal re-appraises. go-quicbaas requests it at unit start. It does not change the SPIFFE ID grammar.

## Acceptance

An x509-SVID for a unit instance is issued only when the requesting node's attestation result is affirming and its evidence log holds that instance's launch measurement. The certificate references that result, lives hours, and every renewal re-appraises. Builds on workload-identity.

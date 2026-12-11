- **The TypeScript SDK adds `client.attestation` for the Attestation Verifier
  (go-xkms#1608).** It calls the server's REST verbs for endorsements
  (`putEndorsement`, `listEndorsements`, `deleteEndorsement` on
  `/api/v1/attestation/endorsements`), reference values (`putReferenceValues`,
  `getReferenceValues`, `listReferenceValues`, `deleteReferenceValues` on
  `/api/v1/attestation/reference-values`) and quote appraisal (`appraiseQuote`,
  `POST /api/v1/attestation/appraise`), so a TypeScript caller can appraise
  through the server's Verifier. Code:
  `sdk/ts/src/clients/attestationAppraisal.ts`,
  `sdk/ts/src/types/attestationAppraisal.ts`; docs:
  `docs/attestation-verifier/api.md#attestation-verifier`.

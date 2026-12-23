import type { HttpCore } from '../http.cjs';
import type { AppraiseAttestationQuoteRequest, AttestationEndorsement, AttestationReferenceValues, AttestationResult, EndorsementKind, ListAttestationEndorsementsResponse, ListAttestationReferenceValuesResponse, PutAttestationEndorsementRequest, PutAttestationReferenceValuesRequest } from '../types/attestationAppraisal.cjs';
/**
 * The attestation Verifier of the caller's tenant (go-xkms#1608): trust
 * anchors, signed reference values and quote appraisal. Mirrors
 * pkg/api/rest/handlers_attestation_appraisal.go.
 */
export declare const AttestationAppraisalClient: typeof import("./attestationAppraisal.js", { with: { 'resolution-mode': 'import' } }).AttestationAppraisalClient;
export type AttestationAppraisalClient = import("./attestationAppraisal.js", { with: { 'resolution-mode': 'import' } }).AttestationAppraisalClient;

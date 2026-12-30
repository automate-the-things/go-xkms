import type { HttpCore } from '../http.js';
import type { AppraiseAttestationQuoteRequest, AttestationEndorsement, AttestationReferenceValues, AttestationResult, EndorsementKind, ListAttestationEndorsementsResponse, ListAttestationReferenceValuesResponse, PutAttestationEndorsementRequest, PutAttestationReferenceValuesRequest } from '../types/attestationAppraisal.js';
/**
 * The attestation Verifier of the caller's tenant (go-xkms#1608): trust
 * anchors, signed reference values and quote appraisal. Mirrors
 * pkg/api/rest/handlers_attestation_appraisal.go.
 */
export declare class AttestationAppraisalClient {
    private readonly http;
    constructor(http: HttpCore);
    /** PUT /api/v1/attestation/endorsements — stores a trust anchor. */
    putEndorsement(req: PutAttestationEndorsementRequest): Promise<AttestationEndorsement>;
    /** GET /api/v1/attestation/endorsements?kind= — the tenant's trust anchors, of one kind when given. */
    listEndorsements(kind?: EndorsementKind): Promise<ListAttestationEndorsementsResponse>;
    /** DELETE /api/v1/attestation/endorsements?name= (204). */
    deleteEndorsement(name: string): Promise<void>;
    /** PUT /api/v1/attestation/reference-values — verifies and stores a signed CoRIM. */
    putReferenceValues(req: PutAttestationReferenceValuesRequest): Promise<AttestationReferenceValues>;
    /** GET /api/v1/attestation/reference-values/entry?name=. */
    getReferenceValues(name: string): Promise<AttestationReferenceValues>;
    /** GET /api/v1/attestation/reference-values — the tenant's reference values. */
    listReferenceValues(): Promise<ListAttestationReferenceValuesResponse>;
    /** DELETE /api/v1/attestation/reference-values/entry?name= (204). */
    deleteReferenceValues(name: string): Promise<void>;
    /**
     * POST /api/v1/attestation/appraise — appraises a TPM quote against stored
     * reference values. A request carrying a launch log without the bank the
     * PCRs were quoted in rejects with a TypeError before anything is sent:
     * the Verifier would judge every logged launch on a quoted register as
     * forged, because its bank differs from the empty one. A bank the
     * Verifier cannot replay a launch log in (anything but "sha256", "sha384"
     * or "sha512", spelled so: the Verifier matches the name exactly) rejects
     * the same way.
     */
    appraiseQuote(req: AppraiseAttestationQuoteRequest): Promise<AttestationResult>;
}

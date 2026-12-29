import { type HttpCore } from '../http.js';
import type { EnrollDeviceRequest, EnrollDeviceResponse, GenerateCRLRequest, GenerateCRLResponse, GetCABundleResponse, GetCACertificateResponse, IsRevokedResponse, IssueCertificateRequest, IssueCertificateResponse, IssueEKCertificateRequest, IssueEKCertificateResponse, RevokeCertificateRequest, RevokeCertificateResponse, SignCSRRequest, SignCSRResponse, SignTCGCSRRequest, SignTCGCSRResponse } from '../types/ca.js';
/**
 * TrustedCA operations, including the TCG (TPM EK/IDevID) surface. There is no
 * call for an attestation key certificate on its own: the server issues one
 * only through device enrollment, which starts with {@link CaClient.enrollDevice}.
 */
export declare class CaClient {
    private readonly http;
    constructor(http: HttpCore);
    /** GET /api/v1/ca/bundle?store_type=&algorithm= */
    bundle(storeType?: string, algorithm?: string): Promise<GetCABundleResponse>;
    /** GET /api/v1/ca/certificate?identity= */
    certificate(identity?: string): Promise<GetCACertificateResponse>;
    /** POST /api/v1/ca/sign-csr */
    signCSR(req: SignCSRRequest): Promise<SignCSRResponse>;
    /** POST /api/v1/ca/issue */
    issue(req: IssueCertificateRequest): Promise<IssueCertificateResponse>;
    /** POST /api/v1/ca/revoke */
    revoke(req: RevokeCertificateRequest): Promise<RevokeCertificateResponse>;
    /** POST /api/v1/ca/crl */
    generateCRL(req?: GenerateCRLRequest): Promise<GenerateCRLResponse>;
    /** GET /api/v1/ca/revoked/{serial} */
    isRevoked(serial: string): Promise<IsRevokedResponse>;
    /** POST /api/v1/ca/tcg/ek */
    issueEK(req: IssueEKCertificateRequest): Promise<IssueEKCertificateResponse>;
    /** POST /api/v1/ca/tcg/sign-csr */
    signTCGCSR(req: SignTCGCSRRequest): Promise<SignTCGCSRResponse>;
    /** POST /api/v1/ca/tcg/enroll */
    enrollDevice(req: EnrollDeviceRequest): Promise<EnrollDeviceResponse>;
    /**
     * GET /v1/ca/bootstrap — the unauthenticated go-truststrap bootstrap
     * endpoint; returns the raw PEM bundle text
     * (application/pem-certificate-chain), not JSON.
     */
    bootstrapBundle(): Promise<string>;
}

import { type HttpCore } from '../http.cjs';
import type { EnrollDeviceRequest, EnrollDeviceResponse, GenerateCRLRequest, GenerateCRLResponse, GetCABundleResponse, GetCACertificateResponse, IsRevokedResponse, IssueAKCertificateRequest, IssueAKCertificateResponse, IssueCertificateRequest, IssueCertificateResponse, IssueEKCertificateRequest, IssueEKCertificateResponse, RevokeCertificateRequest, RevokeCertificateResponse, SignCSRRequest, SignCSRResponse, SignTCGCSRRequest, SignTCGCSRResponse } from '../types/ca.cjs';
/** TrustedCA operations, including the TCG (TPM EK/AK/IDevID) surface. */
export declare const CaClient: typeof import("./ca.js", { with: { 'resolution-mode': 'import' } }).CaClient;
export type CaClient = import("./ca.js", { with: { 'resolution-mode': 'import' } }).CaClient;

import { type HttpCore } from '../http.cjs';
import type { EnrollDeviceRequest, EnrollDeviceResponse, GenerateCRLRequest, GenerateCRLResponse, GetCABundleResponse, GetCACertificateResponse, IsRevokedResponse, IssueCertificateRequest, IssueCertificateResponse, IssueEKCertificateRequest, IssueEKCertificateResponse, RevokeCertificateRequest, RevokeCertificateResponse, SignCSRRequest, SignCSRResponse, SignTCGCSRRequest, SignTCGCSRResponse } from '../types/ca.cjs';
/**
 * TrustedCA operations, including the TCG (TPM EK/IDevID) surface. There is no
 * call for an attestation key certificate on its own: the server issues one
 * only through device enrollment, which starts with {@link CaClient.enrollDevice}.
 */
export declare const CaClient: typeof import("./ca.js", { with: { 'resolution-mode': 'import' } }).CaClient;
export type CaClient = import("./ca.js", { with: { 'resolution-mode': 'import' } }).CaClient;

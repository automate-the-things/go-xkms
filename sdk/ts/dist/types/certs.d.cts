import type { PageResponse } from './common.cjs';
/** Mirrors pkg/api/rest/types.go SaveCertRequest. */
export interface SaveCertRequest {
    backend?: string;
    certificate_pem: string;
}
/** Mirrors pkg/api/rest/types.go GetCertResponse. */
export interface GetCertResponse {
    key_id: string;
    certificate_pem: string;
}
/** Mirrors pkg/api/rest/types.go CertificateInfo. */
export interface CertificateInfo {
    key_id: string;
    subject?: string;
    issuer?: string;
    not_before?: string;
    not_after?: string;
    serial_number?: string;
    certificate_pem?: string;
}
/** Mirrors pkg/api/rest/types.go ListCertsResponse. */
export interface ListCertsResponse {
    certificates: CertificateInfo[];
    pagination: PageResponse;
}
/** Mirrors pkg/api/rest/types.go SaveCertChainRequest. */
export interface SaveCertChainRequest {
    backend?: string;
    cert_chain_pem: string[];
}
/** Mirrors pkg/api/rest/types.go GetCertChainResponse. */
export interface GetCertChainResponse {
    key_id: string;
    cert_chain_pem: string[];
}
/** Mirrors pkg/api/rest/types.go GetTLSCertificateResponse (GET /api/v1/tls/{id}). */
export interface GetTLSCertificateResponse {
    key_id: string;
    certificate_pem: string;
    chain_pem?: string[];
}

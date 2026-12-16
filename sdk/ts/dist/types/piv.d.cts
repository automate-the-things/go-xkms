/** PIV smart-card DTOs. Mirrors pkg/api/transport/types.go PIV shapes. */
import type { Base64 } from './common.cjs';
export interface PIVSlotStatus {
    slot: string;
    name: string;
    description: string;
    has_cert: boolean;
    has_key: boolean;
    subject?: string;
    issuer?: string;
    algorithm?: string;
    key_size?: number;
    not_after?: string;
    fingerprint?: string;
    backend?: string;
}
export interface ListPIVSlotsResponse {
    slots: PIVSlotStatus[];
    page: number;
    page_size: number;
    total: number;
    has_more: boolean;
}
export interface GetPIVCertificateResponse {
    slot: string;
    certificate: Base64;
    format: string;
}
/** Body for POST /piv/slots/{slot}/certificate and /import. */
export interface StorePIVCertificateRequest {
    backend?: string;
    slot?: string;
    certificate: Base64;
    format: string;
    tenant_id?: string;
}
export interface GeneratePIVKeyRequest {
    backend?: string;
    slot?: string;
    algorithm: string;
    subject: string;
    organization?: string;
    country?: string;
    output_format?: string;
    validity_days?: number;
    tenant_id?: string;
}
export interface GeneratePIVKeyResponse {
    slot: string;
    certificate: Base64;
    public_key: Base64;
    csr?: Base64;
    chain_pem?: Base64;
}
export interface GeneratePIVCSRRequest {
    backend?: string;
    slot?: string;
    subject: string;
    organization?: string;
    organizational_unit?: string;
    country?: string;
    state?: string;
    locality?: string;
    tenant_id?: string;
}
export interface GeneratePIVCSRResponse {
    slot: string;
    csr: Base64;
}

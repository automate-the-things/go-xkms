import type { PageResponse } from './common.cjs';
/**
 * Mirrors pkg/types/types.go Capabilities. The Go struct has no json tags,
 * so members marshal under their exported (PascalCase) field names.
 */
export interface BackendCapabilities {
    Keys: boolean;
    HardwareBacked: boolean;
    Signing: boolean;
    Decryption: boolean;
    KeyRotation: boolean;
    SymmetricEncryption: boolean;
    Sealing: boolean;
    Import: boolean;
    Export: boolean;
    KeyAgreement: boolean;
    ECIES: boolean;
    Attestation: boolean;
    QuantumSigning: boolean;
    KeyEncapsulation: boolean;
}
/** Mirrors pkg/api/rest/types.go BackendInfo. */
export interface BackendInfo {
    id: string;
    type: string;
    hardware_backed: boolean;
    capabilities: BackendCapabilities;
}
/** Mirrors pkg/api/rest/types.go ListBackendsResponse. */
export interface ListBackendsResponse {
    backends: BackendInfo[];
    pagination: PageResponse;
}

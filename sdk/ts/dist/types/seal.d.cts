import type { Base64 } from './common.cjs';
/** Mirrors pkg/api/rest/types.go SealRequest. */
export interface SealRequest {
    backend: string;
    key_id?: string;
    data: Base64;
    aad?: Base64;
    /** The TPM2 sealed object's authorization value. With a TPM policy it counts only inside the policy; without one it is the object's only protection. */
    password?: string;
    /** The TPM policy a TPM2 sealed object is bound to: "platform", a named policy of the tenant's scope, or empty for none. A TPM2 seal needs a policy, a password or both. */
    tpm_policy?: string;
}
/** Mirrors pkg/api/rest/types.go SealResponse. */
export interface SealResponse {
    backend: string;
    ciphertext: Base64;
    nonce?: Base64;
    tag?: Base64;
    metadata?: Record<string, Base64>;
    key_id?: string;
    /** The sealing key version; absent for a TPM2 sealed object. Pass it back on unseal. */
    key_version?: number;
}
/** Mirrors pkg/api/rest/types.go UnsealRequest. */
export interface UnsealRequest {
    backend: string;
    key_id?: string;
    ciphertext: Base64;
    nonce?: Base64;
    tag?: Base64;
    aad?: Base64;
    metadata?: Record<string, Base64>;
    /** The sealing key version the seal reported; omitted tries every enabled version. */
    key_version?: number;
}
/** Mirrors pkg/api/rest/types.go UnsealResponse. */
export interface UnsealResponse {
    plaintext: Base64;
}
/** Mirrors pkg/api/rest/types.go CanSealResponse (GET /api/v1/seal/capability). */
export interface CanSealResponse {
    can_seal: boolean;
    backend?: string;
}

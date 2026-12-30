/**
 * Repository signing-key bindings (go-xkms#1697): which key signs a
 * repository's CoRIM and images. A repository with no binding is signed by
 * its tenant's release key. Mirrors pkg/attestation/appraisal/signing_keys.go.
 */
import type { RFC3339 } from './common.cjs';
/** Mirrors transport.SigningKeyBinding: the key that signs a repository. */
export interface SigningKeyBinding {
    /** An OCI repository path, e.g. "acme/app". */
    repository: string;
    key_id: string;
    /** The backend holding the key; empty is the tenant's default. */
    backend?: string;
    updated_at: RFC3339;
}
/** Mirrors transport.SetSigningKeyBindingRequest. */
export interface SetSigningKeyBindingRequest {
    repository: string;
    key_id: string;
    backend?: string;
}
/** Mirrors transport.ListSigningKeyBindingsResponse. */
export interface ListSigningKeyBindingsResponse {
    bindings: SigningKeyBinding[];
}
/** Mirrors transport.SigningKeyResolution: the key that signs a repository. */
export interface SigningKeyResolution {
    repository: string;
    key_id: string;
    backend?: string;
    /** True when no binding names the repository: the key is the tenant's release key. */
    default: boolean;
}

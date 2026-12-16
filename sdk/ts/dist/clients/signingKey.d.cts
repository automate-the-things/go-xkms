import type { HttpCore } from '../http.cjs';
import type { ListSigningKeyBindingsResponse, SetSigningKeyBindingRequest, SigningKeyBinding, SigningKeyResolution } from '../types/signingKey.cjs';
/**
 * Repository signing-key bindings of the caller's tenant (go-xkms#1697). A
 * repository path holds slashes, so the calls that name one carry it in the
 * repository query parameter. Mirrors pkg/api/rest/handlers_signing_key.go.
 */
export declare class SigningKeyClient {
    private readonly http;
    constructor(http: HttpCore);
    /** PUT /api/v1/attestation/signing-keys — names the key that signs a repository. */
    set(req: SetSigningKeyBindingRequest): Promise<SigningKeyBinding>;
    /** GET /api/v1/attestation/signing-keys/binding?repository= — a repository's binding. */
    get(repository: string): Promise<SigningKeyBinding>;
    /** GET /api/v1/attestation/signing-keys — the tenant's bindings. */
    list(): Promise<ListSigningKeyBindingsResponse>;
    /** DELETE /api/v1/attestation/signing-keys/binding?repository= (204). */
    delete(repository: string): Promise<void>;
    /** GET /api/v1/attestation/signing-keys/resolve?repository= — the key that signs a repository. */
    resolve(repository: string): Promise<SigningKeyResolution>;
}

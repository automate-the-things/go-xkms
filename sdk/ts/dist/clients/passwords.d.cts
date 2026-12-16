import type { HttpCore } from '../http.cjs';
import type { PasswordAddRequest, PasswordAddResponse, PasswordDeleteResponse, PasswordDetailResponse, PasswordGenerateRequest, PasswordGenerateResponse, PasswordListResponse, PasswordStoreAccessModeRequest, PasswordStoreAccessModeResponse, PasswordStoreStatusResponse, PasswordStoreUnlockRequest, PasswordUpdateRequest, PasswordUpdateResponse, PasswordVaultEnrollRequest, PasswordVaultEnrollResponse, PasswordVaultRecoverRequest, PasswordVaultRotateRequest, PasswordVaultStatusResponse } from '../types/passwords.cjs';
/** Password store management. */
export declare class PasswordsClient {
    private readonly http;
    constructor(http: HttpCore);
    /** POST /api/v1/passwords/ */
    add(req: PasswordAddRequest): Promise<PasswordAddResponse>;
    /** GET /api/v1/passwords/?folder=&scope= */
    list(folder?: string, scope?: string): Promise<PasswordListResponse>;
    /** GET /api/v1/passwords/{id} */
    get(id: string): Promise<PasswordDetailResponse>;
    /** PUT /api/v1/passwords/{id} */
    update(id: string, req: PasswordUpdateRequest): Promise<PasswordUpdateResponse>;
    /** DELETE /api/v1/passwords/{id} */
    delete(id: string): Promise<PasswordDeleteResponse>;
    /** POST /api/v1/password-vault/unlock -- opens the caller's session with one of their vault factors. */
    unlock(req: PasswordStoreUnlockRequest): Promise<PasswordStoreStatusResponse>;
    /** GET /api/v1/password-vault */
    vaultStatus(): Promise<PasswordVaultStatusResponse>;
    /**
     * POST /api/v1/password-vault/factors -- the first enrollment initializes
     * the vault, opens the session and returns the one-time recovery code.
     */
    vaultEnroll(req: PasswordVaultEnrollRequest): Promise<PasswordVaultEnrollResponse>;
    /** PUT /api/v1/password-vault/factors/{id} */
    vaultRotate(factorId: string, req: PasswordVaultRotateRequest): Promise<PasswordVaultEnrollResponse>;
    /** DELETE /api/v1/password-vault/factors/{id} (204 No Content) */
    vaultRemoveFactor(factorId: string): Promise<void>;
    /** POST /api/v1/password-vault/recover -- returns the replacement recovery code. */
    vaultRecover(req: PasswordVaultRecoverRequest): Promise<PasswordVaultEnrollResponse>;
    /** POST /api/v1/password-vault/lock */
    lock(): Promise<PasswordStoreStatusResponse>;
    /** GET /api/v1/password-vault/session -- the caller's session and the entries it can read now. */
    status(): Promise<PasswordStoreStatusResponse>;
    /** POST /api/v1/passwords/access-mode */
    setAccessMode(req: PasswordStoreAccessModeRequest): Promise<PasswordStoreAccessModeResponse>;
    /** POST /api/v1/passwords/generate */
    generate(req: PasswordGenerateRequest): Promise<PasswordGenerateResponse>;
}

import type { HttpCore } from '../http.cjs';
import type { OIDCAccessToken, OIDCCredential, OIDCCredentialCreateRequest, OIDCCredentialListResponse, OIDCCredentialRef, OIDCCredentialTokens } from '../types/oidcCredential.cjs';
/** Why waitForDeviceLogin gave up on a device login that is still pending. */
export type OIDCDeviceLoginFailure = 'expired' | 'not_started';
/**
 * OIDCDeviceLoginError is thrown by waitForDeviceLogin when a credential is
 * still pending but no approval can arrive: its device login passed its
 * expiry ("expired"), or it has no device login in progress
 * ("not_started").
 */
export declare class OIDCDeviceLoginError extends Error {
    readonly reason: OIDCDeviceLoginFailure;
    constructor(reason: OIDCDeviceLoginFailure, name: string);
}
/** Options of OidcCredentialClient.waitForDeviceLogin. */
export interface WaitForDeviceLoginOptions {
    /** Aborts the wait; the promise rejects with the signal's reason. */
    signal?: AbortSignal;
    /** Called with each poll's credential while it is still pending. */
    onPending?: (credential: OIDCCredential) => void;
}
/**
 * Server-side OIDC credentials: named OAuth/OIDC logins xkmsd holds on the
 * tenant barrier and refreshes itself, tenant-shared (scope "tenant") or
 * personal (scope "user", visible only to its owner). Consumers get a current
 * access token by reference; the server never hands out the refresh token.
 * Mirrors pkg/api/rest/handlers_oidc_credential.go.
 */
export declare class OidcCredentialClient {
    private readonly http;
    constructor(http: HttpCore);
    /** GET /api/v1/oidc/credentials?tenant_id= — the shared credentials and the caller's personal ones. */
    list(tenantId?: string): Promise<OIDCCredentialListResponse>;
    /**
     * POST /api/v1/oidc/credentials (201). With tokens the credential is
     * active at once; without, it is pending a device login or an import.
     */
    create(req: OIDCCredentialCreateRequest): Promise<OIDCCredential>;
    /** GET /api/v1/oidc/credentials/{scope}/{name}?tenant_id=&owner= — the public view (no tokens). */
    get(ref: OIDCCredentialRef): Promise<OIDCCredential>;
    /** DELETE /api/v1/oidc/credentials/{scope}/{name}?tenant_id=&owner= (204). */
    delete(ref: OIDCCredentialRef): Promise<void>;
    /**
     * POST /api/v1/oidc/credentials/{scope}/{name}/import — replaces the
     * credential's login with tokens obtained elsewhere and makes it active.
     */
    importTokens(ref: OIDCCredentialRef, tokens: OIDCCredentialTokens): Promise<OIDCCredential>;
    /** POST /api/v1/oidc/credentials/{scope}/{name}/refresh — refreshes now. */
    refresh(ref: OIDCCredentialRef): Promise<OIDCCredential>;
    /**
     * POST /api/v1/oidc/credentials/{scope}/{name}/token — a current access
     * token, refreshed first when inside its refresh margin. The answer is a
     * bearer secret: hold it no longer than its use.
     */
    getAccessToken(ref: OIDCCredentialRef): Promise<OIDCAccessToken>;
    /**
     * POST /api/v1/oidc/credentials/{scope}/{name}/device — starts a device
     * login; the returned credential's device_login carries the user code and
     * verification URI.
     */
    startDeviceLogin(ref: OIDCCredentialRef): Promise<OIDCCredential>;
    /**
     * POST /api/v1/oidc/credentials/{scope}/{name}/device/poll — polls the
     * device login once; the credential stays pending until the user approves.
     */
    pollDeviceLogin(ref: OIDCCredentialRef): Promise<OIDCCredential>;
    /**
     * waitForDeviceLogin polls a device login until the credential leaves
     * "pending" and resolves with it — "active" once the user approved, or
     * whatever status the server settled on. It waits the device login's
     * interval_seconds before every poll (re-read from each poll, so a
     * server-side slow-down is honoured), and never polls in a busy loop.
     *
     * Pass the credential startDeviceLogin returned so the first wait uses its
     * interval. Rejects with OIDCDeviceLoginError when the credential is still
     * pending past its device login's expiry or has no device login, with the
     * signal's reason when aborted, and with the poll's error when one fails.
     */
    waitForDeviceLogin(credential: OIDCCredentialRef | OIDCCredential, opts?: WaitForDeviceLoginOptions): Promise<OIDCCredential>;
}

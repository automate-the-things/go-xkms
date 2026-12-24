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
export declare const OIDCDeviceLoginError: typeof import("./oidcCredential.js", { with: { 'resolution-mode': 'import' } }).OIDCDeviceLoginError;
export type OIDCDeviceLoginError = import("./oidcCredential.js", { with: { 'resolution-mode': 'import' } }).OIDCDeviceLoginError;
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
export declare const OidcCredentialClient: typeof import("./oidcCredential.js", { with: { 'resolution-mode': 'import' } }).OidcCredentialClient;
export type OidcCredentialClient = import("./oidcCredential.js", { with: { 'resolution-mode': 'import' } }).OidcCredentialClient;

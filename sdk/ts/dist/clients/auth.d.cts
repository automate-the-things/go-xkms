import type { AuthPaths } from '../config.cjs';
import type { HttpCore } from '../http.cjs';
import type { AuthMeResponse, AuthValidateResponse, TokenResponse, WebAuthnAuthResponse, WebAuthnBeginLoginRequest, WebAuthnBeginRegistrationRequest, WebAuthnCeremonyStart } from '../types/auth.cjs';
import type { AssertionCredentialJSON, AttestationCredentialJSON } from '../webauthn.cjs';
/** WebAuthn session correlation header (pkg/webauthn/http/types.go). */
export declare const HEADER_SESSION_ID = "X-Session-Id";
/** Names the login's tenant on a WebAuthn ceremony finish (go-xkms#2319). */
export declare const HEADER_TENANT_ID = "X-Tenant-Id";
/**
 * Session and WebAuthn authentication client.
 *
 * The token-pair endpoints (loginCert, refresh) ARE the authentication, so
 * they never send a bearer token; loginCert additionally sends
 * `credentials: 'include'` so the browser presents the TLS client
 * certificate / ambient cookies for the mTLS exchange. The introspection
 * endpoints (me, validate, logout) ride the configured TokenProvider.
 */
export declare const AuthClient: typeof import("./auth.js", { with: { 'resolution-mode': 'import' } }).AuthClient;
export type AuthClient = import("./auth.js", { with: { 'resolution-mode': 'import' } }).AuthClient;

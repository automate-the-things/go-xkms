import type { AuthPaths } from '../config.js';
import type { HttpCore } from '../http.js';
import type { AuthMeResponse, AuthValidateResponse, TokenResponse, WebAuthnAuthResponse, WebAuthnBeginLoginRequest, WebAuthnBeginRegistrationRequest, WebAuthnCeremonyStart } from '../types/auth.js';
import type { AssertionCredentialJSON, AttestationCredentialJSON } from '../webauthn.js';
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
export declare class AuthClient {
    private readonly http;
    private readonly paths;
    constructor(http: HttpCore, paths: AuthPaths);
    /**
     * POST {authPaths.loginCert} — exchange the TLS-verified client
     * certificate (PIV / mTLS identity) for a bearer token pair.
     */
    loginCert(): Promise<TokenResponse>;
    /** POST {authPaths.refresh} — rotate a refresh token into a new pair. */
    refresh(refreshToken: string): Promise<TokenResponse>;
    /** GET {authPaths.me} — identity, effective UI permissions, capability flags. */
    me(): Promise<AuthMeResponse>;
    /** GET {authPaths.validate} — lightweight boot-time session probe. */
    validate(): Promise<AuthValidateResponse>;
    /** POST {authPaths.logout} — revoke the refresh-token family (204). */
    logout(refreshToken?: string): Promise<void>;
    /**
     * POST /api/v1/webauthn/registration/begin — enrolls an account's FIRST
     * passkey without a session. Returns the raw go-webauthn creation options
     * envelope plus the session ID from the X-Session-Id response header.
     * Feed `options` to parseCreationOptions. An account that already has a
     * passkey is refused with 403 `registration_refused`; add further passkeys
     * with webAuthnAddCredentialBegin.
     */
    webAuthnRegisterBegin(req: WebAuthnBeginRegistrationRequest): Promise<WebAuthnCeremonyStart>;
    /**
     * POST /api/v1/webauthn/credentials/begin — start adding a passkey to the
     * signed-in account. Rides the configured TokenProvider: the account is the
     * session's own, never one named in the request. Complete the ceremony with
     * webAuthnRegisterFinish under the returned session ID and, when the server
     * returned one, the tenant ID.
     */
    webAuthnAddCredentialBegin(): Promise<WebAuthnCeremonyStart>;
    /**
     * POST /api/v1/webauthn/registration/finish — submit the encoded
     * attestation (encodeAttestationResponse) under the session's
     * X-Session-Id header. Pass the add-passkey begin's tenantId so the
     * server finishes on that tenant's relying party (X-Tenant-Id).
     */
    webAuthnRegisterFinish(sessionId: string, credential: AttestationCredentialJSON, tenantId?: string): Promise<WebAuthnAuthResponse>;
    /**
     * POST /api/v1/webauthn/login/begin — returns the raw go-webauthn
     * request options envelope plus X-Session-Id. Feed `options` to
     * parseRequestOptions. Omit the request body for the discoverable-credential
     * flow. The response never reveals whether the account exists; the user ID
     * arrives only with a successful webAuthnFinishLogin.
     */
    webAuthnBeginLogin(req?: WebAuthnBeginLoginRequest): Promise<WebAuthnCeremonyStart>;
    /**
     * POST /api/v1/webauthn/login/finish — submit the encoded assertion
     * (encodeAssertionResponse) under the session's X-Session-Id header.
     *
     * tenantId is the tenant the login named at begin (`tenant_id`); when it
     * is non-empty it is sent as X-Tenant-Id so finish selects the same
     * tenant's relying party that holds the ceremony session (go-xkms#2319).
     * Omit it when begin named no tenant.
     */
    webAuthnFinishLogin(sessionId: string, credential: AssertionCredentialJSON, tenantId?: string): Promise<WebAuthnAuthResponse>;
}

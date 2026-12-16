/**
 * Shared WebAuthn (FIDO2) serialisation helpers.
 *
 * The browser's Web Authentication API speaks BufferSource (ArrayBuffer /
 * TypedArray) for every binary member, while the xkms server speaks
 * base64url-encoded JSON strings. The server side is the go-webauthn library
 * (github.com/go-webauthn/webauthn), whose wire types decode binary members
 * with base64.RawURLEncoding and whose challenge options are wrapped in a
 * top-level `publicKey` envelope (CredentialCreation / CredentialAssertion).
 *
 * This module is the SINGLE place that bridges the two representations. Every
 * view that calls navigator.credentials.create()/get() must route through it
 * so there is exactly one correct encode/decode implementation.
 *
 * Two classes of bug this module exists to prevent:
 *
 *   1. Envelope leak — the server returns `{ "publicKey": { challenge, ... } }`.
 *      Passing that object straight to navigator.credentials.create() leaves
 *      options.publicKey.challenge undefined (the real challenge is one level
 *      deeper), so the browser throws:
 *        "Failed to read the 'challenge' property ... Required member is undefined."
 *      parseCreationOptions / parseRequestOptions unwrap the envelope.
 *
 *   2. Binary encoding — challenge, user.id, allowCredentials[].id,
 *      excludeCredentials[].id are base64url strings on the wire but must be
 *      ArrayBuffers for the API; the credential the API returns has ArrayBuffer
 *      members that must be re-encoded as base64url strings for the finish call.
 *      The encoded field names match go-webauthn exactly (rawId,
 *      attestationObject, clientDataJSON, authenticatorData, signature,
 *      userHandle) — NOT snake_case and NOT number[] arrays.
 */
/**
 * base64urlToBuffer decodes a base64url (RFC 4648 §5, unpadded) string into an
 * ArrayBuffer. Standard base64 (with +/ and = padding) is also accepted so the
 * helper is tolerant of either server emission.
 */
export declare function base64urlToBuffer(value: string): ArrayBuffer;
/**
 * bufferToBase64url encodes an ArrayBuffer (or ArrayBufferView) into an
 * unpadded base64url string, the form go-webauthn's URLEncodedBase64 decoder
 * (base64.RawURLEncoding) expects.
 */
export declare function bufferToBase64url(buffer: ArrayBuffer | ArrayBufferView): string;
/**
 * WebAuthnEnvelopeError is thrown when the server's challenge options are not
 * in the expected go-webauthn `{ publicKey: { challenge, ... } }` shape (or the
 * already-unwrapped shape with a top-level challenge). It signals a transport
 * or version mismatch rather than a user-cancel, so callers can surface a
 * distinct message.
 */
export declare const WebAuthnEnvelopeError: typeof import("./webauthn.js", { with: { 'resolution-mode': 'import' } }).WebAuthnEnvelopeError;
export type WebAuthnEnvelopeError = import("./webauthn.js", { with: { 'resolution-mode': 'import' } }).WebAuthnEnvelopeError;
/**
 * parseCreationOptions unwraps the server's registration challenge envelope and
 * decodes its binary members (challenge, user.id, excludeCredentials[].id) into
 * ArrayBuffers so the result can be passed directly to
 * navigator.credentials.create({ publicKey }).
 */
export declare function parseCreationOptions(raw: unknown): PublicKeyCredentialCreationOptions;
/**
 * parseRequestOptions unwraps the server's login challenge envelope and decodes
 * its binary members (challenge, allowCredentials[].id) into ArrayBuffers so the
 * result can be passed directly to navigator.credentials.get({ publicKey }).
 */
export declare function parseRequestOptions(raw: unknown): PublicKeyCredentialRequestOptions;
/**
 * AttestationCredentialJSON is the registration response shape go-webauthn's
 * ParseCredentialCreationResponseBytes expects: base64url string members under
 * camelCase keys.
 */
export interface AttestationCredentialJSON {
    id: string;
    rawId: string;
    type: string;
    authenticatorAttachment?: string;
    response: {
        clientDataJSON: string;
        attestationObject: string;
        transports?: string[];
    };
    clientExtensionResults: AuthenticationExtensionsClientOutputs;
}
/**
 * AssertionCredentialJSON is the login response shape go-webauthn's
 * ParseCredentialRequestResponseBytes expects.
 */
export interface AssertionCredentialJSON {
    id: string;
    rawId: string;
    type: string;
    authenticatorAttachment?: string;
    response: {
        clientDataJSON: string;
        authenticatorData: string;
        signature: string;
        userHandle?: string;
    };
    clientExtensionResults: AuthenticationExtensionsClientOutputs;
}
/**
 * encodeAttestationResponse serialises the PublicKeyCredential returned by
 * navigator.credentials.create() into the base64url JSON go-webauthn parses.
 * When the authenticator reports transports they are included (go-webauthn
 * reads response.transports).
 */
export declare function encodeAttestationResponse(credential: PublicKeyCredential): AttestationCredentialJSON;
/**
 * encodeAssertionResponse serialises the PublicKeyCredential returned by
 * navigator.credentials.get() into the base64url JSON go-webauthn parses.
 * userHandle is included only when the authenticator returned one
 * (discoverable-credential flow).
 */
export declare function encodeAssertionResponse(credential: PublicKeyCredential): AssertionCredentialJSON;

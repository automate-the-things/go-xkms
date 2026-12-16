/**
 * Error types shared by every domain client.
 *
 * The xkms REST server writes a small JSON envelope on failure
 * (pkg/api/rest/errors.go writeError / writeErrorWithMessage):
 *
 *   { "error": "<error string>", "message": "<optional detail>", "code": <http status> }
 *
 * The SSH routes use a sibling envelope (pkg/api/rest/handlers_ssh.go
 * sshErrorEnvelope) that carries additional context fields, and the WebAuthn
 * routes use { "error": "<code>", "message": "<detail>" }. All three shapes
 * funnel into XkmsApiError.
 */
/** The REST error envelope as written by the server. */
export interface ErrorEnvelope {
    error: string;
    message?: string;
    code?: number;
    /** SSH envelope extras (409 host-key mismatch, 404 resource, ...). */
    resource?: string;
    host?: string;
    expected?: string;
    received?: string;
}
/**
 * XkmsApiError is thrown when the server answered with a non-2xx status.
 * `code` is the machine-readable error string from the envelope's `error`
 * member (or `http_<status>` when the body was not a JSON envelope);
 * `message` prefers the envelope's human-readable `message`, then `error`,
 * then the HTTP status text. `correlationId` carries the X-Correlation-ID
 * response header when the server emitted one.
 */
export declare const XkmsApiError: typeof import("./errors.js", { with: { 'resolution-mode': 'import' } }).XkmsApiError;
export type XkmsApiError = import("./errors.js", { with: { 'resolution-mode': 'import' } }).XkmsApiError;
/**
 * XkmsNetworkError is thrown when the request never produced an HTTP
 * response (DNS failure, refused connection, aborted fetch, CORS block).
 */
export declare const XkmsNetworkError: typeof import("./errors.js", { with: { 'resolution-mode': 'import' } }).XkmsNetworkError;
export type XkmsNetworkError = import("./errors.js", { with: { 'resolution-mode': 'import' } }).XkmsNetworkError;
/**
 * An SSH sign response whose signature format differs from the requested
 * algorithm (for example a server that ignores `algorithm` and answers in
 * the key's default). Mirrors the Go SDK's UnsupportedSignatureAlgorithmError:
 * the mismatch is refused, never accepted as a fallback.
 */
export declare const UnsupportedSignatureAlgorithmError: typeof import("./errors.js", { with: { 'resolution-mode': 'import' } }).UnsupportedSignatureAlgorithmError;
export type UnsupportedSignatureAlgorithmError = import("./errors.js", { with: { 'resolution-mode': 'import' } }).UnsupportedSignatureAlgorithmError;
/**
 * parseErrorEnvelope maps a failed HTTP response body to an XkmsApiError.
 * Tolerates non-JSON bodies (proxies, HTML error pages).
 */
export declare function parseErrorEnvelope(status: number, statusText: string, bodyText: string, correlationId?: string): XkmsApiError;

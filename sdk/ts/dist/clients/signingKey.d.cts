import type { HttpCore } from '../http.cjs';
import type { ListSigningKeyBindingsResponse, SetSigningKeyBindingRequest, SigningKeyBinding, SigningKeyResolution } from '../types/signingKey.cjs';
/**
 * Repository signing-key bindings of the caller's tenant (go-xkms#1697). A
 * repository path holds slashes, so the calls that name one carry it in the
 * repository query parameter. Mirrors pkg/api/rest/handlers_signing_key.go.
 */
export declare const SigningKeyClient: typeof import("./signingKey.js", { with: { 'resolution-mode': 'import' } }).SigningKeyClient;
export type SigningKeyClient = import("./signingKey.js", { with: { 'resolution-mode': 'import' } }).SigningKeyClient;

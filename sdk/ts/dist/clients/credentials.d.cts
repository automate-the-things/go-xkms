import type { HttpCore } from '../http.cjs';
import type { CredentialStrategyResponse, CredentialSubmitRequest, CredentialSubmitResponse } from '../types/credentials.cjs';
/** Boot-credential submission (unseal secrets, PINs). */
export declare const CredentialsClient: typeof import("./credentials.js", { with: { 'resolution-mode': 'import' } }).CredentialsClient;
export type CredentialsClient = import("./credentials.js", { with: { 'resolution-mode': 'import' } }).CredentialsClient;

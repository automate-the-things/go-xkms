/** Credential-service DTOs. Mirrors pkg/api/rest/handlers_credentials.go. */
import type { Base64 } from './common.js';
export interface CredentialSubmitRequest {
    name: string;
    /** base64-encoded credential value */
    value: Base64;
}
export interface CredentialSubmitResponse {
    status: string;
}
export interface CredentialStrategyResponse {
    strategy: string;
    auto_unseal: boolean;
}

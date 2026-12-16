import type { HttpCore } from '../http.cjs';
import type { PasswordAddRequest, PasswordAddResponse, PasswordDeleteResponse, PasswordDetailResponse, PasswordGenerateRequest, PasswordGenerateResponse, PasswordListResponse, PasswordStoreAccessModeRequest, PasswordStoreAccessModeResponse, PasswordStoreStatusResponse, PasswordStoreUnlockRequest, PasswordUpdateRequest, PasswordUpdateResponse, PasswordVaultEnrollRequest, PasswordVaultEnrollResponse, PasswordVaultRecoverRequest, PasswordVaultRotateRequest, PasswordVaultStatusResponse } from '../types/passwords.cjs';
/** Password store management. */
export declare const PasswordsClient: typeof import("./passwords.js", { with: { 'resolution-mode': 'import' } }).PasswordsClient;
export type PasswordsClient = import("./passwords.js", { with: { 'resolution-mode': 'import' } }).PasswordsClient;

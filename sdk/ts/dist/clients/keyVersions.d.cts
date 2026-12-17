import type { HttpCore } from '../http.cjs';
import type { AllKeyVersionsResponse, KeyVersionStateResponse, ListKeyVersionsResponse, RotateScopeKeysResponse } from '../types/keyVersions.cjs';
/**
 * Key versions. A version is its own backend key: rotating a key
 * (`keys.rotate`) creates its next version and makes it current. Every call
 * acts in the caller's tenant, taken from the caller's identity; no call
 * names a tenant.
 */
export declare const KeyVersionsClient: typeof import("./keyVersions.js", { with: { 'resolution-mode': 'import' } }).KeyVersionsClient;
export type KeyVersionsClient = import("./keyVersions.js", { with: { 'resolution-mode': 'import' } }).KeyVersionsClient;

import type { HttpCore } from '../http.cjs';
import type { AllKeyVersionsResponse, KeyVersionStateResponse, ListKeyVersionsResponse, RotateScopeKeysResponse } from '../types/keyVersions.cjs';
/**
 * Key versions. A version is its own backend key: rotating a key
 * (`keys.rotate`) creates its next version and makes it current. Every call
 * acts in the caller's tenant, taken from the caller's identity; no call
 * names a tenant.
 */
export declare class KeyVersionsClient {
    private readonly http;
    constructor(http: HttpCore);
    /** GET /api/v1/keys/{id}/versions?backend= */
    list(id: string, backend: string): Promise<ListKeyVersionsResponse>;
    /** POST /api/v1/keys/{id}/versions/{version}/enable?backend= */
    enable(id: string, version: number, backend: string): Promise<KeyVersionStateResponse>;
    /** POST /api/v1/keys/{id}/versions/{version}/disable?backend= — the current version cannot be disabled. */
    disable(id: string, version: number, backend: string): Promise<KeyVersionStateResponse>;
    /** POST /api/v1/keys/{id}/versions/{version}/retire?backend= — deletes the version's key material for good. */
    retire(id: string, version: number, backend: string): Promise<KeyVersionStateResponse>;
    /** POST /api/v1/keys/{id}/versions/enable-all?backend= */
    enableAll(id: string, backend: string): Promise<AllKeyVersionsResponse>;
    /** POST /api/v1/keys/{id}/versions/disable-all?backend= — never reaches the current version. */
    disableAll(id: string, backend: string): Promise<AllKeyVersionsResponse>;
    /** POST /api/v1/keys/rotate-all — rotates every key of the caller's tenant, taken from the caller's identity. */
    rotateAll(): Promise<RotateScopeKeysResponse>;
}

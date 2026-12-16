import type { HttpCore } from '../http.cjs';
import type { SealStoreDeleteResponse, SealStoreGetResponse, SealStoreListResponse, SealStorePutRequest, SealStorePutResponse, SealStoreResealResponse, SealStoreStatusResponse } from '../types/platform.cjs';
/** Sealed platform credential store. */
export declare class PlatformClient {
    private readonly http;
    constructor(http: HttpCore);
    /** PUT /api/v1/platform/secrets/{key} */
    putSecret(key: string, req: SealStorePutRequest): Promise<SealStorePutResponse>;
    /** GET /api/v1/platform/secrets/{key} */
    getSecret(key: string): Promise<SealStoreGetResponse>;
    /** DELETE /api/v1/platform/secrets/{key} */
    deleteSecret(key: string): Promise<SealStoreDeleteResponse>;
    /** GET /api/v1/platform/secrets */
    listSecrets(): Promise<SealStoreListResponse>;
    /** POST /api/v1/platform/secrets/{key}/reseal */
    resealSecret(key: string): Promise<SealStoreResealResponse>;
    /** GET /api/v1/platform/status */
    status(): Promise<SealStoreStatusResponse>;
}

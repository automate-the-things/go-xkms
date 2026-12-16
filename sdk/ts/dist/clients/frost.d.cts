import type { HttpCore } from '../http.cjs';
import type { PageQuery } from '../types/common.cjs';
import type { FrostAggregateRequest, FrostAggregateResponse, FrostDeleteKeyResponse, FrostGenerateKeyRequest, FrostGenerateKeyResponse, FrostGenerateNoncesResponse, FrostImportKeyRequest, FrostImportKeyResponse, FrostKeyInfo, FrostListKeysResponse, FrostSignRoundRequest, FrostSignRoundResponse, FrostVerifyRequest, FrostVerifyResponse } from '../types/frost.cjs';
/** FROST threshold signatures. */
export declare class FrostClient {
    private readonly http;
    constructor(http: HttpCore);
    /** POST /api/v1/frost/keys */
    generateKey(req: FrostGenerateKeyRequest): Promise<FrostGenerateKeyResponse>;
    /** POST /api/v1/frost/keys/import */
    importKey(req: FrostImportKeyRequest): Promise<FrostImportKeyResponse>;
    /** GET /api/v1/frost/keys */
    listKeys(page?: PageQuery): Promise<FrostListKeysResponse>;
    /** GET /api/v1/frost/keys/{id} */
    getKey(id: string): Promise<FrostKeyInfo>;
    /** DELETE /api/v1/frost/keys/{id} */
    deleteKey(id: string): Promise<FrostDeleteKeyResponse>;
    /** POST /api/v1/frost/keys/{id}/nonces */
    generateNonces(id: string): Promise<FrostGenerateNoncesResponse>;
    /** POST /api/v1/frost/keys/{id}/sign */
    signRound(id: string, req: FrostSignRoundRequest): Promise<FrostSignRoundResponse>;
    /** POST /api/v1/frost/aggregate */
    aggregate(req: FrostAggregateRequest): Promise<FrostAggregateResponse>;
    /** POST /api/v1/frost/verify */
    verify(req: FrostVerifyRequest): Promise<FrostVerifyResponse>;
}

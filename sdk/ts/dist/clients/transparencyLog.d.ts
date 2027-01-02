import type { HttpCore } from '../http.js';
import type { TransparencyLogAppendRequest, TransparencyLogAppendResponse, TransparencyLogConsistencyProofResponse, TransparencyLogHeadResponse, TransparencyLogInclusionProofResponse } from '../types/transparencyLog.js';
/**
 * The transparency logs of the caller's tenant (go-xkms#1601): append an
 * entry, read the signed head and the RFC 9162 proofs. Every call needs
 * transparency_log:get; an append needs its kind's permission too. The client
 * verifies neither the checkpoint nor the proofs. Mirrors
 * pkg/api/rest/handlers_tlog.go.
 */
export declare class TransparencyLogClient {
    private readonly http;
    constructor(http: HttpCore);
    /** POST /api/v1/transparency-log/{log}/entries — appends an entry under the caller's SPIFFE ID. */
    append(req: TransparencyLogAppendRequest): Promise<TransparencyLogAppendResponse>;
    /** GET /api/v1/transparency-log/{log}/head — the current head and its signed checkpoint. */
    head(log: string, tenantId?: string): Promise<TransparencyLogHeadResponse>;
    /** GET /api/v1/transparency-log/{log}/inclusion-proof — proves entry index is in the tree of size entries. */
    inclusionProof(log: string, index: number, size: number, tenantId?: string): Promise<TransparencyLogInclusionProofResponse>;
    /** GET /api/v1/transparency-log/{log}/consistency-proof — proves the tree of size1 is a prefix of the tree of size2. */
    consistencyProof(log: string, size1: number, size2: number, tenantId?: string): Promise<TransparencyLogConsistencyProofResponse>;
}

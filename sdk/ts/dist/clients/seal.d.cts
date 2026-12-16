import type { HttpCore } from '../http.cjs';
import type { CanSealResponse, SealRequest, SealResponse, UnsealRequest, UnsealResponse } from '../types/seal.cjs';
/** Hardware-backed data sealing. */
export declare class SealClient {
    private readonly http;
    constructor(http: HttpCore);
    /** POST /api/v1/seal */
    seal(req: SealRequest): Promise<SealResponse>;
    /** POST /api/v1/unseal */
    unseal(req: UnsealRequest): Promise<UnsealResponse>;
    /** GET /api/v1/seal/capability?backend= */
    capability(backend?: string): Promise<CanSealResponse>;
}

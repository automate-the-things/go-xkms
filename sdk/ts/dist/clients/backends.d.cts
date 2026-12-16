import type { HttpCore } from '../http.cjs';
import type { PageQuery } from '../types/common.cjs';
import type { BackendInfo, ListBackendsResponse } from '../types/backends.cjs';
/** Crypto backend discovery. */
export declare class BackendsClient {
    private readonly http;
    constructor(http: HttpCore);
    /** GET /api/v1/backends */
    list(page?: PageQuery): Promise<ListBackendsResponse>;
    /** GET /api/v1/backends/{id} */
    get(id: string): Promise<BackendInfo>;
}

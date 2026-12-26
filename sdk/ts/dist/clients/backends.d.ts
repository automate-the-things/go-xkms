import { type HttpCore } from '../http.js';
import type { PageQuery } from '../types/common.js';
import type { BackendInfo, ListBackendsResponse } from '../types/backends.js';
/** Crypto backend discovery. */
export declare class BackendsClient {
    private readonly http;
    constructor(http: HttpCore);
    /** GET /api/v1/backends */
    list(page?: PageQuery): Promise<ListBackendsResponse>;
    /** GET /api/v1/backends/{id} */
    get(id: string): Promise<BackendInfo>;
}

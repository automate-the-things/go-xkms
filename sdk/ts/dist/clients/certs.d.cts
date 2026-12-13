import type { HttpCore } from '../http.cjs';
import type { PageQuery, SuccessResponse } from '../types/common.cjs';
import type { GetCertChainResponse, GetCertResponse, GetTLSCertificateResponse, ListCertsResponse, SaveCertChainRequest, SaveCertRequest } from '../types/certs.cjs';
/** Certificate storage attached to backend keys. */
export declare class CertsClient {
    private readonly http;
    constructor(http: HttpCore);
    /**
     * POST /api/v1/certs?key_id=&backend= — the handler reads key_id and
     * backend from the query string; the body carries the PEM.
     */
    save(keyId: string, backend: string, req: SaveCertRequest): Promise<SuccessResponse>;
    /** GET /api/v1/certs?backend= */
    list(backend?: string, page?: PageQuery): Promise<ListCertsResponse>;
    /** GET /api/v1/certs/{id}?backend= */
    get(id: string, backend: string): Promise<GetCertResponse>;
    /** DELETE /api/v1/certs/{id}?backend= */
    delete(id: string, backend: string): Promise<SuccessResponse>;
    /** HEAD /api/v1/certs/{id}?backend= — true when the certificate exists. */
    exists(id: string, backend: string): Promise<boolean>;
    /** POST /api/v1/certs/{id}/chain */
    saveChain(id: string, req: SaveCertChainRequest): Promise<SuccessResponse>;
    /** GET /api/v1/certs/{id}/chain?backend= */
    getChain(id: string, backend?: string): Promise<GetCertChainResponse>;
    /** GET /api/v1/tls/{id}?backend= — private key + cert + chain bundle. */
    tlsBundle(id: string, backend?: string): Promise<GetTLSCertificateResponse>;
}

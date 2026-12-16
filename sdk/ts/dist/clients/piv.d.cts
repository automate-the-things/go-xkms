import type { HttpCore } from '../http.cjs';
import type { SuccessResponse } from '../types/common.cjs';
import type { GeneratePIVCSRRequest, GeneratePIVCSRResponse, GeneratePIVKeyRequest, GeneratePIVKeyResponse, GetPIVCertificateResponse, ListPIVSlotsResponse, StorePIVCertificateRequest } from '../types/piv.cjs';
/** PIV smart-card slot operations. */
export declare class PivClient {
    private readonly http;
    constructor(http: HttpCore);
    /** GET /api/v1/piv/slots?backend= */
    listSlots(backend?: string): Promise<ListPIVSlotsResponse>;
    /** GET /api/v1/piv/slots/{slot}/certificate?backend=&format= */
    getCertificate(slot: string, backend?: string, format?: string): Promise<GetPIVCertificateResponse>;
    /** POST /api/v1/piv/slots/{slot}/certificate */
    storeCertificate(slot: string, req: StorePIVCertificateRequest): Promise<SuccessResponse>;
    /** DELETE /api/v1/piv/slots/{slot}/certificate?backend= */
    deleteCertificate(slot: string, backend?: string): Promise<SuccessResponse>;
    /** POST /api/v1/piv/slots/{slot}/generate */
    generateKey(slot: string, req: GeneratePIVKeyRequest): Promise<GeneratePIVKeyResponse>;
    /** POST /api/v1/piv/slots/{slot}/import */
    importCertificate(slot: string, req: StorePIVCertificateRequest): Promise<SuccessResponse>;
    /** GET /api/v1/piv/slots/{slot}/export?backend=&format= */
    exportCertificate(slot: string, backend?: string, format?: string): Promise<GetPIVCertificateResponse>;
    /** POST /api/v1/piv/slots/{slot}/csr */
    generateCSR(slot: string, req: GeneratePIVCSRRequest): Promise<GeneratePIVCSRResponse>;
}

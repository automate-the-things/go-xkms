import { type HttpCore } from '../http.cjs';
import type { SuccessResponse } from '../types/common.cjs';
import type { GeneratePIVCSRRequest, GeneratePIVCSRResponse, GeneratePIVKeyRequest, GeneratePIVKeyResponse, GetPIVCertificateResponse, ListPIVSlotsResponse, StorePIVCertificateRequest } from '../types/piv.cjs';
/** PIV smart-card slot operations. */
export declare const PivClient: typeof import("./piv.js", { with: { 'resolution-mode': 'import' } }).PivClient;
export type PivClient = import("./piv.js", { with: { 'resolution-mode': 'import' } }).PivClient;

import { type HttpCore } from '../http.cjs';
import type { PageQuery, SuccessResponse } from '../types/common.cjs';
import type { GetCertChainResponse, GetCertResponse, GetTLSCertificateResponse, ListCertsResponse, SaveCertChainRequest, SaveCertRequest } from '../types/certs.cjs';
/** Certificate storage attached to backend keys. */
export declare const CertsClient: typeof import("./certs.js", { with: { 'resolution-mode': 'import' } }).CertsClient;
export type CertsClient = import("./certs.js", { with: { 'resolution-mode': 'import' } }).CertsClient;

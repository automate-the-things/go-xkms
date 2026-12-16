import type { HttpCore } from '../http.cjs';
import type { CanSealResponse, SealRequest, SealResponse, UnsealRequest, UnsealResponse } from '../types/seal.cjs';
/** Hardware-backed data sealing. */
export declare const SealClient: typeof import("./seal.js", { with: { 'resolution-mode': 'import' } }).SealClient;
export type SealClient = import("./seal.js", { with: { 'resolution-mode': 'import' } }).SealClient;

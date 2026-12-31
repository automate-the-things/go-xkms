import type { HttpCore } from '../http.cjs';
import type { TransparencyLogAppendRequest, TransparencyLogAppendResponse, TransparencyLogConsistencyProofResponse, TransparencyLogHeadResponse, TransparencyLogInclusionProofResponse } from '../types/transparencyLog.cjs';
/**
 * The transparency logs of the caller's tenant (go-xkms#1601): append an
 * entry, read the signed head and the RFC 9162 proofs. Every call needs
 * transparency_log:get; an append needs its kind's permission too. The client
 * verifies neither the checkpoint nor the proofs. Mirrors
 * pkg/api/rest/handlers_tlog.go.
 */
export declare const TransparencyLogClient: typeof import("./transparencyLog.js", { with: { 'resolution-mode': 'import' } }).TransparencyLogClient;
export type TransparencyLogClient = import("./transparencyLog.js", { with: { 'resolution-mode': 'import' } }).TransparencyLogClient;

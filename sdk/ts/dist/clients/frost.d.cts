import { type HttpCore } from '../http.cjs';
import type { PageQuery } from '../types/common.cjs';
import type { FrostAggregateRequest, FrostAggregateResponse, FrostDeleteKeyResponse, FrostGenerateKeyRequest, FrostGenerateKeyResponse, FrostGenerateNoncesResponse, FrostImportKeyRequest, FrostImportKeyResponse, FrostKeyInfo, FrostListKeysResponse, FrostSignRoundRequest, FrostSignRoundResponse, FrostVerifyRequest, FrostVerifyResponse } from '../types/frost.cjs';
/** FROST threshold signatures. */
export declare const FrostClient: typeof import("./frost.js", { with: { 'resolution-mode': 'import' } }).FrostClient;
export type FrostClient = import("./frost.js", { with: { 'resolution-mode': 'import' } }).FrostClient;

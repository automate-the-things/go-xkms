import { type HttpCore } from '../http.cjs';
import type { SealStoreDeleteResponse, SealStoreGetResponse, SealStoreListResponse, SealStorePutRequest, SealStorePutResponse, SealStoreResealResponse, SealStoreStatusResponse } from '../types/platform.cjs';
/** Sealed platform credential store. */
export declare const PlatformClient: typeof import("./platform.js", { with: { 'resolution-mode': 'import' } }).PlatformClient;
export type PlatformClient = import("./platform.js", { with: { 'resolution-mode': 'import' } }).PlatformClient;

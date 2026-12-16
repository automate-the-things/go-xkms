/** Sealed platform store DTOs. Mirrors pkg/api/rest/seal_store_handlers.go. */
import type { Base64 } from './common.cjs';
export interface SealStorePutRequest {
    name: string;
    /** base64-encoded secret bytes */
    secret: Base64;
}
export interface SealStorePutResponse {
    name: string;
    message: string;
}
export interface SealStoreGetResponse {
    name: string;
    /** base64-encoded secret bytes */
    secret: Base64;
}
export interface SealStoreListResponse {
    names: string[];
    total: number;
}
export interface SealStoreDeleteResponse {
    message: string;
}
export interface SealStoreResealResponse {
    name: string;
    message: string;
}
export interface SealStoreStatusResponse {
    available: boolean;
    names: string[];
    total: number;
}

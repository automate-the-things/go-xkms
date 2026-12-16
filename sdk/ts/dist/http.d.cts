/**
 * The single HTTP request core every domain client routes through. Nothing
 * else in the SDK builds URLs, attaches Authorization headers, or decodes
 * error envelopes — this module is the one place those concerns live.
 */
import type { XkmsClientConfig } from './config.cjs';
/** Query values; undefined / null / '' members are omitted from the URL. */
export type QueryParams = Record<string, string | number | boolean | undefined | null>;
/** HTTP methods used by the xkms REST surface. */
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD';
/** Per-request options for the core. */
export interface RequestOptions {
    /** Query string parameters appended to the path. */
    query?: QueryParams;
    /** JSON body; serialized when not undefined. */
    body?: unknown;
    /** Extra request headers (e.g. X-Session-Id for WebAuthn ceremonies). */
    headers?: Record<string, string>;
    /** Attach `Authorization: Bearer <token>` (default true when a token provider exists). */
    auth?: boolean;
    /** fetch credentials mode (loginCert uses 'include' for the mTLS exchange). */
    credentials?: RequestCredentials;
    /** How to decode a successful response body. Default 'json'; 204 always yields undefined. */
    parse?: 'json' | 'text' | 'void';
    /** Non-2xx statuses that resolve instead of throwing (e.g. HEAD 404 existence probes). */
    okOn?: number[];
}
/** A decoded response paired with the raw Response (for header access). */
export interface HttpResult<T> {
    data: T;
    response: Response;
}
/** buildURL joins baseURL + path and encodes query parameters. */
export declare function buildURL(baseURL: string, path: string, query?: QueryParams): string;
/** encodePathSegment escapes a single URL path segment (share server URLs, hostnames, ...). */
export declare function encodePathSegment(segment: string): string;
/** HttpCore issues authenticated JSON requests against one xkms server. */
export declare class HttpCore {
    readonly baseURL: string;
    private readonly token;
    private readonly fetchImpl;
    constructor(config: Pick<XkmsClientConfig, 'baseURL' | 'token' | 'fetch'>);
    /** request performs a call and returns the decoded body. */
    request<T>(method: HttpMethod, path: string, opts?: RequestOptions): Promise<T>;
    /** requestRaw performs a call and returns the decoded body plus the Response. */
    requestRaw<T>(method: HttpMethod, path: string, opts?: RequestOptions): Promise<HttpResult<T>>;
}

/**
 * TokenProvider yields the current bearer token. It runs once per request so
 * a refreshing session store can always hand out the newest access token.
 * Return an empty string (or undefined-equivalent empty value) to send the
 * request without an Authorization header.
 */
export type TokenProvider = () => string | Promise<string>;
/** Session/auth endpoint paths, overridable per deployment. */
export interface AuthPaths {
    loginCert: string;
    refresh: string;
    validate: string;
    logout: string;
    me: string;
    capabilities: string;
}
/** The default auth endpoint paths served by xkmsd's REST transport. */
export declare const DEFAULT_AUTH_PATHS: AuthPaths;
/** XkmsClientConfig configures the XkmsClient facade and every domain client. */
export interface XkmsClientConfig {
    /** Server origin, e.g. `https://xkms.example.com:8443`. */
    baseURL: string;
    /** Optional bearer token source, resolved per request. */
    token?: TokenProvider;
    /** Injectable fetch (tests, Node polyfills). Defaults to globalThis.fetch. */
    fetch?: typeof fetch;
    /** Auth endpoint path overrides; missing members use DEFAULT_AUTH_PATHS. */
    authPaths?: Partial<AuthPaths>;
}
/** resolveAuthPaths merges configured overrides over the defaults. */
export declare function resolveAuthPaths(overrides?: Partial<AuthPaths>): AuthPaths;

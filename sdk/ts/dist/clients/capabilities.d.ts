import type { AuthPaths } from '../config.js';
import type { HttpCore } from '../http.js';
import type { CapabilitiesResponse } from '../types/capabilities.js';
/**
 * Unauthenticated capability discovery: the server version and the coarse
 * flags a login page needs to choose its sign-in options. The full map of
 * wired subsystems is the `capabilities` member of GET /api/v1/auth/me
 * (AuthClient.me), for signed-in callers only.
 */
export declare class CapabilitiesClient {
    private readonly http;
    private readonly paths;
    constructor(http: HttpCore, paths: AuthPaths);
    /** GET {authPaths.capabilities} — server version and login-page flags. */
    get(): Promise<CapabilitiesResponse>;
}

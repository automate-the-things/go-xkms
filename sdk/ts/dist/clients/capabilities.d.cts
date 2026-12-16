import type { AuthPaths } from '../config.cjs';
import type { HttpCore } from '../http.cjs';
/**
 * Deployment capability flags: which optional subsystems (webauthn, ca,
 * tenants, ssh, ...) this server wired. The canonical source is the
 * `capabilities` member of GET /api/v1/auth/me (handlers_auth.go
 * capabilityFlags); deployments that expose a dedicated capabilities
 * endpoint serve the same map at the configured `authPaths.capabilities`
 * path (default /api/v1/capabilities).
 */
export declare class CapabilitiesClient {
    private readonly http;
    private readonly paths;
    constructor(http: HttpCore, paths: AuthPaths);
    /** GET {authPaths.capabilities} -> { "<capability>": boolean, ... } */
    get(): Promise<Record<string, boolean>>;
}

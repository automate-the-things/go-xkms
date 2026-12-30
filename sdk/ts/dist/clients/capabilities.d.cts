import type { AuthPaths } from '../config.cjs';
import type { HttpCore } from '../http.cjs';
import type { CapabilitiesResponse } from '../types/capabilities.cjs';
/**
 * Unauthenticated capability discovery: the server version and the coarse
 * flags a login page needs to choose its sign-in options. The full map of
 * wired subsystems is the `capabilities` member of GET /api/v1/auth/me
 * (AuthClient.me), for signed-in callers only.
 */
export declare const CapabilitiesClient: typeof import("./capabilities.js", { with: { 'resolution-mode': 'import' } }).CapabilitiesClient;
export type CapabilitiesClient = import("./capabilities.js", { with: { 'resolution-mode': 'import' } }).CapabilitiesClient;

/**
 * Mirrors pkg/api/rest/handlers_capabilities.go capabilitiesResponse
 * (GET /api/v1/capabilities).
 */
export interface CapabilitiesResponse {
    version: string;
    webauthn_enabled: boolean;
    piv_login_enabled: boolean;
    ui_enabled: boolean;
}

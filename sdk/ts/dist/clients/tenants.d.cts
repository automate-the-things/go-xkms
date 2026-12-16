import type { HttpCore } from '../http.cjs';
import type { PageQuery } from '../types/common.cjs';
import type { CreateTenantRequest, ListTenantsResponse, SetTenantTPMModeRequest, TenantTPMModeResponse, TenantVTPMStatusResponse, UpdateTenantEntitlementsRequest, UpdateTenantEntitlementsResponse, UpdateTenantQuotasRequest, UpdateTenantQuotasResponse, WrappedTenantResponse } from '../types/tenants.cjs';
/** Tenant lifecycle, entitlements, and quotas. */
export declare const TenantsClient: typeof import("./tenants.js", { with: { 'resolution-mode': 'import' } }).TenantsClient;
export type TenantsClient = import("./tenants.js", { with: { 'resolution-mode': 'import' } }).TenantsClient;

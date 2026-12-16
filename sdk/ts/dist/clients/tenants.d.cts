import type { HttpCore } from '../http.cjs';
import type { PageQuery } from '../types/common.cjs';
import type { CreateTenantRequest, ListTenantsResponse, SetTenantTPMModeRequest, TenantTPMModeResponse, TenantVTPMStatusResponse, UpdateTenantEntitlementsRequest, UpdateTenantEntitlementsResponse, UpdateTenantQuotasRequest, UpdateTenantQuotasResponse, WrappedTenantResponse } from '../types/tenants.cjs';
/** Tenant lifecycle, entitlements, and quotas. */
export declare class TenantsClient {
    private readonly http;
    constructor(http: HttpCore);
    /** POST /api/v1/tenants/ */
    create(req: CreateTenantRequest): Promise<WrappedTenantResponse>;
    /** GET /api/v1/tenants/ */
    list(page?: PageQuery): Promise<ListTenantsResponse>;
    /** GET /api/v1/tenants/{tenantID} */
    get(tenantId: string): Promise<WrappedTenantResponse>;
    /** DELETE /api/v1/tenants/{tenantID} (204). */
    delete(tenantId: string): Promise<void>;
    /** PUT /api/v1/tenants/{tenantID}/entitlements */
    updateEntitlements(tenantId: string, req: UpdateTenantEntitlementsRequest): Promise<UpdateTenantEntitlementsResponse>;
    /** PUT /api/v1/tenants/{tenantID}/quotas */
    updateQuotas(tenantId: string, req: UpdateTenantQuotasRequest): Promise<UpdateTenantQuotasResponse>;
    /**
     * GET /api/v1/tenants/{tenantID}/tpm — a tenant's TPM mode. System-scope
     * only.
     */
    getTPMMode(tenantId: string): Promise<TenantTPMModeResponse>;
    /**
     * PUT /api/v1/tenants/{tenantID}/tpm — changes a tenant's TPM mode.
     * Refused while the tenant's scope holds objects or policies.
     */
    setTPMMode(tenantId: string, req: SetTenantTPMModeRequest): Promise<TenantTPMModeResponse>;
    /** GET /api/v1/tenants/{tenantID}/tpm/vtpm — a vtpm-mode tenant's virtual TPM. */
    vtpmStatus(tenantId: string): Promise<TenantVTPMStatusResponse>;
    /** POST /api/v1/tenants/{tenantID}/tpm/vtpm/start */
    vtpmStart(tenantId: string): Promise<TenantVTPMStatusResponse>;
    /** POST /api/v1/tenants/{tenantID}/tpm/vtpm/stop */
    vtpmStop(tenantId: string): Promise<TenantVTPMStatusResponse>;
}

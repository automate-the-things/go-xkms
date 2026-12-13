import type { HttpCore } from '../http.cjs';
import type { TPMAuthorityRotateResponse, TPMObjectKind, TPMObjectPolicyResponse, TPMPolicy, TPMPolicyBranch, TPMPolicyBranchUpdate, TPMPolicyCreateRequest, TPMPolicyDeleteRequest, TPMPolicyListResponse, TPMPolicyObjectsResponse, TPMPolicyVerifyResponse } from '../types/tpmPolicy.cjs';
/**
 * Returns a branch holding one pcr condition over pcrs of bank: the whole of
 * a policy that approves one PCR state. Mirrors
 * pkg/api/transport.TPMPolicyPCRBranch.
 */
export declare function pcrBranch(bank: string, pcrs: number[]): TPMPolicyBranch;
/**
 * Named TPM policies: PCR-bank capture, approval lifecycle, auto-unseal, and
 * the objects (keys / sealed data) bound to them. Mirrors
 * pkg/api/rest/handlers_tpm_policy.go and pkg/api/rest/wire.TPMPolicyClient.
 * See docs/tpm-policies/api.md.
 */
export declare class TpmPolicyClient {
    private readonly http;
    constructor(http: HttpCore);
    /** POST /api/v1/tpm/policies — captures the live values of its pcr conditions. */
    create(req: TPMPolicyCreateRequest): Promise<TPMPolicy>;
    /** GET /api/v1/tpm/policies?tenant_id= */
    list(tenantId?: string): Promise<TPMPolicyListResponse>;
    /** GET /api/v1/tpm/policies/{name}?tenant_id= */
    get(name: string, tenantId?: string): Promise<TPMPolicy>;
    /**
     * POST /api/v1/tpm/policies/{name}/update — updates one named branch from a
     * signed CoRIM. A policy with a pcr condition needs branchUpdate: the
     * branch and its signed reference values
     * (pkg/api/transport.TPMPolicyUpdateRequest); the server never captures
     * live PCR values. Without branchUpdate it re-approves a policy that has
     * no pcr condition, and refuses one that has.
     */
    update(name: string, tenantId?: string, branchUpdate?: TPMPolicyBranchUpdate): Promise<TPMPolicy>;
    /** POST /api/v1/tpm/policies/{name}/revoke — withdraws the approval. */
    revoke(name: string, tenantId?: string): Promise<TPMPolicy>;
    /** POST /api/v1/tpm/policies/{name}/verify — compares captured vs. live PCR values. */
    verify(name: string, tenantId?: string): Promise<TPMPolicyVerifyResponse>;
    /**
     * DELETE /api/v1/tpm/policies/{name} (204). Refused with 409 while any
     * object is assigned to the policy.
     */
    delete(name: string, req?: TPMPolicyDeleteRequest): Promise<void>;
    /** GET /api/v1/tpm/policies/{name}/objects?tenant_id= — objects bound to the policy. */
    objects(name: string, tenantId?: string): Promise<TPMPolicyObjectsResponse>;
    /**
     * POST /api/v1/tpm/policies/{name}/auto-unseal — setting it clears the
     * mark from every other policy of the tenant.
     */
    setAutoUnseal(name: string, enabled: boolean, tenantId?: string): Promise<TPMPolicy>;
    /** POST /api/v1/tpm/policies/{name}/description — an empty description clears it. */
    setDescription(name: string, description: string, tenantId?: string): Promise<TPMPolicy>;
    /** GET /api/v1/keys/{id}/tpm-policy?tenant_id=&kind= — the policy an object was created under. */
    keyPolicy(keyId: string, opts?: {
        tenantId?: string;
        kind?: TPMObjectKind;
    }): Promise<TPMObjectPolicyResponse>;
    /** POST /api/v1/tpm/authority/rotate — rotates a tenant's policy authority. */
    rotateAuthority(tenantId?: string): Promise<TPMAuthorityRotateResponse>;
}

// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

import { encodePathSegment, type HttpCore } from '../http.js';
import type {
  TPMAuthorityRotateResponse,
  TPMObjectKind,
  TPMObjectPolicyResponse,
  TPMPolicy,
  TPMPolicyBranch,
  TPMPolicyBranchUpdate,
  TPMPolicyCreateRequest,
  TPMPolicyDeleteRequest,
  TPMPolicyListResponse,
  TPMPolicyObjectsResponse,
  TPMPolicyVerifyResponse,
} from '../types/tpmPolicy.js';

const BASE = '/api/v1/tpm/policies';

/**
 * Returns a branch holding one pcr condition over pcrs of bank: the whole of
 * a policy that approves one PCR state. Mirrors
 * pkg/api/transport.TPMPolicyPCRBranch.
 */
export function pcrBranch(bank: string, pcrs: number[]): TPMPolicyBranch {
  return { conditions: [{ type: 'pcr', bank, pcrs }] };
}

function policyPath(name: string, action?: string): string {
  const path = `${BASE}/${encodePathSegment(name)}`;
  return action ? `${path}/${action}` : path;
}

/**
 * Named TPM policies: PCR-bank capture, approval lifecycle, auto-unseal, and
 * the objects (keys / sealed data) bound to them. Mirrors
 * pkg/api/rest/handlers_tpm_policy.go and pkg/api/rest/wire.TPMPolicyClient.
 * See docs/tpm-policies/api.md.
 */
export class TpmPolicyClient {
  constructor(private readonly http: HttpCore) {}

  /** POST /api/v1/tpm/policies — captures the live values of its pcr conditions. */
  create(req: TPMPolicyCreateRequest): Promise<TPMPolicy> {
    return this.http.request('POST', BASE, { body: req });
  }

  /** GET /api/v1/tpm/policies?tenant_id= */
  list(tenantId?: string): Promise<TPMPolicyListResponse> {
    return this.http.request('GET', BASE, { query: { tenant_id: tenantId } });
  }

  /** GET /api/v1/tpm/policies/{name}?tenant_id= */
  get(name: string, tenantId?: string): Promise<TPMPolicy> {
    return this.http.request('GET', policyPath(name), { query: { tenant_id: tenantId } });
  }

  /**
   * POST /api/v1/tpm/policies/{name}/update — updates one named branch from a
   * signed CoRIM. A policy with a pcr condition needs branchUpdate: the
   * branch and its signed reference values
   * (pkg/api/transport.TPMPolicyUpdateRequest); the server never captures
   * live PCR values. Without branchUpdate it re-approves a policy that has
   * no pcr condition, and refuses one that has.
   */
  update(name: string, tenantId?: string, branchUpdate?: TPMPolicyBranchUpdate): Promise<TPMPolicy> {
    return this.http.request('POST', policyPath(name, 'update'), {
      // Only the update's own fields are copied: a branchUpdate object with
      // extra properties (TypeScript admits them) must never replace the
      // explicit tenantId or name.
      body: branchUpdate
        ? { tenant_id: tenantId, name, branch: branchUpdate.branch, reference_values: branchUpdate.reference_values }
        : { tenant_id: tenantId, name },
    });
  }

  /** POST /api/v1/tpm/policies/{name}/revoke — withdraws the approval. */
  revoke(name: string, tenantId?: string): Promise<TPMPolicy> {
    return this.http.request('POST', policyPath(name, 'revoke'), {
      body: { tenant_id: tenantId, name },
    });
  }

  /** POST /api/v1/tpm/policies/{name}/verify — compares captured vs. live PCR values. */
  verify(name: string, tenantId?: string): Promise<TPMPolicyVerifyResponse> {
    return this.http.request('POST', policyPath(name, 'verify'), {
      body: { tenant_id: tenantId, name },
    });
  }

  /**
   * DELETE /api/v1/tpm/policies/{name} (204). Refused with 409 while any
   * object is assigned to the policy.
   */
  async delete(name: string, req: TPMPolicyDeleteRequest = {}): Promise<void> {
    await this.http.request<void>('DELETE', policyPath(name), {
      body: { tenant_id: req.tenant_id, owner_auth: req.owner_auth },
      parse: 'void',
    });
  }

  /** GET /api/v1/tpm/policies/{name}/objects?tenant_id= — objects bound to the policy. */
  objects(name: string, tenantId?: string): Promise<TPMPolicyObjectsResponse> {
    return this.http.request('GET', policyPath(name, 'objects'), {
      query: { tenant_id: tenantId },
    });
  }

  /**
   * POST /api/v1/tpm/policies/{name}/auto-unseal — setting it clears the
   * mark from every other policy of the tenant.
   */
  setAutoUnseal(name: string, enabled: boolean, tenantId?: string): Promise<TPMPolicy> {
    return this.http.request('POST', policyPath(name, 'auto-unseal'), {
      body: { tenant_id: tenantId, name, enabled },
    });
  }

  /** POST /api/v1/tpm/policies/{name}/description — an empty description clears it. */
  setDescription(name: string, description: string, tenantId?: string): Promise<TPMPolicy> {
    return this.http.request('POST', policyPath(name, 'description'), {
      body: { tenant_id: tenantId, name, description },
    });
  }

  /** GET /api/v1/keys/{id}/tpm-policy?tenant_id=&kind= — the policy an object was created under. */
  keyPolicy(
    keyId: string,
    opts: { tenantId?: string; kind?: TPMObjectKind } = {},
  ): Promise<TPMObjectPolicyResponse> {
    return this.http.request('GET', `/api/v1/keys/${encodePathSegment(keyId)}/tpm-policy`, {
      query: { tenant_id: opts.tenantId, kind: opts.kind },
    });
  }

  /** POST /api/v1/tpm/authority/rotate — rotates a tenant's policy authority. */
  rotateAuthority(tenantId?: string): Promise<TPMAuthorityRotateResponse> {
    return this.http.request('POST', '/api/v1/tpm/authority/rotate', {
      body: { tenant_id: tenantId },
    });
  }
}

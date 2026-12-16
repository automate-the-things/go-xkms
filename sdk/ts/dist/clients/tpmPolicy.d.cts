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
export declare const TpmPolicyClient: typeof import("./tpmPolicy.js", { with: { 'resolution-mode': 'import' } }).TpmPolicyClient;
export type TpmPolicyClient = import("./tpmPolicy.js", { with: { 'resolution-mode': 'import' } }).TpmPolicyClient;

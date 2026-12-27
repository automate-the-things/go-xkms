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

import type { HttpCore } from '../http.js';
import type {
  AppraiseAttestationQuoteRequest,
  AttestationEndorsement,
  AttestationReferenceValues,
  AttestationResult,
  EndorsementKind,
  ListAttestationEndorsementsResponse,
  ListAttestationReferenceValuesResponse,
  PutAttestationEndorsementRequest,
  PutAttestationReferenceValuesRequest,
} from '../types/attestationAppraisal.js';

const ENDORSEMENTS = '/api/v1/attestation/endorsements';
const REFERENCE_VALUES = '/api/v1/attestation/reference-values';
// One stored record of reference values, named by the `name` query
// parameter (pkg/api/rest/wire/attestation_appraisal.go).
const REFERENCE_VALUES_ENTRY = '/api/v1/attestation/reference-values/entry';
const APPRAISE = '/api/v1/attestation/appraise';

// The banks the Verifier replays a launch log in
// (pkg/attestation/appraisal ReplayMeasurementLog), by the names it matches.
const LAUNCH_LOG_BANKS: ReadonlySet<string | undefined> = new Set(['sha256', 'sha384', 'sha512']);

/**
 * The attestation Verifier of the caller's tenant (go-xkms#1608): trust
 * anchors, signed reference values and quote appraisal. Mirrors
 * pkg/api/rest/handlers_attestation_appraisal.go.
 */
export class AttestationAppraisalClient {
  constructor(private readonly http: HttpCore) {}

  /** PUT /api/v1/attestation/endorsements — stores a trust anchor. */
  putEndorsement(req: PutAttestationEndorsementRequest): Promise<AttestationEndorsement> {
    return this.http.request('PUT', ENDORSEMENTS, { body: req });
  }

  /** GET /api/v1/attestation/endorsements?kind= — the tenant's trust anchors, of one kind when given. */
  listEndorsements(kind?: EndorsementKind): Promise<ListAttestationEndorsementsResponse> {
    return this.http.request('GET', ENDORSEMENTS, { query: { kind } });
  }

  /** DELETE /api/v1/attestation/endorsements?name= (204). */
  async deleteEndorsement(name: string): Promise<void> {
    await this.http.request<void>('DELETE', ENDORSEMENTS, { query: { name } });
  }

  /** PUT /api/v1/attestation/reference-values — verifies and stores a signed CoRIM. */
  putReferenceValues(req: PutAttestationReferenceValuesRequest): Promise<AttestationReferenceValues> {
    return this.http.request('PUT', REFERENCE_VALUES, { body: req });
  }

  /** GET /api/v1/attestation/reference-values/entry?name=. */
  getReferenceValues(name: string): Promise<AttestationReferenceValues> {
    return this.http.request('GET', REFERENCE_VALUES_ENTRY, { query: { name } });
  }

  /** GET /api/v1/attestation/reference-values — the tenant's reference values. */
  listReferenceValues(): Promise<ListAttestationReferenceValuesResponse> {
    return this.http.request('GET', REFERENCE_VALUES);
  }

  /** DELETE /api/v1/attestation/reference-values/entry?name= (204). */
  async deleteReferenceValues(name: string): Promise<void> {
    await this.http.request<void>('DELETE', REFERENCE_VALUES_ENTRY, { query: { name } });
  }

  /**
   * POST /api/v1/attestation/appraise — appraises a TPM quote against stored
   * reference values. A request carrying a launch log without the bank the
   * PCRs were quoted in rejects with a TypeError before anything is sent:
   * the Verifier would judge every logged launch on a quoted register as
   * forged, because its bank differs from the empty one. A bank the
   * Verifier cannot replay a launch log in (anything but "sha256", "sha384"
   * or "sha512", spelled so: the Verifier matches the name exactly) rejects
   * the same way.
   */
  appraiseQuote(req: AppraiseAttestationQuoteRequest): Promise<AttestationResult> {
    if (req.launch_log !== undefined && !req.pcr_bank) {
      return Promise.reject(new TypeError('appraiseQuote: a launch_log requires the pcr_bank the PCRs were quoted in'));
    }
    if (req.launch_log !== undefined && !LAUNCH_LOG_BANKS.has(req.pcr_bank)) {
      return Promise.reject(
        new TypeError(`appraiseQuote: pcr_bank ${JSON.stringify(req.pcr_bank)} is not a bank a launch_log replays in (sha256, sha384, sha512)`),
      );
    }
    return this.http.request('POST', APPRAISE, { body: req });
  }
}

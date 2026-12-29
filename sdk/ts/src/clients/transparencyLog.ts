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
  TransparencyLogAppendRequest,
  TransparencyLogAppendResponse,
  TransparencyLogConsistencyProofResponse,
  TransparencyLogHeadResponse,
  TransparencyLogInclusionProofResponse,
} from '../types/transparencyLog.js';

// Stands in the path of an append that names no log: the entry's kind
// selects it (pkg/api/rest/wire/tlog.go TransparencyLogOfKind).
const LOG_OF_KIND = '-';

function path(log: string | undefined, verb: string): string {
  return `/api/v1/transparency-log/${encodeURIComponent(log || LOG_OF_KIND)}/${verb}`;
}

/**
 * The transparency logs of the caller's tenant (go-xkms#1601): append an
 * entry, read the signed head and the RFC 9162 proofs. Every call needs
 * transparency_log:get; an append needs its kind's permission too. The client
 * verifies neither the checkpoint nor the proofs. Mirrors
 * pkg/api/rest/handlers_tlog.go.
 */
export class TransparencyLogClient {
  constructor(private readonly http: HttpCore) {}

  /** POST /api/v1/transparency-log/{log}/entries — appends an entry under the caller's SPIFFE ID. */
  append(req: TransparencyLogAppendRequest): Promise<TransparencyLogAppendResponse> {
    return this.http.request('POST', path(req.log, 'entries'), { body: req });
  }

  /** GET /api/v1/transparency-log/{log}/head — the current head and its signed checkpoint. */
  head(log: string, tenantId?: string): Promise<TransparencyLogHeadResponse> {
    return this.http.request('GET', path(log, 'head'), { query: { tenant_id: tenantId } });
  }

  /** GET /api/v1/transparency-log/{log}/inclusion-proof — proves entry index is in the tree of size entries. */
  inclusionProof(log: string, index: number, size: number, tenantId?: string): Promise<TransparencyLogInclusionProofResponse> {
    return this.http.request('GET', path(log, 'inclusion-proof'), { query: { tenant_id: tenantId, index, size } });
  }

  /** GET /api/v1/transparency-log/{log}/consistency-proof — proves the tree of size1 is a prefix of the tree of size2. */
  consistencyProof(log: string, size1: number, size2: number, tenantId?: string): Promise<TransparencyLogConsistencyProofResponse> {
    return this.http.request('GET', path(log, 'consistency-proof'), { query: { tenant_id: tenantId, size1, size2 } });
  }
}

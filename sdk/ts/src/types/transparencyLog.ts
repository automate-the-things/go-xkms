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

/**
 * The transparency logs of the caller's tenant (go-xkms#1601). Mirrors
 * pkg/api/transport/types_tlog.go.
 */

import type { Base64 } from './common.js';

/**
 * The entry kinds a caller may append. go-xkms writes "cert-issued",
 * "image-signed", "revoked" and "ca-ceremony" itself and refuses them here.
 */
export type TransparencyLogKind =
  | 'external'
  | 'manifest-head'
  | 'manifest-head-revoked'
  | 'manifest-declaration'
  | 'manifest-declaration-revoked'
  | 'validation-registry-revision';

/** Mirrors transport.TransparencyLogAppendRequest. */
export interface TransparencyLogAppendRequest {
  tenant_id?: string;
  /** The log the kind belongs to; omit it and the kind selects it. */
  log?: string;
  kind: TransparencyLogKind;
  /** What an external entry records; no other kind has it. */
  event?: string;
  /** The document's SHA-256 in lower-case hex. */
  sha256: string;
  /** Why a revocation kind revokes; no other kind has it. */
  reason?: string;
}

/** Mirrors transport.TransparencyLogAppendResponse. */
export interface TransparencyLogAppendResponse {
  log: string;
  index: number;
}

/** Mirrors transport.TransparencyLogHeadResponse. */
export interface TransparencyLogHeadResponse {
  log: string;
  size: number;
  root: Base64;
  /** The C2SP signed note over the head. */
  checkpoint: Base64;
}

/** Mirrors transport.TransparencyLogInclusionProofResponse. */
export interface TransparencyLogInclusionProofResponse {
  log: string;
  index: number;
  size: number;
  /** null when the proof needs no hash (a tree of one entry). */
  hashes: Base64[] | null;
}

/** Mirrors transport.TransparencyLogConsistencyProofResponse. */
export interface TransparencyLogConsistencyProofResponse {
  log: string;
  size1: number;
  size2: number;
  /** null when the proof needs no hash (two equal sizes). */
  hashes: Base64[] | null;
}

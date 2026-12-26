/**
 * Copyright (C) 2024 Trusted CA Authors.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0, or alternatively, under the terms of the
 * GNU Affero General Public License as published by the Free Software
 * Foundation, either version 3 of the License, or (at your option) any
 * later version. A commercial license is available from the authors.
 *
 * TypeScript types for the barrier administration API, mirroring the Go
 * backend DTOs defined in pkg/admin/barrier_service.go.
 */

/** BarrierMode indicates whether the barrier is embedded or managed remotely. */
export type BarrierMode = 'embedded' | 'remote';

/** BarrierStatusResponse is the response body for GET /admin/barrier/status. */
export interface BarrierStatusResponse {
  mode: BarrierMode;
  sealed: boolean;
  strategy: string;
  hardware_backed: boolean;
  initialized_at: string;
  shares_provided: number;
  shares_required: number;
  shares_total: number;
}

/** BarrierUnsealRequest is the request body for POST /admin/barrier/unseal. */
export interface BarrierUnsealRequest {
  secret: string;
}

/** BarrierUnsealShareRequest is the request body for POST /admin/barrier/shamir/unseal-share. */
export interface BarrierUnsealShareRequest {
  share: string;
}

/** BarrierUnsealShareResponse is the response body for POST /admin/barrier/shamir/unseal-share. */
export interface BarrierUnsealShareResponse {
  required: number;
  submitted: number;
  complete: boolean;
}

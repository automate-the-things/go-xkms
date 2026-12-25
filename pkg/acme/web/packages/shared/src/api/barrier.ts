/**
 * Copyright (C) 2024 Trusted CA Authors.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0, or alternatively, under the terms of the
 * GNU Affero General Public License as published by the Free Software
 * Foundation, either version 3 of the License, or (at your option) any
 * later version. A commercial license is available from the authors.
 *
 * API client methods for the barrier administration endpoints.
 * All methods delegate to the shared apiClient singleton.
 */

import { apiClient } from './client';
import type {
  BarrierStatusResponse,
  BarrierUnsealRequest,
  BarrierUnsealShareRequest,
  BarrierUnsealShareResponse,
} from './barrier-types';

/** barrierApi provides typed access to the barrier endpoints the UI uses. */
export const barrierApi = {
  /** status fetches the current barrier seal/unseal status. */
  status(): Promise<BarrierStatusResponse> {
    return apiClient.get<BarrierStatusResponse>('/admin/barrier/status');
  },

  /** seal seals the barrier, requiring unseal before further operations. */
  seal(): Promise<void> {
    return apiClient.post<void>('/admin/barrier/seal');
  },

  /** unseal unseals the barrier with a single secret. */
  unseal(req: BarrierUnsealRequest): Promise<void> {
    return apiClient.post<void>('/admin/barrier/unseal', req);
  },

  /** unsealWithShare submits one Shamir share toward unsealing. */
  unsealWithShare(req: BarrierUnsealShareRequest): Promise<BarrierUnsealShareResponse> {
    return apiClient.post<BarrierUnsealShareResponse>('/admin/barrier/shamir/unseal-share', req);
  },
};

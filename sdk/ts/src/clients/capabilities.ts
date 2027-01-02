// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

import type { AuthPaths } from '../config.js';
import type { HttpCore } from '../http.js';
import type { CapabilitiesResponse } from '../types/capabilities.js';

/**
 * Unauthenticated capability discovery: the server version and the coarse
 * flags a login page needs to choose its sign-in options. The full map of
 * wired subsystems is the `capabilities` member of GET /api/v1/auth/me
 * (AuthClient.me), for signed-in callers only.
 */
export class CapabilitiesClient {
  constructor(
    private readonly http: HttpCore,
    private readonly paths: AuthPaths,
  ) {}

  /** GET {authPaths.capabilities} — server version and login-page flags. */
  get(): Promise<CapabilitiesResponse> {
    return this.http.request('GET', this.paths.capabilities);
  }
}

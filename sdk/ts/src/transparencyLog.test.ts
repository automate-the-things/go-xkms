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
 * Wire-contract coverage for TransparencyLogClient
 * (pkg/api/rest/handlers_tlog.go): every method's verb, path, query and body,
 * and error propagation.
 */

import { describe, it, expect } from 'vitest';
import { createClient } from './client.js';
import { newFakeFetch } from './testutil.js';
import { XkmsApiError } from './errors.js';

const BASE = 'https://xkms.example.com';
const LOGS = `${BASE}/api/v1/transparency-log`;

function make(fake: ReturnType<typeof newFakeFetch>) {
  return createClient({ baseURL: BASE, fetch: fake.fetch, token: () => 'tk' });
}

describe('TransparencyLogClient (wire contract)', () => {
  it('appends to the log of the kind, or to the named log', async () => {
    const fake = newFakeFetch({ body: { log: 'external', index: 3 } });
    const c = make(fake);
    const entry = { kind: 'external' as const, event: 'deploy', sha256: 'ab'.repeat(32) };

    expect(await c.transparencyLog.append(entry)).toEqual({ log: 'external', index: 3 });
    expect(fake.calls[0]?.method).toBe('POST');
    expect(fake.calls[0]?.url).toBe(`${LOGS}/-/entries`);
    expect(fake.calls[0]?.body).toEqual(entry);

    await c.transparencyLog.append({ ...entry, log: 'external' });
    expect(fake.calls[1]?.url).toBe(`${LOGS}/external/entries`);
  });

  it('reads the head, of the named tenant when given', async () => {
    const head = { log: 'issuance', size: 2, root: 'cm9vdA==', checkpoint: 'bm90ZQ==' };
    const fake = newFakeFetch({ body: head });
    const c = make(fake);

    expect(await c.transparencyLog.head('issuance')).toEqual(head);
    expect(fake.calls[0]?.method).toBe('GET');
    expect(fake.calls[0]?.url).toBe(`${LOGS}/issuance/head`);

    await c.transparencyLog.head('a/b', 'acme');
    expect(fake.calls[1]?.url).toBe(`${LOGS}/a%2Fb/head?tenant_id=acme`);
  });

  it('asks for both proofs, index 0 included', async () => {
    const fake = newFakeFetch({ body: { hashes: null } });
    const c = make(fake);

    await c.transparencyLog.inclusionProof('issuance', 0, 2);
    expect(fake.calls[0]?.method).toBe('GET');
    expect(fake.calls[0]?.url).toBe(`${LOGS}/issuance/inclusion-proof?index=0&size=2`);

    await c.transparencyLog.consistencyProof('issuance', 1, 2, 'acme');
    expect(fake.calls[1]?.method).toBe('GET');
    expect(fake.calls[1]?.url).toBe(`${LOGS}/issuance/consistency-proof?tenant_id=acme&size1=1&size2=2`);
  });

  it('rejects with the API error of a refusal', async () => {
    const fake = newFakeFetch({ status: 404, body: { error: 'Not Found', message: 'tenant: not found' } });
    await expect(make(fake).transparencyLog.head('issuance', 'globex')).rejects.toBeInstanceOf(XkmsApiError);
  });
});

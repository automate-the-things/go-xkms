/**
 * dist-entry.test.ts — the package entry points (package.json main/exports)
 * resolve to the committed dist bundle, not src: a consumer gets what dist
 * ships. The tenant-routed ceremonies are checked through that entry so a
 * stale bundle fails here.
 */

import { describe, it, expect } from 'vitest';
import { createClient } from '../dist/index.js';
import { newFakeFetch } from './testutil.js';
import type { AssertionCredentialJSON } from './webauthn.js';

const BASE = 'https://xkms.example.com';

describe('package entry (dist) WebAuthn tenant routing', () => {
  it('login finish sends the login tenant as X-Tenant-Id', async () => {
    const fake = newFakeFetch({ body: { token: 't', refresh_token: 'r', user_id: 'u' } });
    const c = createClient({ baseURL: BASE, fetch: fake.fetch });
    const cred = {
      id: 'c',
      rawId: 'AQ',
      type: 'public-key',
      response: { clientDataJSON: 'Ag', authenticatorData: 'Aw', signature: 'BA' },
      clientExtensionResults: {},
    } as AssertionCredentialJSON;
    await c.auth.webAuthnFinishLogin('sess-2', cred, 'tenant-b');
    expect(fake.calls[0]!.headers['X-Session-Id']).toBe('sess-2');
    expect(fake.calls[0]!.headers['X-Tenant-Id']).toBe('tenant-b');
  });

  it('login begin returns the routed tenant from X-Tenant-Id', async () => {
    const fake = newFakeFetch({
      body: { publicKey: {} },
      headers: { 'X-Session-Id': 'sess-4', 'X-Tenant-Id': 'tenant-b' },
    });
    const c = createClient({ baseURL: BASE, fetch: fake.fetch });
    const start = await c.auth.webAuthnBeginLogin({ email: 'a@example.com', tenant_id: 'tenant-b' });
    expect(fake.calls[0]?.body).toEqual({ email: 'a@example.com', tenant_id: 'tenant-b' });
    expect(start.sessionId).toBe('sess-4');
  });
});

// package-entry.test.ts — the package's entry points (package.json "exports") are the checked-in
// dist bundles, not src: a consumer importing @go-xkms/sdk runs dist. These
// tests drive the ESM and CommonJS bundles so a source change that was never
// rebuilt into dist fails here.

import { createRequire } from 'node:module';
import { describe, it, expect } from 'vitest';
import { newFakeFetch } from './testutil.js';
import type { AssertionCredentialJSON } from './webauthn.js';
import * as esm from '../dist/index.js';

const BASE = 'https://xkms.example.com';
const require = createRequire(import.meta.url);
// eslint-disable-next-line @typescript-eslint/no-require-imports
const cjs = require('../dist/index.cjs') as typeof esm;

const entries: Array<[string, typeof esm]> = [
  ['import (dist/index.js)', esm],
  ['require (dist/index.cjs)', cjs],
];

describe.each(entries)('package entry %s', (_label, pkg) => {
  it('routes empty-owner SSH key reads and signing through the caller route', async () => {
    const fake = newFakeFetch({ body: { scope: 'user', owner: 'alice', name: 'id1' } });
    const c = pkg.createClient({ baseURL: BASE, fetch: fake.fetch, token: () => 'tk' });

    await c.ssh.getKey('user', '', 'id1');
    expect(fake.calls[0]?.url).toBe(`${BASE}/xkms/v1/ssh/caller/keys/user/id1`);

    fake.respond({ body: { line: 'ssh-ed25519 AAAA' } });
    await c.ssh.exportPublic('user', '', 'id1');
    expect(fake.calls[1]?.url).toBe(`${BASE}/xkms/v1/ssh/caller/keys/user/id1/public`);

    fake.respond({ body: { format: 'ssh-ed25519', blob: 'AQ==' } });
    await c.ssh.sign('user', '', 'id1', { digest: 'ZGln' });
    expect(fake.calls[2]?.url).toBe(`${BASE}/xkms/v1/ssh/caller/keys/user/id1/sign`);
  });

  it('login finish sends the login tenant as X-Tenant-Id', async () => {
    const fake = newFakeFetch({ body: { token: 't', refresh_token: 'r', user_id: 'u' } });
    const c = pkg.createClient({ baseURL: BASE, fetch: fake.fetch });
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

  it('login begin sends the tenant in the body and returns the session ID', async () => {
    const fake = newFakeFetch({
      body: { publicKey: {} },
      headers: { 'X-Session-Id': 'sess-4', 'X-Tenant-Id': 'tenant-b' },
    });
    const c = pkg.createClient({ baseURL: BASE, fetch: fake.fetch });
    const start = await c.auth.webAuthnBeginLogin({ email: 'a@example.com', tenant_id: 'tenant-b' });
    expect(fake.calls[0]?.body).toEqual({ email: 'a@example.com', tenant_id: 'tenant-b' });
    expect(start.sessionId).toBe('sess-4');
  });
});

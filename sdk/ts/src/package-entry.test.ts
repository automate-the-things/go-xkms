// package-entry.test.ts — the package's entry points (package.json "exports") are the checked-in
// dist bundles, not src: a consumer importing @go-xkms/sdk runs dist. These
// tests drive the ESM and CommonJS bundles so a source change that was never
// rebuilt into dist fails here.

import { createRequire } from 'node:module';
import { describe, it, expect } from 'vitest';
import { newFakeFetch } from './testutil.js';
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
});

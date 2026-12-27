/**
 * clients.test.ts — URL / method / query / body assertions plus happy-path
 * decodes for the domain clients composed by XkmsClient.
 */

import { describe, it, expect } from 'vitest';
import { createClient } from './client.js';
import { newFakeFetch } from './testutil.js';
import { UnsupportedSignatureAlgorithmError } from './errors.js';

const BASE = 'https://xkms.example.com';

function make(fake: ReturnType<typeof newFakeFetch>) {
  return createClient({ baseURL: BASE, fetch: fake.fetch, token: () => 'tk' });
}

describe('HealthClient', () => {
  it('hits the unauthenticated health and algorithms endpoints', async () => {
    const fake = newFakeFetch({ body: { status: 'ok', version: '1.0' } });
    const c = make(fake);
    const h = await c.health.health();
    expect(h.status).toBe('ok');
    expect(fake.calls[0]?.url).toBe(`${BASE}/health`);
    expect(fake.calls[0]?.headers['Authorization']).toBeUndefined();

    fake.respond({ body: { signing: [], key_encapsulation: [] } });
    await c.health.algorithms();
    expect(fake.calls[1]?.url).toBe(`${BASE}/api/v1/algorithms`);
  });
});

describe('BackendsClient', () => {
  it('lists and gets backends', async () => {
    const fake = newFakeFetch({
      body: { backends: [], pagination: { page: 0, page_size: 0, total: 0, has_more: false } },
    });
    const c = make(fake);
    await c.backends.list({ page: 1, page_size: 10 });
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/backends?page=1&page_size=10`);
    expect(fake.calls[0]?.headers['Authorization']).toBe('Bearer tk');

    fake.respond({
      body: { id: 'tpm2', type: 'tpm2', hardware_backed: true, capabilities: {} },
    });
    const b = await c.backends.get('tpm2');
    expect(b.id).toBe('tpm2');
    expect(fake.calls[1]?.url).toBe(`${BASE}/api/v1/backends/tpm2`);
  });
});

describe('KeysClient', () => {
  it('generates, signs (backend in body + query), and rotates', async () => {
    const fake = newFakeFetch({ body: { key_id: 'k1', key_type: 'ecdsa' } });
    const c = make(fake);
    await c.keys.generate({ key_id: 'k1', key_type: 'ecdsa', backend: 'software' });
    expect(fake.calls[0]?.method).toBe('POST');
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/keys`);

    fake.respond({ body: { signature: 'c2ln' } });
    const sig = await c.keys.sign('k1', { backend: 'tpm2', data: 'ZGF0YQ==' });
    expect(sig.signature).toBe('c2ln');
    expect(fake.calls[1]?.url).toBe(`${BASE}/api/v1/keys/k1/sign?backend=tpm2`);
    expect(fake.calls[1]?.body).toEqual({ backend: 'tpm2', data: 'ZGF0YQ==' });

    fake.respond({ body: { success: true, key_id: 'k1', key_type: 'ecdsa' } });
    await c.keys.rotate('k1', 'tpm2');
    expect(fake.calls[2]?.url).toBe(`${BASE}/api/v1/keys/k1/rotate?backend=tpm2`);

    fake.respond({ body: { valid: true } });
    const v = await c.keys.verify('k1', {
      backend: 'tpm2',
      data: 'ZA==',
      signature: 'cw==',
    });
    expect(v.valid).toBe(true);
    expect(fake.calls[3]?.url).toBe(`${BASE}/api/v1/keys/k1/verify?backend=tpm2`);
  });

  it('routes the hardware keyops endpoints', async () => {
    const fake = newFakeFetch({ body: {} });
    const c = make(fake);
    await c.keys.attest({ backend: 'tpm2', key_id: 'k', nonce: 'bg==' });
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/attest`);

    await c.keys.exportMaterial('k1', 'software');
    expect(fake.calls[1]?.url).toBe(`${BASE}/api/v1/keys/k1/export-material?backend=software`);
    expect(fake.calls[1]?.method).toBe('POST');

    await c.keys.wrapById({
      wrapping_key_id: 'w',
      wrapping_key_backend: 'tpm2',
      target_key_id: 't',
      target_key_backend: 'software',
      algorithm: 'AES_GCM_256',
    });
    expect(fake.calls[2]?.url).toBe(`${BASE}/api/v1/keys/wrap-by-id`);
  });
});

describe('CertsClient', () => {
  it('saves with key_id/backend query and probes existence via HEAD', async () => {
    const fake = newFakeFetch({ body: { success: true } });
    const c = make(fake);
    await c.certs.save('k1', 'software', { certificate_pem: 'PEM' });
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/certs?key_id=k1&backend=software`);
    expect(fake.calls[0]?.body).toEqual({ certificate_pem: 'PEM' });

    fake.respond({ status: 200 });
    expect(await c.certs.exists('k1', 'software')).toBe(true);
    expect(fake.calls[1]?.method).toBe('HEAD');

    fake.respond({ status: 404 });
    expect(await c.certs.exists('k2', 'software')).toBe(false);

    fake.respond({ body: { key_id: 'k1', certificate_pem: 'PEM', chain_pem: [] } });
    const tls = await c.certs.tlsBundle('k1', 'software');
    expect(tls.key_id).toBe('k1');
    expect(fake.calls[3]?.url).toBe(`${BASE}/api/v1/tls/k1?backend=software`);
  });
});

describe('SealClient / PinClient', () => {
  it('routes seal and pin endpoints', async () => {
    const fake = newFakeFetch({ body: { can_seal: true, backend: 'tpm2' } });
    const c = make(fake);
    const cap = await c.seal.capability('tpm2');
    expect(cap.can_seal).toBe(true);
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/seal/capability?backend=tpm2`);

    fake.respond({ body: { success: true } });
    await c.pin.verifySO({ pin: '1234' });
    expect(fake.calls[1]?.url).toBe(`${BASE}/api/v1/pin/so/verify`);
    expect(fake.calls[1]?.body).toEqual({ pin: '1234' });

    fake.respond({
      body: { failed_attempts: 0, max_attempts: 5, is_locked: false, recovery_seconds: 0 },
    });
    await c.pin.lockoutStatus();
    expect(fake.calls[2]?.url).toBe(`${BASE}/api/v1/pin/lockout`);
  });
});

describe('CaClient', () => {
  it('routes CA + TCG endpoints and fetches the raw bootstrap PEM', async () => {
    const fake = newFakeFetch({ body: {} });
    const c = make(fake);
    await c.ca.bundle('tpm2', 'ECDSA');
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/ca/bundle?store_type=tpm2&algorithm=ECDSA`);

    await c.ca.isRevoked('0A:BC');
    expect(fake.calls[1]?.url).toBe(`${BASE}/api/v1/ca/revoked/0A%3ABC`);

    await c.ca.signTCGCSR({ common_name: 'dev', tcg_csr: 'YQ==' });
    expect(fake.calls[2]?.url).toBe(`${BASE}/api/v1/ca/tcg/sign-csr`);

    fake.respond({ text: '-----BEGIN CERTIFICATE-----\nabc' });
    const pem = await c.ca.bootstrapBundle();
    expect(pem).toContain('BEGIN CERTIFICATE');
    expect(fake.calls[3]?.url).toBe(`${BASE}/v1/ca/bootstrap`);
    expect(fake.calls[3]?.headers['Authorization']).toBeUndefined();
  });
});

describe('TenantsClient', () => {
  it('routes tenant lifecycle endpoints', async () => {
    const fake = newFakeFetch({ body: { tenant: { id: 't1', sealed: true } } });
    const c = make(fake);
    const created = await c.tenants.create({ id: 't1', name: 'Tenant One' });
    expect(created.tenant.id).toBe('t1');
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/tenants/`);

    fake.respond({ body: { tenant: {} } });
    await c.tenants.updateQuotas('t1', {
      tenant_id: 't1',
      quotas: {
        max_databases: 1,
        max_raft_groups: 1,
        max_replicas_per_group: 1,
        max_total_replicas: 1,
        max_collections: 1,
        max_keys: 1,
        max_storage_bytes: 1,
        max_database_size_bytes: 1,
        max_users: 1,
        max_roles: 1,
        max_certificates: 1,
        max_backups: 1,
        max_vector_dims: 1,
        max_ts_metrics: 1,
        system_barrier_quota: 1,
        max_dedicated_wal_groups: 1,
      },
    });
    expect(fake.calls[1]?.method).toBe('PUT');
    expect(fake.calls[1]?.url).toBe(`${BASE}/api/v1/tenants/t1/quotas`);
  });
});

describe('PasswordsClient / PlatformClient / TpmPolicyClient', () => {
  it('routes password, platform-store, and TPM policy endpoints', async () => {
    const fake = newFakeFetch({ body: { passwords: [], total: 0 } });
    const c = make(fake);
    await c.passwords.list('work', 'tenant');
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/passwords/?folder=work&scope=tenant`);

    fake.respond({ body: { password: 'xyz', length: 3 } });
    await c.passwords.generate({ length: 3 });
    expect(fake.calls[1]?.url).toBe(`${BASE}/api/v1/passwords/generate`);

    fake.respond({ body: { name: 'db-pass', message: 'ok' } });
    await c.platform.putSecret('db-pass', { name: 'db-pass', secret: 'c2VjcmV0' });
    expect(fake.calls[2]?.method).toBe('PUT');
    expect(fake.calls[2]?.url).toBe(`${BASE}/api/v1/platform/secrets/db-pass`);

    fake.respond({ body: { policies: [] } });
    await c.tpmPolicies.list();
    expect(fake.calls[3]?.url).toBe(`${BASE}/api/v1/tpm/policies`);

    fake.respond({ body: { name: 'boot', match: true, approved: true } });
    await c.tpmPolicies.verify('boot');
    expect(fake.calls[4]?.method).toBe('POST');
    expect(fake.calls[4]?.url).toBe(`${BASE}/api/v1/tpm/policies/boot/verify`);
    expect(fake.calls[4]?.body).toEqual({ name: 'boot' });
  });
});

describe('CredentialsClient / UsersClient / CapabilitiesClient', () => {
  it('routes credentials, users, and capabilities endpoints', async () => {
    const fake = newFakeFetch({ body: { strategy: 'prompt', auto_unseal: false } });
    const c = make(fake);
    await c.credentials.strategy();
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/credentials/strategy`);

    fake.respond({ body: { username: 'bob', enabled: true, created_at: '' } });
    await c.users.create({ username: 'bob', display_name: 'Bob', role: 'admin', tenant_id: '' });
    expect(fake.calls[1]?.url).toBe(`${BASE}/api/v1/users/`);

    fake.respond({ body: { username: 'bob', status: 'bound' } });
    await c.users.bindCert('bob', { thumbprint: 'abc', not_after_unix: 123 });
    expect(fake.calls[2]?.url).toBe(`${BASE}/api/v1/users/bob/cert-bindings`);

    const served = { version: '1.2.3', webauthn_enabled: true, piv_login_enabled: false, ui_enabled: true };
    fake.respond({ body: served });
    const caps = await c.capabilities.get();
    expect(caps.webauthn_enabled).toBe(true);
    expect(caps).toEqual(served);
    expect(fake.calls[3]?.url).toBe(`${BASE}/api/v1/capabilities`);
  });
});

describe('FrostClient / PivClient', () => {
  it('routes frost and piv endpoints', async () => {
    const fake = newFakeFetch({ body: {} });
    const c = make(fake);
    await c.frost.generateNonces('fk1');
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/frost/keys/fk1/nonces`);
    expect(fake.calls[0]?.method).toBe('POST');

    await c.frost.aggregate({
      key_id: 'fk1',
      message: 'deadbeef',
      commitments: [],
      shares: [],
      verify: true,
    });
    expect(fake.calls[1]?.url).toBe(`${BASE}/api/v1/frost/aggregate`);

    await c.piv.getCertificate('9a', 'yubikey', 'pem');
    expect(fake.calls[2]?.url).toBe(
      `${BASE}/api/v1/piv/slots/9a/certificate?backend=yubikey&format=pem`,
    );

    await c.piv.generateKey('9a', { algorithm: 'ecdsap256', subject: 'CN=t' });
    expect(fake.calls[3]?.url).toBe(`${BASE}/api/v1/piv/slots/9a/generate`);
  });
});

describe('SshClient', () => {
  it('routes empty-owner reads and signing through the caller route', async () => {
    const fake = newFakeFetch({ body: { scope: 'user', owner: 'alice', name: 'id1' } });
    const c = make(fake);
    await c.ssh.getKey('user', '', 'id1');
    expect(fake.calls[0]?.url).toBe(`${BASE}/xkms/v1/ssh/caller/keys/user/id1`);

    fake.respond({ body: { line: 'ssh-ed25519 AAAA' } });
    await c.ssh.exportPublic('user', '', 'id1');
    expect(fake.calls[1]?.url).toBe(`${BASE}/xkms/v1/ssh/caller/keys/user/id1/public`);

    fake.respond({ body: { format: 'ssh-ed25519', blob: 'AQ==' } });
    await c.ssh.sign('user', '', 'id1', { digest: 'ZGln' });
    expect(fake.calls[2]?.url).toBe(`${BASE}/xkms/v1/ssh/caller/keys/user/id1/sign`);

    fake.respond({ body: { format: 'ssh-ed25519', blob: 'AQ==' } });
    await c.ssh.sign('user', 'alice', 'id1', { digest: 'ZGln' });
    expect(fake.calls[3]?.url).toBe(`${BASE}/xkms/v1/ssh/keys/user/alice/id1/sign`);

    fake.respond({ status: 204 });
    await c.ssh.deleteKey('user', 'alice', 'id1');
    expect(fake.calls[4]?.url).toBe(`${BASE}/xkms/v1/ssh/keys/user/alice/id1`);
  });

  it('routes key, known-host, and authorized-key endpoints', async () => {
    const fake = newFakeFetch({ body: { items: [] } });
    const c = make(fake);
    await c.ssh.listKeys('user', 'alice');
    expect(fake.calls[0]?.url).toBe(`${BASE}/xkms/v1/ssh/keys?scope=user&owner=alice`);

    fake.respond({ body: { scope: 'user', owner: 'alice', name: 'id1' } });
    await c.ssh.getKey('user', 'alice', 'id1');
    expect(fake.calls[1]?.url).toBe(`${BASE}/xkms/v1/ssh/keys/user/alice/id1`);

    fake.respond({ body: { format: 'rsa-sha2-512', blob: 'AQ==' } });
    await c.ssh.sign('user', 'alice', 'id1', { digest: 'ZGln', algorithm: 'rsa-sha2-512' });
    expect(fake.calls[2]?.url).toBe(`${BASE}/xkms/v1/ssh/keys/user/alice/id1/sign`);
    expect(fake.calls[2]?.body).toEqual({ digest: 'ZGln', algorithm: 'rsa-sha2-512' });

    fake.respond({ status: 204 });
    await c.ssh.removeKnownHost('db1.example.com', 'user', 'alice');
    expect(fake.calls[3]?.url).toBe(
      `${BASE}/xkms/v1/ssh/known-hosts/db1.example.com?scope=user&owner=alice`,
    );

    fake.respond({ status: 204 });
    await c.ssh.verifyKnownHost('db1', {
      scope: 'user',
      owner: 'alice',
      fingerprint: 'SHA256:x',
    });
    expect(fake.calls[4]?.url).toBe(`${BASE}/xkms/v1/ssh/known-hosts/db1/verify`);

    fake.respond({ body: { line: 'ssh-ed25519 AAAA' } });
    await c.ssh.emitAuthorizedKey({ public_key: 'ssh-ed25519 AAAA' });
    expect(fake.calls[5]?.url).toBe(`${BASE}/xkms/v1/ssh/authorized-keys/emit`);
  });

  it('refuses a signature in a format other than the requested algorithm', async () => {
    // An older server that ignores algorithm answers in the key's default.
    const fake = newFakeFetch({ body: { format: 'ssh-rsa', blob: 'AQ==' } });
    const c = make(fake);
    const err = await c.ssh
      .sign('user', 'alice', 'id1', { digest: 'ZGln', algorithm: 'rsa-sha2-512' })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UnsupportedSignatureAlgorithmError);
    expect((err as UnsupportedSignatureAlgorithmError).algorithm).toBe('rsa-sha2-512');
    expect((err as UnsupportedSignatureAlgorithmError).format).toBe('ssh-rsa');
  });

  it('keeps the server default when no algorithm is requested', async () => {
    const fake = newFakeFetch({ body: { format: 'ssh-ed25519', blob: 'AQ==' } });
    const c = make(fake);
    const sig = await c.ssh.sign('user', 'alice', 'id1', { digest: 'ZGln' });
    expect(sig.format).toBe('ssh-ed25519');
  });

  it('judges the response against the algorithm sent, not the reused request', async () => {
    const fake = newFakeFetch({ body: { format: 'rsa-sha2-512', blob: 'AQ==' } });
    const c = make(fake);
    const req: { digest: string; algorithm?: string } = { digest: 'ZGln', algorithm: 'rsa-sha2-512' };
    const pending = c.ssh.sign('user', 'alice', 'id1', req);
    // The caller reuses its request object for the next signature while the
    // first is still in flight.
    req.algorithm = 'rsa-sha2-256';
    const sig = await pending;
    expect(sig.format).toBe('rsa-sha2-512');
    expect(fake.calls[0]?.body).toEqual({ digest: 'ZGln', algorithm: 'rsa-sha2-512' });

    // Clearing the field in flight still validates the algorithm that was sent.
    fake.respond({ body: { format: 'ssh-rsa', blob: 'AQ==' } });
    const cleared: { digest: string; algorithm?: string } = { digest: 'ZGln', algorithm: 'rsa-sha2-512' };
    const refused = c.ssh.sign('user', 'alice', 'id1', cleared).catch((e: unknown) => e);
    delete cleared.algorithm;
    const err = await refused;
    expect(err).toBeInstanceOf(UnsupportedSignatureAlgorithmError);
    expect((err as UnsupportedSignatureAlgorithmError).algorithm).toBe('rsa-sha2-512');
    expect(fake.calls[1]?.body).toEqual({ digest: 'ZGln', algorithm: 'rsa-sha2-512' });
  });

  it('sends an algorithm the request carries as a prototype getter', async () => {
    // A class instance satisfies SSHSignRequest with an own digest field and
    // an accessor for algorithm; object spread copies own fields only.
    class SignRequest {
      constructor(readonly digest: string) {}
      get algorithm(): string {
        return 'rsa-sha2-512';
      }
    }
    const fake = newFakeFetch({ body: { format: 'ssh-rsa', blob: 'AQ==' } });
    const c = make(fake);
    const err = await c.ssh.sign('user', 'alice', 'id1', new SignRequest('ZGln')).catch((e: unknown) => e);
    expect(fake.calls[0]?.body).toEqual({ digest: 'ZGln', algorithm: 'rsa-sha2-512' });
    expect(err).toBeInstanceOf(UnsupportedSignatureAlgorithmError);
    expect((err as UnsupportedSignatureAlgorithmError).algorithm).toBe('rsa-sha2-512');
  });

});

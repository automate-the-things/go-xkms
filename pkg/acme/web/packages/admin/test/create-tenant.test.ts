// Run: node --test test/ (make test-web).
//
// The Create Tenant form sends the tenant's first admin, which the server
// requires, and shows the server's reason for a refused create (#3943).
// create-tenant-body.json is the body the form sends; the Go test
// pkg/acme/admin/create_tenant_form_test.go posts it to the server's create
// handler.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';

// Map the bundler's resolution onto the sources, as order-path.test.ts does.
const sharedSrc = new URL('../../shared/src/', import.meta.url);
registerHooks({
  resolve(specifier, context, nextResolve) {
    let spec = specifier;
    if (spec.startsWith('@trustedca/shared/')) {
      spec = new URL(spec.slice('@trustedca/shared/'.length), sharedSrc).href;
    } else if (spec.startsWith('.') && context.parentURL?.endsWith('.ts')) {
      spec = new URL(spec, context.parentURL).href;
    }
    if (spec.startsWith('file:') && !/\.[cm]?[jt]s$/.test(spec)) spec += '.ts';
    return nextResolve(spec, context);
  },
});

const wantBody = JSON.parse(readFileSync(new URL('./create-tenant-body.json', import.meta.url), 'utf8'));
const view = readFileSync(new URL('../src/views/Tenants.svelte', import.meta.url), 'utf8');

const filled = {
  id: ' acme-corp ',
  name: ' ACME Corporation ',
  adminUsername: ' alice ',
  adminKeyFingerprint: ` ${'ab'.repeat(32)} `,
};

// submit does what the view does with the form's values, against a server
// that gives answer, and returns the requests it made.
async function submit(answer: () => Response) {
  const requests: { url: string; method?: string; body: unknown }[] = [];
  const g = globalThis as any;
  g.window = { location: { origin: 'http://gui.test' } };
  g.fetch = async (url: string, init: RequestInit) => {
    requests.push({ url, method: init.method, body: JSON.parse(init.body as string) });
    return answer();
  };
  try {
    const { adminApi } = await import('../src/lib/api/admin-api.ts');
    const { createTenantRequest } = await import('../src/lib/api/create-tenant.ts');
    const tenant = await adminApi.createTenant(createTenantRequest(filled));
    return { requests, tenant };
  } finally {
    delete g.fetch;
    delete g.window;
  }
}

const json = (status: number, body: unknown) => () =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

test('the form posts the tenant and its first admin', async () => {
  const { requests, tenant } = await submit(json(201, { tenant: { id: 'acme-corp', name: 'ACME Corporation' } }));
  assert.equal(requests.length, 1);
  assert.equal(new URL(requests[0].url).pathname, '/api/v1/tenants/');
  assert.equal(requests[0].method, 'POST');
  assert.deepEqual(requests[0].body, wantBody);
  assert.equal(tenant.id, 'acme-corp');
});

test("a refused create carries the server's reason", async () => {
  const reason = 'keystore: creating tenant "acme-corp" requires its first admin\'s key fingerprint';
  await assert.rejects(submit(json(400, { error: reason, code: 400 })), { message: reason });
});

test('a field left empty is named', async () => {
  const { createTenantRequest } = await import('../src/lib/api/create-tenant.ts');
  for (const [field, label] of [
    ['id', 'Tenant ID'],
    ['name', 'Display Name'],
    ['adminUsername', "First admin's username"],
    ['adminKeyFingerprint', "First admin's key fingerprint"],
  ]) {
    assert.throws(() => createTenantRequest({ ...filled, [field]: '  ' }), { message: `${label} is required.` });
    assert.ok(view.includes(`${label} <span class="text-error">*</span>`), `the form labels ${label}`);
  }
});

test('the view submits every field and shows the refusal in the dialog', () => {
  for (const [name, state] of [
    ['id', 'newTenantId'],
    ['name', 'newTenantName'],
    ['adminUsername', 'newAdminUsername'],
    ['adminKeyFingerprint', 'newAdminKeyFingerprint'],
  ]) {
    assert.ok(view.includes(`bind:value={${state}}`), `an input is bound to ${state}`);
    assert.ok(view.includes(`${name}: ${state}`), `${state} is submitted as ${name}`);
  }
  assert.match(view, /adminApi\.createTenant\(createTenantRequest\(/);
  assert.match(view, /createError = \(e as Error\)\.message/);
  const dialog = view.slice(view.indexOf('<dialog'));
  assert.match(dialog, /role="alert"[^>]*>\{createError\}</);
});

// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

/**
 * The TPM policies screen in a real browser, against the mock API: open a
 * policy's detail, create a policy, bind a new key to one and delete one behind
 * its typed confirmation.
 */

import { test, expect, type Page } from '@playwright/test';
import { installDefaultApiMocks } from './support/mockApi.ts';
import { ALL_PERMISSIONS, defaultAuthMe, seedAuthenticated } from './support/mockAuth.ts';

const base = '/api/v1/tpm/policies';

const TPM_POLICY_PERMISSIONS: Record<string, boolean> = Object.fromEntries(
  ['list', 'get', 'create', 'delete', 'update', 'revoke', 'verify', 'rotate'].map((a) => [`tpm_policy:${a}`, true]),
);

function policy(name: string): Record<string, unknown> {
  return {
    name,
    description: `${name} policy`,
    branches: [{ conditions: [{ type: 'pcr', bank: 'sha256', pcrs: [0, 7] }], approved: true }],
    index: 1,
    approved: true,
    auto_unseal: false,
    created_at: '2026-11-29T00:00:00Z',
  };
}

async function json(route: Parameters<Parameters<Page['route']>[1]>[0], body: unknown, status = 200): Promise<void> {
  await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
}

/** serveStore answers the TPM policy endpoints from an in-memory list. */
async function serveStore(page: Page, store: Array<Record<string, unknown>>, created: unknown[], deleted: string[]): Promise<void> {
  await page.route(/\/api\/v1\/tpm\/policies(\?.*)?$/, async (route) => {
    const req = route.request();
    if (req.method() === 'GET') {
      await json(route, { policies: store });
      return;
    }
    if (req.method() === 'POST') {
      const body = req.postDataJSON() as { name: string };
      created.push(body);
      const p = policy(body.name);
      store.push(p);
      await json(route, p, 201);
      return;
    }
    await route.fallback();
  });
  await page.route(/\/api\/v1\/tpm\/policies\/([^/?]+)\/objects(\?.*)?$/, async (route) => {
    const name = decodeURIComponent(new URL(route.request().url()).pathname.split('/')[5]!);
    await json(route, { name, objects: name === 'boot' ? ['key/db-key'] : [] });
  });
  await page.route(/\/api\/v1\/tpm\/policies\/([^/?]+)(\?.*)?$/, async (route) => {
    const req = route.request();
    const name = decodeURIComponent(new URL(req.url()).pathname.split('/')[5]!);
    if (req.method() === 'GET') {
      await json(route, store.find((p) => p.name === name) ?? {}, store.some((p) => p.name === name) ? 200 : 404);
      return;
    }
    if (req.method() === 'DELETE') {
      deleted.push(name);
      store.splice(store.findIndex((p) => p.name === name), 1);
      await route.fulfill({ status: 204 });
      return;
    }
    await route.fallback();
  });
}

test.describe('TPM policies', () => {
  test('opens a policy, creates one and deletes one', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(page, defaultAuthMe({ permissions: { ...ALL_PERMISSIONS, ...TPM_POLICY_PERMISSIONS } }));
    const store = [policy('boot'), policy('stale')];
    const created: unknown[] = [];
    const deleted: string[] = [];
    await serveStore(page, store, created, deleted);

    await page.goto('/#/tpm/policies');
    await expect(page.getByRole('heading', { level: 1, name: 'TPM policies' })).toBeVisible();

    await page.getByRole('button', { name: 'Open boot' }).click();
    await expect(page.getByRole('heading', { name: 'TPM policy "boot"' })).toBeVisible();
    await expect(page.getByText('key/db-key')).toBeVisible();
    await page.getByRole('button', { name: 'Close' }).click();

    await page.getByRole('button', { name: 'Create policy' }).first().click();
    const createDialog = page.getByRole('dialog');
    await createDialog.getByLabel('Name', { exact: true }).fill('kernel');
    await createDialog.getByRole('button', { name: 'Create policy' }).click();
    await expect.poll(() => created.length).toBe(1);
    expect((created[0] as { name: string }).name).toBe('kernel');
    await expect(page.getByRole('button', { name: 'Open kernel' })).toBeVisible();

    await page.getByRole('button', { name: 'Delete stale' }).click();
    const deleteDialog = page.getByRole('dialog');
    const submit = deleteDialog.getByRole('button', { name: 'Delete policy' });
    await expect(submit).toBeDisabled();
    await deleteDialog.getByLabel('Type stale to confirm').fill('stale');
    await submit.click();
    await expect.poll(() => deleted).toEqual(['stale']);
    await expect(page.getByRole('button', { name: 'Open stale' })).toHaveCount(0);
  });

  test('binds a new TPM key to a policy and lists it among the objects that use it', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(
      page,
      defaultAuthMe({ permissions: { ...ALL_PERMISSIONS, ...TPM_POLICY_PERMISSIONS, 'keys:create': true } }),
    );
    await serveStore(page, [policy('kernel')], [], []);
    const generated: Array<Record<string, unknown>> = [];
    const bound: string[] = [];
    await page.route(/\/api\/v1\/keys(\?.*)?$/, async (route) => {
      const req = route.request();
      if (req.method() !== 'POST') {
        await route.fallback();
        return;
      }
      const body = req.postDataJSON() as Record<string, unknown>;
      generated.push(body);
      bound.push(`key/${String(body.key_id)}`);
      await json(route, { key_id: body.key_id, backend: body.backend, key_type: body.key_type }, 201);
    });
    // Registered last, so it answers before serveStore's objects route.
    await page.route(/\/api\/v1\/tpm\/policies\/kernel\/objects(\?.*)?$/, async (route) => {
      await json(route, { name: 'kernel', objects: bound });
    });

    await page.goto('/#/tpm/policies');
    await expect(page.getByRole('button', { name: 'Objects bound to kernel' })).toHaveText('0');

    await page.getByRole('button', { name: 'Bind a key to kernel' }).click();
    const bindDialog = page.getByRole('dialog');
    await expect(bindDialog.getByRole('heading', { name: 'Bind a key to "kernel"' })).toBeVisible();
    const submit = bindDialog.getByRole('button', { name: 'Bind key' });
    await expect(submit).toBeDisabled();
    await bindDialog.getByLabel('Key ID').fill('kernel-key');
    await submit.click();

    await expect.poll(() => generated.length).toBe(1);
    expect(generated[0]).toMatchObject({ key_id: 'kernel-key', backend: 'tpm2', tpm_policy: 'kernel' });
    await expect(page.getByRole('heading', { name: 'Bind a key to "kernel"' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Objects bound to kernel' })).toHaveText('1');

    await page.getByRole('button', { name: 'Open kernel' }).click();
    await expect(page.getByText('key/kernel-key')).toBeVisible();
  });

  test('keeps the delete dialog open on Escape while the delete is in flight', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(page, defaultAuthMe({ permissions: { ...ALL_PERMISSIONS, ...TPM_POLICY_PERMISSIONS } }));
    await serveStore(page, [policy('boot'), policy('stale')], [], []);
    let release: () => void = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    let deleteSeen = false;
    // Registered after serveStore, so it answers the DELETE first: hold it
    // pending, then fail it.
    await page.route(/\/api\/v1\/tpm\/policies\/stale(\?.*)?$/, async (route) => {
      if (route.request().method() !== 'DELETE') {
        await route.fallback();
        return;
      }
      deleteSeen = true;
      await held;
      await json(route, { error: 'policy is still bound' }, 409);
    });

    await page.goto('/#/tpm/policies');
    await page.getByRole('button', { name: 'Delete stale' }).click();
    const deleteDialog = page.getByRole('dialog');
    await deleteDialog.getByLabel('Type stale to confirm').fill('stale');
    await deleteDialog.getByRole('button', { name: 'Delete policy' }).click();
    await expect.poll(() => deleteSeen).toBe(true);
    await expect(deleteDialog.getByRole('status')).toHaveText('Deleting…');

    await page.keyboard.press('Escape');
    await expect(deleteDialog).toBeVisible();
    await expect(deleteDialog.getByRole('heading', { name: 'Delete policy "stale"?' })).toBeVisible();

    release();
    await expect(deleteDialog.getByText('Could not delete policy "stale".')).toBeVisible();
    await expect(deleteDialog).toBeVisible();
  });
});

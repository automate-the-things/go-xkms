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
 * The password vault, platform secrets, SSH keys and OIDC credentials screens
 * in a real browser against the mock API: each opens and runs one action.
 */

import { test, expect, type Page } from '@playwright/test';
import { installDefaultApiMocks } from './support/mockApi.ts';
import { defaultAuthMe, seedAuthenticated } from './support/mockAuth.ts';

/** serve answers method + pathname (any query string) with body and records each hit. */
async function serve(page: Page, method: string, pathname: string, body: unknown, status = 200): Promise<string[]> {
  const hits: string[] = [];
  const escaped = pathname.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  await page.route(new RegExp(`${escaped}(\\?.*)?$`), async (route) => {
    if (route.request().method() !== method) {
      await route.fallback();
      return;
    }
    hits.push(route.request().url());
    await route.fulfill({ status, contentType: 'application/json', body: body === undefined ? '' : JSON.stringify(body) });
  });
  return hits;
}

test.beforeEach(async ({ page }) => {
  await installDefaultApiMocks(page);
  await seedAuthenticated(page, defaultAuthMe());
});

test.describe('Secrets and SSH screens', () => {
  test('Passwords: shows one entry password on request, never in the URL', async ({ page }) => {
    const entry = { id: 'pw-1', name: 'github', username: 'alice', url: 'https://github.com', created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z' };
    await serve(page, 'GET', '/api/v1/passwords/', { passwords: [entry], total: 1 });
    const gets = await serve(page, 'GET', '/api/v1/passwords/pw-1', { ...entry, password: 'e2e-vault-secret' });

    await page.goto('/#/passwords');
    await expect(page.getByRole('cell', { name: 'github', exact: true })).toBeVisible();
    await expect(page.getByText('e2e-vault-secret')).toHaveCount(0);
    await page.getByRole('button', { name: 'Show password for github' }).click();

    await expect(page.getByText('e2e-vault-secret')).toBeVisible();
    expect(gets).toHaveLength(1);
    expect(page.url()).not.toContain('e2e-vault-secret');
    expect(await page.title()).not.toContain('e2e-vault-secret');
  });

  test('Platform secrets: reveals one value per item', async ({ page }) => {
    await serve(page, 'GET', '/api/v1/platform/status', { available: true, names: ['db-cred', 'tls-key'], total: 2 });
    const gets = await serve(page, 'GET', '/api/v1/platform/secrets/db-cred', { name: 'db-cred', secret: btoa('e2e-platform-secret') });

    await page.goto('/#/platform');
    await expect(page.getByRole('heading', { name: 'Platform secrets' })).toBeVisible();
    await page.getByRole('button', { name: 'Show secret db-cred' }).click();

    await expect(page.getByText('e2e-platform-secret')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Show secret tls-key' })).toBeVisible();
    expect(gets).toHaveLength(1);
    expect(page.url()).not.toContain('e2e-platform-secret');
  });

  test('SSH keys: deletes a key after its name is typed', async ({ page }) => {
    const key = { scope: 'user', owner: 'operator', name: 'laptop', algorithm: 'ed25519', fingerprint: 'SHA256:e2e' };
    let items = [key];
    await page.route(/\/xkms\/v1\/ssh\/keys(\?.*)?$/, async (route) => {
      if (route.request().method() !== 'GET') {
        await route.fallback();
        return;
      }
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items }) });
    });
    await page.route(/\/xkms\/v1\/ssh\/keys\/user\/operator\/laptop$/, async (route) => {
      if (route.request().method() !== 'DELETE') {
        await route.fallback();
        return;
      }
      items = [];
      await route.fulfill({ status: 204, body: '' });
    });

    await page.goto('/#/ssh');
    await page.getByRole('button', { name: 'Delete laptop' }).click();
    const dialog = page.getByRole('dialog');
    const confirm = dialog.getByRole('button', { name: 'Delete SSH key' });
    await expect(confirm).toBeDisabled();
    await dialog.getByLabel('Type laptop to confirm').fill('laptop');
    await confirm.click();

    await expect(page.getByText('No SSH keys yet')).toBeVisible();
  });

  test('OIDC credentials: deletes a credential after its name is typed', async ({ page }) => {
    const cred = {
      tenant_id: 'acme',
      scope: 'tenant',
      name: 'codex',
      config: { template: 'openai' },
      status: 'active',
      refreshable: true,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    };
    let credentials = [cred];
    await page.route(/\/api\/v1\/oidc\/credentials(\?.*)?$/, async (route) => {
      if (route.request().method() !== 'GET') {
        await route.fallback();
        return;
      }
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ credentials }) });
    });
    await page.route(/\/api\/v1\/oidc\/credentials\/tenant\/codex(\?.*)?$/, async (route) => {
      if (route.request().method() !== 'DELETE') {
        await route.fallback();
        return;
      }
      credentials = [];
      await route.fulfill({ status: 204, body: '' });
    });

    await page.goto('/#/oidc/credentials');
    await page.getByRole('button', { name: 'Delete codex' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Type codex to confirm').fill('codex');
    await dialog.getByRole('button', { name: 'Delete credential' }).click();

    await expect(page.getByText('No OIDC credentials yet')).toBeVisible();
  });
});

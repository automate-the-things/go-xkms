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

// Key detail tabs against the mock API: open a key, switch its sections,
// run an operation, and follow an old per-key operation link.

import { test, expect, type Page } from '@playwright/test';
import { installDefaultApiMocks } from './support/mockApi.ts';
import { defaultAuthMe, seedAuthenticated } from './support/mockAuth.ts';

const ecKey = {
  key_id: 'e2e-ec',
  key_type: 'ecdsa',
  algorithm: 'ecdsa-p256',
  backend: 'software',
  key_version: 2,
  public_key_pem: '-----BEGIN PUBLIC KEY-----\nAQID\n-----END PUBLIC KEY-----',
};

async function mockKey(page: Page): Promise<{ signed: () => unknown }> {
  await installDefaultApiMocks(page);
  await seedAuthenticated(page, defaultAuthMe());
  let signBody: unknown;
  await page.route(
    (url) => url.pathname === '/api/v1/keys',
    async (route) => {
      if (route.request().method() !== 'GET') {
        await route.fallback();
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ keys: [ecKey], pagination: { total: 1 } }),
      });
    },
  );
  await page.route(
    (url) => url.pathname === '/api/v1/keys/e2e-ec/versions',
    async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          key_id: 'e2e-ec',
          backend: 'software',
          current_version: 2,
          versions: [
            { version: 1, state: 'disabled', created_at: '2026-10-01T00:00:00Z' },
            { version: 2, state: 'enabled', current: true, created_at: '2026-11-01T00:00:00Z' },
          ],
        }),
      });
    },
  );
  await page.route(
    (url) => url.pathname === '/api/v1/keys/e2e-ec/sign',
    async (route) => {
      signBody = route.request().postDataJSON();
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ signature: 'c2lnbmF0dXJl' }),
      });
    },
  );
  return { signed: () => signBody };
}

test.describe('key detail tabs (mock API)', () => {
  test('opens a key, switches tabs and signs a message', async ({ page }) => {
    const api = await mockKey(page);
    await page.goto('/#/keys');
    await page.getByText('e2e-ec').first().click();

    const dialog = page.getByRole('dialog');
    const sections = dialog.getByRole('tablist', { name: 'Key sections' });
    await expect(sections.getByRole('tab')).toHaveText([
      'Overview', 'Versions', 'Policy', 'Operations', 'Public key', 'Activity', 'Lifecycle',
    ]);
    await expect(dialog.getByRole('tabpanel', { name: 'Overview' })).toContainText('Enabled');

    await sections.getByRole('tab', { name: 'Versions' }).click();
    await expect(dialog.getByRole('tabpanel', { name: 'Versions' })).toContainText('2026-10-01T00:00:00Z');

    await sections.getByRole('tab', { name: 'Public key' }).click();
    await expect(dialog.getByText(/BEGIN PUBLIC KEY/)).toBeVisible();

    await sections.getByRole('tab', { name: 'Operations' }).click();
    const ops = dialog.getByRole('tablist', { name: 'Operations' });
    const decrypt = ops.getByRole('tab', { name: 'Decrypt' });
    await expect(decrypt).toHaveAttribute('aria-disabled', 'true');
    await expect(decrypt).toHaveAttribute('title', /Decrypt needs a symmetric key/);

    await ops.getByRole('tab', { name: 'Sign' }).click();
    await dialog.getByLabel('Message').fill('hello');
    await dialog.getByRole('button', { name: 'Sign', exact: true }).click();
    await expect(dialog.getByText('c2lnbmF0dXJl')).toBeVisible();
    expect(api.signed()).toMatchObject({ backend: 'software', hash: 'sha256', data: 'aGVsbG8=' });
  });

  test('an old per-key operation link opens the Operations tab', async ({ page }) => {
    await mockKey(page);
    await page.goto('/#/keys/e2e-ec/sign');
    await expect(page).toHaveURL(/#\/keys\/e2e-ec\/operations\/sign$/);
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByRole('tab', { name: 'Operations' })).toHaveAttribute('aria-selected', 'true');
    await expect(dialog.getByRole('tab', { name: 'Sign' })).toHaveAttribute('aria-selected', 'true');
    await dialog.getByRole('button', { name: 'Close' }).last().click();
    await expect(page).toHaveURL(/#\/keys$/);
  });
});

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

import { test, expect } from '@playwright/test';
import { installDefaultApiMocks } from './support/mockApi.ts';
import { defaultAuthMe, seedAuthenticated } from './support/mockAuth.ts';

test.describe('Overview', () => {
  test('an empty system offers to generate a key and the link opens the keys screen', async ({ page }) => {
    await installDefaultApiMocks(page);
    await page.route('**/api/v1/backends*', (route) =>
      route.fulfill({
        json: {
          backends: [{ id: 'soft', type: 'software', hardware_backed: false, capabilities: {} }],
          pagination: { page: 1, page_size: 50, total: 1, has_more: false },
        },
      }),
    );
    // The REST handlers answer 400 to a key or certificate list without a
    // backend, and to a key generation without a backend or an algorithm.
    const generated: Array<Record<string, unknown>> = [];
    for (const [path, field] of [
      ['keys', 'keys'],
      ['certs', 'certificates'],
    ]) {
      await page.route((url) => url.pathname === `/api/v1/${path}`, (route) => {
        if (route.request().method() === 'POST') {
          const body = route.request().postDataJSON() as Record<string, unknown>;
          if (!body.backend || !body.algorithm) {
            return route.fulfill({ status: 400, json: { error: 'missing backend or algorithm' } });
          }
          generated.push(body);
          return route.fulfill({ status: 201, json: { key_id: body.key_id, key_type: body.key_type } });
        }
        const backend = new URL(route.request().url()).searchParams.get('backend');
        return backend
          ? route.fulfill({ json: { [field]: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } } })
          : route.fulfill({ status: 400, json: { error: 'backend is required' } });
      });
    }
    await seedAuthenticated(page, defaultAuthMe());

    await page.goto('/#/dashboard');

    const health = page.getByRole('region', { name: 'Service health' });
    await expect(health.getByText('Healthy')).toBeVisible();
    await expect(page.getByRole('region', { name: 'Keys' }).getByText('0')).toBeVisible();

    const next = page.getByRole('region', { name: 'Get started' });
    await expect(next.getByText(/No keys yet/)).toBeVisible();
    await next.getByRole('link', { name: 'Generate a key' }).click();

    await expect(page).toHaveURL(/#\/keys$/);
    await expect(page.getByRole('heading', { level: 1, name: 'Keys' })).toBeVisible();
    await expect(page.getByText('No keys yet. Generate one to get started.')).toBeVisible();

    await page.getByRole('button', { name: '+ Generate' }).click();
    const dialog = page.getByRole('dialog', { name: 'Generate key' });
    await dialog.getByPlaceholder('my-key').fill('first-key');
    await expect(dialog.getByLabel('Backend')).toHaveValue('soft');
    await dialog.getByRole('button', { name: 'Generate', exact: true }).click();

    await expect(dialog).toBeHidden();
    expect(generated).toEqual([
      { key_id: 'first-key', backend: 'soft', key_type: 'ecdsa', algorithm: 'ecdsa', exportable: false, curve: 'P-256' },
    ]);
  });
});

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
  });
});

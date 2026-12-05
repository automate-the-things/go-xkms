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

import { test, expect, type Page } from '@playwright/test';
import { installDefaultApiMocks, mockOnce } from './support/mockApi.ts';
import { defaultAuthMe, seedAuthenticated } from './support/mockAuth.ts';

async function signIn(page: Page): Promise<void> {
  await installDefaultApiMocks(page);
  const me = defaultAuthMe();
  await seedAuthenticated(page, {
    ...me,
    permissions: {
      ...me.permissions,
      'backends:read': true,
      'pin:write': true,
      'piv:delete': true,
    },
  });
}

test.describe('System screens — one action each against the mock API', () => {
  test('Backends: show details lists the capabilities', async ({ page }) => {
    await signIn(page);
    const tpm = {
      id: 'tpm-0',
      type: 'tpm2',
      hardware_backed: true,
      capabilities: { Keys: true, Sealing: true },
    };
    await mockOnce(page, 'GET', '/api/v1/backends', { backends: [tpm], pagination: { total: 1 } });
    await mockOnce(page, 'GET', '/api/v1/backends/tpm-0', tpm);

    await page.goto('/#/backends');
    await page.getByRole('button', { name: 'Show details for tpm-0' }).click();

    const region = page.getByRole('region', { name: 'tpm-0 details' });
    await expect(region).toContainText('Sealing');
  });

  test('PIN: change SO PIN sends the pair and confirms', async ({ page }) => {
    await signIn(page);
    await mockOnce(page, 'POST', '/api/v1/pin/so/change', { message: 'changed' });

    await page.goto('/#/pin');
    await page.getByLabel('Current SO PIN').fill('old-so');
    await page.getByLabel('New SO PIN').fill('new-so');
    await page.getByRole('button', { name: 'Change SO PIN' }).click();

    await expect(page.getByText('SO PIN changed.')).toBeVisible();
  });

  test('PIV: the slot view lists slots and offers no certificate deletion', async ({ page }) => {
    await signIn(page);
    await mockOnce(page, 'GET', '/api/v1/backends', {
      backends: [{ id: 'yk-0', type: 'yubikey', hardware_backed: true, capabilities: {} }],
      pagination: { total: 1 },
    });
    await mockOnce(page, 'GET', '/api/v1/piv/slots?backend=yk-0', {
      slots: [{ slot: '9a', name: 'PIV Authentication', description: 'Authenticates the card holder', has_key: true, has_cert: true }],
    });

    await page.goto('/#/piv');
    const slots = page.getByRole('list', { name: 'PIV slots' });
    await expect(slots.getByRole('heading', { name: '9a · PIV Authentication' })).toBeVisible();
    await expect(slots).toContainText('cert');
    await expect(page.getByRole('button', { name: /delete/i })).toHaveCount(0);
  });

  test('Settings: Light switches the theme and marks it pressed', async ({ page }) => {
    await signIn(page);

    await page.goto('/#/settings');
    const light = page.getByRole('button', { name: 'Light' });
    await light.click();

    await expect(light).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'xkms-light');
  });
});

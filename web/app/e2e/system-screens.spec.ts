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

  test('PIV: delete certificate needs the slot id typed', async ({ page }) => {
    await signIn(page);
    await mockOnce(page, 'GET', '/api/v1/backends', {
      backends: [{ id: 'yk-0', type: 'yubikey', hardware_backed: true, capabilities: {} }],
      pagination: { total: 1 },
    });
    await mockOnce(page, 'GET', '/api/v1/piv/slots?backend=yk-0', {
      slots: [{ slot: '9a', name: 'PIV Authentication', description: 'Authenticates the card holder', has_key: true, has_cert: true }],
    });
    let deleted = false;
    await page.route('**/api/v1/piv/slots/9a/certificate*', async (route) => {
      if (route.request().method() !== 'DELETE') {
        await route.fallback();
        return;
      }
      deleted = new URL(route.request().url()).searchParams.get('backend') === 'yk-0';
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true }) });
    });

    await page.goto('/#/piv');
    await page.getByRole('button', { name: 'Delete certificate in slot 9a' }).click();
    const confirm = page.getByRole('button', { name: 'Delete certificate', exact: true });
    await expect(confirm).toBeDisabled();
    await page.getByLabel('Type 9a to confirm').fill('9a');
    await confirm.click();

    await expect(page.getByText('Certificate deleted from slot 9a.')).toBeVisible();
    expect(deleted).toBe(true);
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

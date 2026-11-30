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
 * Authenticated shell: the nav renders once auth flips to 'authenticated'
 * (via the seeded desktop-bridge bootstrap, see support/mockAuth.ts), and
 * Sidebar.svelte hides an item when EITHER its RBAC gate (`can(resource,
 * action)`, sourced from auth/me `permissions`) or its capability gate
 * (`hasCapability`, sourced from auth/me `capabilities`) fails — see
 * src/lib/nav.ts and src/components/Sidebar.svelte. This is security-visible
 * behaviour: a nav item missing here means the server disabled or denied it.
 */

import { test, expect, type Locator, type Page } from '@playwright/test';
import { installDefaultApiMocks } from './support/mockApi.ts';
import { ALL_CAPABILITIES, ALL_PERMISSIONS, defaultAuthMe, seedAuthenticated } from './support/mockAuth.ts';

const PLACES = ['Overview', 'Keys', 'Certificates', 'Devices', 'Secrets', 'SSH', 'Access', 'System'];

function placeButton(page: Page, label: string): Locator {
  return page.getByRole('navigation', { name: 'Primary' }).locator('button[aria-expanded]', { hasText: label });
}

function placeItems(page: Page, label: string): Locator {
  return page.getByRole('navigation', { name: 'Primary' }).getByRole('list', { name: label });
}

async function openPlace(page: Page, label: string): Promise<void> {
  await placeButton(page, label).click();
  await expect(placeButton(page, label)).toHaveAttribute('aria-expanded', 'true');
}

test.describe('Authenticated shell', () => {
  test('renders the nav and the dashboard once authenticated', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(page);

    await page.goto('/#/dashboard');

    await expect(page.locator('aside')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible();
    await expect(page.getByText('Test Operator')).toBeVisible();
  });

  test('shows the eight places and their gated items when everything is granted', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(page, defaultAuthMe());

    await page.goto('/#/dashboard');

    const nav = page.getByRole('navigation', { name: 'Primary' });
    await expect(nav.locator('button[aria-expanded]')).toHaveText(PLACES);
    for (const [place, labels] of [
      ['Keys', ['Keys', 'FROST']],
      ['Certificates', ['Certificates', 'Certificate Authority']],
      ['Access', ['Users', 'Tenants']],
    ] as const) {
      await openPlace(page, place);
      for (const label of labels) {
        await expect(placeItems(page, place).getByRole('button', { name: label, exact: true })).toBeVisible();
      }
    }
  });

  test('hides an RBAC-gated item when its permission is denied', async ({ page }) => {
    await installDefaultApiMocks(page);
    // Every permission granted EXCEPT users:list, which gates the "Users" item.
    const permissions = { ...ALL_PERMISSIONS, 'users:list': false };
    await seedAuthenticated(page, defaultAuthMe({ permissions }));

    await page.goto('/#/dashboard');
    await openPlace(page, 'Access');

    const items = placeItems(page, 'Access');
    await expect(items.getByRole('button', { name: 'Users', exact: true })).toHaveCount(0);
    // A sibling item in the same place with a different gate stays visible.
    await expect(items.getByRole('button', { name: 'Tenants', exact: true })).toBeVisible();
  });

  test('hides a capability-gated item when the server has not wired that subsystem', async ({ page }) => {
    await installDefaultApiMocks(page);
    // Every capability wired EXCEPT tpm_policies.
    const capabilities = { ...ALL_CAPABILITIES, tpm_policies: false };
    await seedAuthenticated(page, defaultAuthMe({ capabilities }));

    await page.goto('/#/dashboard');

    // Devices holds only TPM policy items, so the whole place disappears.
    await expect(placeButton(page, 'Devices')).toHaveCount(0);
    await openPlace(page, 'Access');
    await expect(placeItems(page, 'Access').getByRole('button', { name: 'Tenant TPM' })).toHaveCount(0);
    await expect(placeItems(page, 'Access').getByRole('button', { name: 'Tenants', exact: true })).toBeVisible();
  });

  test('hides an item gated on BOTH capability and permission when only the permission is granted', async ({ page }) => {
    await installDefaultApiMocks(page);
    // SSH items require capability "ssh" AND an ssh permission. Deny only the
    // capability: every SSH item, and so the SSH place, must disappear.
    const capabilities = { ...ALL_CAPABILITIES, ssh: false };
    await seedAuthenticated(page, defaultAuthMe({ capabilities }));

    await page.goto('/#/dashboard');

    await expect(placeButton(page, 'SSH')).toHaveCount(0);
  });

  test('reduces to only ungated items for an identity with no grants', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(page, defaultAuthMe({ permissions: {}, capabilities: {} }));

    await page.goto('/#/dashboard');

    // Dashboard, Trust Bundle and Settings have no gate at all, so their places survive.
    await expect(page.getByRole('navigation', { name: 'Primary' }).locator('button[aria-expanded]')).toHaveText([
      'Overview',
      'Certificates',
      'System',
    ]);
    await expect(placeItems(page, 'Overview').getByRole('button', { name: 'Dashboard' })).toBeVisible();
    await openPlace(page, 'System');
    await expect(placeItems(page, 'System').getByRole('button', { name: 'Settings' })).toBeVisible();
    await expect(placeItems(page, 'System').getByRole('button', { name: 'Backends' })).toHaveCount(0);
  });

  test('signs out back to the login screen and clears the shell', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(page);

    await page.goto('/#/dashboard');
    await expect(page.locator('aside')).toBeVisible();

    await page.getByRole('button', { name: /Sign out/ }).click();

    await expect(page.getByRole('button', { name: 'Sign in with passkey' })).toBeVisible();
    await expect(page.locator('aside')).toHaveCount(0);
  });
});

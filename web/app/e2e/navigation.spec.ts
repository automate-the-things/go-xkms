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
 * Route dispatch across every authenticated screen. Mirrors the marker table
 * in web/app/test/app_routing.test.ts (the vitest equivalent), but exercised
 * through a real hash navigation + a real mounted browser page instead of
 * @testing-library/svelte, and against the DEFAULT_RESPONSES mock table
 * instead of rejecting every SDK call.
 *
 * Every view puts its <PageHeader title=...> OUTSIDE the loading/error
 * conditional (see e.g. KeysView.svelte, DashboardView.svelte), so this
 * asserts the header text renders per route — the thing this repo's ship
 * history shows breaks most often: a route wired to the wrong view (every
 * screen still renders, just the wrong one), or the signed-out guard leaking
 * through.
 */

import { test, expect } from '@playwright/test';
import { installDefaultApiMocks } from './support/mockApi.ts';
import { defaultAuthMe, seedAuthenticated } from './support/mockAuth.ts';

// The exact <PageHeader title=...> string each view passes (grepped from
// web/app/src/views/*.svelte), one route per main screen.
const ROUTES: Array<[string, string]> = [
  ['/dashboard', 'Dashboard'],
  ['/backends', 'Backends'],
  ['/keys', 'Keys'],
  ['/certs', 'Certificates'],
  ['/ca', 'Certificate Authority'],
  ['/pin', 'PIN'],
  ['/piv', 'PIV'],
  ['/ssh', 'SSH'],
  ['/tpm/policies', 'TPM Policies'],
  ['/users', 'Users'],
  ['/frost', 'FROST'],
  ['/tenants', 'Tenants'],
  ['/passwords', 'Passwords'],
  ['/oidc/credentials', 'OIDC Credentials'],
  ['/platform', 'Platform Secrets'],
  ['/settings', 'Settings'],
];

test.describe('Route navigation', () => {
  for (const [path, marker] of ROUTES) {
    test(`renders its own header at ${path}`, async ({ page }) => {
      await installDefaultApiMocks(page);
      await seedAuthenticated(page, defaultAuthMe());

      await page.goto(`/#${path}`);

      // Scoped to level 1: PageHeader's <h1> is the only heading unique to
      // the screen — several views also render <h2> card titles that share a
      // word with the page title (e.g. PinView's "Change SO PIN").
      await expect(page.getByRole('heading', { level: 1, name: marker })).toBeVisible();
      // The shell (sidebar) is present — this is not the signed-out screen.
      await expect(page.locator('aside')).toBeVisible();
    });
  }

  test('renders the not-found placeholder for an unknown route', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(page, defaultAuthMe());

    await page.goto('/#/this-route-does-not-exist');

    await expect(page.getByText('Not found')).toBeVisible();
  });

  test('opening a place and clicking its item navigates and updates the active hash', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(page, defaultAuthMe());

    await page.goto('/#/dashboard');
    const nav = page.getByRole('navigation', { name: 'Primary' });
    await nav.locator('button[aria-expanded]', { hasText: 'Keys' }).click();
    await nav.getByRole('list', { name: 'Keys' }).getByRole('button', { name: 'Keys', exact: true }).click();

    await expect(page).toHaveURL(/#\/keys$/);
    await expect(page.getByRole('heading', { name: 'Keys' })).toBeVisible();
    await expect(nav.locator('button[aria-expanded="true"]', { hasText: 'Keys' })).toHaveAttribute('aria-current', 'true');
  });

  test('Ctrl K search navigates to the chosen page', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(page, defaultAuthMe());

    await page.goto('/#/dashboard');
    await page.keyboard.press('Control+k');
    const input = page.getByRole('combobox', { name: 'Search' });
    await expect(input).toBeFocused();
    await input.fill('backends');
    await expect(page.getByRole('option', { name: /^Backends/ })).toBeVisible();
    await input.press('Enter');

    await expect(page).toHaveURL(/#\/backends$/);
    await expect(page.getByRole('dialog', { name: 'Search' })).toHaveCount(0);
  });

  test('the tenant switcher turns the seal mark to the chosen tenant\'s barrier state', async ({ page }) => {
    await installDefaultApiMocks(page);
    await page.route(/\/api\/v1\/tenants\/(\?.*)?$/, async (route) => {
      if (route.request().method() !== 'GET') {
        await route.fallback();
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          tenants: [
            { id: 'acme', name: 'Acme', sealed: false },
            { id: 'beta', name: 'Beta', sealed: true },
          ],
          pagination: { total: 2 },
        }),
      });
    });
    await seedAuthenticated(page, defaultAuthMe({ tenant_id: 'acme' }));

    await page.goto('/#/dashboard');
    const banner = page.getByRole('banner');
    await expect(banner.getByRole('img', { name: 'Barrier unsealed' })).toBeVisible();
    await banner.getByRole('combobox', { name: 'Tenant' }).selectOption('beta');
    await expect(banner.getByRole('img', { name: 'Barrier sealed' })).toBeVisible();
  });
});

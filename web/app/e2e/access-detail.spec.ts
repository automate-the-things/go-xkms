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

// Access place: open a user and a tenant from their lists, switch detail
// tabs, and follow an old per-tenant route to its tab, against the mock API.

import { test, expect } from '@playwright/test';
import { installDefaultApiMocks, mockOnce } from './support/mockApi.ts';
import { ALL_CAPABILITIES, ALL_PERMISSIONS, defaultAuthMe, seedAuthenticated } from './support/mockAuth.ts';

const alice = {
  id: '1',
  username: 'alice',
  display_name: 'Alice Admin',
  roles: ['admin', 'auditor'],
  enabled: true,
  created_at: '2026-01-01T00:00:00Z',
};

test.describe('access detail pages', () => {
  test.beforeEach(async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(
      page,
      defaultAuthMe({
        // A system operator: reading tenant t-1 needs tenants:read:cross, its
        // TPM mode a system-tenant identity.
        tenant_id: 'system',
        permissions: {
          ...ALL_PERMISSIONS,
          'tenants:read': true,
          'tenants:read:cross': true,
          'tenants:set_tpm_mode': true,
        },
        capabilities: { ...ALL_CAPABILITIES, tpm_policies: true },
      }),
    );
    await mockOnce(page, 'GET', '/api/v1/users/', { users: [alice], page: 1, page_size: 20, total: 1 });
    await mockOnce(page, 'GET', '/api/v1/users/alice', alice);
    await mockOnce(page, 'GET', '/api/v1/users/alice/credentials', {
      credentials: [{ id: 'c1', name: 'YubiKey 5' }],
    });
    await mockOnce(page, 'GET', '/api/v1/tenants/', {
      tenants: [{ id: 't-1', name: 'Acme', sealed: false }],
      pagination: { total: 1 },
    });
    await mockOnce(page, 'GET', '/api/v1/tenants/t-1', {
      tenant: { id: 't-1', name: 'Acme', sealed: true, isolation_type: 'dedicated' },
    });
    await mockOnce(page, 'GET', '/api/v1/tenants/t-1/tpm', { tenant_id: 't-1', mode: 'vtpm' });
  });

  test('opens a user and switches tabs', async ({ page }) => {
    await page.goto('/#/users');
    await page.getByRole('link', { name: 'alice' }).click();
    await expect(page).toHaveURL(/#\/users\/alice$/);
    await expect(page.getByTestId('user-profile')).toContainText('Enabled');

    await page.getByRole('tab', { name: 'Roles' }).click();
    await expect(page).toHaveURL(/#\/users\/alice\/roles$/);
    await expect(page.getByTestId('user-roles')).toContainText('auditor');

    await page.getByRole('tab', { name: 'Passkeys' }).click();
    await expect(page.getByTestId('user-passkeys')).toContainText('YubiKey 5');

    await page.getByRole('tab', { name: 'Certificate bindings' }).click();
    await expect(page.getByTestId('user-bindings')).toBeVisible();
  });

  test('opens a tenant and switches tabs', async ({ page }) => {
    await page.goto('/#/tenants');
    await page.getByRole('link', { name: 't-1' }).click();
    await expect(page).toHaveURL(/#\/tenants\/t-1$/);
    await expect(page.getByTestId('tenant-overview')).toContainText('Sealed');

    await page.getByRole('tab', { name: 'Quotas' }).click();
    await expect(page.getByTestId('tenant-quotas')).toBeVisible();

    await page.getByRole('tab', { name: 'Entitlements' }).click();
    await expect(page.getByTestId('tenant-entitlements')).toBeVisible();

    await page.getByRole('tab', { name: 'TPM' }).click();
    await expect(page.getByTestId('tpm-mode')).toHaveText('vtpm');
  });

  test('a tenant tab deep link opens that tab', async ({ page }) => {
    await page.goto('/#/tenants/t-1/tpm');
    await expect(page).toHaveURL(/#\/tenants\/t-1\/tpm$/);
    await expect(page.getByTestId('tpm-mode')).toHaveText('vtpm');
  });
});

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
import { installDefaultApiMocks, mockOnce } from './support/mockApi.ts';
import { ALL_PERMISSIONS, defaultAuthMe, seedAuthenticated } from './support/mockAuth.ts';

const PEM = '-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n';
const PEM_B64 = btoa(PEM);

test.describe('Certificate authority', () => {
  test('opens the CA screen, issues one certificate and downloads the chain', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(
      page,
      defaultAuthMe({
        permissions: { ...ALL_PERMISSIONS, 'certs:read': true, 'certs:issue': true, 'certs:revoke': true },
      }),
    );
    await mockOnce(page, 'GET', '/api/v1/ca/certificate', {
      certificate_pem: PEM_B64,
      subject: 'CN=E2E Root CA',
      issuer: 'CN=E2E Root CA',
      serial_number: '01',
      not_before: '2026-01-01T00:00:00Z',
      not_after: '2046-01-01T00:00:00Z',
      is_ca: true,
    });
    await mockOnce(page, 'GET', '/api/v1/ca/bundle', {
      bundle_pem: btoa(PEM + PEM),
      certificates: [PEM_B64, PEM_B64],
      content_type: 'application/x-pem-file',
    });

    let issued: unknown;
    await page.route('**/api/v1/ca/issue', async (route) => {
      if (route.request().method() !== 'POST') {
        await route.fallback();
        return;
      }
      issued = route.request().postDataJSON();
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ certificate_pem: PEM_B64, chain_pem: PEM_B64, serial_number: '0a' }),
      });
    });

    await page.goto('/#/ca');
    await expect(page.getByRole('heading', { level: 1, name: 'Certificate authority' })).toBeVisible();
    const card = page.getByRole('region', { name: 'CA certificate' });
    await expect(card.getByText('CN=E2E Root CA').first()).toBeVisible();
    await expect(card.getByTestId('ca-expiry')).toHaveText('Valid');

    await page.getByLabel('Common name').fill('host.example.com');
    await page.getByRole('button', { name: 'Issue certificate' }).click();
    await expect(page.getByRole('region', { name: 'Issued certificate' })).toContainText('Serial 0a');
    expect(issued).toEqual({ profile: 'server', common_name: 'host.example.com', validity_days: 365 });

    const download = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download chain' }).click();
    expect((await download).suggestedFilename()).toBe('xkms-ca-bundle.pem');
    await expect(page.getByText('CA chain downloaded (2 certificates).')).toBeVisible();
  });
});

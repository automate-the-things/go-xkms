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
import { installDefaultApiMocks } from './support/mockApi.ts';
import { defaultAuthMe, seedAuthenticated } from './support/mockAuth.ts';

const pem = (body: string): string => `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----`;

async function mockCerts(page: Page): Promise<void> {
  const json = (body: unknown) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  // Like ListCertsHandler: a list naming no backend is a 400.
  await page.route(/\/api\/v1\/certs(\?.*)?$/, (route) =>
    !new URL(route.request().url()).searchParams.get('backend')
      ? route.fulfill({ status: 400, contentType: 'application/json', body: JSON.stringify({ error: 'backend is required' }) })
      : route.fulfill(
      json({
        certificates: [
          {
            key_id: 'web-1',
            subject: 'CN=web.example.com',
            issuer: 'CN=Issuing CA',
            not_before: '2026-01-01T00:00:00Z',
            not_after: '2099-01-01T00:00:00Z',
            serial_number: '1f',
            certificate_pem: pem('LEAF'),
          },
          {
            key_id: 'ca-1',
            subject: 'CN=Issuing CA',
            issuer: 'CN=Root',
            not_before: '2025-01-01T00:00:00Z',
            not_after: '2099-06-01T00:00:00Z',
            certificate_pem: pem('CA'),
          },
        ],
        pagination: { page: 1, page_size: 50, total: 2, has_more: false },
      }),
    ),
  );
  await page.route(/\/api\/v1\/certs\/web-1\/chain(\?.*)?$/, (route) =>
    route.fulfill(json({ key_id: 'web-1', cert_chain_pem: [pem('LEAF'), pem('CA')] })),
  );
  await page.route(/\/api\/v1\/certs\/web-1(\?.*)?$/, (route) =>
    route.fulfill(json({ key_id: 'web-1', certificate_pem: pem('LEAF') })),
  );
  await page.route(/\/api\/v1\/tls\/web-1(\?.*)?$/, (route) =>
    route.fulfill(json({ key_id: 'web-1', certificate_pem: pem('LEAF'), chain_pem: [pem('CA')] })),
  );
}

test.describe('Certificate detail', () => {
  test('opens a certificate, shows its chain and exports it', async ({ page }) => {
    await installDefaultApiMocks(page);
    await seedAuthenticated(page, defaultAuthMe());
    await mockCerts(page);

    await page.goto('/#/certs');
    await page.getByRole('cell', { name: 'web-1' }).click();
    await expect(page).toHaveURL(/#\/certs\/web-1\?backend=[^&]+$/);
    await expect(page.getByRole('heading', { name: 'web-1' })).toBeVisible();
    await expect(page.getByText('CN=web.example.com')).toBeVisible();

    await page.getByRole('tab', { name: 'Chain' }).click();
    await expect(page).toHaveURL(/#\/certs\/web-1\/chain\?backend=[^&]+$/);
    const items = page.getByRole('tabpanel').getByRole('listitem');
    await expect(items).toHaveCount(2);
    await expect(items.nth(1)).toContainText('CN=Issuing CA');

    await page.reload();
    await expect(page.getByRole('tab', { name: 'Chain' })).toHaveAttribute('aria-selected', 'true');

    await page.getByRole('tab', { name: 'Chain' }).press('ArrowRight');
    await expect(page).toHaveURL(/#\/certs\/web-1\/export\?backend=[^&]+$/);
    const download = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download PEM' }).click();
    expect((await download).suggestedFilename()).toBe('web-1.pem');
    const bundle = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download TLS bundle' }).click();
    expect((await bundle).suggestedFilename()).toBe('web-1-bundle.pem');
  });
});

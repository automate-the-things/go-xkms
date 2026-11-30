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
 * Passkey sign-in against the mock API: the browser's passkey prompt is
 * stubbed, begin/finish/me are mocked, and the operator lands on the
 * dashboard. The test identity must carry every permission the console's
 * screens check, so each screen's actions are enabled in e2e by default.
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test, expect } from '@playwright/test';
import { installDefaultApiMocks } from './support/mockApi.ts';
import { ALL_PERMISSIONS, defaultAuthMe, mockLoginCapabilities } from './support/mockAuth.ts';

const SRC = fileURLToPath(new URL('../src', import.meta.url));

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sourceFiles(path);
    return /\.(svelte|ts)$/.test(name) ? [path] : [];
  });
}

/** Every resource:action pair the console checks through can() or a nav requires entry. */
function checkedPermissions(): string[] {
  const found = new Set<string>();
  const patterns = [
    /\bcan\(\s*["']([a-z_]+)["']\s*,\s*["']([a-z_]+)["']\s*\)/g,
    /requires:\s*\{\s*resource:\s*["']([a-z_]+)["']\s*,\s*action:\s*["']([a-z_]+)["']/g,
  ];
  for (const file of sourceFiles(SRC)) {
    const text = readFileSync(file, 'utf8');
    for (const pattern of patterns) {
      for (const m of text.matchAll(pattern)) found.add(`${m[1]}:${m[2]}`);
    }
  }
  return [...found].sort();
}

test.describe('Sign-in screen', () => {
  test('the test identity carries every permission the screens check', () => {
    const checked = checkedPermissions();
    expect(checked.length).toBeGreaterThan(0);
    const granted = Object.keys(ALL_PERMISSIONS).filter((k) => ALL_PERMISSIONS[k] === true);
    expect(checked.filter((p) => !granted.includes(p))).toEqual([]);
  });

  test('signs in with a passkey against the mock API and opens the dashboard', async ({ page }) => {
    await installDefaultApiMocks(page);
    await mockLoginCapabilities(page);
    await page.route('**/api/v1/auth/me', (route) =>
      route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(defaultAuthMe()) }),
    );
    let beginBody: unknown = null;
    await page.route('**/api/v1/webauthn/login/begin', (route) => {
      beginBody = route.request().postDataJSON();
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: { 'X-Session-Id': 'e2e-session' },
        body: JSON.stringify({ publicKey: { challenge: 'Y2hhbGxlbmdl', rpId: 'localhost' } }),
      });
    });
    let finishSession: string | undefined;
    await page.route('**/api/v1/webauthn/login/finish', (route) => {
      finishSession = route.request().headers()['x-session-id'];
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ token: 'e2e-access', refresh_token: 'e2e-refresh', user_id: 'op-1' }),
      });
    });
    // Stands in for the authenticator: the browser prompt resolves with a fixed assertion.
    await page.addInitScript(() => {
      const bytes = (s: string): ArrayBuffer => new TextEncoder().encode(s).buffer as ArrayBuffer;
      const credential = {
        id: 'Y3JlZC0x',
        rawId: bytes('cred-1'),
        type: 'public-key',
        authenticatorAttachment: 'cross-platform',
        response: {
          clientDataJSON: bytes('{}'),
          authenticatorData: bytes('ad'),
          signature: bytes('sig'),
          userHandle: null,
        },
        getClientExtensionResults: () => ({}),
      };
      Object.defineProperty(navigator, 'credentials', {
        configurable: true,
        value: { get: async () => credential, create: async () => null },
      });
    });

    await page.goto('/#/login');
    await expect(page.getByRole('heading', { name: 'Sign in to xKMS Console' })).toBeVisible();
    await expect(page.getByLabel('Email address')).toBeFocused();

    await page.getByLabel('Email address').fill('operator@example.com');
    await page.getByRole('button', { name: 'Sign in with passkey' }).click();

    await expect(page).toHaveURL(/#\/dashboard$/);
    await expect(page.locator('aside')).toBeVisible();
    expect(beginBody).toEqual({ email: 'operator@example.com' });
    expect(finishSession).toBe('e2e-session');
  });

  test('says the server is unreachable and keeps the operator on the sign-in screen', async ({ page }) => {
    await installDefaultApiMocks(page);
    await mockLoginCapabilities(page);
    await page.route('**/api/v1/webauthn/login/begin', (route) => route.abort('connectionrefused'));

    await page.goto('/#/login');
    await page.getByLabel('Email address').fill('operator@example.com');
    await page.getByRole('button', { name: 'Sign in with passkey' }).click();

    const alert = page.getByRole('alert');
    await expect(alert).toHaveText("Can't reach the server. Check your network connection, then try again.");
    await expect(alert).toBeFocused();
    await expect(page).toHaveURL(/#\/login$/);
  });
});

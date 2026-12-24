// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

// ssh-console-load.test.ts — how ssh-console resolves the xterm exports when
// it loads. Each case mocks the xterm modules afresh and imports
// ssh-console anew (vi.resetModules), so it runs apart from
// ssh-console.test.ts, whose mocks are hoisted for the whole file.

import { afterEach, describe, expect, it, vi } from 'vitest';

class FakeTerminal {}
class FakeFitAddon {}

afterEach(() => {
  vi.doUnmock('@xterm/xterm');
  vi.doUnmock('@xterm/addon-fit');
  vi.resetModules();
});

describe('ssh-console module load', () => {
  it('takes the xterm classes from a CommonJS default export', async () => {
    // Node's ES import of a CommonJS bundle: module.exports is the default.
    vi.doMock('@xterm/xterm', () => ({ Terminal: undefined, default: { Terminal: FakeTerminal } }));
    vi.doMock('@xterm/addon-fit', () => ({ FitAddon: undefined, default: { FitAddon: FakeFitAddon } }));
    const mod = await import('./ssh-console.js');
    expect(typeof mod.SSHConsoleClient).toBe('function');
  });

  it('throws at load, naming the module, when xterm exports no Terminal', async () => {
    vi.doMock('@xterm/xterm', () => ({ Terminal: undefined, default: {} }));
    vi.doMock('@xterm/addon-fit', () => ({ FitAddon: FakeFitAddon, default: {} }));
    await expect(import('./ssh-console.js')).rejects.toThrow(/@xterm\/xterm exports no Terminal/);
  });

  it('throws at load, naming the module, when the fit addon exports no FitAddon', async () => {
    vi.doMock('@xterm/xterm', () => ({ Terminal: FakeTerminal, default: {} }));
    vi.doMock('@xterm/addon-fit', () => ({ FitAddon: undefined, default: undefined }));
    await expect(import('./ssh-console.js')).rejects.toThrow(/@xterm\/addon-fit exports no FitAddon/);
  });
});

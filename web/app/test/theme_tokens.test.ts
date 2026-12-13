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

import { describe, it, expect, vi, afterEach } from "vitest";
import { readFileSync } from "node:fs";

// Vitest replaces imported CSS with an empty module, so read the files.
const read = (rel: string): string =>
  readFileSync(decodeURIComponent(new URL(rel, import.meta.url).pathname), "utf8");
const css = read("../src/app.css");
const main = read("../src/main.ts");

// themeBlock returns the body of the [data-theme="name"] rule.
function themeBlock(name: string): string {
  const start = css.indexOf(`[data-theme="${name}"]`);
  expect(start, name).toBeGreaterThanOrEqual(0);
  return css.slice(start, css.indexOf("}", start));
}

describe("palette tokens", () => {
  it("defines the six palette colours as custom properties", () => {
    for (const [name, hex] of [
      ["ink", "#16202A"], ["porcelain", "#F5F7F6"], ["mist", "#EEF1F0"],
      ["verdigris", "#1F6F63"], ["ochre", "#9C7A2E"], ["wax", "#A23B2C"],
    ]) {
      expect(css).toMatch(new RegExp(`--xkms-${name}:\\s*${hex};`, "i"));
    }
  });

  it("light theme reads ink on porcelain; dark swaps them and keeps the state colours", () => {
    const light = themeBlock("xkms-light");
    const dark = themeBlock("xkms-dark");
    expect(light).toMatch(/--color-base-100:\s*var\(--xkms-porcelain\)/);
    expect(light).toMatch(/--color-base-content:\s*var\(--xkms-ink\)/);
    expect(dark).toMatch(/--color-base-100:\s*var\(--xkms-ink\)/);
    expect(dark).toMatch(/--color-base-content:\s*var\(--xkms-porcelain\)/);
    for (const block of [light, dark]) {
      expect(block).toMatch(/--color-primary:\s*var\(--xkms-verdigris\)/);
      expect(block).toMatch(/--color-success:\s*var\(--xkms-verdigris\)/);
      expect(block).toMatch(/--color-warning:\s*var\(--xkms-ochre\)/);
      expect(block).toMatch(/--color-error:\s*var\(--xkms-wax\)/);
    }
  });
});

describe("type", () => {
  it("self-hosts both fonts and loads none from a CDN", () => {
    expect(main).toMatch(/import "@fontsource\/schibsted-grotesk/);
    expect(main).toMatch(/import "@fontsource\/martian-mono/);
    expect(css).not.toMatch(/https?:\/\//);
    expect(css).toMatch(/--font-sans:\s*"Schibsted Grotesk"/);
  });

  it("gives IDs, fingerprints and times one mono utility class", () => {
    expect(css).toMatch(/\.font-id\s*\{[^}]*"Martian Mono"/);
  });
});

describe("theme preference", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
    vi.resetModules();
  });

  function prefersDark(dark: boolean): void {
    vi.stubGlobal("matchMedia", (q: string) => ({
      matches: q.includes("dark") ? dark : !dark,
      media: q,
      addEventListener: () => {},
      removeEventListener: () => {},
    }));
  }

  it("follows prefers-color-scheme when nothing is stored", async () => {
    localStorage.clear();
    prefersDark(false);
    vi.resetModules();
    const light = await import("../src/stores/theme.svelte.ts");
    expect(light.themeStore.theme).toBe("xkms-light");

    prefersDark(true);
    vi.resetModules();
    const dark = await import("../src/stores/theme.svelte.ts");
    expect(dark.themeStore.theme).toBe("xkms-dark");
  });

  it("a manual choice wins over the system preference", async () => {
    localStorage.setItem("xkms_theme", "xkms-dark");
    prefersDark(false);
    vi.resetModules();
    const mod = await import("../src/stores/theme.svelte.ts");
    expect(mod.themeStore.theme).toBe("xkms-dark");
  });
});

// Translucent body text on the Passwords, Platform secrets, SSH and OIDC
// credentials screens (and the components they render) reaches WCAG AA
// (4.5:1) on every base surface of both themes (row 2497).
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";

const read = (rel: string): string =>
  readFileSync(decodeURIComponent(new URL(rel, import.meta.url).pathname), "utf8");
const css = read("../src/app.css");

const SOURCES = [
  "../src/views/PasswordsView.svelte",
  "../src/views/PlatformView.svelte",
  "../src/views/SshView.svelte",
  "../src/views/OidcCredentialsView.svelte",
  "../src/components/PageHeader.svelte",
  "../src/components/Alert.svelte",
  "../src/components/Modal.svelte",
  "../src/components/StatusBadge.svelte",
  "../src/components/GatedButton.svelte",
  "../src/components/TypedConfirm.svelte",
  "../src/components/VaultFactors.svelte",
];

function block(selector: string): string {
  const start = css.indexOf(selector);
  expect(start, selector).toBeGreaterThanOrEqual(0);
  return css.slice(start, css.indexOf("}", start));
}

const root = block(":root {");

function resolve(theme: string, name: string): string {
  const own = new RegExp(`${name}:\\s*([^;]+);`).exec(theme)?.[1] ?? new RegExp(`${name}:\\s*([^;]+);`).exec(root)?.[1];
  expect(own, name).toBeDefined();
  const value = (own ?? "").trim();
  const ref = /^var\((--[\w-]+)\)$/.exec(value);
  return ref ? resolve(theme, ref[1] ?? "") : value;
}

function rgb(hex: string): number[] {
  const h = hex.replace("#", "");
  return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16));
}

function luminance(c: number[]): number {
  const [r, g, b] = c.map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * (r ?? 0) + 0.7152 * (g ?? 0) + 0.0722 * (b ?? 0);
}

function contrast(a: number[], b: number[]): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
}

/** blend paints fg at alpha over bg, as a text-base-content/NN class does. */
function blend(fg: number[], bg: number[], alpha: number): number[] {
  return fg.map((f, i) => Math.round(f * alpha + (bg[i] ?? 0) * (1 - alpha)));
}

describe("secrets screens translucent text contrast", () => {
  const used = new Map<string, Set<number>>();
  for (const src of SOURCES) {
    for (const m of read(src).matchAll(/text-base-content\/(\d+)/g)) {
      const pct = Number(m[1]);
      if (!used.has(src)) used.set(src, new Set());
      used.get(src)?.add(pct);
    }
  }

  it("finds the translucent text classes it checks", () => {
    expect(used.size).toBeGreaterThan(0);
  });

  for (const name of ["xkms-light", "xkms-dark"]) {
    it(`${name}: every text-base-content/NN reaches 4.5:1 on each base surface`, () => {
      const theme = block(`[data-theme="${name}"]`);
      const fg = rgb(resolve(theme, "--color-base-content"));
      for (const [src, pcts] of used) {
        for (const pct of pcts) {
          for (const base of ["--color-base-100", "--color-base-200", "--color-base-300"]) {
            const bg = rgb(resolve(theme, base));
            const ratio = contrast(blend(fg, bg, pct / 100), bg);
            expect(ratio, `${src} text-base-content/${pct} on ${base}`).toBeGreaterThanOrEqual(4.5);
          }
        }
      }
    });
  }
});

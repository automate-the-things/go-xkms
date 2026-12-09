// State text colours reach WCAG AA (4.5:1) on every base surface of both themes.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";

const read = (rel: string): string =>
  readFileSync(decodeURIComponent(new URL(rel, import.meta.url).pathname), "utf8");
const css = read("../src/app.css");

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

function luminance(hex: string): number {
  const h = hex.replace("#", "");
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(h.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * (r ?? 0) + 0.7152 * (g ?? 0) + 0.0722 * (b ?? 0);
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
}

describe("state text contrast", () => {
  for (const name of ["xkms-light", "xkms-dark"]) {
    it(`${name}: verdigris, ochre and wax text reach 4.5:1 on each base surface`, () => {
      const theme = block(`[data-theme="${name}"]`);
      for (const state of ["verdigris", "ochre", "wax"]) {
        const text = resolve(theme, `--xkms-${state}-text`);
        for (const base of ["--color-base-100", "--color-base-200", "--color-base-300"]) {
          const ratio = contrast(text, resolve(theme, base));
          expect(ratio, `${state} text on ${base}`).toBeGreaterThanOrEqual(4.5);
        }
      }
    });
  }

  it("registers the text variants as utilities and keeps the fills", () => {
    for (const state of ["verdigris", "ochre", "wax"]) {
      expect(css).toMatch(new RegExp(`--color-${state}-text:\\s*var\\(--xkms-${state}-text\\)`));
      expect(css).toMatch(new RegExp(`--color-${state}:\\s*var\\(--xkms-${state}\\)`));
    }
  });
});

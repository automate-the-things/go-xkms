/// <reference types="vite/client" />
// State-coloured text uses the AA text variants, not the daisyUI state colours.
import { describe, it, expect } from "vitest";

const sources = import.meta.glob("../src/**/*.{svelte,ts}", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

describe("state text classes", () => {
  it("scans the app sources", () => {
    expect(Object.keys(sources).length).toBeGreaterThan(10);
  });

  it("uses text-verdigris-text, text-ochre-text and text-wax-text instead of text-success, text-warning and text-error", () => {
    const uses: string[] = [];
    for (const [path, src] of Object.entries(sources)) {
      src.split("\n").forEach((line, i) => {
        if (/\btext-(success|warning|error)\b/.test(line)) uses.push(`${path}:${i + 1}`);
      });
    }
    expect(uses).toEqual([]);
  });
});

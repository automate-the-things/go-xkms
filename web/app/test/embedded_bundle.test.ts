// The committed embed roots carry the current console build.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";

const read = (rel: string): string =>
  readFileSync(decodeURIComponent(new URL(rel, import.meta.url).pathname), "utf8");

const roots = ["../../dist/", "../../desktop/frontend/dist/"];

function entryScript(root: string): string {
  const html = read(`${root}index.html`);
  const src = /<script[^>]*src="\.?\/?(assets\/[^"]+\.js)"/.exec(html)?.[1];
  expect(src, `${root}index.html names its script`).toBeTruthy();
  return read(`${root}${src}`);
}

describe("embedded console bundles", () => {
  for (const root of roots) {
    it(`${root} contains the Ctrl K search`, () => {
      const js = entryScript(root);
      expect(js).toContain("command-search-results");
      expect(js).toContain("Search places, pages, keys, certificates, devices and users");
    });
  }
});

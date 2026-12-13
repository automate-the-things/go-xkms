// The committed embed roots carry the current console build.
import { describe, it, expect } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { SOURCE_HASH_FILE, sourceHash } from "../sourceHash";

const at = (rel: string): string => decodeURIComponent(new URL(rel, import.meta.url).pathname);
const read = (rel: string): string => readFileSync(at(rel), "utf8");

const roots = ["../../dist/", "../../desktop/frontend/dist/"];

// Every committed dist tree, the app's own included, is built from the
// current source: the build records the source hash it was made from.
const builtRoots = ["../dist/", ...roots];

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

  const current = sourceHash(at("../"));
  for (const root of builtRoots) {
    it(`${root} is built from the current console source`, () => {
      const path = at(`${root}${SOURCE_HASH_FILE}`);
      expect(existsSync(path), `${root} records the source it was built from: rebuild with make build-web`).toBe(true);
      expect(readFileSync(path, "utf8").trim(), `${root} trails the console source: rebuild with make build-web`).toBe(current);
    });
  }
});

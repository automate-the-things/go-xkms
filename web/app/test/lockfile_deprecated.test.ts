// No package the lockfile installs is deprecated upstream: a deprecated
// package names its maintained replacement, and the console moves to it.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";

const read = (rel: string): string =>
  readFileSync(decodeURIComponent(new URL(rel, import.meta.url).pathname), "utf8");
const lock = JSON.parse(read("../package-lock.json")) as {
  packages: Record<string, { deprecated?: string; link?: boolean }>;
};

describe("package-lock.json deprecations", () => {
  it("installs no deprecated package", () => {
    const deprecated = Object.entries(lock.packages)
      .filter(([, p]) => p.deprecated !== undefined)
      .map(([name, p]) => `${name}: ${p.deprecated}`);
    expect(deprecated).toEqual([]);
  });
});

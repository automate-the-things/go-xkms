// Every lockfile package resolves from the public npm registry.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";

const read = (rel: string): string =>
  readFileSync(decodeURIComponent(new URL(rel, import.meta.url).pathname), "utf8");
const lock = JSON.parse(read("../package-lock.json")) as {
  packages: Record<string, { resolved?: string; link?: boolean }>;
};
// Linked local packages (the SDK) resolve to a path in the repository.
const fetched = Object.entries(lock.packages).filter(([, p]) => p.resolved !== undefined && !p.link);

describe("package-lock.json registry", () => {
  it("resolves every package under https://registry.npmjs.org/", () => {
    const outside = fetched
      .filter(([, p]) => !p.resolved!.startsWith("https://registry.npmjs.org/"))
      .map(([name]) => name);
    expect(outside).toEqual([]);
  });

  it("has resolved URLs to check", () => {
    expect(fetched.length).toBeGreaterThan(0);
  });
});

/**
 * errors-exports.test.ts — every value index.ts re-exports from errors.ts
 * exists, so a stale re-export fails the unit tests.
 */

import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import * as index from './index.js';
import * as errors from './errors.js';

// ReExport is one value entry of an `export { … } from './errors.js'` block:
// source is the name errors.ts must define, alias the name index.ts exports
// (the same as source unless the entry reads `Source as Alias`).
interface ReExport {
  source: string;
  alias: string;
}

// valueReExportsFromErrors returns every non-type entry that src re-exports
// from ./errors.js, across every `export { … } from './errors.js'` block. A
// stale name compiles to undefined under vitest, so checking each one fails
// the unit tests instead of only the type-checked build.
//
// `export type { … }` blocks and inline `type X` entries are skipped on
// purpose: type-only names have no runtime value to check, and the regex
// below only matches `export {` directly.
function valueReExportsFromErrors(src: string): ReExport[] {
  const blocks = src.matchAll(/export\s*\{([^}]*)\}\s*from\s*'\.\/errors\.js'/g);
  const entries: ReExport[] = [];
  for (const block of blocks) {
    for (const raw of block[1].split(',')) {
      const entry = raw.trim();
      if (entry === '' || entry.startsWith('type ')) {
        continue;
      }
      const [source, alias = source] = entry.split(/\s+as\s+/);
      entries.push({ source, alias });
    }
  }
  return entries;
}

describe('valueReExportsFromErrors', () => {
  it('splits an aliased entry into source and alias', () => {
    const src = "export { Foo as Bar, Baz } from './errors.js';";
    expect(valueReExportsFromErrors(src)).toEqual([
      { source: 'Foo', alias: 'Bar' },
      { source: 'Baz', alias: 'Baz' },
    ]);
  });

  it('reads every value block and skips type-only names', () => {
    const src = [
      "export { A, type T } from './errors.js';",
      "export type { U } from './errors.js';",
      "export { B } from './other.js';",
      "export {\n  C as D,\n} from './errors.js';",
    ].join('\n');
    expect(valueReExportsFromErrors(src)).toEqual([
      { source: 'A', alias: 'A' },
      { source: 'C', alias: 'D' },
    ]);
  });
});

describe('index.ts re-exports from errors.js', () => {
  const src = readFileSync(new URL('./index.ts', import.meta.url), 'utf8');
  const entries = valueReExportsFromErrors(src);

  it('re-exports at least one value', () => {
    expect(entries.length).toBeGreaterThan(0);
  });

  it.each(entries)('$source is defined in errors.ts and index.ts exports $alias', ({ source, alias }) => {
    expect((errors as Record<string, unknown>)[source]).toBeDefined();
    expect((index as Record<string, unknown>)[alias]).toBeDefined();
  });
});

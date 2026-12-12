/**
 * errors-exports.test.ts — every value index.ts re-exports from errors.ts
 * exists, so a stale re-export fails the unit tests.
 */

import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import * as index from './index.js';
import * as errors from './errors.js';

// valueReExportsFromErrors returns every non-type name that index.ts
// re-exports from ./errors.js. A stale name in that block compiles to
// undefined under vitest, so checking each one here fails the unit tests
// instead of only the type-checked build.
function valueReExportsFromErrors(): string[] {
  const src = readFileSync(new URL('./index.ts', import.meta.url), 'utf8');
  const match = /export\s*\{([^}]*)\}\s*from\s*'\.\/errors\.js'/.exec(src);
  if (match === null) {
    throw new Error("index.ts has no re-export block from './errors.js'");
  }
  return match[1]
    .split(',')
    .map((name) => name.trim())
    .filter((name) => name !== '' && !name.startsWith('type '));
}

describe('index.ts re-exports from errors.js', () => {
  const names = valueReExportsFromErrors();

  it('re-exports at least one value', () => {
    expect(names.length).toBeGreaterThan(0);
  });

  it.each(names)('%s is defined in errors.ts and index.ts', (name) => {
    expect((errors as Record<string, unknown>)[name]).toBeDefined();
    expect((index as Record<string, unknown>)[name]).toBeDefined();
  });
});

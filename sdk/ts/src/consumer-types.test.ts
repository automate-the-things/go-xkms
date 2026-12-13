// consumer-types.test.ts — type-checks the compile-only consumers under
// test/consumer (tsconfig.consumer.json) with the package's own tsc. Vitest
// strips types without checking them, so a declaration that rejects a wire
// field, or a package entry whose types do not resolve, fails only here.

import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
// The typescript package's exports map hides bin/, so name the file.
const tsc = resolve(root, 'node_modules', 'typescript', 'bin', 'tsc');

describe('package consumers', () => {
  it('type-check', () => {
    let output = '';
    try {
      execFileSync(process.execPath, [tsc, '-p', 'tsconfig.consumer.json'], { cwd: root, encoding: 'utf8' });
    } catch (err) {
      const e = err as { stdout?: string; stderr?: string };
      output = `${e.stdout ?? ''}${e.stderr ?? ''}` || String(err);
    }
    expect(output).toBe('');
  }, 60_000);
});

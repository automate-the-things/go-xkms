// consumer-types.test.ts — type-checks the compile-only consumers under
// test/consumer (tsconfig.consumer.json) with the package's own tsc. Vitest
// strips types without checking them, so a declaration that rejects a wire
// field, or a package entry whose types do not resolve, fails only here.
//
// The consumers compile against a clean build of the current sources
// (scripts/build.mjs, which `npm run build` runs), installed as
// node_modules/@go-xkms/sdk of a scratch project, not against the checked-in
// dist tree: a build step that stops emitting a declaration leaves dist as
// it was, so only a fresh build shows the gap.

import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
// The typescript package's exports map hides bin/, so name the file.
const tsc = resolve(root, 'node_modules', 'typescript', 'bin', 'tsc');

function run(args: string[], cwd: string): string {
  try {
    execFileSync(process.execPath, args, { cwd, encoding: 'utf8', stdio: 'pipe' });
    return '';
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string };
    return `${e.stdout ?? ''}${e.stderr ?? ''}` || String(err);
  }
}

/**
 * scratchProject lays out, under node_modules/.cache (ignored, and inside
 * the package so the build's own dependencies resolve):
 *
 *   <dir>/package.json                    its own scope, so the package
 *                                         name does not self-resolve to dist
 *   <dir>/node_modules/@go-xkms/sdk/      package.json + the fresh build
 *   <dir>/consumer/                       copies of test/consumer
 *   <dir>/tsconfig.json                   tsconfig.consumer.json on the copies
 */
function scratchProject(): { dir: string; files: string[] } {
  const cache = join(root, 'node_modules', '.cache');
  mkdirSync(cache, { recursive: true });
  const dir = mkdtempSync(join(cache, 'consumer-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'consumer', private: true, type: 'module' }));
  const pkg = join(dir, 'node_modules', '@go-xkms', 'sdk');
  mkdirSync(pkg, { recursive: true });
  copyFileSync(join(root, 'package.json'), join(pkg, 'package.json'));
  mkdirSync(join(dir, 'consumer'));
  const files = readdirSync(join(root, 'test', 'consumer')).map((name) => {
    copyFileSync(join(root, 'test', 'consumer', name), join(dir, 'consumer', name));
    return `consumer/${name}`;
  });
  writeFileSync(
    join(dir, 'tsconfig.json'),
    JSON.stringify({ extends: join(root, 'tsconfig.consumer.json'), files }),
  );
  return { dir, files };
}

describe('package consumers', () => {
  it('type-check against a clean build', () => {
    const { dir } = scratchProject();
    try {
      const pkg = join(dir, 'node_modules', '@go-xkms', 'sdk');
      expect(run([join(root, 'scripts', 'build.mjs'), join(pkg, 'dist')], root)).toBe('');
      expect(run([tsc, '-p', join(dir, 'tsconfig.json')], dir)).toBe('');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 120_000);
});

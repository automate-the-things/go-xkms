// consumer-types.test.ts — type-checks the compile-only consumers under
// test/consumer (tsconfig.consumer.json) with the package's own tsc. Vitest
// strips types without checking them, so a declaration that rejects a wire
// field, or a package entry whose types do not resolve, fails only here.
// tsc reads only the "types" conditions, so the same build is then loaded by
// Node itself: each entry point imported and required, as a consumer's
// runtime resolves it (a missing .cjs, or a .js naming a missing chunk,
// fails only there).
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
import { afterAll, beforeAll, describe, it, expect } from 'vitest';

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

/**
 * SMOKE loads both package entry points through Node's own resolution, by
 * import and by require, and prints what each resolved to and exports.
 */
const SMOKE = `
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const out = { entries: {}, clients: [] };
for (const entry of ['@go-xkms/sdk', '@go-xkms/sdk/ssh-console']) {
  const esm = await import(entry);
  const cjs = require(entry);
  out.entries[entry] = {
    import: import.meta.resolve(entry).split('/').pop(),
    require: require.resolve(entry).split('/').pop(),
    importExports: Object.keys(esm).filter((k) => k !== 'default' && k !== 'module.exports').sort(),
    requireExports: Object.keys(cjs).sort(),
  };
}
const sdk = await import('@go-xkms/sdk');
const client = require('@go-xkms/sdk').createClient({ baseURL: 'https://xkms.example.com' });
out.clients = [typeof sdk.createClient({ baseURL: 'https://xkms.example.com' }).http.request, typeof client.http.request];
console.log(JSON.stringify(out));
`;

describe('package consumers', () => {
  let dir = '';
  let build = '';

  beforeAll(() => {
    dir = scratchProject().dir;
    build = run([join(root, 'scripts', 'build.mjs'), join(dir, 'node_modules', '@go-xkms', 'sdk', 'dist')], root);
  }, 120_000);

  afterAll(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  it('type-check against a clean build', () => {
    expect(build).toBe('');
    expect(run([tsc, '-p', join(dir, 'tsconfig.json')], dir)).toBe('');
  }, 120_000);

  it('import and require each entry point of a clean build in Node', () => {
    expect(build).toBe('');
    writeFileSync(join(dir, 'smoke.mjs'), SMOKE);
    let out: string;
    try {
      out = execFileSync(process.execPath, [join(dir, 'smoke.mjs')], { cwd: dir, encoding: 'utf8', stdio: 'pipe' });
    } catch (err) {
      const e = err as { stdout?: string; stderr?: string };
      throw new Error(`node smoke.mjs failed:\n${e.stdout ?? ''}${e.stderr ?? ''}`);
    }
    const got = JSON.parse(out) as {
      entries: Record<string, { import: string; require: string; importExports: string[]; requireExports: string[] }>;
      clients: string[];
    };
    for (const [entry, js, cjs, name] of [
      ['@go-xkms/sdk', 'index.js', 'index.cjs', 'createClient'],
      ['@go-xkms/sdk/ssh-console', 'ssh-console.js', 'ssh-console.cjs', 'SSHConsoleClient'],
    ] as const) {
      const e = got.entries[entry];
      expect(e?.import, entry).toBe(js);
      expect(e?.require, entry).toBe(cjs);
      expect(e?.importExports, entry).toContain(name);
      // Both formats expose the same names.
      expect(e?.requireExports, entry).toEqual(e?.importExports);
    }
    expect(got.clients).toEqual(['function', 'function']);
  }, 120_000);
});

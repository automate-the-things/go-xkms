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
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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

/**
 * ENROLL reads the device enrollment challenge as a consumer does. The literal
 * compiles only when the type has exactly the three fields the server sends,
 * and each @ts-expect-error fails the compile if a removed field returns.
 */
const ENROLL = `
import type { EnrollDeviceResponse, XkmsClient } from '@go-xkms/sdk';
export const challenge: EnrollDeviceResponse = {
  enrollment_id: 'enr-1',
  credential_blob: 'YmxvYg==',
  encrypted_secret: 'c2VjcmV0',
};
export async function enroll(client: XkmsClient): Promise<string[]> {
  const res = await client.ca.enrollDevice({ common_name: 'tpm-1', packed_csr: 'Q1NS' });
  // @ts-expect-error the challenge carries no IAK certificate
  void res.iak_cert_der;
  // @ts-expect-error the challenge carries no IDevID certificate
  void res.idevid_cert_der;
  // @ts-expect-error the server never sends the secret in the clear
  void res.plain_secret;
  return [res.enrollment_id, res.credential_blob, res.encrypted_secret];
}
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

  it('type the enrollment challenge with the fields the server sends and no others', () => {
    expect(build).toBe('');
    writeFileSync(join(dir, 'consumer', 'enroll.ts'), ENROLL);
    writeFileSync(
      join(dir, 'tsconfig.enroll.json'),
      JSON.stringify({ extends: join(root, 'tsconfig.consumer.json'), files: ['consumer/enroll.ts'] }),
    );
    expect(run([tsc, '-p', join(dir, 'tsconfig.enroll.json')], dir)).toBe('');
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

  // dist is committed and shipped, so it must be exactly a build of src:
  // then reviewing src reviews dist. The build emits no source maps, whose
  // one-line embedded sources no reviewer can read.
  it('the committed dist is byte for byte a clean build of src, with no source maps', () => {
    expect(build).toBe('');
    const fresh = join(dir, 'node_modules', '@go-xkms', 'sdk', 'dist');
    const committed = join(root, 'dist');
    const freshFiles = listFiles(fresh);
    expect(freshFiles.filter((f) => f.endsWith('.map'))).toEqual([]);
    expect(listFiles(committed), 'dist file list (run npm run build)').toEqual(freshFiles);
    const stale = freshFiles.filter((f) => !readFileSync(join(fresh, f)).equals(readFileSync(join(committed, f))));
    expect(stale, 'dist files that differ from a clean build (run npm run build)').toEqual([]);
    // Every .d.cts aliases its classes rather than copying them.
    for (const f of freshFiles.filter((name) => name.endsWith('.d.cts'))) {
      expect(readFileSync(join(fresh, f), 'utf8'), f).not.toMatch(/\bdeclare\s+(?:abstract\s+)?class\b/);
    }
  }, 120_000);
});

function listFiles(dir: string): string[] {
  return (readdirSync(dir, { recursive: true, withFileTypes: true }) as import('node:fs').Dirent[])
    .filter((e) => e.isFile())
    .map((e) => join(e.parentPath, e.name).slice(dir.length + 1))
    .sort();
}

describe('cjs-declarations', () => {
  const script = join(root, 'scripts', 'cjs-declarations.mjs');
  let dir = '';

  afterAll(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  /** convert writes x.d.ts with source, runs the script on it, and returns
   * its failure output ('' on success) and x.d.cts. */
  function convert(source: string): { err: string; cts: string } {
    if (!dir) {
      mkdirSync(join(root, 'node_modules', '.cache'), { recursive: true });
      dir = mkdtempSync(join(root, 'node_modules', '.cache', 'cjs-decl-'));
    }
    const out = mkdtempSync(join(dir, 'case-'));
    writeFileSync(join(out, 'x.d.ts'), source);
    const err = run([script, out], root);
    let cts = '';
    try {
      cts = readFileSync(join(out, 'x.d.cts'), 'utf8');
    } catch {
      // not written
    }
    return { err, cts };
  }

  it('aliases a class in tsc\'s format and keeps what follows it', () => {
    const { err, cts } = convert(
      "import { B } from './b.js';\nexport declare class A {\n    b: B;\n}\nexport declare function f(): void;\n",
    );
    expect(err).toBe('');
    expect(cts).toContain("import { B } from './b.cjs';");
    expect(cts).toContain("export declare const A: typeof import(\"./x.js\", { with: { 'resolution-mode': 'import' } }).A;");
    expect(cts).toContain('export declare function f(): void;');
    expect(cts).not.toMatch(/declare class/);
  });

  it('refuses a class whose closing brace is not at column 0', () => {
    // An indented "}" would make the cut run on into the next declaration.
    const { err, cts } = convert(
      'export declare class A {\n    x: number;\n  }\nexport declare function f(): void;\nexport declare class C {\n    y: number;\n}\n',
    );
    expect(err).toMatch(/class A has an unindented body line/);
    expect(cts).toBe('');
  });

  it('refuses a class declaration it does not recognise', () => {
    const { err, cts } = convert('export declare class A\n{\n    x: number;\n}\n');
    expect(err).toMatch(/class A is still declared/);
    expect(cts).toBe('');
  });
});

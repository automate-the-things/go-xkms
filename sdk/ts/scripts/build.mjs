// build.mjs — the package build: the ESM and CommonJS bundles (tsup), the
// ESM declarations (tsc), and their CommonJS twins (cjs-declarations.mjs).
//
// The output directory is an argument so src/consumer-types.test.ts can
// type-check the consumers against a clean build of the current sources
// rather than the checked-in dist tree, which a broken step would leave
// untouched.
//
// Usage: node scripts/build.mjs [out-dir]

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = resolve(root, process.argv[2] ?? 'dist');

// Each package's exports map hides its bin/, so name the files.
const tsupDir = resolve(root, 'node_modules', 'tsup');
const tsup = resolve(tsupDir, JSON.parse(readFileSync(resolve(tsupDir, 'package.json'), 'utf8')).bin.tsup);
const tsc = resolve(root, 'node_modules', 'typescript', 'bin', 'tsc');

function run(args) {
  execFileSync(process.execPath, args, { cwd: root, stdio: 'inherit' });
}

run([tsup, '--out-dir', out]);
run([tsc, '-p', 'tsconfig.build.json', '--emitDeclarationOnly', '--outDir', out]);
run([resolve(root, 'scripts', 'cjs-declarations.mjs'), out]);

// cjs-declarations.mjs — writes the CommonJS declarations (.d.cts) next to
// the ESM declarations tsc emits into dist (.d.ts).
//
// The package is "type": "module", so under Node16/NodeNext resolution a
// .d.ts in dist types an ES module. The require condition of each entry
// point needs declarations that type a CommonJS module, which is what the
// .d.cts extension says. Each .d.cts is its .d.ts with every relative
// "./x.js" specifier pointed at "./x.cjs", so the CommonJS declarations
// resolve to each other rather than back into the ESM ones.
//
// Classes are the exception: each exported class of a .d.cts is an alias of
// the class its .d.ts declares, not a copy. TypeScript requires the private
// members of two class types to originate in the same declaration, so with
// a copy an XkmsClient built by CommonJS code (whose `http` is the .d.cts
// HttpCore) would not be assignable to the XkmsClient an ES module names.
// The alias reaches the ESM declaration through an import type with
// resolution-mode "import", which a CommonJS declaration may name.
//
// Usage: node scripts/cjs-declarations.mjs [dist-dir]

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const dist = process.argv[2] ?? 'dist';

// from './x.js' | import('./x.js') | export * from "../x.js"
const specifier = /(\bfrom\s*|\bimport\s*\(\s*)(['"])(\.{1,2}\/[^'"]*?)\.js\2/g;

// export declare class Name extends Base {   (tsc emits a body that closes
// with "}" alone at column 0)
const classHead = /^export declare (?:abstract )?class (\w+)(.*)\{$/;

/**
 * shareClasses replaces each exported class declaration of source with an
 * alias of the same class in esmModule (a "./x.js" specifier), as a value
 * and as a type.
 */
function shareClasses(source, esmModule) {
  const esm = `import(${JSON.stringify(esmModule)}, { with: { 'resolution-mode': 'import' } })`;
  const out = [];
  const lines = source.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const head = classHead.exec(lines[i]);
    if (!head) {
      out.push(lines[i]);
      continue;
    }
    const [, name, rest] = head;
    if (rest.trimStart().startsWith('<')) {
      throw new Error(`cjs-declarations: generic class ${name} has no alias form here`);
    }
    let end = i;
    while (end < lines.length && lines[end] !== '}') end++;
    if (end === lines.length) {
      throw new Error(`cjs-declarations: class ${name} has no closing brace`);
    }
    out.push(`export declare const ${name}: typeof ${esm}.${name};`);
    out.push(`export type ${name} = ${esm}.${name};`);
    i = end;
  }
  return out.join('\n');
}

/**
 * toCommonJS returns a .d.ts declaration rewritten as its .d.cts twin.
 * esmModule is the specifier the twin names its .d.ts by ("./x.js"); without
 * it, classes are copied rather than shared.
 */
export function toCommonJS(source, esmModule) {
  // Rename first: the aliases name the .d.ts on purpose.
  const renamed = source.replace(specifier, (_m, lead, quote, path) => `${lead}${quote}${path}.cjs${quote}`);
  return esmModule === undefined ? renamed : shareClasses(renamed, esmModule);
}

function walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(path);
    } else if (entry.name.endsWith('.d.ts')) {
      const base = entry.name.slice(0, -'.d.ts'.length);
      writeFileSync(join(dir, `${base}.d.cts`), toCommonJS(readFileSync(path, 'utf8'), `./${base}.js`));
    }
  }
}

walk(dist);

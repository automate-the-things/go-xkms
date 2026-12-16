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
// Usage: node scripts/cjs-declarations.mjs [dist-dir]

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const dist = process.argv[2] ?? 'dist';

// from './x.js' | import('./x.js') | export * from "../x.js"
const specifier = /(\bfrom\s*|\bimport\s*\(\s*)(['"])(\.{1,2}\/[^'"]*?)\.js\2/g;

/** toCommonJS returns a .d.ts declaration rewritten as its .d.cts twin. */
export function toCommonJS(source) {
  return source.replace(specifier, (_m, lead, quote, path) => `${lead}${quote}${path}.cjs${quote}`);
}

function walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(path);
    } else if (entry.name.endsWith('.d.ts')) {
      writeFileSync(path.slice(0, -'.d.ts'.length) + '.d.cts', toCommonJS(readFileSync(path, 'utf8')));
    }
  }
}

walk(dist);

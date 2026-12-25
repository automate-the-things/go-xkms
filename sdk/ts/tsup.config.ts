import { defineConfig } from 'tsup';

export default defineConfig({
  // Two entries: the main client, and the xterm-backed console on its own
  // subpath so a web app can code-split the terminal (and its xterm
  // dependency) out of the initial bundle.
  entry: ['src/index.ts', 'src/ssh-console.ts'],
  format: ['esm', 'cjs'],
  // Declarations come from `tsc --emitDeclarationOnly` in the build script:
  // TypeScript 7 ships no compiler API, which tsup's dts bundler needs.
  dts: false,
  // No source maps: dist is committed, and a test (consumer-types.test.ts)
  // holds it byte-for-byte to a clean build of src. A map's single ~200 KB
  // line of embedded sources is neither reviewable nor needed to check that.
  sourcemap: false,
  clean: true,
  target: 'es2021',
  // xterm is a peer the consuming app provides; keep it external.
  external: ['@xterm/xterm', '@xterm/addon-fit'],
});

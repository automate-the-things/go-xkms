// The test tsconfig has no Node types; tests read source files with this one call.
declare module "node:fs" {
  export function readFileSync(path: string, encoding: "utf8"): string;
}

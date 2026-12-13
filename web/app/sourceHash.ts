// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

// sourceHash names the console sources a build was made from. The build
// writes it into every dist tree (SOURCE_HASH_FILE) and a test recomputes it,
// so a committed dist that trails its source fails the suite.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

export const SOURCE_HASH_FILE = "source-hash.txt";

// Inputs relative to web/app. The SDK enters through its committed dist,
// which is what the build bundles.
const INPUTS = ["src", "index.html", "vite.config.ts", "svelte.config.js", "sourceHash.ts", "package-lock.json", "../../sdk/ts/dist", "../../sdk/ts/svelte-auth/src"];

function files(path: string): string[] {
  if (!statSync(path).isDirectory()) return [path];
  return readdirSync(path)
    .sort()
    .flatMap((name) => files(join(path, name)));
}

export function sourceHash(appDir: string): string {
  const h = createHash("sha256");
  for (const input of INPUTS) {
    for (const file of files(join(appDir, input))) {
      const name = relative(appDir, file).split(sep).join("/");
      h.update(`${name}\0`);
      h.update(readFileSync(file));
      h.update("\0");
    }
  }
  return h.digest("hex");
}

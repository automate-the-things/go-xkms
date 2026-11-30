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

import type { KeyInfo } from "@go-xkms/sdk";

export type KeyTab = "overview" | "versions" | "policy" | "operations" | "public-key" | "lifecycle";

export type Can = (resource: string, action: string) => boolean;

interface TabDef {
  id: KeyTab;
  label: string;
  /** The role may read the tab when it holds any of these keys actions; none means always. */
  anyOf: string[];
}

/** The key detail sections, in display order; the permissions follow the Keys entries in nav.ts. */
export const KEY_TABS: readonly TabDef[] = [
  { id: "overview", label: "Overview", anyOf: [] },
  { id: "versions", label: "Versions", anyOf: ["list"] },
  { id: "policy", label: "Policy", anyOf: ["get"] },
  { id: "operations", label: "Operations", anyOf: [] },
  { id: "public-key", label: "Public key", anyOf: ["get"] },
  { id: "lifecycle", label: "Lifecycle", anyOf: ["rotate", "delete"] },
];

/** isKeyTab reports whether s names a key detail section. */
export function isKeyTab(s: string): s is KeyTab {
  return KEY_TABS.some((t) => t.id === s);
}

/** isSymmetric reports whether the key has no public half. */
export function isSymmetric(key: KeyInfo): boolean {
  return key.key_type === "symmetric";
}

/** visibleKeyTabs lists the sections shown for the key and role. */
export function visibleKeyTabs(key: KeyInfo, can: Can): KeyTab[] {
  return KEY_TABS.filter((t) => {
    if (t.id === "public-key" && isSymmetric(key)) return false;
    return t.anyOf.length === 0 || t.anyOf.some((a) => can("keys", a));
  }).map((t) => t.id);
}

export type KeyOperation =
  | "sign"
  | "verify"
  | "encrypt"
  | "decrypt"
  | "hmac"
  | "wrap"
  | "rewrap"
  | "derive"
  | "data-keys"
  | "transfer"
  | "attestation";

interface OperationDef {
  id: KeyOperation;
  label: string;
  /** The keys actions any one of which lets the role run it; none means ungated. */
  anyOf: string[];
}

/** The Operations sub-list; permissions follow nav.ts where it names one. */
export const KEY_OPERATIONS: readonly OperationDef[] = [
  { id: "sign", label: "Sign", anyOf: ["sign"] },
  { id: "verify", label: "Verify", anyOf: ["verify"] },
  { id: "encrypt", label: "Encrypt", anyOf: ["encrypt"] },
  { id: "decrypt", label: "Decrypt", anyOf: ["decrypt"] },
  { id: "hmac", label: "HMAC", anyOf: ["sign", "verify"] },
  { id: "wrap", label: "Wrap", anyOf: ["wrap"] },
  { id: "rewrap", label: "Rewrap", anyOf: ["decrypt"] },
  { id: "derive", label: "Derive", anyOf: ["derive"] },
  { id: "data-keys", label: "Data keys", anyOf: ["encrypt"] },
  { id: "transfer", label: "Transfer", anyOf: [] },
  { id: "attestation", label: "Attestation", anyOf: [] },
];

/** roleMay reports whether the role holds a permission for the operation. */
export function roleMay(op: KeyOperation, can: Can): boolean {
  const def = KEY_OPERATIONS.find((o) => o.id === op);
  return def !== undefined && (def.anyOf.length === 0 || def.anyOf.some((a) => can("keys", a)));
}

/** visibleOperations lists the operations shown for the key and role. */
export function visibleOperations(key: KeyInfo, can: Can): KeyOperation[] {
  return KEY_OPERATIONS.filter((o) => {
    if (o.id === "decrypt" && !isSymmetric(key)) return false;
    return roleMay(o.id, can);
  }).map((o) => o.id);
}

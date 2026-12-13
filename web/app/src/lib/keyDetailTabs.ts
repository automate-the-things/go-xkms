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

import type { KeyInfo, KeyVersionState } from "@go-xkms/sdk";

export type KeyTab = "overview" | "versions" | "policy" | "operations" | "public-key" | "activity" | "lifecycle";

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
  { id: "policy", label: "Policy", anyOf: [] },
  { id: "operations", label: "Operations", anyOf: [] },
  { id: "public-key", label: "Public key", anyOf: ["get"] },
  { id: "activity", label: "Activity", anyOf: ["list"] },
  { id: "lifecycle", label: "Lifecycle", anyOf: ["delete"] },
];

/** isKeyTab reports whether s names a key detail section. */
export function isKeyTab(s: string): s is KeyTab {
  return KEY_TABS.some((t) => t.id === s);
}

/** The algorithm family a key's operations depend on. */
export type KeyFamily = "symmetric" | "rsa" | "ecdsa" | "ed25519" | "other";

/**
 * keyFamily classifies a key from the fields the daemon lists. key_type is
 * the key's purpose (KeyType.String(): SECRET, SIGNING, ENCRYPTION, ...), not
 * its algorithm, so the family comes from algorithm first: the x509 public
 * key algorithm (RSA, ECDSA, Ed25519) or the symmetric one (aes256-gcm,
 * chacha20-poly1305, ...). A bare family name in key_type is accepted too.
 */
export function keyFamily(key: KeyInfo): KeyFamily {
  const alg = (key.algorithm ?? "").toLowerCase();
  if (alg.startsWith("rsa")) return "rsa";
  if (alg.startsWith("ecdsa")) return "ecdsa";
  if (alg.startsWith("ed25519")) return "ed25519";
  if (alg.startsWith("aes") || alg.includes("chacha20")) return "symmetric";
  const t = (key.key_type ?? "").toLowerCase();
  if (t === "symmetric" || t === "rsa" || t === "ecdsa" || t === "ed25519") return t;
  if (alg === "" && (t === "secret" || t === "hmac")) return "symmetric";
  return "other";
}

/** isSymmetric reports whether the key has no public half. */
export function isSymmetric(key: KeyInfo): boolean {
  return keyFamily(key) === "symmetric";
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
  | "data-key"
  | "batch"
  | "transfer"
  | "attestation";

interface OperationDef {
  id: KeyOperation;
  label: string;
  /** The keys actions any one of which lets the role run it; none means ungated. */
  anyOf: string[];
  /** The key families the operation runs on; none means every family. */
  keyTypes: KeyFamily[];
  /** The plain-language name of keyTypes, for the disabled reason. */
  needs?: string;
}

/** The Operations sub-list; permissions follow nav.ts where it names one. */
export const KEY_OPERATIONS: readonly OperationDef[] = [
  { id: "sign", label: "Sign", anyOf: ["sign"], keyTypes: ["rsa", "ecdsa", "ed25519"], needs: "an asymmetric key" },
  { id: "verify", label: "Verify", anyOf: ["verify"], keyTypes: ["rsa", "ecdsa", "ed25519"], needs: "an asymmetric key" },
  { id: "encrypt", label: "Encrypt", anyOf: ["encrypt"], keyTypes: ["symmetric", "rsa"], needs: "a symmetric or RSA key" },
  { id: "decrypt", label: "Decrypt", anyOf: ["decrypt"], keyTypes: ["symmetric"], needs: "a symmetric key" },
  // The server computes an HMAC from raw symmetric key bytes only.
  { id: "hmac", label: "HMAC", anyOf: ["sign", "verify"], keyTypes: ["symmetric"], needs: "a symmetric key" },
  { id: "wrap", label: "Wrap", anyOf: ["wrap"], keyTypes: [] },
  // Rewrap decrypts under this key first, so this key must decrypt.
  { id: "rewrap", label: "Rewrap", anyOf: ["decrypt"], keyTypes: ["symmetric"], needs: "a symmetric key" },
  { id: "derive", label: "Derive", anyOf: ["derive"], keyTypes: ["ecdsa"], needs: "an ECDSA key" },
  // The server seals a data key through Encrypt, whose RSA path is PKCS#1
  // v1.5 and refused unless legacy key wrapping is on: symmetric keys only.
  { id: "data-key", label: "Data keys", anyOf: ["encrypt"], keyTypes: ["symmetric"], needs: "a symmetric key" },
  { id: "batch", label: "Batch", anyOf: ["encrypt", "decrypt"], keyTypes: ["symmetric"], needs: "a symmetric key" },
  { id: "transfer", label: "Transfer", anyOf: [], keyTypes: [] },
  { id: "attestation", label: "Attestation", anyOf: [], keyTypes: [] },
];

/** isKeyOperation reports whether s names a key operation. */
export function isKeyOperation(s: string): s is KeyOperation {
  return KEY_OPERATIONS.some((o) => o.id === s);
}

/** roleMay reports whether the role holds a permission for the operation. */
export function roleMay(op: KeyOperation, can: Can): boolean {
  const def = KEY_OPERATIONS.find((o) => o.id === op);
  return def !== undefined && (def.anyOf.length === 0 || def.anyOf.some((a) => can("keys", a)));
}

/**
/**
 * The backend types that compute an HMAC. The server computes it from the raw
 * symmetric key bytes (rawSymmetricWrappingKey), which only the software
 * backends release: PKCS#11 and the cloud KMS backends refuse Raw(). The
 * backend list advertises no HMAC algorithms, so every other backend type,
 * and a backend whose type is not known, gets HMAC disabled.
 */
const HMAC_BACKEND_TYPES = new Set(["software", "symmetric"]);

/** STATUS_UNREAD is the status argument for a metadata lookup that failed. */
export const STATUS_UNREAD = null;

/**
 * operationDisabledReason says why the operation cannot run on the key, or
 * returns null when it can. state is the current version's state, undefined
 * while unknown (the role cannot list versions, or they are still loading).
 * status is the key's status from its metadata: undefined while unknown (the
 * role cannot read metadata, or it is loading), null when the lookup failed.
 * backendType is the type of the backend that holds the key, undefined when
 * not known. A disabled key still verifies; a retired, compromised or
 * pending-deletion key runs nothing.
 */
export function operationDisabledReason(
  op: KeyOperation,
  key: KeyInfo,
  state: KeyVersionState | undefined,
  can: Can,
  status?: string | null,
  backendType?: string,
): string | null {
  const def = KEY_OPERATIONS.find((o) => o.id === op);
  if (def === undefined) return "Unknown operation.";
  if (!roleMay(op, can)) {
    return `Your role does not hold the keys ${def.anyOf.join(" or ")} permission.`;
  }
  if (op === "data-key" && keyFamily(key) === "rsa") {
    return "Data keys needs a symmetric key: the server wraps a data key under RSA only when legacy PKCS#1 v1.5 key wrapping is enabled, which it is not by default.";
  }
  if (def.keyTypes.length > 0 && !def.keyTypes.includes(keyFamily(key))) {
    return `${def.label} needs ${def.needs ?? def.keyTypes.join(" or ")}; this key is ${key.key_type} (${key.algorithm}).`;
  }
  if (op === "hmac" && (backendType === undefined || !HMAC_BACKEND_TYPES.has(backendType))) {
    return backendType === undefined
      ? "HMAC needs a backend that computes it, and this key's backend type is not known."
      : `HMAC needs a software backend: the ${backendType} backend does not release the raw key bytes an HMAC is computed from.`;
  }
  // The key's own status (GET /keys/{id}/metadata): disabling or revoking a
  // key leaves its current version enabled, so the version state alone does
  // not show it. Verify still checks old signatures on a disabled key only:
  // the server refuses every operation on a revoked (compromised) key and
  // on one pending deletion.
  if (status === STATUS_UNREAD) {
    return "The key's status could not be read: retry before running operations.";
  }
  if (status !== undefined && status !== "" && !OPERABLE_KEY_STATUSES.has(status) && !(op === "verify" && status === "disabled")) {
    return `The key is ${status.replace(/_/g, " ")}: it runs no ${def.label} until it is enabled.`;
  }
  if (state === "retired") {
    return "The key's current version is retired: rotate the key to run operations.";
  }
  if (state === "disabled" && op !== "verify") {
    return "The key's current version is disabled: enable it to run this operation.";
  }
  return null;
}

/** Key statuses (pkg/api/transport KeyStatus) under which a key runs operations. */
const OPERABLE_KEY_STATUSES = new Set(["enabled", "rotating"]);

/** enabledOperations lists the operations the key, its state and status, and the role allow. */
export function enabledOperations(
  key: KeyInfo,
  state: KeyVersionState | undefined,
  can: Can,
  status?: string | null,
  backendType?: string,
): KeyOperation[] {
  return KEY_OPERATIONS.filter((o) => operationDisabledReason(o.id, key, state, can, status, backendType) === null).map(
    (o) => o.id,
  );
}

/**
 * The hash path of a key's detail section, and of one operation on it. A
 * key id is unique only within its backend, so the path names the backend
 * that holds the key when it is known.
 */
export function keyDetailPath(keyId: string, tab?: KeyTab, op?: KeyOperation, backend?: string): string {
  let p = `/keys/${encodeURIComponent(keyId)}`;
  if (tab !== undefined && tab !== "overview") p += `/${tab}`;
  else if (op !== undefined) p += "/operations";
  if (op !== undefined) p += `/${op}`;
  if (backend !== undefined && backend !== "") p += `?backend=${encodeURIComponent(backend)}`;
  return p;
}

/** A parsed key detail path: the key, its section and operation, and the canonical path when it differs. */
export interface KeyDetailRoute {
  key: string;
  tab: KeyTab;
  op?: KeyOperation;
  /** The backend that holds the key, from ?backend=; absent when the path does not name one. */
  backend?: string;
  /** Set when the path was an old per-key route; the router replaces the hash with it. */
  redirect?: string;
}

/**
 * parseKeyDetailPath reads /keys/<id>[/<tab>[/<op>]]. The old per-key
 * operation routes, /keys/<id>/<op> (e.g. /keys/k1/encrypt), and the old
 * /keys/<id>/rotate, redirect to the matching tab. Anything else is null.
 */
export function parseKeyDetailPath(path: string): KeyDetailRoute | null {
  const q = path.indexOf("?");
  let backend: string | undefined;
  if (q >= 0) {
    const m = /^backend=([^&]+)$/.exec(path.slice(q + 1));
    if (m === null) return null;
    try {
      backend = decodeURIComponent(m[1] ?? "");
    } catch {
      return null;
    }
    path = path.slice(0, q);
  }
  const route = parseKeyDetailPathOnly(path, backend);
  if (route === null || backend === undefined) return route;
  return { ...route, backend };
}

function parseKeyDetailPathOnly(path: string, backend: string | undefined): KeyDetailRoute | null {
  const parts = path.split("/");
  if (parts[0] !== "" || parts[1] !== "keys" || parts.length < 3 || parts.length > 5) return null;
  let key: string;
  try {
    key = decodeURIComponent(parts[2] ?? "");
  } catch {
    return null;
  }
  if (key === "") return null;
  const seg = parts[3];
  const sub = parts[4];
  if (seg === undefined || seg === "") return { key, tab: "overview" };
  if (sub === undefined) {
    if (isKeyTab(seg)) return { key, tab: seg };
    if (isKeyOperation(seg))
      return { key, tab: "operations", op: seg, redirect: keyDetailPath(key, "operations", seg, backend) };
    if (seg === "rotate") return { key, tab: "policy", redirect: keyDetailPath(key, "policy", undefined, backend) };
    if (seg === "delete") return { key, tab: "lifecycle", redirect: keyDetailPath(key, "lifecycle", undefined, backend) };
    return null;
  }
  if (seg === "operations" && isKeyOperation(sub)) return { key, tab: "operations", op: sub };
  return null;
}

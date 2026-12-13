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

// Key operations the TypeScript SDK has no typed call for yet: HMAC, rewrap,
// data keys, batch encrypt/decrypt, random bytes, hashing and the key
// safety report. Each one drives the existing REST
// route (pkg/api/rest/routes.go) through the SDK's own HTTP core, so auth,
// base URL and error mapping stay the SDK's. Wire shapes follow
// pkg/api/transport/types_cryptoutil.go; byte fields are base64.

import { getSDKClient } from "$stores/sdkClient.ts";
import { isB64 } from "$lib/b64.ts";
import type { KeyInfo } from "@go-xkms/sdk";

const KEYS = "/api/v1/keys";

function keyPath(keyId: string, suffix: string): string {
  return `${KEYS}/${encodeURIComponent(keyId)}${suffix}`;
}

function post<T>(path: string, body: unknown): Promise<T> {
  return getSDKClient().http.request<T>("POST", path, { body });
}

/** A symmetric seal: the ciphertext and what decrypting it needs. */
export interface Sealed {
  ciphertext: string;
  nonce?: string;
  tag?: string;
  iv?: string;
  gcm_nonce_mode?: string;
  key_version?: number;
  /**
   * The additional data the seal authenticated. A server response never
   * carries it: the console adds what it submitted (Rewrap seals under the
   * target with the source's additional data), since opening needs it back.
   */
  additional_data?: string;
  /**
   * The cipher mode the seal was made with, as the daemon names it: absent
   * for the AEAD default, "cbc" or "cbc-pad". An IV alone cannot tell the
   * two CBC modes apart, so the record carries it.
   */
  mode?: string;
  /** The AEAD tag length in bytes, when it is not the cipher's full length. */
  tag_size?: number;
}

const SEALED_FIELDS = new Set([
  "ciphertext",
  "nonce",
  "tag",
  "iv",
  "gcm_nonce_mode",
  "key_version",
  "additional_data",
  "mode",
  "tag_size",
]);

/**
 * Every cipher mode the daemon names (pkg/api/rest EncryptRequest.Mode): the
 * empty mode is the key's AEAD default, and AES-CBC comes unpadded or with
 * PKCS#7 padding.
 */
export const CIPHER_MODES: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "AES-GCM (default)" },
  { value: "cbc", label: "AES-CBC, no padding" },
  { value: "cbc-pad", label: "AES-CBC, PKCS#7 padding" },
];

const MODE_VALUES = new Set(CIPHER_MODES.map((m) => m.value));

/** isCipherMode reports whether mode is one the daemon names. */
export function isCipherMode(mode: string): boolean {
  return MODE_VALUES.has(mode);
}

/**
 * The backend types whose encrypter runs the requested AES-CBC mode: the
 * software backends and PKCS#11. A cloud KMS (AWS KMS, for one) ignores the
 * mode and returns its own opaque ciphertext, and the backend list
 * advertises no cipher modes, so every other backend gets the default only.
 */
const CBC_BACKEND_TYPES = new Set(["software", "symmetric", "pkcs11"]);

/** isChaCha reports whether the key's algorithm is ChaCha20-Poly1305. */
function isChaCha(key: KeyInfo): boolean {
  return (key.algorithm ?? "").toLowerCase().includes("chacha20");
}

/**
 * cipherModes lists the modes the key and its backend run, labelled with the
 * cipher that runs: the default is the key's own AEAD (AES-GCM, or
 * ChaCha20-Poly1305 for a ChaCha20 key), and AES-CBC only on an AES key held
 * by a backend that implements it. backendType is the backend's type from
 * the backend list; unknown, it offers the default only.
 */
export function cipherModes(key: KeyInfo, backendType?: string): ReadonlyArray<{ value: string; label: string }> {
  if (isChaCha(key)) return [{ value: "", label: "ChaCha20-Poly1305 (default)" }];
  if (backendType === undefined || !CBC_BACKEND_TYPES.has(backendType)) return CIPHER_MODES.slice(0, 1);
  return CIPHER_MODES;
}

/** isAuthenticatedMode reports whether the mode is an AEAD one: AES-CBC carries no integrity check. */
export function isAuthenticatedMode(mode: string | undefined | null): boolean {
  return mode === undefined || mode === null || mode === "";
}

/** The help text for an AES-CBC record or choice. */
export const CBC_UNAUTHENTICATED =
  "AES-CBC is unauthenticated: it carries no tag, so a changed ciphertext decrypts to wrong plaintext instead of failing. Use the AEAD default unless a peer needs CBC.";

/** AES-GCM tag lengths the backends admit, in bytes (SP 800-38D 5.2.1.2). */
export const GCM_TAG_BYTES_MIN = 12;
export const GCM_TAG_BYTES_MAX = 16;

/**
 * tagSizeBytes reads the tag-size field, which the panels label in bytes as
 * the API takes it: undefined when blank, null when it is not an AES-GCM
 * tag length.
 */
export function tagSizeBytes(v: number | string | undefined | null): number | undefined | null {
  if (v === undefined || v === null || String(v).trim() === "") return undefined;
  const n = Number(v);
  if (!Number.isInteger(n) || n < GCM_TAG_BYTES_MIN || n > GCM_TAG_BYTES_MAX) return null;
  return n;
}

/** The message a panel shows for a tag size tagSizeBytes refuses. */
export const TAG_SIZE_ERROR = `Tag size is not ${GCM_TAG_BYTES_MIN} to ${GCM_TAG_BYTES_MAX} bytes.`;

/**
 * hasCiphertext reports whether a sealed input is present: a ciphertext, or
 * an empty one AES-GCM authenticated (an empty plaintext seals to an empty
 * ciphertext with its nonce and tag).
 */
export function hasCiphertext(s: { ciphertext: string; nonce?: string; tag?: string }): boolean {
  const ct = s.ciphertext.trim();
  if (ct !== "") return isB64(ct);
  return (s.tag ?? "").trim() !== "" || (s.nonce ?? "").trim() !== "";
}

/**
 * sealedRecord prints every field a seal returned, as one line of JSON: a
 * decrypt needs them all back unchanged (gcm_nonce_mode is "random" under
 * FIPS-only AES-GCM, and key_version picks the version that opens it).
 */
export function sealedRecord(s: Sealed): string {
  // The daemon serializes an absent nonce or tag (AES-CBC) as JSON null; a
  // record leaves it out, as it leaves out an empty one.
  const out: Record<string, string | number> = { ciphertext: s.ciphertext ?? "" };
  for (const f of ["nonce", "tag", "iv", "gcm_nonce_mode", "mode"] as const) {
    const v = s[f];
    if (v !== undefined && v !== null && v !== "") out[f] = v;
  }
  if (s.key_version !== undefined && s.key_version !== null && s.key_version !== 0) out.key_version = s.key_version;
  if (s.tag_size !== undefined && s.tag_size !== null && s.tag_size !== 0) out.tag_size = s.tag_size;
  if (s.additional_data !== undefined && s.additional_data !== null && s.additional_data !== "")
    out.additional_data = s.additional_data;
  return JSON.stringify(out);
}

/** parseSealedRecord reads a line sealedRecord printed; null when it is not one. */
export function parseSealedRecord(text: string): Sealed | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  // A null field is an absent one: the daemon writes nil byte fields as null.
  const r = Object.fromEntries(Object.entries(v).filter(([, x]) => x !== null)) as Record<string, unknown>;
  if (Object.keys(r).some((f) => !SEALED_FIELDS.has(f))) return null;
  if (typeof r.ciphertext !== "string" || (r.ciphertext !== "" && !isB64(r.ciphertext))) return null;
  for (const f of ["nonce", "tag", "iv", "additional_data"]) {
    const b = r[f];
    if (b !== undefined && (typeof b !== "string" || (b !== "" && !isB64(b)))) return null;
  }
  if (r.gcm_nonce_mode !== undefined && typeof r.gcm_nonce_mode !== "string") return null;
  if (r.mode !== undefined && (typeof r.mode !== "string" || !isCipherMode(r.mode))) return null;
  const ts = r.tag_size;
  if (ts !== undefined && (typeof ts !== "number" || tagSizeBytes(ts) === null)) return null;
  const kv = r.key_version;
  if (kv !== undefined && (typeof kv !== "number" || !Number.isInteger(kv) || kv < 0)) return null;
  return r as unknown as Sealed;
}

/**
 * batchDecryptRefusal says why a batch cannot open the record, or null when
 * it can: a batch item (transport DecryptBatchItem) carries no mode, IV or
 * tag size, so the server opens it as AES-GCM with the full 16-byte tag.
 */
export function batchDecryptRefusal(rec: Sealed): string | null {
  if ((rec.iv !== undefined && rec.iv !== "") || !isAuthenticatedMode(rec.mode)) {
    return "a batch cannot open an AES-CBC record: open it with Decrypt.";
  }
  if (rec.tag_size !== undefined && rec.tag_size !== GCM_TAG_BYTES_MAX) {
    return `a batch opens only ${GCM_TAG_BYTES_MAX}-byte tags, and this record's tag is ${rec.tag_size} bytes: open it with Decrypt, which takes its tag size.`;
  }
  return null;
}

export interface HmacResult {
  mac: string;
  hash: string;
  key_version?: number;
}

/** hmac computes a MAC over data (base64) with the key. */
export function hmac(key: KeyInfo, data: string, hash: string): Promise<HmacResult> {
  return post(keyPath(key.key_id, "/hmac"), { backend: key.backend, data, hash });
}

/** hmacVerify checks a MAC (base64) over data (base64) with the key. */
export function hmacVerify(
  key: KeyInfo,
  data: string,
  mac: string,
  hash: string,
): Promise<{ valid: boolean; key_version?: number }> {
  return post(keyPath(key.key_id, "/hmac/verify"), { backend: key.backend, data, mac, hash });
}

export interface RewrapSource {
  ciphertext: string;
  nonce?: string;
  tag?: string;
  additional_data?: string;
  gcm_nonce_mode?: string;
  key_version?: number;
  /** Cipher mode the source was sealed with ("cbc" or "cbc-pad"); AES-GCM when absent. */
  mode?: string;
  /** AES-CBC initialization vector (base64); CBC sources only. */
  iv?: string;
  /** AES-GCM tag length in bytes, when the source was sealed with a non-default one. */
  tag_size?: number;
}

/**
 * rewrap opens a ciphertext sealed under key and seals the plaintext under
 * target on the server; the plaintext never reaches the browser.
 */
export function rewrap(
  key: KeyInfo,
  source: RewrapSource,
  target: KeyInfo,
): Promise<{ source_key_version?: number; wrapped: Sealed }> {
  return post(`${KEYS}/rewrap`, {
    source: { backend: key.backend, key_id: key.key_id, ...source },
    ...(target.key_id !== key.key_id || target.backend !== key.backend
      ? { target_key_id: target.key_id, target_backend: target.backend }
      : {}),
  });
}

/**
 * dataKey generates a fresh data key sealed under key. wrappedOnly asks for
 * the sealed copy alone, so the plaintext key never leaves the server.
 */
export function dataKey(
  key: KeyInfo,
  size: number,
  wrappedOnly: boolean,
): Promise<{ plaintext?: string; wrapped: Sealed }> {
  return post(keyPath(key.key_id, wrappedOnly ? "/wrapped-data-key" : "/data-key"), {
    backend: key.backend,
    key_size: size,
  });
}

export interface EncryptItem {
  plaintext: string;
}

export interface DecryptItem {
  ciphertext: string;
  nonce?: string;
  tag?: string;
  additional_data?: string;
  gcm_nonce_mode?: string;
  key_version?: number;
}

/** encryptBatch seals each item under key; one failed item fails only itself. */
export function encryptBatch(
  key: KeyInfo,
  items: EncryptItem[],
): Promise<{ results: Array<{ result?: Sealed; error?: string }> }> {
  return post(keyPath(key.key_id, "/encrypt-batch"), { backend: key.backend, key_id: key.key_id, items });
}

/**
 * keyStatus reads the key's status from its metadata (enabled, disabled,
 * compromised, pending_deletion, ...).
 */
export async function keyStatus(key: KeyInfo): Promise<string> {
  const resp = await getSDKClient().http.request<{ metadata?: { status?: string } }>(
    "GET",
    `${keyPath(key.key_id, "/metadata")}?backend=${encodeURIComponent(key.backend)}`,
  );
  return resp.metadata?.status ?? "";
}

/** The server's ceiling on one random request (transport.MaxRandomBytes). */
export const MAX_RANDOM_BYTES = 1024;

/** random asks the server's CSPRNG for length bytes, base64. */
export function random(length: number): Promise<{ random: string }> {
  return post("/api/v1/random", { length });
}

/** hash digests data (base64) on the server. */
export function digest(data: string, hash: string): Promise<{ digest: string; hash: string }> {
  return post("/api/v1/hash", { data, hash });
}

/** One key or data key the server tracks against a usage limit. */
export interface SafetyItem {
  type: string;
  path: string;
  usage_percent: number;
  status: string;
  operations_used: number;
  bytes_used: number;
  max_operations?: number;
  max_bytes?: number;
}

export interface SafetyReport {
  all_items: SafetyItem[] | null;
  total_keys: number;
  total_deks: number;
  keys_at_warning: number;
  keys_at_critical: number;
  deks_at_warning: number;
  deks_at_critical: number;
  timestamp: number;
}

/** safetyReport reads the usage of every key and data key with a limit. */
export function safetyReport(): Promise<SafetyReport> {
  return getSDKClient().http.request<SafetyReport>("GET", "/api/v1/safety/report");
}

/** decryptBatch opens each item under key; one failed item fails only itself. */
export function decryptBatch(
  key: KeyInfo,
  items: DecryptItem[],
): Promise<{ results: Array<{ plaintext?: string; key_version?: number; error?: string }> }> {
  return post(keyPath(key.key_id, "/decrypt-batch"), { backend: key.backend, key_id: key.key_id, items });
}

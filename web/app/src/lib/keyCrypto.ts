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
// data keys and batch encrypt/decrypt. Each one drives the existing REST
// route (pkg/api/rest/routes.go) through the SDK's own HTTP core, so auth,
// base URL and error mapping stay the SDK's. Wire shapes follow
// pkg/api/transport/types_cryptoutil.go; byte fields are base64.

import { getSDKClient } from "$stores/sdkClient.ts";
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
}

/** encryptBatch seals each item under key; one failed item fails only itself. */
export function encryptBatch(
  key: KeyInfo,
  items: EncryptItem[],
): Promise<{ results: Array<{ result?: Sealed; error?: string }> }> {
  return post(keyPath(key.key_id, "/encrypt-batch"), { backend: key.backend, key_id: key.key_id, items });
}

/** decryptBatch opens each item under key; one failed item fails only itself. */
export function decryptBatch(
  key: KeyInfo,
  items: DecryptItem[],
): Promise<{ results: Array<{ plaintext?: string; key_version?: number; error?: string }> }> {
  return post(keyPath(key.key_id, "/decrypt-batch"), { backend: key.backend, key_id: key.key_id, items });
}

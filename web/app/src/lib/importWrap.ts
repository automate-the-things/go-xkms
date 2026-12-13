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

// The wrapping algorithms a key import offers, by the destination backend's
// type (pkg/backend WrappingAlgorithm). The backend list advertises no import
// methods, so the choice follows what each backend's import maps.

/**
 * The algorithms every backend but GCP KMS takes. RSA_AES_KEY_WRAP_SHA_256
 * wraps an ephemeral AES key under RSA-OAEP and the material under that key
 * (RFC 3394 with padding), so it carries material larger than one OAEP block:
 * a PKCS#8 RSA private key exceeds what direct OAEP fits under a 2048-bit
 * wrapping key.
 */
const GENERIC = [
  "RSAES_OAEP_SHA_256",
  "RSAES_OAEP_SHA_1",
  "RSA_AES_KEY_WRAP_SHA_256",
  "AES_KEY_WRAP",
  "AES_KEY_WRAP_PAD",
] as const;
const GENERIC_HYBRID = "RSA_AES_KEY_WRAP_SHA_256";

/**
 * GCP KMS import methods (gcpkms mapWrappingAlgorithmToImportMethod): its two
 * hybrid methods carry an RSA private key; direct OAEP carries small keys only.
 */
const GCP = ["RSA_OAEP_3072_SHA256_AES_256", "RSA_OAEP_4096_SHA256_AES_256", "RSA_OAEP_4096_SHA256"] as const;
const GCP_HYBRID = "RSA_OAEP_3072_SHA256_AES_256";

/**
 * importAlgorithms lists the wrapping algorithms the destination backend
 * takes. backendType undefined (the role typed a backend ID it could not
 * list) offers every name either family takes.
 */
export function importAlgorithms(backendType?: string): readonly string[] {
  if (backendType === "gcpkms") return GCP;
  if (backendType === undefined) return [...GENERIC, ...GCP];
  return GENERIC;
}

/**
 * defaultImportAlgorithm is the algorithm a key type starts with on the
 * backend: a hybrid one for RSA material, and on GCP KMS for every type,
 * since its hybrid method takes any key.
 */
export function defaultImportAlgorithm(keyType: string, backendType?: string): string {
  if (backendType === "gcpkms") return GCP_HYBRID;
  return keyType === "rsa" ? GENERIC_HYBRID : GENERIC[0];
}

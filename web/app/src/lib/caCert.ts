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

/** Days before expiry at which the CA certificate is flagged as expiring soon. */
export const EXPIRY_SOON_DAYS = 30;

const DAY_MS = 24 * 60 * 60 * 1000;

export type ExpiryKind = "valid" | "soon" | "expired" | "not-yet-valid" | "unknown";

export interface ExpiryState {
  kind: ExpiryKind;
  /** Short badge text. */
  label: string;
  /** One sentence on what the state means and what to do next. */
  detail: string;
  /** daisyUI badge class carrying the console state colour. */
  badge: string;
}

/** expiryState classifies a certificate validity window against now. */
export function expiryState(notBefore: string, notAfter: string, now: number = Date.now()): ExpiryState {
  const start = Date.parse(notBefore);
  const end = Date.parse(notAfter);
  if (Number.isNaN(start) || Number.isNaN(end)) {
    return {
      kind: "unknown",
      label: "Validity unknown",
      detail: "The validity dates could not be read. Check the CA certificate on the server.",
      badge: "badge-ghost",
    };
  }
  if (now < start) {
    return {
      kind: "not-yet-valid",
      label: "Not yet valid",
      detail: "The CA certificate is not valid yet. Check the server clock or wait for its start date.",
      badge: "badge-warning",
    };
  }
  if (now >= end) {
    return {
      kind: "expired",
      label: "Expired",
      detail: "The CA certificate has expired. Certificates it signs are not trusted until the CA is renewed.",
      badge: "badge-error",
    };
  }
  const days = Math.ceil((end - now) / DAY_MS);
  if (end - now <= EXPIRY_SOON_DAYS * DAY_MS) {
    return {
      kind: "soon",
      label: `Expires in ${days} ${days === 1 ? "day" : "days"}`,
      detail: "Renew the CA certificate before it expires so issued certificates stay trusted.",
      badge: "badge-warning",
    };
  }
  return {
    kind: "valid",
    label: "Valid",
    detail: `The CA certificate is valid for ${days} more days.`,
    badge: "badge-success",
  };
}


/** Milliseconds from now until the expiry state or its day count next changes, or null when it never does. */
export function nextExpiryChange(notBefore: string, notAfter: string, now: number = Date.now()): number | null {
  const start = Date.parse(notBefore);
  const end = Date.parse(notAfter);
  if (Number.isNaN(start) || Number.isNaN(end)) return null;
  if (now < start) return start - now;
  if (now >= end) return null;
  const remainder = (end - now) % DAY_MS;
  return remainder === 0 ? DAY_MS : remainder;
}

/** pemBodyToDER extracts the DER bytes of the first PEM block in text. */
export function pemBodyToDER(pem: string): Uint8Array<ArrayBuffer> | null {
  const match = /-----BEGIN [^-]+-----([\s\S]*?)-----END [^-]+-----/.exec(pem);
  if (match === null) return null;
  const b64 = match[1]!.replace(/\s+/g, "");
  if (b64 === "") return null;
  try {
    const bin = atob(b64);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/** sha256Fingerprint returns the colon-separated upper-case SHA-256 of the PEM's DER, or null. */
export async function sha256Fingerprint(pem: string): Promise<string | null> {
  const der = pemBodyToDER(pem);
  if (der === null || globalThis.crypto?.subtle === undefined) return null;
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", der));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0").toUpperCase()).join(":");
}

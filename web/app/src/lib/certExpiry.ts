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

export type ExpiryState = "valid" | "expiring" | "expired" | "unknown";

export interface CertExpiry {
  state: ExpiryState;
  label: string;
  /** State text colour class; empty when the state is unknown. */
  textClass: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;
export const EXPIRY_WARNING_DAYS = 30;

function expiryTime(notAfter: string | undefined): number {
  if (!notAfter) return Number.NaN;
  return Date.parse(notAfter);
}

// certExpiry is Expired at or after notAfter, Expires in N days within
// EXPIRY_WARNING_DAYS (N rounded up), else Valid.
export function certExpiry(notAfter: string | undefined, now: Date = new Date()): CertExpiry {
  const end = expiryTime(notAfter);
  if (Number.isNaN(end)) return { state: "unknown", label: "Validity unknown", textClass: "" };
  const left = end - now.getTime();
  if (left <= 0) return { state: "expired", label: "Expired", textClass: "text-wax-text" };
  if (left <= EXPIRY_WARNING_DAYS * DAY_MS) {
    const days = Math.ceil(left / DAY_MS);
    return {
      state: "expiring",
      label: `Expires in ${days} ${days === 1 ? "day" : "days"}`,
      textClass: "text-ochre-text",
    };
  }
  return { state: "valid", label: "Valid", textClass: "text-verdigris-text" };
}

// sortByExpiry returns a copy ordered soonest expiry first, unknown last.
export function sortByExpiry<T extends { not_after?: string }>(certs: readonly T[]): T[] {
  const key = (c: T): number => {
    const t = expiryTime(c.not_after);
    return Number.isNaN(t) ? Number.POSITIVE_INFINITY : t;
  };
  return [...certs].sort((a, b) => key(a) - key(b) || 0);
}

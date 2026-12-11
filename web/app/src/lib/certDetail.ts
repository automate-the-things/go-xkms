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

import type { CertificateInfo } from "@go-xkms/sdk";

export type CertTab = "overview" | "chain" | "export";

export const certTabs: ReadonlyArray<{ id: CertTab; label: string }> = [
  { id: "overview", label: "Overview" },
  { id: "chain", label: "Chain" },
  { id: "export", label: "Export" },
];

// certTabPath is the hash path of a certificate tab; Overview is the bare id.
// backend, when given, names the backend that holds the certificate, since the
// same id may exist on more than one backend.
export function certTabPath(id: string, tab: CertTab, backend?: string): string {
  const base = `/certs/${encodeURIComponent(id)}`;
  const path = tab === "overview" ? base : `${base}/${tab}`;
  return backend ? `${path}?backend=${encodeURIComponent(backend)}` : path;
}

export interface ChainEntry {
  pem: string;
  info: CertificateInfo | null;
}

// chainEntries keeps the chain order and attaches the listed certificate whose
// PEM matches, since the browser does not parse X.509.
export function chainEntries(chain: string[], listed: CertificateInfo[]): ChainEntry[] {
  const byPem = new Map<string, CertificateInfo>();
  for (const c of listed) {
    if (c.certificate_pem) byPem.set(c.certificate_pem.trim(), c);
  }
  return chain.map((pem) => ({ pem, info: byPem.get(pem.trim()) ?? null }));
}

// formatCertDate shows the date part of an RFC 3339 time.
export function formatCertDate(value: string | undefined): string {
  if (!value) return "Not reported";
  const m = /^\d{4}-\d{2}-\d{2}/.exec(value);
  return m ? m[0] : value;
}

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

import { describe, it, expect } from "vitest";
import type { PasswordVaultFactorInfoType, PasswordVaultStatusResponse } from "@go-xkms/sdk";
import { factorTypeLabel, hasKeyFactor, hasPasskey } from "../src/lib/vault.ts";

// status builds a vault status listing only the given factor kinds; the
// helpers under test read nothing else.
function status(...factors: string[]): PasswordVaultStatusResponse {
  return { factors: factors.map((factor) => ({ factor })) } as unknown as PasswordVaultStatusResponse;
}

describe("factorTypeLabel", () => {
  it("names a known factor type", () => {
    expect(factorTypeLabel("piv")).toBe("PIV card");
    expect(factorTypeLabel("tpm")).toBe("TPM key");
  });

  it("falls back to the raw type a newer server sends", () => {
    expect(factorTypeLabel("fido-future" as PasswordVaultFactorInfoType)).toBe("fido-future");
  });
});

describe("hasPasskey", () => {
  it("is false before the vault status loads", () => {
    expect(hasPasskey(null)).toBe(false);
  });

  it("reports whether a passkey factor is listed", () => {
    expect(hasPasskey(status("passphrase", "passkey"))).toBe(true);
    expect(hasPasskey(status("passphrase"))).toBe(false);
  });
});

describe("hasKeyFactor", () => {
  it("is false before the vault status loads", () => {
    expect(hasKeyFactor(null)).toBe(false);
  });

  it("is false when only a passphrase is listed", () => {
    expect(hasKeyFactor(status("passphrase"))).toBe(false);
  });

  it("is true when a PIV factor carries a key fingerprint", () => {
    const piv = {
      factors: [{ factor: "piv", key_fingerprint: "SHA256:abc" }],
    } as unknown as PasswordVaultStatusResponse;
    expect(hasKeyFactor(piv)).toBe(true);
  });
});

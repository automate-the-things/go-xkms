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

// Disabling or revoking a key changes its status while its current version
// stays enabled: the operations read the key's status from its metadata,
// not only the version state.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import type { AuthMeResponse, KeyInfo } from "@go-xkms/sdk";

const versionsList = vi.fn();
const keysList = vi.fn();
const request = vi.fn();
const meMock = vi.fn<() => Promise<AuthMeResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    keys: { list: keysList, versions: { list: versionsList } },
    http: { request },
    auth: { me: meMock },
  }),
  resetSDKClient: () => {},
}));

import KeyDetail from "../src/components/KeyDetail.svelte";
import { enabledOperations, operationDisabledReason } from "../src/lib/keyDetailTabs.ts";
import { loadSession, clearSession } from "../src/stores/session.svelte.ts";

const aesKey: KeyInfo = { key_id: "vault-aes", key_type: "SECRET", algorithm: "aes256-gcm", backend: "software" };
const ecKey: KeyInfo = { key_id: "vault-ec", key_type: "SIGNING", algorithm: "ecdsa-p256", backend: "pkcs11" };
const every = (): boolean => true;

const all = [
  "list", "get", "sign", "verify", "encrypt", "decrypt", "wrap", "derive", "rotate", "delete", "export",
].reduce<Record<string, boolean>>((m, a) => ({ ...m, [`keys:${a}`]: true }), {});

async function session(perms: Record<string, boolean>): Promise<void> {
  meMock.mockResolvedValue({ subject: "u1", permissions: perms, capabilities: {} });
  await loadSession();
}

beforeEach(() => {
  vi.clearAllMocks();
  clearSession();
  keysList.mockResolvedValue({ keys: [], pagination: {} });
  // The current version stays enabled whatever the key's status.
  versionsList.mockResolvedValue({
    key_id: "vault-aes",
    backend: "software",
    versions: [{ version: 1, state: "enabled", current: true }],
  });
});

describe("operations gated on the key's status", () => {
  it("disables every operation but verify on a revoked or disabled key whose version is enabled", () => {
    for (const status of ["compromised", "disabled", "pending_deletion"]) {
      expect(enabledOperations(aesKey, "enabled", every, status)).toEqual([]);
      expect(enabledOperations(ecKey, "enabled", every, status)).toEqual(["verify"]);
    }
    expect(operationDisabledReason("hmac", aesKey, "enabled", every, "compromised")).toBe(
      "The key is compromised: it runs no HMAC until it is enabled.",
    );
  });

  it("leaves an enabled, rotating or unknown status to the version state", () => {
    for (const status of ["enabled", "rotating", "", undefined]) {
      expect(enabledOperations(aesKey, "enabled", every, status)).toEqual(enabledOperations(aesKey, "enabled", every));
    }
  });

  it("reads the status from the key's metadata and disables HMAC, Rewrap, Data keys and Batch on a revoked key", async () => {
    await session(all);
    request.mockResolvedValue({ metadata: { key_id: "vault-aes", status: "compromised" } });
    render(KeyDetail, { props: { keyInfo: aesKey, allKeys: [aesKey], onClose: () => {}, onChanged: () => {} } });
    await waitFor(() =>
      expect(request).toHaveBeenCalledWith("GET", "/api/v1/keys/vault-aes/metadata?backend=software"),
    );
    await fireEvent.click(screen.getByRole("tab", { name: "Operations" }));
    for (const name of ["HMAC", "Rewrap", "Data keys", "Batch"]) {
      await waitFor(() => expect(screen.getByRole("tab", { name })).toHaveAttribute("aria-disabled", "true"));
    }
  });

  it("does not ask for the status without the keys get permission", async () => {
    const { "keys:get": _get, ...noGet } = all;
    await session(noGet);
    render(KeyDetail, { props: { keyInfo: aesKey, allKeys: [aesKey], onClose: () => {}, onChanged: () => {} } });
    await screen.findByRole("tablist", { name: "Key sections" });
    expect(request).not.toHaveBeenCalled();
  });
});

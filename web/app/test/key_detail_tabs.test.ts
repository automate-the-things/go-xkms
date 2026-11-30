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

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/svelte";
import type { AuthMeResponse, KeyInfo } from "@go-xkms/sdk";

const versionsList = vi.fn();
const keysList = vi.fn();
const backendsList = vi.fn();
const meMock = vi.fn<() => Promise<AuthMeResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    keys: { list: keysList, versions: { list: versionsList } },
    backends: { list: backendsList },
    tpmPolicies: { list: vi.fn().mockResolvedValue({ policies: [] }) },
    auth: { me: meMock },
  }),
  resetSDKClient: () => {},
}));

import KeyDetail from "../src/components/KeyDetail.svelte";
import { KEY_TABS, visibleKeyTabs } from "../src/lib/keyDetailTabs.ts";
import { loadSession, clearSession } from "../src/stores/session.svelte.ts";

const ecKey: KeyInfo = {
  key_id: "vault-ec",
  key_type: "ecdsa",
  algorithm: "ecdsa-p256",
  backend: "pkcs11",
  public_key_pem: "-----BEGIN PUBLIC KEY-----\nAQID\n-----END PUBLIC KEY-----",
};
const aesKey: KeyInfo = { key_id: "vault-aes", key_type: "symmetric", algorithm: "aes-256-gcm", backend: "software" };

const all = [
  "list", "get", "sign", "verify", "encrypt", "decrypt", "wrap", "derive", "rotate", "delete", "export",
].reduce<Record<string, boolean>>((m, a) => ({ ...m, [`keys:${a}`]: true }), {});

async function session(perms: Record<string, boolean>, capabilities: Record<string, boolean> = {}): Promise<void> {
  meMock.mockResolvedValue({ subject: "u1", permissions: perms, capabilities });
  await loadSession();
}

function open(keyInfo: KeyInfo): void {
  render(KeyDetail, { props: { keyInfo, allKeys: [keyInfo], onClose: () => {}, onChanged: () => {} } });
}

function tabNames(): string[] {
  const list = screen.getByRole("tablist", { name: "Key sections" });
  return within(list).getAllByRole("tab").map((t) => t.textContent?.trim() ?? "");
}

describe("key detail tabs", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearSession();
    backendsList.mockResolvedValue({ backends: [], pagination: {} });
    keysList.mockResolvedValue({ keys: [], pagination: {} });
    versionsList.mockResolvedValue({ key_id: "vault-ec", current_version: 1, versions: [] });
  });

  it("names six sections in order", () => {
    expect(KEY_TABS.map((t) => t.label)).toEqual(["Overview", "Versions", "Policy", "Operations", "Public key", "Lifecycle"]);
  });

  it("shows every section for an asymmetric key and a full role", async () => {
    await session(all);
    open(ecKey);
    expect(tabNames()).toEqual(["Overview", "Versions", "Policy", "Operations", "Public key", "Lifecycle"]);
  });

  it("has no public key section for a symmetric key", async () => {
    await session(all);
    open(aesKey);
    expect(tabNames()).toEqual(["Overview", "Versions", "Policy", "Operations", "Lifecycle"]);
  });

  it("keeps only the sections the role can read", async () => {
    await session({ "keys:sign": true });
    open(ecKey);
    expect(tabNames()).toEqual(["Overview", "Operations"]);
    expect(visibleKeyTabs(ecKey, (_r, a) => a === "rotate")).toEqual(["overview", "operations", "lifecycle"]);
  });

  it("shows state, algorithm, created and the glyph on the overview", async () => {
    await session({});
    open({ ...ecKey, state: "disabled", created_at: "2026-11-01T00:00:00Z" } as KeyInfo);
    const panel = screen.getByRole("tabpanel");
    expect(within(panel).getByText("Disabled")).toBeInTheDocument();
    expect(within(panel).getByText("ecdsa-p256")).toBeInTheDocument();
    expect(within(panel).getByText("2026-11-01T00:00:00Z")).toBeInTheDocument();
    expect(panel.querySelector("svg")).not.toBeNull();
  });

  it("lists the versions of the open key", async () => {
    await session(all);
    open(ecKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Versions" }));
    await waitFor(() => expect(versionsList).toHaveBeenCalledWith("vault-ec", "pkcs11"));
    expect(keysList).not.toHaveBeenCalled();
  });

  it("prefills the key id in the policy and public key panels", async () => {
    await session(all);
    open(ecKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Policy" }));
    expect(screen.getAllByDisplayValue("vault-ec").length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByRole("heading", { name: "TPM key policy" })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("tab", { name: "Public key" }));
    expect(screen.getByDisplayValue("vault-ec")).toBeInTheDocument();
    expect(screen.getByText(/BEGIN PUBLIC KEY/)).toBeInTheDocument();
  });

  it("adds the TPM key policy when the tpm_policies capability is on", async () => {
    await session({ ...all, "tpm_policy:get": true }, { tpm_policies: true });
    open(ecKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Policy" }));
    expect(screen.getByRole("heading", { name: "TPM key policy" })).toBeInTheDocument();
  });

  it("lists every operation as a sub-list", async () => {
    await session(all);
    open(aesKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Operations" }));
    const ops = within(screen.getByRole("tablist", { name: "Operations" })).getAllByRole("tab");
    expect(ops.map((t) => t.textContent?.trim())).toEqual([
      "Sign", "Verify", "Encrypt", "Decrypt", "HMAC", "Wrap", "Rewrap", "Derive", "Data keys", "Transfer", "Attestation",
    ]);
    await fireEvent.click(screen.getByRole("tab", { name: "Data keys" }));
    expect(screen.getByDisplayValue("vault-aes")).toBeInTheDocument();
  });

  it("moves rotate and delete to the lifecycle section", async () => {
    await session(all);
    open(ecKey);
    expect(screen.queryByRole("button", { name: "Rotate" })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("tab", { name: "Lifecycle" }));
    expect(screen.getByRole("button", { name: "Rotate" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete" })).toBeInTheDocument();
  });

  it("moves between sections with the arrow keys", async () => {
    await session(all);
    open(ecKey);
    const first = screen.getByRole("tab", { name: "Overview" });
    first.focus();
    await fireEvent.keyDown(first, { key: "ArrowRight" });
    expect(screen.getByRole("tab", { name: "Versions" })).toHaveAttribute("aria-selected", "true");
    expect(document.activeElement).toBe(screen.getByRole("tab", { name: "Versions" }));
  });
});

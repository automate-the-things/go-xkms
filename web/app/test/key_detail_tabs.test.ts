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
const meMock = vi.fn<() => Promise<AuthMeResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    keys: { list: keysList, versions: { list: versionsList } },
    auth: { me: meMock },
  }),
  resetSDKClient: () => {},
}));

import KeyDetail from "../src/components/KeyDetail.svelte";
import { KEY_TABS, visibleKeyTabs, visibleOperations } from "../src/lib/keyDetailTabs.ts";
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

async function session(perms: Record<string, boolean>): Promise<void> {
  meMock.mockResolvedValue({ subject: "u1", permissions: perms, capabilities: {} });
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
    keysList.mockResolvedValue({ keys: [], pagination: {} });
    versionsList.mockResolvedValue({
      key_id: "vault-ec",
      backend: "pkcs11",
      current_version: 2,
      versions: [
        { version: 1, state: "disabled", created_at: "2026-10-01T00:00:00Z" },
        { version: 2, state: "enabled", current: true, created_at: "2026-11-01T00:00:00Z" },
      ],
    });
  });

  it("names five sections in order", () => {
    expect(KEY_TABS.map((t) => t.label)).toEqual(["Overview", "Versions", "Operations", "Public key", "Lifecycle"]);
  });

  it("shows every section for an asymmetric key and a full role", async () => {
    await session(all);
    open(ecKey);
    expect(tabNames()).toEqual(["Overview", "Versions", "Operations", "Public key", "Lifecycle"]);
  });

  it("has no public key section for a symmetric key", async () => {
    await session(all);
    open(aesKey);
    expect(tabNames()).toEqual(["Overview", "Versions", "Operations", "Lifecycle"]);
  });

  it("keeps only the sections the role can read", async () => {
    await session({ "keys:sign": true });
    open(ecKey);
    expect(tabNames()).toEqual(["Overview", "Operations"]);
    expect(visibleKeyTabs(ecKey, (_r, a) => a === "rotate")).toEqual(["overview", "operations", "lifecycle"]);
  });

  it("shows state and created from the key's versions, with algorithm and the glyph, on the overview", async () => {
    await session(all);
    open(ecKey);
    await waitFor(() => expect(versionsList).toHaveBeenCalledWith("vault-ec", "pkcs11"));
    const panel = screen.getByRole("tabpanel", { name: "Overview" });
    await waitFor(() => expect(within(panel).getByText("Enabled")).toBeInTheDocument());
    expect(within(panel).getByText("2026-10-01T00:00:00Z")).toBeInTheDocument();
    expect(within(panel).getByText("ecdsa-p256")).toBeInTheDocument();
    expect(panel.querySelector("svg")).not.toBeNull();
  });

  it("shows no state or created on the overview without the list permission", async () => {
    await session({});
    open(ecKey);
    const panel = screen.getByRole("tabpanel", { name: "Overview" });
    expect(within(panel).getByText("ecdsa-p256")).toBeInTheDocument();
    expect(within(panel).queryByText("State")).toBeNull();
    expect(within(panel).queryByText("Created")).toBeNull();
    expect(versionsList).not.toHaveBeenCalled();
  });

  it("lists the versions of the open key", async () => {
    await session(all);
    open(ecKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Versions" }));
    await waitFor(() => expect(versionsList).toHaveBeenCalledWith("vault-ec", "pkcs11"));
    const panel = screen.getByRole("tabpanel", { name: "Versions" });
    expect(await within(panel).findByText("2026-10-01T00:00:00Z")).toBeInTheDocument();
    expect(within(panel).getByText("Current")).toBeInTheDocument();
    expect(keysList).not.toHaveBeenCalled();
  });

  it("shows the PEM on the public key section only", async () => {
    await session(all);
    open(ecKey);
    expect(screen.queryByText(/BEGIN PUBLIC KEY/)).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("tab", { name: "Public key" }));
    expect(screen.getByText(/BEGIN PUBLIC KEY/)).toBeInTheDocument();
  });

  it("lists every operation as a sub-list", async () => {
    await session(all);
    open(aesKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Operations" }));
    const ops = within(screen.getByRole("tablist", { name: "Operations" })).getAllByRole("tab");
    expect(ops.map((t) => t.textContent?.trim())).toEqual([
      "Sign", "Verify", "Encrypt", "Decrypt", "Wrap", "Derive", "Transfer", "Attestation",
    ]);
    expect(visibleOperations(ecKey, () => true)).not.toContain("decrypt");
  });

  it("moves rotate and delete to the lifecycle section", async () => {
    await session(all);
    open(ecKey);
    expect(screen.queryByRole("button", { name: "Rotate" })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("tab", { name: "Lifecycle" }));
    expect(screen.getByRole("button", { name: "Rotate" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete" })).toBeInTheDocument();
  });

  it("moves between sections with the arrow keys, Home and End", async () => {
    await session(all);
    open(ecKey);
    const first = screen.getByRole("tab", { name: "Overview" });
    expect(first).toHaveAttribute("aria-selected", "true");
    first.focus();
    await fireEvent.keyDown(first, { key: "ArrowRight" });
    const versions = screen.getByRole("tab", { name: "Versions" });
    expect(versions).toHaveAttribute("aria-selected", "true");
    expect(first).toHaveAttribute("aria-selected", "false");
    expect(document.activeElement).toBe(versions);
    await fireEvent.keyDown(versions, { key: "ArrowLeft" });
    await fireEvent.keyDown(first, { key: "ArrowLeft" });
    expect(screen.getByRole("tab", { name: "Lifecycle" })).toHaveAttribute("aria-selected", "true");
    await fireEvent.keyDown(screen.getByRole("tab", { name: "Lifecycle" }), { key: "Home" });
    expect(first).toHaveAttribute("aria-selected", "true");
    await fireEvent.keyDown(first, { key: "End" });
    expect(document.activeElement).toBe(screen.getByRole("tab", { name: "Lifecycle" }));
  });

  it("labels the panel by its tab and gives only the active tab a tab stop", async () => {
    await session(all);
    open(ecKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Lifecycle" }));
    const tab = screen.getByRole("tab", { name: "Lifecycle" });
    const panel = screen.getByRole("tabpanel", { name: "Lifecycle" });
    expect(panel).toHaveAttribute("aria-labelledby", tab.id);
    expect(tab).toHaveAttribute("aria-controls", panel.id);
    expect(tab).toHaveAttribute("tabindex", "0");
    expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute("tabindex", "-1");
  });
});

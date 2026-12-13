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
    // The key's metadata: an enabled key, so the version state gates alone.
    http: { request: async () => ({ metadata: { status: "enabled" } }) },
    auth: { me: meMock },
  }),
  resetSDKClient: () => {},
}));

import KeyDetail from "../src/components/KeyDetail.svelte";
import {
  KEY_TABS,
  enabledOperations,
  keyDetailPath,
  operationDisabledReason,
  parseKeyDetailPath,
  visibleKeyTabs,
} from "../src/lib/keyDetailTabs.ts";
import { parseHash } from "../src/stores/router.svelte.ts";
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
  render(KeyDetail, { props: { keyInfo, allKeys: [keyInfo], onClose: () => {}, onChanged: () => {}, backendType: "software" } });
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

  it("names seven sections in order", () => {
    expect(KEY_TABS.map((t) => t.label)).toEqual([
      "Overview", "Versions", "Policy", "Operations", "Public key", "Activity", "Lifecycle",
    ]);
  });

  it("shows every section for an asymmetric key and a full role", async () => {
    await session(all);
    open(ecKey);
    expect(tabNames()).toEqual(["Overview", "Versions", "Policy", "Operations", "Public key", "Activity", "Lifecycle"]);
  });

  it("has no public key section for a symmetric key", async () => {
    await session(all);
    open(aesKey);
    expect(tabNames()).toEqual(["Overview", "Versions", "Policy", "Operations", "Activity", "Lifecycle"]);
  });

  it("keeps only the sections the role can read", async () => {
    await session({ "keys:sign": true });
    open(ecKey);
    expect(tabNames()).toEqual(["Overview", "Policy", "Operations"]);
    expect(visibleKeyTabs(ecKey, (_r, a) => a === "delete")).toEqual(["overview", "policy", "operations", "lifecycle"]);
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
      "Sign", "Verify", "Encrypt", "Decrypt", "HMAC", "Wrap", "Rewrap", "Derive", "Data keys", "Batch",
      "Transfer", "Attestation",
    ]);
    expect(enabledOperations(ecKey, "enabled", () => true)).not.toContain("decrypt");
  });

  it("opens the HMAC, rewrap, data key and batch panels on a symmetric key", async () => {
    await session(all);
    open(aesKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Operations" }));
    const panel = screen.getByRole("tabpanel", { name: "Encrypt" });
    for (const [name, button] of [
      ["HMAC", "Generate MAC"],
      ["Rewrap", "Rewrap"],
      ["Data keys", "Generate data key"],
      ["Batch", "Run batch"],
    ]) {
      await fireEvent.click(screen.getByRole("tab", { name }));
      expect(within(panel).getByRole("button", { name: button })).toBeInTheDocument();
    }
  });

  it("puts rotate on the policy section and delete on the lifecycle section", async () => {
    await session(all);
    open(ecKey);
    expect(screen.queryByRole("button", { name: "Rotate" })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("tab", { name: "Policy" }));
    expect(screen.getByRole("button", { name: "Rotate" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("tab", { name: "Lifecycle" }));
    expect(screen.queryByRole("button", { name: "Rotate" })).not.toBeInTheDocument();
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

const rsaKey: KeyInfo = { key_id: "vault-rsa", key_type: "rsa", algorithm: "rsa-2048", backend: "software" };
const edKey: KeyInfo = { key_id: "vault-ed", key_type: "ed25519", algorithm: "ed25519", backend: "software" };

function withCurrentState(state: "enabled" | "disabled" | "retired"): void {
  versionsList.mockResolvedValue({
    key_id: "vault-ec",
    backend: "pkcs11",
    current_version: 1,
    versions: [{ version: 1, state, current: true, created_at: "2026-10-01T00:00:00Z" }],
  });
}

// Keys as GET /api/v1/keys lists them: key_type is the key's purpose
// (KeyType.String()) and the algorithm is a separate field.
const listed: { keys: KeyInfo[] } = {
  keys: [
    { key_id: "list-aes", backend: "software", key_type: "SECRET", algorithm: "aes256-gcm" },
    { key_id: "list-chacha", backend: "software", key_type: "ENCRYPTION", algorithm: "chacha20-poly1305" },
    { key_id: "list-rsa", backend: "software", key_type: "SIGNING", algorithm: "RSA" },
    { key_id: "list-ec", backend: "pkcs11", key_type: "SIGNING", algorithm: "ECDSA" },
    { key_id: "list-ed", backend: "software", key_type: "SIGNING", algorithm: "Ed25519" },
  ],
};
const listedKey = (id: string): KeyInfo => listed.keys.find((k) => k.key_id === id) as KeyInfo;

describe("key operations on keys as the daemon lists them", () => {
  const every = () => true;

  it("classifies the listed key types by their algorithm", () => {
    expect(enabledOperations(listedKey("list-aes"), "enabled", every, undefined, "software")).toEqual([
      "encrypt", "decrypt", "hmac", "wrap", "rewrap", "data-key", "batch", "transfer", "attestation",
    ]);
    expect(enabledOperations(listedKey("list-chacha"), "enabled", every)).toContain("batch");
    expect(enabledOperations(listedKey("list-rsa"), "enabled", every)).toEqual([
      "sign", "verify", "encrypt", "wrap", "transfer", "attestation",
    ]);
    expect(enabledOperations(listedKey("list-ec"), "enabled", every)).toEqual([
      "sign", "verify", "wrap", "derive", "transfer", "attestation",
    ]);
    expect(enabledOperations(listedKey("list-ed"), "enabled", every)).toEqual([
      "sign", "verify", "wrap", "transfer", "attestation",
    ]);
    expect(visibleKeyTabs(listedKey("list-aes"), every)).not.toContain("public-key");
    expect(visibleKeyTabs(listedKey("list-rsa"), every)).toContain("public-key");
  });

  it("opens HMAC, rewrap, data keys and batch for an administrator on a listed AES key", async () => {
    vi.clearAllMocks();
    clearSession();
    await session(all);
    render(KeyDetail, {
      props: {
        keyInfo: listedKey("list-aes"),
        allKeys: listed.keys,
        onClose: () => {},
        onChanged: () => {},
        backendType: "software",
      },
    });
    await fireEvent.click(screen.getByRole("tab", { name: "Operations" }));
    for (const name of ["HMAC", "Rewrap", "Data keys", "Batch"]) {
      expect(screen.getByRole("tab", { name })).not.toHaveAttribute("aria-disabled", "true");
    }
    await fireEvent.click(screen.getByRole("tab", { name: "Rewrap" }));
    const target = screen.getByLabelText("Target key") as HTMLSelectElement;
    expect(target.options).toHaveLength(2);
    expect(target.options[1]?.textContent).toContain("list-chacha");
  });
});

describe("key operations per key type and state", () => {
  const every = () => true;

  it("offers the operations each key type supports", () => {
    expect(enabledOperations(ecKey, "enabled", every)).toEqual(["sign", "verify", "wrap", "derive", "transfer", "attestation"]);
    expect(enabledOperations(rsaKey, "enabled", every)).toEqual([
      "sign", "verify", "encrypt", "wrap", "transfer", "attestation",
    ]);
    expect(enabledOperations(edKey, "enabled", every)).toEqual(["sign", "verify", "wrap", "transfer", "attestation"]);
    expect(enabledOperations(aesKey, "enabled", every, undefined, "software")).toEqual([
      "encrypt", "decrypt", "hmac", "wrap", "rewrap", "data-key", "batch", "transfer", "attestation",
    ]);
  });

  it("gates HMAC, rewrap, data keys and batch on the key type and the role", () => {
    expect(operationDisabledReason("hmac", ecKey, "enabled", every)).toBe(
      "HMAC needs a symmetric key; this key is ecdsa (ecdsa-p256).",
    );
    expect(operationDisabledReason("rewrap", rsaKey, "enabled", every)).toBe(
      "Rewrap needs a symmetric key; this key is rsa (rsa-2048).",
    );
    expect(operationDisabledReason("data-key", edKey, "enabled", every)).toBe(
      "Data keys needs a symmetric key; this key is ed25519 (ed25519).",
    );
    // The default daemon refuses RSA (PKCS#1 v1.5) data-key wrapping.
    expect(operationDisabledReason("data-key", listedKey("list-rsa"), "enabled", every)).toMatch(
      /^Data keys needs a symmetric key: the server wraps a data key under RSA only when legacy PKCS#1 v1\.5 key wrapping is enabled/,
    );
    expect(operationDisabledReason("batch", ecKey, "enabled", every)).toBe(
      "Batch needs a symmetric key; this key is ecdsa (ecdsa-p256).",
    );
    // HMAC runs with either half of the pair; batch with either direction.
    const only = (a: string) => (_r: string, b: string) => a === b;
    expect(operationDisabledReason("hmac", aesKey, "enabled", only("verify"), undefined, "software")).toBeNull();
    expect(operationDisabledReason("batch", aesKey, "enabled", only("decrypt"))).toBeNull();
    expect(operationDisabledReason("rewrap", aesKey, "enabled", only("encrypt"))).toBe(
      "Your role does not hold the keys decrypt permission.",
    );
    expect(operationDisabledReason("hmac", aesKey, "enabled", () => false)).toBe(
      "Your role does not hold the keys sign or verify permission.",
    );
    expect(operationDisabledReason("data-key", aesKey, "disabled", every)).toBe(
      "The key's current version is disabled: enable it to run this operation.",
    );
  });

  it("offers only verify on a disabled key and nothing on a retired one", () => {
    expect(enabledOperations(ecKey, "disabled", every)).toEqual(["verify"]);
    expect(enabledOperations(ecKey, "retired", every)).toEqual([]);
    // An unknown state leaves the gate to the server.
    expect(enabledOperations(ecKey, undefined, every)).toEqual(enabledOperations(ecKey, "enabled", every));
  });

  it("says why an operation is disabled: role, then algorithm, then state", () => {
    expect(operationDisabledReason("sign", ecKey, "enabled", () => false)).toBe(
      "Your role does not hold the keys sign permission.",
    );
    expect(operationDisabledReason("sign", aesKey, "enabled", every)).toBe(
      "Sign needs an asymmetric key; this key is symmetric (aes-256-gcm).",
    );
    expect(operationDisabledReason("derive", rsaKey, "enabled", every)).toBe(
      "Derive needs an ECDSA key; this key is rsa (rsa-2048).",
    );
    expect(operationDisabledReason("encrypt", edKey, "retired", every)).toBe(
      "Encrypt needs a symmetric or RSA key; this key is ed25519 (ed25519).",
    );
    expect(operationDisabledReason("sign", ecKey, "disabled", every)).toBe(
      "The key's current version is disabled: enable it to run this operation.",
    );
    expect(operationDisabledReason("verify", ecKey, "retired", every)).toBe(
      "The key's current version is retired: rotate the key to run operations.",
    );
    expect(operationDisabledReason("verify", ecKey, "disabled", every)).toBeNull();
  });

  it("gives a disabled operation its reason as title and screen-reader text, and skips it", async () => {
    await session(all);
    withCurrentState("disabled");
    open(ecKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Operations" }));
    const sign = screen.getByRole("tab", { name: "Sign" });
    await waitFor(() => expect(sign).toHaveAttribute("aria-disabled", "true"));
    const why = "The key's current version is disabled: enable it to run this operation.";
    expect(sign).toHaveAttribute("title", why);
    expect(sign).toHaveAccessibleDescription(why);
    expect(document.getElementById("kd-op-sign-why")).toHaveClass("sr-only");
    // The first allowed operation opens, and a click on a disabled one does nothing.
    const verify = screen.getByRole("tab", { name: "Verify" });
    expect(verify).toHaveAttribute("aria-selected", "true");
    await fireEvent.click(sign);
    expect(verify).toHaveAttribute("aria-selected", "true");
    expect(sign).toHaveAttribute("aria-selected", "false");
  });

  it("says no operation can run on a retired key", async () => {
    await session(all);
    withCurrentState("retired");
    open(ecKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Operations" }));
    expect(await screen.findByText(/No operation can run on this key/)).toBeInTheDocument();
  });
});

describe("key detail policy and activity", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearSession();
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

  it("lists the role's key access and why it cannot rotate", async () => {
    await session({ "keys:sign": true });
    open(ecKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Policy" }));
    const panel = screen.getByRole("tabpanel", { name: "Policy" });
    expect(within(panel).getByText("keys:sign").nextElementSibling).toHaveTextContent("allowed");
    expect(within(panel).getByText("keys:rotate").nextElementSibling).toHaveTextContent("not allowed");
    expect(within(panel).getByText("Your role does not hold the keys rotate permission.")).toBeInTheDocument();
    expect(within(panel).getByRole("link", { name: "TPM Policies" })).toHaveAttribute("href", "#/tpm/policies");
  });

  it("lists the key's versions as activity, newest first", async () => {
    await session(all);
    open(ecKey);
    await fireEvent.click(screen.getByRole("tab", { name: "Activity" }));
    const panel = screen.getByRole("tabpanel", { name: "Activity" });
    await waitFor(() => expect(within(panel).getAllByRole("listitem")).toHaveLength(2));
    const items = within(panel).getAllByRole("listitem").map((li) => li.textContent);
    expect(items[0]).toContain("Version 2 created (current); now enabled.");
    expect(items[1]).toContain("2026-10-01T00:00:00Z");
  });

  it("opens on the section and operation it is given", async () => {
    await session(all);
    render(KeyDetail, {
      props: { keyInfo: ecKey, allKeys: [ecKey], onClose: () => {}, onChanged: () => {}, initialTab: "operations", initialOp: "verify" },
    });
    expect(screen.getByRole("tab", { name: "Operations" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tab", { name: "Verify" })).toHaveAttribute("aria-selected", "true");
  });
});

describe("key detail routes", () => {
  it("builds and reads the canonical key paths", () => {
    expect(keyDetailPath("k1")).toBe("/keys/k1");
    expect(keyDetailPath("a/b", "versions")).toBe("/keys/a%2Fb/versions");
    expect(keyDetailPath("k1", "operations", "sign")).toBe("/keys/k1/operations/sign");
    expect(parseKeyDetailPath("/keys/k1")).toEqual({ key: "k1", tab: "overview" });
    expect(parseKeyDetailPath("/keys/a%2Fb/versions")).toEqual({ key: "a/b", tab: "versions" });
    expect(parseKeyDetailPath("/keys/k1/operations/derive")).toEqual({ key: "k1", tab: "operations", op: "derive" });
  });

  it("redirects the old per-key operation routes to the matching tab", () => {
    for (const op of ["sign", "verify", "encrypt", "decrypt", "wrap", "derive", "transfer", "attestation"]) {
      expect(parseKeyDetailPath(`/keys/k1/${op}`)).toEqual({
        key: "k1",
        tab: "operations",
        op,
        redirect: `/keys/k1/operations/${op}`,
      });
    }
    expect(parseKeyDetailPath("/keys/k1/rotate")).toEqual({ key: "k1", tab: "policy", redirect: "/keys/k1/policy" });
    expect(parseKeyDetailPath("/keys/k1/delete")).toEqual({ key: "k1", tab: "lifecycle", redirect: "/keys/k1/lifecycle" });
  });

  it("routes a key path to the Keys place and an old one with its canonical hash", () => {
    expect(parseHash("#/keys/k1/policy")).toEqual({ name: "keys", params: { key: "k1", tab: "policy" }, hash: "#/keys/k1/policy" });
    expect(parseHash("#/keys/k1/encrypt")).toEqual({
      name: "keys",
      params: { key: "k1", tab: "operations", op: "encrypt" },
      hash: "#/keys/k1/operations/encrypt",
      redirect: "/keys/k1/operations/encrypt",
    });
  });

  it("carries the backend that holds the key through the path", () => {
    expect(keyDetailPath("k1", undefined, undefined, "hsm 1")).toBe("/keys/k1?backend=hsm%201");
    expect(keyDetailPath("k1", "operations", "hmac", "hsm")).toBe("/keys/k1/operations/hmac?backend=hsm");
    expect(parseKeyDetailPath("/keys/k1?backend=hsm%201")).toEqual({ key: "k1", tab: "overview", backend: "hsm 1" });
    expect(parseKeyDetailPath("/keys/k1/sign?backend=hsm")).toEqual({
      key: "k1",
      tab: "operations",
      op: "sign",
      backend: "hsm",
      redirect: "/keys/k1/operations/sign?backend=hsm",
    });
    expect(parseHash("#/keys/k1/operations/hmac?backend=hsm")).toEqual({
      name: "keys",
      params: { key: "k1", tab: "operations", op: "hmac", backend: "hsm" },
      hash: "#/keys/k1/operations/hmac?backend=hsm",
    });
    expect(parseKeyDetailPath("/keys/k1?other=1")).toBeNull();
  });

  it("leaves unknown key paths not found", () => {
    for (const p of ["#/keys/k1/bogus", "#/keys/k1/operations/bogus", "#/keys/k1/versions/sign", "#/keys/%E0%A4%A", "#/keys/k1/a/b/c"]) {
      expect(parseHash(p).name).toBe("not-found");
    }
  });
});

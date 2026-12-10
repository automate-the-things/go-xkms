// Ctrl K search over places, routes and the lists the role can read.
import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import { createRawSnippet } from "svelte";
import type { AuthMeResponse } from "@go-xkms/sdk";

const mocks = vi.hoisted(() => ({
  meMock: vi.fn<() => Promise<AuthMeResponse>>(),
  keysList: vi.fn(),
  certsList: vi.fn(),
  usersList: vi.fn(),
  tpmPoliciesList: vi.fn(),
  backendsList: vi.fn(),
}));

// The REST key and certificate lists answer 400 without a backend.
function requireBackend<T>(rows: Record<string, T>, empty: T) {
  return (backend?: string): Promise<T> =>
    backend === undefined || backend === "" ? Promise.reject(new Error("backend is required")) : Promise.resolve(rows[backend] ?? empty);
}

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    auth: { me: mocks.meMock, logout: vi.fn() },
    keys: { list: mocks.keysList },
    certs: { list: mocks.certsList },
    users: { list: mocks.usersList },
    tpmPolicies: { list: mocks.tpmPoliciesList },
    backends: { list: mocks.backendsList },
  }),
  resetSDKClient: () => {},
}));

vi.mock("@go-xkms/svelte-auth", () => ({
  authStore: { get status() { return "authenticated"; } },
  endSession: vi.fn(),
  readRefreshToken: vi.fn(),
}));

import AppShell from "../src/components/AppShell.svelte";
import { loadSession, clearSession } from "../src/stores/session.svelte.ts";

const childrenSnippet = createRawSnippet(() => ({
  render: () => `<div data-testid="child">Child content</div>`,
}));

const allPermissions = {
  "keys:list": true,
  "certs:list": true,
  "users:list": true,
  "backends:list": true,
};

async function signIn(permissions: Record<string, boolean>, capabilities: Record<string, boolean>): Promise<void> {
  mocks.meMock.mockResolvedValue({
    subject: "u1",
    username: "alice",
    display_name: "Alice Admin",
    permissions,
    capabilities,
  });
  await loadSession();
}

function pressCtrlK(meta = false): void {
  fireEvent.keyDown(window, { key: "k", ctrlKey: !meta, metaKey: meta });
}

describe("Ctrl K search", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    clearSession();
    window.location.hash = "";
    mocks.backendsList.mockResolvedValue({
      backends: [
        { id: "pkcs8", type: "pkcs8" },
        { id: "tpm2", type: "tpm2" },
      ],
      pagination: {},
    });
    mocks.keysList.mockImplementation(
      requireBackend(
        {
          pkcs8: { keys: [{ key_id: "ops-signing", key_type: "ecdsa", algorithm: "ES256", backend: "pkcs8" }], pagination: {} },
          tpm2: { keys: [{ key_id: "boot-attest", key_type: "ecdsa", algorithm: "ES256", backend: "tpm2" }], pagination: {} },
        },
        { keys: [], pagination: {} },
      ),
    );
    mocks.certsList.mockImplementation(
      requireBackend(
        { tpm2: { certificates: [{ key_id: "web-tls", subject: "CN=web.example" }], pagination: {} } },
        { certificates: [], pagination: {} },
      ),
    );
    mocks.usersList.mockResolvedValue({ users: [{ id: "7", username: "bob", enabled: true, created_at: "" }], page: 1, page_size: 50, total: 1 });
    mocks.tpmPoliciesList.mockResolvedValue({ policies: [{ name: "boot-pcrs", branches: [], index: 1, approved: true, created_at: "" }] });
    await signIn(allPermissions, { tpm_policies: true });
  });

  it("opens with Ctrl K, closes with Escape and returns focus", async () => {
    render(AppShell, { props: { children: childrenSnippet } });
    const opener = screen.getByRole("button", { name: "Search" });
    opener.focus();
    pressCtrlK();
    const dialog = await screen.findByRole("dialog", { name: "Search" });
    const input = screen.getByRole("combobox", { name: "Search" });
    expect(dialog).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(input));
    await fireEvent.keyDown(input, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Search" })).toBeNull());
    expect(document.activeElement).toBe(opener);
  });

  it("opens with Cmd K and with the top bar button", async () => {
    render(AppShell, { props: { children: childrenSnippet } });
    pressCtrlK(true);
    expect(await screen.findByRole("dialog", { name: "Search" })).toBeTruthy();
    await fireEvent.keyDown(screen.getByRole("combobox", { name: "Search" }), { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Search" })).toBeNull());
    await fireEvent.click(screen.getByRole("button", { name: "Search" }));
    expect(await screen.findByRole("dialog", { name: "Search" })).toBeTruthy();
  });

  it("filters places, routes and list entries by the query", async () => {
    render(AppShell, { props: { children: childrenSnippet } });
    pressCtrlK();
    const input = await screen.findByRole("combobox", { name: "Search" });
    await waitFor(() => expect(mocks.keysList).toHaveBeenCalled());
    await fireEvent.input(input, { target: { value: "ops-sig" } });
    await waitFor(() => expect(screen.getByRole("option", { name: /ops-signing/ })).toBeTruthy());
    expect(screen.queryByRole("option", { name: /web-tls/ })).toBeNull();
    await fireEvent.input(input, { target: { value: "boot-pcr" } });
    await waitFor(() => expect(screen.getByRole("option", { name: /boot-pcrs/ })).toBeTruthy());
    expect(screen.queryByRole("option", { name: /ops-signing/ })).toBeNull();
    await fireEvent.input(input, { target: { value: "system" } });
    await waitFor(() => expect(screen.getByRole("option", { name: "System Place" })).toBeTruthy());
  });

  it("moves with the arrow keys and navigates on Enter", async () => {
    render(AppShell, { props: { children: childrenSnippet } });
    pressCtrlK();
    const input = await screen.findByRole("combobox", { name: "Search" });
    await waitFor(() => expect(mocks.usersList).toHaveBeenCalled());
    await fireEvent.input(input, { target: { value: "bob" } });
    await waitFor(() => expect(screen.getByRole("option", { name: /bob/ })).toBeTruthy());
    await fireEvent.keyDown(input, { key: "ArrowDown" });
    await fireEvent.keyDown(input, { key: "ArrowUp" });
    const options = screen.getAllByRole("option");
    expect(options[0]?.getAttribute("aria-selected")).toBe("true");
    await fireEvent.keyDown(input, { key: "Enter" });
    await waitFor(() => expect(window.location.hash).toBe("#/users"));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Search" })).toBeNull());
  });

  it("never calls a list the role cannot read", async () => {
    clearSession();
    await signIn({ "keys:list": true, "backends:list": true }, {});
    render(AppShell, { props: { children: childrenSnippet } });
    pressCtrlK();
    const input = await screen.findByRole("combobox", { name: "Search" });
    await waitFor(() => expect(mocks.keysList).toHaveBeenCalled());
    await fireEvent.input(input, { target: { value: "bob" } });
    await new Promise((r) => setTimeout(r, 300));
    expect(mocks.certsList).not.toHaveBeenCalled();
    expect(mocks.usersList).not.toHaveBeenCalled();
    expect(mocks.tpmPoliciesList).not.toHaveBeenCalled();
    expect(screen.queryByRole("option", { name: /bob/ })).toBeNull();
  });

  it("lists keys and certificates of every backend, passing each backend ID", async () => {
    render(AppShell, { props: { children: childrenSnippet } });
    pressCtrlK();
    const input = await screen.findByRole("combobox", { name: "Search" });
    await waitFor(() => expect(mocks.certsList).toHaveBeenCalledTimes(2));
    expect(mocks.keysList.mock.calls.map((c) => c[0]).sort()).toEqual(["pkcs8", "tpm2"]);
    expect(mocks.certsList.mock.calls.map((c) => c[0]).sort()).toEqual(["pkcs8", "tpm2"]);
    await fireEvent.input(input, { target: { value: "boot-attest" } });
    await waitFor(() => expect(screen.getByRole("option", { name: /boot-attest/ })).toBeTruthy());
    await fireEvent.input(input, { target: { value: "web-tls" } });
    await waitFor(() => expect(screen.getByRole("option", { name: /web-tls/ })).toBeTruthy());
  });

  it("skips key and certificate lists when the role cannot list backends", async () => {
    clearSession();
    await signIn({ "keys:list": true, "certs:list": true, "users:list": true }, {});
    render(AppShell, { props: { children: childrenSnippet } });
    pressCtrlK();
    await screen.findByRole("combobox", { name: "Search" });
    await waitFor(() => expect(mocks.usersList).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 50));
    expect(mocks.backendsList).not.toHaveBeenCalled();
    expect(mocks.keysList).not.toHaveBeenCalled();
    expect(mocks.certsList).not.toHaveBeenCalled();
  });

  it("is a native modal dialog that keeps Tab and Shift+Tab inside", async () => {
    render(AppShell, { props: { children: childrenSnippet } });
    pressCtrlK();
    const dialog = await screen.findByRole("dialog", { name: "Search" });
    const input = screen.getByRole("combobox", { name: "Search" });
    expect(dialog.tagName).toBe("DIALOG");
    await waitFor(() => expect(document.activeElement).toBe(input));
    const tab = new KeyboardEvent("keydown", { key: "Tab", bubbles: true, cancelable: true });
    input.dispatchEvent(tab);
    expect(tab.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(input);
    const back = new KeyboardEvent("keydown", { key: "Tab", shiftKey: true, bubbles: true, cancelable: true });
    input.dispatchEvent(back);
    expect(back.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(input);
    await fireEvent.keyDown(dialog, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Search" })).toBeNull());
  });

  it("opens in the top layer from inside another open modal", async () => {
    const proto = HTMLDialogElement.prototype as { showModal?: () => void };
    const original = proto.showModal;
    const shown: HTMLDialogElement[] = [];
    proto.showModal = function (this: HTMLDialogElement) {
      this.open = true;
      shown.push(this);
    };
    try {
      render(AppShell, { props: { children: childrenSnippet } });
      const other = document.createElement("dialog");
      const inner = document.createElement("button");
      inner.textContent = "Inner";
      other.appendChild(inner);
      document.body.appendChild(other);
      other.open = true;
      inner.focus();
      pressCtrlK();
      const dialog = await screen.findByRole("dialog", { name: "Search" });
      expect(shown).toContain(dialog);
      await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("combobox", { name: "Search" })));
      other.remove();
    } finally {
      if (original) proto.showModal = original;
      else delete proto.showModal;
    }
  });
});

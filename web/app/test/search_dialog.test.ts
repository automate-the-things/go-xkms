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
}));

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    auth: { me: mocks.meMock, logout: vi.fn() },
    keys: { list: mocks.keysList },
    certs: { list: mocks.certsList },
    users: { list: mocks.usersList },
    tpmPolicies: { list: mocks.tpmPoliciesList },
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
    mocks.keysList.mockResolvedValue({ keys: [{ key_id: "ops-signing", key_type: "ecdsa", algorithm: "ES256", backend: "pkcs8" }], pagination: {} });
    mocks.certsList.mockResolvedValue({ certificates: [{ key_id: "web-tls", subject: "CN=web.example" }], pagination: {} });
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
    await signIn({ "keys:list": true }, {});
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
});

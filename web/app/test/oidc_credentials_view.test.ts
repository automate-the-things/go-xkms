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

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import type { OIDCCredential } from "@go-xkms/sdk";

const list = vi.fn();
const create = vi.fn();
const importTokens = vi.fn();
const startDeviceLogin = vi.fn();
const waitForDeviceLogin = vi.fn();
const refresh = vi.fn();
const getAccessToken = vi.fn();
const del = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    oidcCredentials: { list, create, importTokens, startDeviceLogin, waitForDeviceLogin, refresh, getAccessToken, delete: del },
  }),
  resetSDKClient: () => {},
}));

const toast = vi.fn();
vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: (...args: unknown[]) => toast(...args) }));

const granted = new Set<string>();
vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => granted.has(`${resource}:${action}`),
  hasCapability: () => true,
  sessionStore: { roles: [] },
}));

import OidcCredentialsView from "../src/views/OidcCredentialsView.svelte";

function credential(over: Partial<OIDCCredential> = {}): OIDCCredential {
  return {
    scope: "tenant",
    name: "codex",
    config: { template: "openai" },
    status: "active",
    refreshable: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...over,
  };
}

const TOKEN = "eyJ-access-token-secret";
const writeText = vi.fn();
let consoleSpies: Array<ReturnType<typeof vi.spyOn>> = [];

beforeEach(() => {
  vi.clearAllMocks();
  granted.clear();
  ["list", "get", "create", "update", "delete", "token"].forEach((a) => granted.add(`oidc_credentials:${a}`));
  list.mockResolvedValue({ credentials: [credential()] });
  getAccessToken.mockResolvedValue({ access_token: TOKEN });
  writeText.mockResolvedValue(undefined);
  Object.assign(navigator, { clipboard: { writeText } });
  consoleSpies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}));
});

afterEach(() => consoleSpies.forEach((s) => s.mockRestore()));

describe("OidcCredentialsView states", () => {
  it("shows a labelled loading state", () => {
    list.mockReturnValue(new Promise(() => {}));
    render(OidcCredentialsView);
    expect(screen.getByRole("status", { name: "Loading credentials" })).toBeInTheDocument();
  });

  it("invites the first credential when none exist", async () => {
    list.mockResolvedValue({ credentials: [] });
    render(OidcCredentialsView);
    expect(await screen.findByText("No OIDC credentials yet")).toBeInTheDocument();
    expect(screen.getByText("Create a credential to let the server hold and refresh a login.")).toBeInTheDocument();
  });

  it("says what failed and offers a retry", async () => {
    list.mockRejectedValue(new Error("barrier sealed"));
    render(OidcCredentialsView);
    expect(await screen.findByText("Could not load OIDC credentials: barrier sealed")).toBeInTheDocument();
    list.mockResolvedValue({ credentials: [credential()] });
    await fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("codex")).toBeInTheDocument();
  });

  it("lists credentials once loaded", async () => {
    render(OidcCredentialsView);
    expect(await screen.findByText("codex")).toBeInTheDocument();
  });
});

describe("OidcCredentialsView role gating", () => {
  it.each([
    ["Create credential", "create", "Your role cannot create credentials."],
    ["Copy access token of codex", "token", "Your role cannot fetch access tokens."],
    ["Refresh codex", "update", "Your role cannot change credentials."],
    ["Import tokens into codex", "update", "Your role cannot change credentials."],
    ["Device login for codex", "update", "Your role cannot change credentials."],
    ["Delete codex", "delete", "Your role cannot delete credentials."],
  ])("disables %s without oidc_credentials:%s", async (name, action, reason) => {
    granted.delete(`oidc_credentials:${action}`);
    render(OidcCredentialsView);
    await screen.findByText("codex");
    const btn = screen.getByRole("button", { name });
    expect(btn).toBeDisabled();
    expect(btn).toHaveAttribute("title", reason);
    expect(document.getElementById(btn.getAttribute("aria-describedby")!)).toHaveTextContent(reason);
    await fireEvent.click(btn);
    for (const fn of [create, importTokens, startDeviceLogin, refresh, getAccessToken, del]) {
      expect(fn).not.toHaveBeenCalled();
    }
    expect(screen.queryByRole("dialog", { hidden: true })).not.toBeInTheDocument();
  });
});

describe("OidcCredentialsView typed delete", () => {
  it("deletes only after the credential name is typed", async () => {
    del.mockResolvedValue(undefined);
    render(OidcCredentialsView);
    await fireEvent.click(await screen.findByRole("button", { name: "Delete codex" }));
    const confirm = screen.getByRole("button", { name: "Delete credential", hidden: true });
    expect(confirm).toBeDisabled();
    await fireEvent.input(screen.getByLabelText("Type codex to confirm"), { target: { value: "Codex" } });
    expect(confirm).toBeDisabled();
    await fireEvent.input(screen.getByLabelText("Type codex to confirm"), { target: { value: "codex" } });
    await fireEvent.click(confirm);
    await waitFor(() => expect(del).toHaveBeenCalledWith({ scope: "tenant", name: "codex" }));
  });

  it("keeps the dialog open and says why a delete failed", async () => {
    del.mockRejectedValue(new Error("permission denied"));
    render(OidcCredentialsView);
    await fireEvent.click(await screen.findByRole("button", { name: "Delete codex" }));
    await fireEvent.input(screen.getByLabelText("Type codex to confirm"), { target: { value: "codex" } });
    await fireEvent.click(screen.getByRole("button", { name: "Delete credential", hidden: true }));
    expect(await screen.findByText(/Could not delete the credential: permission denied/)).toBeInTheDocument();
  });
});

describe("OidcCredentialsView secrets", () => {
  it("never shows an access token: it is fetched per item onto the clipboard only", async () => {
    list.mockResolvedValue({ credentials: [credential(), credential({ name: "entra" })] });
    render(OidcCredentialsView);
    await screen.findByText("codex");
    expect(getAccessToken).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole("button", { name: "Copy access token of codex" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(TOKEN));
    expect(getAccessToken).toHaveBeenCalledOnce();
    expect(document.body.textContent).not.toContain(TOKEN);
    expect(window.location.href).not.toContain(TOKEN);
    expect(document.title).not.toContain(TOKEN);
    expect(consoleSpies.flatMap((s) => s.mock.calls.flat()).map(String).join(" ")).not.toContain(TOKEN);
  });

  it("confirms which credential's access token was copied, without the token", async () => {
    render(OidcCredentialsView);
    await fireEvent.click(await screen.findByRole("button", { name: "Copy access token of codex" }));
    await waitFor(() => expect(toast).toHaveBeenCalledWith("success", 'Access token of "codex" copied.'));
    expect(toast.mock.calls.flat().map(String).join(" ")).not.toContain(TOKEN);
  });

  it("says why a copy failed and confirms nothing", async () => {
    writeText.mockRejectedValue(new Error("clipboard blocked"));
    render(OidcCredentialsView);
    await fireEvent.click(await screen.findByRole("button", { name: "Copy access token of codex" }));
    await waitFor(() => expect(toast).toHaveBeenCalledWith("error", "clipboard blocked"));
    expect(toast).not.toHaveBeenCalledWith("success", expect.anything());
  });

  it("masks token fields in the import dialog", async () => {
    render(OidcCredentialsView);
    await fireEvent.click(await screen.findByRole("button", { name: "Import tokens into codex" }));
    expect(screen.getByLabelText("Access token")).toHaveAttribute("type", "password");
    expect(screen.getByRole("button", { name: "Import tokens", hidden: true })).toBeDisabled();
  });
});

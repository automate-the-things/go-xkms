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
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import type { AuthMeResponse, UserInfo } from "@go-xkms/sdk";

const authMe = vi.fn<() => Promise<AuthMeResponse>>();
const usersGet = vi.fn<(u: string) => Promise<UserInfo>>();
const usersCredentials = vi.fn();
const usersEnable = vi.fn();
const usersDisable = vi.fn();
const usersBindCert = vi.fn();
const tenantsGet = vi.fn();
const tenantsUpdateQuotas = vi.fn();
const tenantsUpdateEntitlements = vi.fn();
const tenantsGetTPMMode = vi.fn();
const tenantsSetTPMMode = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    auth: { me: authMe },
    users: {
      get: usersGet,
      credentials: usersCredentials,
      enable: usersEnable,
      disable: usersDisable,
      bindCert: usersBindCert,
    },
    tenants: {
      get: tenantsGet,
      updateQuotas: tenantsUpdateQuotas,
      updateEntitlements: tenantsUpdateEntitlements,
      getTPMMode: tenantsGetTPMMode,
      setTPMMode: tenantsSetTPMMode,
    },
  }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: () => {},
}));

import { clearSession, loadSession } from "../src/stores/session.svelte.ts";
import UserDetailView from "../src/views/UserDetailView.svelte";
import TenantDetailView from "../src/views/TenantDetailView.svelte";

async function withSession(perms: Record<string, boolean>, capabilities: Record<string, boolean> = {}): Promise<void> {
  authMe.mockResolvedValue({
    subject: "op-1",
    username: "operator",
    roles: ["role"],
    permissions: perms,
    capabilities,
  } as AuthMeResponse);
  await loadSession();
}

const alice: UserInfo = {
  id: "1",
  username: "alice",
  display_name: "Alice",
  roles: ["admin", "auditor"],
  enabled: true,
  created_at: "2026-01-01T00:00:00Z",
};

beforeEach(() => {
  vi.clearAllMocks();
  clearSession();
  usersGet.mockResolvedValue(alice);
  usersCredentials.mockResolvedValue({ credentials: [{ id: "c1", name: "YubiKey" }] });
  tenantsGet.mockResolvedValue({ tenant: { id: "t-1", name: "Acme", sealed: false, isolation_type: "shared" } });
  tenantsGetTPMMode.mockResolvedValue({ tenant_id: "t-1", mode: "shared" });
});

function tab(name: string): HTMLButtonElement {
  return screen.getByRole("tab", { name }) as HTMLButtonElement;
}

describe("UserDetailView", () => {
  it("opens the requested tab and loads passkeys only on the Passkeys tab", async () => {
    await withSession({ "users:read": true });
    render(UserDetailView, { props: { id: "alice", tab: "roles" } });
    await waitFor(() => expect(screen.getByText("auditor")).toBeInTheDocument());
    expect(usersGet).toHaveBeenCalledWith("alice");
    expect(usersCredentials).not.toHaveBeenCalled();
    expect(tab("Roles").getAttribute("aria-selected")).toBe("true");
  });

  it("lists the passkeys on a deep link to the Passkeys tab", async () => {
    await withSession({ "users:read": true });
    render(UserDetailView, { props: { id: "alice", tab: "passkeys" } });
    await waitFor(() => expect(screen.getByText("YubiKey")).toBeInTheDocument());
    expect(usersCredentials).toHaveBeenCalledWith("alice");
  });

  it("calls nothing and disables every tab, with the reason, for a role without users:read", async () => {
    await withSession({ "users:list": true });
    render(UserDetailView, { props: { id: "alice" } });
    expect(screen.getByText("Your role cannot view users.")).toBeInTheDocument();
    for (const name of ["Profile", "Roles", "Passkeys", "Certificate bindings"]) {
      expect(tab(name).disabled).toBe(true);
      expect(tab(name).title).toBe("Your role lacks users:read.");
    }
    expect(usersGet).not.toHaveBeenCalled();
    expect(usersCredentials).not.toHaveBeenCalled();
  });

  it("disables Disable with the reason and never calls it without users:disable", async () => {
    await withSession({ "users:read": true });
    render(UserDetailView, { props: { id: "alice", tab: "profile" } });
    const btn = (await screen.findByRole("button", { name: "Disable" })) as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    expect(btn.title).toBe("Your role lacks users:disable.");
    await fireEvent.click(btn);
    expect(usersDisable).not.toHaveBeenCalled();
  });

  it("disables binding without users:update and binds with it", async () => {
    await withSession({ "users:read": true });
    const { unmount } = render(UserDetailView, { props: { id: "alice", tab: "bindings" } });
    const bind = (await screen.findByRole("button", { name: "Bind" })) as HTMLButtonElement;
    expect(bind.disabled).toBe(true);
    await fireEvent.click(bind);
    expect(usersBindCert).not.toHaveBeenCalled();
    unmount();

    await withSession({ "users:read": true, "users:update": true });
    usersBindCert.mockResolvedValue({ status: "ok" });
    render(UserDetailView, { props: { id: "alice", tab: "bindings" } });
    await fireEvent.input(await screen.findByLabelText("Thumbprint"), { target: { value: "ab12" } });
    await fireEvent.input(screen.getByLabelText("Not after"), { target: { value: "2027-01-01" } });
    await fireEvent.click(screen.getByRole("button", { name: "Bind" }));
    await waitFor(() =>
      expect(usersBindCert).toHaveBeenCalledWith("alice", { thumbprint: "ab12", not_after_unix: 1798761600 }),
    );
  });
});

describe("TenantDetailView", () => {
  it("shows the overview with the tenant status", async () => {
    await withSession({ "tenants:read": true }, { tenants: true, tpm: true });
    render(TenantDetailView, { props: { id: "t-1" } });
    await waitFor(() => expect(screen.getByText("Unsealed")).toBeInTheDocument());
    expect(tenantsGet).toHaveBeenCalledWith("t-1");
    expect(tab("Overview").getAttribute("aria-selected")).toBe("true");
  });

  it("disables the TPM tab on a server without tpm and never asks for the mode", async () => {
    await withSession({ "tenants:read": true, "tenants:update": true }, { tenants: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "tpm" } });
    await waitFor(() => expect(screen.getByText("Unsealed")).toBeInTheDocument());
    expect(tab("TPM").disabled).toBe(true);
    expect(tab("TPM").title).toBe("This server does not offer tpm.");
    expect(tenantsGetTPMMode).not.toHaveBeenCalled();
  });

  it("calls nothing for a role without tenants:read", async () => {
    await withSession({ "tenants:list": true }, { tenants: true, tpm: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "quotas" } });
    expect(screen.getByText("Your role cannot view tenants.")).toBeInTheDocument();
    expect(tenantsGet).not.toHaveBeenCalled();
  });

  it("refuses quota and entitlement saves without tenants:update", async () => {
    await withSession({ "tenants:read": true }, { tenants: true, tpm: true });
    const { unmount } = render(TenantDetailView, { props: { id: "t-1", tab: "quotas" } });
    const save = (await screen.findByRole("button", { name: "Save quotas" })) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    expect(save.title).toBe("Your role lacks tenants:update.");
    await fireEvent.click(save);
    expect(tenantsUpdateQuotas).not.toHaveBeenCalled();
    unmount();

    render(TenantDetailView, { props: { id: "t-1", tab: "entitlements" } });
    const saveEnt = (await screen.findByRole("button", { name: "Save entitlements" })) as HTMLButtonElement;
    expect(saveEnt.disabled).toBe(true);
    await fireEvent.click(saveEnt);
    expect(tenantsUpdateEntitlements).not.toHaveBeenCalled();
  });

  it("saves quotas with tenants:update", async () => {
    await withSession({ "tenants:read": true, "tenants:update": true }, { tenants: true });
    tenantsUpdateQuotas.mockResolvedValue({});
    render(TenantDetailView, { props: { id: "t-1", tab: "quotas" } });
    await fireEvent.click(await screen.findByRole("button", { name: "Save quotas" }));
    await waitFor(() => expect(tenantsUpdateQuotas).toHaveBeenCalledTimes(1));
    const [tid, req] = tenantsUpdateQuotas.mock.calls[0] as [string, { tenant_id: string; quotas: Record<string, number> }];
    expect(tid).toBe("t-1");
    expect(req.tenant_id).toBe("t-1");
    expect(req.quotas.max_keys).toBe(0);
  });

  it("reads the TPM mode on the TPM tab and keeps Change mode off without tenants:update", async () => {
    await withSession({ "tenants:read": true }, { tenants: true, tpm: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "tpm" } });
    await waitFor(() => expect(screen.getByTestId("tpm-mode").textContent).toBe("shared"));
    const change = screen.getByRole("button", { name: "Change mode" }) as HTMLButtonElement;
    expect(change.disabled).toBe(true);
    await fireEvent.click(change);
    expect(tenantsSetTPMMode).not.toHaveBeenCalled();
  });
});

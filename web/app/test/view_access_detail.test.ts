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

const toast = vi.fn();

vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (...args: unknown[]) => toast(...args),
}));

import { clearSession, loadSession } from "../src/stores/session.svelte.ts";
import UserDetailView from "../src/views/UserDetailView.svelte";
import TenantDetailView from "../src/views/TenantDetailView.svelte";

// Every field of the SDK's TenantQuotas: Save replaces them all at once.
const quotaKeys = [
  "max_databases",
  "max_raft_groups",
  "max_replicas_per_group",
  "max_total_replicas",
  "max_collections",
  "max_keys",
  "max_storage_bytes",
  "max_database_size_bytes",
  "max_users",
  "max_roles",
  "max_certificates",
  "max_backups",
  "max_vector_dims",
  "max_ts_metrics",
  "system_barrier_quota",
  "max_dedicated_wal_groups",
];

async function withSession(
  perms: Record<string, boolean>,
  capabilities: Record<string, boolean> = {},
  tenant = "system",
): Promise<void> {
  authMe.mockResolvedValue({
    subject: "op-1",
    tenant_id: tenant,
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

const bob: UserInfo = {
  id: "2",
  username: "bob",
  display_name: "Bob",
  roles: ["auditor"],
  enabled: true,
  created_at: "2026-01-02T00:00:00Z",
};

// deferred returns a promise the test settles by hand, so a response can
// land after the view has moved on to another record.
function deferred<T>(): { promise: Promise<T>; resolve: (v: T) => void; reject: (e: Error) => void } {
  let resolve!: (v: T) => void;
  let reject!: (e: Error) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function settle(): Promise<void> {
  for (let i = 0; i < 5; i++) {
    await Promise.resolve();
  }
  await new Promise((r) => setTimeout(r, 0));
}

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

  it("loads the user once across tab switches and reloads on another user", async () => {
    await withSession({ "users:read": true });
    const view = render(UserDetailView, { props: { id: "alice", tab: "profile" } });
    await waitFor(() => expect(screen.getByText("Enabled")).toBeInTheDocument());
    await view.rerender({ id: "alice", tab: "passkeys" });
    await waitFor(() => expect(screen.getByText("YubiKey")).toBeInTheDocument());
    await view.rerender({ id: "alice", tab: "roles" });
    expect(usersGet).toHaveBeenCalledTimes(1);
    await view.rerender({ id: "bob", tab: "roles" });
    await waitFor(() => expect(usersGet).toHaveBeenCalledWith("bob"));
    expect(usersGet).toHaveBeenCalledTimes(2);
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

  it("drops a disable reply for the previous user after navigating to another", async () => {
    await withSession({ "users:read": true, "users:disable": true });
    usersGet.mockImplementation(async (u: string) => (u === "bob" ? bob : alice));
    const pending = deferred<UserInfo>();
    usersDisable.mockReturnValue(pending.promise);
    const view = render(UserDetailView, { props: { id: "alice", tab: "profile" } });
    await fireEvent.click(await screen.findByRole("button", { name: "Disable" }));
    expect(usersDisable).toHaveBeenCalledWith("alice");
    await view.rerender({ id: "bob", tab: "profile" });
    expect((await screen.findAllByText("Bob")).length).toBeGreaterThan(0);
    pending.resolve({ ...alice, enabled: false });
    await settle();
    expect(screen.getAllByText("Bob").length).toBeGreaterThan(0);
    expect(screen.queryAllByText("Alice")).toHaveLength(0);
    expect(screen.queryByText("alice")).toBeNull();
    expect(toast).not.toHaveBeenCalled();
    expect(screen.getByText("Enabled")).toBeInTheDocument();
    expect((screen.getByRole("button", { name: "Disable" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("drops an enable error for the previous user after navigating to another", async () => {
    await withSession({ "users:read": true, "users:enable": true });
    usersGet.mockImplementation(async (u: string) => (u === "bob" ? bob : { ...alice, enabled: false }));
    const pending = deferred<UserInfo>();
    usersEnable.mockReturnValue(pending.promise);
    const view = render(UserDetailView, { props: { id: "alice", tab: "profile" } });
    await fireEvent.click(await screen.findByRole("button", { name: "Enable" }));
    await view.rerender({ id: "bob", tab: "profile" });
    expect((await screen.findAllByText("Bob")).length).toBeGreaterThan(0);
    pending.reject(new Error("alice enable failed"));
    await settle();
    expect(screen.getAllByText("Bob").length).toBeGreaterThan(0);
    expect(toast).not.toHaveBeenCalled();
  });

  it("drops the previous user's passkeys and passkey error after navigating to another", async () => {
    await withSession({ "users:read": true });
    usersGet.mockImplementation(async (u: string) => (u === "bob" ? bob : alice));
    const aliceKeys = deferred<{ credentials: { id: string; name: string }[] }>();
    usersCredentials.mockImplementation((u: string) =>
      u === "bob" ? Promise.resolve({ credentials: [{ id: "b1", name: "BobKey" }] }) : aliceKeys.promise,
    );
    const view = render(UserDetailView, { props: { id: "alice", tab: "passkeys" } });
    await waitFor(() => expect(usersCredentials).toHaveBeenCalledWith("alice"));
    await view.rerender({ id: "bob", tab: "passkeys" });
    await waitFor(() => expect(screen.getByText("BobKey")).toBeInTheDocument());
    aliceKeys.resolve({ credentials: [{ id: "a1", name: "AliceKey" }] });
    await settle();
    expect(screen.getByText("BobKey")).toBeInTheDocument();
    expect(screen.queryByText("AliceKey")).toBeNull();

    const aliceErr = deferred<{ credentials: { id: string; name: string }[] }>();
    usersCredentials.mockImplementation((u: string) =>
      u === "bob" ? Promise.resolve({ credentials: [{ id: "b1", name: "BobKey" }] }) : aliceErr.promise,
    );
    await view.rerender({ id: "alice", tab: "passkeys" });
    await waitFor(() => expect(usersCredentials.mock.calls.at(-1)?.[0]).toBe("alice"));
    await view.rerender({ id: "bob", tab: "passkeys" });
    await waitFor(() => expect(screen.getByText("BobKey")).toBeInTheDocument());
    aliceErr.reject(new Error("alice passkeys failed"));
    await settle();
    expect(screen.queryByText("alice passkeys failed")).toBeNull();
    expect(screen.getByText("BobKey")).toBeInTheDocument();
  });

  it("clears the certificate-binding draft when the user changes", async () => {
    await withSession({ "users:read": true, "users:update": true });
    usersGet.mockImplementation(async (u: string) => (u === "bob" ? bob : alice));
    const view = render(UserDetailView, { props: { id: "alice", tab: "bindings" } });
    await fireEvent.input(await screen.findByLabelText("Thumbprint"), { target: { value: "alice-spki" } });
    await fireEvent.input(screen.getByLabelText("Not after"), { target: { value: "2027-01-01" } });
    await view.rerender({ id: "bob", tab: "bindings" });
    await waitFor(() => expect(usersGet).toHaveBeenCalledWith("bob"));
    const thumb = (await screen.findByLabelText("Thumbprint")) as HTMLInputElement;
    expect(thumb.value).toBe("");
    expect((screen.getByLabelText("Not after") as HTMLInputElement).value).toBe("");
    await fireEvent.click(screen.getByRole("button", { name: "Bind" }));
    await settle();
    expect(usersBindCert).not.toHaveBeenCalled();
  });

  it("asks for the unpadded base64url SHA-256 of the SubjectPublicKeyInfo, with a command", async () => {
    await withSession({ "users:read": true, "users:update": true });
    render(UserDetailView, { props: { id: "alice", tab: "bindings" } });
    const help = await screen.findByTestId("bind-thumb-help");
    expect(help.textContent).toContain("SubjectPublicKeyInfo");
    expect(help.textContent).toContain("unpadded base64url");
    expect(help.textContent).toContain("not the certificate fingerprint");
    expect(screen.getByText(/openssl pkey -pubin -outform DER/)).toBeInTheDocument();
  });
});

describe("TenantDetailView", () => {
  it("shows the overview with the tenant status", async () => {
    await withSession({ "tenants:read": true, "tenants:read:cross": true }, { tenants: true, tpm_policies: true });
    render(TenantDetailView, { props: { id: "t-1" } });
    await waitFor(() => expect(screen.getByText("Unsealed")).toBeInTheDocument());
    expect(tenantsGet).toHaveBeenCalledWith("t-1");
    expect(tab("Overview").getAttribute("aria-selected")).toBe("true");
  });

  it("disables the TPM tab on a server without tpm_policies and never asks for the mode", async () => {
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:set_tpm_mode": true }, { tenants: true, tpm: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "tpm" } });
    await waitFor(() => expect(screen.getByText("Unsealed")).toBeInTheDocument());
    expect(tab("TPM").disabled).toBe(true);
    expect(tab("TPM").title).toBe("This server does not offer tpm_policies.");
    expect(tenantsGetTPMMode).not.toHaveBeenCalled();
  });

  it("opens another tenant to a platform operator holding tenants:read:cross without tenants:read", async () => {
    await withSession({ "tenants:read:cross": true }, { tenants: true, tpm_policies: true });
    render(TenantDetailView, { props: { id: "t-1" } });
    await waitFor(() => expect(screen.getByText("Unsealed")).toBeInTheDocument());
    expect(tenantsGet).toHaveBeenCalledWith("t-1");
    expect(tab("TPM").disabled).toBe(true);
    expect(tab("TPM").title).toBe("Your role lacks tenants:read.");
  });

  it("calls nothing for another tenant with tenants:read alone", async () => {
    await withSession({ "tenants:read": true }, { tenants: true }, "t-2");
    render(TenantDetailView, { props: { id: "t-1" } });
    expect(screen.getByText("Your role cannot view tenants.")).toBeInTheDocument();
    expect(tab("Overview").title).toBe("Your role lacks tenants:read:cross.");
    await settle();
    expect(tenantsGet).not.toHaveBeenCalled();
  });

  it("opens a tenant-scoped caller's own tenant but disables TPM and never asks for the mode", async () => {
    await withSession(
      { "tenants:read": true, "tenants:set_tpm_mode": true },
      { tenants: true, tpm_policies: true },
      "t-1",
    );
    render(TenantDetailView, { props: { id: "t-1", tab: "tpm" } });
    await waitFor(() => expect(screen.getByText("Unsealed")).toBeInTheDocument());
    expect(tab("TPM").disabled).toBe(true);
    expect(tab("TPM").title).toBe("Only a system-tenant identity can read a tenant's TPM mode.");
    expect(tab("Overview").getAttribute("aria-selected")).toBe("true");
    await settle();
    expect(tenantsGetTPMMode).not.toHaveBeenCalled();
    expect(tenantsSetTPMMode).not.toHaveBeenCalled();
  });

  it("reads only the TPM mode for a system caller with tenants:read but no tenants:read:cross", async () => {
    await withSession({ "tenants:read": true }, { tenants: true, tpm_policies: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "tpm" } });
    await waitFor(() => expect(screen.getByTestId("tpm-mode").textContent).toBe("shared"));
    expect(tab("Overview").disabled).toBe(true);
    expect(tenantsGet).not.toHaveBeenCalled();
  });

  it("calls nothing for a role without tenants:read", async () => {
    await withSession({ "tenants:list": true }, { tenants: true, tpm_policies: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "quotas" } });
    expect(screen.getByText("Your role cannot view tenants.")).toBeInTheDocument();
    expect(tenantsGet).not.toHaveBeenCalled();
  });

  it("gates Save quotas on tenants:set_quotas, never tenants:update", async () => {
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:update": true }, { tenants: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "quotas" } });
    const save = (await screen.findByRole("button", { name: "Save quotas" })) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    expect(save.title).toBe("Your role lacks tenants:set_quotas.");
    expect(screen.getByText("Your role lacks tenants:set_quotas.")).toBeInTheDocument();
    for (const input of screen.getAllByRole("spinbutton") as HTMLInputElement[]) {
      expect(input.disabled).toBe(true);
    }
    await fireEvent.click(save);
    expect(tenantsUpdateQuotas).not.toHaveBeenCalled();
  });

  it("enables Save quotas after a valid change, calls the update and shows the saved quotas", async () => {
    const quotas = Object.fromEntries(quotaKeys.map((k) => [k, 7]));
    tenantsUpdateQuotas.mockResolvedValue({
      tenant: { id: "t-1", name: "Acme", quotas: { ...quotas, max_keys: 500 }, created_at: "", updated_at: "" },
    });
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:set_quotas": true }, { tenants: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "quotas" } });
    const save = (await screen.findByRole("button", { name: "Save quotas" })) as HTMLButtonElement;
    // Nothing entered yet: no change to save, and the reason says so.
    expect(save.disabled).toBe(true);
    expect(save.title).toMatch(/Enter every quota/);

    const inputs = screen.getAllByRole("spinbutton") as HTMLInputElement[];
    expect(inputs).toHaveLength(quotaKeys.length);
    for (const input of inputs) {
      await fireEvent.input(input, { target: { value: "7" } });
    }
    await fireEvent.input(screen.getByLabelText("Max keys"), { target: { value: "-1" } });
    expect(save.disabled).toBe(true);
    expect(save.title).toMatch(/Max keys must be a whole number of 0 or more/);
    await fireEvent.click(save);
    expect(tenantsUpdateQuotas).not.toHaveBeenCalled();

    await fireEvent.input(screen.getByLabelText("Max keys"), { target: { value: "7" } });
    expect(save.disabled).toBe(false);
    expect(save.title).toBe("");
    await fireEvent.click(save);
    expect(tenantsUpdateQuotas).toHaveBeenCalledWith("t-1", { tenant_id: "t-1", quotas });

    // The result is the server's answer: the form now shows what it holds.
    expect(await screen.findByText("Quotas saved.")).toBeInTheDocument();
    await waitFor(() => expect((screen.getByLabelText("Max keys") as HTMLInputElement).value).toBe("500"));
    expect(save.disabled).toBe(true);
    expect(save.title).toMatch(/Change a quota/);
  });

  it("shows the update error and keeps the entered quotas", async () => {
    tenantsUpdateQuotas.mockRejectedValue(new Error("quota below current usage"));
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:set_quotas": true }, { tenants: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "quotas" } });
    const save = (await screen.findByRole("button", { name: "Save quotas" })) as HTMLButtonElement;
    for (const input of screen.getAllByRole("spinbutton") as HTMLInputElement[]) {
      await fireEvent.input(input, { target: { value: "3" } });
    }
    await fireEvent.click(save);
    expect(await screen.findByText("quota below current usage")).toBeInTheDocument();
    expect((screen.getByLabelText("Max users") as HTMLInputElement).value).toBe("3");
    expect(save.disabled).toBe(false);
  });

  it("gates Save entitlements on tenants:set_entitlements, never tenants:update", async () => {
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:update": true }, { tenants: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "entitlements" } });
    const save = (await screen.findByRole("button", { name: "Save entitlements" })) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    expect(save.title).toBe("Your role lacks tenants:set_entitlements.");
    const inputs = [
      ...screen.getAllByRole("checkbox"),
      ...screen.getAllByRole("combobox"),
      ...screen.getAllByRole("textbox"),
    ] as Array<HTMLInputElement | HTMLSelectElement>;
    expect(inputs).toHaveLength(6 + 2);
    for (const input of inputs) {
      expect(input.disabled).toBe(true);
    }
    await fireEvent.click(save);
    expect(tenantsUpdateEntitlements).not.toHaveBeenCalled();
  });

  it("shows no entitlement as off before it is stated, and keeps the replace-all warning", async () => {
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:set_entitlements": true }, { tenants: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "entitlements" } });
    const save = (await screen.findByRole("button", { name: "Save entitlements" })) as HTMLButtonElement;
    const warning = screen.getByTestId("entitlements-replace-warning");
    expect(warning).toHaveTextContent(/Save replaces them all/);
    const raft = screen.getByLabelText("Allow dedicated Raft groups") as HTMLSelectElement;
    expect(raft.value).toBe("");
    expect(raft.selectedOptions[0]?.textContent).toBe("Not stated");
    expect((screen.getByLabelText("Allowed isolation modes: none") as HTMLInputElement).checked).toBe(false);

    // Stating one entitlement must not save the rest as off.
    await fireEvent.change(raft, { target: { value: "yes" } });
    expect(save.disabled).toBe(true);
    expect(save.title).toMatch(/^State every entitlement/);
    expect(screen.getByTestId("entitlements-replace-warning")).toBeInTheDocument();
    await fireEvent.click(save);
    expect(tenantsUpdateEntitlements).not.toHaveBeenCalled();
  });

  it("enables Save entitlements once every entitlement is stated and calls the update", async () => {
    tenantsUpdateEntitlements.mockResolvedValue({
      tenant: {
        id: "t-1",
        name: "Acme",
        entitlements: { allowed_isolation_modes: ["shared", "dedicated"], allow_dedicated_raft: true },
        created_at: "",
        updated_at: "",
      },
    });
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:set_entitlements": true }, { tenants: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "entitlements" } });
    const save = (await screen.findByRole("button", { name: "Save entitlements" })) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    expect(save.title).toMatch(/^State every entitlement/);

    await fireEvent.change(screen.getByLabelText("Allow dedicated Raft groups"), { target: { value: "yes" } });
    for (const label of ["Allow volume storage", "Allow system-managed barrier", "Allow dedicated WAL"]) {
      await fireEvent.change(screen.getByLabelText(label), { target: { value: "no" } });
    }
    await fireEvent.click(screen.getByLabelText("Allowed barrier modes: none"));
    expect((screen.getByLabelText("Allowed barrier modes") as HTMLInputElement).disabled).toBe(true);
    await fireEvent.input(screen.getByLabelText("Allowed isolation modes"), {
      target: { value: "shared, shared" },
    });
    expect(save.disabled).toBe(true);
    expect(save.title).toMatch(/Allowed isolation modes lists shared twice/);

    await fireEvent.input(screen.getByLabelText("Allowed isolation modes"), {
      target: { value: "shared, dedicated" },
    });
    expect(save.disabled).toBe(false);
    expect(save.title).toBe("");
    expect(screen.getByTestId("entitlements-replace-warning")).toHaveTextContent(/Save replaces them all/);
    await fireEvent.click(save);
    expect(tenantsUpdateEntitlements).toHaveBeenCalledWith("t-1", {
      tenant_id: "t-1",
      entitlements: {
        allowed_isolation_modes: ["shared", "dedicated"],
        allow_dedicated_raft: true,
        allow_volume_storage: false,
        allow_system_managed_barrier: false,
        allowed_barrier_modes: [],
        allow_dedicated_wal: false,
      },
    });
    expect(await screen.findByText("Entitlements saved.")).toBeInTheDocument();
    expect(save.disabled).toBe(true);
    expect(save.title).toBe("Change an entitlement to save.");
    expect((screen.getByLabelText("Allow volume storage") as HTMLSelectElement).value).toBe("no");
    expect(screen.getByTestId("entitlements-replace-warning")).toBeInTheDocument();
  });

  it("changes the TPM mode with tenants:set_tpm_mode", async () => {
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:set_tpm_mode": true }, { tenants: true, tpm_policies: true });
    tenantsSetTPMMode.mockResolvedValue({ tenant_id: "t-1", mode: "vtpm" });
    render(TenantDetailView, { props: { id: "t-1", tab: "tpm" } });
    await waitFor(() => expect(screen.getByTestId("tpm-mode").textContent).toBe("shared"));
    await fireEvent.change(screen.getByLabelText("New mode"), { target: { value: "vtpm" } });
    await fireEvent.click(screen.getByRole("button", { name: "Change mode" }));
    await waitFor(() => expect(tenantsSetTPMMode).toHaveBeenCalledWith("t-1", { tenant_id: "t-1", mode: "vtpm" }));
    await waitFor(() => expect(screen.getByTestId("tpm-mode").textContent).toBe("vtpm"));
  });

  it("drops a TPM mode reply for the previous tenant after navigating to another", async () => {
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:set_tpm_mode": true }, { tenants: true, tpm_policies: true });
    const pending = deferred<{ tenant_id: string; mode: string }>();
    tenantsSetTPMMode.mockReturnValue(pending.promise);
    const view = render(TenantDetailView, { props: { id: "t-1", tab: "tpm" } });
    await waitFor(() => expect(screen.getByTestId("tpm-mode").textContent).toBe("shared"));
    await fireEvent.change(screen.getByLabelText("New mode"), { target: { value: "vtpm" } });
    await fireEvent.click(screen.getByRole("button", { name: "Change mode" }));
    expect(tenantsSetTPMMode).toHaveBeenCalledWith("t-1", { tenant_id: "t-1", mode: "vtpm" });
    await view.rerender({ id: "t-2", tab: "tpm" });
    await waitFor(() => expect(tenantsGetTPMMode).toHaveBeenCalledWith("t-2"));
    await waitFor(() => expect(screen.getByTestId("tpm-mode").textContent).toBe("shared"));
    pending.resolve({ tenant_id: "t-1", mode: "vtpm" });
    await settle();
    expect(toast).not.toHaveBeenCalled();
    expect(screen.getByTestId("tpm-mode").textContent).toBe("shared");
    expect((screen.getByLabelText("New mode") as HTMLSelectElement).value).toBe("shared");
  });

  it("drops a TPM mode error for the previous tenant after navigating to another", async () => {
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:set_tpm_mode": true }, { tenants: true, tpm_policies: true });
    const pending = deferred<{ tenant_id: string; mode: string }>();
    tenantsSetTPMMode.mockReturnValue(pending.promise);
    const view = render(TenantDetailView, { props: { id: "t-1", tab: "tpm" } });
    await waitFor(() => expect(screen.getByTestId("tpm-mode").textContent).toBe("shared"));
    await fireEvent.change(screen.getByLabelText("New mode"), { target: { value: "vtpm" } });
    await fireEvent.click(screen.getByRole("button", { name: "Change mode" }));
    await view.rerender({ id: "t-2", tab: "tpm" });
    await waitFor(() => expect(tenantsGetTPMMode).toHaveBeenCalledWith("t-2"));
    pending.reject(new Error("t-1 mode failed"));
    await settle();
    expect(toast).not.toHaveBeenCalled();
    expect(screen.getByTestId("tpm-mode").textContent).toBe("shared");
  });

  it("loads the tenant once across tab switches", async () => {
    await withSession({ "tenants:read": true, "tenants:read:cross": true }, { tenants: true, tpm_policies: true });
    const view = render(TenantDetailView, { props: { id: "t-1", tab: "overview" } });
    await waitFor(() => expect(screen.getByText("Unsealed")).toBeInTheDocument());
    await view.rerender({ id: "t-1", tab: "quotas" });
    await view.rerender({ id: "t-1", tab: "tpm" });
    await waitFor(() => expect(screen.getByTestId("tpm-mode").textContent).toBe("shared"));
    await view.rerender({ id: "t-1", tab: "overview" });
    expect(tenantsGet).toHaveBeenCalledTimes(1);
    expect(tenantsGetTPMMode).toHaveBeenCalledTimes(1);
  });

  it("reads the TPM mode on the TPM tab and keeps Change mode off with tenants:update alone", async () => {
    await withSession({ "tenants:read": true, "tenants:read:cross": true, "tenants:update": true }, { tenants: true, tpm_policies: true });
    render(TenantDetailView, { props: { id: "t-1", tab: "tpm" } });
    await waitFor(() => expect(screen.getByTestId("tpm-mode").textContent).toBe("shared"));
    const change = screen.getByRole("button", { name: "Change mode" }) as HTMLButtonElement;
    expect(change.disabled).toBe(true);
    expect(change.title).toBe("Your role lacks tenants:set_tpm_mode.");
    await fireEvent.click(change);
    expect(tenantsSetTPMMode).not.toHaveBeenCalled();
  });
});

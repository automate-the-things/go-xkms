// Tenant switcher and seal mark of the console top bar (row 2483).

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import { createRawSnippet } from "svelte";
import type { AuthMeResponse, ListTenantsResponse, WrappedTenantResponse } from "@go-xkms/sdk";

const { meMock, listMock, getMock } = vi.hoisted(() => ({
  meMock: vi.fn<() => Promise<AuthMeResponse>>(),
  listMock: vi.fn<() => Promise<ListTenantsResponse>>(),
  getMock: vi.fn<(id: string) => Promise<WrappedTenantResponse>>(),
}));

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    auth: { me: meMock, logout: vi.fn() },
    tenants: { list: listMock, get: getMock },
  }),
  resetSDKClient: () => {},
}));

vi.mock("@go-xkms/svelte-auth", () => ({
  authStore: { get status() { return "authenticated"; } },
  endSession: vi.fn(),
  readRefreshToken: vi.fn(),
}));

import AppShell from "../src/components/AppShell.svelte";
import SealMark from "../src/components/SealMark.svelte";
import { loadSession, clearSession } from "../src/stores/session.svelte.ts";
import { tenantStore, loadTenants, switchTenant, clearTenants } from "../src/stores/tenant.svelte.ts";
import {
  sealState,
  sealMark,
  tenantChoices,
  pickActiveTenant,
  tenantLabel,
} from "../src/lib/tenant.ts";

const page = { total: 2 } as unknown as ListTenantsResponse["pagination"];
const acme = { id: "acme", name: "Acme", sealed: false };
const beta = { id: "beta", name: "Beta", sealed: true };

function me(perms: Record<string, boolean>, tenant = "acme"): AuthMeResponse {
  return { subject: "u1", username: "alice", tenant_id: tenant, permissions: perms, capabilities: {} };
}

const childrenSnippet = createRawSnippet(() => ({ render: () => `<div>child</div>` }));

beforeEach(() => {
  vi.clearAllMocks();
  clearSession();
  clearTenants();
  sessionStorage.clear();
});

describe("seal state", () => {
  it("maps a tenant record to sealed, unsealed or unknown", () => {
    expect(sealState({ sealed: true })).toBe("sealed");
    expect(sealState({ sealed: false })).toBe("unsealed");
    expect(sealState(undefined)).toBe("unknown");
    expect(sealState(null)).toBe("unknown");
  });

  it("shows sealed in wax, unsealed in verdigris and unknown muted", () => {
    expect(sealMark("sealed")).toEqual({ label: "Barrier sealed", textClass: "text-wax-text" });
    expect(sealMark("unsealed")).toEqual({ label: "Barrier unsealed", textClass: "text-verdigris-text" });
    expect(sealMark("unknown").label).toBe("Barrier state unknown");
  });

  it.each(["sealed", "unsealed", "unknown"] as const)("SealMark renders the %s state", (state) => {
    render(SealMark, { props: { state } });
    const mark = screen.getByTestId("seal-mark");
    expect(mark.getAttribute("data-seal")).toBe(state);
    expect(mark).toHaveAccessibleName(sealMark(state).label);
    expect(mark.getAttribute("title")).toBe(sealMark(state).label);
    expect(mark.className).toContain(sealMark(state).textClass);
  });
});

describe("tenant choices", () => {
  it("offers every listed tenant and the home tenant, sorted, once each", () => {
    expect(tenantChoices([beta, acme, acme], "zeta")).toEqual(["acme", "beta", "zeta"]);
    expect(tenantChoices([], "")).toEqual([]);
  });

  it("keeps a stored choice still on offer, else the home tenant, else the first", () => {
    expect(pickActiveTenant([acme, beta], "acme", "beta")).toBe("beta");
    expect(pickActiveTenant([acme, beta], "acme", "gone")).toBe("acme");
    expect(pickActiveTenant([acme, beta], "", null)).toBe("acme");
    expect(pickActiveTenant([], "", null)).toBe("");
  });

  it("labels a tenant by name and ID, or ID alone", () => {
    expect(tenantLabel([acme], "acme")).toBe("Acme (acme)");
    expect(tenantLabel([acme], "other")).toBe("other");
  });
});

describe("tenant store", () => {
  it("lists every tenant when the role can list them", async () => {
    meMock.mockResolvedValue(me({ "tenants:list": true }));
    listMock.mockResolvedValue({ tenants: [acme, beta], pagination: page });
    await loadSession();
    await loadTenants();
    expect(getMock).not.toHaveBeenCalled();
    expect(tenantStore.choices).toEqual(["acme", "beta"]);
    expect(tenantStore.activeId).toBe("acme");
    expect(tenantStore.sealState).toBe("unsealed");
  });

  it("reads the home tenant alone when the role cannot list tenants", async () => {
    meMock.mockResolvedValue(me({}, "beta"));
    getMock.mockResolvedValue({ tenant: beta });
    await loadSession();
    await loadTenants();
    expect(listMock).not.toHaveBeenCalled();
    expect(getMock).toHaveBeenCalledWith("beta");
    expect(tenantStore.choices).toEqual(["beta"]);
    expect(tenantStore.sealState).toBe("sealed");
  });

  it("leaves the barrier state unknown when the read is refused", async () => {
    meMock.mockResolvedValue(me({}));
    getMock.mockRejectedValue(new Error("forbidden"));
    await loadSession();
    await loadTenants();
    expect(tenantStore.activeId).toBe("acme");
    expect(tenantStore.sealState).toBe("unknown");
  });

  it("switches only to a tenant on offer and keeps the choice across loads", async () => {
    meMock.mockResolvedValue(me({ "tenants:list": true }));
    listMock.mockResolvedValue({ tenants: [acme, beta], pagination: page });
    await loadSession();
    await loadTenants();
    switchTenant("nope");
    expect(tenantStore.activeId).toBe("acme");
    switchTenant("beta");
    expect(tenantStore.activeId).toBe("beta");
    expect(tenantStore.sealState).toBe("sealed");
    await loadTenants();
    expect(tenantStore.activeId).toBe("beta");
  });
});

describe("top bar", () => {
  it("switching tenant turns the seal mark to the chosen tenant's state", async () => {
    meMock.mockResolvedValue(me({ "tenants:list": true }));
    listMock.mockResolvedValue({ tenants: [acme, beta], pagination: page });
    await loadSession();
    render(AppShell, { props: { children: childrenSnippet } });
    const select = await screen.findByRole("combobox", { name: "Tenant" });
    await waitFor(() => expect(screen.getByTestId("seal-mark").getAttribute("data-seal")).toBe("unsealed"));
    await fireEvent.change(select, { target: { value: "beta" } });
    await waitFor(() => expect(screen.getByTestId("seal-mark").getAttribute("data-seal")).toBe("sealed"));
    expect(screen.getByRole("img", { name: "Barrier sealed" })).toBeInTheDocument();
  });

  it("shows a single tenant as text, with no select", async () => {
    meMock.mockResolvedValue(me({}));
    getMock.mockResolvedValue({ tenant: acme });
    await loadSession();
    render(AppShell, { props: { children: childrenSnippet } });
    await waitFor(() => expect(screen.getByTestId("tenant-switcher").textContent).toContain("Acme (acme)"));
    expect(screen.queryByRole("combobox", { name: "Tenant" })).toBeNull();
  });
});

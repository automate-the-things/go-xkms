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

import { describe, it, expect } from "vitest";
import {
  action,
  detailPath,
  parseDetailPath,
  pickTab,
  isSystemTenant,
  tenantAction,
  tenantReadPermission,
  tenantTabs,
  userTabs,
  type CanFn,
  type TenantScope,
} from "../src/lib/access.ts";
import { parseHash } from "../src/stores/router.svelte.ts";

function canFrom(perms: string[]): CanFn {
  return (r, a) => perms.includes(`${r}:${a}`);
}
const caps = (names: string[]) => (n: string) => names.includes(n);

describe("userTabs", () => {
  it("opens every tab to a role with users:read", () => {
    const tabs = userTabs(canFrom(["users:read"]), caps([]));
    expect(tabs.map((t) => t.id)).toEqual(["profile", "roles", "passkeys", "bindings"]);
    expect(tabs.every((t) => t.enabled)).toBe(true);
  });

  it("disables every tab with the reason for a role without users:read", () => {
    const tabs = userTabs(canFrom(["users:list"]), caps([]));
    expect(tabs.every((t) => !t.enabled)).toBe(true);
    expect(tabs[0]?.reason).toBe("Your role lacks users:read.");
  });
});

describe("tenantTabs", () => {
  const sys: TenantScope = { sessionTenant: "system", target: "t-1" };
  const own: TenantScope = { sessionTenant: "t-1", target: "t-1" };
  const other: TenantScope = { sessionTenant: "t-1", target: "t-2" };

  it("opens all four tabs to a system operator with tenants:read and tenants:read:cross", () => {
    const tabs = tenantTabs(canFrom(["tenants:read", "tenants:read:cross"]), caps(["tenants", "tpm_policies"]), sys);
    expect(tabs.map((t) => [t.id, t.enabled])).toEqual([
      ["overview", true],
      ["quotas", true],
      ["entitlements", true],
      ["tpm", true],
    ]);
  });

  it("opens another tenant's detail to tenants:read:cross without tenants:read", () => {
    const tabs = tenantTabs(canFrom(["tenants:read:cross"]), caps(["tenants", "tpm_policies"]), sys);
    expect(tabs.filter((t) => t.enabled).map((t) => t.id)).toEqual(["overview", "quotas", "entitlements"]);
    expect(tabs.find((t) => t.id === "tpm")?.reason).toBe("Your role lacks tenants:read.");
  });

  it("refuses another tenant's detail to tenants:read alone, as TenantGate does", () => {
    const tabs = tenantTabs(canFrom(["tenants:read"]), caps(["tenants"]), other);
    const overview = tabs.find((t) => t.id === "overview");
    expect(overview?.enabled).toBe(false);
    expect(overview?.reason).toBe("Your role lacks tenants:read:cross.");
    const sysTabs = tenantTabs(canFrom(["tenants:read"]), caps(["tenants"]), sys);
    expect(sysTabs.find((t) => t.id === "overview")?.enabled).toBe(false);
  });

  it("opens the caller's own tenant to tenants:read and refuses it to tenants:read:cross alone", () => {
    const tabs = tenantTabs(canFrom(["tenants:read"]), caps(["tenants"]), own);
    expect(tabs.filter((t) => t.enabled).map((t) => t.id)).toEqual(["overview", "quotas", "entitlements"]);
    const crossOnly = tenantTabs(canFrom(["tenants:read:cross"]), caps(["tenants"]), own);
    expect(crossOnly.find((t) => t.id === "overview")?.reason).toBe("Your role lacks tenants:read.");
  });

  it("disables the TPM tab for a tenant-scoped caller, even on its own tenant", () => {
    for (const scope of [own, other]) {
      const tabs = tenantTabs(
        canFrom(["tenants:read", "tenants:read:cross"]),
        caps(["tenants", "tpm_policies"]),
        scope,
      );
      const tpm = tabs.find((t) => t.id === "tpm");
      expect(tpm?.enabled).toBe(false);
      expect(tpm?.reason).toBe("Only a system-tenant identity can read a tenant's TPM mode.");
    }
  });

  it("treats a session without a tenant as the system tenant", () => {
    expect(isSystemTenant(undefined)).toBe(true);
    expect(isSystemTenant("")).toBe(true);
    expect(isSystemTenant("system")).toBe(true);
    expect(isSystemTenant("t-1")).toBe(false);
    const tabs = tenantTabs(canFrom(["tenants:read"]), caps(["tpm_policies"]), { sessionTenant: undefined, target: "t-1" });
    expect(tabs.find((t) => t.id === "tpm")?.enabled).toBe(true);
  });

  it("picks the read permission the way TenantGate does", () => {
    expect(tenantReadPermission(own)).toEqual({ resource: "tenants", action: "read" });
    expect(tenantReadPermission(other)).toEqual({ resource: "tenants", action: "read:cross" });
    expect(tenantReadPermission(sys)).toEqual({ resource: "tenants", action: "read:cross" });
  });

  it("disables the TPM tab, with the reason, on a server without tpm_policies", () => {
    // /auth/me reports tpm_policies (capabilityFlags), never a bare tpm flag.
    const tabs = tenantTabs(canFrom(["tenants:read", "tenants:read:cross"]), caps(["tenants", "tpm"]), sys);
    const tpm = tabs.find((t) => t.id === "tpm");
    expect(tpm?.enabled).toBe(false);
    expect(tpm?.reason).toBe("This server does not offer tpm_policies.");
    expect(tabs.filter((t) => t.enabled).map((t) => t.id)).toEqual(["overview", "quotas", "entitlements"]);
  });

  it("disables every tab for a role without a tenant read permission", () => {
    const tabs = tenantTabs(canFrom([]), caps(["tenants", "tpm_policies"]), own);
    expect(tabs.every((t) => !t.enabled)).toBe(true);
    expect(tabs[0]?.reason).toBe("Your role lacks tenants:read.");
  });

  it("puts the missing capability before the missing permission", () => {
    const tabs = tenantTabs(canFrom([]), caps([]), sys);
    expect(tabs[0]?.reason).toBe("This server does not offer tenants.");
  });
});

describe("pickTab", () => {
  const sys: TenantScope = { sessionTenant: "system", target: "t-1" };
  const tabs = tenantTabs(canFrom(["tenants:read:cross"]), caps(["tenants"]), sys);

  it("keeps a requested tab the role may open", () => {
    expect(pickTab(tabs, "quotas")).toBe("quotas");
  });

  it("falls back to the first enabled tab for a disabled or unknown request", () => {
    expect(pickTab(tabs, "tpm")).toBe("overview");
    expect(pickTab(tabs, "nope")).toBe("overview");
    expect(pickTab(tabs, undefined)).toBe("overview");
  });

  it("returns undefined when no tab is open", () => {
    expect(pickTab(tenantTabs(canFrom([]), caps(["tenants"]), sys), "overview")).toBeUndefined();
  });
});

describe("tenantAction", () => {
  const sys: TenantScope = { sessionTenant: "system", target: "t-1" };

  it("refuses a TPM mode change to a tenant-scoped caller holding tenants:set_tpm_mode", () => {
    expect(tenantAction(canFrom(["tenants:set_tpm_mode"]), "tpm", { sessionTenant: "t-1", target: "t-1" })).toEqual({
      allowed: false,
      reason: "Only a system-tenant identity can change a tenant's TPM mode.",
    });
  });

  it("gates each tenant write on its own permission, never tenants:update", () => {
    const updateOnly = canFrom(["tenants:update"]);
    expect(tenantAction(updateOnly, "quotas", sys)).toEqual({ allowed: false, reason: "Your role lacks tenants:set_quotas." });
    expect(tenantAction(updateOnly, "entitlements", sys)).toEqual({
      allowed: false,
      reason: "Your role lacks tenants:set_entitlements.",
    });
    expect(tenantAction(updateOnly, "tpm", sys)).toEqual({ allowed: false, reason: "Your role lacks tenants:set_tpm_mode." });
    expect(tenantAction(canFrom(["tenants:set_tpm_mode"]), "tpm", sys)).toEqual({ allowed: true });
  });

  it("allows quota and entitlement saves with their own permission", () => {
    expect(tenantAction(canFrom(["tenants:set_quotas"]), "quotas", sys)).toEqual({ allowed: true });
    expect(tenantAction(canFrom(["tenants:set_entitlements"]), "entitlements", sys)).toEqual({ allowed: true });
  });
});

describe("action", () => {
  it("allows a held permission and refuses a missing one with the reason", () => {
    expect(action(canFrom(["tenants:update"]), "tenants", "update")).toEqual({ allowed: true });
    expect(action(canFrom([]), "tenants", "update")).toEqual({
      allowed: false,
      reason: "Your role lacks tenants:update.",
    });
  });
});

describe("parseDetailPath", () => {
  it("parses a user and a tenant deep link with and without a tab", () => {
    expect(parseDetailPath("/users/alice")).toEqual({ kind: "user", id: "alice" });
    expect(parseDetailPath("/users/alice/passkeys")).toEqual({ kind: "user", id: "alice", tab: "passkeys" });
    expect(parseDetailPath("/tenants/t-1/quotas")).toEqual({ kind: "tenant", id: "t-1", tab: "quotas" });
    expect(parseDetailPath("/tenants/t-1/")).toEqual({ kind: "tenant", id: "t-1" });
  });

  it("decodes an encoded id and drops an unknown tab", () => {
    expect(parseDetailPath("/users/a%40b.example")).toEqual({ kind: "user", id: "a@b.example" });
    expect(parseDetailPath("/tenants/t-1/bogus")).toEqual({ kind: "tenant", id: "t-1" });
    // A user tab name is not a tenant tab.
    expect(parseDetailPath("/tenants/t-1/passkeys")).toEqual({ kind: "tenant", id: "t-1" });
  });

  it("rejects other paths and malformed ids", () => {
    expect(parseDetailPath("/users")).toBeUndefined();
    expect(parseDetailPath("/keys/k1")).toBeUndefined();
    expect(parseDetailPath("/users/a/b/c")).toBeUndefined();
    expect(parseDetailPath("/users/%E0%A4%A")).toBeUndefined();
  });

  it("round-trips through detailPath", () => {
    const r = { kind: "user" as const, id: "a b/c", tab: "roles" };
    expect(parseDetailPath(detailPath(r))).toEqual(r);
  });
});

describe("parseHash detail routes", () => {
  it("routes deep links to the detail views with id and tab params", () => {
    expect(parseHash("#/users/alice/roles")).toMatchObject({
      name: "userDetail",
      params: { id: "alice", tab: "roles" },
    });
    expect(parseHash("#/tenants/t-1")).toMatchObject({ name: "tenantDetail", params: { id: "t-1" } });
    expect(parseHash("#/users")).toMatchObject({ name: "users" });
  });

  it("redirects no path that was never a console route", () => {
    // The console never had separate tenant or user pages: these paths are
    // not routes, so nothing maps them to a detail tab.
    for (const path of [
      "/tenant-quotas/t-1",
      "/tenant-entitlements/t-1",
      "/tenant-tpm/t-1",
      "/tenant-status/t-1",
    ]) {
      const route = parseHash(`#${path}`);
      expect(route.name).toBe("not-found");
      expect(route).not.toHaveProperty("redirect");
    }
  });
});

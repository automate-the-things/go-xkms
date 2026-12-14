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
  legacyRedirect,
  parseDetailPath,
  pickTab,
  tenantAction,
  tenantTabs,
  userTabs,
  type CanFn,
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
  it("opens all four tabs to tenants:read when the server has tenants and tpm", () => {
    const tabs = tenantTabs(canFrom(["tenants:read"]), caps(["tenants", "tpm_policies"]));
    expect(tabs.map((t) => [t.id, t.enabled])).toEqual([
      ["overview", true],
      ["quotas", true],
      ["entitlements", true],
      ["tpm", true],
    ]);
  });

  it("disables the TPM tab, with the reason, on a server without tpm_policies", () => {
    // /auth/me reports tpm_policies (capabilityFlags), never a bare tpm flag.
    const tabs = tenantTabs(canFrom(["tenants:read"]), caps(["tenants", "tpm"]));
    const tpm = tabs.find((t) => t.id === "tpm");
    expect(tpm?.enabled).toBe(false);
    expect(tpm?.reason).toBe("This server does not offer tpm_policies.");
    expect(tabs.filter((t) => t.enabled).map((t) => t.id)).toEqual(["overview", "quotas", "entitlements"]);
  });

  it("disables every tab for a role without tenants:read", () => {
    const tabs = tenantTabs(canFrom([]), caps(["tenants", "tpm_policies"]));
    expect(tabs.every((t) => !t.enabled && t.reason === "Your role lacks tenants:read.")).toBe(true);
  });

  it("puts the missing capability before the missing permission", () => {
    const tabs = tenantTabs(canFrom([]), caps([]));
    expect(tabs[0]?.reason).toBe("This server does not offer tenants.");
  });
});

describe("pickTab", () => {
  const tabs = tenantTabs(canFrom(["tenants:read"]), caps(["tenants"]));

  it("keeps a requested tab the role may open", () => {
    expect(pickTab(tabs, "quotas")).toBe("quotas");
  });

  it("falls back to the first enabled tab for a disabled or unknown request", () => {
    expect(pickTab(tabs, "tpm")).toBe("overview");
    expect(pickTab(tabs, "nope")).toBe("overview");
    expect(pickTab(tabs, undefined)).toBe("overview");
  });

  it("returns undefined when no tab is open", () => {
    expect(pickTab(tenantTabs(canFrom([]), caps(["tenants"])), "overview")).toBeUndefined();
  });
});

describe("tenantAction", () => {
  it("gates each tenant write on its own permission, never tenants:update", () => {
    const updateOnly = canFrom(["tenants:update"]);
    expect(tenantAction(updateOnly, "quotas")).toEqual({ allowed: false, reason: "Your role lacks tenants:set_quotas." });
    expect(tenantAction(updateOnly, "entitlements")).toEqual({
      allowed: false,
      reason: "Your role lacks tenants:set_entitlements.",
    });
    expect(tenantAction(updateOnly, "tpm")).toEqual({ allowed: false, reason: "Your role lacks tenants:set_tpm_mode." });
    expect(tenantAction(canFrom(["tenants:set_tpm_mode"]), "tpm")).toEqual({ allowed: true });
  });

  it("refuses quota and entitlement saves even with the permission: no read gives the current values", () => {
    const q = tenantAction(canFrom(["tenants:set_quotas"]), "quotas");
    expect(q.allowed).toBe(false);
    expect(q.reason).toMatch(/no read of the tenant's current quotas/);
    const e = tenantAction(canFrom(["tenants:set_entitlements"]), "entitlements");
    expect(e.allowed).toBe(false);
    expect(e.reason).toMatch(/no read of the tenant's current entitlements/);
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

describe("legacyRedirect", () => {
  it("sends the separate tenant pages to the matching tab", () => {
    expect(legacyRedirect("/tenant-quotas/t-1")).toBe("/tenants/t-1/quotas");
    expect(legacyRedirect("/tenant-entitlements/t-1")).toBe("/tenants/t-1/entitlements");
    expect(legacyRedirect("/tenant-tpm/t-1")).toBe("/tenants/t-1/tpm");
    expect(legacyRedirect("/tenant-status/t-1")).toBe("/tenants/t-1/overview");
    expect(legacyRedirect("/tenants/t-1/vtpm")).toBe("/tenants/t-1/tpm");
  });

  it("sends the old user pages to the matching tab", () => {
    expect(legacyRedirect("/users/alice/credentials")).toBe("/users/alice/passkeys");
    expect(legacyRedirect("/users/alice/cert-bindings")).toBe("/users/alice/bindings");
  });

  it("leaves current routes and unknown paths alone", () => {
    expect(legacyRedirect("/tenants/t-1/quotas")).toBeUndefined();
    expect(legacyRedirect("/users/alice")).toBeUndefined();
    expect(legacyRedirect("/tenant-quotas")).toBeUndefined();
    expect(legacyRedirect("/constructor/x")).toBeUndefined();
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

  it("marks an old route with the path it moved to", () => {
    expect(parseHash("#/tenant-quotas/t-1")).toMatchObject({
      name: "tenantDetail",
      params: { id: "t-1", tab: "quotas" },
      redirect: "/tenants/t-1/quotas",
    });
  });
});

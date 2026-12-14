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

/**
 * Access place of the console: the tab sets of the user and tenant detail
 * pages, decided from the session's permissions and capabilities, and the
 * deep links that open them. Pure functions so the role rules are unit-tested
 * without rendering a view.
 */

/** A permission check, `${resource}:${action}`, as session.can answers it. */
export type CanFn = (resource: string, action: string) => boolean;
/** A server capability check, as session.hasCapability answers it. */
export type HasCapabilityFn = (name: string) => boolean;

export type UserTabId = "profile" | "roles" | "passkeys" | "bindings";
export type TenantTabId = "overview" | "quotas" | "entitlements" | "tpm";

export interface AccessTab<T extends string> {
  id: T;
  label: string;
  /** False when the role cannot open the tab; `reason` then says why. */
  enabled: boolean;
  reason?: string;
}

interface TabRule<T extends string> {
  id: T;
  label: string;
  resource: string;
  action: string;
  capability?: string;
}

const userTabRules: TabRule<UserTabId>[] = [
  { id: "profile", label: "Profile", resource: "users", action: "read" },
  { id: "roles", label: "Roles", resource: "users", action: "read" },
  { id: "passkeys", label: "Passkeys", resource: "users", action: "read" },
  { id: "bindings", label: "Certificate bindings", resource: "users", action: "read" },
];

const tenantTabRules: TabRule<TenantTabId>[] = [
  { id: "overview", label: "Overview", resource: "tenants", action: "read", capability: "tenants" },
  { id: "quotas", label: "Quotas", resource: "tenants", action: "read", capability: "tenants" },
  { id: "entitlements", label: "Entitlements", resource: "tenants", action: "read", capability: "tenants" },
  { id: "tpm", label: "TPM", resource: "tenants", action: "read", capability: "tpm_policies" },
];

export const USER_TAB_IDS: UserTabId[] = userTabRules.map((r) => r.id);
export const TENANT_TAB_IDS: TenantTabId[] = tenantTabRules.map((r) => r.id);

function decide<T extends string>(
  rules: TabRule<T>[],
  can: CanFn,
  hasCapability: HasCapabilityFn,
): AccessTab<T>[] {
  return rules.map((r) => {
    if (r.capability !== undefined && !hasCapability(r.capability)) {
      return { id: r.id, label: r.label, enabled: false, reason: `This server does not offer ${r.capability}.` };
    }
    if (!can(r.resource, r.action)) {
      return { id: r.id, label: r.label, enabled: false, reason: `Your role lacks ${r.resource}:${r.action}.` };
    }
    return { id: r.id, label: r.label, enabled: true };
  });
}

/** The user detail tabs with each one's state for this role. */
export function userTabs(can: CanFn, hasCapability: HasCapabilityFn): AccessTab<UserTabId>[] {
  return decide(userTabRules, can, hasCapability);
}

/** The tenant detail tabs with each one's state for this role and server. */
export function tenantTabs(can: CanFn, hasCapability: HasCapabilityFn): AccessTab<TenantTabId>[] {
  return decide(tenantTabRules, can, hasCapability);
}

/**
 * The tab to show: the requested one when the role may open it, else the
 * first enabled tab, else undefined (the role can open none).
 */
export function pickTab<T extends string>(tabs: AccessTab<T>[], requested: string | undefined): T | undefined {
  const want = tabs.find((t) => t.id === requested && t.enabled);
  if (want !== undefined) {
    return want.id;
  }
  return tabs.find((t) => t.enabled)?.id;
}

/** An action on a detail page: allowed, or disabled with the reason. */
export interface AccessAction {
  allowed: boolean;
  reason?: string;
}

/** Decide one action from a permission. */
export function action(can: CanFn, resource: string, act: string): AccessAction {
  if (can(resource, act)) {
    return { allowed: true };
  }
  return { allowed: false, reason: `Your role lacks ${resource}:${act}.` };
}

/** A write on the tenant detail page. */
export type TenantActionId = "quotas" | "entitlements" | "tpm";

/**
 * The permission each tenant write needs on the server: PUT
 * /tenants/{id}/quotas, /entitlements and /tpm are gated on these
 * (pkg/api/rest/routes.go), never on tenants:update.
 */
export const tenantActionPermissions: Record<TenantActionId, string> = {
  quotas: "set_quotas",
  entitlements: "set_entitlements",
  tpm: "set_tpm_mode",
};

/**
 * Writes the console cannot offer safely: each PUT replaces every value,
 * and no SDK call reads the tenant's current values to start the edit from.
 */
const tenantActionUnreadable: Partial<Record<TenantActionId, string>> = {
  quotas: "The server offers no read of the tenant's current quotas; saving would replace every quota blind.",
  entitlements:
    "The server offers no read of the tenant's current entitlements; saving would replace every entitlement blind.",
};

/** Whether the role may run a tenant write, and why not. */
export function tenantAction(can: CanFn, which: TenantActionId): AccessAction {
  const byRole = action(can, "tenants", tenantActionPermissions[which]);
  if (!byRole.allowed) {
    return byRole;
  }
  const blind = tenantActionUnreadable[which];
  return blind === undefined ? byRole : { allowed: false, reason: blind };
}

export interface DetailRoute {
  kind: "user" | "tenant";
  id: string;
  tab?: string;
}

function decodeSegment(s: string): string | undefined {
  try {
    const v = decodeURIComponent(s);
    return v === "" ? undefined : v;
  } catch {
    return undefined;
  }
}

/**
 * Parse a detail deep link: /users/<id>[/<tab>] or /tenants/<id>[/<tab>].
 * A tab segment that is not one of the kind's tabs is dropped, so the page
 * opens its first tab. Returns undefined for any other path.
 */
export function parseDetailPath(path: string): DetailRoute | undefined {
  const parts = path.replace(/^\/+/, "").replace(/\/+$/, "").split("/");
  if (parts.length < 2 || parts.length > 3) {
    return undefined;
  }
  const head = parts[0];
  const rawId = parts[1] ?? "";
  const rawTab = parts[2];
  let kind: DetailRoute["kind"];
  let tabs: string[];
  if (head === "users") {
    kind = "user";
    tabs = USER_TAB_IDS;
  } else if (head === "tenants") {
    kind = "tenant";
    tabs = TENANT_TAB_IDS;
  } else {
    return undefined;
  }
  const id = decodeSegment(rawId);
  if (id === undefined) {
    return undefined;
  }
  const route: DetailRoute = { kind, id };
  if (rawTab !== undefined && tabs.includes(rawTab)) {
    route.tab = rawTab;
  }
  return route;
}

/** The hash path of a detail page, the inverse of parseDetailPath. */
export function detailPath(route: DetailRoute): string {
  const head = route.kind === "user" ? "users" : "tenants";
  const base = `/${head}/${encodeURIComponent(route.id)}`;
  return route.tab === undefined ? base : `${base}/${route.tab}`;
}

// The separate per-tenant pages and per-user pages of the old console, each
// mapped to the detail tab that replaces it.
const legacyTenantPages: Record<string, TenantTabId> = {
  "tenant-quotas": "quotas",
  "tenant-entitlements": "entitlements",
  "tenant-tpm": "tpm",
  "tenant-status": "overview",
};

const legacyUserPages: Record<string, UserTabId> = {
  credentials: "passkeys",
  "cert-bindings": "bindings",
};

/**
 * The new path for an old route, or undefined when the path is not an old
 * route. Old routes: /tenant-quotas/<id>, /tenant-entitlements/<id>,
 * /tenant-tpm/<id>, /tenant-status/<id>, /tenants/<id>/vtpm,
 * /users/<id>/credentials and /users/<id>/cert-bindings.
 */
export function legacyRedirect(path: string): string | undefined {
  const parts = path.replace(/^\/+/, "").replace(/\/+$/, "").split("/");
  const [a = "", b = "", c] = parts;
  let route: DetailRoute | undefined;
  const tenantTab = Object.hasOwn(legacyTenantPages, a) ? legacyTenantPages[a] : undefined;
  const userTab = c !== undefined && Object.hasOwn(legacyUserPages, c) ? legacyUserPages[c] : undefined;
  if (parts.length === 2 && tenantTab !== undefined) {
    route = { kind: "tenant", id: b, tab: tenantTab };
  } else if (parts.length === 3 && a === "tenants" && c === "vtpm") {
    route = { kind: "tenant", id: b, tab: "tpm" };
  } else if (parts.length === 3 && a === "users" && userTab !== undefined) {
    route = { kind: "user", id: b, tab: userTab };
  }
  if (route === undefined) {
    return undefined;
  }
  const id = decodeSegment(route.id);
  return id === undefined ? undefined : detailPath({ ...route, id });
}

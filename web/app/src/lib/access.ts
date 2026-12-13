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

/**
 * The session tenant and the tenant a detail page shows. The server decides
 * a tenant read by both (TenantGate, pkg/api/rest/rbac_middleware.go), so the
 * console does too.
 */
export interface TenantScope {
  /** The session identity's tenant (/auth/me tenant_id); absent is "". */
  sessionTenant: string | undefined;
  /** The tenant the page shows. */
  target: string;
}

/** The structurally privileged tenant (qrdbsdk.SystemTenantID). */
export const SYSTEM_TENANT_ID = "system";

/**
 * Whether a session tenant is the system tenant, as qrdbsdk.IsSystemTenant
 * decides it: "system", or no tenant at all.
 */
export function isSystemTenant(tenant: string | undefined): boolean {
  return tenant === undefined || tenant === "" || tenant === SYSTEM_TENANT_ID;
}

/**
 * The permission GET /tenants/{id} needs, as TenantGate picks it: the
 * caller's own tenant needs tenants:read, any other tenant
 * tenants:read:cross (qrdbsdk.PermissionTenantsReadCross).
 */
export function tenantReadPermission(scope: TenantScope): { resource: string; action: string } {
  if ((scope.sessionTenant ?? "") === scope.target) {
    return { resource: "tenants", action: "read" };
  }
  return { resource: "tenants", action: "read:cross" };
}

const userTabRules: TabRule<UserTabId>[] = [
  { id: "profile", label: "Profile", resource: "users", action: "read" },
  { id: "roles", label: "Roles", resource: "users", action: "read" },
  { id: "passkeys", label: "Passkeys", resource: "users", action: "read" },
  { id: "bindings", label: "Certificate bindings", resource: "users", action: "read" },
];

/**
 * The tenant tabs. Overview, Quotas and Entitlements read the tenant
 * (tenantReadPermission). TPM reads GET /tenants/{id}/tpm, gated on
 * tenants:read, which XKMSService.tenantTPMService answers for a
 * system-tenant identity only, whichever tenant it names.
 */
function tenantTabRules(scope: TenantScope): (TabRule<TenantTabId> & { systemOnly?: string })[] {
  const read = tenantReadPermission(scope);
  return [
    { id: "overview", label: "Overview", ...read, capability: "tenants" },
    { id: "quotas", label: "Quotas", ...read, capability: "tenants" },
    { id: "entitlements", label: "Entitlements", ...read, capability: "tenants" },
    {
      id: "tpm",
      label: "TPM",
      resource: "tenants",
      action: "read",
      capability: "tpm_policies",
      systemOnly: "Only a system-tenant identity can read a tenant's TPM mode.",
    },
  ];
}

export const USER_TAB_IDS: UserTabId[] = userTabRules.map((r) => r.id);
export const TENANT_TAB_IDS: TenantTabId[] = ["overview", "quotas", "entitlements", "tpm"];

function decide<T extends string>(
  rules: (TabRule<T> & { systemOnly?: string })[],
  can: CanFn,
  hasCapability: HasCapabilityFn,
  sessionTenant?: string,
): AccessTab<T>[] {
  return rules.map((r) => {
    if (r.capability !== undefined && !hasCapability(r.capability)) {
      return { id: r.id, label: r.label, enabled: false, reason: `This server does not offer ${r.capability}.` };
    }
    if (r.systemOnly !== undefined && !isSystemTenant(sessionTenant)) {
      return { id: r.id, label: r.label, enabled: false, reason: r.systemOnly };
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

/**
 * The tenant detail tabs with each one's state for this role, this session's
 * tenant and the tenant shown, and this server.
 */
export function tenantTabs(
  can: CanFn,
  hasCapability: HasCapabilityFn,
  scope: TenantScope,
): AccessTab<TenantTabId>[] {
  return decide(tenantTabRules(scope), can, hasCapability, scope.sessionTenant);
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
 * Whether the role may run a tenant write, and why not. The quota and
 * entitlement forms add their own reason (nothing changed, a bad value) in
 * lib/tenantLimits.ts. A TPM mode change, like the read, is answered for a
 * system-tenant identity only (XKMSService.tenantTPMService).
 */
export function tenantAction(can: CanFn, which: TenantActionId, scope: TenantScope): AccessAction {
  if (which === "tpm" && !isSystemTenant(scope.sessionTenant)) {
    return { allowed: false, reason: "Only a system-tenant identity can change a tenant's TPM mode." };
  }
  return action(can, "tenants", tenantActionPermissions[which]);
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


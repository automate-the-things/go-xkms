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

import type { RouteName } from "$stores/router.svelte.ts";

/** A single sidebar entry. */
export interface NavItem {
  route: RouteName;
  path: string;
  label: string;
  icon: string;
  /** RBAC gate: hidden unless the session holds resource:action. */
  requires?: { resource: string; action: string };
  /**
   * Alternatives to requires for a view that serves several operations:
   * the item shows when the session holds requires or any one of these.
   * The view gates each control on its own permission.
   */
  anyOf?: { resource: string; action: string }[];
  /** Capability gate: hidden unless the server wired this subsystem. */
  capability?: string;
}

/**
 * itemVisible reports whether an item passes its RBAC gate (requires, or
 * any one of anyOf) and its capability gate.
 */
export function itemVisible(
  item: NavItem,
  can: (resource: string, action: string) => boolean,
  hasCapability: (name: string) => boolean,
): boolean {
  if (item.requires) {
    const gates = [item.requires, ...(item.anyOf ?? [])];
    if (!gates.some((g) => can(g.resource, g.action))) return false;
  }
  if (item.capability && !hasCapability(item.capability)) return false;
  return true;
}

/** One of the eight top-level places of the console. */
export type PlaceId =
  | "overview"
  | "keys"
  | "certificates"
  | "devices"
  | "secrets"
  | "ssh"
  | "access"
  | "system";

export interface NavPlace {
  id: PlaceId;
  label: string;
  icon: string;
  items: NavItem[];
}

// navPlaces is the full navigation model: eight places, each owning its
// routes. Icon names are lucide-svelte component names. requires/capability
// drive hiding; the server remains the enforcement authority.
export const navPlaces: NavPlace[] = [
  {
    id: "overview",
    label: "Overview",
    icon: "LayoutDashboard",
    items: [
      { route: "dashboard", path: "/dashboard", label: "Dashboard", icon: "LayoutDashboard" },
      { route: "trustBundle", path: "/trust/bundle", label: "Trust Bundle", icon: "ShieldCheck" },
      { route: "systemHealth", path: "/system/health", label: "System Health", icon: "Network" },
    ],
  },
  {
    id: "keys",
    label: "Keys",
    icon: "Key",
    items: [
      { route: "frostKeyImport", path: "/frost/import", label: "FROST Key Import", icon: "Snowflake", capability: "frost", requires: { resource: "keys", action: "import" } },
      { route: "keys", path: "/keys", label: "Keys", icon: "Key", requires: { resource: "keys", action: "list" } },
      { route: "keyVersions", path: "/keys/versions", label: "Key Versions", icon: "Split", requires: { resource: "keys", action: "list" } },
      { route: "frost", path: "/frost", label: "FROST", icon: "Snowflake", capability: "frost", requires: { resource: "keys", action: "list" } },
      { route: "seal", path: "/seal", label: "Seal", icon: "Lock", requires: { resource: "keys", action: "encrypt" }, anyOf: [{ resource: "keys", action: "decrypt" }] },
      { route: "keySafety", path: "/keys/safety", label: "Key Safety", icon: "Lock", requires: { resource: "keys", action: "get" }, anyOf: [{ resource: "keys", action: "rotate" }] },
      { route: "otaImageKeys", path: "/keys/ota", label: "OTA Image Keys", icon: "ScrollText", requires: { resource: "keys", action: "create" }, anyOf: [{ resource: "keys", action: "sign" }, { resource: "keys", action: "rotate" }] },
      { route: "cryptoTools", path: "/tools/crypto", label: "Random & Hash", icon: "Sparkles", requires: { resource: "keys", action: "verify" } },
      { route: "keyAccessPolicy", path: "/keys/access-policy", label: "Key Access Policy", icon: "ShieldCheck", requires: { resource: "keys", action: "get" }, anyOf: [{ resource: "keys", action: "rotate" }, { resource: "keys", action: "delete" }] },
      { route: "keyRotationPolicy", path: "/keys/rotation-policy", label: "Rotation Policy", icon: "KeyRound", requires: { resource: "keys", action: "get" }, anyOf: [{ resource: "keys", action: "rotate" }, { resource: "keys", action: "delete" }] },
      { route: "keyMetadata", path: "/keys/metadata", label: "Key Metadata", icon: "Key", requires: { resource: "keys", action: "get" } },
      { route: "keyHmac", path: "/keys/hmac", label: "HMAC", icon: "Fingerprint", requires: { resource: "keys", action: "sign" }, anyOf: [{ resource: "keys", action: "verify" }] },
      { route: "keyRewrap", path: "/keys/rewrap", label: "Rewrap", icon: "Split", requires: { resource: "keys", action: "decrypt" } },
      { route: "wrappedDataKey", path: "/keys/data-keys", label: "Data Keys", icon: "KeyRound", requires: { resource: "keys", action: "encrypt" } },
      { route: "keyBatch", path: "/keys/batch", label: "Batch Crypto", icon: "Lock", requires: { resource: "keys", action: "encrypt" }, anyOf: [{ resource: "keys", action: "decrypt" }] },
      { route: "keyPublicKey", path: "/keys/public-key", label: "Public Keys", icon: "Key", requires: { resource: "keys", action: "get" } },
      { route: "keyLifecycle", path: "/keys/lifecycle", label: "Key Lifecycle", icon: "ShieldCheck", requires: { resource: "keys", action: "rotate" }, anyOf: [{ resource: "keys", action: "delete" }] },
    ],
  },
  {
    id: "certificates",
    label: "Certificates",
    icon: "FileBadge",
    items: [
      { route: "userCertBinding", path: "/users/cert-bindings", label: "Certificate Binding", icon: "FileBadge", requires: { resource: "users", action: "update" } },
      { route: "certificates", path: "/certs", label: "Certificates", icon: "FileBadge", requires: { resource: "certs", action: "list" } },
      { route: "certImport", path: "/certs/import", label: "Import Certificate", icon: "FileBadge", requires: { resource: "certs", action: "enroll" } },
      { route: "ca", path: "/ca", label: "Certificate Authority", icon: "Landmark", capability: "ca" },
      { route: "caTcg", path: "/ca/tcg", label: "TCG Certificates", icon: "Fingerprint", capability: "ca", requires: { resource: "certs", action: "issue" } },
      { route: "trustRoots", path: "/trust/roots", label: "Trust Roots", icon: "Fingerprint", capability: "trust_roots", requires: { resource: "trust_roots", action: "list" } },
      { route: "signingKeys", path: "/attestation/signing-keys", label: "Signing Keys", icon: "KeyRound", requires: { resource: "attestation_signing_keys", action: "list" } },
    ],
  },
  {
    id: "devices",
    label: "Devices",
    icon: "Cpu",
    items: [
      { route: "tpmPolicies", path: "/tpm/policies", label: "TPM Policies", icon: "ShieldCheck", capability: "tpm_policies" },
      { route: "tpmPolicyDetail", path: "/tpm/policies/detail", label: "TPM Policy Detail", icon: "ShieldCheck", capability: "tpm_policies" },
      { route: "tpmKeyPolicy", path: "/tpm/key-policy", label: "TPM Key Policy", icon: "ScrollText", capability: "tpm_policies", requires: { resource: "tpm_policy", action: "get" } },
    ],
  },
  {
    id: "secrets",
    label: "Secrets",
    icon: "Vault",
    items: [
      { route: "passwords", path: "/passwords", label: "Passwords", icon: "Vault", capability: "passwords", requires: { resource: "passwords", action: "read" } },
      { route: "passwordAccessMode", path: "/passwords/access-mode", label: "Password Access Mode", icon: "Lock", capability: "passwords", requires: { resource: "passwords", action: "write" } },
      { route: "platform", path: "/platform", label: "Platform Secrets", icon: "FolderLock", capability: "platform" },
      { route: "platformSecretNames", path: "/platform/secrets", label: "Secret Names", icon: "FolderLock", capability: "platform", requires: { resource: "keys", action: "list" } },
      { route: "oidcCredentials", path: "/oidc/credentials", label: "OIDC Credentials", icon: "LogIn", capability: "oidc_credentials", requires: { resource: "oidc_credentials", action: "list" } },
    ],
  },
  {
    id: "ssh",
    label: "SSH",
    icon: "TerminalSquare",
    items: [
      { route: "ssh", path: "/ssh", label: "SSH", icon: "TerminalSquare", capability: "ssh", requires: { resource: "ssh", action: "read" } },
      { route: "sshTrust", path: "/ssh/trust", label: "SSH Trust", icon: "Fingerprint", capability: "ssh", requires: { resource: "ssh", action: "read" } },
      { route: "sshSign", path: "/ssh/sign", label: "SSH Sign", icon: "TerminalSquare", capability: "ssh", requires: { resource: "ssh", action: "write" } },
      { route: "sshKeyImport", path: "/ssh/import", label: "SSH Key Import", icon: "TerminalSquare", capability: "ssh", requires: { resource: "ssh", action: "write" } },
    ],
  },
  {
    id: "access",
    label: "Access",
    icon: "Users",
    items: [
      { route: "tenantQuotas", path: "/tenants/quotas", label: "Tenant Quotas", icon: "Building2", capability: "tenants", requires: { resource: "tenants", action: "set_quotas" } },
      { route: "users", path: "/users", label: "Users", icon: "Users", requires: { resource: "users", action: "list" } },
      { route: "addPasskey", path: "/account/passkeys", label: "Add Passkey", icon: "Fingerprint", capability: "webauthn" },
      { route: "userDetail", path: "/users/detail", label: "User Detail", icon: "Users", requires: { resource: "users", action: "read" } },
      { route: "tenants", path: "/tenants", label: "Tenants", icon: "Building2", capability: "tenants", requires: { resource: "tenants", action: "list" } },
      { route: "tenantTpm", path: "/tenants/tpm", label: "Tenant TPM", icon: "Server", capability: "tpm_policies", requires: { resource: "tenants", action: "read" } },
      { route: "tenantDetail", path: "/tenants/detail", label: "Tenant Detail", icon: "Building2", capability: "tenants", requires: { resource: "tenants", action: "read" } },
    ],
  },
  {
    id: "system",
    label: "System",
    icon: "Settings",
    items: [
      { route: "backends", path: "/backends", label: "Backends", icon: "Server", requires: { resource: "backends", action: "list" } },
      { route: "backendDiagnostics", path: "/backends/diagnostics", label: "Backend Diagnostics", icon: "Server", requires: { resource: "backends", action: "read" } },
      { route: "pin", path: "/pin", label: "PIN", icon: "KeyRound", requires: { resource: "pin", action: "read" } },
      { route: "pinSetup", path: "/pin/setup", label: "PIN Setup", icon: "KeyRound", requires: { resource: "pin", action: "write" } },
      { route: "piv", path: "/piv", label: "PIV", icon: "CreditCard", requires: { resource: "piv", action: "read" } },
      { route: "pivSlots", path: "/piv/slots", label: "PIV Slots", icon: "FileBadge", requires: { resource: "piv", action: "read" } },
      { route: "bootCredentials", path: "/credentials/boot", label: "Boot Credentials", icon: "KeyRound", requires: { resource: "credentials", action: "strategy" } },
      { route: "bootstrapKeys", path: "/bootstrap/keys", label: "Bootstrap Keys", icon: "Network", requires: { resource: "bootstrap", action: "read" } },
      { route: "settings", path: "/settings", label: "Settings", icon: "Settings" },
      { route: "tenantEntitlements", path: "/tenants/entitlements", label: "Tenant Entitlements", icon: "Building2", capability: "tenants", requires: { resource: "tenants", action: "set_entitlements" } },
    ],
  },
];

// navItems lists every item across the places, in place order.
export const navItems: NavItem[] = navPlaces.flatMap((p) => p.items);

// visiblePlaces returns the places with only their visible items; a place
// with no visible item is dropped.
export function visiblePlaces(
  can: (resource: string, action: string) => boolean,
  hasCapability: (name: string) => boolean,
): NavPlace[] {
  return navPlaces
    .map((p) => ({ ...p, items: p.items.filter((i) => itemVisible(i, can, hasCapability)) }))
    .filter((p) => p.items.length > 0);
}

// activePlace returns the place that owns route, or undefined for a route
// with no place (sign-in, not found).
export function activePlace(route: RouteName): NavPlace | undefined {
  return navPlaces.find((p) => p.items.some((i) => i.route === route));
}

// expandedPlace picks the place whose items the sidebar shows: the one the
// user opened, else the current route's place, else the first visible one.
export function expandedPlace(
  route: RouteName,
  chosen: PlaceId | null,
  places: NavPlace[],
): PlaceId | undefined {
  const ids = places.map((p) => p.id);
  if (chosen && ids.includes(chosen)) return chosen;
  const owner = activePlace(route)?.id;
  if (owner && ids.includes(owner)) return owner;
  return ids[0];
}

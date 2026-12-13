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
  /** Capability gate: hidden unless the server wired this subsystem. */
  capability?: string;
}

/**
 * itemVisible reports whether an item passes its RBAC gate and its
 * capability gate.
 */
export function itemVisible(
  item: NavItem,
  can: (resource: string, action: string) => boolean,
  hasCapability: (name: string) => boolean,
): boolean {
  if (item.requires && !can(item.requires.resource, item.requires.action)) return false;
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
    ],
  },
  {
    id: "keys",
    label: "Keys",
    icon: "Key",
    items: [
      { route: "keys", path: "/keys", label: "Keys", icon: "Key", requires: { resource: "keys", action: "list" } },
      { route: "keyImport", path: "/import", label: "Import", icon: "Upload", requires: { resource: "keys", action: "import" } },
      { route: "frost", path: "/frost", label: "FROST", icon: "Snowflake", capability: "frost", requires: { resource: "keys", action: "list" } },
      { route: "keyTools", path: "/key-tools", label: "Random and hash", icon: "Sparkles", requires: { resource: "keys", action: "verify" } },
      { route: "keySafety", path: "/key-safety", label: "Key safety", icon: "ShieldCheck", requires: { resource: "keys", action: "get" } },
      { route: "signingKeys", path: "/signing-keys", label: "Image signing keys", icon: "ScrollText", requires: { resource: "attestation_signing_keys", action: "list" } },
      { route: "signServer", path: "/sign-server", label: "Sign server", icon: "TerminalSquare", requires: { resource: "keys", action: "list" } },
    ],
  },
  {
    id: "certificates",
    label: "Certificates",
    icon: "FileBadge",
    items: [
      { route: "certificates", path: "/certs", label: "Certificates", icon: "FileBadge", requires: { resource: "certs", action: "list" } },
      { route: "ca", path: "/ca", label: "Certificate Authority", icon: "Landmark", capability: "ca" },
    ],
  },
  {
    id: "devices",
    label: "Devices",
    icon: "Cpu",
    items: [
      { route: "tpmPolicies", path: "/tpm/policies", label: "TPM Policies", icon: "ShieldCheck", capability: "tpm_policies" },
    ],
  },
  {
    id: "secrets",
    label: "Secrets",
    icon: "Vault",
    items: [
      { route: "passwords", path: "/passwords", label: "Passwords", icon: "Vault", capability: "passwords", requires: { resource: "passwords", action: "read" } },
      { route: "platform", path: "/platform", label: "Platform Secrets", icon: "FolderLock", capability: "platform" },
      { route: "oidcCredentials", path: "/oidc/credentials", label: "OIDC Credentials", icon: "LogIn", capability: "oidc_credentials", requires: { resource: "oidc_credentials", action: "list" } },
    ],
  },
  {
    id: "ssh",
    label: "SSH",
    icon: "TerminalSquare",
    items: [
      { route: "ssh", path: "/ssh", label: "SSH", icon: "TerminalSquare", capability: "ssh", requires: { resource: "ssh", action: "read" } },
    ],
  },
  {
    id: "access",
    label: "Access",
    icon: "Users",
    items: [
      { route: "users", path: "/users", label: "Users", icon: "Users", requires: { resource: "users", action: "list" } },
      { route: "tenants", path: "/tenants", label: "Tenants", icon: "Building2", capability: "tenants", requires: { resource: "tenants", action: "list" } },
    ],
  },
  {
    id: "system",
    label: "System",
    icon: "Settings",
    items: [
      { route: "backends", path: "/backends", label: "Backends", icon: "Server", requires: { resource: "backends", action: "list" } },
      { route: "pin", path: "/pin", label: "PIN", icon: "KeyRound", requires: { resource: "pin", action: "read" } },
      { route: "piv", path: "/piv", label: "PIV", icon: "CreditCard", requires: { resource: "piv", action: "read" } },
      { route: "settings", path: "/settings", label: "Settings", icon: "Settings" },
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

// routeRequirement returns the permission a route's nav item requires, or
// undefined for a route with no gate.
export function routeRequirement(route: RouteName): { resource: string; action: string } | undefined {
  return navItems.find((i) => i.route === route)?.requires;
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

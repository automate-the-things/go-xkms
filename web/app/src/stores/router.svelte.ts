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
 * Minimal hash-based SPA router. Parses window.location.hash into a reactive
 * route object with no external dependency, so one bundle works identically
 * when served at /ui/ (daemon) or / (Wails desktop).
 */

import { parseDetailPath } from "$lib/access.ts";
import { parseKeyDetailPath } from "../lib/keyDetailTabs.ts";

export type RouteName =
  | "userCertBinding"
  | "dashboard"
  | "trustBundle"
  | "login"
  | "tenantEntitlements"
  | "register"
  | "invite"
  | "platformSecretNames"
  | "backends"
  | "sshKeyImport"
  | "keys"
  | "keyVersions"
  | "certificates"
  | "certImport"
  | "ca"
  | "caTcg"
  | "tenants"
  | "tenantTpm"
  | "pin"
  | "pinSetup"
  | "piv"
  | "pivSlots"
  | "ssh"
  | "sshTrust"
  | "passwords"
  | "passwordAccessMode"
  | "oidcCredentials"
  | "platform"
  | "systemHealth"
  | "bootCredentials"
  | "tpmPolicies"
  | "seal"
  | "tpmKeyPolicy"
  | "users"
  | "addPasskey"
  | "frost"
  | "tenantQuotas"
  | "keySafety"
  | "otaImageKeys"
  | "cryptoTools"
  | "trustRoots"
  | "keyAccessPolicy"
  | "keyRotationPolicy"
  | "keyMetadata"
  | "backendDiagnostics"
  | "keyHmac"
  | "bootstrapKeys"
  | "keyRewrap"
  | "wrappedDataKey"
  | "keyBatch"
  | "sshSign"
  | "tenantDetail"
  | "keyPublicKey"
  | "keyLifecycle"
  | "userDetail"
  | "tpmPolicyDetail"
  | "signingKeys"
  | "settings"
  | "frostKeyImport"
  | "not-found";

export interface Route {
  name: RouteName;
  params: Record<string, string>;
  hash: string;
  /** The canonical path an old route moved to; the router replaces the hash with it. */
  redirect?: string;
}

// staticRoutes maps an exact hash path to a route name. The key detail
// routes, /keys/<id>[/<tab>[/<op>]], are matched by parseKeyDetailPath.
export const staticRoutes: Record<string, RouteName> = {
  "/": "dashboard",
  "/dashboard": "dashboard",
  "/trust/bundle": "trustBundle",
  "/login": "login",
  "/tenants/entitlements": "tenantEntitlements",
  "/register": "register",
  "/users/cert-bindings": "userCertBinding",
  "/backends": "backends",
  "/ssh/import": "sshKeyImport",
  "/keys": "keys",
  "/keys/versions": "keyVersions",
  "/certs": "certificates",
  "/frost/import": "frostKeyImport",
  "/certificates": "certificates",
  "/certs/import": "certImport",
  "/ca": "ca",
  "/ca/tcg": "caTcg",
  "/tenants": "tenants",
  "/tenants/tpm": "tenantTpm",
  "/pin": "pin",
  "/pin/setup": "pinSetup",
  "/piv": "piv",
  "/piv/slots": "pivSlots",
  "/ssh": "ssh",
  "/ssh/trust": "sshTrust",
  "/passwords": "passwords",
  "/passwords/access-mode": "passwordAccessMode",
  "/oidc/credentials": "oidcCredentials",
  "/platform": "platform",
  "/system/health": "systemHealth",
  "/credentials/boot": "bootCredentials",
  "/tpm/policies": "tpmPolicies",
  "/seal": "seal",
  "/tpm/key-policy": "tpmKeyPolicy",
  "/users": "users",
  "/account/passkeys": "addPasskey",
  "/frost": "frost",
  "/tenants/quotas": "tenantQuotas",
  "/keys/safety": "keySafety",
  "/keys/ota": "otaImageKeys",
  "/tools/crypto": "cryptoTools",
  "/trust/roots": "trustRoots",
  "/keys/access-policy": "keyAccessPolicy",
  "/keys/rotation-policy": "keyRotationPolicy",
  "/keys/metadata": "keyMetadata",
  "/backends/diagnostics": "backendDiagnostics",
  "/keys/hmac": "keyHmac",
  "/bootstrap/keys": "bootstrapKeys",
  "/keys/rewrap": "keyRewrap",
  "/keys/data-keys": "wrappedDataKey",
  "/keys/batch": "keyBatch",
  "/ssh/sign": "sshSign",
  "/keys/public-key": "keyPublicKey",
  "/keys/lifecycle": "keyLifecycle",
  "/tpm/policies/detail": "tpmPolicyDetail",
  "/signing-keys": "signingKeys",
  "/settings": "settings",
  "/platform/secrets": "platformSecretNames",
};

export function parseHash(hash: string): Route {
  const path = hash.replace(/^#/, "") || "/";
  const name = staticRoutes[path];
  if (name !== undefined) {
    return { name, params: {}, hash };
  }
  // Invite links built by servicer_invite.go buildInviteURL:
  // /#/invite/<PathEscape(tenant)>/<PathEscape(token)>.
  const invite = /^\/invite\/([^/]+)\/([^/]+)$/.exec(path);
  if (invite) {
    try {
      return {
        name: "invite",
        params: {
          tenant: decodeURIComponent(invite[1] ?? ""),
          token: decodeURIComponent(invite[2] ?? ""),
        },
        hash,
      };
    } catch {
      return { name: "not-found", params: {}, hash };
    }
  }
  const detail = parseDetailPath(path);
  if (detail !== undefined) {
    const params: Record<string, string> = { id: detail.id };
    if (detail.tab !== undefined) {
      params.tab = detail.tab;
    }
    return { name: detail.kind === "user" ? "userDetail" : "tenantDetail", params, hash };
  }
  // Certificate detail: /#/certs/<id> or /#/certs/<id>/<tab>, with an optional
  // ?backend=<id> naming the backend that holds the certificate.
  const cert = /^\/certs\/([^/?]+)(?:\/(overview|chain|export))?(?:\?backend=([^&]+))?$/.exec(path);
  if (cert) {
    try {
      const params: Record<string, string> = { id: decodeURIComponent(cert[1] ?? "") };
      if (cert[2]) params.tab = cert[2];
      if (cert[3]) params.backend = decodeURIComponent(cert[3]);
      return { name: "certificates", params, hash };
    } catch {
      return { name: "not-found", params: {}, hash };
    }
  }
  const kd = parseKeyDetailPath(path);
  if (kd !== null) {
    const params: Record<string, string> = { key: kd.key, tab: kd.tab };
    if (kd.op !== undefined) params.op = kd.op;
    if (kd.redirect !== undefined) return { name: "keys", params, hash: `#${kd.redirect}`, redirect: kd.redirect };
    return { name: "keys", params, hash };
  }
  return { name: "not-found", params: {}, hash };
}

function apply(next: Route): void {
  _name = next.name;
  _params = next.params;
  _hash = next.hash;
}

/**
 * replaceRedirect swaps an old route's hash for its canonical one in place,
 * so the history keeps one entry and old links keep working.
 */
function replaceRedirect(route: Route): void {
  if (route.redirect === undefined || typeof window === "undefined") return;
  window.history.replaceState(window.history.state, "", route.hash);
}

// Reactive routerStore uses the module-scope `let x = $state(...)` + getter
// pattern. This is the cross-module reactivity shape that reliably propagates
// template updates in Svelte 5.55 — exporting a `$state` proxy directly does
// not re-render consumers in other modules.
const initial = parseHash(
  typeof window !== "undefined" ? window.location.hash : "#/dashboard",
);
replaceRedirect(initial);
let _name = $state<RouteName>(initial.name);
let _params = $state<Record<string, string>>(initial.params);
let _hash = $state<string>(initial.hash);

export const routerStore = {
  get name(): RouteName {
    return _name;
  },
  get params(): Record<string, string> {
    return _params;
  },
  get hash(): string {
    return _hash;
  },
};

if (typeof window !== "undefined") {
  window.addEventListener("hashchange", () => {
    const next = parseHash(window.location.hash);
    replaceRedirect(next);
    apply(next);
  });
}

/** Navigate to a hash path, e.g. navigateTo('/backends'). */
export function navigateTo(path: string): void {
  const hash = path.startsWith("#") ? path : `#${path}`;
  if (typeof window !== "undefined") {
    window.location.hash = hash;
  }
}

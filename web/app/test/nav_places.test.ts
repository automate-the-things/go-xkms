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
import { navPlaces, visiblePlaces, activePlace, expandedPlace } from "../src/lib/nav.ts";
import { staticRoutes, type RouteName } from "../src/stores/router.svelte.ts";

// Routes reachable before sign-in or as a fallback have no place.
const placeless: RouteName[] = ["login", "register", "not-found"];

const none = () => false;
const all = () => true;

describe("navPlaces", () => {
  it("has the eight places in order", () => {
    expect(navPlaces.map((p) => p.label)).toEqual([
      "Overview", "Keys", "Certificates", "Devices", "Secrets", "SSH", "Access", "System",
    ]);
    for (const p of navPlaces) {
      expect(p.icon.length).toBeGreaterThan(0);
      expect(p.items.length).toBeGreaterThan(0);
    }
  });

  it("puts every routed RouteName in exactly one place", () => {
    const routed = new Set(Object.values(staticRoutes).filter((r) => !placeless.includes(r)));
    for (const route of routed) {
      const owners = navPlaces.filter((p) => p.items.some((i) => i.route === route));
      expect(owners.map((p) => p.id), route).toHaveLength(1);
    }
    const listed = navPlaces.flatMap((p) => p.items.map((i) => i.route));
    expect(new Set(listed).size).toBe(listed.length);
    for (const r of listed) expect(routed.has(r), r).toBe(true);
  });

  it("places routes per the placement table", () => {
    const placeOf = (r: RouteName) => activePlace(r)?.id;
    expect(placeOf("dashboard")).toBe("overview");
    expect(placeOf("keys")).toBe("keys");
    expect(placeOf("frost")).toBe("keys");
    expect(placeOf("certificates")).toBe("certificates");
    expect(placeOf("ca")).toBe("certificates");
    expect(placeOf("tpmPolicies")).toBe("devices");
    expect(placeOf("passwords")).toBe("secrets");
    expect(placeOf("platform")).toBe("secrets");
    expect(placeOf("oidcCredentials")).toBe("secrets");
    expect(placeOf("ssh")).toBe("ssh");
    expect(placeOf("users")).toBe("access");
    expect(placeOf("tenants")).toBe("access");
    expect(placeOf("backends")).toBe("system");
    expect(placeOf("pin")).toBe("system");
    expect(placeOf("piv")).toBe("system");
    expect(placeOf("settings")).toBe("system");
    expect(placeOf("login")).toBeUndefined();
  });
});

describe("visiblePlaces", () => {
  it("shows every place to a role that can do everything with every capability", () => {
    expect(visiblePlaces(all, all).map((p) => p.id)).toEqual(navPlaces.map((p) => p.id));
  });

  it("hides a place where the role can list nothing", () => {
    const keysOnly = (r: string, a: string) => r === "keys" && a === "list";
    const ids = visiblePlaces(keysOnly, none).map((p) => p.id);
    expect(ids).toContain("keys");
    expect(ids).not.toContain("ssh");
    expect(ids).not.toContain("certificates");
    const keys = visiblePlaces(keysOnly, none).find((p) => p.id === "keys")!;
    expect(keys.items.map((i) => i.route)).toContain("keys");
    const system = visiblePlaces(keysOnly, none).find((p) => p.id === "system")!;
    expect(system.items.map((i) => i.route)).toEqual(["settings"]);
  });

  it("hides capability-gated items when the capability is off", () => {
    const ids = visiblePlaces(all, none).map((p) => p.id);
    expect(ids).not.toContain("ssh");
    expect(ids).not.toContain("devices");
    const keys = visiblePlaces(all, none).find((p) => p.id === "keys")!;
    expect(keys.items.map((i) => i.route)).not.toContain("frost");
    expect(keys.items.map((i) => i.route)).toContain("keys");
  });
});

describe("expandedPlace", () => {
  const places = visiblePlaces(all, all);

  it("expands the place that owns the current route", () => {
    expect(expandedPlace("frost", null, places)).toBe("keys");
    expect(expandedPlace("tenants", null, places)).toBe("access");
  });

  it("a place the user opened wins over the route's place", () => {
    expect(expandedPlace("frost", "ssh", places)).toBe("ssh");
  });

  it("falls back to the route's place when the opened place is not visible", () => {
    const noSsh = places.filter((p) => p.id !== "ssh");
    expect(expandedPlace("frost", "ssh", noSsh)).toBe("keys");
  });

  it("falls back to the first visible place for a route with no place", () => {
    expect(expandedPlace("not-found", null, places)).toBe("overview");
    expect(expandedPlace("not-found", null, [])).toBeUndefined();
  });
});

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

// The Keys place's random and hash tools and key safety report, over the
// existing /random, /hash and /safety/report REST routes.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, within } from "@testing-library/svelte";

const request = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ http: { request } }),
  resetSDKClient: () => {},
}));

import KeyToolsView from "../src/views/KeyToolsView.svelte";
import KeySafetyView from "../src/views/KeySafetyView.svelte";
import { activePlace, navPlaces } from "../src/lib/nav.ts";
import { parseHash } from "../src/stores/router.svelte.ts";

beforeEach(() => {
  request.mockReset();
});

function navItem(route: string) {
  return navPlaces.flatMap((p) => p.items).find((i) => i.route === route);
}

describe("key tools in the Keys place", () => {
  it("lists random and hash, then key safety, after FROST", () => {
    const labels = navPlaces.find((p) => p.id === "keys")?.items.map((i) => i.label) ?? [];
    expect(labels.indexOf("Random and hash")).toBe(labels.indexOf("FROST") + 1);
    expect(labels.indexOf("Key safety")).toBe(labels.indexOf("FROST") + 2);
  });

  it("routes #/key-tools gated on the permission /random and /hash check", () => {
    expect(parseHash("#/key-tools").name).toBe("keyTools");
    expect(activePlace("keyTools")?.id).toBe("keys");
    expect(navItem("keyTools")?.requires).toEqual({ resource: "keys", action: "verify" });
  });

  it("routes #/key-safety gated on the permission /safety/report checks", () => {
    expect(parseHash("#/key-safety").name).toBe("keySafety");
    expect(activePlace("keySafety")?.id).toBe("keys");
    expect(navItem("keySafety")?.requires).toEqual({ resource: "keys", action: "get" });
  });
});

describe("KeyToolsView", () => {
  it("generates random bytes of the asked length", async () => {
    request.mockResolvedValue({ random: "UkFORA==" });
    render(KeyToolsView);
    await fireEvent.input(screen.getByLabelText("Length (bytes)"), { target: { value: "16" } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate random bytes" }));
    expect(await screen.findByText("UkFORA==")).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/random", { body: { length: 16 } });
  });

  it("refuses a length outside 1 to 1024 without calling the server", async () => {
    render(KeyToolsView);
    await fireEvent.input(screen.getByLabelText("Length (bytes)"), { target: { value: "0" } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate random bytes" }));
    expect(await screen.findByText("Length must be 1 to 1024 bytes.")).toBeInTheDocument();
    expect(request).not.toHaveBeenCalled();
  });

  it("hashes text with the chosen hash", async () => {
    request.mockResolvedValue({ digest: "RElHRVNU", hash: "sha512" });
    render(KeyToolsView);
    await fireEvent.input(screen.getByLabelText("Data"), { target: { value: "hello" } });
    await fireEvent.change(screen.getByLabelText("Hash"), { target: { value: "sha512" } });
    await fireEvent.click(screen.getByRole("button", { name: "Hash" }));
    expect(await screen.findByText("RElHRVNU")).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/hash", { body: { data: btoa("hello"), hash: "sha512" } });
  });
});

describe("KeySafetyView", () => {
  it("shows each limited key's usage and the keyring's live data-key versions apart", async () => {
    // The shape the service returns: items are only keys with a usage limit
    // (path backend/key ID, status empty below warning); total_deks counts
    // live keyring versions, which have no limit, so the DEK levels stay 0.
    request.mockResolvedValue({
      all_items: [
        { type: "key", path: "vault/aes-1", usage_percent: 91.5, status: "critical", operations_used: 915, bytes_used: 0, max_operations: 1000 },
        { type: "key", path: "vault/aes-2", usage_percent: 12, status: "", operations_used: 0, bytes_used: 4096, max_bytes: 32768 },
      ],
      total_keys: 2,
      total_deks: 3,
      keys_at_warning: 0,
      keys_at_critical: 1,
      deks_at_warning: 0,
      deks_at_critical: 0,
      timestamp: 1797033600,
    });
    render(KeySafetyView);
    const row = (await screen.findByText("vault/aes-1")).closest("tr")!;
    expect(within(row).getByText("critical")).toBeInTheDocument();
    expect(within(row).getByText("91.5%")).toBeInTheDocument();
    expect(within(row).getByText("915 / 1000")).toBeInTheDocument();
    const quiet = screen.getByText("vault/aes-2").closest("tr")!;
    expect(within(quiet).getByText("ok")).toBeInTheDocument();
    expect(within(quiet).getByText("4096 / 32768")).toBeInTheDocument();
    expect(screen.getByText(/2 keys carry a usage limit: 0 at warning, 1 at critical or over/)).toBeInTheDocument();
    expect(screen.getByText(/3 live data-key versions in the tenant keyring/)).toBeInTheDocument();
    expect(screen.queryByText(/data keys? tracked/)).toBeNull();
    expect(request).toHaveBeenCalledWith("GET", "/api/v1/safety/report");
  });

  it("says when no key carries a usage limit", async () => {
    request.mockResolvedValue({
      all_items: [], total_keys: 0, total_deks: 0, keys_at_warning: 0, keys_at_critical: 0,
      deks_at_warning: 0, deks_at_critical: 0, timestamp: 0,
    });
    render(KeySafetyView);
    expect(await screen.findByText("No key carries a usage limit.")).toBeInTheDocument();
  });

  it("shows a server refusal", async () => {
    request.mockRejectedValue(new Error("key management not ready"));
    render(KeySafetyView);
    expect(await screen.findByText("key management not ready")).toBeInTheDocument();
  });
});

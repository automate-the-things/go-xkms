// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 go-xkms authors
//
// The Import entry of the Keys place (go-xkms#2486): one page that brings
// key material into a backend through the existing import wizard and points
// at the FROST key package import, which lives on the FROST page.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/svelte";

const listBackends = vi.fn();
let frostOn = true;

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ backends: { list: listBackends } }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/session.svelte.ts", () => ({
  can: () => true,
  hasCapability: (name: string) => name === "frost" && frostOn,
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: () => {},
}));

import KeyImportView from "../src/views/KeyImportView.svelte";
import { activePlace, navPlaces } from "../src/lib/nav.ts";
import { parseHash } from "../src/stores/router.svelte.ts";

beforeEach(() => {
  listBackends.mockReset();
  listBackends.mockResolvedValue({ backends: [{ id: "software", type: "software" }] });
  frostOn = true;
});

describe("Import in the Keys place", () => {
  it("lists Keys, Import, FROST, random and hash, key safety, image signing keys and sign server in order", () => {
    const keys = navPlaces.find((p) => p.id === "keys");
    expect(keys?.items.map((i) => i.label)).toEqual([
      "Keys", "Import", "FROST", "Random and hash", "Key safety", "Image signing keys", "Sign server",
    ]);
  });

  it("routes #/import gated on the keys import permission", () => {
    expect(parseHash("#/import").name).toBe("keyImport");
    expect(activePlace("keyImport")?.id).toBe("keys");
    const item = navPlaces.flatMap((p) => p.items).find((i) => i.route === "keyImport");
    expect(item?.path).toBe("/import");
    expect(item?.requires).toEqual({ resource: "keys", action: "import" });
  });
});

describe("KeyImportView", () => {
  it("opens the import wizard", async () => {
    render(KeyImportView);
    expect(screen.queryByRole("dialog")).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "Import key material" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(listBackends).toHaveBeenCalled();
  });

  it("links to the FROST key package import when FROST is on", () => {
    render(KeyImportView);
    expect(screen.getByRole("link", { name: "Import a FROST key package" })).toHaveAttribute("href", "#/frost");
  });

  it("says FROST is off instead of linking to it", () => {
    frostOn = false;
    render(KeyImportView);
    expect(screen.queryByRole("link", { name: "Import a FROST key package" })).toBeNull();
    expect(screen.getByText("FROST is not enabled on this server.")).toBeInTheDocument();
  });
});

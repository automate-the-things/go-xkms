// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 go-xkms authors
//
// The Import entry of the Keys place (go-xkms#2486): one page that brings
// key material into a backend through the existing import wizard and points
// at the FROST key package import, which lives on the FROST page.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";

const listBackends = vi.fn();
let frostOn = true;

const importParams = vi.fn();
const importKey = vi.fn();
let grants: Set<string> | null = null;

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ backends: { list: listBackends }, keys: { importParams, import: importKey } }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => grants === null || grants.has(`${resource}:${action}`),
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
  importParams.mockReset();
  importKey.mockReset();
  listBackends.mockResolvedValue({ backends: [{ id: "software", type: "software" }] });
  frostOn = true;
  grants = null;
  window.location.hash = "#/import";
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

  it("imports with the keys import grant alone: a typed backend, and no redirect to the key list", async () => {
    grants = new Set(["keys:import"]);
    importParams.mockResolvedValue({
      wrapping_public_key_pem: "-----BEGIN PUBLIC KEY-----\nAQID\n-----END PUBLIC KEY-----",
      algorithm: "RSAES_OAEP_SHA_256",
      import_token: "dG9r",
    });
    importKey.mockResolvedValue({});
    render(KeyImportView);
    await fireEvent.click(screen.getByRole("button", { name: "Import key material" }));
    const backend = await screen.findByRole("textbox", { name: "Backend", hidden: true });
    expect(listBackends).not.toHaveBeenCalled();
    await fireEvent.input(backend, { target: { value: "pkcs11" } });
    await fireEvent.input(screen.getByLabelText("Key ID"), { target: { value: "imported" } });
    await fireEvent.click(screen.getByRole("button", { name: "Get wrapping parameters", hidden: true }));
    await waitFor(() => expect(importParams).toHaveBeenCalled());
    expect(importParams.mock.calls[0]?.[0]).toMatchObject({ backend: "pkcs11", key_id: "imported" });
    await fireEvent.click(await screen.findByRole("button", { name: "Continue", hidden: true }));
    await fireEvent.input(screen.getByLabelText("Wrapped key (base64)"), { target: { value: "V1JBUA==" } });
    await fireEvent.click(screen.getByRole("button", { name: "Import key", hidden: true }));
    expect(await screen.findByText(/Key imported\./)).toBeInTheDocument();
    expect(importKey.mock.calls[0]?.[0]).toMatchObject({ backend: "pkcs11", key_id: "imported" });
    expect(window.location.hash).toBe("#/import");
  });

  it("opens the key list after an import when the role can list keys", async () => {
    grants = new Set(["keys:import", "keys:list", "backends:list"]);
    importParams.mockResolvedValue({ wrapping_public_key_pem: "PEM", algorithm: "AES_KEY_WRAP" });
    importKey.mockResolvedValue({});
    render(KeyImportView);
    await fireEvent.click(screen.getByRole("button", { name: "Import key material" }));
    await waitFor(() => expect(listBackends).toHaveBeenCalled());
    await fireEvent.input(screen.getByLabelText("Key ID"), { target: { value: "imported" } });
    await fireEvent.click(screen.getByRole("button", { name: "Get wrapping parameters", hidden: true }));
    await fireEvent.click(await screen.findByRole("button", { name: "Continue", hidden: true }));
    await fireEvent.input(screen.getByLabelText("Wrapped key (base64)"), { target: { value: "V1JBUA==" } });
    await fireEvent.click(screen.getByRole("button", { name: "Import key", hidden: true }));
    await waitFor(() => expect(window.location.hash).toBe("#/keys"));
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

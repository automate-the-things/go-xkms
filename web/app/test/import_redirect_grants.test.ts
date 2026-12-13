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

// After an import the page opens the key list only when the role can load
// it: the list's first request is GET /backends, which needs backends:list,
// and then GET /keys per backend, which needs keys:list.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";

const listBackends = vi.fn();
const importParams = vi.fn();
const importKey = vi.fn();
let grants = new Set<string>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ backends: { list: listBackends }, keys: { importParams, import: importKey } }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => grants.has(`${resource}:${action}`),
  hasCapability: () => false,
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: () => {},
}));

import KeyImportView from "../src/views/KeyImportView.svelte";

beforeEach(() => {
  listBackends.mockReset();
  importParams.mockReset();
  importKey.mockReset();
  importParams.mockResolvedValue({ wrapping_public_key_pem: "PEM", algorithm: "AES_KEY_WRAP" });
  importKey.mockResolvedValue({});
  window.location.hash = "#/import";
});

describe("KeyImportView after an import", () => {
  it("keeps the confirmation on the Import page for a role that lists keys but not backends", async () => {
    grants = new Set(["keys:import", "keys:list"]);
    render(KeyImportView);
    await fireEvent.click(screen.getByRole("button", { name: "Import key material" }));
    const backend = await screen.findByRole("textbox", { name: "Backend", hidden: true });
    await fireEvent.input(backend, { target: { value: "software" } });
    await fireEvent.input(screen.getByLabelText("Key ID"), { target: { value: "imported" } });
    await fireEvent.click(screen.getByRole("button", { name: "Get wrapping parameters", hidden: true }));
    await fireEvent.click(await screen.findByRole("button", { name: "Continue", hidden: true }));
    await fireEvent.input(screen.getByLabelText("Wrapped key (base64)"), { target: { value: "V1JBUA==" } });
    await fireEvent.click(screen.getByRole("button", { name: "Import key", hidden: true }));
    await waitFor(() => expect(importKey).toHaveBeenCalledOnce());
    expect(await screen.findByText(/Key imported\./)).toBeInTheDocument();
    expect(window.location.hash).toBe("#/import");
    expect(listBackends).not.toHaveBeenCalled();
  });
});

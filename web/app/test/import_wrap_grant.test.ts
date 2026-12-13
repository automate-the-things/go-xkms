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

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import type { BackendInfo } from "@go-xkms/sdk";

const backendsList = vi.fn();
const importParams = vi.fn();
const wrap = vi.fn();
const importKey = vi.fn();
const grants = new Set<string>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    backends: { list: backendsList },
    keys: { importParams, wrap, import: importKey },
  }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => grants.has(`${resource}:${action}`),
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: () => {},
}));

import ImportWizard from "../src/components/keys/ImportWizard.svelte";

const backends: BackendInfo[] = [
  { id: "software", type: "software", hardware_backed: false, capabilities: {} as never },
];

beforeEach(() => {
  vi.clearAllMocks();
  grants.clear();
  backendsList.mockResolvedValue({ backends, pagination: {} });
  importParams.mockResolvedValue({
    wrapping_public_key_pem: "-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----",
    algorithm: "RSAES_OAEP_SHA_256",
  });
  importKey.mockResolvedValue({ key_id: "new-key", backend: "software", success: true });
});

async function toStep3(): Promise<void> {
  render(ImportWizard, { props: { onClose: () => {}, onImported: () => {} } });
  await waitFor(() => expect(backendsList).toHaveBeenCalledOnce());
  await fireEvent.input(screen.getByLabelText("Key ID"), { target: { value: "new-key" } });
  await fireEvent.click(screen.getByRole("button", { name: "Get wrapping parameters", hidden: true }));
  await screen.findByText(/BEGIN PUBLIC KEY/);
  await fireEvent.click(screen.getByRole("button", { name: "Continue", hidden: true }));
  await screen.findByLabelText("Wrapped key (base64)");
}

describe("ImportWizard plaintext wrapping and the wrap grant", () => {
  it("asks an import-only role for no plaintext, and still imports a wrapped blob", async () => {
    grants.add("backends:list");
    grants.add("keys:import");
    await toStep3();

    expect(screen.queryByText("Wrap plaintext material here instead")).toBeNull();
    expect(screen.queryByLabelText("Key material (base64)")).toBeNull();
    expect(screen.queryByRole("button", { name: "Wrap material", hidden: true })).toBeNull();

    await fireEvent.input(screen.getByLabelText("Wrapped key (base64)"), { target: { value: "d3JhcHBlZA==" } });
    await fireEvent.click(screen.getByRole("button", { name: "Import key", hidden: true }));
    await waitFor(() => expect(importKey).toHaveBeenCalledOnce());
    expect(wrap).not.toHaveBeenCalled();
  });

  it("offers plaintext wrapping to a role that holds the wrap grant", async () => {
    grants.add("backends:list");
    grants.add("keys:import");
    grants.add("keys:wrap");
    await toStep3();

    expect(screen.getByText("Wrap plaintext material here instead")).toBeInTheDocument();
    expect(screen.getByLabelText("Key material (base64)")).toBeInTheDocument();
  });
});

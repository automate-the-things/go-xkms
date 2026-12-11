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

// FROST import in the Keys place: a participant's key package, handed out by a
// dealer, is imported through the SDK's frost.importKey.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/svelte";
import type {
  AuthMeResponse,
  FrostImportKeyRequest,
  FrostImportKeyResponse,
  FrostKeyPackage,
  FrostListKeysResponse,
} from "@go-xkms/sdk";

const listKeys = vi.fn<() => Promise<FrostListKeysResponse>>();
const importKey = vi.fn<(req: FrostImportKeyRequest) => Promise<FrostImportKeyResponse>>();
const authMe = vi.fn<() => Promise<AuthMeResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    frost: { listKeys, importKey },
    auth: { me: authMe },
  }),
  resetSDKClient: () => {},
}));

const toasts: { kind: string; message: string }[] = [];
vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    toasts.push({ kind, message });
  },
}));

import { clearSession, loadSession } from "../src/stores/session.svelte.ts";
import FrostView from "../src/views/FrostView.svelte";

const pkg: FrostKeyPackage = {
  key_id: "frost-imp",
  algorithm: "ed25519",
  threshold: 2,
  total: 3,
  participant_id: 2,
  participant_name: "bob",
  secret_share: "0011",
  group_public_key: "aabb",
  verification_shares: { "1": "01", "2": "02", "3": "03" },
};

async function withPermissions(perms: Record<string, boolean>): Promise<void> {
  authMe.mockResolvedValue({
    subject: "op-1",
    permissions: perms,
    capabilities: { frost: true },
  } as AuthMeResponse);
  await loadSession();
}

async function openImport(): Promise<HTMLElement> {
  render(FrostView);
  await screen.findByText("No FROST keys.");
  await fireEvent.click(screen.getByRole("button", { name: "Import" }));
  return screen.findByRole("dialog", { hidden: true });
}

beforeEach(() => {
  vi.clearAllMocks();
  toasts.length = 0;
  clearSession();
  listKeys.mockResolvedValue({
    keys: [],
    total: 0,
    pagination: { page: 1, page_size: 50, total: 0, has_more: false },
  });
});

describe("FrostView import", () => {
  it("imports a participant's key package and reloads the list", async () => {
    await withPermissions({ "keys:list": true, "keys:import": true });
    importKey.mockResolvedValue({
      success: true,
      message: "imported",
      key_id: "frost-imp",
      participant_id: 2,
      group_public_key: "aabb",
    });
    const dialog = await openImport();
    await fireEvent.input(within(dialog).getByLabelText("Key package (JSON)"), {
      target: { value: JSON.stringify(pkg) },
    });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Import", hidden: true }));
    await waitFor(() => expect(importKey).toHaveBeenCalledOnce());
    expect(importKey.mock.calls[0]![0]).toEqual({ package: pkg });
    expect(toasts).toContainEqual({
      kind: "success",
      message: 'FROST key "frost-imp" imported as participant 2.',
    });
    expect(listKeys).toHaveBeenCalledTimes(2);
  });

  it("refuses a package that is not JSON or lacks a field, without calling the API", async () => {
    await withPermissions({ "keys:list": true, "keys:import": true });
    const dialog = await openImport();
    const area = within(dialog).getByLabelText("Key package (JSON)");
    const submit = within(dialog).getByRole("button", { name: "Import", hidden: true });

    await fireEvent.input(area, { target: { value: "{not json" } });
    await fireEvent.click(submit);
    expect(await within(dialog).findByText(/not valid JSON/)).toBeInTheDocument();

    const { secret_share: _omit, ...partial } = pkg;
    await fireEvent.input(area, { target: { value: JSON.stringify(partial) } });
    await fireEvent.click(submit);
    expect(await within(dialog).findByText(/missing secret_share/)).toBeInTheDocument();
    expect(importKey).not.toHaveBeenCalled();
  });

  it("drops the pasted secret share when the dialog is cancelled", async () => {
    await withPermissions({ "keys:list": true, "keys:import": true });
    const dialog = await openImport();
    await fireEvent.input(within(dialog).getByLabelText("Key package (JSON)"), {
      target: { value: JSON.stringify(pkg) },
    });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Cancel", hidden: true }));
    await waitFor(() => expect(screen.queryByRole("dialog", { hidden: true })).toBeNull());

    await fireEvent.click(screen.getByRole("button", { name: "Import" }));
    const reopened = await screen.findByRole("dialog", { hidden: true });
    expect(within(reopened).getByLabelText("Key package (JSON)")).toHaveValue("");
    expect(importKey).not.toHaveBeenCalled();
  });

  it("keeps an import failure inside the dialog", async () => {
    await withPermissions({ "keys:list": true, "keys:import": true });
    importKey.mockRejectedValue(new Error("key frost-imp already exists"));
    const dialog = await openImport();
    await fireEvent.input(within(dialog).getByLabelText("Key package (JSON)"), {
      target: { value: JSON.stringify(pkg) },
    });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Import", hidden: true }));
    expect(await within(dialog).findByText("key frost-imp already exists")).toBeInTheDocument();
  });

  it("hides Import from a role without keys:import", async () => {
    await withPermissions({ "keys:list": true, "keys:create": true });
    render(FrostView);
    await screen.findByText("No FROST keys.");
    expect(screen.queryByRole("button", { name: "Import" })).toBeNull();
  });
});

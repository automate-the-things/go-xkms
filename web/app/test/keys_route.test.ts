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
import { render, screen, waitFor } from "@testing-library/svelte";
import type { ListKeysResponse } from "@go-xkms/sdk";

const list = vi.fn<() => Promise<ListKeysResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    backends: { list: async () => ({ backends: [{ id: "soft" }] }) },
    keys: { list },
    tpmPolicies: { list: async () => ({ policies: [] }) } }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/session.svelte.ts", () => ({
  can: () => false,
  hasCapability: () => false,
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));

import KeysView from "../src/views/KeysView.svelte";

function key(id: string) {
  return { key_id: id, key_type: "ecdsa", algorithm: "ES256", backend: "pkcs8" };
}

async function openDetail(): Promise<string | null> {
  const dialog = screen.queryByRole("dialog");
  return dialog?.querySelector("#key-detail-title")?.textContent?.trim() ?? null;
}

beforeEach(() => {
  vi.clearAllMocks();
  list.mockResolvedValue({
    keys: [key("key-a"), key("key-b")],
    pagination: { page: 1, page_size: 50, total: 2, has_more: false },
  } as unknown as ListKeysResponse);
});

describe("keys route id", () => {
  it("follows the id as the route changes within the keys view", async () => {
    const view = render(KeysView, { props: {} });
    await screen.findByText("key-a");
    expect(await openDetail()).toBeNull();

    await view.rerender({ id: "key-a" });
    await waitFor(async () => expect(await openDetail()).toBe("key-a"));

    await view.rerender({ id: "key-b" });
    await waitFor(async () => expect(await openDetail()).toBe("key-b"));

    await view.rerender({ id: undefined });
    await waitFor(async () => expect(await openDetail()).toBeNull());
    expect(list).toHaveBeenCalledTimes(1);
  });

  it("opens the key named by the id once the list loads", async () => {
    render(KeysView, { props: { id: "key-b" } });
    await waitFor(async () => expect(await openDetail()).toBe("key-b"));
  });
});

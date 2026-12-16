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
import type { KeyInfo, ListCertsResponse } from "@go-xkms/sdk";

const list = vi.fn<(backend: string, opts?: { page?: number }) => Promise<ListCertsResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ certs: { list } }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));

const canMock = vi.fn<(resource: string, action: string) => boolean>();
vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => canMock(resource, action),
  hasCapability: () => false,
}));

import KeyDetail from "../src/components/KeyDetail.svelte";

const key = { key_id: "web-tls", key_type: "rsa", algorithm: "RSA-2048", backend: "pkcs8" } as KeyInfo;

function renderKey() {
  render(KeyDetail, { props: { keyInfo: key, allKeys: [key], onClose: () => {}, onChanged: () => {} } });
}

beforeEach(() => {
  vi.clearAllMocks();
  canMock.mockReturnValue(true);
});

describe("key detail certificate link", () => {
  it("links the key to its saved certificate on the key's backend", async () => {
    list
      .mockResolvedValueOnce({
        certificates: [{ key_id: "other", subject: "CN=o" }],
        pagination: { page: 1, page_size: 1, total: 2, has_more: true },
      })
      .mockResolvedValueOnce({
        certificates: [{ key_id: "web-tls", subject: "CN=web" }],
        pagination: { page: 2, page_size: 1, total: 2, has_more: false },
      });
    renderKey();

    const link = await screen.findByRole("link", { name: "Open certificate web-tls" });
    expect(link).toHaveAttribute("href", "#/certs/web-tls?backend=pkcs8");
    expect(list).toHaveBeenCalledWith("pkcs8", { page: 1 });
    expect(list).toHaveBeenCalledWith("pkcs8", { page: 2 });
  });

  it("shows no certificate link when none is saved for the key", async () => {
    list.mockResolvedValue({
      certificates: [{ key_id: "other", subject: "CN=o" }],
      pagination: { page: 1, page_size: 50, total: 1, has_more: false },
    });
    renderKey();

    await waitFor(() => expect(list).toHaveBeenCalled());
    await Promise.resolve();
    expect(screen.queryByRole("link", { name: /Open certificate/ })).toBeNull();
  });

  it("makes no certificate call for a role without certs list", async () => {
    canMock.mockImplementation((resource) => resource !== "certs");
    renderKey();

    await Promise.resolve();
    expect(list).not.toHaveBeenCalled();
    expect(screen.queryByRole("link", { name: /Open certificate/ })).toBeNull();
  });
});

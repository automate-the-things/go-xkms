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
import { render, screen, waitFor, within } from "@testing-library/svelte";

const page = (total: number) => ({ page: 1, page_size: 50, total, has_more: false });

const me = vi.fn<() => Promise<unknown>>();
const keysList = vi.fn<(backend?: string) => Promise<unknown>>();
const certsList = vi.fn<(backend?: string) => Promise<unknown>>();
const backendsList = vi.fn<() => Promise<unknown>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    auth: { me },
    health: {
      health: () => Promise.resolve({ status: "ok" }),
      ready: () => Promise.resolve({ status: "healthy" }),
    },
    keys: { list: keysList },
    certs: { list: certsList },
    backends: { list: backendsList },
  }),
  resetSDKClient: () => {},
}));

import DashboardView from "../src/views/DashboardView.svelte";
import { clearSession, loadSession } from "../src/stores/session.svelte.ts";

const ALL = { "keys:list": true, "keys:create": true, "certs:list": true, "backends:list": true };

beforeEach(() => {
  vi.clearAllMocks();
  clearSession();
  backendsList.mockResolvedValue({ backends: [{ id: "soft" }], pagination: page(1) });
  keysList.mockImplementation((backend?: string) =>
    backend ? Promise.resolve({ keys: [], pagination: page(0) }) : Promise.reject(new Error("backend is required")),
  );
  certsList.mockImplementation((backend?: string) =>
    backend ? Promise.resolve({ certificates: [], pagination: page(0) }) : Promise.reject(new Error("backend is required")),
  );
});

describe("DashboardView before the session loads", () => {
  it("loads the tiles and the next action once /auth/me resolves after mount", async () => {
    let resolveMe: (v: unknown) => void = () => {};
    me.mockReturnValue(new Promise((r) => (resolveMe = r)));
    const session = loadSession();
    render(DashboardView);
    expect(screen.queryByText(/Your role has no keys, certificates or backends to show/)).toBeNull();
    expect(keysList).not.toHaveBeenCalled();

    resolveMe({ subject: "admin", roles: ["admin"], permissions: ALL, capabilities: {} });
    await session;

    const keys = await screen.findByRole("region", { name: "Keys" });
    await waitFor(() => expect(within(keys).getByText("0")).toBeInTheDocument());
    const next = await screen.findByRole("region", { name: "Get started" });
    expect(within(next).getByRole("link", { name: "Generate a key" })).toHaveAttribute("href", "#/keys");
    expect(keysList).toHaveBeenCalledWith("soft", { page: 1, page_size: 1 });
    expect(certsList).toHaveBeenCalledWith("soft", { page: 1, page_size: 1 });
  });
});

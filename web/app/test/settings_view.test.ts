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
import type { AuthMeResponse } from "@go-xkms/sdk";

const authMe = vi.fn<() => Promise<AuthMeResponse>>();
vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ auth: { me: authMe } }),
  resetSDKClient: () => {},
}));

import { clearSession, loadSession } from "../src/stores/session.svelte.ts";
import { setTheme } from "../src/stores/theme.svelte.ts";
import SettingsView from "../src/views/SettingsView.svelte";

const me: AuthMeResponse = {
  subject: "u-1",
  username: "erin",
  display_name: "Erin Example",
  roles: ["viewer"],
  permissions: {},
  capabilities: { ca: true },
};

beforeEach(() => {
  vi.clearAllMocks();
  clearSession();
  setTheme("xkms-dark");
});

describe("SettingsView states", () => {
  it("shows a labelled loading state while the session loads", async () => {
    authMe.mockReturnValue(new Promise(() => {}));
    void loadSession();
    render(SettingsView);
    expect(screen.getByRole("status", { name: "Loading session" })).toBeInTheDocument();
  });

  it("invites sign-in when there is no session", async () => {
    authMe.mockResolvedValue(null as unknown as AuthMeResponse);
    await loadSession();
    render(SettingsView);
    expect(screen.getByText("You are not signed in.")).toBeInTheDocument();
    expect(screen.getByText(/Sign in to see your session/)).toBeInTheDocument();
  });

  it("says what failed and reloads the session on request", async () => {
    authMe.mockRejectedValueOnce(new Error("session expired"));
    await loadSession();
    authMe.mockResolvedValueOnce(me);
    render(SettingsView);

    expect(screen.getByText(/Could not load your session: session expired/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Reload session" }));
    await waitFor(() => expect(screen.getByText("erin")).toBeInTheDocument());
    expect(authMe).toHaveBeenCalledTimes(2);
  });

  it("shows the session and capabilities once loaded", async () => {
    authMe.mockResolvedValue(me);
    await loadSession();
    render(SettingsView);
    expect(screen.getByText("erin")).toBeInTheDocument();
    expect(screen.getByText("viewer")).toBeInTheDocument();
    expect(screen.getByText("ca")).toBeInTheDocument();
  });
});

describe("SettingsView appearance", () => {
  it("marks the active theme with aria-pressed for any role", async () => {
    authMe.mockResolvedValue({ ...me, roles: [], permissions: {} });
    await loadSession();
    render(SettingsView);

    const light = screen.getByRole("button", { name: "Light" });
    expect(light).toBeEnabled();
    expect(light).toHaveAttribute("aria-pressed", "false");
    await fireEvent.click(light);
    expect(light).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: "Dark" })).toHaveAttribute("aria-pressed", "false");
    expect(authMe).toHaveBeenCalledOnce();
  });
});

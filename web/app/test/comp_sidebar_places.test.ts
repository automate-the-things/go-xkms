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
import userEvent from "@testing-library/user-event";
import { tick } from "svelte";
import type { AuthMeResponse } from "@go-xkms/sdk";

const meMock = vi.fn<() => Promise<AuthMeResponse>>();
vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ auth: { me: meMock } }),
  resetSDKClient: () => {},
}));

import Sidebar from "../src/components/Sidebar.svelte";
import { loadSession, clearSession } from "../src/stores/session.svelte.ts";
import { navigateTo } from "../src/stores/router.svelte.ts";

async function signIn(): Promise<void> {
  meMock.mockResolvedValue({
    subject: "u1",
    permissions: { "keys:list": true, "keys:sign": true, "backends:list": true },
    capabilities: {},
  });
  await loadSession();
}

function place(name: string): HTMLElement {
  return screen.queryByRole("button", { name, expanded: true }) ?? screen.getByRole("button", { name, expanded: false });
}

function placeButton(name: string, expanded: boolean): HTMLElement {
  return screen.getByRole("button", { name, expanded });
}

describe("Sidebar places", () => {
  beforeEach(async () => {
    clearSession();
    meMock.mockReset();
    navigateTo("/keys/hmac");
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await tick();
  });

  it("lists the visible places and hides a place with nothing visible", async () => {
    await signIn();
    render(Sidebar);
    await waitFor(() => expect(placeButton("Keys", true)).toBeInTheDocument());
    for (const name of ["Overview", "Certificates", "System"]) {
      expect(placeButton(name, false)).toBeInTheDocument();
    }
    expect(screen.queryByRole("button", { name: "SSH", expanded: false })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Devices", expanded: false })).not.toBeInTheDocument();
  });

  it("shows the items of the active place only, and marks the current item", async () => {
    await signIn();
    render(Sidebar);
    await waitFor(() => expect(screen.getByRole("button", { name: "HMAC" })).toBeInTheDocument());
    expect(screen.getByRole("button", { name: "HMAC" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("button", { name: "Key Versions" })).not.toHaveAttribute("aria-current");
    expect(screen.queryByRole("button", { name: "Backends" })).not.toBeInTheDocument();
    expect(place("Keys")).toHaveAttribute("aria-current", "true");
  });

  it("opens another place by click without navigating, closing the first", async () => {
    await signIn();
    render(Sidebar);
    const user = userEvent.setup();
    await waitFor(() => expect(placeButton("System", false)).toBeInTheDocument());
    await user.click(placeButton("System", false));
    expect(screen.getByRole("button", { name: "Backends" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "HMAC" })).not.toBeInTheDocument();
    expect(placeButton("Keys", false)).toBeInTheDocument();
    expect(window.location.hash).toBe("#/keys/hmac");
  });

  it("is reachable by keyboard: Tab reaches a place, Enter opens it", async () => {
    await signIn();
    render(Sidebar);
    const user = userEvent.setup();
    await waitFor(() => expect(placeButton("Overview", false)).toBeInTheDocument());
    await user.tab();
    expect(placeButton("Overview", false)).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(placeButton("Overview", true)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Dashboard" })).toBeInTheDocument();
  });

  it("collapses on narrow screens unless opened", () => {
    const closed = render(Sidebar, { props: { open: false } });
    const aside = closed.container.querySelector("aside")!;
    expect(aside.className).toMatch(/(^|\s)hidden(\s|$)/);
    expect(aside.className).toMatch(/md:flex/);
    closed.unmount();
    const opened = render(Sidebar, { props: { open: true } });
    expect(opened.container.querySelector("aside")!.className).not.toMatch(/(^|\s)hidden(\s|$)/);
  });
});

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
import type { AuthMeResponse, LockoutStatusResponse } from "@go-xkms/sdk";

const lockoutStatus = vi.fn<() => Promise<LockoutStatusResponse | null>>();
const changeSO = vi.fn();
const changeUser = vi.fn();
const resetLockout = vi.fn();
const authMe = vi.fn<() => Promise<AuthMeResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ auth: { me: authMe }, pin: { lockoutStatus, changeSO, changeUser, resetLockout } }),
  resetSDKClient: () => {},
}));

const toasts: Array<{ kind: string; message: string }> = [];
vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    toasts.push({ kind, message });
  },
}));

import { clearSession, loadSession } from "../src/stores/session.svelte.ts";
import PinView from "../src/views/PinView.svelte";

const unlocked: LockoutStatusResponse = { failed_attempts: 1, max_attempts: 5, is_locked: false, recovery_seconds: 0 };

async function session(permissions: Record<string, boolean>): Promise<void> {
  authMe.mockResolvedValue({ subject: "u", username: "u", roles: [], permissions, capabilities: {} });
  await loadSession();
}

beforeEach(() => {
  vi.clearAllMocks();
  clearSession();
  toasts.length = 0;
});

describe("PinView states", () => {
  it("shows a labelled loading state while the status is pending", () => {
    lockoutStatus.mockReturnValue(new Promise(() => {}));
    render(PinView);
    expect(screen.getByRole("status", { name: "Loading PIN status" })).toBeInTheDocument();
  });

  it("invites the next action when the token reports no PIN status", async () => {
    lockoutStatus.mockResolvedValue(null);
    render(PinView);
    expect(await screen.findByText("No PIN status reported.")).toBeInTheDocument();
    expect(screen.getByText(/Set an SO PIN on the token/)).toBeInTheDocument();
  });

  it("says what failed and how to fix it, with a retry", async () => {
    lockoutStatus.mockRejectedValueOnce(new Error("pin subsystem unavailable"));
    lockoutStatus.mockResolvedValueOnce(unlocked);
    render(PinView);
    expect(await screen.findByText(/Could not load PIN status: pin subsystem unavailable/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Failed attempts")).toBeInTheDocument();
    expect(lockoutStatus).toHaveBeenCalledTimes(2);
  });

  it("shows the lockout counters once loaded", async () => {
    lockoutStatus.mockResolvedValue(unlocked);
    render(PinView);
    expect(await screen.findByText("Failed attempts")).toBeInTheDocument();
    expect(screen.getByText("Max attempts")).toBeInTheDocument();
  });
});

describe("PinView actions", () => {
  it("changes the SO PIN when the role allows it", async () => {
    await session({ "pin:read": true, "pin:write": true });
    lockoutStatus.mockResolvedValue(unlocked);
    changeSO.mockResolvedValue({ message: "changed" });
    render(PinView);

    await fireEvent.input(await screen.findByPlaceholderText("Current SO PIN"), { target: { value: "a" } });
    await fireEvent.input(screen.getByPlaceholderText("New SO PIN"), { target: { value: "b" } });
    await fireEvent.click(screen.getByRole("button", { name: "Change SO PIN" }));

    await waitFor(() => expect(changeSO).toHaveBeenCalledWith({ current_so_pin: "a", new_so_pin: "b" }));
    expect(toasts).toContainEqual({ kind: "success", message: "SO PIN changed." });
  });

  it("disables every PIN action without pin:write, says why, and makes no SDK call", async () => {
    await session({ "pin:read": true });
    lockoutStatus.mockResolvedValue(unlocked);
    render(PinView);
    await screen.findByText("Failed attempts");

    const reason = "Your role does not allow changing PINs (pin:write).";
    for (const name of ["Change SO PIN", "Change user PIN", "Reset lockout"]) {
      const btn = screen.getByRole("button", { name });
      expect(btn).toBeDisabled();
      expect(btn).toHaveAttribute("title", reason);
      const id = btn.getAttribute("aria-describedby");
      expect(id).toBeTruthy();
      expect(document.getElementById(id!)).toHaveTextContent(reason);
      await fireEvent.click(btn);
    }
    expect(changeSO).not.toHaveBeenCalled();
    expect(changeUser).not.toHaveBeenCalled();
    expect(resetLockout).not.toHaveBeenCalled();
  });

  it("reports a failed change with the fix", async () => {
    await session({ "pin:write": true });
    lockoutStatus.mockResolvedValue(unlocked);
    changeUser.mockRejectedValue(new Error("current PIN incorrect"));
    render(PinView);

    await fireEvent.input(await screen.findByPlaceholderText("New user PIN"), { target: { value: "n" } });
    await fireEvent.click(screen.getByRole("button", { name: "Change user PIN" }));

    await waitFor(() =>
      expect(toasts).toContainEqual({
        kind: "error",
        message: "Could not change the user PIN: current PIN incorrect. Check the current PIN and try again.",
      }),
    );
  });
});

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
import type { AuthMeResponse, PIVSlotStatus } from "@go-xkms/sdk";

const listSlots = vi.fn<() => Promise<{ slots: PIVSlotStatus[] }>>();
const deleteCertificate = vi.fn();
const authMe = vi.fn<() => Promise<AuthMeResponse>>();
const listBackends = vi.fn();

// The REST handlers answer 400 when the backend query parameter is missing.
function needsBackend<A extends unknown[]>(fn: (...args: A) => unknown, at: number) {
  return (...args: A) =>
    typeof args[at] === "string" && args[at] !== ""
      ? fn(...args)
      : Promise.reject(new Error("backend query parameter is required"));
}

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    auth: { me: authMe },
    backends: { list: listBackends },
    piv: {
      listSlots: needsBackend(listSlots as (...a: unknown[]) => unknown, 0),
      deleteCertificate: needsBackend(deleteCertificate as (...a: unknown[]) => unknown, 1),
    },
  }),
  resetSDKClient: () => {},
}));

const toasts: Array<{ kind: string; message: string }> = [];
vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    toasts.push({ kind, message });
  },
}));

import { clearSession, loadSession } from "../src/stores/session.svelte.ts";
import PivView from "../src/views/PivView.svelte";

const slot9a = {
  slot: "9a",
  name: "PIV Authentication",
  description: "Authenticates the card holder",
  has_key: true,
  has_cert: true,
  subject: "CN=alice",
} as PIVSlotStatus;

const slot9c = {
  slot: "9c",
  name: "Digital Signature",
  description: "Signs documents",
  has_key: true,
  has_cert: true,
  subject: "CN=bob",
} as PIVSlotStatus;

function deferred<T>(): { promise: Promise<T>; resolve: (v: T) => void } {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

async function session(permissions: Record<string, boolean>): Promise<void> {
  authMe.mockResolvedValue({ subject: "u", username: "u", roles: [], permissions, capabilities: {} });
  await loadSession();
}

beforeEach(() => {
  vi.clearAllMocks();
  clearSession();
  toasts.length = 0;
  listBackends.mockResolvedValue({
    backends: [
      { id: "tpm-0", type: "tpm2", hardware_backed: true, capabilities: {} },
      { id: "yk-0", type: "yubikey", hardware_backed: true, capabilities: {} },
    ],
  });
});

describe("PivView backend selection", () => {
  it("lists the slots of the first configured backend and reloads on a change", async () => {
    await session({ "piv:read": true });
    listSlots.mockResolvedValue({ slots: [slot9a] });
    render(PivView);

    await screen.findByRole("button", { name: "Delete certificate in slot 9a" });
    expect(listSlots).toHaveBeenCalledWith("tpm-0");

    await fireEvent.change(screen.getByLabelText("PIV backend"), { target: { value: "yk-0" } });
    await waitFor(() => expect(listSlots).toHaveBeenLastCalledWith("yk-0"));
  });

  it("says so when no backend is configured and lists no slots", async () => {
    await session({ "piv:read": true });
    listBackends.mockResolvedValue({ backends: [] });
    render(PivView);

    expect(await screen.findByText("No backend is configured.")).toBeInTheDocument();
    expect(listSlots).not.toHaveBeenCalled();
  });

  it("drops a late slot response of a previous backend and deletes on the shown backend", async () => {
    await session({ "piv:read": true, "piv:delete": true });
    const first = deferred<{ slots: PIVSlotStatus[] }>();
    const second = deferred<{ slots: PIVSlotStatus[] }>();
    listSlots.mockReturnValueOnce(first.promise);
    listSlots.mockReturnValueOnce(second.promise);
    listSlots.mockResolvedValue({ slots: [slot9c] });
    deleteCertificate.mockResolvedValue({ success: true });
    render(PivView);

    await waitFor(() => expect(listSlots).toHaveBeenCalledWith("tpm-0"));
    await fireEvent.change(screen.getByLabelText("PIV backend"), { target: { value: "yk-0" } });
    await waitFor(() => expect(listSlots).toHaveBeenLastCalledWith("yk-0"));

    second.resolve({ slots: [slot9c] });
    expect(await screen.findByText("Subject: CN=bob")).toBeInTheDocument();
    first.resolve({ slots: [slot9a] });
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByText("Subject: CN=alice")).toBeNull();
    expect(screen.getByText("Subject: CN=bob")).toBeInTheDocument();

    await fireEvent.click(screen.getByRole("button", { name: "Delete certificate in slot 9c" }));
    await fireEvent.input(screen.getByLabelText("Type 9c to confirm"), { target: { value: "9c" } });
    await fireEvent.click(screen.getByRole("button", { name: "Delete certificate" }));
    await waitFor(() => expect(deleteCertificate).toHaveBeenCalledWith("9c", "yk-0"));
  });

  it("deletes on the backend the slot was inspected on, even after the picker changes", async () => {
    await session({ "piv:read": true, "piv:delete": true });
    listSlots.mockResolvedValueOnce({ slots: [slot9a] });
    listSlots.mockReturnValueOnce(new Promise(() => {}));
    deleteCertificate.mockResolvedValue({ success: true });
    render(PivView);

    await fireEvent.click(await screen.findByRole("button", { name: "Delete certificate in slot 9a" }));
    await fireEvent.change(screen.getByLabelText("PIV backend"), { target: { value: "yk-0" } });
    await fireEvent.input(screen.getByLabelText("Type 9a to confirm"), { target: { value: "9a" } });
    await fireEvent.click(screen.getByRole("button", { name: "Delete certificate" }));
    await waitFor(() => expect(deleteCertificate).toHaveBeenCalled());
    expect(deleteCertificate).toHaveBeenCalledWith("9a", "tpm-0");
    expect(deleteCertificate).not.toHaveBeenCalledWith("9a", "yk-0");
  });

  it("loads, shows and deletes on the backend the picker's change event selects", async () => {
    await session({ "piv:read": true, "piv:delete": true });
    listSlots.mockImplementation(((backend: string) =>
      Promise.resolve({ slots: [backend === "yk-0" ? slot9c : slot9a] })) as () => Promise<{
      slots: PIVSlotStatus[];
    }>);
    deleteCertificate.mockResolvedValue({ success: true });
    render(PivView);

    expect(await screen.findByText("Subject: CN=alice")).toBeInTheDocument();
    const picker = screen.getByLabelText("PIV backend") as HTMLSelectElement;
    expect(picker.value).toBe("tpm-0");
    listSlots.mockClear();

    picker.value = "yk-0";
    picker.dispatchEvent(new Event("change", { bubbles: true }));
    await waitFor(() => expect(listSlots).toHaveBeenCalled());
    expect(listSlots).toHaveBeenCalledTimes(1);
    expect(listSlots).toHaveBeenCalledWith("yk-0");
    expect(await screen.findByText("Subject: CN=bob")).toBeInTheDocument();
    expect(screen.queryByText("Subject: CN=alice")).toBeNull();
    expect(picker.value).toBe("yk-0");

    await fireEvent.click(screen.getByRole("button", { name: "Delete certificate in slot 9c" }));
    await fireEvent.input(screen.getByLabelText("Type 9c to confirm"), { target: { value: "9c" } });
    await fireEvent.click(screen.getByRole("button", { name: "Delete certificate" }));
    await waitFor(() => expect(deleteCertificate).toHaveBeenCalled());
    expect(deleteCertificate).toHaveBeenCalledWith("9c", "yk-0");
    expect(deleteCertificate).not.toHaveBeenCalledWith("9c", "tpm-0");
  });
});

describe("PivView states", () => {
  it("shows a labelled loading state while slots are pending", () => {
    listSlots.mockReturnValue(new Promise(() => {}));
    render(PivView);
    expect(screen.getByRole("status", { name: "Loading PIV slots" })).toBeInTheDocument();
  });

  it("invites the next action when no slot is reported", async () => {
    listSlots.mockResolvedValue({ slots: [] });
    render(PivView);
    expect(await screen.findByText("No PIV slots reported.")).toBeInTheDocument();
    expect(screen.getByText(/Insert a PIV card/)).toBeInTheDocument();
  });

  it("says what failed and how to fix it, with a retry", async () => {
    listSlots.mockRejectedValueOnce(new Error("smart card reader not present"));
    listSlots.mockResolvedValueOnce({ slots: [slot9a] });
    render(PivView);
    expect(await screen.findByText(/Could not load PIV slots: smart card reader not present/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("9a · PIV Authentication")).toBeInTheDocument();
  });

  it("shows each slot once loaded", async () => {
    listSlots.mockResolvedValue({ slots: [slot9a] });
    render(PivView);
    expect(await screen.findByText("9a · PIV Authentication")).toBeInTheDocument();
    expect(screen.getByText("Subject: CN=alice")).toBeInTheDocument();
  });
});

describe("PivView delete certificate", () => {
  it("deletes only after the slot id is typed, then reloads", async () => {
    await session({ "piv:read": true, "piv:delete": true });
    listSlots.mockResolvedValueOnce({ slots: [slot9a] });
    listSlots.mockResolvedValueOnce({ slots: [{ ...slot9a, has_cert: false, subject: undefined } as PIVSlotStatus] });
    deleteCertificate.mockResolvedValue({ success: true });
    render(PivView);

    await fireEvent.click(await screen.findByRole("button", { name: "Delete certificate in slot 9a" }));
    const confirm = screen.getByRole("button", { name: "Delete certificate" });
    expect(confirm).toBeDisabled();

    await fireEvent.input(screen.getByLabelText("Type 9a to confirm"), { target: { value: "9c" } });
    expect(confirm).toBeDisabled();
    await fireEvent.input(screen.getByLabelText("Type 9a to confirm"), { target: { value: "9a" } });
    expect(confirm).toBeEnabled();
    await fireEvent.click(confirm);

    await waitFor(() => expect(deleteCertificate).toHaveBeenCalledWith("9a", "tpm-0"));
    await waitFor(() => expect(listSlots).toHaveBeenCalledTimes(2));
    expect(toasts).toContainEqual({ kind: "success", message: "Certificate deleted from slot 9a." });
  });

  it("reports a failed delete with the fix", async () => {
    await session({ "piv:delete": true });
    listSlots.mockResolvedValue({ slots: [slot9a] });
    deleteCertificate.mockRejectedValue(new Error("card is locked"));
    render(PivView);

    await fireEvent.click(await screen.findByRole("button", { name: "Delete certificate in slot 9a" }));
    await fireEvent.input(screen.getByLabelText("Type 9a to confirm"), { target: { value: "9a" } });
    await fireEvent.click(screen.getByRole("button", { name: "Delete certificate" }));

    await waitFor(() =>
      expect(toasts).toContainEqual({
        kind: "error",
        message: "Could not delete the certificate in slot 9a: card is locked. Unlock the card with its PIN and try again.",
      }),
    );
  });

  it("disables delete without piv:delete, says why, and makes no SDK call", async () => {
    await session({ "piv:read": true });
    listSlots.mockResolvedValue({ slots: [slot9a] });
    render(PivView);

    const btn = await screen.findByRole("button", { name: "Delete certificate in slot 9a" });
    expect(btn).toBeDisabled();
    const reason = "Your role does not allow deleting PIV certificates (piv:delete).";
    expect(btn).toHaveAttribute("title", reason);
    const id = btn.getAttribute("aria-describedby");
    expect(id).toBeTruthy();
    expect(document.getElementById(id!)).toHaveTextContent(reason);

    await fireEvent.click(btn);
    expect(screen.queryByLabelText("Type 9a to confirm")).toBeNull();
    expect(deleteCertificate).not.toHaveBeenCalled();
  });
});

describe("PivView stale delete response", () => {
  it("keeps the dialog of a newer selection when an earlier delete finishes", async () => {
    await session({ "piv:read": true, "piv:delete": true });
    listSlots.mockResolvedValueOnce({ slots: [slot9a] });
    listSlots.mockResolvedValue({ slots: [slot9c] });
    const del = deferred<{ success: boolean }>();
    deleteCertificate.mockReturnValueOnce(del.promise);
    render(PivView);

    await fireEvent.click(await screen.findByRole("button", { name: "Delete certificate in slot 9a" }));
    await fireEvent.input(screen.getByLabelText("Type 9a to confirm"), { target: { value: "9a" } });
    await fireEvent.click(screen.getByRole("button", { name: "Delete certificate" }));
    await waitFor(() => expect(deleteCertificate).toHaveBeenCalledWith("9a", "tpm-0"));
    await fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    await fireEvent.change(screen.getByLabelText("PIV backend"), { target: { value: "yk-0" } });
    await fireEvent.click(await screen.findByRole("button", { name: "Delete certificate in slot 9c" }));
    await fireEvent.input(screen.getByLabelText("Type 9c to confirm"), { target: { value: "9c" } });

    del.resolve({ success: true });
    await new Promise((r) => setTimeout(r, 0));

    expect(screen.getByLabelText("Type 9c to confirm")).toHaveValue("9c");
    expect(screen.getByRole("button", { name: "Delete certificate" })).toBeEnabled();
  });
});

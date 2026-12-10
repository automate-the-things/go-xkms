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

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import type { PasswordInfo, PasswordStoreStatusResponse } from "@go-xkms/sdk";

const status = vi.fn<() => Promise<PasswordStoreStatusResponse>>();
const list = vi.fn<() => Promise<{ passwords: PasswordInfo[]; total: number }>>();
const get = vi.fn();
const add = vi.fn();
const del = vi.fn();
const lock = vi.fn();
const vaultStatus = vi.fn();
const unlock = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ passwords: { status, list, get, add, delete: del, lock, unlock, vaultStatus } }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));

const granted = new Set<string>();
vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => granted.has(`${resource}:${action}`),
  hasCapability: () => true,
  sessionStore: { roles: [] },
}));

import PasswordsView from "../src/views/PasswordsView.svelte";

const unlocked: PasswordStoreStatusResponse = { available: true, is_locked: false, barrier_sealed: false, password_count: 1, message: "" };

function entry(over: Partial<PasswordInfo> = {}): PasswordInfo {
  return { id: "pw-1", name: "github", username: "alice", url: "https://github.com", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", ...over };
}

const SECRET = "hunter2-very-secret";
let consoleSpies: Array<ReturnType<typeof vi.spyOn>> = [];

beforeEach(() => {
  vi.clearAllMocks();
  granted.clear();
  granted.add("passwords:read").add("passwords:write").add("passwords:delete");
  vaultStatus.mockResolvedValue({ initialized: true, unlocked: false, factors: [] });
  status.mockResolvedValue(unlocked);
  list.mockResolvedValue({ passwords: [entry()], total: 1 });
  get.mockResolvedValue({ ...entry(), password: SECRET });
  consoleSpies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}));
});

afterEach(() => {
  consoleSpies.forEach((s) => s.mockRestore());
});

function consoleText(): string {
  return consoleSpies.flatMap((s) => s.mock.calls.flat()).map(String).join(" ");
}

const locked: PasswordStoreStatusResponse = { ...unlocked, is_locked: true };

async function lockThenUnlock(): Promise<void> {
  status.mockResolvedValue(locked);
  lock.mockResolvedValue({});
  await fireEvent.click(screen.getByRole("button", { name: "Lock" }));
  await fireEvent.input(await screen.findByLabelText("Passphrase"), { target: { value: "correct horse" } });
  status.mockResolvedValue(unlocked);
  unlock.mockResolvedValue({});
  await fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
  await screen.findByText("github");
}

describe("PasswordsView states", () => {
  it("shows a labelled loading state while the vault status loads", async () => {
    status.mockReturnValue(new Promise(() => {}));
    render(PasswordsView);
    expect(screen.getByRole("status", { name: "Loading entries" })).toBeInTheDocument();
  });

  it("invites the first entry when the vault is empty", async () => {
    list.mockResolvedValue({ passwords: [], total: 0 });
    render(PasswordsView);
    expect(await screen.findByText("No entries yet")).toBeInTheDocument();
    expect(screen.getByText("Add an entry to store its first password.")).toBeInTheDocument();
  });

  it("says what failed and how to fix it", async () => {
    status.mockRejectedValue(new Error("vault backend unreachable"));
    render(PasswordsView);
    expect(await screen.findByText("Could not load the vault: vault backend unreachable")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  });

  it("lists entries once loaded", async () => {
    render(PasswordsView);
    expect(await screen.findByText("github")).toBeInTheDocument();
    expect(screen.getByText("alice")).toBeInTheDocument();
  });
});

describe("PasswordsView role gating", () => {
  it("disables Add entry without passwords:write and gives the reason", async () => {
    granted.delete("passwords:write");
    render(PasswordsView);
    await screen.findByText("github");
    const btn = screen.getByRole("button", { name: "Add entry" });
    expect(btn).toBeDisabled();
    const reason = "Your role cannot add entries.";
    expect(btn).toHaveAttribute("title", reason);
    const id = btn.getAttribute("aria-describedby");
    expect(id).toBeTruthy();
    expect(document.getElementById(id!)).toHaveTextContent(reason);
    await fireEvent.click(btn);
    expect(add).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog", { hidden: true })).not.toBeInTheDocument();
  });

  it("disables Delete without passwords:delete and makes no SDK call", async () => {
    granted.delete("passwords:delete");
    render(PasswordsView);
    await screen.findByText("github");
    const btn = screen.getByRole("button", { name: "Delete github" });
    expect(btn).toBeDisabled();
    expect(btn).toHaveAttribute("title", "Your role cannot delete entries.");
    expect(document.getElementById(btn.getAttribute("aria-describedby")!)).toHaveTextContent("Your role cannot delete entries.");
    await fireEvent.click(btn);
    expect(del).not.toHaveBeenCalled();
  });
});

describe("PasswordsView typed delete", () => {
  it("deletes only after the entry name is typed", async () => {
    del.mockResolvedValue({ message: "" });
    render(PasswordsView);
    await screen.findByText("github");
    await fireEvent.click(screen.getByRole("button", { name: "Delete github" }));
    const dialog = await screen.findByRole("dialog", { hidden: true });
    expect(dialog).toHaveTextContent("Delete entry github");
    const confirm = screen.getByRole("button", { name: "Delete entry", hidden: true });
    expect(confirm).toBeDisabled();
    const input = screen.getByLabelText("Type github to confirm");
    await fireEvent.input(input, { target: { value: "gith" } });
    expect(confirm).toBeDisabled();
    await fireEvent.input(input, { target: { value: "github" } });
    expect(confirm).toBeEnabled();
    await fireEvent.click(confirm);
    await waitFor(() => expect(del).toHaveBeenCalledWith("pw-1"));
  });

  it("finishes a delete whose dialog was closed while it ran", async () => {
    let answer!: (v: unknown) => void;
    del.mockReturnValue(new Promise((r) => (answer = r)));
    render(PasswordsView);
    await screen.findByText("github");
    await fireEvent.click(screen.getByRole("button", { name: "Delete github" }));
    const dialog = await screen.findByRole("dialog", { hidden: true });
    await fireEvent.input(screen.getByLabelText("Type github to confirm"), { target: { value: "github" } });
    await fireEvent.click(screen.getByRole("button", { name: "Delete entry", hidden: true }));
    await waitFor(() => expect(del).toHaveBeenCalledWith("pw-1"));
    await fireEvent.keyDown(dialog, { key: "Escape" });
    expect(screen.queryByRole("dialog", { hidden: true })).not.toBeInTheDocument();

    list.mockResolvedValue({ passwords: [], total: 0 });
    answer({ message: "" });
    expect(await screen.findByText("No entries yet")).toBeInTheDocument();
    expect(list).toHaveBeenCalledTimes(2);
  });

  it("cancelling the delete makes no SDK call", async () => {
    render(PasswordsView);
    await screen.findByText("github");
    await fireEvent.click(screen.getByRole("button", { name: "Delete github" }));
    await fireEvent.click(await screen.findByRole("button", { name: "Cancel", hidden: true }));
    expect(del).not.toHaveBeenCalled();
  });
});

describe("PasswordsView secrets", () => {
  it("hides each password until it is revealed, per item", async () => {
    list.mockResolvedValue({ passwords: [entry(), entry({ id: "pw-2", name: "gitlab" })], total: 2 });
    render(PasswordsView);
    await screen.findByText("github");
    expect(get).not.toHaveBeenCalled();
    expect(screen.queryByText(SECRET)).not.toBeInTheDocument();

    await fireEvent.click(screen.getByRole("button", { name: "Show password for github" }));
    expect(await screen.findByText(SECRET)).toBeInTheDocument();
    expect(get).toHaveBeenCalledOnce();
    expect(get).toHaveBeenCalledWith("pw-1");
    expect(screen.getAllByText(SECRET)).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Show password for gitlab" })).toBeInTheDocument();

    expect(window.location.href).not.toContain(SECRET);
    expect(document.title).not.toContain(SECRET);
    expect(consoleText()).not.toContain(SECRET);

    await fireEvent.click(screen.getByRole("button", { name: "Hide password for github" }));
    await waitFor(() => expect(screen.queryByText(SECRET)).not.toBeInTheDocument());
  });

  it("forgets revealed passwords when the vault is locked", async () => {
    render(PasswordsView);
    await screen.findByText("github");
    await fireEvent.click(screen.getByRole("button", { name: "Show password for github" }));
    expect(await screen.findByText(SECRET)).toBeInTheDocument();

    await lockThenUnlock();
    expect(screen.queryByText(SECRET)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Show password for github" })).toBeInTheDocument();
  });

  it("drops a reveal that answers after the vault was locked", async () => {
    let answer!: (v: unknown) => void;
    get.mockReturnValue(new Promise((r) => (answer = r)));
    render(PasswordsView);
    await screen.findByText("github");
    await fireEvent.click(screen.getByRole("button", { name: "Show password for github" }));

    status.mockResolvedValue(locked);
    lock.mockResolvedValue({});
    await fireEvent.click(screen.getByRole("button", { name: "Lock" }));
    await screen.findByRole("button", { name: "Unlock" });
    answer({ ...entry(), password: SECRET });
    await Promise.resolve();

    status.mockResolvedValue(unlocked);
    unlock.mockResolvedValue({});
    await fireEvent.input(screen.getByLabelText("Passphrase"), { target: { value: "correct horse" } });
    await fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
    await screen.findByText("github");
    expect(screen.queryByText(SECRET)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Show password for github" })).toBeInTheDocument();
  });

  it("says why a reveal failed", async () => {
    get.mockRejectedValue(new Error("forbidden"));
    render(PasswordsView);
    await screen.findByText("github");
    await fireEvent.click(screen.getByRole("button", { name: "Show password for github" }));
    expect(await screen.findByText("Could not show the password: forbidden")).toBeInTheDocument();
  });
});

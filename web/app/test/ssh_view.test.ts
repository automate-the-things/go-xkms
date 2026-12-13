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

const listKeys = vi.fn();
const generateKey = vi.fn();
const deleteKey = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ ssh: { listKeys, generateKey, deleteKey } }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));

const granted = new Set<string>();
vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => granted.has(`${resource}:${action}`),
  hasCapability: () => true,
  sessionStore: { roles: [] },
}));

import SshView from "../src/views/SshView.svelte";

const key = { scope: "user", owner: "alice", name: "laptop", algorithm: "ed25519", fingerprint: "SHA256:abcd1234" };

beforeEach(() => {
  vi.clearAllMocks();
  granted.clear();
  granted.add("ssh:read").add("ssh:write").add("ssh:delete");
  listKeys.mockResolvedValue({ items: [key] });
});

describe("SshView states", () => {
  it("shows a labelled loading state", () => {
    listKeys.mockReturnValue(new Promise(() => {}));
    render(SshView);
    expect(screen.getByRole("status", { name: "Loading SSH keys" })).toBeInTheDocument();
  });

  it("invites the first key when none exist", async () => {
    listKeys.mockResolvedValue({ items: [] });
    render(SshView);
    expect(await screen.findByText("No SSH keys yet")).toBeInTheDocument();
    expect(screen.getByText("Generate a key to sign in with the xkey client.")).toBeInTheDocument();
  });

  it("says what failed and offers a retry", async () => {
    listKeys.mockRejectedValue(new Error("ssh backend unavailable"));
    render(SshView);
    expect(await screen.findByText("Could not load SSH keys: ssh backend unavailable")).toBeInTheDocument();
    listKeys.mockResolvedValue({ items: [key] });
    await fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("laptop")).toBeInTheDocument();
  });

  it("lists keys with public fields only", async () => {
    render(SshView);
    expect(await screen.findByText("laptop")).toBeInTheDocument();
    expect(screen.getByText("SHA256:abcd1234")).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/PRIVATE KEY/);
  });
});

describe("SshView role gating", () => {
  it("disables Generate key without ssh:write and gives the reason", async () => {
    granted.delete("ssh:write");
    render(SshView);
    await screen.findByText("laptop");
    const btn = screen.getByRole("button", { name: "Generate key" });
    expect(btn).toBeDisabled();
    expect(btn).toHaveAttribute("title", "Your role cannot generate SSH keys.");
    expect(document.getElementById(btn.getAttribute("aria-describedby")!)).toHaveTextContent("Your role cannot generate SSH keys.");
    await fireEvent.click(btn);
    expect(generateKey).not.toHaveBeenCalled();
  });

  it("disables Delete without ssh:delete and makes no SDK call", async () => {
    granted.delete("ssh:delete");
    render(SshView);
    await screen.findByText("laptop");
    const btn = screen.getByRole("button", { name: "Delete laptop" });
    expect(btn).toBeDisabled();
    expect(btn).toHaveAttribute("title", "Your role cannot delete SSH keys.");
    expect(document.getElementById(btn.getAttribute("aria-describedby")!)).toHaveTextContent("Your role cannot delete SSH keys.");
    await fireEvent.click(btn);
    expect(deleteKey).not.toHaveBeenCalled();
  });
});

describe("SshView typed delete", () => {
  it("deletes only after the key name is typed", async () => {
    deleteKey.mockResolvedValue({ message: "" });
    render(SshView);
    await screen.findByText("laptop");
    await fireEvent.click(screen.getByRole("button", { name: "Delete laptop" }));
    const confirm = screen.getByRole("button", { name: "Delete SSH key", hidden: true });
    expect(confirm).toBeDisabled();
    await fireEvent.input(screen.getByLabelText("Type laptop to confirm"), { target: { value: "laptop " } });
    expect(confirm).toBeDisabled();
    await fireEvent.input(screen.getByLabelText("Type laptop to confirm"), { target: { value: "laptop" } });
    await fireEvent.click(confirm);
    await waitFor(() => expect(deleteKey).toHaveBeenCalledWith("user", "alice", "laptop"));
  });

  it("keeps the dialog open and says why a delete failed", async () => {
    deleteKey.mockRejectedValue(new Error("key in use"));
    render(SshView);
    await screen.findByText("laptop");
    await fireEvent.click(screen.getByRole("button", { name: "Delete laptop" }));
    await fireEvent.input(screen.getByLabelText("Type laptop to confirm"), { target: { value: "laptop" } });
    await fireEvent.click(screen.getByRole("button", { name: "Delete SSH key", hidden: true }));
    expect(await screen.findByText(/Could not delete the SSH key: key in use/)).toBeInTheDocument();
  });
});

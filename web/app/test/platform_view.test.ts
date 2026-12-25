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
import { render, screen, fireEvent, waitFor, within } from "@testing-library/svelte";

const status = vi.fn();
const getSecret = vi.fn();
const putSecret = vi.fn();
const resealSecret = vi.fn();
const deleteSecret = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ platform: { status, getSecret, putSecret, resealSecret, deleteSecret } }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));

const granted = new Set<string>();
vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => granted.has(`${resource}:${action}`),
  hasCapability: () => true,
  sessionStore: { roles: [] },
}));

import PlatformView from "../src/views/PlatformView.svelte";

const SECRET = "db-password-value";
let consoleSpies: Array<ReturnType<typeof vi.spyOn>> = [];

beforeEach(() => {
  vi.clearAllMocks();
  granted.clear();
  ["get", "list", "create", "update", "delete"].forEach((a) => granted.add(`keys:${a}`));
  status.mockResolvedValue({ available: true, names: ["db-cred", "tls-key"], total: 2 });
  getSecret.mockResolvedValue({ name: "db-cred", secret: btoa(SECRET) });
  consoleSpies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}));
});

afterEach(() => consoleSpies.forEach((s) => s.mockRestore()));

describe("PlatformView states", () => {
  it("shows a labelled loading state", () => {
    status.mockReturnValue(new Promise(() => {}));
    render(PlatformView);
    expect(screen.getByRole("status", { name: "Loading secrets" })).toBeInTheDocument();
  });

  it("invites the first secret when none are stored", async () => {
    status.mockResolvedValue({ available: true, names: [], total: 0 });
    render(PlatformView);
    expect(await screen.findByText("No secrets yet")).toBeInTheDocument();
    expect(screen.getByText("Store a secret to seal it on this platform.")).toBeInTheDocument();
  });

  it("says what failed and offers a retry", async () => {
    status.mockRejectedValue(new Error("seal store sealed"));
    render(PlatformView);
    expect(await screen.findByText("Could not load platform secrets: seal store sealed")).toBeInTheDocument();
    status.mockResolvedValue({ available: true, names: [], total: 0 });
    await fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("No secrets yet")).toBeInTheDocument();
  });

  it("lists secret names once loaded", async () => {
    render(PlatformView);
    expect(await screen.findByText("db-cred")).toBeInTheDocument();
    expect(screen.getByText("tls-key")).toBeInTheDocument();
  });
});

describe("PlatformView role gating", () => {
  it.each([
    ["Store secret", "create", "Your role cannot store secrets."],
    ["Reseal db-cred", "update", "Your role cannot reseal secrets."],
    ["Delete db-cred", "delete", "Your role cannot delete secrets."],
    ["Show secret db-cred", "get", "Your role cannot read secret values."],
  ])("disables %s without keys:%s", async (name, action, reason) => {
    granted.delete(`keys:${action}`);
    render(PlatformView);
    await screen.findByText("db-cred");
    const btn = screen.getByRole("button", { name });
    expect(btn).toBeDisabled();
    expect(btn).toHaveAttribute("title", reason);
    expect(document.getElementById(btn.getAttribute("aria-describedby")!)).toHaveTextContent(reason);
    await fireEvent.click(btn);
    expect(putSecret).not.toHaveBeenCalled();
    expect(resealSecret).not.toHaveBeenCalled();
    expect(deleteSecret).not.toHaveBeenCalled();
    expect(getSecret).not.toHaveBeenCalled();
  });
});

describe("PlatformView typed delete", () => {
  it("deletes only after the secret name is typed", async () => {
    deleteSecret.mockResolvedValue({ message: "" });
    render(PlatformView);
    await screen.findByText("db-cred");
    await fireEvent.click(screen.getByRole("button", { name: "Delete db-cred" }));
    const confirm = screen.getByRole("button", { name: "Delete secret", hidden: true });
    expect(confirm).toBeDisabled();
    await fireEvent.input(screen.getByLabelText("Type db-cred to confirm"), { target: { value: "db-cred" } });
    expect(confirm).toBeEnabled();
    await fireEvent.click(confirm);
    await waitFor(() => expect(deleteSecret).toHaveBeenCalledWith("db-cred"));
  });
});

describe("PlatformView secrets", () => {
  it("hides each value until revealed, per item", async () => {
    render(PlatformView);
    await screen.findByText("db-cred");
    expect(getSecret).not.toHaveBeenCalled();
    expect(screen.queryByText(SECRET)).not.toBeInTheDocument();

    await fireEvent.click(screen.getByRole("button", { name: "Show secret db-cred" }));
    expect(await screen.findByText(SECRET)).toBeInTheDocument();
    expect(getSecret).toHaveBeenCalledOnce();
    expect(getSecret).toHaveBeenCalledWith("db-cred");
    expect(screen.getByRole("button", { name: "Show secret tls-key" })).toBeInTheDocument();
    expect(window.location.href).not.toContain(SECRET);
    expect(document.title).not.toContain(SECRET);
    expect(consoleSpies.flatMap((s) => s.mock.calls.flat()).map(String).join(" ")).not.toContain(SECRET);

    await fireEvent.click(screen.getByRole("button", { name: "Hide secret db-cred" }));
    await waitFor(() => expect(screen.queryByText(SECRET)).not.toBeInTheDocument());
  });

  it("masks the value typed into the store form until shown", async () => {
    render(PlatformView);
    await screen.findByText("db-cred");
    await fireEvent.click(screen.getByRole("button", { name: "Store secret" }));
    const field = screen.getByLabelText("Secret value");
    expect(field).toHaveAttribute("data-masked", "true");
    expect(field.className).toContain("[-webkit-text-security:disc]");
    expect(field).toHaveAttribute("autocomplete", "off");
    await fireEvent.click(screen.getByRole("button", { name: "Show value", hidden: true }));
    expect(field).toHaveAttribute("data-masked", "false");
    expect(field.className).not.toContain("[-webkit-text-security:disc]");
  });

  it("stores a multiline value unchanged", async () => {
    const value = "first line\nsecond line\r\nthird line\n";
    putSecret.mockResolvedValue({});
    render(PlatformView);
    await screen.findByText("db-cred");
    await fireEvent.click(screen.getByRole("button", { name: "Store secret" }));
    await fireEvent.input(screen.getByLabelText("Name"), { target: { value: "multi" } });
    await fireEvent.input(screen.getByLabelText("Secret value"), { target: { value } });
    const dialog = screen.getByRole("dialog", { hidden: true });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Store secret", hidden: true }));
    await waitFor(() => expect(putSecret).toHaveBeenCalledOnce());
    const body = putSecret.mock.calls[0]![1] as { secret: string };
    expect(atob(body.secret)).toContain("first line\nsecond line");
    expect(atob(body.secret)).toContain("third line\n");
  });

  it.each(["constructor", "toString", "__proto__"])("reveals a secret named %s", async (name) => {
    status.mockResolvedValue({ available: true, names: [name], total: 1 });
    getSecret.mockResolvedValue({ name, secret: btoa(SECRET) });
    render(PlatformView);
    await screen.findByText(name);
    expect(screen.queryByRole("button", { name: `Hide secret ${name}` })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: `Show secret ${name}` }));
    expect(await screen.findByText(SECRET)).toBeInTheDocument();
    expect(getSecret).toHaveBeenCalledWith(name);
    await fireEvent.click(screen.getByRole("button", { name: `Hide secret ${name}` }));
    await waitFor(() => expect(screen.queryByText(SECRET)).not.toBeInTheDocument());
  });
});

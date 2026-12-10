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
import type { AuthMeResponse, BackendCapabilities, BackendInfo, ListBackendsResponse } from "@go-xkms/sdk";

const list = vi.fn<() => Promise<ListBackendsResponse>>();
const get = vi.fn<(id: string) => Promise<BackendInfo>>();
const authMe = vi.fn<() => Promise<AuthMeResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ auth: { me: authMe }, backends: { list, get } }),
  resetSDKClient: () => {},
}));

import { clearSession, loadSession } from "../src/stores/session.svelte.ts";
import BackendsView from "../src/views/BackendsView.svelte";

function caps(over: Partial<BackendCapabilities> = {}): BackendCapabilities {
  return {
    Keys: true,
    HardwareBacked: false,
    Signing: true,
    Decryption: false,
    KeyRotation: false,
    SymmetricEncryption: false,
    Sealing: false,
    Import: false,
    Export: false,
    KeyAgreement: false,
    ECIES: false,
    Attestation: false,
    QuantumSigning: false,
    KeyEncapsulation: false,
    ...over,
  };
}

const tpm: BackendInfo = { id: "tpm-0", type: "tpm2", hardware_backed: true, capabilities: caps({ Sealing: true }) };

async function session(permissions: Record<string, boolean>): Promise<void> {
  authMe.mockResolvedValue({ subject: "u", username: "u", roles: [], permissions, capabilities: {} });
  await loadSession();
}

beforeEach(() => {
  vi.clearAllMocks();
  clearSession();
});

describe("BackendsView states", () => {
  it("shows a labelled loading state while the list is pending", () => {
    list.mockReturnValue(new Promise(() => {}));
    render(BackendsView);
    expect(screen.getByRole("status", { name: "Loading backends" })).toBeInTheDocument();
  });

  it("invites the next action when no backend is configured", async () => {
    list.mockResolvedValue({ backends: [], pagination: { total: 0 } } as unknown as ListBackendsResponse);
    render(BackendsView);
    expect(await screen.findByText("No backends configured.")).toBeInTheDocument();
    expect(screen.getByText(/Add a backend to the server configuration/)).toBeInTheDocument();
  });

  it("says what failed and how to fix it, with a retry", async () => {
    list.mockRejectedValueOnce(new Error("backend registry unavailable"));
    list.mockResolvedValueOnce({ backends: [tpm] } as ListBackendsResponse);
    render(BackendsView);
    expect(await screen.findByText(/Could not load backends: backend registry unavailable/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("tpm-0")).toBeInTheDocument();
    expect(list).toHaveBeenCalledTimes(2);
  });

  it("lists each backend with its type and hardware flag", async () => {
    list.mockResolvedValue({ backends: [tpm] } as ListBackendsResponse);
    render(BackendsView);
    expect(await screen.findByText("tpm-0")).toBeInTheDocument();
    expect(screen.getByText("tpm2")).toBeInTheDocument();
    expect(screen.getByText("yes")).toBeInTheDocument();
  });
});

describe("BackendsView details", () => {
  it("shows the capabilities a backend reports when allowed", async () => {
    await session({ "backends:read": true });
    list.mockResolvedValue({ backends: [tpm] } as ListBackendsResponse);
    get.mockResolvedValue(tpm);
    render(BackendsView);

    await fireEvent.click(await screen.findByRole("button", { name: "Show details for tpm-0" }));

    await waitFor(() => expect(get).toHaveBeenCalledWith("tpm-0"));
    const region = await screen.findByRole("region", { name: "tpm-0 details" });
    expect(region).toHaveTextContent("Sealing");
    expect(region).toHaveTextContent("Signing");
  });

  it("ignores a stale details response that resolves after a newer one", async () => {
    const yk: BackendInfo = { id: "yk-0", type: "yubikey", hardware_backed: true, capabilities: caps({ Attestation: true }) };
    await session({ "backends:read": true });
    list.mockResolvedValue({ backends: [tpm, yk] } as ListBackendsResponse);
    let resolveTpm!: (b: BackendInfo) => void;
    get.mockImplementation((id) =>
      id === "tpm-0" ? new Promise<BackendInfo>((r) => (resolveTpm = r)) : Promise.resolve(yk),
    );
    render(BackendsView);

    await fireEvent.click(await screen.findByRole("button", { name: "Show details for tpm-0" }));
    await fireEvent.click(screen.getByRole("button", { name: "Show details for yk-0" }));
    const region = await screen.findByRole("region", { name: "yk-0 details" });
    await waitFor(() => expect(region).toHaveTextContent("Attestation"));

    resolveTpm(tpm);
    await new Promise((r) => setTimeout(r, 0));
    const after = screen.getByRole("region", { name: "yk-0 details" });
    expect(after).toHaveTextContent("Attestation");
    expect(after).not.toHaveTextContent("Sealing");
  });

  it("ignores a stale details failure that arrives after a newer success", async () => {
    const yk: BackendInfo = { id: "yk-0", type: "yubikey", hardware_backed: true, capabilities: caps({ Attestation: true }) };
    await session({ "backends:read": true });
    list.mockResolvedValue({ backends: [tpm, yk] } as ListBackendsResponse);
    let rejectTpm!: (e: Error) => void;
    get.mockImplementation((id) =>
      id === "tpm-0" ? new Promise<BackendInfo>((_, j) => (rejectTpm = j)) : Promise.resolve(yk),
    );
    render(BackendsView);

    await fireEvent.click(await screen.findByRole("button", { name: "Show details for tpm-0" }));
    await fireEvent.click(screen.getByRole("button", { name: "Show details for yk-0" }));
    await waitFor(() => expect(screen.getByRole("region", { name: "yk-0 details" })).toHaveTextContent("Attestation"));

    rejectTpm(new Error("not found"));
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByText(/Could not load/)).toBeNull();
    expect(screen.getByRole("region", { name: "yk-0 details" })).toHaveTextContent("Attestation");
  });

  it("reports a details failure with the fix", async () => {
    await session({ "backends:read": true });
    list.mockResolvedValue({ backends: [tpm] } as ListBackendsResponse);
    get.mockRejectedValue(new Error("not found"));
    render(BackendsView);

    await fireEvent.click(await screen.findByRole("button", { name: "Show details for tpm-0" }));

    expect(await screen.findByText(/Could not load tpm-0: not found/)).toBeInTheDocument();
  });

  it("disables details without backends:read, says why, and makes no SDK call", async () => {
    await session({ "backends:list": true });
    list.mockResolvedValue({ backends: [tpm] } as ListBackendsResponse);
    render(BackendsView);

    const btn = await screen.findByRole("button", { name: "Show details for tpm-0" });
    expect(btn).toBeDisabled();
    const reason = "Your role does not allow reading backend details (backends:read).";
    expect(btn).toHaveAttribute("title", reason);
    const describedBy = btn.getAttribute("aria-describedby");
    expect(describedBy).toBeTruthy();
    expect(document.getElementById(describedBy!)).toHaveTextContent(reason);

    await fireEvent.click(btn);
    expect(get).not.toHaveBeenCalled();
  });
});

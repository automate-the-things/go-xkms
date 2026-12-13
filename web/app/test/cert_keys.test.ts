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
import { render, screen, fireEvent, waitFor, within } from "@testing-library/svelte";
import type { ListCertsResponse, GetCertResponse, GetCertChainResponse, SuccessResponse } from "@go-xkms/sdk";

// spyWindowConfirm answers yes, so a view still using window.confirm fails the assertions.
function spyWindowConfirm() {
  return vi.spyOn(window, "confirm").mockReturnValue(true);
}

function confirmDialog(): Promise<HTMLElement> {
  return screen.findByRole("dialog");
}

const list = vi.fn<() => Promise<ListCertsResponse>>();
const get = vi.fn<(id: string, backend: string) => Promise<GetCertResponse>>();
const getChain = vi.fn<(id: string) => Promise<GetCertChainResponse>>();
const del = vi.fn<(id: string, backend: string) => Promise<SuccessResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    backends: { list: async () => ({ backends: [{ id: "pkcs8" }] }) },
    certs: { list, get, getChain, delete: del },
  }),
  resetSDKClient: () => {},
}));

const toasts: Array<{ kind: string; message: string }> = [];
vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    toasts.push({ kind, message });
  },
}));

const canMock = vi.fn<(resource: string, action: string) => boolean>();
vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => canMock(resource, action),
  hasCapability: () => false,
}));

import CertDetailView from "../src/views/CertDetailView.svelte";
import { parseHash } from "../src/stores/router.svelte.ts";

beforeEach(() => {
  vi.clearAllMocks();
  toasts.length = 0;
  window.location.hash = "";
  canMock.mockReturnValue(true);
  list.mockResolvedValue({
    certificates: [{ key_id: "cert-1", subject: "CN=a", not_after: "2099-01-01T00:00:00Z" }],
    pagination: { page: 1, page_size: 50, total: 1, has_more: false },
  });
  get.mockResolvedValue({ key_id: "cert-1", certificate_pem: "PEM" });
  getChain.mockResolvedValue({ key_id: "cert-1", cert_chain_pem: [] });
  del.mockResolvedValue({ success: true } as SuccessResponse);
});

describe("certificate key link", () => {
  it("routes #/keys/<id> to the key list with the id", () => {
    expect(parseHash("#/keys/cert-1")).toMatchObject({ name: "keys", params: { key: "cert-1", tab: "overview" } });
  });

  it("links the certificate to its key detail on the backend that holds it", async () => {
    render(CertDetailView, { props: { id: "cert-1", tab: "overview" } });

    const link = await screen.findByRole("link", { name: "Open key cert-1" });
    // Another backend may hold a key with the same ID: the link names this one.
    await waitFor(() => expect(link).toHaveAttribute("href", "#/keys/cert-1?backend=pkcs8"));
  });

  it("names the backend the route gave the certificate", async () => {
    render(CertDetailView, { props: { id: "cert-1", tab: "overview", backendId: "pkcs8" } });

    const link = await screen.findByRole("link", { name: "Open key cert-1" });
    expect(link).toHaveAttribute("href", "#/keys/cert-1?backend=pkcs8");
  });
});

describe("certificate delete", () => {
  it("deletes only after the certificate id is typed and names what is deleted", async () => {
    const confirmSpy = spyWindowConfirm();
    render(CertDetailView, { props: { id: "cert-1", tab: "overview" } });

    await fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    const dialog = await confirmDialog();
    expect(dialog.textContent).toContain("certificate cert-1");
    const confirm = within(dialog).getByRole("button", { name: "Delete" });
    expect(confirm).toBeDisabled();

    const input = within(dialog).getByLabelText(/Type cert-1 to confirm/);
    await fireEvent.input(input, { target: { value: "cert-" } });
    expect(confirm).toBeDisabled();
    await fireEvent.click(confirm);
    expect(del).not.toHaveBeenCalled();

    await fireEvent.input(input, { target: { value: "cert-1" } });
    expect(confirm).toBeEnabled();
    await fireEvent.click(confirm);

    await waitFor(() => expect(del).toHaveBeenCalledWith("cert-1", "pkcs8"));
    expect(toasts).toContainEqual({ kind: "success", message: "Deleted certificate cert-1." });
    expect(window.location.hash).toBe("#/certs");
    expect(confirmSpy).not.toHaveBeenCalled();
  });

  it("hides Delete and makes no delete call for a role without certs revoke", async () => {
    canMock.mockImplementation((r, a) => !(r === "certs" && a === "revoke"));
    render(CertDetailView, { props: { id: "cert-1", tab: "overview" } });

    await screen.findByText("CN=a");
    expect(screen.getByText(/You cannot delete certificates/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
    expect(del).not.toHaveBeenCalled();
  });
});

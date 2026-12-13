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
import type { ListCertsResponse, GetCertResponse, GetCertChainResponse } from "@go-xkms/sdk";

const list = vi.fn<() => Promise<ListCertsResponse>>();
const get = vi.fn<(id: string, backend: string) => Promise<GetCertResponse>>();
const getChain = vi.fn<(id: string) => Promise<GetCertChainResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ backends: { list: async () => ({ backends: [{ id: "pkcs8" }] }) }, certs: { list, get, getChain } }),
  resetSDKClient: () => {},
}));

const toasts: Array<{ kind: string; message: string }> = [];
vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    toasts.push({ kind, message });
  },
}));

import CertificatesView from "../src/views/CertificatesView.svelte";

const certOne = {
  key_id: "cert-1",
  subject: "CN=server.example.com",
  issuer: "CN=xKMS CA",
  not_before: "2026-01-01",
  not_after: "2027-01-01",
  serial_number: "0a",
};

beforeEach(() => {
  vi.clearAllMocks();
  toasts.length = 0;
});

describe("CertificatesView", () => {
  it("shows a loading spinner then the resolved certificates", async () => {
    list.mockResolvedValue({ certificates: [certOne], pagination: { page: 1, page_size: 50, total: 1, has_more: false } });

    render(CertificatesView);
    expect(document.querySelector(".loading-spinner")).not.toBeNull();

    await waitFor(() => expect(screen.getByText("cert-1")).toBeInTheDocument());
    expect(screen.getByText("CN=server.example.com")).toBeInTheDocument();
    expect(screen.getByText("2027-01-01")).toBeInTheDocument();
  });

  it("shows the empty message when no certificates are stored", async () => {
    list.mockResolvedValue({ certificates: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } });
    render(CertificatesView);

    expect(await screen.findByText("No certificates stored.")).toBeInTheDocument();
  });

  it("surfaces a list error", async () => {
    list.mockRejectedValue(new Error("cert store unavailable"));
    render(CertificatesView);

    expect(await screen.findByText("cert store unavailable")).toBeInTheDocument();
  });

  it("opens the certificate detail page on row click", async () => {
    list.mockResolvedValue({ certificates: [certOne], pagination: { page: 1, page_size: 50, total: 1, has_more: false } });
    window.location.hash = "";

    render(CertificatesView);
    await screen.findByText("cert-1");
    await fireEvent.click(screen.getByText("cert-1"));

    await waitFor(() => expect(window.location.hash).toBe("#/certs/cert-1?backend=pkcs8"));
    // The detail page loads the certificate itself; the list makes no detail calls.
    expect(get).not.toHaveBeenCalled();
    expect(getChain).not.toHaveBeenCalled();
    expect(toasts).toEqual([]);
  });
});

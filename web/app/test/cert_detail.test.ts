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
import type {
  ListCertsResponse,
  GetCertResponse,
  GetCertChainResponse,
  GetTLSCertificateResponse,
} from "@go-xkms/sdk";

const list = vi.fn<() => Promise<ListCertsResponse>>();
const get = vi.fn<(id: string, backend: string) => Promise<GetCertResponse>>();
const getChain = vi.fn<(id: string) => Promise<GetCertChainResponse>>();
const tlsBundle = vi.fn<(id: string) => Promise<GetTLSCertificateResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    backends: { list: async () => ({ backends: [{ id: "pkcs8" }] }) },
    certs: { list, get, getChain, tlsBundle },
  }),
  resetSDKClient: () => {},
}));

const toasts: Array<{ kind: string; message: string }> = [];
vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    toasts.push({ kind, message });
  },
}));

const downloads: Array<{ name: string; text: string }> = [];
vi.mock("../src/lib/pem.ts", async (orig) => ({
  ...(await orig<typeof import("../src/lib/pem.ts")>()),
  downloadText: (name: string, text: string) => {
    downloads.push({ name, text });
  },
}));

import CertDetailView from "../src/views/CertDetailView.svelte";
import { parseHash } from "../src/stores/router.svelte.ts";
import { certTabPath } from "../src/lib/certDetail.ts";

const pem = (body: string): string => `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----`;

const leaf = {
  key_id: "cert-1",
  subject: "CN=server.example.com",
  issuer: "CN=Intermediate",
  not_before: "2026-01-01T00:00:00Z",
  not_after: "2027-01-01T00:00:00Z",
  serial_number: "0a",
  certificate_pem: pem("LEAF"),
};
const intermediate = {
  key_id: "int-1",
  subject: "CN=Intermediate",
  issuer: "CN=Root",
  not_before: "2025-01-01T00:00:00Z",
  not_after: "2030-01-01T00:00:00Z",
  serial_number: "0b",
  certificate_pem: pem("INT"),
};
const page = { page: 1, page_size: 50, total: 2, has_more: false };

beforeEach(() => {
  vi.clearAllMocks();
  toasts.length = 0;
  downloads.length = 0;
  window.location.hash = "";
  list.mockResolvedValue({ certificates: [leaf, intermediate], pagination: page });
  get.mockResolvedValue({ key_id: "cert-1", certificate_pem: pem("LEAF") });
  getChain.mockResolvedValue({ key_id: "cert-1", cert_chain_pem: [pem("LEAF"), pem("INT"), pem("ROOT")] });
  tlsBundle.mockResolvedValue({ key_id: "cert-1", certificate_pem: pem("LEAF"), chain_pem: [pem("INT")] });
});

describe("certificate detail route", () => {
  it("parses the certificate id and tab from the hash", () => {
    expect(parseHash("#/certs/cert-1/chain")).toMatchObject({
      name: "certificates",
      params: { id: "cert-1", tab: "chain" },
    });
    expect(parseHash("#/certs/cert%2F2")).toMatchObject({ name: "certificates", params: { id: "cert/2" } });
    expect(parseHash("#/certs").params).toEqual({});
  });

  it("carries the certificate's backend in the route", () => {
    expect(parseHash("#/certs/cert-1/chain?backend=tpm2")).toMatchObject({
      name: "certificates",
      params: { id: "cert-1", tab: "chain", backend: "tpm2" },
    });
    expect(parseHash("#/certs/cert-1?backend=a%2Fb").params).toEqual({ id: "cert-1", backend: "a/b" });
    expect(parseHash("#/certs/cert-1?other=x").name).toBe("not-found");
    expect(certTabPath("cert-1", "overview", "tpm2")).toBe("/certs/cert-1?backend=tpm2");
    expect(certTabPath("cert-1", "export", "a/b")).toBe("/certs/cert-1/export?backend=a%2Fb");
    expect(certTabPath("cert-1", "chain")).toBe("/certs/cert-1/chain");
  });
});

describe("CertDetailView", () => {
  it("renders the tabs with the certificate id and the overview fields", async () => {
    render(CertDetailView, { props: { id: "cert-1", tab: "overview", backendId: "pkcs8" } });

    expect(await screen.findByRole("heading", { name: "cert-1" })).toBeInTheDocument();
    const tabs = within(screen.getByRole("tablist")).getAllByRole("tab");
    expect(tabs.map((t) => t.textContent?.trim())).toEqual(["Overview", "Chain", "Export"]);
    expect(tabs[0]).toHaveAttribute("aria-selected", "true");
    expect(tabs[0]).toHaveAttribute("href", "#/certs/cert-1?backend=pkcs8");
    expect(tabs[1]).toHaveAttribute("href", "#/certs/cert-1/chain?backend=pkcs8");
    expect(await screen.findByText("CN=server.example.com")).toBeInTheDocument();
    expect(screen.getByText("CN=Intermediate")).toBeInTheDocument();
    expect(screen.getByText("0a")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /cert-1/ })).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith("cert-1", "pkcs8");
  });

  it("moves between tabs with the arrow keys and keeps the tab in the hash", async () => {
    render(CertDetailView, { props: { id: "cert-1", tab: "overview", backendId: "pkcs8" } });
    const tabs = within(await screen.findByRole("tablist")).getAllByRole("tab");

    await fireEvent.keyDown(tabs[0]!, { key: "ArrowRight" });
    expect(window.location.hash).toBe("#/certs/cert-1/chain?backend=pkcs8");
    await fireEvent.keyDown(tabs[0]!, { key: "ArrowLeft" });
    expect(window.location.hash).toBe("#/certs/cert-1/export?backend=pkcs8");
  });

  it("keeps the backend it found in the tab links", async () => {
    render(CertDetailView, { props: { id: "cert-1", tab: "overview" } });
    const tabs = within(await screen.findByRole("tablist")).getAllByRole("tab");

    await waitFor(() => expect(tabs[1]).toHaveAttribute("href", "#/certs/cert-1/chain?backend=pkcs8"));
  });

  it("lists the chain in the order getChain returns it", async () => {
    render(CertDetailView, { props: { id: "cert-1", tab: "chain" } });

    const items = await screen.findAllByRole("listitem");
    expect(items).toHaveLength(3);
    expect(items[0]!.textContent).toContain("CN=server.example.com");
    expect(items[1]!.textContent).toContain("CN=Intermediate");
    expect(items[1]!.textContent).toContain("2030-01-01");
    expect(items[2]!.textContent).toContain("Subject not available");
    expect(getChain).toHaveBeenCalledWith("cert-1", "pkcs8");
  });

  it("exports the PEM by copy and download and the TLS bundle by download", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    render(CertDetailView, { props: { id: "cert-1", tab: "export" } });

    await fireEvent.click(await screen.findByRole("button", { name: "Copy PEM" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(pem("LEAF")));
    expect(toasts).toContainEqual({ kind: "success", message: "Copied PEM." });

    await fireEvent.click(screen.getByRole("button", { name: "Download PEM" }));
    expect(downloads).toContainEqual({ name: "cert-1.pem", text: pem("LEAF") });

    await fireEvent.click(screen.getByRole("button", { name: "Download TLS bundle" }));
    await waitFor(() => expect(tlsBundle).toHaveBeenCalledWith("cert-1", "pkcs8"));
    await waitFor(() =>
      expect(downloads).toContainEqual({ name: "cert-1-bundle.pem", text: `${pem("LEAF")}\n${pem("INT")}\n` }),
    );
  });

  it("says what failed when the certificate cannot be loaded", async () => {
    get.mockRejectedValue(new Error("certificate not found"));
    render(CertDetailView, { props: { id: "cert-1", tab: "overview" } });

    expect(await screen.findByText(/certificate not found/)).toBeInTheDocument();
  });

  it("shows an empty chain without an error when getChain fails", async () => {
    getChain.mockRejectedValue(new Error("chain store unavailable"));
    render(CertDetailView, { props: { id: "cert-1", tab: "chain" } });

    expect(await screen.findByText("No chain is stored for this certificate.")).toBeInTheDocument();
    expect(screen.queryByText(/chain store unavailable/)).toBeNull();
  });

  it("warns instead of toasting success when the clipboard write fails", async () => {
    const writeText = vi.fn().mockRejectedValue(new Error("denied"));
    Object.assign(navigator, { clipboard: { writeText } });
    render(CertDetailView, { props: { id: "cert-1", tab: "export" } });

    await fireEvent.click(await screen.findByRole("button", { name: "Copy PEM" }));
    await waitFor(() => expect(toasts.map((t) => t.kind)).toEqual(["warning"]));
    expect(toasts[0]!.message).toMatch(/clipboard/);
  });
});

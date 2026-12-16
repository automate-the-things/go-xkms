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
  ListBackendsResponse,
  ListCertsResponse,
  GetCertResponse,
  GetCertChainResponse,
  GetTLSCertificateResponse,
  SuccessResponse,
} from "@go-xkms/sdk";

const pagination = { page: 1, page_size: 50, total: 1, has_more: false };

// rejectNoBackend answers like the REST handlers: an empty backend is a 400.
function rejectNoBackend(backend: string | undefined): void {
  if (!backend) throw new Error("backend is required");
}

const meMock = vi.fn();
const backendsList = vi.fn<() => Promise<ListBackendsResponse>>();
// sharedId puts a second cert-1 (CN=p) on pkcs8, so the id is on two backends.
let sharedId = false;
const list = vi.fn(async (backend?: string): Promise<ListCertsResponse> => {
  rejectNoBackend(backend);
  const certificates =
    backend === "tpm2"
      ? [{ key_id: "cert-1", subject: "CN=a", not_after: "2099-01-01T00:00:00Z" }]
      : sharedId
        ? [{ key_id: "cert-1", subject: "CN=p", not_after: "2098-01-01T00:00:00Z" }]
        : [];
  return { certificates, pagination };
});
const get = vi.fn(async (id: string, backend: string): Promise<GetCertResponse> => {
  rejectNoBackend(backend);
  return { key_id: id, certificate_pem: "PEM" };
});
const getChain = vi.fn(async (id: string, backend?: string): Promise<GetCertChainResponse> => {
  rejectNoBackend(backend);
  return { key_id: id, cert_chain_pem: [] };
});
const tlsBundle = vi.fn(async (id: string, backend?: string): Promise<GetTLSCertificateResponse> => {
  rejectNoBackend(backend);
  return { key_id: id, certificate_pem: "PEM", chain_pem: [] } as GetTLSCertificateResponse;
});
const del = vi.fn(async (_id: string, backend: string): Promise<SuccessResponse> => {
  rejectNoBackend(backend);
  return { success: true } as SuccessResponse;
});

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    auth: { me: meMock },
    backends: { list: backendsList },
    certs: { list, get, getChain, tlsBundle, delete: del },
  }),
  resetSDKClient: () => {},
}));

const toasts: Array<{ kind: string; message: string }> = [];
vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    toasts.push({ kind, message });
  },
}));

vi.mock("../src/lib/pem.ts", () => ({ downloadText: vi.fn() }));

import CertDetailView from "../src/views/CertDetailView.svelte";
import CertificatesView from "../src/views/CertificatesView.svelte";
import { loadSession, clearSession } from "../src/stores/session.svelte.ts";

async function signIn(perms: Record<string, boolean>): Promise<void> {
  meMock.mockResolvedValue({ subject: "u1", permissions: perms, capabilities: {} });
  await loadSession();
}

const reader = { "certs:list": true, "certs:read": true };

beforeEach(() => {
  vi.clearAllMocks();
  clearSession();
  toasts.length = 0;
  sharedId = false;
  window.location.hash = "";
  backendsList.mockResolvedValue({
    backends: [
      { id: "pkcs8", type: "pkcs8", hardware_backed: false, capabilities: {} },
      { id: "tpm2", type: "tpm2", hardware_backed: true, capabilities: {} },
    ],
    pagination,
  } as unknown as ListBackendsResponse);
});

describe("certificate backend", () => {
  it("reads the certificate and its chain from the backend that holds it", async () => {
    await signIn(reader);
    render(CertDetailView, { props: { id: "cert-1", tab: "overview" } });

    await screen.findByText("CN=a");
    await waitFor(() => expect(get).toHaveBeenCalledWith("cert-1", "tpm2"));
    expect(getChain).toHaveBeenCalledWith("cert-1", "tpm2");
    expect(screen.queryByText(/Could not load certificate/)).toBeNull();
  });

  it("downloads the TLS bundle from the certificate's backend", async () => {
    await signIn(reader);
    render(CertDetailView, { props: { id: "cert-1", tab: "export" } });

    await fireEvent.click(await screen.findByRole("button", { name: /TLS bundle/ }));
    await waitFor(() => expect(tlsBundle).toHaveBeenCalledWith("cert-1", "tpm2"));
    expect(toasts).toContainEqual({ kind: "success", message: "Downloaded TLS bundle." });
  });

  it("deletes the certificate on its backend", async () => {
    await signIn({ ...reader, "certs:revoke": true });
    render(CertDetailView, { props: { id: "cert-1", tab: "overview" } });

    await fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    const dialog = await screen.findByRole("dialog");
    await fireEvent.input(within(dialog).getByLabelText(/Type cert-1 to confirm/), { target: { value: "cert-1" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));

    await waitFor(() => expect(del).toHaveBeenCalledWith("cert-1", "tpm2"));
    expect(toasts).toContainEqual({ kind: "success", message: "Deleted certificate cert-1." });
  });

  it("names the missing certificate when no backend holds it", async () => {
    await signIn(reader);
    render(CertDetailView, { props: { id: "missing", tab: "overview" } });

    expect(await screen.findByText(/Could not load certificate missing/)).toBeInTheDocument();
    expect(get).not.toHaveBeenCalled();
  });
});

describe("certificate id on two backends", () => {
  it("opens the clicked row's backend, not the first that holds the id", async () => {
    sharedId = true;
    await signIn(reader);
    render(CertificatesView);

    await fireEvent.click(await screen.findByText("tpm2"));
    await waitFor(() => expect(window.location.hash).toBe("#/certs/cert-1?backend=tpm2"));
    await fireEvent.click(screen.getByText("pkcs8"));
    await waitFor(() => expect(window.location.hash).toBe("#/certs/cert-1?backend=pkcs8"));
  });

  it("reads, deletes and links tabs on the backend the route names", async () => {
    sharedId = true;
    await signIn({ ...reader, "certs:revoke": true });
    render(CertDetailView, { props: { id: "cert-1", tab: "overview", backendId: "tpm2" } });

    await screen.findByText("CN=a");
    expect(screen.queryByText("CN=p")).toBeNull();
    await waitFor(() => expect(get).toHaveBeenCalledWith("cert-1", "tpm2"));
    expect(get).not.toHaveBeenCalledWith("cert-1", "pkcs8");
    expect(getChain).toHaveBeenCalledWith("cert-1", "tpm2");
    expect(list).not.toHaveBeenCalledWith("pkcs8", expect.anything());
    expect(screen.getByRole("tab", { name: "Chain" })).toHaveAttribute("href", "#/certs/cert-1/chain?backend=tpm2");

    await fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    const dialog = await screen.findByRole("dialog");
    await fireEvent.input(within(dialog).getByLabelText(/Type cert-1 to confirm/), { target: { value: "cert-1" } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(del).toHaveBeenCalledWith("cert-1", "tpm2"));
  });

  it("says the named backend does not hold the certificate", async () => {
    await signIn(reader);
    render(CertDetailView, { props: { id: "cert-1", tab: "overview", backendId: "pkcs8" } });

    expect(await screen.findByText(/backend pkcs8 does not hold it/)).toBeInTheDocument();
    expect(get).not.toHaveBeenCalled();
  });
});

describe("certificate delete permission", () => {
  it("offers Delete to a role holding certs:revoke", async () => {
    await signIn({ ...reader, "certs:revoke": true });
    render(CertDetailView, { props: { id: "cert-1", tab: "overview" } });

    expect(await screen.findByRole("button", { name: "Delete" })).toBeInTheDocument();
    expect(screen.queryByText(/You cannot delete certificates/)).toBeNull();
  });

  it("hides Delete for a role holding only certs:delete", async () => {
    await signIn({ ...reader, "certs:delete": true });
    render(CertDetailView, { props: { id: "cert-1", tab: "overview" } });

    await screen.findByText("CN=a");
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
    expect(screen.getByText(/You cannot delete certificates/)).toBeInTheDocument();
  });
});

describe("certificate list backend", () => {
  it("lists each backend's certificates and never asks for an empty backend", async () => {
    await signIn(reader);
    render(CertificatesView);

    expect(await screen.findByText("cert-1")).toBeInTheDocument();
    expect(list).toHaveBeenCalledWith("pkcs8", { page: 1 });
    expect(list).toHaveBeenCalledWith("tpm2", { page: 1 });
    expect(list.mock.calls.every(([b]) => typeof b === "string" && b !== "")).toBe(true);
    expect(screen.getByText("tpm2")).toBeInTheDocument();
    expect(screen.queryByText(/backend is required/)).toBeNull();
  });

  it("opens the certificate detail from its row", async () => {
    await signIn(reader);
    render(CertificatesView);

    await fireEvent.click(await screen.findByText("cert-1"));
    await waitFor(() => expect(window.location.hash).toContain("cert-1"));
  });

  it("says backends:list is needed when the backends cannot be listed", async () => {
    backendsList.mockRejectedValue(new Error("forbidden"));
    await signIn(reader);
    render(CertificatesView);

    expect(await screen.findByText(/needs backends:list/)).toBeInTheDocument();
    expect(list).not.toHaveBeenCalled();
  });
});

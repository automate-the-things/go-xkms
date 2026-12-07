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
import { render, screen, waitFor, within } from "@testing-library/svelte";
import { XkmsApiError } from "@go-xkms/sdk";
import type { HealthCheckResponse, HealthResponse } from "@go-xkms/sdk";

const page = (total: number) => ({ page: 1, page_size: 50, total, has_more: false });

// GET /health answers "healthy" whatever the dependencies say (HealthHandler);
// GET /health/ready aggregates the checks, answering 503 when one failed.
const health = vi.fn<() => Promise<HealthResponse>>();
const ready = vi.fn<() => Promise<HealthCheckResponse>>();
type PageQuery = { page?: number; page_size?: number };
const keysList = vi.fn<(backend?: string, page?: PageQuery) => Promise<unknown>>();
const certsList = vi.fn<(backend?: string, page?: PageQuery) => Promise<unknown>>();

// The REST handlers answer 400 to a key or certificate list without a backend.
function perBackend(rows: Record<string, unknown>): (backend?: string) => Promise<unknown> {
  return (backend?: string) =>
    backend && backend in rows ? Promise.resolve(rows[backend]) : Promise.reject(new Error("backend is required"));
}
const backendsList = vi.fn<() => Promise<unknown>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    health: { health, ready },
    keys: { list: keysList },
    certs: { list: certsList },
    backends: { list: backendsList },
  }),
  resetSDKClient: () => {},
}));

let granted = new Set<string>();
vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => granted.has(`${resource}:${action}`),
  hasCapability: () => false,
  sessionStore: { me: {} },
}));

import DashboardView from "../src/views/DashboardView.svelte";

const ALL = ["keys:list", "keys:create", "certs:list", "backends:list"];

function populated(): void {
  keysList.mockImplementation(
    perBackend({
      soft: { keys: [{}, {}], pagination: page(2) },
      pkcs11: { keys: [{}], pagination: page(1) },
    }),
  );
  certsList.mockImplementation(
    perBackend({
      soft: { certificates: [{}], pagination: page(1) },
      pkcs11: { certificates: [], pagination: page(0) },
    }),
  );
  backendsList.mockResolvedValue({ backends: [{ id: "soft" }, { id: "pkcs11" }], pagination: page(2) });
}

function empty(): void {
  keysList.mockImplementation(perBackend({ soft: { keys: [], pagination: page(0) } }));
  certsList.mockImplementation(perBackend({ soft: { certificates: [], pagination: page(0) } }));
  backendsList.mockResolvedValue({ backends: [{ id: "soft" }], pagination: page(1) });
}

beforeEach(() => {
  vi.clearAllMocks();
  granted = new Set(ALL);
  ready.mockResolvedValue({ status: "healthy", message: "All checks passed" });
});

describe("DashboardView overview", () => {
  it("announces loading while the health check runs", async () => {
    health.mockReturnValue(new Promise(() => {}));
    populated();
    render(DashboardView);
    expect(screen.getByText("Checking service health…")).toBeInTheDocument();
  });

  it("shows a healthy service by text, with its version", async () => {
    health.mockResolvedValue({ status: "ok", version: "1.2.3" });
    populated();
    render(DashboardView);
    const region = await screen.findByRole("region", { name: "Service health" });
    await waitFor(() => expect(within(region).getByText("Healthy")).toBeInTheDocument());
    expect(within(region).getByText("Version 1.2.3")).toBeInTheDocument();
  });

  it("shows a degraded service from the readiness probe, not the always-healthy /health", async () => {
    health.mockResolvedValue({ status: "healthy", version: "1.2.3" });
    ready.mockResolvedValue({ status: "degraded", message: "Service is degraded" });
    populated();
    render(DashboardView);
    const region = await screen.findByRole("region", { name: "Service health" });
    await waitFor(() => expect(within(region).getByText("Degraded")).toBeInTheDocument());
    expect(within(region).queryByText("Healthy")).toBeNull();
    expect(within(region).getByText(/reports "degraded"/)).toBeInTheDocument();
    expect(within(region).getByText(/check the server logs/i)).toBeInTheDocument();
    expect(ready).toHaveBeenCalledOnce();
  });

  it("shows an unhealthy service when the readiness probe answers 503", async () => {
    health.mockResolvedValue({ status: "healthy", version: "1.2.3" });
    ready.mockRejectedValue(new XkmsApiError(503, "http_503", "Service Unavailable"));
    populated();
    render(DashboardView);
    const region = await screen.findByRole("region", { name: "Service health" });
    await waitFor(() => expect(within(region).getByText("Unhealthy")).toBeInTheDocument());
    expect(within(region).queryByText("Healthy")).toBeNull();
    expect(within(region).queryByRole("alert")).toBeNull();
    expect(within(region).getByText(/reports "unhealthy"/)).toBeInTheDocument();
    expect(within(region).getByText("Version 1.2.3")).toBeInTheDocument();
  });

  it("keeps the summary tiles when the health check fails, and retries it", async () => {
    ready.mockRejectedValueOnce(new Error("connection refused"));
    health.mockResolvedValue({ status: "healthy" });
    populated();
    render(DashboardView);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Could not reach the health check: connection refused");
    expect(alert).toHaveTextContent(/try again/i);
    const keys = await screen.findByRole("region", { name: "Keys" });
    await waitFor(() => expect(within(keys).getByText("3")).toBeInTheDocument());

    screen.getByRole("button", { name: "Check again" }).click();
    await waitFor(() => expect(screen.getByText("Healthy")).toBeInTheDocument());
    expect(ready).toHaveBeenCalledTimes(2);
  });

  it("shows each tile's count with a link to its screen", async () => {
    health.mockResolvedValue({ status: "ok" });
    populated();
    render(DashboardView);
    const keys = await screen.findByRole("region", { name: "Keys" });
    await waitFor(() => expect(within(keys).getByText("3")).toBeInTheDocument());
    expect(within(keys).getByRole("link", { name: "View keys" })).toHaveAttribute("href", "#/keys");
    const certs = screen.getByRole("region", { name: "Certificates" });
    await waitFor(() => expect(within(certs).getByText("1")).toBeInTheDocument());
    expect(within(certs).getByRole("link", { name: "View certificates" })).toHaveAttribute("href", "#/certs");
    const backends = screen.getByRole("region", { name: "Backends" });
    await waitFor(() => expect(within(backends).getByText("2")).toBeInTheDocument());
    expect(within(backends).getByRole("link", { name: "View backends" })).toHaveAttribute("href", "#/backends");
  });

  it("keeps the other tiles when one tile's call fails", async () => {
    health.mockResolvedValue({ status: "ok" });
    populated();
    certsList.mockRejectedValue(new Error("timeout"));
    render(DashboardView);
    const certs = await screen.findByRole("region", { name: "Certificates" });
    await waitFor(() =>
      expect(within(certs).getByText("Could not load certificates: timeout. Reload the page to try again.")).toBeInTheDocument(),
    );
    const keys = screen.getByRole("region", { name: "Keys" });
    await waitFor(() => expect(within(keys).getByText("3")).toBeInTheDocument());
    const backends = screen.getByRole("region", { name: "Backends" });
    expect(within(backends).getByText("2")).toBeInTheDocument();
  });

  it("leaves out tiles the role lacks and makes no call for them", async () => {
    granted = new Set(["keys:list"]);
    health.mockResolvedValue({ status: "ok" });
    populated();
    render(DashboardView);
    await screen.findByRole("region", { name: "Keys" });
    expect(screen.queryByRole("region", { name: "Certificates" })).toBeNull();
    expect(screen.queryByRole("region", { name: "Backends" })).toBeNull();
    expect(certsList).not.toHaveBeenCalled();
    expect(backendsList).not.toHaveBeenCalled();
    expect(keysList).not.toHaveBeenCalled();
    expect(await screen.findByText(/Counting keys needs the backends:list permission/)).toBeInTheDocument();
  });

  it("counts keys and certificates across every backend, each call naming its backend", async () => {
    health.mockResolvedValue({ status: "ok" });
    populated();
    render(DashboardView);
    const keys = await screen.findByRole("region", { name: "Keys" });
    await waitFor(() => expect(within(keys).getByText("3")).toBeInTheDocument());
    const certs = screen.getByRole("region", { name: "Certificates" });
    await waitFor(() => expect(within(certs).getByText("1")).toBeInTheDocument());
    expect(keysList.mock.calls.map((c) => c[0]).sort()).toEqual(["pkcs11", "soft"]);
    expect(certsList.mock.calls.map((c) => c[0]).sort()).toEqual(["pkcs11", "soft"]);
    expect(backendsList).toHaveBeenCalledOnce();
  });

  it("asks for one record per backend and counts from pagination.total", async () => {
    health.mockResolvedValue({ status: "ok" });
    populated();
    render(DashboardView);
    const keys = await screen.findByRole("region", { name: "Keys" });
    await waitFor(() => expect(within(keys).getByText("3")).toBeInTheDocument());
    // An unpaginated list returns every record; the count needs only the total.
    for (const call of [...keysList.mock.calls, ...certsList.mock.calls]) {
      expect(call[1]).toEqual({ page: 1, page_size: 1 });
    }
    expect(keysList).toHaveBeenCalledTimes(2);
    expect(certsList).toHaveBeenCalledTimes(2);
  });

  it("says so when the role may see no summary at all", async () => {
    granted = new Set();
    health.mockResolvedValue({ status: "ok" });
    render(DashboardView);
    expect(await screen.findByText(/Your role has no keys, certificates or backends to show/)).toBeInTheDocument();
    expect(keysList).not.toHaveBeenCalled();
    expect(certsList).not.toHaveBeenCalled();
    expect(backendsList).not.toHaveBeenCalled();
  });

  it("invites the next action on an empty system", async () => {
    health.mockResolvedValue({ status: "ok" });
    empty();
    render(DashboardView);
    const next = await screen.findByRole("region", { name: "Get started" });
    expect(within(next).getByText(/No keys yet/)).toBeInTheDocument();
    expect(within(next).getByRole("link", { name: "Generate a key" })).toHaveAttribute("href", "#/keys");
  });

  it("disables the next action with its reason when the role cannot generate keys", async () => {
    granted = new Set(["keys:list", "certs:list", "backends:list"]);
    health.mockResolvedValue({ status: "ok" });
    empty();
    render(DashboardView);
    const next = await screen.findByRole("region", { name: "Get started" });
    const action = within(next).getByRole("button", { name: "Generate a key" });
    expect(action).toBeDisabled();
    const reason = "Your role cannot generate keys. Ask an administrator for the keys:create permission.";
    expect(action).toHaveAttribute("title", reason);
    const describedBy = action.getAttribute("aria-describedby");
    expect(describedBy).toBeTruthy();
    expect(document.getElementById(describedBy as string)).toHaveTextContent(reason);
    expect(within(next).queryByRole("link", { name: "Generate a key" })).toBeNull();
  });

  it("shows no next action when the system has keys", async () => {
    health.mockResolvedValue({ status: "ok" });
    populated();
    render(DashboardView);
    const keys = await screen.findByRole("region", { name: "Keys" });
    await waitFor(() => expect(within(keys).getByText("3")).toBeInTheDocument());
    expect(screen.queryByRole("region", { name: "Get started" })).toBeNull();
  });
});

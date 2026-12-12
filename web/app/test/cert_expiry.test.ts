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
import { render, screen, within } from "@testing-library/svelte";
import type { ListCertsResponse, GetCertResponse, GetCertChainResponse } from "@go-xkms/sdk";

const list = vi.fn<() => Promise<ListCertsResponse>>();
const get = vi.fn<(id: string, backend: string) => Promise<GetCertResponse>>();
const getChain = vi.fn<(id: string) => Promise<GetCertChainResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    backends: { list: async () => ({ backends: [{ id: "pkcs8" }] }) },
    certs: { list, get, getChain },
  }),
  resetSDKClient: () => {},
}));
vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));

import { certExpiry, sortByExpiry } from "../src/lib/certExpiry.ts";
import CertificatesView from "../src/views/CertificatesView.svelte";
import CertDetailView from "../src/views/CertDetailView.svelte";

const DAY = 24 * 60 * 60 * 1000;
const now = new Date("2026-12-01T00:00:00Z");
const at = (ms: number): string => new Date(now.getTime() + ms).toISOString();

describe("certExpiry", () => {
  it("is Valid beyond 30 days", () => {
    expect(certExpiry(at(30 * DAY + 1), now)).toMatchObject({ state: "valid", label: "Valid", textClass: "text-verdigris-text" });
  });

  it("expires in N days from 30 days down to the last millisecond", () => {
    expect(certExpiry(at(30 * DAY), now)).toMatchObject({ state: "expiring", label: "Expires in 30 days", textClass: "text-ochre-text" });
    expect(certExpiry(at(DAY), now).label).toBe("Expires in 1 day");
    expect(certExpiry(at(1), now).label).toBe("Expires in 1 day");
  });

  it("is Expired at and after not_after", () => {
    expect(certExpiry(at(0), now)).toMatchObject({ state: "expired", label: "Expired", textClass: "text-wax-text" });
    expect(certExpiry(at(-DAY), now).state).toBe("expired");
  });

  it("says the validity is unknown without a parsable not_after", () => {
    expect(certExpiry(undefined, now)).toMatchObject({ state: "unknown", label: "Validity unknown", textClass: "" });
    expect(certExpiry("not a date", now).state).toBe("unknown");
  });

  it("sorts soonest expiry first and unknown last", () => {
    const certs = [
      { key_id: "late", not_after: at(400 * DAY) },
      { key_id: "none" },
      { key_id: "gone", not_after: at(-5 * DAY) },
      { key_id: "soon", not_after: at(3 * DAY) },
    ];
    expect(sortByExpiry(certs).map((c) => c.key_id)).toEqual(["gone", "soon", "late", "none"]);
    expect(certs[0]!.key_id).toBe("late");
  });
});

describe("expiry state in the views", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(now);
    list.mockResolvedValue({
      certificates: [
        { key_id: "valid-1", subject: "CN=valid", not_after: at(90 * DAY) },
        { key_id: "expired-1", subject: "CN=expired", not_after: at(-DAY) },
        { key_id: "soon-1", subject: "CN=soon", not_after: at(10 * DAY) },
      ],
      pagination: { page: 1, page_size: 50, total: 3, has_more: false },
    });
    get.mockResolvedValue({ key_id: "soon-1", certificate_pem: "" });
    getChain.mockResolvedValue({ key_id: "soon-1", cert_chain_pem: [] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("lists certificates by expiry with the state as coloured text", async () => {
    render(CertificatesView);
    await screen.findByText("valid-1");

    const rows = screen.getAllByRole("row").slice(1);
    expect(rows.map((r) => within(r).getAllByRole("cell")[0]!.textContent?.trim())).toEqual([
      "expired-1",
      "soon-1",
      "valid-1",
    ]);
    expect(within(rows[0]!).getByText("Expired")).toHaveClass("text-wax-text");
    expect(within(rows[1]!).getByText("Expires in 10 days")).toHaveClass("text-ochre-text");
    expect(within(rows[2]!).getByText("Valid")).toHaveClass("text-verdigris-text");
  });

  it("shows the state on the detail overview", async () => {
    render(CertDetailView, { props: { id: "soon-1", tab: "overview" } });

    expect(await screen.findByText("Expires in 10 days")).toHaveClass("text-ochre-text");
  });
});

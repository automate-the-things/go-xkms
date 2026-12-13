// Unit tests for src/lib/certList.ts: GET /certs needs a backend, so the
// listing reads GET /backends first and every page of each backend.
import { describe, it, expect, vi } from "vitest";
import type { ListCertsResponse } from "@go-xkms/sdk";
import { findCertBackend, listAllCerts, listBackendCerts, type CertListClient } from "../src/lib/certList.ts";

type Pages = Record<string, { key_id: string }[][]>;

function client(pages: Pages, failing: string[] = []): { c: CertListClient; list: ReturnType<typeof vi.fn> } {
  const list = vi.fn(async (backend?: string, opts?: { page?: number }): Promise<ListCertsResponse> => {
    if (!backend) throw new Error("backend is required");
    if (failing.includes(backend)) throw new Error(`${backend} down`);
    const all = pages[backend] ?? [];
    const page = opts?.page ?? 1;
    return {
      certificates: all[page - 1] ?? [],
      pagination: { page, has_more: page < all.length },
    } as unknown as ListCertsResponse;
  });
  const backends = { list: async () => ({ backends: Object.keys(pages).map((id) => ({ id })) }) };
  return { c: { backends, certs: { list } } as unknown as CertListClient, list };
}

describe("certList", () => {
  it("reads every page of one backend", async () => {
    const { c, list } = client({ tpm2: [[{ key_id: "a" }], [{ key_id: "b" }]] });
    const certs = await listBackendCerts(c, "tpm2");
    expect(certs.map((x) => x.key_id)).toEqual(["a", "b"]);
    expect(list).toHaveBeenCalledTimes(2);
  });

  it("tags each certificate with its backend and skips a failing backend", async () => {
    const { c } = client({ pkcs8: [[{ key_id: "p" }]], tpm2: [[{ key_id: "t" }]], bad: [] }, ["bad"]);
    const certs = await listAllCerts(c);
    expect(certs.map((x) => [x.backend, x.key_id])).toEqual([
      ["pkcs8", "p"],
      ["tpm2", "t"],
    ]);
  });

  it("throws when every backend fails", async () => {
    const { c } = client({ bad: [] }, ["bad"]);
    await expect(listAllCerts(c)).rejects.toThrow("bad down");
  });

  it("names backends:list when the backends cannot be listed", async () => {
    const c = {
      backends: { list: async () => Promise.reject(new Error("403")) },
      certs: { list: vi.fn() },
    } as unknown as CertListClient;
    await expect(listAllCerts(c)).rejects.toThrow(/needs backends:list/);
    await expect(findCertBackend(c, "x")).rejects.toThrow(/needs backends:list/);
  });

  it("finds the backend holding a certificate on a later page", async () => {
    const { c } = client({ pkcs8: [[{ key_id: "p" }]], tpm2: [[{ key_id: "t" }], [{ key_id: "want" }]] });
    const found = await findCertBackend(c, "want");
    expect(found?.backend).toBe("tpm2");
    expect(found?.certs).toHaveLength(2);
    expect(await findCertBackend(c, "none")).toBeNull();
  });
});

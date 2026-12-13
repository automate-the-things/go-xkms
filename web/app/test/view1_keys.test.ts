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
import type { ListBackendsResponse, ListKeysResponse, TPMPolicyListResponse } from "@go-xkms/sdk";

const list = vi.fn<() => Promise<ListKeysResponse>>();
const generate = vi.fn();
const rotate = vi.fn();
const tpmPolicyList = vi.fn<() => Promise<TPMPolicyListResponse>>();
const backendsList = vi.fn<() => Promise<ListBackendsResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    keys: { list, generate, rotate },
    tpmPolicies: { list: tpmPolicyList },
    backends: { list: backendsList },
    // The key's metadata: an enabled key, so the version state gates alone.
    http: { request: async () => ({ metadata: { status: "enabled" } }) },
  }),
  resetSDKClient: () => {},
}));

const canMock = vi.fn<(resource: string, action: string) => boolean>();
vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => canMock(resource, action),
  hasCapability: () => false,
}));

const toasts: Array<{ kind: string; message: string }> = [];
vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    toasts.push({ kind, message });
  },
}));

import KeysView from "../src/views/KeysView.svelte";

const ecKey = { key_id: "ec-1", key_type: "ecdsa", algorithm: "ecdsa-p256", backend: "tpm2" };
const rsaKey = { key_id: "rsa-1", key_type: "rsa", algorithm: "rsa-2048", backend: "software" };

beforeEach(() => {
  vi.clearAllMocks();
  toasts.length = 0;
  // Default: every action permitted, matching the "signed-in admin" case.
  canMock.mockReturnValue(true);
  tpmPolicyList.mockResolvedValue({ policies: [] });
  backendsList.mockResolvedValue({
    backends: [{ id: "soft" }],
    pagination: { page: 1, page_size: 50, total: 1, has_more: false },
  } as ListBackendsResponse);
});

describe("KeysView", () => {
  it("shows a loading spinner then the resolved keys", async () => {
    list.mockResolvedValue({ keys: [ecKey, rsaKey], pagination: { page: 1, page_size: 50, total: 2, has_more: false } });

    render(KeysView);
    expect(document.querySelector(".loading-spinner")).not.toBeNull();

    await waitFor(() => expect(screen.getByText("ec-1")).toBeInTheDocument());
    expect(screen.getByText("rsa-2048")).toBeInTheDocument();
    expect(screen.getByText("tpm2")).toBeInTheDocument();
  });

  it("shows the empty-state message when there are no keys", async () => {
    list.mockResolvedValue({ keys: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } });
    render(KeysView);

    expect(await screen.findByText("No keys yet. Generate one to get started.")).toBeInTheDocument();
  });

  it("surfaces a list error", async () => {
    list.mockRejectedValue(new Error("key store unavailable"));
    render(KeysView);

    expect(await screen.findByText("key store unavailable")).toBeInTheDocument();
  });

  it("hides Generate and Import when the operator lacks keys:create / keys:import", async () => {
    canMock.mockReturnValue(false);
    list.mockResolvedValue({ keys: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } });

    render(KeysView);
    await screen.findByText("No keys yet. Generate one to get started.");

    expect(screen.queryByRole("button", { name: "+ Generate" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Import" })).toBeNull();
  });

  it("generates an ECDSA key with key_type as the algorithm and curve as the conditional extra", async () => {
    list.mockResolvedValue({ keys: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } });
    generate.mockResolvedValue({ key_id: "new-ec", key_type: "ecdsa" });

    render(KeysView);
    await screen.findByText("No keys yet. Generate one to get started.");
    await fireEvent.click(screen.getByRole("button", { name: "+ Generate" }));

    const keyIdInput = screen.getByPlaceholderText("my-key");
    await fireEvent.input(keyIdInput, { target: { value: "my-ec-key" } });
    // ecdsa is the default selection; curve defaults to P-256.
    list.mockResolvedValue({ keys: [{ ...ecKey, key_id: "my-ec-key" }], pagination: { page: 1, page_size: 50, total: 1, has_more: false } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate", hidden: true }));

    await waitFor(() => expect(generate).toHaveBeenCalledOnce());
    // An asymmetric key's algorithm is its key type; key_size must be absent
    // for an ecdsa request, and curve must be present.
    expect(generate.mock.calls[0]![0]).toEqual({
      key_id: "my-ec-key",
      backend: "soft",
      key_type: "ecdsa",
      algorithm: "ecdsa",
      exportable: false,
      curve: "P-256",
    });
    expect(toasts.some((t) => t.kind === "success" && t.message.includes("my-ec-key"))).toBe(true);
  });

  it("generates an RSA key with key_size instead of curve", async () => {
    list.mockResolvedValue({ keys: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } });
    generate.mockResolvedValue({ key_id: "new-rsa", key_type: "rsa" });

    render(KeysView);
    await screen.findByText("No keys yet. Generate one to get started.");
    await fireEvent.click(screen.getByRole("button", { name: "+ Generate" }));

    await fireEvent.input(screen.getByPlaceholderText("my-key"), { target: { value: "my-rsa-key" } });
    const typeSelect = screen.getByDisplayValue("ecdsa");
    await fireEvent.change(typeSelect, { target: { value: "rsa" } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate", hidden: true }));

    await waitFor(() => expect(generate).toHaveBeenCalledOnce());
    const req = generate.mock.calls[0]![0];
    expect(req).toEqual({
      key_id: "my-rsa-key",
      backend: "soft",
      key_type: "rsa",
      algorithm: "rsa",
      exportable: false,
      key_size: 2048,
    });
    expect(req).not.toHaveProperty("curve");
  });

  it("follows the overview's first-key action to a generation the server accepts", async () => {
    // The REST handlers answer 400 to a key list without a backend, and to a
    // generation without a backend or an algorithm.
    backendsList.mockResolvedValue({
      backends: [{ id: "soft" }, { id: "pkcs11" }],
      pagination: { page: 1, page_size: 50, total: 2, has_more: false },
    } as ListBackendsResponse);
    const empty = { keys: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } };
    list.mockImplementation(((backend?: string) =>
      backend ? Promise.resolve(empty) : Promise.reject(new Error("backend is required"))) as typeof list);
    generate.mockImplementation((req: Record<string, unknown>) =>
      req.backend && req.algorithm
        ? Promise.resolve({ key_id: req.key_id, key_type: req.key_type })
        : Promise.reject(new Error("missing backend or algorithm")),
    );

    render(KeysView);
    await screen.findByText("No keys yet. Generate one to get started.");
    expect(list.mock.calls.map((c) => (c as unknown[])[0]).sort()).toEqual(["pkcs11", "soft"]);

    await fireEvent.click(screen.getByRole("button", { name: "+ Generate" }));
    await fireEvent.input(screen.getByPlaceholderText("my-key"), { target: { value: "first-key" } });
    await fireEvent.change(await screen.findByLabelText("Backend"), { target: { value: "pkcs11" } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate", hidden: true }));

    await waitFor(() => expect(generate).toHaveBeenCalledOnce());
    expect(generate.mock.calls[0]![0]).toEqual({
      key_id: "first-key",
      backend: "pkcs11",
      key_type: "ecdsa",
      algorithm: "ecdsa",
      exportable: false,
      curve: "P-256",
    });
    await waitFor(() => expect(toasts.some((t) => t.kind === "success" && t.message.includes("first-key"))).toBe(true));
  });

  it("generates a symmetric key with algorithm instead of curve/key_size", async () => {
    list.mockResolvedValue({ keys: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } });
    generate.mockResolvedValue({ key_id: "new-sym", key_type: "symmetric" });

    render(KeysView);
    await screen.findByText("No keys yet. Generate one to get started.");
    await fireEvent.click(screen.getByRole("button", { name: "+ Generate" }));

    await fireEvent.input(screen.getByPlaceholderText("my-key"), { target: { value: "my-sym-key" } });
    const typeSelect = screen.getByDisplayValue("ecdsa");
    await fireEvent.change(typeSelect, { target: { value: "symmetric" } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate", hidden: true }));

    await waitFor(() => expect(generate).toHaveBeenCalledOnce());
    const req = generate.mock.calls[0]![0];
    expect(req).toEqual({
      key_id: "my-sym-key",
      backend: "soft",
      key_type: "symmetric",
      exportable: false,
      algorithm: "aes-256-gcm",
    });
  });

  it("defaults the TPM policy select to platform and omits tpm_policy from the request", async () => {
    list.mockResolvedValue({ keys: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } });
    tpmPolicyList.mockResolvedValue({
      policies: [
        {
          name: "high-assurance",
          branches: [{ conditions: [{ type: "pcr", bank: "sha256", pcrs: [0, 7] }] }],
          index: 1,
          approved: true,
          created_at: "",
        },
      ],
    });
    generate.mockResolvedValue({ key_id: "new-ec", key_type: "ecdsa" });

    render(KeysView);
    await screen.findByText("No keys yet. Generate one to get started.");
    await fireEvent.click(screen.getByRole("button", { name: "+ Generate" }));

    await waitFor(() => expect(tpmPolicyList).toHaveBeenCalledOnce());
    expect(await screen.findByDisplayValue("platform")).toBeInTheDocument();
    // The named policy fetched from the server is offered alongside it.
    expect(screen.getByRole("option", { name: "high-assurance", hidden: true })).toBeInTheDocument();

    await fireEvent.input(screen.getByPlaceholderText("my-key"), { target: { value: "my-ec-key" } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate", hidden: true }));

    await waitFor(() => expect(generate).toHaveBeenCalledOnce());
    expect(generate.mock.calls[0]![0]).not.toHaveProperty("tpm_policy");
  });

  it("binds the generated key to the selected named TPM policy", async () => {
    list.mockResolvedValue({ keys: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } });
    tpmPolicyList.mockResolvedValue({
      policies: [
        {
          name: "high-assurance",
          branches: [{ conditions: [{ type: "pcr", bank: "sha256", pcrs: [0, 7] }] }],
          index: 1,
          approved: true,
          created_at: "",
        },
      ],
    });
    generate.mockResolvedValue({ key_id: "new-ec", key_type: "ecdsa" });

    render(KeysView);
    await screen.findByText("No keys yet. Generate one to get started.");
    await fireEvent.click(screen.getByRole("button", { name: "+ Generate" }));
    await screen.findByDisplayValue("platform");

    await fireEvent.input(screen.getByPlaceholderText("my-key"), { target: { value: "my-ec-key" } });
    const tpmPolicySelect = screen.getByDisplayValue("platform");
    await fireEvent.change(tpmPolicySelect, { target: { value: "high-assurance" } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate", hidden: true }));

    await waitFor(() => expect(generate).toHaveBeenCalledOnce());
    expect(generate.mock.calls[0]![0]).toMatchObject({ tpm_policy: "high-assurance" });
  });

  it("falls back to the platform-only TPM policy option when the list call fails", async () => {
    list.mockResolvedValue({ keys: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } });
    tpmPolicyList.mockRejectedValue(new Error("tpm policy service unavailable"));

    render(KeysView);
    await screen.findByText("No keys yet. Generate one to get started.");
    await fireEvent.click(screen.getByRole("button", { name: "+ Generate" }));

    // The dialog still renders and defaults to "platform" despite the
    // failed fetch; the TPM policy capability is optional.
    expect(await screen.findByDisplayValue("platform")).toBeInTheDocument();
  });

  it("keeps the dialog open and shows the error when generation fails", async () => {
    list.mockResolvedValue({ keys: [], pagination: { page: 1, page_size: 50, total: 0, has_more: false } });
    generate.mockRejectedValue(new Error("key_id already exists"));

    render(KeysView);
    await screen.findByText("No keys yet. Generate one to get started.");
    await fireEvent.click(screen.getByRole("button", { name: "+ Generate" }));
    await fireEvent.input(screen.getByPlaceholderText("my-key"), { target: { value: "dup-key" } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate", hidden: true }));

    expect(await screen.findByText("key_id already exists")).toBeInTheDocument();
    // Dialog stays open (Cancel button is still present) so the operator can
    // correct the key id.
    expect(screen.getByRole("button", { name: "Cancel", hidden: true })).toBeInTheDocument();
  });

  it("opens the key detail drawer showing the clicked key's id", async () => {
    list.mockResolvedValue({ keys: [ecKey, rsaKey], pagination: { page: 1, page_size: 50, total: 2, has_more: false } });

    render(KeysView);
    await screen.findByText("ec-1");
    await fireEvent.click(screen.getByText("ec-1"));

    // KeyDetail renders the key id as a drawer heading and its
    // type/algorithm/backend summary line.
    expect(await screen.findByText("ecdsa · ecdsa-p256 · tpm2")).toBeInTheDocument();
  });

  it("closes the drawer and reloads the list when a KeyDetail mutation reports onChanged", async () => {
    list.mockResolvedValue({ keys: [ecKey], pagination: { page: 1, page_size: 50, total: 1, has_more: false } });
    rotate.mockResolvedValue({ success: true, key_id: "ec-1", key_type: "ecdsa" });

    render(KeysView);
    await screen.findByText("ec-1");
    await fireEvent.click(screen.getByText("ec-1"));
    await screen.findByText("ecdsa · ecdsa-p256 · tpm2");

    await fireEvent.click(screen.getByRole("tab", { name: "Policy" }));
    await fireEvent.click(screen.getByRole("button", { name: "Rotate" }));

    await waitFor(() => expect(rotate).toHaveBeenCalledWith("ec-1", "tpm2"));
    // onChanged clears `selected` (drawer closes) and reloads the key list.
    await waitFor(() => expect(screen.queryByText("ecdsa · ecdsa-p256 · tpm2")).toBeNull());
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
  });

  describe("key links", () => {
    async function at(hash: string): Promise<void> {
      const changed = new Promise<void>((r) => window.addEventListener("hashchange", () => r(), { once: true }));
      window.location.hash = hash;
      await changed;
    }

    beforeEach(async () => {
      list.mockResolvedValue({ keys: [ecKey, rsaKey], pagination: { page: 1, page_size: 50, total: 2, has_more: false } });
    });

    it("opens #/keys/<id>/<tab> on that key's section", async () => {
      await at("#/keys/rsa-1/policy");
      render(KeysView);
      await screen.findByText("rsa · rsa-2048 · software");
      expect(screen.getByRole("tab", { name: "Policy" })).toHaveAttribute("aria-selected", "true");
      await at("#/keys");
    });

    it("moves an open drawer to the section a new key link names", async () => {
      await at("#/keys/rsa-1/policy");
      render(KeysView);
      await screen.findByText("rsa · rsa-2048 · software");
      expect(screen.getByRole("tab", { name: "Policy" })).toHaveAttribute("aria-selected", "true");

      // Same key, another section, while the drawer is open.
      await at("#/keys/rsa-1/operations");
      await waitFor(() =>
        expect(screen.getByRole("tab", { name: "Operations" })).toHaveAttribute("aria-selected", "true"),
      );
      expect(screen.getByRole("tab", { name: "Policy" })).toHaveAttribute("aria-selected", "false");

      // Another key and operation, still without closing the drawer.
      await at("#/keys/ec-1/operations/sign");
      await screen.findByText("ecdsa · ecdsa-p256 · tpm2");
      await waitFor(() => expect(screen.getByRole("tab", { name: "Sign" })).toHaveAttribute("aria-selected", "true"));
      expect(screen.queryByText("rsa · rsa-2048 · software")).toBeNull();
      await at("#/keys");
    });

    it("starts a row click on the overview even after a link opened another section", async () => {
      await at("#/keys/rsa-1/policy");
      render(KeysView);
      await screen.findByText("rsa · rsa-2048 · software");
      await fireEvent.click(screen.getByText("ec-1"));
      await screen.findByText("ecdsa · ecdsa-p256 · tpm2");
      expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
      await at("#/keys");
    });

    it("redirects an old per-key operation route to its Operations tab", async () => {
      await at("#/keys/ec-1/sign");
      expect(window.location.hash).toBe("#/keys/ec-1/operations/sign");
      render(KeysView);
      await screen.findByText("ecdsa · ecdsa-p256 · tpm2");
      expect(screen.getByRole("tab", { name: "Operations" })).toHaveAttribute("aria-selected", "true");
      expect(screen.getByRole("tab", { name: "Sign" })).toHaveAttribute("aria-selected", "true");
      await fireEvent.click(screen.getAllByRole("button", { name: "Close" })[0]!);
      await waitFor(() => expect(window.location.hash).toBe("#/keys"));
    });

    it("says so when a key link names no listed key", async () => {
      await at("#/keys/gone-1");
      render(KeysView);
      await waitFor(() => expect(toasts.some((t) => t.kind === "error" && t.message.includes("gone-1"))).toBe(true));
      await at("#/keys");
    });
  });

  describe("a key id on two backends", () => {
    const onSoft = { key_id: "release", key_type: "SECRET", algorithm: "aes256-gcm", backend: "soft" };
    const onHsm = { key_id: "release", key_type: "SECRET", algorithm: "aes256-gcm", backend: "hsm" };

    async function at(hash: string): Promise<void> {
      const changed = new Promise<void>((r) => window.addEventListener("hashchange", () => r(), { once: true }));
      window.location.hash = hash;
      await changed;
    }

    beforeEach(() => {
      backendsList.mockResolvedValue({
        backends: [{ id: "soft" }, { id: "hsm" }],
        pagination: { page: 1, page_size: 50, total: 2, has_more: false },
      } as ListBackendsResponse);
      list.mockImplementation(((backend: string) =>
        Promise.resolve({
          keys: [backend === "hsm" ? onHsm : onSoft],
          pagination: { page: 1, page_size: 50, total: 1, has_more: false },
        })) as unknown as () => Promise<ListKeysResponse>);
    });

    it("opens the clicked row's key, not its namesake on another backend", async () => {
      render(KeysView);
      await waitFor(() => expect(screen.getAllByText("release")).toHaveLength(2));
      await fireEvent.click(screen.getAllByText("release")[1]!);
      expect(await screen.findByText("SECRET · aes256-gcm · hsm")).toBeInTheDocument();
      expect(screen.queryByText("SECRET · aes256-gcm · soft")).toBeNull();
    });

    it("opens a key link that names the backend on that backend's key", async () => {
      await at("#/keys/release/operations?backend=hsm");
      render(KeysView);
      expect(await screen.findByText("SECRET · aes256-gcm · hsm")).toBeInTheDocument();
      expect(screen.getByRole("tab", { name: "Operations" })).toHaveAttribute("aria-selected", "true");
      await at("#/keys");
    });

    it("opens no key for an ambiguous link and names the backends that hold it", async () => {
      await at("#/keys/release");
      render(KeysView);
      await waitFor(() =>
        expect(
          toasts.some((t) => t.kind === "error" && t.message.includes("soft") && t.message.includes("hsm")),
        ).toBe(true),
      );
      expect(screen.queryByText(/SECRET · aes256-gcm/)).toBeNull();
      await at("#/keys");
    });

    it("closes an open drawer when the next key link is ambiguous", async () => {
      await at("#/keys/release/operations?backend=hsm");
      render(KeysView);
      expect(await screen.findByText("SECRET · aes256-gcm · hsm")).toBeInTheDocument();
      // The address now names a key two backends hold: the hsm key must not
      // stay actionable under it.
      await at("#/keys/release");
      await waitFor(() => expect(screen.queryByText(/SECRET · aes256-gcm/)).toBeNull());
      expect(toasts.some((t) => t.kind === "error" && t.message.includes("soft") && t.message.includes("hsm"))).toBe(true);
      await at("#/keys");
    });

    it("closes an open drawer when the next key link names no listed key", async () => {
      await at("#/keys/release/operations?backend=hsm");
      render(KeysView);
      expect(await screen.findByText("SECRET · aes256-gcm · hsm")).toBeInTheDocument();
      await at("#/keys/gone-1");
      await waitFor(() => expect(screen.queryByText(/SECRET · aes256-gcm/)).toBeNull());
      await at("#/keys");
    });
  });
});

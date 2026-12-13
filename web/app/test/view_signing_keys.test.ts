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

// The Keys place's image signing keys: which key signs each OCI repository's
// images and OTA updates, over the SDK's attestation signing-key bindings.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/svelte";
import type {
  AuthMeResponse,
  ListSigningKeyBindingsResponse,
  SetSigningKeyBindingRequest,
  SigningKeyBinding,
  SigningKeyResolution,
} from "@go-xkms/sdk";

const list = vi.fn<() => Promise<ListSigningKeyBindingsResponse>>();
const set = vi.fn<(req: SetSigningKeyBindingRequest) => Promise<SigningKeyBinding>>();
const del = vi.fn<(repository: string) => Promise<void>>();
const resolve = vi.fn<(repository: string) => Promise<SigningKeyResolution>>();
const keysList = vi.fn();
const backendsList = vi.fn();
const meMock = vi.fn<() => Promise<AuthMeResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    signingKeys: { list, set, delete: del, resolve },
    backends: { list: backendsList },
    keys: { list: keysList },
    auth: { me: meMock },
  }),
  resetSDKClient: () => {},
}));

const toasts: Array<{ kind: string; message: string }> = [];
vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    toasts.push({ kind, message });
  },
}));

import SigningKeysView from "../src/views/SigningKeysView.svelte";
import { loadSession, clearSession } from "../src/stores/session.svelte.ts";
import { activePlace, navPlaces } from "../src/lib/nav.ts";
import { parseHash } from "../src/stores/router.svelte.ts";

const binding: SigningKeyBinding = {
  repository: "acme/app",
  key_id: "release-ec",
  backend: "pkcs11",
  updated_at: "2026-12-01T00:00:00Z",
};

async function session(perms: Record<string, boolean>): Promise<void> {
  meMock.mockResolvedValue({ subject: "u1", permissions: perms, capabilities: {} });
  await loadSession();
}

const manage = {
  "attestation_signing_keys:list": true,
  "attestation_signing_keys:get": true,
  "attestation_signing_keys:bind": true,
  "keys:list": true,
};

beforeEach(() => {
  vi.clearAllMocks();
  clearSession();
  toasts.length = 0;
  list.mockResolvedValue({ bindings: [binding] });
  backendsList.mockResolvedValue({ backends: [{ id: "pkcs11" }, { id: "software" }] });
  // GET /keys answers one backend at a time; without one it is a 400.
  keysList.mockImplementation(async (backend?: string) => {
    if (backend === "pkcs11")
      return { keys: [{ key_id: "release-ec", key_type: "SIGNING", algorithm: "ecdsa-p256", backend: "pkcs11" }], pagination: {} };
    if (backend === "software")
      return {
        keys: [
          { key_id: "ota-ed", key_type: "SIGNING", algorithm: "ed25519", backend: "software" },
          // The daemon lists an AES key as SECRET with an aes algorithm.
          { key_id: "vault-aes", key_type: "SECRET", algorithm: "aes256-gcm", backend: "software" },
        ],
        pagination: {},
      };
    throw new Error("backend is required");
  });
});

describe("image signing keys in the Keys place", () => {
  it("is a Keys place item at #/signing-keys gated on the bindings list permission", () => {
    expect(parseHash("#/signing-keys").name).toBe("signingKeys");
    expect(activePlace("signingKeys")?.id).toBe("keys");
    const item = navPlaces.flatMap((p) => p.items).find((i) => i.route === "signingKeys");
    expect(item?.label).toBe("Image signing keys");
    expect(item?.requires).toEqual({ resource: "attestation_signing_keys", action: "list" });
  });
});

describe("SigningKeysView", () => {
  it("lists each repository's key with a link to the key", async () => {
    await session(manage);
    render(SigningKeysView);
    const row = (await screen.findByText("acme/app")).closest("tr")!;
    const link = within(row).getByRole("link", { name: "release-ec" });
    expect(link).toHaveAttribute("href", "#/keys/release-ec?backend=pkcs11");
    expect(within(row).getByText("pkcs11")).toBeInTheDocument();
    expect(within(row).getByText("2026-12-01T00:00:00Z")).toBeInTheDocument();
  });

  it("says that an unbound repository uses the tenant release key", async () => {
    await session(manage);
    list.mockResolvedValue({ bindings: [] });
    render(SigningKeysView);
    expect(await screen.findByText(/No repository has its own signing key/)).toBeInTheDocument();
  });

  it("surfaces a load error", async () => {
    await session(manage);
    list.mockRejectedValue(new Error("signing keys are not configured"));
    render(SigningKeysView);
    expect(await screen.findByText("signing keys are not configured")).toBeInTheDocument();
  });

  it("binds a repository to an asymmetric key from the key list", async () => {
    await session(manage);
    set.mockResolvedValue({ ...binding, repository: "acme/ota", key_id: "ota-ed", backend: "software" });
    render(SigningKeysView);
    await screen.findByText("acme/app");
    await fireEvent.click(screen.getByRole("button", { name: "+ Bind" }));
    const dialog = await screen.findByRole("dialog", { hidden: true });
    await fireEvent.input(within(dialog).getByLabelText("Repository"), { target: { value: "acme/ota" } });
    const keySelect = within(dialog).getByLabelText("Signing key") as HTMLSelectElement;
    await waitFor(() => expect(within(keySelect).getAllByRole("option", { hidden: true }).length).toBeGreaterThan(1));
    // A symmetric key cannot sign, so it is not offered.
    expect(within(keySelect).queryByRole("option", { name: /vault-aes/, hidden: true })).toBeNull();
    await fireEvent.change(keySelect, { target: { value: JSON.stringify(["software", "ota-ed"]) } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Bind", hidden: true }));
    await waitFor(() => expect(set).toHaveBeenCalledOnce());
    expect(set.mock.calls[0]![0]).toEqual({ repository: "acme/ota", key_id: "ota-ed", backend: "software" });
    expect(toasts).toContainEqual({ kind: "success", message: 'acme/ota is now signed by "ota-ed".' });
    expect(list).toHaveBeenCalledTimes(2);
  });

  it("keeps a bind failure inside the dialog", async () => {
    await session(manage);
    set.mockRejectedValue(new Error("key ota-ed not found"));
    render(SigningKeysView);
    await screen.findByText("acme/app");
    await fireEvent.click(screen.getByRole("button", { name: "+ Bind" }));
    const dialog = await screen.findByRole("dialog", { hidden: true });
    await fireEvent.input(within(dialog).getByLabelText("Repository"), { target: { value: "acme/ota" } });
    const keySelect = within(dialog).getByLabelText("Signing key");
    await waitFor(() => expect(within(keySelect).getAllByRole("option", { hidden: true }).length).toBeGreaterThan(1));
    await fireEvent.change(keySelect, { target: { value: JSON.stringify(["software", "ota-ed"]) } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Bind", hidden: true }));
    expect(await within(dialog).findByText("key ota-ed not found")).toBeInTheDocument();
  });

  it("lists signers per backend and binds the one chosen when two backends hold the same ID", async () => {
    await session(manage);
    keysList.mockImplementation(async (backend?: string) => {
      if (backend === undefined) throw new Error("backend is required");
      return { keys: [{ key_id: "release-ec", key_type: "SIGNING", algorithm: "ecdsa-p256", backend }], pagination: {} };
    });
    set.mockResolvedValue({ ...binding, backend: "software" });
    render(SigningKeysView);
    await screen.findByText("acme/app");
    await fireEvent.click(screen.getByRole("button", { name: "+ Bind" }));
    const dialog = await screen.findByRole("dialog", { hidden: true });
    await fireEvent.input(within(dialog).getByLabelText("Repository"), { target: { value: "acme/app" } });
    const keySelect = within(dialog).getByLabelText("Signing key") as HTMLSelectElement;
    await waitFor(() => expect(within(keySelect).getAllByRole("option", { hidden: true })).toHaveLength(3));
    expect(keysList.mock.calls.map((c) => c[0]).sort()).toEqual(["pkcs11", "software"]);
    await fireEvent.change(keySelect, { target: { value: JSON.stringify(["software", "release-ec"]) } });
    await fireEvent.click(within(dialog).getByRole("button", { name: "Bind", hidden: true }));
    await waitFor(() => expect(set).toHaveBeenCalledOnce());
    expect(set.mock.calls[0]![0]).toEqual({ repository: "acme/app", key_id: "release-ec", backend: "software" });
  });

  it("links a binding to its key on the binding's backend when another backend has the same ID", async () => {
    await session(manage);
    list.mockResolvedValue({ bindings: [binding, { ...binding, repository: "acme/other", backend: "software" }] });
    render(SigningKeysView);
    const row = (await screen.findByText("acme/other")).closest("tr")!;
    expect(within(row).getByRole("link", { name: "release-ec" })).toHaveAttribute("href", "#/keys/release-ec?backend=software");
  });

  it("unbinds a repository only after its name is typed to confirm", async () => {
    await session(manage);
    del.mockResolvedValue(undefined);
    render(SigningKeysView);
    await screen.findByText("acme/app");
    await fireEvent.click(screen.getByRole("button", { name: "Unbind acme/app" }));
    expect(del).not.toHaveBeenCalled();

    const confirm = await screen.findByRole("button", { name: "Unbind signing key", hidden: true });
    expect(confirm).toBeDisabled();
    await fireEvent.input(screen.getByLabelText("Type acme/app to confirm"), { target: { value: "acme/app" } });
    await fireEvent.click(confirm);
    await waitFor(() => expect(del).toHaveBeenCalledWith("acme/app"));
    expect(toasts).toContainEqual({ kind: "success", message: "acme/app now uses the tenant release key." });
  });

  it("keeps the binding when the unbind confirmation is cancelled", async () => {
    await session(manage);
    render(SigningKeysView);
    await screen.findByText("acme/app");
    await fireEvent.click(screen.getByRole("button", { name: "Unbind acme/app" }));
    await fireEvent.click(await screen.findByRole("button", { name: "Cancel", hidden: true }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Unbind signing key", hidden: true })).toBeNull());
    expect(del).not.toHaveBeenCalled();
  });

  it("resolves the key that signs a repository, bound or default", async () => {
    await session(manage);
    resolve.mockResolvedValueOnce({ repository: "acme/web", key_id: "tenant-release", default: true });
    render(SigningKeysView);
    await screen.findByText("acme/app");
    await fireEvent.input(screen.getByLabelText("Repository to resolve"), { target: { value: "acme/web" } });
    await fireEvent.click(screen.getByRole("button", { name: "Resolve" }));
    await waitFor(() => expect(resolve).toHaveBeenCalledWith("acme/web"));
    expect(await screen.findByText(/acme\/web is signed by tenant-release, the tenant release key/)).toBeInTheDocument();
  });

  it("offers no bind, unbind or resolve to a role that may only list", async () => {
    await session({ "attestation_signing_keys:list": true });
    render(SigningKeysView);
    await screen.findByText("acme/app");
    expect(screen.queryByRole("button", { name: "+ Bind" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Unbind acme/app" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Resolve" })).toBeNull();
  });
});

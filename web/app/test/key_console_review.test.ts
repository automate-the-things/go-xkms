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

// The key console follows what the key and its backend really run: CBC
// records round-trip the daemon's null fields, the saved mode is the one
// submitted, the cipher choices follow the key and backend, HMAC needs a
// backend that computes it, the import methods follow the destination
// backend, and a batch refuses records it would open wrongly.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor, cleanup } from "@testing-library/svelte";
import type { KeyInfo } from "@go-xkms/sdk";

const encrypt = vi.fn();
const decrypt = vi.fn();
const request = vi.fn();
const backendsList = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    keys: { encrypt, decrypt },
    http: { request },
    backends: { list: backendsList },
  }),
  resetSDKClient: () => {},
}));
vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));
vi.mock("../src/stores/session.svelte.ts", () => ({ can: () => true, hasCapability: () => false }));

import EncryptPanel from "../src/components/keys/EncryptPanel.svelte";
import DecryptPanel from "../src/components/keys/DecryptPanel.svelte";
import BatchPanel from "../src/components/keys/BatchPanel.svelte";
import ImportWizard from "../src/components/keys/ImportWizard.svelte";
import { cipherModes, parseSealedRecord, sealedRecord, batchDecryptRefusal } from "../src/lib/keyCrypto.ts";
import { operationDisabledReason } from "../src/lib/keyDetailTabs.ts";
import { importAlgorithms, defaultImportAlgorithm } from "../src/lib/importWrap.ts";

const aesKey: KeyInfo = { key_id: "k1", key_type: "SECRET", algorithm: "aes256-gcm", backend: "soft" };
const chachaKey: KeyInfo = { key_id: "k2", key_type: "SECRET", algorithm: "chacha20-poly1305", backend: "soft" };
const every = (): boolean => true;
// A 16-byte IV, built here rather than stored as a literal.
const iv = btoa(String.fromCharCode(...Array.from({ length: 16 }, (_, i) => i + 1)));

beforeEach(() => {
  vi.clearAllMocks();
  Object.defineProperty(navigator, "clipboard", { value: { writeText: vi.fn() }, configurable: true });
});

function modeValues(): string[] {
  return Array.from((screen.getByLabelText("Mode") as HTMLSelectElement).options).map((o) => o.value);
}

function shownRecord(): string {
  return screen.getByText("Sealed record").parentElement?.nextElementSibling?.textContent ?? "";
}

describe("CBC records with the daemon's null nonce and tag", () => {
  it("writes and reads a record from an Encrypt response whose nonce and tag are null", async () => {
    // The REST EncryptResponse serializes its nil nonce and tag as null for CBC.
    encrypt.mockResolvedValue({ ciphertext: "Y3Q=", nonce: null, tag: null, iv, key_version: 2 });
    render(EncryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
    await fireEvent.input(screen.getAllByRole("textbox")[0]!, { target: { value: "hi" } });
    await fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "cbc" } });
    await fireEvent.click(screen.getByRole("button", { name: "Encrypt" }));
    await screen.findByText("Sealed record");
    const record = shownRecord();
    expect(JSON.parse(record)).toEqual({ ciphertext: "Y3Q=", iv, mode: "cbc", key_version: 2 });
    cleanup();

    decrypt.mockResolvedValue({ plaintext: btoa("hi") });
    render(DecryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
    await fireEvent.input(screen.getByLabelText("Sealed record (optional)"), { target: { value: record } });
    await fireEvent.click(screen.getByRole("button", { name: "Load record" }));
    await fireEvent.click(screen.getByRole("button", { name: "Decrypt" }));
    await waitFor(() => expect(decrypt).toHaveBeenCalledOnce());
    expect(decrypt.mock.calls[0]![1]).toMatchObject({ ciphertext: "Y3Q=", iv, mode: "cbc", key_version: 2 });
  });

  it("reads a record carrying the response's null fields as they came", () => {
    const raw = JSON.stringify({ ciphertext: "Y3Q=", nonce: null, tag: null, iv, mode: "cbc" });
    expect(parseSealedRecord(raw)).toEqual({ ciphertext: "Y3Q=", iv, mode: "cbc" });
    expect(JSON.parse(sealedRecord({ ciphertext: "Y3Q=", nonce: null, tag: null, iv } as never))).toEqual({
      ciphertext: "Y3Q=",
      iv,
    });
  });
});

describe("the mode Encrypt records", () => {
  it("records the mode submitted, though the selector changes while the request is pending", async () => {
    let resolve!: (v: unknown) => void;
    encrypt.mockReturnValue(new Promise((r) => (resolve = r)));
    render(EncryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
    await fireEvent.input(screen.getAllByRole("textbox")[0]!, { target: { value: "hi" } });
    const mode = screen.getByLabelText("Mode") as HTMLSelectElement;
    await fireEvent.change(mode, { target: { value: "cbc-pad" } });
    await fireEvent.click(screen.getByRole("button", { name: "Encrypt" }));
    expect(encrypt.mock.calls[0]![1]).toMatchObject({ mode: "cbc-pad" });
    await fireEvent.change(mode, { target: { value: "cbc" } });
    resolve({ ciphertext: "Y3Q=", nonce: null, tag: null, iv });
    await screen.findByText("Sealed record");
    expect(JSON.parse(shownRecord())).toMatchObject({ mode: "cbc-pad" });
  });

  it("locks the mode selector while the request is pending", async () => {
    encrypt.mockReturnValue(new Promise(() => {}));
    render(EncryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
    await fireEvent.input(screen.getAllByRole("textbox")[0]!, { target: { value: "hi" } });
    await fireEvent.click(screen.getByRole("button", { name: "Encrypt" }));
    expect(screen.getByLabelText("Mode")).toBeDisabled();
  });
});

describe("the cipher choices follow the key and backend", () => {
  it("names a ChaCha20 key's own cipher and offers it no CBC", () => {
    expect(cipherModes(chachaKey, "software")).toEqual([{ value: "", label: "ChaCha20-Poly1305 (default)" }]);
    render(EncryptPanel, { props: { keyInfo: chachaKey, backendType: "software" } });
    expect(modeValues()).toEqual([""]);
    expect(screen.getByLabelText("Mode")).toHaveDisplayValue("ChaCha20-Poly1305 (default)");
  });

  it("offers no CBC on a backend that ignores the mode, or one whose type is unknown", () => {
    for (const t of ["awskms", "gcpkms", "azurekv", "vault", "tpm2", undefined]) {
      expect(cipherModes(aesKey, t).map((m) => m.value)).toEqual([""]);
    }
    for (const t of ["software", "symmetric", "pkcs11"]) {
      expect(cipherModes(aesKey, t).map((m) => m.value)).toEqual(["", "cbc", "cbc-pad"]);
    }
    render(EncryptPanel, { props: { keyInfo: aesKey, backendType: "awskms" } });
    expect(modeValues()).toEqual([""]);
  });

  it("describes CBC as unauthenticated in Encrypt and Decrypt", async () => {
    render(EncryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
    expect(screen.queryByText(/AES-CBC is unauthenticated/)).toBeNull();
    await fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "cbc" } });
    expect(screen.getByText(/AES-CBC is unauthenticated/)).toBeInTheDocument();
    expect(screen.queryByText(/AEAD encryption on the server/)).toBeNull();
    cleanup();

    render(DecryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
    expect(screen.getByText(/Authentication is part of the operation/)).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText("Sealed record (optional)"), {
      target: { value: JSON.stringify({ ciphertext: "Y3Q=", iv, mode: "cbc-pad" }) },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Load record" }));
    expect(screen.queryByText(/Authentication is part of the operation/)).toBeNull();
    expect(screen.getByText(/AES-CBC is unauthenticated/)).toBeInTheDocument();
  });
});

describe("HMAC follows the backend", () => {
  it("is disabled with a reason on a backend that does not release raw key bytes, or an unknown one", () => {
    for (const t of ["pkcs11", "awskms"]) {
      expect(operationDisabledReason("hmac", aesKey, "enabled", every, undefined, t)).toBe(
        `HMAC needs a software backend: the ${t} backend does not release the raw key bytes an HMAC is computed from.`,
      );
    }
    expect(operationDisabledReason("hmac", aesKey, "enabled", every)).toBe(
      "HMAC needs a backend that computes it, and this key's backend type is not known.",
    );
    for (const t of ["software", "symmetric"]) {
      expect(operationDisabledReason("hmac", aesKey, "enabled", every, undefined, t)).toBeNull();
    }
  });
});

describe("the import methods follow the destination backend", () => {
  it("offers GCP KMS its own hybrid methods, defaulting RSA to one", () => {
    expect(importAlgorithms("gcpkms")).toEqual([
      "RSA_OAEP_3072_SHA256_AES_256",
      "RSA_OAEP_4096_SHA256_AES_256",
      "RSA_OAEP_4096_SHA256",
    ]);
    expect(defaultImportAlgorithm("rsa", "gcpkms")).toBe("RSA_OAEP_3072_SHA256_AES_256");
    expect(defaultImportAlgorithm("rsa", "awskms")).toBe("RSA_AES_KEY_WRAP_SHA_256");
    expect(importAlgorithms("awskms")).not.toContain("RSA_OAEP_3072_SHA256_AES_256");
  });

  it("picks a GCP hybrid method for RSA material in the wizard", async () => {
    backendsList.mockResolvedValue({
      backends: [{ id: "gcp", type: "gcpkms", hardware_backed: true, capabilities: {} }],
      pagination: {},
    });
    render(ImportWizard, { props: { onClose: () => {}, onImported: () => {} } });
    const alg = screen.getByLabelText("Wrapping algorithm") as HTMLSelectElement;
    await waitFor(() => expect(Array.from(alg.options).map((o) => o.value)).toContain("RSA_OAEP_3072_SHA256_AES_256"));
    await fireEvent.change(screen.getByLabelText("Key type"), { target: { value: "rsa" } });
    expect(alg.value).toBe("RSA_OAEP_3072_SHA256_AES_256");
    expect(Array.from(alg.options).map((o) => o.value)).not.toContain("RSA_AES_KEY_WRAP_SHA_256");
  });
});

describe("batch decrypt of a short-tag record", () => {
  it("refuses a record whose tag is shorter than 16 bytes, naming Decrypt", () => {
    expect(batchDecryptRefusal({ ciphertext: "Y3Q=", tag: "dGFn", tag_size: 12 })).toMatch(/open it with Decrypt/);
    expect(batchDecryptRefusal({ ciphertext: "Y3Q=", tag: "dGFn", tag_size: 16 })).toBeNull();
    expect(batchDecryptRefusal({ ciphertext: "Y3Q=", tag: "dGFn" })).toBeNull();
  });

  it("sends nothing when a line is a short-tag record", async () => {
    render(BatchPanel, { props: { keyInfo: aesKey } });
    await fireEvent.change(screen.getAllByRole("combobox")[0]!, { target: { value: "decrypt" } });
    await fireEvent.input(screen.getByLabelText("Items, one per line"), {
      target: { value: JSON.stringify({ ciphertext: "Y3Q=", nonce: "bm9uY2U=", tag: "dGFndGFndGFn", tag_size: 12 }) },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    expect(await screen.findByText(/Line 1: a batch opens only 16-byte tags/)).toBeInTheDocument();
    expect(request).not.toHaveBeenCalled();
  });
});

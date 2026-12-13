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

// Encrypt prints the whole seal as a record (the response's nonce mode and
// key version, and the submitted mode, tag size and additional data), so
// Decrypt reopens it exactly; Decrypt keeps binary plaintext as base64; and
// an authenticated empty ciphertext is a record, not an absent one.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor, cleanup } from "@testing-library/svelte";
import type { KeyInfo } from "@go-xkms/sdk";

const encrypt = vi.fn();
const encryptAsym = vi.fn();
const decrypt = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ keys: { encrypt, encryptAsym, decrypt } }),
  resetSDKClient: () => {},
}));
vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));

import EncryptPanel from "../src/components/keys/EncryptPanel.svelte";
import DecryptPanel from "../src/components/keys/DecryptPanel.svelte";

const aesKey: KeyInfo = { key_id: "k1", key_type: "SECRET", algorithm: "aes256-gcm", backend: "software" };
// A 16-byte IV, built here rather than stored as a literal.
const iv = btoa(String.fromCharCode(...Array.from({ length: 16 }, (_, i) => i + 1)));

const writeText = vi.fn();

beforeEach(() => {
  vi.clearAllMocks();
  writeText.mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
});

async function encryptAndReadRecord(fill: () => Promise<void>): Promise<string> {
  render(EncryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
  await fireEvent.input(screen.getAllByRole("textbox")[0]!, { target: { value: "hi" } });
  await fill();
  await fireEvent.click(screen.getByRole("button", { name: "Encrypt" }));
  await screen.findByText("Sealed record");
  return screen.getByText("Sealed record").parentElement?.nextElementSibling?.textContent ?? "";
}

async function decryptRecord(record: string): Promise<Record<string, unknown>> {
  render(DecryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
  await fireEvent.input(screen.getByLabelText("Sealed record (optional)"), { target: { value: record } });
  await fireEvent.click(screen.getByRole("button", { name: "Load record" }));
  await fireEvent.click(screen.getByRole("button", { name: "Decrypt" }));
  await waitFor(() => expect(decrypt).toHaveBeenCalledOnce());
  return decrypt.mock.calls[0]![1];
}

describe("Encrypt's sealed record", () => {
  it("keeps the nonce mode, key version, tag size and additional data, and Decrypt sends them back", async () => {
    encrypt.mockResolvedValue({
      ciphertext: "Y3Q=",
      nonce: "",
      tag: "dGFndGFndGFndGFn",
      gcm_nonce_mode: "random",
      key_version: 4,
    });
    const record = await encryptAndReadRecord(async () => {
      await fireEvent.input(screen.getByLabelText("Tag size (bytes, AES-GCM 12-16)"), { target: { value: "12" } });
      await fireEvent.input(screen.getByLabelText("Additional authenticated data (base64, optional)"), {
        target: { value: "YWFk" },
      });
    });
    expect(encrypt.mock.calls[0]![1]).toMatchObject({ tag_size: 12, additional_data: "YWFk" });
    expect(JSON.parse(record)).toEqual({
      ciphertext: "Y3Q=",
      tag: "dGFndGFndGFndGFn",
      gcm_nonce_mode: "random",
      key_version: 4,
      tag_size: 12,
      additional_data: "YWFk",
    });
    cleanup();

    decrypt.mockResolvedValue({ plaintext: btoa("hi") });
    expect(await decryptRecord(record)).toEqual({
      backend: "software",
      ciphertext: "Y3Q=",
      tag: "dGFndGFndGFndGFn",
      additional_data: "YWFk",
      tag_size: 12,
      gcm_nonce_mode: "random",
      key_version: 4,
    });
  });

  it("names padded CBC, and Decrypt opens it as cbc-pad rather than unpadded cbc", async () => {
    encrypt.mockResolvedValue({ ciphertext: "Y3Q=", nonce: "", tag: "", iv, key_version: 2 });
    const record = await encryptAndReadRecord(async () => {
      await fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "cbc-pad" } });
    });
    expect(encrypt.mock.calls[0]![1]).toMatchObject({ mode: "cbc-pad" });
    expect(JSON.parse(record)).toMatchObject({ mode: "cbc-pad", iv, key_version: 2 });
    cleanup();

    decrypt.mockResolvedValue({ plaintext: btoa("hi") });
    expect(await decryptRecord(record)).toMatchObject({ mode: "cbc-pad", iv, key_version: 2 });
  });

  it("offers only the modes the backends take", () => {
    render(EncryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
    const values = Array.from((screen.getByLabelText("Mode") as HTMLSelectElement).options).map((o) => o.value);
    expect(values).toEqual(["", "cbc", "cbc-pad"]);
  });

  it("refuses a tag size in bits without calling the server", async () => {
    render(EncryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
    await fireEvent.input(screen.getByLabelText("Tag size (bytes, AES-GCM 12-16)"), { target: { value: "96" } });
    await fireEvent.click(screen.getByRole("button", { name: "Encrypt" }));
    expect(await screen.findByText("Tag size is not 12 to 16 bytes.")).toBeInTheDocument();
    expect(encrypt).not.toHaveBeenCalled();
  });
});

describe("Decrypt of binary plaintext", () => {
  it("copies a data key that is not valid UTF-8 as base64, byte for byte", async () => {
    // 0xff and a lone continuation byte are never valid UTF-8.
    const key = btoa(String.fromCharCode(0xff, 0x80, 0x41, 0x00, 0xfe));
    decrypt.mockResolvedValue({ plaintext: key });
    await decryptRecord(JSON.stringify({ ciphertext: "Y3Q=", nonce: "TjE=", tag: "VDE=" }));
    await screen.findByText(key);
    expect(screen.queryByRole("button", { name: "Show base64" })).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(key));
  });

  it("still shows and copies valid UTF-8 as text", async () => {
    decrypt.mockResolvedValue({ plaintext: btoa("hello") });
    await decryptRecord(JSON.stringify({ ciphertext: "Y3Q=", nonce: "TjE=", tag: "VDE=" }));
    await screen.findByText("hello");
    await fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("hello"));
  });
});

describe("Decrypt of an empty AES-GCM ciphertext", () => {
  it("opens the record a blank batch line seals", async () => {
    decrypt.mockResolvedValue({ plaintext: "" });
    const req = await decryptRecord(JSON.stringify({ ciphertext: "", nonce: "TjE=", tag: "VDE=" }));
    expect(req).toMatchObject({ ciphertext: "", nonce: "TjE=", tag: "VDE=" });
  });

  it("refuses a request with no ciphertext, nonce or tag", async () => {
    render(DecryptPanel, { props: { keyInfo: aesKey, backendType: "software" } });
    await fireEvent.click(screen.getByRole("button", { name: "Decrypt" }));
    expect(await screen.findByText("Ciphertext is required.")).toBeInTheDocument();
    expect(decrypt).not.toHaveBeenCalled();
  });
});

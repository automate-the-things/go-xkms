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

// The key operations the SDK has no typed call for (HMAC, rewrap, data keys,
// batch) go through the SDK's HTTP core to the existing REST routes.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import type { KeyInfo } from "@go-xkms/sdk";

const request = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ http: { request } }),
  resetSDKClient: () => {},
}));

import HmacPanel from "../src/components/keys/HmacPanel.svelte";
import RewrapPanel from "../src/components/keys/RewrapPanel.svelte";
import DataKeyPanel from "../src/components/keys/DataKeyPanel.svelte";
import BatchPanel from "../src/components/keys/BatchPanel.svelte";

const aesKey: KeyInfo = { key_id: "vault/aes", key_type: "symmetric", algorithm: "aes-256-gcm", backend: "software" };
const aes2: KeyInfo = { key_id: "aes-2", key_type: "symmetric", algorithm: "aes-256-gcm", backend: "pkcs11" };
const ecKey: KeyInfo = { key_id: "ec", key_type: "ecdsa", algorithm: "ecdsa-p256", backend: "software" };

const b64 = (s: string) => btoa(s);

beforeEach(() => {
  request.mockReset();
});

describe("HMAC panel", () => {
  it("computes a MAC over the message with the chosen hash", async () => {
    request.mockResolvedValue({ mac: "TUFD", hash: "sha384", key_version: 2 });
    render(HmacPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("Message"), { target: { value: "hello" } });
    await fireEvent.change(screen.getByLabelText("Hash"), { target: { value: "sha384" } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate MAC" }));
    expect(await screen.findByText("TUFD")).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/keys/vault%2Faes/hmac", {
      body: { backend: "software", data: b64("hello"), hash: "sha384" },
    });
    expect(screen.getByText(/key version 2/)).toBeInTheDocument();
  });

  it("checks a MAC and says whether it is valid", async () => {
    request.mockResolvedValueOnce({ valid: true }).mockResolvedValueOnce({ valid: false });
    render(HmacPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("Message"), { target: { value: "hello" } });
    await fireEvent.input(screen.getByLabelText("MAC to check (base64)"), { target: { value: "TUFD" } });
    await fireEvent.click(screen.getByRole("button", { name: "Verify MAC" }));
    expect(await screen.findByText("MAC is valid.")).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/keys/vault%2Faes/hmac/verify", {
      body: { backend: "software", data: b64("hello"), mac: "TUFD", hash: "sha256" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Verify MAC" }));
    expect(await screen.findByText("MAC is NOT valid.")).toBeInTheDocument();
  });

  it("refuses a MAC that is not base64 without calling the server", async () => {
    render(HmacPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("MAC to check (base64)"), { target: { value: "not base64!" } });
    await fireEvent.click(screen.getByRole("button", { name: "Verify MAC" }));
    expect(await screen.findByText("MAC is not valid base64.")).toBeInTheDocument();
    expect(request).not.toHaveBeenCalled();
  });
});

describe("Rewrap panel", () => {
  it("opens a ciphertext under this key and seals it under the chosen symmetric key", async () => {
    request.mockResolvedValue({
      source_key_version: 1,
      wrapped: { ciphertext: "Q1QK", nonce: "Tk9O", tag: "VEFH", key_version: 3 },
    });
    render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey, aes2, ecKey] } });
    const target = screen.getByLabelText("Target key") as HTMLSelectElement;
    // Only symmetric keys can open what they seal again; this key stays the default.
    expect(Array.from(target.options).map((o) => o.value)).toEqual(["vault/aes", "aes-2"]);
    await fireEvent.input(screen.getByLabelText("Ciphertext (base64)"), { target: { value: "QUJD" } });
    await fireEvent.input(screen.getByLabelText("Nonce (base64)"), { target: { value: "TjE=" } });
    await fireEvent.input(screen.getByLabelText("Tag (base64)"), { target: { value: "VDE=" } });
    await fireEvent.change(target, { target: { value: "aes-2" } });
    await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));
    expect(await screen.findByText("Q1QK")).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/keys/rewrap", {
      body: {
        source: { backend: "software", key_id: "vault/aes", ciphertext: "QUJD", nonce: "TjE=", tag: "VDE=" },
        target_key_id: "aes-2",
        target_backend: "pkcs11",
      },
    });
    expect(screen.getByText("Tk9O")).toBeInTheDocument();
    expect(screen.getByText("VEFH")).toBeInTheDocument();
  });

  it("shows a server refusal", async () => {
    request.mockRejectedValue(new Error("message authentication failed"));
    render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey] } });
    await fireEvent.input(screen.getByLabelText("Ciphertext (base64)"), { target: { value: "QUJD" } });
    await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));
    expect(await screen.findByText("message authentication failed")).toBeInTheDocument();
  });
});

describe("Data keys panel", () => {
  it("generates a data key and shows it with its sealed copy", async () => {
    request.mockResolvedValue({ plaintext: "UExBSU4=", wrapped: { ciphertext: "V1JBUA==", nonce: "Tg==", tag: "VA==" } });
    render(DataKeyPanel, { props: { keyInfo: aesKey } });
    await fireEvent.change(screen.getByLabelText("Size (bytes)"), { target: { value: "16" } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate data key" }));
    expect(await screen.findByText("UExBSU4=")).toBeInTheDocument();
    expect(screen.getByText("V1JBUA==")).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/keys/vault%2Faes/data-key", {
      body: { backend: "software", key_size: 16 },
    });
  });

  it("returns only the sealed copy when asked", async () => {
    request.mockResolvedValue({ wrapped: { ciphertext: "V1JBUA==", nonce: "Tg==", tag: "VA==" } });
    render(DataKeyPanel, { props: { keyInfo: aesKey } });
    await fireEvent.click(screen.getByLabelText("Sealed copy only (the server never returns the plaintext key)"));
    await fireEvent.click(screen.getByRole("button", { name: "Generate data key" }));
    expect(await screen.findByText("V1JBUA==")).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/keys/vault%2Faes/wrapped-data-key", {
      body: { backend: "software", key_size: 32 },
    });
    expect(screen.queryByText("Data key (plaintext)")).not.toBeInTheDocument();
  });
});

describe("Batch panel", () => {
  it("encrypts one item per line and reports each result", async () => {
    request.mockResolvedValue({
      results: [{ result: { ciphertext: "QzE=", nonce: "TjE=", tag: "VDE=" } }, { error: "too large" }],
    });
    render(BatchPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("Items, one per line"), { target: { value: "one\ntwo\n" } });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    expect(await screen.findByText(/QzE=/)).toBeInTheDocument();
    expect(screen.getByText(/too large/)).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/keys/vault%2Faes/encrypt-batch", {
      body: { backend: "software", key_id: "vault/aes", items: [{ plaintext: b64("one") }, { plaintext: b64("two") }] },
    });
  });

  it("decrypts one ciphertext.nonce.tag item per line", async () => {
    request.mockResolvedValue({ results: [{ plaintext: b64("alpha"), key_version: 1 }] });
    render(BatchPanel, { props: { keyInfo: aesKey } });
    await fireEvent.change(screen.getByLabelText("Direction"), { target: { value: "decrypt" } });
    await fireEvent.input(screen.getByLabelText("Items, one per line"), { target: { value: "QzE=.TjE=.VDE=" } });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    expect(await screen.findByText(/alpha/)).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/keys/vault%2Faes/decrypt-batch", {
      body: {
        backend: "software",
        key_id: "vault/aes",
        items: [{ ciphertext: "QzE=", nonce: "TjE=", tag: "VDE=" }],
      },
    });
  });

  it("refuses a malformed decrypt line without calling the server", async () => {
    render(BatchPanel, { props: { keyInfo: aesKey } });
    await fireEvent.change(screen.getByLabelText("Direction"), { target: { value: "decrypt" } });
    await fireEvent.input(screen.getByLabelText("Items, one per line"), { target: { value: "QzE=" } });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    await waitFor(() =>
      expect(screen.getByText("Line 1: give ciphertext.nonce.tag, each base64.")).toBeInTheDocument(),
    );
    expect(request).not.toHaveBeenCalled();
  });
});

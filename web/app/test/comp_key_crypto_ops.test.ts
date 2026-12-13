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
let grants = new Set<string>();

vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => grants.has(`${resource}:${action}`),
}));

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
  grants = new Set(["keys:sign", "keys:verify", "keys:encrypt", "keys:decrypt"]);
});

describe("per-action permissions", () => {
  it("lets a verify-only role check a MAC but not generate one, and says why", async () => {
    grants = new Set(["keys:verify"]);
    render(HmacPanel, { props: { keyInfo: aesKey } });
    const gen = screen.getByRole("button", { name: "Generate MAC" });
    expect(gen).toBeDisabled();
    expect(gen).toHaveAccessibleDescription("Your role does not hold the keys sign permission.");
    expect(screen.getByRole("button", { name: "Verify MAC" })).toBeEnabled();
  });

  it("lets a sign-only role generate a MAC but not check one", () => {
    grants = new Set(["keys:sign"]);
    render(HmacPanel, { props: { keyInfo: aesKey } });
    expect(screen.getByRole("button", { name: "Generate MAC" })).toBeEnabled();
    const ver = screen.getByRole("button", { name: "Verify MAC" });
    expect(ver).toBeDisabled();
    expect(ver).toHaveAccessibleDescription("Your role does not hold the keys verify permission.");
  });

  it("starts a decrypt-only role's batch on decrypt and explains why encrypt is off", async () => {
    grants = new Set(["keys:decrypt"]);
    request.mockResolvedValue({ results: [{ plaintext: b64("alpha") }] });
    render(BatchPanel, { props: { keyInfo: aesKey } });
    const dir = screen.getByLabelText("Direction") as HTMLSelectElement;
    expect(dir.value).toBe("decrypt");
    expect((dir.options[0] as HTMLOptionElement).disabled).toBe(true);
    expect(
      screen.getByText("Encrypt is unavailable: your role does not hold the keys encrypt permission."),
    ).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText("Items, one per line"), { target: { value: "QzE=.TjE=.VDE=" } });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    await waitFor(() => expect(request).toHaveBeenCalled());
    expect(request.mock.calls[0]?.[1]).toBe("/api/v1/keys/vault%2Faes/decrypt-batch");
  });

  it("offers an encrypt-only role encryption only", () => {
    grants = new Set(["keys:encrypt"]);
    render(BatchPanel, { props: { keyInfo: aesKey } });
    const dir = screen.getByLabelText("Direction") as HTMLSelectElement;
    expect(dir.value).toBe("encrypt");
    expect((dir.options[1] as HTMLOptionElement).disabled).toBe(true);
    expect(
      screen.getByText("Decrypt is unavailable: your role does not hold the keys decrypt permission."),
    ).toBeInTheDocument();
  });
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

  it("drops a verdict whose inputs changed while the check was pending", async () => {
    let answer: (v: { valid: boolean }) => void = () => {};
    request.mockReturnValueOnce(new Promise((r) => (answer = r)));
    render(HmacPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("Message"), { target: { value: "hello" } });
    await fireEvent.input(screen.getByLabelText("MAC to check (base64)"), { target: { value: "TUFD" } });
    await fireEvent.click(screen.getByRole("button", { name: "Verify MAC" }));
    await fireEvent.input(screen.getByLabelText("Message"), { target: { value: "hello, edited" } });
    answer({ valid: true });
    await waitFor(() => expect(request).toHaveBeenCalledTimes(1));
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByText("MAC is valid.")).not.toBeInTheDocument();
  });

  it("clears a verdict and a MAC when an input they judged is edited", async () => {
    request.mockResolvedValueOnce({ valid: true }).mockResolvedValueOnce({ mac: "TUFD", hash: "sha256" });
    render(HmacPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("Message"), { target: { value: "hello" } });
    await fireEvent.input(screen.getByLabelText("MAC to check (base64)"), { target: { value: "TUFD" } });
    await fireEvent.click(screen.getByRole("button", { name: "Verify MAC" }));
    expect(await screen.findByText("MAC is valid.")).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText("MAC to check (base64)"), { target: { value: "QUJD" } });
    expect(screen.queryByText("MAC is valid.")).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Generate MAC" }));
    expect(await screen.findByText("TUFD")).toBeInTheDocument();
    await fireEvent.change(screen.getByLabelText("Hash"), { target: { value: "sha512" } });
    expect(screen.queryByText("TUFD")).not.toBeInTheDocument();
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
    expect(Array.from(target.options).map((o) => o.textContent)).toEqual([
      "vault/aes on software (this key)",
      "aes-2 on pkcs11",
    ]);
    await fireEvent.input(screen.getByLabelText("Ciphertext (base64)"), { target: { value: "QUJD" } });
    await fireEvent.input(screen.getByLabelText("Nonce (base64)"), { target: { value: "TjE=" } });
    await fireEvent.input(screen.getByLabelText("Tag (base64)"), { target: { value: "VDE=" } });
    await fireEvent.change(target, { target: { value: target.options[1]?.value } });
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

  it("tells apart targets with one key ID on different backends", async () => {
    request.mockResolvedValue({ wrapped: { ciphertext: "Q1QK" } });
    const sameIdOther = { ...aesKey, backend: "pkcs11" };
    const twinA = { ...aes2, key_id: "twin", backend: "pkcs11" };
    const twinB = { ...aes2, key_id: "twin", backend: "tpm2" };
    render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey, sameIdOther, twinA, twinB] } });
    const target = screen.getByLabelText("Target key") as HTMLSelectElement;
    const labels = Array.from(target.options).map((o) => o.textContent);
    expect(labels).toEqual([
      "vault/aes on software (this key)",
      "vault/aes on pkcs11",
      "twin on pkcs11",
      "twin on tpm2",
    ]);
    await fireEvent.change(target, { target: { value: target.options[3]?.value } });
    await fireEvent.input(screen.getByLabelText("Ciphertext (base64)"), { target: { value: "QUJD" } });
    await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));
    await waitFor(() =>
      expect(request).toHaveBeenCalledWith("POST", "/api/v1/keys/rewrap", {
        body: {
          source: { backend: "software", key_id: "vault/aes", ciphertext: "QUJD" },
          target_key_id: "twin",
          target_backend: "tpm2",
        },
      }),
    );
    await fireEvent.change(target, { target: { value: target.options[1]?.value } });
    await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));
    await waitFor(() =>
      expect(request).toHaveBeenLastCalledWith("POST", "/api/v1/keys/rewrap", {
        body: {
          source: { backend: "software", key_id: "vault/aes", ciphertext: "QUJD" },
          target_key_id: "vault/aes",
          target_backend: "pkcs11",
        },
      }),
    );
  });

  it("sends the source's nonce mode and key version and keeps the new record whole", async () => {
    request.mockResolvedValue({
      wrapped: { ciphertext: "Q1QK", nonce: "Tk9O", tag: "VEFH", gcm_nonce_mode: "random", key_version: 3 },
    });
    render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey] } });
    await fireEvent.input(screen.getByLabelText("Ciphertext (base64)"), { target: { value: "QUJD" } });
    await fireEvent.input(screen.getByLabelText("GCM nonce mode (as sealed, optional)"), { target: { value: "random" } });
    await fireEvent.input(screen.getByLabelText("Key version (optional)"), { target: { value: "2" } });
    await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));
    expect(
      await screen.findByText('{"ciphertext":"Q1QK","nonce":"Tk9O","tag":"VEFH","gcm_nonce_mode":"random","key_version":3}'),
    ).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/keys/rewrap", {
      body: {
        source: { backend: "software", key_id: "vault/aes", ciphertext: "QUJD", gcm_nonce_mode: "random", key_version: 2 },
      },
    });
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

  it("keeps the whole sealed record, with the random nonce mode and key version", async () => {
    request.mockResolvedValue({
      wrapped: { ciphertext: "V1JBUA==", nonce: "Tg==", tag: "VA==", gcm_nonce_mode: "random", key_version: 2 },
    });
    render(DataKeyPanel, { props: { keyInfo: aesKey } });
    await fireEvent.click(screen.getByRole("button", { name: "Generate data key" }));
    expect(
      await screen.findByText('{"ciphertext":"V1JBUA==","nonce":"Tg==","tag":"VA==","gcm_nonce_mode":"random","key_version":2}'),
    ).toBeInTheDocument();
    expect(screen.getByText("random")).toBeInTheDocument();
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

  it("encrypts each line's exact bytes, blank lines included, up to one trailing separator", async () => {
    request.mockResolvedValue({ results: [] });
    render(BatchPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("Items, one per line"), {
      target: { value: "  account  \n\n \ttab\n" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    await waitFor(() => expect(request).toHaveBeenCalled());
    expect(request).toHaveBeenCalledWith("POST", "/api/v1/keys/vault%2Faes/encrypt-batch", {
      body: {
        backend: "software",
        key_id: "vault/aes",
        items: [{ plaintext: b64("  account  ") }, { plaintext: "" }, { plaintext: b64(" \ttab") }],
      },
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

  it("decrypts its own FIPS-only output: the random nonce mode and key version round-trip", async () => {
    const sealed = { ciphertext: "QzE=", nonce: "TjE=", tag: "VDE=", gcm_nonce_mode: "random", key_version: 4 };
    request.mockResolvedValueOnce({ results: [{ result: sealed }] });
    render(BatchPanel, { props: { keyInfo: aesKey } });
    const items = screen.getByLabelText("Items, one per line") as HTMLTextAreaElement;
    await fireEvent.input(items, { target: { value: "alpha" } });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    const line = await screen.findByText(/"gcm_nonce_mode":"random"/);
    expect(JSON.parse(line.textContent ?? "")).toEqual(sealed);

    request.mockResolvedValueOnce({ results: [{ plaintext: b64("alpha"), key_version: 4 }] });
    await fireEvent.change(screen.getByLabelText("Direction"), { target: { value: "decrypt" } });
    await fireEvent.input(items, { target: { value: line.textContent } });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    expect(await screen.findByText("alpha")).toBeInTheDocument();
    expect(request).toHaveBeenLastCalledWith("POST", "/api/v1/keys/vault%2Faes/decrypt-batch", {
      body: { backend: "software", key_id: "vault/aes", items: [sealed] },
    });
  });

  it("refuses a malformed decrypt line without calling the server", async () => {
    render(BatchPanel, { props: { keyInfo: aesKey } });
    await fireEvent.change(screen.getByLabelText("Direction"), { target: { value: "decrypt" } });
    await fireEvent.input(screen.getByLabelText("Items, one per line"), { target: { value: "QzE=" } });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    await waitFor(() =>
      expect(screen.getByText("Line 1: give a sealed record or ciphertext.nonce.tag, each base64.")).toBeInTheDocument(),
    );
    expect(request).not.toHaveBeenCalled();
  });
});

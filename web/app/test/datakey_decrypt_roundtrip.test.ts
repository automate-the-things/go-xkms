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

// A sealed data key opens only with every field of its record: under
// FIPS-only AES-GCM the server needs gcm_nonce_mode "random" back, and
// key_version picks the version that sealed it. Decrypt takes the record.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor, cleanup } from "@testing-library/svelte";
import type { KeyInfo } from "@go-xkms/sdk";

const request = vi.fn();
const decrypt = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ http: { request }, keys: { decrypt } }),
  resetSDKClient: () => {},
}));
vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));

import DataKeyPanel from "../src/components/keys/DataKeyPanel.svelte";
import DecryptPanel from "../src/components/keys/DecryptPanel.svelte";

const aesKey: KeyInfo = { key_id: "dek-root", key_type: "SECRET", algorithm: "aes256-gcm", backend: "software" };

beforeEach(() => {
  vi.clearAllMocks();
});

describe("a wrapped data key reopened through Decrypt", () => {
  it("sends the record's nonce mode and key version with the ciphertext", async () => {
    request.mockResolvedValue({
      wrapped: { ciphertext: "REVL", nonce: "Tk9OQ0U=", tag: "VEFH", gcm_nonce_mode: "random", key_version: 3 },
    });
    render(DataKeyPanel, { props: { keyInfo: aesKey } });
    await fireEvent.click(screen.getByRole("checkbox"));
    await fireEvent.click(screen.getByRole("button", { name: "Generate data key" }));
    await screen.findByText("Sealed record");
    const record = screen.getByText("Sealed record").nextElementSibling?.textContent ?? "";
    expect(record).toContain('"gcm_nonce_mode":"random"');
    cleanup();

    decrypt.mockResolvedValue({ plaintext: btoa("k") });
    render(DecryptPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("Sealed record (optional)"), { target: { value: record } });
    await fireEvent.click(screen.getByRole("button", { name: "Load record" }));
    await fireEvent.click(screen.getByRole("button", { name: "Decrypt" }));

    await waitFor(() => expect(decrypt).toHaveBeenCalledOnce());
    const [id, req] = decrypt.mock.calls[0]!;
    expect(id).toBe("dek-root");
    expect(req).toEqual({
      backend: "software",
      ciphertext: "REVL",
      nonce: "Tk9OQ0U=",
      tag: "VEFH",
      gcm_nonce_mode: "random",
      key_version: 3,
    });
  });

  it("opens an AES-CBC record with its IV in cbc mode", async () => {
    decrypt.mockResolvedValue({ plaintext: btoa("k") });
    render(DecryptPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("Sealed record (optional)"), {
      target: { value: '{"ciphertext":"REVL","iv":"SVZJVklWSVZJVklWSVZJVg==","key_version":2}' },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Load record" }));
    await fireEvent.click(screen.getByRole("button", { name: "Decrypt" }));

    await waitFor(() => expect(decrypt).toHaveBeenCalledOnce());
    expect(decrypt.mock.calls[0]![1]).toEqual({
      backend: "software",
      ciphertext: "REVL",
      iv: "SVZJVklWSVZJVklWSVZJVg==",
      mode: "cbc",
      key_version: 2,
    });
  });

  it("says so when the record does not parse, and sends nothing", async () => {
    render(DecryptPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("Sealed record (optional)"), { target: { value: "{nope" } });
    await fireEvent.click(screen.getByRole("button", { name: "Load record" }));
    expect(await screen.findByText("Not a sealed record.")).toBeInTheDocument();
    expect(decrypt).not.toHaveBeenCalled();
  });
});

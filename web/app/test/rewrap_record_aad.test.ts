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

// Rewrap seals the target ciphertext with the source's additional data, so
// the record it prints must carry that data and Batch must send it back.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import type { KeyInfo } from "@go-xkms/sdk";

const request = vi.fn();

vi.mock("../src/stores/session.svelte.ts", () => ({ can: () => true }));
vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ http: { request } }),
  resetSDKClient: () => {},
}));

import RewrapPanel from "../src/components/keys/RewrapPanel.svelte";
import BatchPanel from "../src/components/keys/BatchPanel.svelte";
import { parseSealedRecord, sealedRecord } from "../src/lib/keyCrypto.ts";

const aesKey: KeyInfo = { key_id: "k1", key_type: "SECRET", algorithm: "aes256-gcm", backend: "software" };
const aad = btoa("tenant=7");

beforeEach(() => {
  request.mockReset();
});

function recordText(): string {
  const label = screen.getByText("Sealed record");
  return label.nextElementSibling?.textContent ?? "";
}

describe("a rewrapped record and its additional data", () => {
  it("saves the submitted additional data in the record Rewrap prints", async () => {
    request.mockResolvedValue({ wrapped: { ciphertext: "Q1Q=", nonce: "Tk4=", tag: "VFQ=", key_version: 2 } });
    render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey] } });
    await fireEvent.input(screen.getByLabelText("Ciphertext (base64)"), { target: { value: "QzE=" } });
    await fireEvent.input(screen.getByLabelText("Nonce (base64)"), { target: { value: "TjE=" } });
    await fireEvent.input(screen.getByLabelText("Tag (base64)"), { target: { value: "VDE=" } });
    await fireEvent.input(screen.getByLabelText("Additional authenticated data (base64, optional)"), {
      target: { value: aad },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));

    await waitFor(() => expect(recordText()).not.toBe(""));
    const rec = parseSealedRecord(recordText());
    expect(rec).toEqual({ ciphertext: "Q1Q=", nonce: "Tk4=", tag: "VFQ=", key_version: 2, additional_data: aad });
  });

  it("forwards a record's additional data when Batch decrypts it", async () => {
    const line = sealedRecord({ ciphertext: "Q1Q=", nonce: "Tk4=", tag: "VFQ=", key_version: 2, additional_data: aad });
    request.mockResolvedValue({ results: [{ plaintext: btoa("ok"), key_version: 2 }] });
    render(BatchPanel, { props: { keyInfo: aesKey } });
    await fireEvent.change(screen.getByLabelText("Direction"), { target: { value: "decrypt" } });
    await fireEvent.input(screen.getByLabelText("Items, one per line"), { target: { value: line } });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));

    await waitFor(() => expect(request).toHaveBeenCalledOnce());
    const body = request.mock.calls[0]![2].body;
    expect(body.items).toEqual([
      { ciphertext: "Q1Q=", nonce: "Tk4=", tag: "VFQ=", key_version: 2, additional_data: aad },
    ]);
  });

  it("refuses a record whose additional data is not base64", () => {
    expect(parseSealedRecord('{"ciphertext":"Q1Q=","additional_data":"%%"}')).toBeNull();
  });
});

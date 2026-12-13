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

// Batch encrypts a blank line as an empty plaintext. Go's DecryptBatchResult
// tags plaintext omitempty, so that item's successful decrypt arrives with
// no plaintext field at all: success is the absence of error.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor, cleanup } from "@testing-library/svelte";
import type { KeyInfo } from "@go-xkms/sdk";

const request = vi.fn();

vi.mock("../src/stores/session.svelte.ts", () => ({ can: () => true }));
vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ http: { request } }),
  resetSDKClient: () => {},
}));

import BatchPanel from "../src/components/keys/BatchPanel.svelte";

const aesKey: KeyInfo = { key_id: "k1", key_type: "SECRET", algorithm: "aes256-gcm", backend: "software" };

beforeEach(() => {
  request.mockReset();
});

function items(): HTMLLIElement[] {
  return Array.from(document.querySelectorAll("ol li"));
}

describe("a blank batch line round trip", () => {
  it("encrypts a blank line and decrypts it back to an empty plaintext, not an error", async () => {
    // encrypt-batch, as Go marshals EncryptBatchResponse.
    request.mockResolvedValueOnce(
      JSON.parse(
        '{"results":[{"result":{"ciphertext":"QTE=","nonce":"TjE=","tag":"VDE=","key_version":1}},' +
          '{"result":{"ciphertext":"","nonce":"TjI=","tag":"VDI=","key_version":1}},' +
          '{"result":{"ciphertext":"QTM=","nonce":"TjM=","tag":"VDM=","key_version":1}}]}',
      ),
    );
    render(BatchPanel, { props: { keyInfo: aesKey } });
    await fireEvent.input(screen.getByLabelText("Items, one per line"), { target: { value: "hello\n\nworld\n" } });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    await waitFor(() => expect(items()).toHaveLength(3));
    expect(request.mock.calls[0]![2].body.items).toEqual([
      { plaintext: btoa("hello") },
      { plaintext: "" },
      { plaintext: btoa("world") },
    ]);
    const records = items().map((li) => li.textContent ?? "");
    cleanup();

    // decrypt-batch, as Go marshals DecryptBatchResponse: the empty
    // plaintext is omitted, the failure carries error.
    request.mockResolvedValueOnce(
      JSON.parse(
        `{"results":[{"plaintext":"${btoa("hello")}","key_version":1},{"key_version":1},` +
          '{"error":"cipher: message authentication failed"}]}',
      ),
    );
    render(BatchPanel, { props: { keyInfo: aesKey } });
    await fireEvent.change(screen.getByLabelText("Direction"), { target: { value: "decrypt" } });
    await fireEvent.input(screen.getByLabelText("Items, one per line"), { target: { value: records.join("\n") } });
    await fireEvent.click(screen.getByRole("button", { name: "Run batch" }));
    await waitFor(() => expect(items()).toHaveLength(3));

    const [first, blank, failed] = items();
    expect(first!.textContent).toBe("hello");
    expect(blank!.textContent).not.toContain("error");
    expect(blank!.textContent).toContain("(empty)");
    expect(blank).not.toHaveClass("text-wax-text");
    expect(failed!.textContent).toBe("error: cipher: message authentication failed");
    expect(failed).toHaveClass("text-wax-text");
  });
});

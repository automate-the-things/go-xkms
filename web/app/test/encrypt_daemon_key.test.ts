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

// The daemon lists a key's purpose in key_type (SECRET, SIGNING, ...) and
// its algorithm in algorithm: the Encrypt panel must pick the operation from
// the same classifier that enables the tab.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import type { KeyInfo } from "@go-xkms/sdk";

const encrypt = vi.fn();
const encryptAsym = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ keys: { encrypt, encryptAsym } }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));

import EncryptPanel from "../src/components/keys/EncryptPanel.svelte";

// The shape GET /api/v1/keys returns for an AES key.
const daemonAes: KeyInfo = { key_id: "release", key_type: "SECRET", algorithm: "aes256-gcm", backend: "software" };
const daemonRsa: KeyInfo = { key_id: "rsa", key_type: "ENCRYPTION", algorithm: "RSA", backend: "software" };

beforeEach(() => {
  vi.clearAllMocks();
});

describe("EncryptPanel on daemon-listed keys", () => {
  it("seals a listed AES key with the symmetric encrypt, not RSA-OAEP", async () => {
    encrypt.mockResolvedValue({ ciphertext: "Y3Q=", nonce: "bm9uY2U=", tag: "dGFn" });
    render(EncryptPanel, { props: { keyInfo: daemonAes } });

    await fireEvent.input(screen.getAllByRole("textbox")[0]!, { target: { value: "hi" } });
    await fireEvent.click(screen.getByRole("button", { name: "Encrypt" }));

    await waitFor(() => expect(encrypt).toHaveBeenCalledOnce());
    expect(encrypt.mock.calls[0]![0]).toBe("release");
    expect(encryptAsym).not.toHaveBeenCalled();
    expect(await screen.findByText("dGFn")).toBeInTheDocument();
  });

  it("sends a listed RSA key to RSA-OAEP", async () => {
    encryptAsym.mockResolvedValue({ ciphertext: "Y3Q=" });
    render(EncryptPanel, { props: { keyInfo: daemonRsa } });

    await fireEvent.input(screen.getAllByRole("textbox")[0]!, { target: { value: "hi" } });
    await fireEvent.click(screen.getByRole("button", { name: "Encrypt" }));

    await waitFor(() => expect(encryptAsym).toHaveBeenCalledOnce());
    expect(encrypt).not.toHaveBeenCalled();
  });
});

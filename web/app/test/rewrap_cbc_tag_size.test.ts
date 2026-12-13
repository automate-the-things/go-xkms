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

// A ciphertext sealed with AES-CBC needs its mode and IV back to open, and an
// AES-GCM one sealed with a short tag needs its tag size: Rewrap must carry
// all three to the source it sends.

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

const aesKey: KeyInfo = { key_id: "k1", key_type: "SECRET", algorithm: "aes256-cbc", backend: "software" };
// A 16-byte IV, built here rather than stored as a literal.
const iv = btoa(String.fromCharCode(...Array.from({ length: 16 }, (_, i) => i + 1)));

beforeEach(() => {
  request.mockReset();
  request.mockResolvedValue({ wrapped: { ciphertext: "Q1Q=", iv, key_version: 2 } });
});

async function rewrapWith(fill: () => Promise<void>): Promise<Record<string, unknown>> {
  render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey], backendType: "software" } });
  await fireEvent.input(screen.getByLabelText("Ciphertext (base64)"), { target: { value: "QzE=" } });
  await fill();
  await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));
  await waitFor(() => expect(request).toHaveBeenCalledOnce());
  return request.mock.calls[0]![2].body.source;
}

describe("Rewrap of a CBC or short-tag GCM ciphertext", () => {
  it("sends the CBC mode and IV with the source", async () => {
    const source = await rewrapWith(async () => {
      await fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "cbc" } });
      await fireEvent.input(screen.getByLabelText("IV (base64, AES-CBC only)"), { target: { value: iv } });
    });
    expect(source).toMatchObject({ ciphertext: "QzE=", mode: "cbc", iv });
  });

  it("sends the GCM tag size in bytes, with no mode, as the backends take it", async () => {
    const source = await rewrapWith(async () => {
      await fireEvent.input(screen.getByLabelText("Nonce (base64)"), { target: { value: "TjE=" } });
      await fireEvent.input(screen.getByLabelText("Tag (base64)"), { target: { value: "VDE=" } });
      await fireEvent.input(screen.getByLabelText("Tag size (bytes, AES-GCM 12-16)"), { target: { value: "12" } });
    });
    expect(source).toMatchObject({ tag_size: 12 });
    expect(source).not.toHaveProperty("mode");
  });

  it("refuses a tag size in bits without calling the server", async () => {
    render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey], backendType: "software" } });
    await fireEvent.input(screen.getByLabelText("Ciphertext (base64)"), { target: { value: "QzE=" } });
    await fireEvent.input(screen.getByLabelText("Tag size (bytes, AES-GCM 12-16)"), { target: { value: "96" } });
    await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));
    expect(await screen.findByText("Tag size is not 12 to 16 bytes.")).toBeInTheDocument();
    expect(request).not.toHaveBeenCalled();
  });

  it("offers only the modes the backends take: GCM by default, CBC unpadded and padded", () => {
    render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey], backendType: "software" } });
    const values = Array.from((screen.getByLabelText("Mode") as HTMLSelectElement).options).map((o) => o.value);
    expect(values).toEqual(["", "cbc", "cbc-pad"]);
  });

  it("keeps the PKCS#7 padding a loaded record names", async () => {
    const source = await rewrapWith(async () => {
      await fireEvent.input(screen.getByLabelText("Sealed record (optional)"), {
        target: { value: JSON.stringify({ ciphertext: "QzE=", iv, mode: "cbc-pad" }) },
      });
      await fireEvent.click(screen.getByRole("button", { name: "Load record" }));
    });
    expect(source).toMatchObject({ ciphertext: "QzE=", iv, mode: "cbc-pad" });
  });

  it("rewraps an authenticated empty ciphertext from a blank batch line", async () => {
    render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey], backendType: "software" } });
    await fireEvent.input(screen.getByLabelText("Nonce (base64)"), { target: { value: "TjE=" } });
    await fireEvent.input(screen.getByLabelText("Tag (base64)"), { target: { value: "VDE=" } });
    await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));
    await waitFor(() => expect(request).toHaveBeenCalledOnce());
    expect(request.mock.calls[0]![2].body.source).toMatchObject({ ciphertext: "", nonce: "TjE=", tag: "VDE=" });
  });

  it("refuses a rewrap with no ciphertext, nonce or tag", async () => {
    render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey], backendType: "software" } });
    await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));
    expect(await screen.findByText("Ciphertext is not valid base64.")).toBeInTheDocument();
    expect(request).not.toHaveBeenCalled();
  });

  it("refuses an IV that is not base64 without calling the server", async () => {
    render(RewrapPanel, { props: { keyInfo: aesKey, allKeys: [aesKey], backendType: "software" } });
    await fireEvent.input(screen.getByLabelText("Ciphertext (base64)"), { target: { value: "QzE=" } });
    await fireEvent.input(screen.getByLabelText("IV (base64, AES-CBC only)"), { target: { value: "%%" } });
    await fireEvent.click(screen.getByRole("button", { name: "Rewrap" }));
    expect(await screen.findByText("IV is not valid base64.")).toBeInTheDocument();
    expect(request).not.toHaveBeenCalled();
  });
});

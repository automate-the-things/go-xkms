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

// A digest belongs to the data and hash it was computed for: once the form
// no longer holds them, the digest must not be shown beside it.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/svelte";

const request = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ http: { request } }),
  resetSDKClient: () => {},
}));

import KeyToolsView from "../src/views/KeyToolsView.svelte";

beforeEach(() => {
  request.mockReset();
  request.mockResolvedValue({ digest: "RElHRVNU", hash: "sha256" });
});

async function hashHello(): Promise<void> {
  render(KeyToolsView);
  await fireEvent.input(screen.getByLabelText("Data"), { target: { value: "hello" } });
  await fireEvent.click(screen.getByRole("button", { name: "Hash" }));
  expect(await screen.findByText("RElHRVNU")).toBeInTheDocument();
}

describe("KeyToolsView digest", () => {
  it("hides the digest once the data is edited, and shows it again when it matches", async () => {
    await hashHello();
    await fireEvent.input(screen.getByLabelText("Data"), { target: { value: "hello!" } });
    expect(screen.queryByText("RElHRVNU")).toBeNull();
    await fireEvent.input(screen.getByLabelText("Data"), { target: { value: "hello" } });
    expect(screen.getByText("RElHRVNU")).toBeInTheDocument();
  });

  it("hides the digest once another hash is chosen", async () => {
    await hashHello();
    await fireEvent.change(screen.getByLabelText("Hash"), { target: { value: "sha512" } });
    expect(screen.queryByText("RElHRVNU")).toBeNull();
  });
});

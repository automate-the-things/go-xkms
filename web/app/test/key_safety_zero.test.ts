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

// A total_deks of zero is what the server sends both when the keyring holds
// no live version and when it cannot say: no DEK status source is wired, or
// the caller lacks dek:status. The page must not present it as a confirmed
// zero.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen } from "@testing-library/svelte";

const request = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ http: { request } }),
  resetSDKClient: () => {},
}));

import KeySafetyView from "../src/views/KeySafetyView.svelte";

beforeEach(() => {
  request.mockReset();
});

function report(totalDeks: number) {
  return {
    all_items: [], total_keys: 0, total_deks: totalDeks, keys_at_warning: 0, keys_at_critical: 0,
    deks_at_warning: 0, deks_at_critical: 0, timestamp: 0,
  };
}

describe("KeySafetyView data-key count", () => {
  it("qualifies a zero count instead of confirming no live version exists", async () => {
    request.mockResolvedValue(report(0));
    render(KeySafetyView);
    expect(await screen.findByText(/No live data-key versions reported/)).toBeInTheDocument();
    expect(screen.getByText(/dek:status/)).toBeInTheDocument();
    expect(screen.queryByText(/0 live data-key versions/)).toBeNull();
  });

  it("shows an exact count when the server reports live versions", async () => {
    request.mockResolvedValue(report(1));
    render(KeySafetyView);
    expect(await screen.findByText(/1 live data-key version in the tenant keyring/)).toBeInTheDocument();
  });
});

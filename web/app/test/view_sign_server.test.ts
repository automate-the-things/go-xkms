// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 go-xkms authors
//
// The Sign server entry of the Keys place (go-xkms#2486). The sign server
// serves a unix socket on the daemon's host only, with no REST route, so the
// page describes it and the consumer's PKCS#11 settings without calling it.

import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/svelte";

const { getSDKClient } = vi.hoisted(() => ({ getSDKClient: vi.fn() }));

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient,
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/session.svelte.ts", () => ({
  can: () => true,
  hasCapability: () => true,
}));

import SignServerView from "../src/views/SignServerView.svelte";
import { activePlace, navPlaces } from "../src/lib/nav.ts";
import { parseHash } from "../src/stores/router.svelte.ts";

describe("Sign server in the Keys place", () => {
  it("is the last item of the Keys place", () => {
    const keys = navPlaces.find((p) => p.id === "keys");
    expect(keys?.items.at(-1)?.label).toBe("Sign server");
  });

  it("routes #/sign-server gated on the keys list permission", () => {
    expect(parseHash("#/sign-server").name).toBe("signServer");
    expect(activePlace("signServer")?.id).toBe("keys");
    const item = navPlaces.flatMap((p) => p.items).find((i) => i.route === "signServer");
    expect(item?.path).toBe("/sign-server");
    expect(item?.requires).toEqual({ resource: "keys", action: "list" });
  });
});

describe("SignServerView", () => {
  it("says the sign server is reached only over its unix socket", () => {
    render(SignServerView);
    expect(screen.getByRole("heading", { name: "Sign server" })).toBeInTheDocument();
    expect(screen.getByText(/only over a unix socket on the daemon's host/)).toBeInTheDocument();
  });

  it("shows the consumer's PKCS#11 module settings", () => {
    render(SignServerView);
    const config = screen.getByLabelText("Consumer configuration");
    expect(config.textContent).toContain("XKMS_PKCS11_STORAGE_TYPE=remote");
    expect(config.textContent).toContain("XKMS_PKCS11_TARGET=unix://");
    expect(screen.getByText(/CKM_ECDSA/)).toBeInTheDocument();
  });

  it("calls no API", () => {
    render(SignServerView);
    expect(getSDKClient).not.toHaveBeenCalled();
  });
});

import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";

// The follow-up sign-in after an invite redemption addresses the redeemed
// account by its WebAuthn handle; an email lookup is tenant-bound on the server.

const capabilitiesGet = vi.fn();
const invitesGet = vi.fn();
const invitesBegin = vi.fn();
const invitesFinish = vi.fn();
const loginBegin = vi.fn();
const loginFinish = vi.fn();
const createCredential = vi.fn();
const getAssertion = vi.fn();
const navigateTo = vi.fn();
const loadSession = vi.fn();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    capabilities: { get: capabilitiesGet },
    invites: {
      get: invitesGet,
      beginRegistration: invitesBegin,
      finishRegistration: invitesFinish,
    },
    auth: {
      webAuthnBeginLogin: loginBegin,
      webAuthnFinishLogin: loginFinish,
    },
  }),
  resetSDKClient: () => {},
}));

vi.mock("../src/lib/auth.ts", () => ({
  getAuthContext: () => ({ provider: { createCredential, getAssertion } }),
}));

vi.mock("@go-xkms/svelte-auth", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@go-xkms/svelte-auth")>()),
  setAuthenticated: () => {},
}));

vi.mock("../src/stores/session.svelte.ts", () => ({
  loadSession: () => loadSession(),
}));

vi.mock("../src/stores/router.svelte.ts", () => ({
  navigateTo: (p: string) => navigateTo(p),
}));

import InviteView from "../src/views/InviteView.svelte";

beforeEach(() => {
  vi.clearAllMocks();
  capabilitiesGet.mockResolvedValue({ webauthn_enabled: true });
  invitesGet.mockResolvedValue({
    email: "ada@example.com",
    display_name: "Ada",
    expires_at: "2026-12-01T00:00:00Z",
    methods: ["webauthn"],
  });
  invitesBegin.mockResolvedValue({ sessionId: "s1", options: { publicKey: {} } });
  createCredential.mockResolvedValue({ id: "cred" });
  loginBegin.mockResolvedValue({ sessionId: "s2", options: { publicKey: {} } });
  getAssertion.mockResolvedValue({ id: "cred" });
  loginFinish.mockResolvedValue({ token: "at", refresh_token: "rt" });
  loadSession.mockResolvedValue(undefined);
});

async function redeem(userID: string): Promise<void> {
  invitesFinish.mockResolvedValue({ user_id: userID });
  render(InviteView, { props: { tenant: "acme", token: "tok" } });
  await fireEvent.click(await screen.findByRole("button", { name: /register passkey/i }));
  await waitFor(() => expect(loginBegin).toHaveBeenCalled());
}

describe("InviteView follow-up login", () => {
  it("starts the login with the redeemed user's handle, not the email", async () => {
    await redeem("42");
    expect(loginBegin).toHaveBeenCalledWith({ user_id: "AAAAAAAAACo" });
    expect(loginBegin).not.toHaveBeenCalledWith(expect.objectContaining({ email: expect.anything() }));
    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith("/dashboard"));
  });

  it("encodes a user ID above 2^53 without precision loss", async () => {
    await redeem("9007199254740993");
    expect(loginBegin).toHaveBeenCalledWith({ user_id: "ACAAAAAAAAE" });
  });

  it("sends the user to sign-in when redemption returns no usable user ID", async () => {
    invitesFinish.mockResolvedValue({ user_id: "not-a-number" });
    render(InviteView, { props: { tenant: "acme", token: "tok" } });
    await fireEvent.click(await screen.findByRole("button", { name: /register passkey/i }));
    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith("/login"));
    expect(loginBegin).not.toHaveBeenCalled();
  });
});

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

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import type { AuthClientHost } from "@go-xkms/svelte-auth";
import { configureAuthStore } from "@go-xkms/svelte-auth";

const { begin, finish, capabilitiesGet, methods, createCredential, loadSession, navigateTo } =
  vi.hoisted(() => ({
    begin: vi.fn(),
    finish: vi.fn(),
    capabilitiesGet: vi.fn(),
    methods: vi.fn(),
    createCredential: vi.fn(),
    loadSession: vi.fn(),
    navigateTo: vi.fn(),
  }));

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    auth: { webAuthnRegisterBegin: begin, webAuthnRegisterFinish: finish, me: vi.fn() },
    capabilities: { get: capabilitiesGet },
  }),
  resetSDKClient: () => {},
}));

vi.mock("../src/lib/auth.ts", () => ({
  getAuthContext: () => ({
    provider: { methods, getAssertion: vi.fn(), createCredential, loginCertificate: vi.fn() },
  }),
  setupAuth: () => ({}),
}));

vi.mock("../src/stores/session.svelte.ts", () => ({ loadSession }));
vi.mock("../src/stores/router.svelte.ts", () => ({ navigateTo }));

import RegisterView from "../src/views/RegisterView.svelte";

const credential = { id: "cred-1", rawId: "cred-1", type: "public-key", response: {} };

const CLOSED =
  "This server doesn't accept new passkeys. Ask your administrator to create your account, then sign in.";
const NO_PASSKEY =
  "This browser can't create a passkey. Open the console in a browser or on a device that supports passkeys.";
const REFUSED =
  "This server doesn't accept a new account for this email address. If you already have a passkey, sign in; otherwise ask your administrator to create your account.";
const CANCELLED =
  "The passkey prompt was closed before your passkey was created. Select Create an account to try again.";
const UNREACHABLE = "Can't reach the server. Check your network connection, then try again.";
const EMPTY_EMAIL = "Enter your email address to create an account.";

async function createWith(email: string): Promise<void> {
  const field = await screen.findByLabelText("Email address");
  await fireEvent.input(field, { target: { value: email } });
  await fireEvent.click(screen.getByRole("button", { name: "Create an account" }));
}

async function expectFocusedAlert(text: string): Promise<void> {
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent(text);
  await waitFor(() => expect(alert).toHaveFocus());
}

beforeEach(() => {
  vi.clearAllMocks();
  window.localStorage.clear();
  methods.mockResolvedValue(["passkey", "certificate"]);
  capabilitiesGet.mockResolvedValue({ webauthn_enabled: true, piv_login_enabled: true });
  configureAuthStore({ client: {} as AuthClientHost, storagePrefix: "xkms-test" });
});

describe("RegisterView server policy", () => {
  it("shows a loading status while it checks what the server accepts", () => {
    capabilitiesGet.mockReturnValue(new Promise(() => {}));
    render(RegisterView);
    expect(screen.getByRole("status")).toHaveTextContent("Checking sign-in options");
    expect(screen.queryByLabelText("Email address")).toBeNull();
  });

  it("shows the form and focuses the first field when the server accepts passkeys", async () => {
    render(RegisterView);
    const field = await screen.findByLabelText("Email address");
    await waitFor(() => expect(field).toHaveFocus());
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Create an account");
    expect(screen.getByLabelText("Display name")).toBeInTheDocument();
  });

  it("hides the form and offers sign-in when the server turns passkeys off", async () => {
    capabilitiesGet.mockResolvedValue({ webauthn_enabled: false, piv_login_enabled: true });
    render(RegisterView);
    expect(await screen.findByText(CLOSED)).toBeInTheDocument();
    expect(screen.queryByLabelText("Email address")).toBeNull();
    expect(screen.queryByRole("button", { name: "Create an account" })).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(navigateTo).toHaveBeenCalledWith("/login");
  });

  it("hides the form in a browser that cannot create a passkey", async () => {
    methods.mockResolvedValue(["certificate"]);
    render(RegisterView);
    expect(await screen.findByText(NO_PASSKEY)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create an account" })).toBeNull();
  });
});

describe("RegisterView ceremony", () => {
  it("creates the passkey, stores the session and opens the dashboard", async () => {
    begin.mockResolvedValue({ options: { publicKey: {} }, sessionId: "sess-1" });
    createCredential.mockResolvedValue(credential);
    finish.mockResolvedValue({ token: "at-1", refresh_token: "rt-1" });
    render(RegisterView);
    await createWith(" alice@example.com ");
    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith("/dashboard"));
    expect(begin).toHaveBeenCalledWith({ email: "alice@example.com" });
    expect(finish).toHaveBeenCalledWith("sess-1", credential);
    expect(loadSession).toHaveBeenCalledOnce();
    expect(window.localStorage.getItem("xkms-test_token")).toBe("at-1");
  });

  it("announces the passkey prompt", async () => {
    begin.mockResolvedValue({ options: { publicKey: {} }, sessionId: "sess-1" });
    createCredential.mockReturnValue(new Promise(() => {}));
    render(RegisterView);
    await createWith("alice@example.com");
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent(
        "Create your passkey when your browser asks for it.",
      ),
    );
    expect(screen.getByRole("button", { name: "Create an account" })).toBeDisabled();
  });

  it("asks for the email address and makes no SDK call when it is empty", async () => {
    render(RegisterView);
    await screen.findByLabelText("Email address");
    await fireEvent.click(screen.getByRole("button", { name: "Create an account" }));
    await expectFocusedAlert(EMPTY_EMAIL);
    expect(begin).not.toHaveBeenCalled();
  });

  it("explains a refusal from the server without running the ceremony", async () => {
    begin.mockRejectedValue(Object.assign(new Error("forbidden"), { status: 403 }));
    render(RegisterView);
    await createWith("alice@example.com");
    await expectFocusedAlert(REFUSED);
    expect(createCredential).not.toHaveBeenCalled();
    expect(navigateTo).not.toHaveBeenCalled();
  });

  it("explains a cancelled passkey prompt", async () => {
    begin.mockResolvedValue({ options: { publicKey: {} }, sessionId: "sess-1" });
    createCredential.mockRejectedValue(new DOMException("cancelled", "NotAllowedError"));
    render(RegisterView);
    await createWith("alice@example.com");
    await expectFocusedAlert(CANCELLED);
    expect(finish).not.toHaveBeenCalled();
  });

  it("explains a device that cannot create a passkey", async () => {
    begin.mockResolvedValue({ options: { publicKey: {} }, sessionId: "sess-1" });
    createCredential.mockRejectedValue(new DOMException("unsupported", "NotSupportedError"));
    render(RegisterView);
    await createWith("alice@example.com");
    await expectFocusedAlert(NO_PASSKEY);
  });

  it("explains an unreachable server", async () => {
    begin.mockRejectedValue(new TypeError("Failed to fetch"));
    render(RegisterView);
    await createWith("alice@example.com");
    await expectFocusedAlert(UNREACHABLE);
  });

  it("explains details the server could not accept", async () => {
    begin.mockRejectedValue(Object.assign(new Error("bad email"), { status: 400 }));
    render(RegisterView);
    await createWith("not-an-email");
    await expectFocusedAlert(
      "The server couldn't accept these details. Check the email address and display name, then try again.",
    );
  });
});

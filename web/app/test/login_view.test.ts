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
import type { CredentialProvider, AuthClientHost } from "@go-xkms/svelte-auth";
import { configureAuthStore, setAuthStatus } from "@go-xkms/svelte-auth";

const me = vi.fn();
const webAuthnBeginLogin = vi.fn();
const webAuthnFinishLogin = vi.fn();
const capabilitiesGet = vi.fn();

const fakeClient: AuthClientHost = {
  auth: {
    refresh: vi.fn(),
    validate: vi.fn(),
    logout: vi.fn(),
    me,
    webAuthnBeginLogin,
    webAuthnFinishLogin,
    webAuthnRegisterBegin: vi.fn(),
    webAuthnRegisterFinish: vi.fn(),
    loginCert: vi.fn(),
  },
  capabilities: { get: capabilitiesGet },
};

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => fakeClient,
  resetSDKClient: () => {},
}));

const methodsMock = vi.fn<() => Promise<Array<"passkey" | "certificate">>>();
const getAssertion = vi.fn();
const loginCertificate = vi.fn();

const fakeProvider: CredentialProvider = {
  methods: methodsMock,
  getAssertion,
  createCredential: vi.fn(),
  loginCertificate,
};

vi.mock("../src/lib/auth.ts", () => ({
  getAuthContext: () => ({ provider: fakeProvider }),
  setupAuth: () => ({ provider: fakeProvider }),
}));

const loadSession = vi.fn();
vi.mock("../src/stores/session.svelte.ts", () => ({
  loadSession: () => loadSession(),
}));

const navigateTo = vi.fn();
vi.mock("../src/stores/router.svelte.ts", () => ({
  navigateTo: (path: string) => navigateTo(path),
}));

import LoginView from "../src/views/LoginView.svelte";

const assertion = {
  id: "cred-1",
  rawId: "Y3JlZC0x",
  type: "public-key",
  response: { clientDataJSON: "Y2Q", authenticatorData: "YWQ", signature: "c2ln" },
  clientExtensionResults: {},
};

const REJECTED = "Sign-in failed. Check your details and try again.";
const CANCELLED =
  "Sign-in failed. Check your details and try again. If you closed the passkey prompt, select Sign in with passkey to try again.";
const NO_PASSKEY =
  "No passkey is available on this device. Use the device or security key that holds your passkey, or sign in with a certificate.";
const UNREACHABLE = "Can't reach the server. Check your network connection, then try again.";
const EMPTY_EMAIL = "Enter your email address to sign in with a passkey.";
const NO_METHOD =
  "Sign-in is not turned on for this server. Ask your administrator to turn on passkey or certificate sign-in.";

async function signInWith(email: string): Promise<void> {
  const field = await screen.findByLabelText("Email address");
  await fireEvent.input(field, { target: { value: email } });
  await fireEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));
}

async function expectFocusedAlert(text: string): Promise<void> {
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent(text);
  await waitFor(() => expect(alert).toHaveFocus());
}

beforeEach(() => {
  vi.clearAllMocks();
  window.localStorage.clear();
  methodsMock.mockResolvedValue(["passkey", "certificate"]);
  capabilitiesGet.mockResolvedValue({ webauthn_enabled: true, piv_login_enabled: true });
  configureAuthStore({ client: fakeClient, storagePrefix: "xkms-test", apiPrefixes: ["/api/"] });
  setAuthStatus("pending");
});

describe("LoginView states", () => {
  it("shows a loading status while the sign-in options load", async () => {
    methodsMock.mockReturnValue(new Promise(() => {}));
    render(LoginView);
    expect(screen.getByRole("status")).toHaveTextContent("Checking sign-in options");
    expect(screen.queryByRole("button", { name: "Sign in with passkey" })).toBeNull();
  });

  it("shows an empty state that names the fix when the server offers no method", async () => {
    capabilitiesGet.mockResolvedValue({ webauthn_enabled: false, piv_login_enabled: false });
    render(LoginView);
    expect(await screen.findByText(NO_METHOD)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Sign in with/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Create an account/ })).toBeNull();
  });

  it("puts passkey sign-in first and focuses the first field", async () => {
    render(LoginView);
    const field = await screen.findByLabelText("Email address");
    await waitFor(() => expect(field).toHaveFocus());
    const buttons = screen.getAllByRole("button", { name: /Sign in with/ });
    expect(buttons.map((b) => b.textContent?.trim())).toEqual([
      "Sign in with passkey",
      "Sign in with certificate",
    ]);
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Sign in to xKMS Console");
  });
});

describe("LoginView passkey sign-in", () => {
  it("signs in, stores the session, refreshes it and opens the dashboard", async () => {
    webAuthnBeginLogin.mockResolvedValue({ options: { publicKey: {} }, sessionId: "sess-1" });
    getAssertion.mockResolvedValue(assertion);
    webAuthnFinishLogin.mockResolvedValue({ token: "access-1", refresh_token: "refresh-1" });

    render(LoginView);
    await signInWith("  alice@example.com ");

    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith("/dashboard"));
    expect(webAuthnBeginLogin).toHaveBeenCalledWith({ email: "alice@example.com" });
    expect(getAssertion).toHaveBeenCalledWith({ publicKey: {} });
    expect(webAuthnFinishLogin).toHaveBeenCalledWith("sess-1", assertion);
    expect(loadSession).toHaveBeenCalledOnce();
    expect(window.localStorage.getItem("xkms-test_token")).toBe("access-1");
  });

  it("announces the passkey prompt while the browser asks for it", async () => {
    webAuthnBeginLogin.mockResolvedValue({ options: { publicKey: {} }, sessionId: "sess-1" });
    getAssertion.mockReturnValue(new Promise(() => {}));

    render(LoginView);
    await signInWith("alice@example.com");

    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent(
        "Use your passkey when your browser asks for it.",
      ),
    );
    expect(screen.getByRole("button", { name: "Sign in with passkey" })).toBeDisabled();
  });

  it("asks for the email address and makes no SDK call when it is empty", async () => {
    render(LoginView);
    await screen.findByLabelText("Email address");
    await fireEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));
    await expectFocusedAlert(EMPTY_EMAIL);
    expect(webAuthnBeginLogin).not.toHaveBeenCalled();
  });

  it("shows one generic message for a rejected sign-in and hides the server detail", async () => {
    webAuthnBeginLogin.mockRejectedValue(Object.assign(new Error("no such account"), { status: 401 }));
    render(LoginView);
    await signInWith("nobody@example.com");
    await expectFocusedAlert(REJECTED);
    expect(screen.queryByText(/no such account/)).toBeNull();
    expect(loadSession).not.toHaveBeenCalled();
    expect(navigateTo).not.toHaveBeenCalled();
  });

  it("explains a cancelled passkey prompt", async () => {
    webAuthnBeginLogin.mockResolvedValue({ options: { publicKey: {} }, sessionId: "sess-1" });
    getAssertion.mockRejectedValue(new DOMException("cancelled", "NotAllowedError"));
    render(LoginView);
    await signInWith("alice@example.com");
    await expectFocusedAlert(CANCELLED);
    expect(webAuthnFinishLogin).not.toHaveBeenCalled();
  });

  it("explains a device without a passkey", async () => {
    webAuthnBeginLogin.mockResolvedValue({ options: { publicKey: {} }, sessionId: "sess-1" });
    getAssertion.mockRejectedValue(new DOMException("unsupported", "NotSupportedError"));
    render(LoginView);
    await signInWith("alice@example.com");
    await expectFocusedAlert(NO_PASSKEY);
  });

  it("explains a browser that cannot use passkeys and still offers the certificate", async () => {
    methodsMock.mockResolvedValue(["certificate"]);
    render(LoginView);
    expect(await screen.findByText(NO_PASSKEY)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Sign in with passkey" })).toBeNull();
    expect(screen.getByRole("button", { name: "Sign in with certificate" })).toBeEnabled();
  });

  it("explains an unreachable server", async () => {
    webAuthnBeginLogin.mockRejectedValue(new TypeError("Failed to fetch"));
    render(LoginView);
    await signInWith("alice@example.com");
    await expectFocusedAlert(UNREACHABLE);
  });

  it("explains an unreachable server on the finish step", async () => {
    webAuthnBeginLogin.mockResolvedValue({ options: { publicKey: {} }, sessionId: "sess-1" });
    getAssertion.mockResolvedValue(assertion);
    webAuthnFinishLogin.mockRejectedValue(new TypeError("Failed to fetch"));
    render(LoginView);
    await signInWith("alice@example.com");
    await expectFocusedAlert(UNREACHABLE);
    expect(navigateTo).not.toHaveBeenCalled();
  });

  it("clears the error when the operator tries again", async () => {
    webAuthnBeginLogin.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    webAuthnBeginLogin.mockReturnValueOnce(new Promise(() => {}));
    render(LoginView);
    await signInWith("alice@example.com");
    await expectFocusedAlert(UNREACHABLE);
    await fireEvent.click(screen.getByRole("button", { name: "Sign in with passkey" }));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  });
});

describe("LoginView certificate sign-in", () => {
  it("signs in with a certificate and opens the dashboard", async () => {
    loginCertificate.mockResolvedValue({ access_token: "cert-at", refresh_token: "cert-rt" });
    render(LoginView);
    await fireEvent.click(await screen.findByRole("button", { name: "Sign in with certificate" }));
    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith("/dashboard"));
    expect(window.localStorage.getItem("xkms-test_token")).toBe("cert-at");
  });

  it("explains an unrecognised certificate", async () => {
    loginCertificate.mockRejectedValue(Object.assign(new Error("denied"), { status: 401 }));
    render(LoginView);
    await fireEvent.click(await screen.findByRole("button", { name: "Sign in with certificate" }));
    await expectFocusedAlert(
      "Your certificate isn't recognised. Ask your administrator to confirm it is enrolled.",
    );
  });

  it("hides the certificate method when the server turns it off", async () => {
    capabilitiesGet.mockResolvedValue({ webauthn_enabled: true, piv_login_enabled: false });
    render(LoginView);
    await screen.findByRole("button", { name: "Sign in with passkey" });
    expect(screen.queryByRole("button", { name: "Sign in with certificate" })).toBeNull();
  });
});

describe("LoginView registration link", () => {
  it("offers account creation when the server accepts passkeys", async () => {
    render(LoginView);
    await fireEvent.click(await screen.findByRole("button", { name: "Create an account" }));
    expect(navigateTo).toHaveBeenCalledWith("/register");
  });

  it("hides account creation when the server turns passkeys off", async () => {
    capabilitiesGet.mockResolvedValue({ webauthn_enabled: false, piv_login_enabled: true });
    render(LoginView);
    await screen.findByRole("button", { name: "Sign in with certificate" });
    expect(screen.queryByRole("button", { name: "Create an account" })).toBeNull();
  });
});

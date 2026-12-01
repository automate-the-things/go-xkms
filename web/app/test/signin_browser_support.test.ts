// loadSignInOptions with the production BrowserCredentialProvider: passkey
// support comes from the browser's WebAuthn API, not the provider's method list.

import { describe, it, expect, afterEach, vi } from "vitest";
import { BrowserCredentialProvider, type AuthClientHost } from "@go-xkms/svelte-auth";
import { loadSignInOptions } from "../src/lib/signin.ts";

const client = {
  auth: {},
  capabilities: { get: () => Promise.resolve({ webauthn_enabled: true, piv_login_enabled: true }) },
} as unknown as AuthClientHost;

describe("loadSignInOptions with BrowserCredentialProvider", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("reports passkeys unsupported when the browser has no WebAuthn API", async () => {
    vi.stubGlobal("PublicKeyCredential", undefined);
    const options = await loadSignInOptions(new BrowserCredentialProvider(client), client);
    expect(options.passkeyUnsupported).toBe(true);
    expect(options.methods).toEqual(["certificate"]);
    expect(options.serverAcceptsPasskeys).toBe(true);
  });

  it("reports passkeys unsupported when navigator.credentials is missing", async () => {
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    vi.stubGlobal("navigator", {});
    const options = await loadSignInOptions(new BrowserCredentialProvider(client), client);
    expect(options.passkeyUnsupported).toBe(true);
    expect(options.methods).toEqual(["certificate"]);
  });

  it("offers passkeys when the browser has the WebAuthn API", async () => {
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    vi.stubGlobal("navigator", { credentials: { get: () => null, create: () => null } });
    const options = await loadSignInOptions(new BrowserCredentialProvider(client), client);
    expect(options.passkeyUnsupported).toBe(false);
    expect(options.methods).toEqual(["passkey", "certificate"]);
  });
});

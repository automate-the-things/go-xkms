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

import {
  BrowserCredentialProvider,
  isNetworkFailure,
  isUserDeclined,
  type AuthMethod,
  type AuthClientHost,
  type CredentialProvider,
} from "@go-xkms/svelte-auth";

/** Copy shared by the sign-in and registration screens. */
export const SIGNIN_COPY = {
  unreachable: "Can't reach the server. Check your network connection, then try again.",
  noPasskey:
    "No passkey is available on this device. Use the device or security key that holds your passkey, or sign in with a certificate.",
  prompt: "Use your passkey when your browser asks for it.",
} as const;

/** Status of a request error, when the SDK attached one. */
export function errorStatus(err: unknown): number | undefined {
  const status = (err as { status?: unknown } | null)?.status;
  return typeof status === "number" ? status : undefined;
}

/** What went wrong in a browser passkey ceremony. */
export type CeremonyProblem = "cancelled" | "no-passkey" | "other";

/** classifyCeremonyError sorts a provider ceremony failure into a cause the operator can act on. */
export function classifyCeremonyError(err: unknown): CeremonyProblem {
  if (err instanceof DOMException && (err.name === "NotSupportedError" || err.name === "SecurityError")) {
    return "no-passkey";
  }
  if (isUserDeclined(err)) return "cancelled";
  return "other";
}

/** isUnreachable reports a request that never reached the server. */
export function isUnreachable(err: unknown): boolean {
  return isNetworkFailure(err);
}

/** What this browser can do, intersected with what the server accepts. */
export interface SignInOptions {
  /** Methods offered on this screen. */
  methods: AuthMethod[];
  /** The browser has no passkey support while the server accepts passkeys. */
  passkeyUnsupported: boolean;
  /** The server accepts passkeys, so it may take a registration ceremony. */
  serverAcceptsPasskeys: boolean;
}

const CAPABILITY_FOR: Record<AuthMethod, string> = {
  passkey: "webauthn_enabled",
  certificate: "piv_login_enabled",
};

/** browserSupportsPasskeys reports whether this browser exposes the WebAuthn API. */
export function browserSupportsPasskeys(): boolean {
  const credentials = (globalThis.navigator as Navigator | undefined)?.credentials;
  return (
    typeof globalThis.PublicKeyCredential === "function" &&
    typeof credentials?.get === "function" &&
    typeof credentials?.create === "function"
  );
}

/** loadSignInOptions reads the provider's methods and the server's public capability flags. */
export async function loadSignInOptions(
  provider: CredentialProvider,
  client: AuthClientHost,
): Promise<SignInOptions> {
  let offered: AuthMethod[];
  try {
    const listed: unknown = await provider.methods();
    offered = Array.isArray(listed) ? (listed as AuthMethod[]) : ["passkey"];
  } catch {
    offered = ["passkey"];
  }
  if (provider instanceof BrowserCredentialProvider && !browserSupportsPasskeys()) {
    offered = offered.filter((m) => m !== "passkey");
  }
  // A failed probe must not lock the operator out: a missing flag counts as on.
  let caps: Record<string, boolean> = {};
  try {
    caps = (await client.capabilities?.get()) ?? {};
  } catch {
    caps = {};
  }
  const serverAccepts = (m: AuthMethod): boolean => caps[CAPABILITY_FOR[m]] !== false;
  return {
    methods: offered.filter(serverAccepts),
    passkeyUnsupported: !offered.includes("passkey") && serverAccepts("passkey"),
    serverAcceptsPasskeys: serverAccepts("passkey"),
  };
}

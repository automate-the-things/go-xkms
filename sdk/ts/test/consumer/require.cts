// require.cts — compile-only CommonJS consumer of both package entry points,
// type-checked by src/consumer-types.test.ts. It resolves through each
// entry's "require" condition, so the types that condition names must type
// a CommonJS module.

import sdk = require('@go-xkms/sdk');
import sshConsole = require('@go-xkms/sdk/ssh-console');

const client: sdk.XkmsClient = sdk.createClient({ baseURL: 'https://xkms.example.com' });

/** A CommonJS helper that hands its client to ES module code (mixed.ts). */
export function makeClient(): sdk.XkmsClient {
  return client;
}

/** A CommonJS helper that hands its console to ES module code (mixed.ts). */
export function makeConsole(): sshConsole.SSHConsoleClient {
  return new sshConsole.SSHConsoleClient({ fontSize: 14 });
}

export const kind: sdk.EndorsementKind = 'ek-root';

export const sign: Promise<sdk.SSHSignResponse> = client.ssh.sign('user', 'alice', 'id1', { digest: 'ZGln' });

export type Console = sshConsole.SSHConsoleClient;
export type Options = sshConsole.SSHConsoleOptions;
export const consoleClass: typeof sshConsole.SSHConsoleClient = sshConsole.SSHConsoleClient;

// mixed.ts — compile-only ES module consumer that takes the SDK objects a
// CommonJS helper (require.cts) built, type-checked by
// src/consumer-types.test.ts. Under Node16/NodeNext resolution the helper
// sees the "require" declarations and this module the "import" ones; a
// class with private members is assignable across the two only when both
// conditions share its declaration.

import type { AttestationAppraisalClient, HttpCore, XkmsClient } from '@go-xkms/sdk';
import type { SSHConsoleClient } from '@go-xkms/sdk/ssh-console';
import { makeClient, makeConsole } from './require.cjs';

function useClient(client: XkmsClient): HttpCore {
  return client.http;
}

function useConsole(console: SSHConsoleClient): void {
  console.dispose();
}

export const http: HttpCore = useClient(makeClient());
export const attestation: AttestationAppraisalClient = makeClient().attestation;
useConsole(makeConsole());

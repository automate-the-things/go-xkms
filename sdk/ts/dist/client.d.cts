import { type AuthPaths, type XkmsClientConfig } from './config.cjs';
import { HttpCore } from './http.cjs';
import { AttestationAppraisalClient } from './clients/attestationAppraisal.cjs';
import { AuthClient } from './clients/auth.cjs';
import { BackendsClient } from './clients/backends.cjs';
import { CaClient } from './clients/ca.cjs';
import { CapabilitiesClient } from './clients/capabilities.cjs';
import { CertsClient } from './clients/certs.cjs';
import { CredentialsClient } from './clients/credentials.cjs';
import { FrostClient } from './clients/frost.cjs';
import { HealthClient } from './clients/health.cjs';
import { KeysClient } from './clients/keys.cjs';
import { OidcCredentialClient } from './clients/oidcCredential.cjs';
import { SigningKeyClient } from './clients/signingKey.cjs';
import { PasswordsClient } from './clients/passwords.cjs';
import { PinClient } from './clients/pin.cjs';
import { PivClient } from './clients/piv.cjs';
import { PlatformClient } from './clients/platform.cjs';
import { SealClient } from './clients/seal.cjs';
import { SshClient } from './clients/ssh.cjs';
import { TenantsClient } from './clients/tenants.cjs';
import { TpmPolicyClient } from './clients/tpmPolicy.cjs';
import { TransparencyLogClient } from './clients/transparencyLog.cjs';
import { UsersClient } from './clients/users.cjs';
/**
 * XkmsClient is the full REST client facade for the xkms web UI: one shared
 * HTTP core (base URL, token provider, injectable fetch) composing every
 * domain client.
 */
export declare const XkmsClient: typeof import("./client.js", { with: { 'resolution-mode': 'import' } }).XkmsClient;
export type XkmsClient = import("./client.js", { with: { 'resolution-mode': 'import' } }).XkmsClient;
/** createClient constructs an XkmsClient from a config. */
export declare function createClient(config: XkmsClientConfig): XkmsClient;

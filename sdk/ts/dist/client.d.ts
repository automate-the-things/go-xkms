import { type AuthPaths, type XkmsClientConfig } from './config.js';
import { HttpCore } from './http.js';
import { AttestationAppraisalClient } from './clients/attestationAppraisal.js';
import { AuthClient } from './clients/auth.js';
import { BackendsClient } from './clients/backends.js';
import { CaClient } from './clients/ca.js';
import { CapabilitiesClient } from './clients/capabilities.js';
import { CertsClient } from './clients/certs.js';
import { CredentialsClient } from './clients/credentials.js';
import { FrostClient } from './clients/frost.js';
import { HealthClient } from './clients/health.js';
import { KeysClient } from './clients/keys.js';
import { OidcCredentialClient } from './clients/oidcCredential.js';
import { SigningKeyClient } from './clients/signingKey.js';
import { PasswordsClient } from './clients/passwords.js';
import { PinClient } from './clients/pin.js';
import { PivClient } from './clients/piv.js';
import { PlatformClient } from './clients/platform.js';
import { SealClient } from './clients/seal.js';
import { SshClient } from './clients/ssh.js';
import { TenantsClient } from './clients/tenants.js';
import { TpmPolicyClient } from './clients/tpmPolicy.js';
import { TransparencyLogClient } from './clients/transparencyLog.js';
import { UsersClient } from './clients/users.js';
/**
 * XkmsClient is the full REST client facade for the xkms web UI: one shared
 * HTTP core (base URL, token provider, injectable fetch) composing every
 * domain client.
 */
export declare class XkmsClient {
    readonly http: HttpCore;
    readonly authPaths: AuthPaths;
    readonly health: HealthClient;
    readonly capabilities: CapabilitiesClient;
    readonly auth: AuthClient;
    readonly backends: BackendsClient;
    readonly keys: KeysClient;
    readonly certs: CertsClient;
    readonly seal: SealClient;
    readonly frost: FrostClient;
    readonly pin: PinClient;
    readonly piv: PivClient;
    readonly ca: CaClient;
    readonly tenants: TenantsClient;
    readonly passwords: PasswordsClient;
    readonly oidcCredentials: OidcCredentialClient;
    readonly signingKeys: SigningKeyClient;
    readonly attestation: AttestationAppraisalClient;
    readonly transparencyLog: TransparencyLogClient;
    readonly platform: PlatformClient;
    readonly tpmPolicies: TpmPolicyClient;
    readonly credentials: CredentialsClient;
    readonly users: UsersClient;
    readonly ssh: SshClient;
    constructor(config: XkmsClientConfig);
}
/** createClient constructs an XkmsClient from a config. */
export declare function createClient(config: XkmsClientConfig): XkmsClient;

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
import { UsersClient } from './clients/users.cjs';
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
    readonly platform: PlatformClient;
    readonly tpmPolicies: TpmPolicyClient;
    readonly credentials: CredentialsClient;
    readonly users: UsersClient;
    readonly ssh: SshClient;
    constructor(config: XkmsClientConfig);
}
/** createClient constructs an XkmsClient from a config. */
export declare function createClient(config: XkmsClientConfig): XkmsClient;

import type { PasswordVaultCredential, PasswordVaultFactor, PasswordVaultStatusResponse } from './types/passwords.cjs';
/** The display name of a vault passkey's relying party (pkg/vaultpasskey). */
export declare const VAULT_PASSKEY_RP_NAME = "xkms password vault";
/**
 * VaultPasskeyPrfUnsupportedError: the browser or the authenticator returned
 * no PRF result. The passkey cannot hold a vault factor; the message says
 * what would.
 */
export declare const VaultPasskeyPrfUnsupportedError: typeof import("./vaultPasskey.js", { with: { 'resolution-mode': 'import' } }).VaultPasskeyPrfUnsupportedError;
export type VaultPasskeyPrfUnsupportedError = import("./vaultPasskey.js", { with: { 'resolution-mode': 'import' } }).VaultPasskeyPrfUnsupportedError;
/**
 * VaultPasskeyUnavailableError: this page cannot use a vault passkey -- the
 * server offers none, the browser has no WebAuthn, or none of the vault's
 * passkeys belongs to this page's domain.
 */
export declare const VaultPasskeyUnavailableError: typeof import("./vaultPasskey.js", { with: { 'resolution-mode': 'import' } }).VaultPasskeyUnavailableError;
export type VaultPasskeyUnavailableError = import("./vaultPasskey.js", { with: { 'resolution-mode': 'import' } }).VaultPasskeyUnavailableError;
/** Where the module reaches WebAuthn and randomness; tests replace both. */
export interface VaultPasskeyPlatform {
    credentials?: Pick<CredentialsContainer, 'create' | 'get'>;
    hostname: string;
    random(length: number): Uint8Array<ArrayBuffer>;
}
/** relyingPartyServes reports whether a page on hostname can use rpId. */
export declare function relyingPartyServes(rpId: string, hostname: string): boolean;
/** bufferToBase64 encodes bytes as standard, padded base64 (Go's []byte JSON). */
export declare function bufferToBase64(buffer: ArrayBuffer | ArrayBufferView): string;
/** Options for enrolling a vault passkey. */
export interface EnrollVaultPasskeyOptions {
    /** The vault status: its `passkey_rp_id` is the relying party. */
    status: Pick<PasswordVaultStatusResponse, 'passkey_rp_id'>;
    /** Names the factor ("laptop key"). */
    label?: string;
    /** Names the credential's user on the authenticator. */
    userName?: string;
}
/**
 * enrollVaultPasskey creates a vault passkey and evaluates its PRF over a
 * fresh salt, returning the credential for `passwords.vaultEnroll` (or
 * `vaultRecover`). The authenticator is touched once when it evaluates PRF
 * at creation, twice otherwise.
 */
export declare function enrollVaultPasskey(options: EnrollVaultPasskeyOptions, platform?: VaultPasskeyPlatform): Promise<PasswordVaultCredential>;
/**
 * unlockVaultPasskey evaluates the vault's passkeys that belong to this
 * page's domain in one WebAuthn ceremony, each over its own salt, and
 * returns the unlock credential of the one the user presented.
 */
export declare function unlockVaultPasskey(factors: PasswordVaultFactor[], platform?: VaultPasskeyPlatform): Promise<PasswordVaultCredential>;

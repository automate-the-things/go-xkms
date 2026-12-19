/**
 * The console side of the xKey browser bridge: unlocking the password vault
 * with a key factor (a PIV card, a certificate's key, a TPM key).
 *
 * A browser never holds those keys and never receives a private key or a
 * certificate upload. The page asks the xKey browser extension (over
 * window.postMessage); the extension asks the xKey app (native messaging);
 * xKey checks that the page is this server's console, asks the user to
 * approve, recovers the factor's secret with its own key backend and unlocks
 * the vault ITSELF over its own connection to the server. The page receives
 * only whether the vault is now unlocked -- no key, no secret.
 *
 * Messages are tagged `source: "xkms-console"` going out and
 * `source: "xkey-extension"` coming back, and are exchanged with this page's
 * own origin only.
 */
import type { PasswordVaultFactor } from './types/passwords.cjs';
/** XkeyExtensionUnavailableError: the xKey browser extension did not answer. */
export declare const XkeyExtensionUnavailableError: typeof import("./vaultBridge.js", { with: { 'resolution-mode': 'import' } }).XkeyExtensionUnavailableError;
export type XkeyExtensionUnavailableError = import("./vaultBridge.js", { with: { 'resolution-mode': 'import' } }).XkeyExtensionUnavailableError;
/** XkeyBridgeError: xKey refused or failed the unlock; the message says why. */
export declare const XkeyBridgeError: typeof import("./vaultBridge.js", { with: { 'resolution-mode': 'import' } }).XkeyBridgeError;
export type XkeyBridgeError = import("./vaultBridge.js", { with: { 'resolution-mode': 'import' } }).XkeyBridgeError;
/** The part of `window` the bridge uses; tests supply their own. */
export interface BridgeWindow {
    location: {
        origin: string;
    };
    postMessage(message: unknown, targetOrigin: string): void;
    addEventListener(type: 'message', listener: (event: MessageEvent) => void): void;
    removeEventListener(type: 'message', listener: (event: MessageEvent) => void): void;
}
/** How long to wait for the extension to answer a ping. */
export declare const XKEY_PING_TIMEOUT_MS = 800;
/** How long an unlock may take: xKey gives the user two minutes to approve. */
export declare const XKEY_UNLOCK_TIMEOUT_MS = 135000;
/** keyFactorFingerprints lists the vault's key factors by key fingerprint. */
export declare function keyFactorFingerprints(factors: PasswordVaultFactor[]): string[];
/** detectXkeyExtension reports whether the xKey extension answers on this page. */
export declare function detectXkeyExtension(win?: BridgeWindow, timeoutMs?: number): Promise<boolean>;
/**
 * unlockWithXkey asks xKey, through its browser extension, to unlock the
 * vault with one of the key factors fingerprints names. It resolves once
 * xKey reports the vault unlocked, and throws XkeyExtensionUnavailableError
 * without the extension and XkeyBridgeError when xKey refuses (wrong page,
 * denied, timed out, no token here).
 */
export declare function unlockWithXkey(fingerprints: string[], win?: BridgeWindow, timeoutMs?: number): Promise<void>;

import type { ITheme } from '@xterm/xterm';
import { type ServerControl } from './protocol.cjs';
/** Connection details for SSHConsoleClient.open. */
export interface ConsoleConnection {
    /** Full WebSocket URL including any one-time token query, e.g.
     * `ws://127.0.0.1:54321/console?token=abc`. */
    url: string;
    /**
     * Optional WebSocket subprotocols, for a host whose bridge authenticates
     * that way. Browsers cannot set an Authorization header on a WebSocket
     * upgrade, so such a host reads the credential from here instead. Note that
     * the xkms server serves no console endpoint — it stores SSH keys and signs
     * authentication challenges, and never terminates an SSH session — so this
     * client always connects to a bridge running on the operator's own machine
     * (xkey's loopback server).
     */
    protocols?: string[];
}
/** Construction options. */
export interface SSHConsoleOptions {
    fontSize?: number;
    fontFamily?: string;
    theme?: ITheme;
}
/** A server-reported host key awaiting client confirmation or notification. */
export interface HostKeyPrompt extends Omit<Extract<ServerControl, {
    type: 'hostkey';
}>, 'type'> {
}
/**
 * SSHConsoleClient is a framework-agnostic embedded SSH terminal: it renders an
 * xterm.js terminal into a DOM element and bridges it to a go-xkms SSH console
 * over a WebSocket. xkey (Svelte) and other web UIs (React, etc.) wrap it.
 */
export declare const SSHConsoleClient: typeof import("./ssh-console.js", { with: { 'resolution-mode': 'import' } }).SSHConsoleClient;
export type SSHConsoleClient = import("./ssh-console.js", { with: { 'resolution-mode': 'import' } }).SSHConsoleClient;

/**
 * The WebSocket console protocol (implemented by the go-xkms console bridge,
 * pkg/ssh/console):
 *   - BINARY message  = raw terminal bytes (server→client: output; client→server: keystrokes)
 *   - TEXT message    = JSON control frame
 *       client→server: { "type": "resize", "rows": R, "cols": C }
 *       client→server: { "type": "hostkey-response", "accept": true|false }
 *       server→client: { "type": "error", "message": "..." } | { "type": "exit" }
 *       server→client: { "type": "hostkey", "host": "...", "key_type": "...",
 *                         "fingerprint": "SHA256:...", "known": false,
 *                         "mode": "confirm"|"notify" }
 *
 * The "hostkey" frame's mode determines the semantics: "confirm" means the
 * server has paused the SSH handshake awaiting a "hostkey-response" frame
 * (subject to a server-side timeout); "notify" means the server already
 * decided under its own accept-new policy and is only informing the client
 * — no response is expected (sending one anyway is harmless; the server
 * ignores unknown or late frames).
 *
 * These helpers are framework- and DOM-free so the protocol can be tested and
 * reused independently of xterm.js.
 */
/** hostkey confirmation mode: "confirm" pauses the handshake for a response; "notify" is informational only. */
export type HostKeyMode = 'confirm' | 'notify';
/** A server→client control frame. */
export type ServerControl = {
    type: 'error';
    message?: string | undefined;
} | {
    type: 'exit';
} | {
    type: 'hostkey';
    host: string;
    key_type: string;
    fingerprint: string;
    known: boolean;
    mode: HostKeyMode;
};
/** parseControl parses a TEXT control frame; returns null if not a known control. */
export declare function parseControl(data: string): ServerControl | null;
/** encodeResize renders a client→server resize control frame. */
export declare function encodeResize(rows: number, cols: number): string;
/** encodeHostKeyResponse renders a client→server hostkey-response control frame. */
export declare function encodeHostKeyResponse(accept: boolean): string;

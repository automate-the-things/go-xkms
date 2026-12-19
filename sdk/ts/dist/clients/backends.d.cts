import type { HttpCore } from '../http.cjs';
import type { PageQuery } from '../types/common.cjs';
import type { BackendInfo, ListBackendsResponse } from '../types/backends.cjs';
/** Crypto backend discovery. */
export declare const BackendsClient: typeof import("./backends.js", { with: { 'resolution-mode': 'import' } }).BackendsClient;
export type BackendsClient = import("./backends.js", { with: { 'resolution-mode': 'import' } }).BackendsClient;

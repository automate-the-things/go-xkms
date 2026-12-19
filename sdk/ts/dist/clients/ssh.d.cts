import { type HttpCore } from '../http.cjs';
import type { SSHAddAuthorizedKeyRequest, SSHAddKnownHostRequest, SSHAuthorizedEntry, SSHAuthorizedListResponse, SSHEmitRequest, SSHEmitResponse, SSHGenerateKeyRequest, SSHImportKeyRequest, SSHKey, SSHKeyListResponse, SSHPinListResponse, SSHPublicKey, SSHSignRequest, SSHSignResponse, SSHVerifyAuthorizedRequest, SSHVerifyKnownHostRequest } from '../types/ssh.cjs';
/** SSH key, known-host, and authorized-key management over REST (/xkms/v1/ssh). */
export declare const SshClient: typeof import("./ssh.js", { with: { 'resolution-mode': 'import' } }).SshClient;
export type SshClient = import("./ssh.js", { with: { 'resolution-mode': 'import' } }).SshClient;

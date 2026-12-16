import { type HttpCore } from '../http.cjs';
import type { SSHAddAuthorizedKeyRequest, SSHAddKnownHostRequest, SSHAuthorizedEntry, SSHAuthorizedListResponse, SSHEmitRequest, SSHEmitResponse, SSHGenerateKeyRequest, SSHImportKeyRequest, SSHKey, SSHKeyListResponse, SSHPinListResponse, SSHPublicKey, SSHSignRequest, SSHSignResponse, SSHVerifyAuthorizedRequest, SSHVerifyKnownHostRequest } from '../types/ssh.cjs';
/** SSH key, known-host, and authorized-key management over REST (/xkms/v1/ssh). */
export declare class SshClient {
    private readonly http;
    constructor(http: HttpCore);
    /** POST /xkms/v1/ssh/keys */
    generateKey(req: SSHGenerateKeyRequest): Promise<SSHKey>;
    /** POST /xkms/v1/ssh/keys/import */
    importKey(req: SSHImportKeyRequest): Promise<SSHKey>;
    /** GET /xkms/v1/ssh/keys?scope=&owner= */
    listKeys(scope?: string, owner?: string): Promise<SSHKeyListResponse>;
    /** GET /xkms/v1/ssh/keys/{scope}/{owner}/{name} */
    getKey(scope: string, owner: string, name: string): Promise<SSHKey>;
    /** DELETE /xkms/v1/ssh/keys/{scope}/{owner}/{name} (204). */
    deleteKey(scope: string, owner: string, name: string): Promise<void>;
    /** GET /xkms/v1/ssh/keys/{scope}/{owner}/{name}/public */
    exportPublic(scope: string, owner: string, name: string): Promise<SSHPublicKey>;
    /** POST /xkms/v1/ssh/keys/{scope}/{owner}/{name}/sign */
    sign(scope: string, owner: string, name: string, req: SSHSignRequest): Promise<SSHSignResponse>;
    /** POST /xkms/v1/ssh/known-hosts (201). */
    addKnownHost(req: SSHAddKnownHostRequest): Promise<void>;
    /** GET /xkms/v1/ssh/known-hosts?scope=&owner= */
    listKnownHosts(scope?: string, owner?: string): Promise<SSHPinListResponse>;
    /** DELETE /xkms/v1/ssh/known-hosts/{host}?scope=&owner= (204). */
    removeKnownHost(host: string, scope?: string, owner?: string): Promise<void>;
    /**
     * POST /xkms/v1/ssh/known-hosts/{host}/verify — resolves on match (204);
     * a mismatch surfaces as an XkmsApiError with status 409 whose envelope
     * carries expected/received fingerprints.
     */
    verifyKnownHost(host: string, req: SSHVerifyKnownHostRequest): Promise<void>;
    /** POST /xkms/v1/ssh/authorized-keys (201). */
    addAuthorizedKey(req: SSHAddAuthorizedKeyRequest): Promise<void>;
    /** GET /xkms/v1/ssh/authorized-keys?scope=&owner= */
    listAuthorizedKeys(scope?: string, owner?: string): Promise<SSHAuthorizedListResponse>;
    /** GET /xkms/v1/ssh/authorized-keys/{scope}/{owner}/{name} */
    getAuthorizedKey(scope: string, owner: string, name: string): Promise<SSHAuthorizedEntry>;
    /** DELETE /xkms/v1/ssh/authorized-keys/{scope}/{owner}/{name} (204). */
    removeAuthorizedKey(scope: string, owner: string, name: string): Promise<void>;
    /** POST /xkms/v1/ssh/authorized-keys/emit */
    emitAuthorizedKey(req: SSHEmitRequest): Promise<SSHEmitResponse>;
    /** POST /xkms/v1/ssh/authorized-keys/verify — returns the matching entry. */
    verifyAuthorizedKey(req: SSHVerifyAuthorizedRequest): Promise<SSHAuthorizedEntry>;
}

import type { HttpCore } from '../http.cjs';
import { KeyVersionsClient } from './keyVersions.cjs';
import type { PageQuery } from '../types/common.cjs';
import type { AttestKeyRequest, AttestKeyResponse, CopyKeyRequest, CopyKeyResponse, DecryptRequest, DecryptResponse, DeleteKeyResponse, DeriveKeyECDHRequest, DeriveKeyECDHResponse, EncryptAsymRequest, EncryptAsymResponse, EncryptRequest, EncryptResponse, ExportKeyMaterialResponse, ExportKeyRequest, ExportKeyResponse, GenerateKeyRequest, GenerateKeyResponse, GetImportParametersRequest, GetImportParametersResponse, GetKeyResponse, ImportKeyRequest, ImportKeyResponse, ListKeysResponse, RotateKeyResponse, SignRequest, SignResponse, UnwrapKeyByIDRequest, UnwrapKeyByIDResponse, UnwrapKeyRequest, UnwrapKeyResponse, VerifyRequest, VerifyResponse, WrapKeyByIDRequest, WrapKeyByIDResponse, WrapKeyRequest, WrapKeyResponse } from '../types/keys.cjs';
/** Key lifecycle and crypto operations. */
export declare class KeysClient {
    private readonly http;
    /** A key's versions: list, enable, disable, retire, and rotate a whole tenant. */
    readonly versions: KeyVersionsClient;
    constructor(http: HttpCore);
    /** POST /api/v1/keys */
    generate(req: GenerateKeyRequest): Promise<GenerateKeyResponse>;
    /** GET /api/v1/keys?backend= */
    list(backend?: string, page?: PageQuery): Promise<ListKeysResponse>;
    /** GET /api/v1/keys/{id}?backend= */
    get(id: string, backend?: string): Promise<GetKeyResponse>;
    /** DELETE /api/v1/keys/{id}?backend= */
    delete(id: string, backend?: string): Promise<DeleteKeyResponse>;
    /**
     * POST /api/v1/keys/{id}/sign — the backend rides both the body and the
     * `?backend=` query (the handler honors the query override; clustered
     * deployments require it).
     */
    sign(id: string, req: SignRequest): Promise<SignResponse>;
    /** POST /api/v1/keys/{id}/verify */
    verify(id: string, req: VerifyRequest): Promise<VerifyResponse>;
    /**
     * POST /api/v1/keys/{id}/rotate?backend= (backend query is required) —
     * creates the key's next version and makes it current; earlier versions
     * stay enabled.
     */
    rotate(id: string, backend: string): Promise<RotateKeyResponse>;
    /** POST /api/v1/keys/{id}/encrypt */
    encrypt(id: string, req: EncryptRequest): Promise<EncryptResponse>;
    /** POST /api/v1/keys/{id}/decrypt */
    decrypt(id: string, req: DecryptRequest): Promise<DecryptResponse>;
    /** POST /api/v1/keys/{id}/encrypt-asym */
    encryptAsym(id: string, req: EncryptAsymRequest): Promise<EncryptAsymResponse>;
    /** POST /api/v1/keys/import-params */
    importParams(req: GetImportParametersRequest): Promise<GetImportParametersResponse>;
    /** POST /api/v1/keys/wrap */
    wrap(req: WrapKeyRequest): Promise<WrapKeyResponse>;
    /** POST /api/v1/keys/unwrap */
    unwrap(req: UnwrapKeyRequest): Promise<UnwrapKeyResponse>;
    /** POST /api/v1/keys/import */
    import(req: ImportKeyRequest): Promise<ImportKeyResponse>;
    /** POST /api/v1/keys/{id}/export */
    export(id: string, req: ExportKeyRequest): Promise<ExportKeyResponse>;
    /** POST /api/v1/keys/copy */
    copy(req: CopyKeyRequest): Promise<CopyKeyResponse>;
    /** POST /api/v1/attest */
    attest(req: AttestKeyRequest): Promise<AttestKeyResponse>;
    /** POST /api/v1/keys/derive-ecdh */
    deriveECDH(req: DeriveKeyECDHRequest): Promise<DeriveKeyECDHResponse>;
    /** POST /api/v1/keys/{id}/export-material?backend= */
    exportMaterial(id: string, backend: string): Promise<ExportKeyMaterialResponse>;
    /** POST /api/v1/keys/wrap-by-id */
    wrapById(req: WrapKeyByIDRequest): Promise<WrapKeyByIDResponse>;
    /** POST /api/v1/keys/unwrap-by-id */
    unwrapById(req: UnwrapKeyByIDRequest): Promise<UnwrapKeyByIDResponse>;
}

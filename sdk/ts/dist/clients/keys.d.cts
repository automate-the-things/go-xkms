import type { HttpCore } from '../http.cjs';
import { KeyVersionsClient } from './keyVersions.cjs';
import type { PageQuery } from '../types/common.cjs';
import type { AttestKeyRequest, AttestKeyResponse, CopyKeyRequest, CopyKeyResponse, DecryptRequest, DecryptResponse, DeleteKeyResponse, DeriveKeyECDHRequest, DeriveKeyECDHResponse, EncryptAsymRequest, EncryptAsymResponse, EncryptRequest, EncryptResponse, ExportKeyMaterialResponse, ExportKeyRequest, ExportKeyResponse, GenerateKeyRequest, GenerateKeyResponse, GetImportParametersRequest, GetImportParametersResponse, GetKeyResponse, ImportKeyRequest, ImportKeyResponse, ListKeysResponse, RotateKeyResponse, SignRequest, SignResponse, UnwrapKeyByIDRequest, UnwrapKeyByIDResponse, UnwrapKeyRequest, UnwrapKeyResponse, VerifyRequest, VerifyResponse, WrapKeyByIDRequest, WrapKeyByIDResponse, WrapKeyRequest, WrapKeyResponse } from '../types/keys.cjs';
/** Key lifecycle and crypto operations. */
export declare const KeysClient: typeof import("./keys.js", { with: { 'resolution-mode': 'import' } }).KeysClient;
export type KeysClient = import("./keys.js", { with: { 'resolution-mode': 'import' } }).KeysClient;

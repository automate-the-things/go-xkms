# Go-xKMS API Specifications

> **Status: REFERENCE** · Last verified: 2026-12-27
> Catalogue of every REST route, gRPC RPC and MCP method, checked against the route table, the `.proto` files and the MCP dispatch map; feature folders are normative for request and response shapes.

All transports call the same `transport.XKMSServicer`
(`pkg/api/transport/servicer.go:36`). Request and response shapes for each
capability are documented in its feature folder's `api.md`.

## REST API

The route table is `Routes` in `pkg/api/rest/routes.go:152`. Each route has
one of four auth modes (`RouteAuth`, `routes.go:28-42`):

- **Public** — no credentials needed.
- **Permission** — an authenticated caller who holds the route's
  resource/action permission.
- **Session** — any authenticated session.
- **Tenant** — an authenticated caller who holds the route's permission within
  its own tenant, or the cross-tenant permission beyond it, checked by the
  tenant gate.

Some routes are registered only when their subsystem is configured, such as
the CA, invites, WebAuthn or SSH.

Errors are JSON `{"error": "...", "message": "...", "code": <int>}`
(`ErrorResponse`, `pkg/api/rest/types.go:160`).

### Public routes

| Method | Path |
|---|---|
| GET, HEAD | `/health` |
| GET | `/health/live`, `/health/ready`, `/health/startup` |
| GET | `/api/v1/algorithms`, `/api/v1/capabilities` |
| GET | `/v1/ca/bootstrap` |

(`routes.go:155-162`)

### `/api/v1` — keys and backends

The route helpers prepend `/api/v1` (`routes.go:167`).

| Method | Path |
|---|---|
| GET | `/backends`, `/backends/{id}` |
| POST, GET | `/keys` |
| GET, DELETE | `/keys/{id}` |
| POST | `/keys/{id}/sign`, `/keys/{id}/verify`, `/keys/{id}/rotate` |
| POST | `/keys/{id}/encrypt`, `/keys/{id}/decrypt`, `/keys/{id}/encrypt-asym` |
| POST | `/keys/{id}/export`, `/keys/{id}/export-material` |
| GET | `/keys/{id}/versions`, `/keys/{id}/tpm-policy` |
| POST | `/keys/{id}/versions/enable-all`, `/keys/{id}/versions/disable-all` |
| POST | `/keys/{id}/versions/{version}/enable`, `/disable`, `/retire` |
| POST | `/keys/rotate-all`, `/keys/import-params`, `/keys/import`, `/keys/copy` |
| POST | `/keys/wrap`, `/keys/unwrap`, `/keys/wrap-by-id`, `/keys/unwrap-by-id` |
| POST | `/keys/derive`, `/keys/derive-ecdh`, `/attest` |
| GET | `/keys/{id}/public-key`, `/keys/{id}/metadata`, `/keys/{id}/policy`, `/keys/{id}/rotation-policy` |
| PUT | `/keys/{id}/metadata`, `/keys/{id}/policy`, `/keys/{id}/rotation-policy`, `/keys/{id}/safety` |
| DELETE | `/keys/{id}/policy`, `/keys/{id}/rotation-policy`, `/keys/{id}/safety`, `/keys/{id}/deletion` |
| POST | `/keys/{id}/status`, `/keys/{id}/revoke`, `/keys/{id}/deletion` |
| POST | `/keys/rewrap`, `/keys/{id}/encrypt-batch`, `/keys/{id}/decrypt-batch`, `/keys/{id}/data-key`, `/keys/{id}/wrapped-data-key`, `/keys/{id}/hmac`, `/keys/{id}/hmac/verify` |
| POST | `/random`, `/hash` |
| GET | `/safety/check`, `/safety/report` |
| GET | `/backend/algorithms`, `/backend/status` |
| POST | `/backend/test` |

### `/api/v1` — OTA image keys, paired devices

| Method | Path |
|---|---|
| POST | `/ota-image-keys/{board}`, `/ota-image-keys/{board}/rotate`, `/ota-image-keys/{board}/sign` |
| GET | `/ota-image-keys/{board}/public-key` |
| POST, GET | `/devices` |
| POST | `/devices/{id}/revoke`, `/devices/{id}/share`, `/devices/{id}/unshare` |

### `/api/v1` — certificates, sealing, FROST

| Method | Path |
|---|---|
| POST, GET | `/certs` |
| GET, DELETE, HEAD | `/certs/{id}` |
| POST, GET | `/certs/{id}/chain` |
| GET | `/tls/{id}` |
| POST | `/seal`, `/unseal` |
| GET | `/seal/capability` |
| POST, GET | `/frost/keys` |
| POST | `/frost/keys/import` |
| GET, DELETE | `/frost/keys/{id}` |
| POST | `/frost/keys/{id}/nonces`, `/frost/keys/{id}/sign`, `/frost/aggregate`, `/frost/verify` |

### `/api/v1` — CA

| Method | Path |
|---|---|
| GET | `/ca/bundle`, `/ca/certificate`, `/ca/crl`, `/ca/revoked/{serial}` |
| POST | `/ca/sign-csr`, `/ca/issue`, `/ca/revoke`, `/ca/crl` |
| GET | `/ca/offline/requests` |
| POST | `/ca/offline/import` |
| POST | `/ca/tcg/sign-csr`, `/ca/tcg/enroll`, `/ca/tcg/enroll/complete`, `/ca/tcg/lak` |

The standalone AK certificate route is disabled (`routes.go:375`). Without a
configured CA, `/ca/bundle` falls back to the generic bundle handler
(`routes.go:364`, `:380`).

### `/api/v1` — PIN, PIV, bootstrap, credentials

| Method | Path |
|---|---|
| GET | `/bootstrap/keys` |
| POST | `/pin/so/set`, `/pin/user/set`, `/pin/so/change`, `/pin/user/change`, `/pin/so/verify`, `/pin/user/verify` |
| GET | `/pin/lockout` |
| POST | `/pin/lockout/reset` |
| GET | `/piv/slots` |
| GET, POST, DELETE | `/piv/slots/{slot}/certificate` |
| POST | `/piv/slots/{slot}/generate`, `/piv/slots/{slot}/import`, `/piv/slots/{slot}/csr` |
| GET | `/piv/slots/{slot}/export` |
| POST | `/credentials/submit` |
| GET | `/credentials`, `/credentials/strategy` |

### `/api/v1` — tenants, TPM policy

| Method | Path |
|---|---|
| POST, GET | `/tenants/` |
| GET, DELETE | `/tenants/{tenantID}` |
| PUT | `/tenants/{tenantID}/entitlements`, `/tenants/{tenantID}/quotas` |
| GET, PUT | `/tenants/{tenantID}/tpm` |
| GET | `/tenants/{tenantID}/tpm/vtpm` |
| POST | `/tenants/{tenantID}/tpm/vtpm/start`, `/tenants/{tenantID}/tpm/vtpm/stop` |
| POST, GET | `/tpm/policies` |
| GET, DELETE | `/tpm/policies/{name}` |
| POST | `/tpm/policies/{name}/update`, `/revoke`, `/verify`, `/auto-unseal`, `/description` |
| GET | `/tpm/policies/{name}/objects` |
| POST | `/tpm/authority/rotate` |

### `/api/v1` — passwords, platform secrets, PKCS#11 state, OIDC

| Method | Path |
|---|---|
| POST, GET | `/passwords/` |
| GET, PUT, DELETE | `/passwords/{id}` |
| POST | `/passwords/access-mode`, `/passwords/generate` |
| GET | `/password-vault`, `/password-vault/session` |
| POST | `/password-vault/unlock`, `/password-vault/lock`, `/password-vault/factors`, `/password-vault/recover` |
| PUT, DELETE | `/password-vault/factors/{id}` |
| GET | `/platform/secrets`, `/platform/status` |
| PUT, GET, DELETE | `/platform/secrets/{name}` |
| POST | `/platform/secrets/{name}/reseal` |
| POST | `/pkcs11state/put`, `/put-if-absent`, `/compare-and-swap`, `/compare-and-delete`, `/get`, `/delete`, `/list` |
| POST, GET | `/oidc/credentials` |
| GET, DELETE | `/oidc/credentials/{scope}/{name}` |
| POST | `/oidc/credentials/{scope}/{name}/import`, `/refresh`, `/token`, `/device`, `/device/poll` |

### `/api/v1` — trust roots, crypto policy, transparency log, attestation

| Method | Path |
|---|---|
| GET, POST | `/trust-roots` |
| GET, DELETE | `/trust-roots/{fingerprint}` |
| POST | `/trust-roots/{fingerprint}/quarantine` |
| GET, PUT | `/crypto-policy` |
| POST | `/transparency-log/{log}/entries` |
| GET | `/transparency-log/{log}/head`, `/transparency-log/{log}/inclusion-proof`, `/transparency-log/{log}/consistency-proof` |
| PUT, GET | `/attestation/signing-keys` |
| GET, DELETE | `/attestation/signing-keys/binding` |
| GET | `/attestation/signing-keys/resolve` |
| POST | `/attestation/signing-keys/sign` |
| PUT, GET, DELETE | `/attestation/endorsements` |
| PUT, GET | `/attestation/reference-values` |
| GET, DELETE | `/attestation/reference-values/entry` |
| POST | `/attestation/appraise` |
| POST | `/peer-attestation/challenge`, `/peer-attestation/evidence` |

The peer-attestation routes answer only over mutual TLS, and only when the
attested-caller gate is configured (`routes.go:559-567`).

### `/api/v1/auth`

Registered when a token issuer is configured (`routes.go:589-593`).

| Method | Path | Auth |
|---|---|---|
| POST | `/api/v1/auth/login/piv`, `/api/v1/auth/refresh` | Public |
| GET | `/api/v1/auth/me`, `/api/v1/auth/validate` | Session |
| POST | `/api/v1/auth/logout` | Session |

### `/api/v1/webauthn`

Prefix: `routes.go:603`. The ceremony routes are public; adding a credential
to an existing account (`POST /credentials/begin`, `routes.go:613`) needs a
session.

| Method | Path |
|---|---|
| POST | `/registration/begin`, `/registration/finish`, `/login/begin`, `/login/finish` |
| POST | `/sdk/registration/begin`, `/sdk/registration/finish`, `/sdk/authentication/begin`, `/sdk/authentication/finish` |
| POST | `/credentials/begin` |

### `/api/v1/invites` (public)

Prefix: `routes.go:622`.

| Method | Path |
|---|---|
| GET | `/{tenant_id}/{token}` |
| POST | `/{tenant_id}/{token}/fido2/begin`, `/{tenant_id}/{token}/fido2/finish`, `/{tenant_id}/{token}/piv/activate` |

### `/api/v1/users`

Prefix: `routes.go:634`.

| Method | Path |
|---|---|
| POST, GET | `/` |
| GET, DELETE | `/{username}` |
| GET | `/{username}/credentials` |
| POST | `/{username}/enable`, `/{username}/disable`, `/{username}/cert-bindings` |

### `/xkms/v1/ssh`

Prefix: `routes.go:656`.

| Method | Path |
|---|---|
| POST, GET | `/keys` |
| POST | `/keys/import` |
| GET, DELETE | `/keys/{scope}/{owner}/{name}` |
| GET | `/keys/{scope}/{owner}/{name}/public` |
| POST | `/keys/{scope}/{owner}/{name}/sign` |
| GET | `/caller/keys/{scope}/{name}`, `/caller/keys/{scope}/{name}/public` |
| POST | `/caller/keys/{scope}/{name}/sign` |
| POST, GET | `/known-hosts` |
| DELETE | `/known-hosts/{host}` |
| POST | `/known-hosts/{host}/verify` |
| POST, GET | `/authorized-keys` |
| GET, DELETE | `/authorized-keys/{scope}/{owner}/{name}` |
| POST | `/authorized-keys/emit`, `/authorized-keys/verify` |

### HTTP/3

QUIC is HTTP/3 served on the REST port, on UDP beside the TCP listener, so
every REST route above is also reachable over HTTP/3. The key `rest.http3`
decides it and is on by default; `protocols.quic` has no effect on this
listener (`RESTConfig`, `pkg/config/config.go:380-388`).

## gRPC API

### `xkms.v1.KeystoreService`

Defined in `pkg/api/grpc/proto/xkmsv1/xkms.proto:15`. Registered on the
embedded qrdb node's gRPC server, behind the tenant gate, by
`(*apimodule.Module).RegisterGRPC` (`pkg/apimodule/module.go:556`).
Regenerate the stubs with `make proto`.

| Area | RPCs |
|---|---|
| Health, discovery | `Health`, `ListBackends`, `GetBackendInfo`, `Algorithms`, `GetSupportedAlgorithms`, `BackendStatus`, `BackendTest` |
| Keys | `GenerateKey`, `ListKeys`, `GetKey`, `DeleteKey`, `RotateKey`, `RotateScopeKeys`, `CopyKey`, `AttestKey` |
| Key versions | `ListKeyVersions`, `EnableKeyVersion`, `DisableKeyVersion`, `EnableAllKeyVersions`, `DisableAllKeyVersions`, `RetireKeyVersion` |
| Key lifecycle | `GetPublicKey`, `GetKeyMetadata`, `UpdateKeyMetadata`, `UpdateKeyStatus`, `RevokeKey`, `ScheduleKeyDeletion`, `CancelKeyDeletion`, `GetKeyPolicy`, `SetKeyPolicy`, `DeleteKeyPolicy`, `GetKeyRotationPolicy`, `SetKeyRotationPolicy`, `DeleteKeyRotationPolicy` |
| Key safety | `SetKeySafety`, `ClearKeySafety`, `SafetyCheck`, `SafetyReport` |
| Crypto | `Sign`, `Verify`, `Encrypt`, `Decrypt`, `EncryptAsym`, `EncryptBatch`, `DecryptBatch`, `Rewrap`, `GenerateDataKey`, `GenerateWrappedDataKey`, `GenerateHMAC`, `VerifyHMAC`, `GenerateRandom`, `Hash` |
| Crypto policy | `CryptoPolicyGet`, `CryptoPolicySet` |
| Transparency log | `TransparencyLogAppend`, `TransparencyLogHead`, `TransparencyLogInclusionProof`, `TransparencyLogConsistencyProof` |
| OTA image keys | `CreateOTAImageKey`, `RotateOTAImageKey`, `ExportOTAImagePublicKey`, `SignOTAImage` |
| Paired devices | `PairDevice`, `RevokeDevice`, `ShareDevice`, `UnshareDevice`, `SyncDevices` |
| Trust roots | `TrustRootList`, `TrustRootGet`, `TrustRootImport`, `TrustRootRemove`, `TrustRootQuarantine` |
| Attestation | `SetSigningKeyBinding`, `GetSigningKeyBinding`, `ListSigningKeyBindings`, `DeleteSigningKeyBinding`, `ResolveSigningKey`, `SignReleaseCoRIM`, `PutAttestationEndorsement`, `ListAttestationEndorsements`, `DeleteAttestationEndorsement`, `PutAttestationReferenceValues`, `GetAttestationReferenceValues`, `ListAttestationReferenceValues`, `DeleteAttestationReferenceValues`, `AppraiseAttestationQuote` |
| Peer attestation | `PeerAttestationChallenge`, `SubmitPeerAttestation` |
| Derivation | `DeriveKey`, `DeriveKeyECDH`, `DeriveKeyECDHSecure`, `UseResidentKey`, `DestroyResidentKey`, `GenerateEphemeralECDH` |
| Import, export | `GetImportParameters`, `WrapKey`, `UnwrapKey`, `WrapKeyByID`, `UnwrapKeyByID`, `ImportKey`, `ExportKey`, `ExportKeyMaterial` |
| Certificates | `SaveCert`, `GetCert`, `DeleteCert`, `ListCerts`, `CertExists`, `SaveCertChain`, `GetCertChain`, `GetTLSCertificate` |
| Sealing | `Seal`, `Unseal`, `CanSeal` |
| FROST | `FrostGenerateKey`, `FrostImportKey`, `FrostListKeys`, `FrostGetKey`, `FrostDeleteKey`, `FrostGenerateNonces`, `FrostSignRound`, `FrostAggregate`, `FrostVerify` |
| CA | `GetCABundle`, `GetCACertificate`, `SignCSR`, `IssueCertificate`, `RevokeCertificate`, `GenerateCRL`, `IsRevoked`, `OfflineSigningRequests`, `ImportIssuedCA` |
| TCG CA | `IssueAKCertificate` (disabled: use `EnrollDevice`, then `CompleteDeviceEnrollment`), `SignTCGCSR`, `EnrollDevice`, `CompleteDeviceEnrollment`, `IssueLAKCertificate` |
| Bootstrap | `BootstrapListenerKeys` |
| Credentials | `GetCredentialStrategy` |
| PIN | `SetSOPIN`, `SetUserPIN`, `ChangeSOPIN`, `ChangeUserPIN`, `VerifySOPIN`, `VerifyUserPIN`, `GetLockoutStatus`, `ResetLockout` |
| PIV | `ListPIVSlots`, `GetPIVCertificate`, `StorePIVCertificate`, `DeletePIVCertificate`, `GeneratePIVKey`, `ImportPIVCertificate`, `ExportPIVCertificate`, `GeneratePIVCSR` |
| Tenants | `CreateTenant`, `GetTenant`, `ListTenants`, `DeleteTenant`, `UpdateTenantEntitlements`, `UpdateTenantQuotas` |
| Passwords | `PasswordAdd`, `PasswordGet`, `PasswordList`, `PasswordUpdate`, `PasswordDelete`, `PasswordGenerate`, `PasswordStoreUnlock`, `PasswordStoreLock`, `PasswordStoreStatus`, `PasswordStoreSetAccessMode`, `PasswordVaultStatus`, `PasswordVaultEnroll`, `PasswordVaultRotate`, `PasswordVaultRemoveFactor`, `PasswordVaultRecover` |
| TPM policy | `TPMPolicyCreate`, `TPMPolicyGet`, `TPMPolicyList`, `TPMPolicyUpdate`, `TPMPolicyRevoke`, `TPMPolicyVerify`, `TPMPolicyDelete`, `TPMPolicyObjects`, `TPMPolicySetAutoUnseal`, `TPMPolicySetDescription`, `TPMObjectPolicy`, `TPMPolicyRotateAuthority` |
| Tenant TPM | `GetTenantTPMMode`, `SetTenantTPMMode`, `TenantVTPMStatus`, `TenantVTPMStart`, `TenantVTPMStop` |
| OIDC credentials | `OIDCCredentialCreate`, `OIDCCredentialImport`, `OIDCCredentialGet`, `OIDCCredentialList`, `OIDCCredentialDelete`, `OIDCCredentialRefresh`, `OIDCCredentialGetAccessToken`, `OIDCCredentialDeviceStart`, `OIDCCredentialDevicePoll` |
| PKCS#11 state | `PKCS11StatePut`, `PKCS11StatePutIfAbsent`, `PKCS11StateCAS`, `PKCS11StateCAD`, `PKCS11StateGet`, `PKCS11StateDelete`, `PKCS11StateList` |
| Platform seal store | `SealStorePut`, `SealStoreGet`, `SealStoreDelete`, `SealStoreList`, `SealStoreReseal`, `SealStoreStatus` |
| Users | `CreateUser`, `ListUsers`, `GetUser`, `DeleteUser`, `EnableUser`, `DisableUser`, `BindUserCert`, `ListUserCredentials` |
| WebAuthn | `BeginRegistration`, `FinishRegistration`, `BeginAuthentication`, `FinishAuthentication` |
| Invites | `GetInvite`, `BeginInviteRegistration`, `FinishInviteRegistration`, `ActivateInvitePIV` |
| SSH | `SSHGenerateKey`, `SSHImportKey`, `SSHListKeys`, `SSHGetKey`, `SSHDeleteKey`, `SSHExportPublic`, `SSHSign`, `SSHAddKnownHost`, `SSHListKnownHosts`, `SSHRemoveKnownHost`, `SSHAddAuthorizedKey`, `SSHListAuthorizedKeys`, `SSHRemoveAuthorizedKey` |

### `trustedca.admin.v1.AdminService`

Defined in `api/proto/admin.proto:29` and served by the ACME server
(`pkg/acme/api/server/server.go:870`, `:919`). See
[acme-issuance](../acme-issuance/api.md).

| Area | RPCs |
|---|---|
| Tenants | `CreateTenant`, `GetTenant`, `UpdateTenant`, `UpdateTenantStatus`, `DeleteTenant`, `ListTenants` |
| EAB | `CreateEAB`, `GetEAB`, `DeleteEAB`, `ListEABs` |
| Tenant roles | `CreateTenantRole`, `GetTenantRole`, `UpdateTenantRole`, `DeleteTenantRole`, `ListTenantRoles` |
| Tenant users | `CreateTenantUser`, `GetTenantUser`, `UpdateTenantUser`, `DeleteTenantUser`, `ListTenantUsers` |
| Certificates | `ListCertificates`, `GetCertificate`, `RevokeCertificate` |
| Accounts | `ListAccounts`, `GetAccount`, `DisableAccount` |
| Orders | `ListOrders`, `GetOrder` |
| Status | `GetStatus`, `GetStats` |

## MCP

MCP is served by the embedded qrdb node on `server.mcp_port`
(`pkg/server/qrdb_node.go:105-107`). The node derives one MCP tool per
`KeystoreService` RPC, named after the full method with every `.` and `/`
turned into `_`, for example `xkms_v1_KeystoreService_GetKey`
(`pkg/api/transport/mcp/toolconn.go:29-33`).

The xkms MCP server (`pkg/api/mcp`) names each xkms method as a tool
`xkms_<method>`, with dots turned into underscores, taking one optional
`params_json` string argument (`pkg/mcptool/client.go:84-90`, `:406-420`). A
method that already starts with `xkms.` does not get the prefix twice:
`xkms.getKey` is `xkms_getKey`.
Methods dispatch through `rpcMethods` (`pkg/api/mcp/server.go:250`), which
also declares each method's permission:

| Area | Methods |
|---|---|
| Health, discovery | `health`, `xkms.algorithms`, `xkms.getSupportedAlgorithms`, `xkms.listBackends`, `xkms.getBackend`, `xkms.backendStatus`, `xkms.backendTest` |
| Keys | `xkms.generateKey`, `xkms.getKey`, `xkms.deleteKey`, `xkms.listKeys`, `xkms.rotateKey`, `xkms.copyKey`, `xkms.attestKey` |
| Key versions | `xkms.listKeyVersions`, `xkms.enableKeyVersion`, `xkms.disableKeyVersion`, `xkms.retireKeyVersion`, `xkms.enableAllKeyVersions`, `xkms.disableAllKeyVersions`, `xkms.rotateScopeKeys` |
| Key lifecycle | `xkms.getPublicKey`, `xkms.getKeyMetadata`, `xkms.updateKeyMetadata`, `xkms.updateKeyStatus`, `xkms.revokeKey`, `xkms.scheduleKeyDeletion`, `xkms.cancelKeyDeletion`, `xkms.getKeyPolicy`, `xkms.setKeyPolicy`, `xkms.deleteKeyPolicy`, `xkms.getKeyRotationPolicy`, `xkms.setKeyRotationPolicy`, `xkms.deleteKeyRotationPolicy` |
| Key safety | `xkms.setKeySafety`, `xkms.clearKeySafety`, `xkms.safetyCheck`, `xkms.safetyReport` |
| Crypto | `xkms.sign`, `xkms.verify`, `xkms.encrypt`, `xkms.decrypt`, `xkms.asymmetricEncrypt`, `xkms.asymmetricDecrypt`, `xkms.deriveKey`, `xkms.deriveKeyECDH`, `xkms.encryptBatch`, `xkms.decryptBatch`, `xkms.rewrap`, `xkms.generateDataKey`, `xkms.generateWrappedDataKey`, `xkms.generateHMAC`, `xkms.verifyHMAC`, `xkms.generateRandom`, `xkms.hash` |
| Crypto policy | `crypto.policy.get`, `crypto.policy.set` |
| Transparency log | `transparency.log.append`, `transparency.log.head`, `transparency.log.inclusion_proof`, `transparency.log.consistency_proof`; on the node the tools `xkms_v1_KeystoreService_TransparencyLogAppend`, `xkms_v1_KeystoreService_TransparencyLogHead`, `xkms_v1_KeystoreService_TransparencyLogInclusionProof`, `xkms_v1_KeystoreService_TransparencyLogConsistencyProof` |
| OTA image keys | `xkms.createOTAImageKey`, `xkms.rotateOTAImageKey`, `xkms.exportOTAImagePublicKey`, `xkms.signOTAImage` |
| Paired devices | `device.pair`, `device.revoke`, `device.share`, `device.unshare`, `device.sync` |
| FROST | `frost.generateKey`, `frost.importKey`, `frost.listKeys`, `frost.getKey`, `frost.deleteKey`, `frost.generateNonces`, `frost.signRound`, `frost.aggregate`, `frost.verify` |
| Trust roots | `trust.root.list`, `trust.root.get`, `trust.root.import`, `trust.root.remove`, `trust.root.quarantine` |
| Attestation | `attestation.signing_key.set`, `attestation.signing_key.get`, `attestation.signing_key.list`, `attestation.signing_key.delete`, `attestation.signing_key.resolve`, `attestation.signing_key.sign`, `attestation.endorsement.put`, `attestation.endorsement.list`, `attestation.endorsement.delete`, `attestation.reference_values.put`, `attestation.reference_values.get`, `attestation.reference_values.list`, `attestation.reference_values.delete`, `attestation.appraise` |
| Peer attestation | `peer.attestation.challenge`, `peer.attestation.submit` |
| Import, export | `xkms.getImportParameters`, `xkms.wrapKey`, `xkms.unwrapKey`, `xkms.wrapKeyByID`, `xkms.unwrapKeyByID`, `xkms.importKey`, `xkms.exportKey`, `xkms.exportKeyMaterial` |
| Certificates | `xkms.saveCert`, `xkms.getCert`, `xkms.deleteCert`, `xkms.listCerts`, `xkms.certExists`, `xkms.saveCertChain`, `xkms.getCertChain`, `xkms.getTLSCertificate` |
| Sealing | `xkms.seal`, `xkms.unseal`, `xkms.canSeal` |
| PIV | `xkms.listPIVSlots`, `xkms.getPIVCertificate`, `xkms.storePIVCertificate`, `xkms.deletePIVCertificate`, `xkms.generatePIVKey`, `xkms.importPIVCertificate`, `xkms.exportPIVCertificate`, `xkms.generatePIVCSR` |
| CA | `xkms.ca.bundle`, `xkms.ca.certificate`, `xkms.ca.sign-csr`, `xkms.ca.issue`, `xkms.ca.revoke`, `xkms.ca.crl`, `xkms.ca.is-revoked`, `xkms.ca.offline-requests`, `xkms.ca.offline-import`, `xkms.ca.tcg.sign-csr`, `xkms.ca.tcg.enroll`, `xkms.ca.tcg.enroll-complete`, `xkms.ca.tcg.issue-lak` |
| Bootstrap | `bootstrap.showKeys` |
| PIN | `xkms.setSOPIN`, `xkms.setUserPIN`, `xkms.changeSOPIN`, `xkms.changeUserPIN`, `xkms.verifySOPIN`, `xkms.verifyUserPIN`, `xkms.getLockoutStatus`, `xkms.resetLockout` |
| Tenants | `xkms.createTenant`, `xkms.getTenant`, `xkms.listTenants`, `xkms.deleteTenant`, `xkms.updateTenantEntitlements`, `xkms.updateTenantQuotas`, `xkms.getTenantTPMMode`, `xkms.setTenantTPMMode`, `xkms.tenantVTPMStatus`, `xkms.tenantVTPMStart`, `xkms.tenantVTPMStop` |
| Credentials | `credentials.submit`, `credentials.strategy` |
| Users | `user.create`, `user.list`, `user.get`, `user.delete`, `user.enable`, `user.disable`, `user.bindCert`, `user.listCredentials` |
| Invites | `invite.get`, `invite.pivActivate` |
| Passwords | `password.add`, `password.get`, `password.list`, `password.update`, `password.delete`, `password.unlock`, `password.lock`, `password.status`, `password.generate`, `password.setAccessMode`, `password.vault.status`, `password.vault.enroll`, `password.vault.rotate`, `password.vault.removeFactor`, `password.vault.recover` |
| Platform seal store | `sealStore.put`, `sealStore.get`, `sealStore.delete`, `sealStore.list`, `sealStore.reseal`, `sealStore.status` |
| TPM policy | `tpm.policy.create`, `tpm.policy.get`, `tpm.policy.list`, `tpm.policy.update`, `tpm.policy.revoke`, `tpm.policy.verify`, `tpm.policy.delete`, `tpm.policy.objects`, `tpm.policy.autoUnseal`, `tpm.policy.setDescription`, `tpm.object.policy`, `tpm.authority.rotate` |
| OIDC credentials | `oidc.credential.create`, `oidc.credential.import`, `oidc.credential.get`, `oidc.credential.list`, `oidc.credential.delete`, `oidc.credential.refresh`, `oidc.credential.token`, `oidc.credential.device.start`, `oidc.credential.device.poll` |
| SSH | `ssh.keys.generate`, `ssh.keys.import`, `ssh.keys.list`, `ssh.keys.get`, `ssh.keys.delete`, `ssh.keys.export`, `ssh.keys.sign`, `ssh.knownHosts.add`, `ssh.knownHosts.list`, `ssh.knownHosts.remove`, `ssh.knownHosts.verify`, `ssh.authorizedKeys.add`, `ssh.authorizedKeys.get`, `ssh.authorizedKeys.list`, `ssh.authorizedKeys.remove`, `ssh.authorizedKeys.emit`, `ssh.authorizedKeys.verify` |

WebAuthn registration and authentication, and the invite FIDO2 ceremony, are
not exposed over MCP (`pkg/api/mcp/server.go:241-249`). The standalone AK
certificate method is disabled (`server.go:402-403`).

## CLI

`xkmsctl` reaches the same surface. Its global flags are in
`cmd/xkmsctl/root.go:116-166`; see [engineering.md](./engineering.md#binaries)
and each feature folder's `cli.md`.

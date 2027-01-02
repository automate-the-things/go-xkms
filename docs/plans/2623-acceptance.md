# Acceptance: ota-image-keys (SPEC row, issue #2623)

Row: docs/SPEC.md:122, audited against main at d4d4ea932b (after slice
#2684) and re-checked at c11a0fa558, 46c1c559a2, e24fd91118, 7122f3408d and 07fdb46d77, merged into row/2623-ota-image-keys. One item per clause of the row text. Every checklist item of issue
#2623 is checked, so the row text is the whole acceptance.

Line numbers are 1-based.

| # | Item (row clause) | Status | Code | Test |
|---|---|---|---|---|
| 1 | go-xkms holds one OTA image-signing key per trusted-firmware board id | MET | pkg/xkms/ota_image_keys.go:48 (`OTAImageKeyID`, key ID `ota-image-<board-id>`), :68 (create refuses a second key) | pkg/xkms/ota_image_keys_test.go:44, :88 (`TestCreateOTAImageKey_OneKeyPerBoard`) |
| 2 | The key is created | MET | pkg/xkms/ota_image_keys.go:68 (`CreateOTAImageKey`, ES256 on P-256) | pkg/xkms/ota_image_keys_test.go:68 (`TestCreateOTAImageKey_ES256`) |
| 3 | The key is rotated (earlier versions keep verifying) | MET | pkg/xkms/ota_image_keys.go:84 (`RotateOTAImageKey`) | pkg/xkms/ota_image_keys_test.go:125 (`TestRotateOTAImageKey_OldVersionStillVerifies`) |
| 4 | The key is used (signs an OTA image) | MET | pkg/xkms/ota_image_keys.go:102 (`SignOTAImage`) | pkg/xkms/ota_image_keys_test.go:294 (`TestSignOTAImage_Digest`) |
| 5 | Its public half is exported as raw X \|\| Y | MET | pkg/xkms/ota_image_keys.go:180 (`ExportOTAImagePublicKey`) | pkg/xkms/ota_image_keys_test.go:515, :499-501 (64 bytes, X then Y) |
| 6 | and as a COSE_Key with the key id as kid | MET | pkg/xkms/ota_image_keys.go:211 (`encodeES256COSEKey`) | pkg/xkms/ota_image_keys_test.go:505-511 (kty 2, kid = key ID, alg -7, crv 1, x, y, no d) |
| 7 | The export is under `keys:get` | MET | pkg/api/rest/routes.go:203; pkg/api/grpc/proto/xkmsv1/xkms.proto:78-79; pkg/api/grpc/service_ota_image.go:123; pkg/api/mcp/server.go:278 | pkg/api/rest/handlers_ota_image_test.go:213 (`TestOTAImageKeyRoutes_ExportPublicKeyNeedsKeysGet`); pkg/api/grpc/service_ota_image_test.go:194 (`TestService_ExportOTAImagePublicKey_PermissionDenied`) |
| 8 | Create, rotate, sign and export go through key-management on every transport | MET | server: REST pkg/api/rest/routes.go:201-204, gRPC/Unix pkg/api/grpc/proto/xkmsv1/xkms.proto:66-85, MCP pkg/api/mcp/server.go:275-278; clients: REST pkg/api/transport/rest/transport.go:1007,1029,1051,1072, QUIC pkg/api/transport/quic/transport.go:949,971,993,1014, gRPC pkg/api/transport/grpc/transport.go:683,706,733,758, Unix pkg/api/transport/unix/transport.go:469,492,519,544, MCP pkg/api/transport/mcp/transport.go:679,689,699,709, embedded pkg/api/transport/embedded/transport.go:318,327,336,345 | pkg/api/rest/handlers_ota_image_test.go:77, :172; pkg/api/grpc/service_ota_image_test.go:58, :161; pkg/api/mcp/handlers_ota_image_test.go:93, :186; pkg/api/transport/{rest,quic,grpc,unix,mcp,embedded}/transport_ota_image_test.go (`TestOTAImageKey_<Transport>` and `_ExportPublicKey`); test/integration/sdk/go/ota_image_key_integration_test.go:91 |
| 9 | `xkmsctl key ota-image` create, rotate, sign and export | MET | cmd/xkmsctl/key_ota_image.go:31 (`ota-image`), :41 create, :57 rotate, :74 export, :94 sign | cmd/xkmsctl/key_ota_image_test.go:136, :147, :156, :170; cmd/xkmsctl/key_ota_image_export_test.go:27, :35 |
| 10 | The board key is per tenant (key-management's tenant barrier) | MET | pkg/xkms/key_versions.go:279 (`resolveKeyIn`, the caller's scoped tenant) | pkg/api/rest/handlers_ota_image_test.go:225 (`TestOTAImageKeyHandlers_BoardKeyIsPerTenant`) |
| 11 | The OTA_AUTH image signature is RFC 9053 §2.1 fixed-width r \|\| s, 64 bytes for ES256 | MET | pkg/xkms/ota_image_keys.go:231 (`fixedWidthECDSASignature`) | pkg/xkms/ota_image_keys_test.go:339 (64 bytes), :358 (`TestSignOTAImage_FixedWidthRSAndGenericSignStaysDER`), :427 (`TestFixedWidthECDSASignature`) |
| 12 | Every other signature stays ASN.1 DER | MET | generic `Sign` unchanged; only `SignOTAImage` converts (pkg/xkms/ota_image_keys.go:102) | pkg/xkms/ota_image_keys_test.go:358 (generic Sign on the same key still DER, :385) |
| 13 | OTA activate and confirm are permissions in go-qrdb's vocabulary, never roles of their own | MET | go-qrdb `ota:activate`, `ota:confirm`; pkg/auth declares no OTA resource, action or role | pkg/xkms/ota_image_keys_qrdb_grant_test.go:36, :63 (`TestOTAImageKeys_AuthDeclaresNoOTAVocabulary`) |
| 14 | Both are carried by the default roles; go-qrdb v0.51.0-alpha (or later) registers and grants both | MET (built-in Admin role only) | go.mod:41 pins go-qrdb/sdk/go v0.58.7-alpha | pkg/xkms/ota_image_keys_qrdb_grant_test.go:36 (`TestOTAImageKeys_QrdbGrantsOTAPermissionsToAdmin`: registered, granted to Admin, not to Operator, User or Auditor) |
| 15 | go-quicbaas re-exports the service | UNMET | outside go-xkms (go-quicbaas repository) | none here |
| 16 | trusted-firmware's OTA reaches it only through go-quicbaas | UNMET | outside go-xkms (trusted-firmware and go-quicbaas repositories) | none here |
| 17 | A board whose checker verifies a hybrid firmware manifest has a key pair under the one key id, created, rotated, exported and used together | UNMET | slices 1 to 3 of [2623.md](2623.md) | named there |
| 18 | A request that can produce only one of the two signatures is refused as a whole; the trailer's span is signed by the ES256 half | UNMET | slice 2 of [2623.md](2623.md) | named there |

## Result

Items 1 to 14 are met on main. Items 17 and 18 are slices 1 to 3 of
[2623.md](2623.md). Items 15 and 16 are work in go-quicbaas
(automate-the-things/go-quicbaas#4347) and trusted-firmware; this repository
can neither do nor prove them. The row is `in progress` until all are met.

Notes for the coordinator:

- Item 14: go-qrdb grants both permissions to the built-in Admin role
  only. If "the default roles" means more than Admin (Operator too), that
  is a go-qrdb grant change, not a go-xkms one.

# Acceptance: ota-image-keys (SPEC row, issue #2623)

Row: docs/SPEC.md:118. Audited against main at 641922fa2, after slice
#2684, and re-checked after merging main at 0c46cb2b1: the merge moved
none of the cited lines. Each item is one clause of the row text. Issue #2623 itself could
not be read from the lane (no forge credentials), so the clauses come from
the SPEC row and docs/plans/2623.md. Paths are relative to the repository
root, and line numbers are 1-based.

| # | Clause | Status | Code | Test |
|---|---|---|---|---|
| 1 | One OTA image-signing key per trusted-firmware board id | MET | `OTAImageKeyID` pkg/xkms/ota_image_keys.go:48; `CreateOTAImageKey` refuses a second key :68 | `TestCreateOTAImageKey_OneKeyPerBoard` pkg/xkms/ota_image_keys_test.go:88; per tenant: `TestOTAImageKeyHandlers_BoardKeyIsPerTenant` pkg/api/rest/handlers_ota_image_test.go:225 |
| 2 | Created through key-management | MET | `CreateOTAImageKey` pkg/xkms/ota_image_keys.go:68 | `TestCreateOTAImageKey_ES256` pkg/xkms/ota_image_keys_test.go:68 |
| 3 | Rotated | MET | `RotateOTAImageKey` pkg/xkms/ota_image_keys.go:84 | `TestRotateOTAImageKey_OldVersionStillVerifies` pkg/xkms/ota_image_keys_test.go:125 |
| 4 | Used (signs an image) | MET | `SignOTAImage` pkg/xkms/ota_image_keys.go:102 | `TestSignOTAImage_Digest` pkg/xkms/ota_image_keys_test.go:294 |
| 5 | Public half exported as raw X \|\| Y | MET | `ExportOTAImagePublicKey` pkg/xkms/ota_image_keys.go:180 | `assertOTAPublicExport` pkg/xkms/ota_image_keys_test.go:492, called by `TestOTAImageKeys_ExportPublicKey` :515 |
| 6 | Public half exported as a COSE_Key with the key id as kid | MET | `encodeES256COSEKey` pkg/xkms/ota_image_keys.go:211 | kid, kty, alg, crv, x, y and no d asserted at pkg/xkms/ota_image_keys_test.go:492-512 |
| 7 | Export under `keys:get` | MET | REST pkg/api/rest/routes.go:203; MCP pkg/api/mcp/server.go:278; gRPC/Unix pkg/api/grpc/proto/xkmsv1/xkms.proto:78 | `TestOTAImageKeyRoutes_ExportPublicKeyNeedsKeysGet` pkg/api/rest/handlers_ota_image_test.go:213; `TestService_ExportOTAImagePublicKey_PermissionDenied` pkg/api/grpc/service_ota_image_test.go:194 |
| 8 | Create, rotate and sign under `keys:create`, `keys:rotate`, `keys:sign` | MET | REST pkg/api/rest/routes.go:201, :202, :204; MCP pkg/api/mcp/server.go:275-277; proto pkg/api/grpc/proto/xkmsv1/xkms.proto:66, :72, :84 | REST and MCP route tables above; denial path as item 7 |
| 9 | Every transport: REST | MET | pkg/api/rest/handlers_ota_image.go; client pkg/api/transport/rest | `TestOTAImageKeyHandlers_CreateRotateSign` pkg/api/rest/handlers_ota_image_test.go:77, `_ExportPublicKey` :172; `TestOTAImageKey_REST` pkg/api/transport/rest/transport_ota_image_test.go:95, `_ExportPublicKey` :113 |
| 10 | Every transport: gRPC | MET | pkg/api/grpc/service_ota_image.go | `TestOTAImageKeyRPCs_CreateRotateSign` pkg/api/grpc/service_ota_image_test.go:58, `TestService_ExportOTAImagePublicKey` :161; `TestOTAImageKey_GRPC` pkg/api/transport/grpc/transport_ota_image_test.go:107, `_ExportPublicKey` :125 |
| 11 | Every transport: MCP | MET | pkg/api/mcp/handlers_ota_image.go | `TestOTAImageKeyMethods_CreateRotateSign` pkg/api/mcp/handlers_ota_image_test.go:93, `_ExportPublicKey` :186; `TestOTAImageKey_MCP` pkg/api/transport/mcp/transport_ota_image_test.go:75, `_ExportPublicKey` :93 |
| 12 | Every transport: QUIC | MET | pkg/api/transport/quic | `TestOTAImageKey_QUIC` pkg/api/transport/quic/transport_ota_image_test.go:100, `_ExportPublicKey` :118 |
| 13 | Every transport: Unix | MET | pkg/api/transport/unix | `TestOTAImageKey_Unix` pkg/api/transport/unix/transport_ota_image_test.go:107, `_ExportPublicKey` :125 |
| 14 | Every transport: embedded SDK | MET | pkg/api/transport/embedded | `TestOTAImageKey_Embedded` pkg/api/transport/embedded/transport_ota_image_test.go:63, `_ExportPublicKey` :94; `TestSDK_Embedded_ExportOTAImagePublicKey` test/integration/sdk/go/ota_image_key_integration_test.go:91 |
| 15 | `xkmsctl key ota-image` (create, rotate, export, sign) | MET | cmd/xkmsctl/key_ota_image.go:31, :41, :57, :74, :94 | `TestKeyOTAImageCreateCmd` cmd/xkmsctl/key_ota_image_test.go:147, `TestKeyOTAImageRotateCmd` :156, `TestKeyOTAImageSignCmd` :170; `TestKeyOTAImageExportCmd` cmd/xkmsctl/key_ota_image_export_test.go:35 |
| 16 | The OTA_AUTH signature is RFC 9053 §2.1 fixed-width r \|\| s, 64 bytes for ES256 (ruling 136) | MET | `fixedWidthECDSASignature` pkg/xkms/ota_image_keys.go:231 | `TestFixedWidthECDSASignature` pkg/xkms/ota_image_keys_test.go:427; `TestSignOTAImage_FixedWidthRSAndGenericSignStaysDER` :358 |
| 17 | Every other signature stays ASN.1 DER | MET | generic `Sign` is unchanged; only `SignOTAImage` converts (pkg/xkms/ota_image_keys.go:102) | `TestSignOTAImage_FixedWidthRSAndGenericSignStaysDER` pkg/xkms/ota_image_keys_test.go:358 |
| 18 | OTA activate and confirm are go-qrdb permissions carried by the default roles, never roles of their own | MET | go-qrdb pin go.mod:41 (`go-qrdb/sdk/go v0.58.7-alpha`); `pkg/auth` declares no OTA name | `TestOTAImageKeys_QrdbGrantsOTAPermissionsToAdmin` pkg/xkms/ota_image_keys_qrdb_grant_test.go:36 (built-in Admin holds both); `TestOTAImageKeys_AuthDeclaresNoOTAVocabulary` :63 |
| 19 | go-qrdb v0.51.0-alpha (or later) registers and grants both permissions | MET | go.mod:41 pins v0.58.7-alpha | `TestOTAImageKeys_QrdbGrantsOTAPermissionsToAdmin` pkg/xkms/ota_image_keys_qrdb_grant_test.go:36 |
| 20 | go-quicbaas re-exports the OTA image-key service | UNMET | outside go-xkms: go-quicbaas's own code | none in this repository |
| 21 | trusted-firmware's OTA reaches it only through go-quicbaas | UNMET | outside go-xkms: trusted-firmware and go-quicbaas | none in this repository |

Not in the row text, but on main: `xkey key ota-image` create, rotate,
sign and export (xkey/cmd/xkey/cmd/key_ota_image.go; tests
xkey/cmd/xkey/cmd/key_ota_image_test.go:163, :213, :251, :305).

## Result

Items 1-19 are met on main. Items 20 and 21 are seams in other
repositories (go-quicbaas and trusted-firmware), which go-xkms cannot
meet. The row stays `in progress` until go-quicbaas ships the re-export,
or until the row text moves those clauses to a seam.

## Doc drift found

docs/key-management/engineering.md ("Permissions") cites the go-qrdb pin
as `v0.58.5-alpha` at `go.mod:40`. Main pins `v0.58.7-alpha` at
`go.mod:41`. The grant test passes on the newer pin. Fixed: the section
now cites `v0.58.7-alpha` at `go.mod:41`.

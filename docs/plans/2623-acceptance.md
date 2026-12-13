# Acceptance: ota-image-keys (SPEC row, issue #2623)

Row text: docs/SPEC.md:121. Audit of main at c11a0fa558 (slice #2684 merged).
Issue #2623's own checklist could not be read from this lane (`gh` is not
authenticated in the lane container), so the items below come from the row
text clause by clause and from docs/plans/2623.md.

| # | Clause | Status | Code | Test |
|---|---|---|---|---|
| 1 | One OTA image-signing key per trusted-firmware board id, created | MET | pkg/xkms/ota_image_keys.go:68 (`CreateOTAImageKey`) | pkg/xkms/ota_image_keys_test.go:68, :88 (`TestCreateOTAImageKey_OneKeyPerBoard`) |
| 2 | Rotated | MET | pkg/xkms/ota_image_keys.go:84 (`RotateOTAImageKey`) | pkg/xkms/ota_image_keys_test.go:125 |
| 3 | Used (image signing) | MET | pkg/xkms/ota_image_keys.go:102 (`SignOTAImage`) | pkg/xkms/ota_image_keys_test.go:294, :358 |
| 4 | Public half exported as raw X \|\| Y and a COSE_Key with the key id as kid | MET | pkg/xkms/ota_image_keys.go:180 (`ExportOTAImagePublicKey`), :211 (`encodeES256COSEKey`) | pkg/xkms/ota_image_keys_test.go:515 (`TestOTAImageKeys_ExportPublicKey`) |
| 5 | Export is under `keys:get` | MET | pkg/api/rest/routes.go:203; pkg/api/grpc/service_ota_image.go:118 | pkg/api/rest/handlers_ota_image_test.go:213; pkg/api/grpc/service_ota_image_test.go:194 |
| 6 | Create, rotate, sign and export through key-management on every transport | MET | REST pkg/api/rest/routes.go:201-204; gRPC pkg/api/grpc/service_ota_image.go:52, :84, :118, :150; MCP pkg/api/mcp/handlers_ota_image.go:42, :62, :96, :121 | pkg/api/transport/{embedded:63,94 grpc:107,125 mcp:75,93 quic:100,118 rest:95,113 unix:107,125}/transport_ota_image_test.go; test/integration/sdk/go/ota_image_key_integration_test.go:91 |
| 7 | A board key is per tenant | MET | service resolves the key in the caller's tenant (pkg/xkms/ota_image_keys.go:68) | pkg/api/rest/handlers_ota_image_test.go:225 (`TestOTAImageKeyHandlers_BoardKeyIsPerTenant`) |
| 8 | `xkmsctl key ota-image` (create, rotate, export, sign) | MET | cmd/xkmsctl/key_ota_image.go:30, :40, :56, :73, :93 | cmd/xkmsctl/key_ota_image_test.go:136, :147, :156, :170; cmd/xkmsctl/key_ota_image_export_test.go:35 |
| 9 | `xkey key ota-image` (create, rotate, export, sign) | MET | xkey/cmd/xkey/cmd/key_ota_image.go:79, :90, :102, :114, :129 | xkey/cmd/xkey/cmd/key_ota_image_test.go:150, :163, :213, :251, :305 |
| 10 | OTA_AUTH signature is RFC 9053 §2.1 fixed-width r \|\| s (64 bytes, ES256) | MET | pkg/xkms/ota_image_keys.go:231 (`fixedWidthECDSASignature`) | pkg/xkms/ota_image_keys_test.go:358, :427 |
| 11 | Every other signature stays ASN.1 DER | MET | generic `Sign` path unchanged | pkg/xkms/ota_image_keys_test.go:358 (`TestSignOTAImage_FixedWidthRSAndGenericSignStaysDER`) |
| 12 | OTA activate and confirm are go-qrdb permissions carried by the default roles, never roles of their own | MET | go.mod:40 (go-qrdb v0.58.7-alpha, at or above v0.51.0-alpha) | pkg/xkms/ota_image_keys_qrdb_grant_test.go:36 (`TestOTAImageKeys_QrdbGrantsOTAPermissionsToAdmin`), :63 (`TestOTAImageKeys_AuthDeclaresNoOTAVocabulary`) |
| 13 | go-quicbaas re-exports the service | UNMET | outside go-xkms (go-quicbaas repository) | none here |
| 14 | trusted-firmware's OTA reaches it only through go-quicbaas | UNMET | outside go-xkms (trusted-firmware repository) | none here |

## Outcome

Items 1-12 are met on main; this branch adds no code. Items 13 and 14 live
in go-quicbaas and trusted-firmware, so the row stays `in progress` until
those repositories ship their side.

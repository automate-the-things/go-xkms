package xkms

import (
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
)

// TestPermissionKeys_XKMSOwnedWholePermissions pins keys:update and
// keys:migrate as whole permissions pkg/xkms declares: go-qrdb's keys family
// has neither action, so xkms owns them and pkg/auth declares no keys
// resource for them.
func TestPermissionKeys_XKMSOwnedWholePermissions(t *testing.T) {
	for want, owned := range map[string]qrdbsdk.Permission{"keys:update": PermissionKeysUpdate, "keys:migrate": PermissionKeysMigrate} {
		assert.Equal(t, qrdbsdk.Permission(want), owned)
		assert.Equal(t, qrdbsdk.PermissionResource(qrdbsdk.PermissionKeysGet), qrdbsdk.PermissionResource(owned),
			"%s must be in go-qrdb's keys resource", want)
		for _, p := range []qrdbsdk.Permission{
			qrdbsdk.PermissionKeysSign, qrdbsdk.PermissionKeysVerify, qrdbsdk.PermissionKeysEncrypt,
			qrdbsdk.PermissionKeysDecrypt, qrdbsdk.PermissionKeysWrap, qrdbsdk.PermissionKeysUnwrap,
			qrdbsdk.PermissionKeysCreate, qrdbsdk.PermissionKeysRotate, qrdbsdk.PermissionKeysDelete,
			qrdbsdk.PermissionKeysList, qrdbsdk.PermissionKeysGet, qrdbsdk.PermissionKeysImport,
			qrdbsdk.PermissionKeysExport, qrdbsdk.PermissionKeysDerive,
		} {
			assert.NotEqual(t, p, owned, "%s must not shadow a go-qrdb permission", want)
		}
	}
}

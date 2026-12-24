package xkms

import (
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
)

// TestPermissionKeysUpdate_IsTheXKMSOwnedWholePermission pins keys:update as
// a whole permission pkg/xkms declares: go-qrdb's keys family has no update
// action, so xkms owns it and pkg/auth declares no keys resource for it.
func TestPermissionKeysUpdate_IsTheXKMSOwnedWholePermission(t *testing.T) {
	assert.Equal(t, qrdbsdk.Permission("keys:update"), PermissionKeysUpdate)
	assert.Equal(t, qrdbsdk.PermissionResource(qrdbsdk.PermissionKeysGet), qrdbsdk.PermissionResource(PermissionKeysUpdate),
		"keys:update must be in go-qrdb's keys resource")
	for _, p := range []qrdbsdk.Permission{
		qrdbsdk.PermissionKeysSign, qrdbsdk.PermissionKeysVerify, qrdbsdk.PermissionKeysEncrypt,
		qrdbsdk.PermissionKeysDecrypt, qrdbsdk.PermissionKeysWrap, qrdbsdk.PermissionKeysUnwrap,
		qrdbsdk.PermissionKeysCreate, qrdbsdk.PermissionKeysRotate, qrdbsdk.PermissionKeysDelete,
		qrdbsdk.PermissionKeysList, qrdbsdk.PermissionKeysGet, qrdbsdk.PermissionKeysImport,
		qrdbsdk.PermissionKeysExport, qrdbsdk.PermissionKeysDerive,
	} {
		assert.NotEqual(t, p, PermissionKeysUpdate, "keys:update must not shadow a go-qrdb permission")
	}
}

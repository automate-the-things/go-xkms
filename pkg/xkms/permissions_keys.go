package xkms

import qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

// PermissionKeysUpdate ("keys:update") updates a stored key-adjacent record
// in place: the PKCS#11 state compare-and-swap, the seal store and
// platform-secret reseal. go-qrdb's keys family has no update action, so
// xkms owns this permission: the transports gate on it and pkg/apimodule
// registers it as a module permission. Every other keys:* gate names
// go-qrdb's own qrdbsdk.PermissionKeys* constant.
const PermissionKeysUpdate = qrdbsdk.Permission("keys:update")

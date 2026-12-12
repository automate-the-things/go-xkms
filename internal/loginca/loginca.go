// Package loginca names the key go-qrdb signs a tenant's login certificates
// with. The xkms key reservation and the server's provisioning path share the
// name here so that it is not part of go-xkms's public API.
package loginca

import "strings"

// IsKeyName reports whether name is the login CA key name or carries its "-"
// prefix, in any letter case. Such names are reserved in every process,
// whether or not a tenant login CA factory runs in it. The comparison ignores
// case because some backends (Azure Key Vault) name keys case-insensitively:
// a caller's "QRDB-LOGIN-CA-<tenant>" is the key the node provisions there.
func IsKeyName(name string) bool {
	prefix := KeyCN + "-"
	return strings.EqualFold(name, KeyCN) ||
		(len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix))
}

// KeyCN names a tenant's login CA key: the key go-qrdb signs the tenant's
// login certificates with (Key B). The node provisions it on the backend
// directly, under this name followed by "-" and the tenant; no caller reaches
// it, or any name with that prefix, through the service.
const KeyCN = "qrdb-login-ca"

// Package loginca names the key go-qrdb signs a tenant's login certificates
// with. The xkms key reservation and the server's provisioning path share the
// name here so that it is not part of go-xkms's public API.
package loginca

import (
	"strings"
	"sync"
	"sync/atomic"
)

// factories counts the tenant login CA key factories running in this process.
var factories atomic.Int64

// Own marks a tenant login CA key factory running until the idempotent release.
func Own() (release func()) {
	factories.Add(1)
	var once sync.Once
	return func() { once.Do(func() { factories.Add(-1) }) }
}

// Owned reports whether a tenant login CA key factory runs in this process.
func Owned() bool {
	return factories.Load() > 0
}

// IsKeyName reports whether name is the login CA key name or carries its "-" prefix.
func IsKeyName(name string) bool {
	return name == KeyCN || strings.HasPrefix(name, KeyCN+"-")
}

// FactoryOwned reports whether name is a login CA key name while a factory runs here.
func FactoryOwned(name string) bool {
	return Owned() && IsKeyName(name)
}

// KeyCN names a tenant's login CA key: the key go-qrdb signs the tenant's
// login certificates with (Key B). The node provisions it on the backend
// directly, under this name followed by "-" and the tenant; no caller reaches
// it, or any name with that prefix, through the service.
const KeyCN = "qrdb-login-ca"

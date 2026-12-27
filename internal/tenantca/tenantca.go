// Package tenantca names the backend keys and certificates of tenant CAs, so
// the tenant CA key service and the user-facing key operations that must
// refuse them agree on one prefix.
package tenantca

import "strings"

// KeyPrefix begins the name of every tenant CA key and certificate.
const KeyPrefix = "tenant-ca-"

// IsKeyName reports whether name is a tenant CA key or certificate name, in
// any letter case.
func IsKeyName(name string) bool {
	return len(name) > len(KeyPrefix) && strings.EqualFold(name[:len(KeyPrefix)], KeyPrefix)
}

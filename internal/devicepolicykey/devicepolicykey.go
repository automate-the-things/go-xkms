// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

// Package devicepolicykey names the key a tenant's device-share policy is
// signed with. The xkms service and the backends that scope a token ID by
// tenant share the name here so that it is not part of go-xkms's public API.
package devicepolicykey

import "strings"

// KeyCN is the key ID of a tenant's device-share policy signing key. Every
// tenant's key has this one name, so a backend whose key names are not
// already tenant-scoped (PKCS#11) must scope it by tenant.
const KeyCN = "xkms-device-share-policy"

// IsKeyName reports whether name is the policy key's name, in any letter
// case.
func IsKeyName(name string) bool {
	return strings.EqualFold(name, KeyCN)
}


// Grant authorises the recording of a tenant's policy key. Its zero value
// grants nothing, and only this module can make another, so a caller
// outside go-xkms cannot record a policy key, the tenant's trust anchor.
type Grant struct{ granted bool }

// ProvisioningGrant returns the grant of the service's policy key
// provisioning path, its only caller.
func ProvisioningGrant() Grant { return Grant{granted: true} }

// Granted reports whether g was made by ProvisioningGrant.
func (g Grant) Granted() bool { return g.granted }

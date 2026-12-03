// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package backend

import (
	"encoding/hex"
	"strings"

	xscope "github.com/jeremyhahn/go-xkms/pkg/scope"
)

// tenantKeyPrefix begins every provider key identifier that carries a tenant.
const tenantKeyPrefix = "xkt-"

// ProviderKeyID returns the identifier under which a provider with one flat
// key namespace (a Cloud KMS key ring, a Key Vault) stores the key cn of
// tenantID. A system key keeps its common name; a tenant's key is prefixed
// with the hex-encoded tenant, so tenants may hold keys of the same name and
// a listing recovers each key's tenant with ParseProviderKeyID. Lower-case
// hex digits and '-' are valid in every such provider's key names.
//
// A system key whose name itself begins with the prefix is given an empty
// tenant field, so no system key name can be read back as a tenant's key.
func ProviderKeyID(tenantID, cn string) string {
	if xscope.IsSystem(tenantID) {
		if strings.HasPrefix(cn, tenantKeyPrefix) {
			return tenantKeyPrefix + "-" + cn
		}
		return cn
	}
	return tenantKeyPrefix + hex.EncodeToString([]byte(tenantID)) + "-" + cn
}

// ParseProviderKeyID returns the tenant and common name of a provider key
// identifier made by ProviderKeyID. Any other identifier is a system key
// named id.
func ParseProviderKeyID(id string) (tenantID, cn string) {
	rest, ok := strings.CutPrefix(id, tenantKeyPrefix)
	if !ok {
		return "", id
	}
	enc, name, ok := strings.Cut(rest, "-")
	if !ok {
		return "", id
	}
	tenant, err := hex.DecodeString(enc)
	if err != nil {
		return "", id
	}
	return string(tenant), name
}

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
	"crypto/sha256"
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
// A system key whose name itself begins with the prefix, in any case, is
// given an empty tenant field, so no system key name can be read back as a
// tenant's key, nor name a tenant's key in a provider (Key Vault) whose key
// names are case-insensitive.
func ProviderKeyID(tenantID, cn string) string {
	if xscope.IsSystem(tenantID) {
		if len(cn) >= len(tenantKeyPrefix) && strings.EqualFold(cn[:len(tenantKeyPrefix)], tenantKeyPrefix) {
			return tenantKeyPrefix + "-" + cn
		}
		return cn
	}
	return tenantKeyPrefix + hex.EncodeToString([]byte(tenantID)) + "-" + cn
}

// ProviderOwnerLabel names the label or tag under which a provider records
// the owner mark (ProviderOwnerTag) of a tenant's key. The mark, not the
// key's name, is what makes the key a tenant's: a key created before the
// tenant encoding may carry any literal name, so a name alone proves nothing.
const ProviderOwnerLabel = "xkms-owner"

// ProviderOwnerTag returns the owner mark a provider records with a key of
// tenantID: a lower-case hex digest of the tenant, short enough for a Cloud
// KMS label value. System keys carry no mark.
func ProviderOwnerTag(tenantID string) string {
	if xscope.IsSystem(tenantID) {
		return ""
	}
	sum := sha256.Sum256([]byte("go-xkms provider key owner\x00" + tenantID))
	return hex.EncodeToString(sum[:20])
}

// ProviderKeyOwnedBy reports whether the provider key id, carrying the owner
// mark owner, may be used as a key of tenantID. A system key may be used
// only by the system tenant; a tenant-encoded name is the tenant's only when
// its mark is that tenant's.
func ProviderKeyOwnedBy(id, owner, tenantID string) bool {
	tenant, _ := ParseProviderKeyID(id, owner)
	if xscope.IsSystem(tenantID) {
		return tenant == ""
	}
	return tenant == tenantID
}

// ProviderKeyMarkMatches reports whether a key fetched under the provider ID
// id, carrying the owner mark owner, is the key ProviderKeyID named: a
// tenant-encoded id must carry its tenant's mark. A provider refuses a key
// for which this is false as not found.
func ProviderKeyMarkMatches(id, owner string) bool {
	tenant, _ := parseProviderKeyName(id)
	return tenant == "" || owner == ProviderOwnerTag(tenant)
}

// ParseProviderKeyID returns the tenant and common name of a provider key
// identifier made by ProviderKeyID whose owner mark (ProviderOwnerTag) is
// owner. Any other identifier, and a tenant-encoded one whose mark is
// missing or names another tenant, is a system key named id: keys made
// before the tenant encoding are system keys until migrated explicitly.
func ParseProviderKeyID(id, owner string) (tenantID, cn string) {
	tenantID, cn = parseProviderKeyName(id)
	if tenantID != "" && owner != ProviderOwnerTag(tenantID) {
		return "", id
	}
	return tenantID, cn
}

// parseProviderKeyName decodes the tenant and common name a ProviderKeyID
// name carries, without checking its owner mark.
func parseProviderKeyName(id string) (tenantID, cn string) {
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

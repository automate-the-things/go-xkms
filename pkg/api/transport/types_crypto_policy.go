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

package transport

import "time"

// Scopes of a cryptographic agility policy (contract §4,
// docs/crypto-agility/engineering.md).
const (
	// CryptoPolicyScopeOperator is the cluster-wide operator policy. Any
	// caller holding crypto_policy:get reads it; only a system-tenant
	// identity writes it.
	CryptoPolicyScopeOperator = "operator"

	// CryptoPolicyScopeTenant is the caller's own tenant's policy, which
	// can only narrow the operator's.
	CryptoPolicyScopeTenant = "tenant"
)

// CryptoPolicyRequest names the policy CryptoPolicyGet reads.
type CryptoPolicyRequest struct {
	// Scope is CryptoPolicyScopeOperator or CryptoPolicyScopeTenant.
	Scope string `json:"scope"`
	// Tenant optionally names the caller's own tenant; any other is
	// refused.
	Tenant string `json:"tenant,omitempty"`
}

// CryptoPolicySetRequest replaces a policy.
type CryptoPolicySetRequest struct {
	// Scope is CryptoPolicyScopeOperator or CryptoPolicyScopeTenant.
	Scope string `json:"scope"`
	// Tenant optionally names the caller's own tenant; any other is
	// refused.
	Tenant string `json:"tenant,omitempty"`
	// Revision is the revision the write replaces, 0 when none is
	// stored. A stale revision is refused.
	Revision uint64 `json:"revision"`
	// Policy is the new policy.
	Policy *CryptoPolicyDocument `json:"policy"`
}

// CryptoPolicy is a stored policy. Revision 0 means none is stored, and
// the policy limits nothing.
type CryptoPolicy struct {
	Scope string `json:"scope"`
	// Tenant is the tenant of a tenant policy, "system" for the system
	// tenant's own; empty for the operator policy.
	Tenant   string                `json:"tenant,omitempty"`
	Revision uint64                `json:"revision"`
	Policy   *CryptoPolicyDocument `json:"policy"`
}

// CryptoPolicyDocument is a policy: a default class and, per use, what is
// allowed.
type CryptoPolicyDocument struct {
	// DefaultClass is the class a use takes its default from: "classical",
	// "post-quantum" or "hybrid". The tenant's comes before the operator's;
	// empty sets none, and with neither set the class is hybrid.
	DefaultClass string            `json:"default_class,omitempty"`
	Uses         []CryptoPolicyUse `json:"uses,omitempty"`
}

// CryptoPolicyUse limits one use (pkg/cryptoagility.UsePolicy).
type CryptoPolicyUse struct {
	// Use is a use name of contract §3, such as "key-service-signature".
	Use string `json:"use"`
	// Allowed is the allow-list; empty means every supported name.
	Allowed []string `json:"allowed,omitempty"`
	// MinStrength is the minimum security strength in bits; 0 means none.
	// It, MinRSAModulus and MinHashOutput range from 0 to 65536
	// (cryptoagility.MaxPolicyBits) on every transport; a value outside
	// that is refused.
	MinStrength int `json:"min_strength,omitempty"`
	// MinRSAModulus is the minimum RSA modulus in bits of a key the use
	// runs with; 0 means none.
	MinRSAModulus int `json:"min_rsa_modulus,omitempty"`
	// MinHashOutput is the minimum hash output in bits of a name that
	// names a hash; 0 means none.
	MinHashOutput int `json:"min_hash_output,omitempty"`
	// RequiredClass is "classical", "post-quantum" or "hybrid"; empty
	// means any class.
	RequiredClass string `json:"required_class,omitempty"`
	// Class is the class of this one use, set apart from the default class
	// (the same names); empty leaves the use to the default class.
	Class string `json:"class,omitempty"`
	// Default is the name that is the use's default within the class that
	// applies; empty means the use's own default.
	Default string `json:"default,omitempty"`
	// Retired names are out of new use.
	Retired []CryptoPolicyRetirement `json:"retired,omitempty"`
}

// CryptoPolicyRetirement retires a name from new use. VerifyUntil ends its
// grace period for verification; zero means verification stops with use.
type CryptoPolicyRetirement struct {
	Name        string    `json:"name"`
	VerifyUntil time.Time `json:"verify_until,omitzero"`
}

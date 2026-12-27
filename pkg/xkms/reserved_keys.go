package xkms

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/internal/loginca"
	"github.com/jeremyhahn/go-xkms/internal/tenantca"

	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// errReservedKey refuses a user-addressable operation on a key the node
// keeps for internal use: a tenant's login CA key, a tenant CA key and the
// tenant's device-share policy key (deviceSharePolicyKeyID). No role or key
// policy lifts it: keys:sign, held by User and Operator, would otherwise let
// them mint login certificates or sign with a tenant CA key outside the
// certificate issuance checks, and a key planted under the policy key's name
// would become the tenant's policy trust anchor.
var errReservedKey = errors.New("keystore: key is reserved for internal use")

// refuseReservedKey refuses ref when it names a reserved key, in any of the
// forms a request may use: the bare name, a version of it, a tenant-prefixed
// name, or the keyname part of backend:type:algo:keyname. The prefix is
// checked on the full key name, not only on the component after the last
// separator.
func refuseReservedKey(ref string) error {
	// Each suffix that follows a ':' or '/', and the whole reference, is a
	// candidate key name: a separator inside a key name must not hide its
	// reserved prefix behind a final component that lacks it.
	candidates := []string{ref}
	for i := 0; i < len(ref); i++ {
		if ref[i] == ':' || ref[i] == '/' {
			candidates = append(candidates, ref[i+1:])
		}
	}
	for _, name := range candidates {
		name = strings.TrimSpace(name)
		if base, _, ok := keyversion.Parse(name); ok {
			name = base
		}
		if loginca.IsKeyName(name) || tenantca.IsKeyName(name) || isDeviceSharePolicyKeyName(name) {
			return fmt.Errorf("%w: %q", errReservedKey, ref)
		}
	}
	return nil
}

// refuseReservedDestination refuses attrs when they name a reserved key as
// the destination of a key creation -- generate, import, unwrap or copy --
// so no caller creates a key under a name the node keeps for itself.
//
// The package calls that take key attributes ask it too, for use and deletion
// as for creation, so a wrapping key is refused there as well.
func refuseReservedDestination(attrs *types.KeyAttributes) error {
	if attrs == nil {
		return nil
	}
	if err := refuseWrappingKey(attrs); err != nil {
		return err
	}
	return refuseReservedKey(attrs.CN)
}

// frostWrapKeyCN names the symmetric key that wraps the FROST shares
// (frost.SecretSealKeyCN, in a package built only with the frost tag).
const frostWrapKeyCN = "xkms-frost-wrap"

// isWrappingKey reports whether attrs name, by their CN, a wrapping key the
// node creates on a backend for itself: the barrier's (seal.SealKeyCN) or
// FROST's. The node reaches both through the backend, never through the
// service. Attributes that name a key pair are not a wrapping key; attributes
// that name no algorithm at all may be, since a backend may find a key by its
// CN alone.
func isWrappingKey(attrs *types.KeyAttributes) bool {
	if attrs.KeyAlgorithm != x509.UnknownPublicKeyAlgorithm || attrs.QuantumAttributes != nil {
		return false
	}
	name := keyversion.BaseKeyID(strings.TrimSpace(attrs.CN))
	return name == seal.SealKeyCN || name == frostWrapKeyCN
}

// refuseWrappingKey refuses attrs that name a wrapping key of the node,
// whichever tenant they name: a token does not record the tenant of such a
// key, so one tenant's key of that name would be the node's.
func refuseWrappingKey(attrs *types.KeyAttributes) error {
	if isWrappingKey(attrs) {
		return fmt.Errorf("%w: %q", errReservedKey, attrs.CN)
	}
	return nil
}

// isServiceKey reports whether attrs, as a backend listed them, may be a key
// of the service. Two kinds of secret key are not: a wrapping key of the node,
// and a key on a PKCS#11 token that other software put there, which that
// backend lists without an algorithm. Neither is resolved, listed, counted or
// rotated. A key pair always passes.
func isServiceKey(attrs *types.KeyAttributes) bool {
	if !isSecretKey(attrs) {
		return true
	}
	if attrs.StoreType == types.StorePKCS11 && attrs.SymmetricAlgorithm == "" {
		return false
	}
	return recordTenant(attrs.TenantID) != "" || !isWrappingKey(attrs)
}

// serviceKeys returns keys without those that are not the service's (see
// isServiceKey).
func serviceKeys(keys []*types.KeyAttributes) []*types.KeyAttributes {
	kept := make([]*types.KeyAttributes, 0, len(keys))
	for _, attrs := range keys {
		if attrs == nil || isServiceKey(attrs) {
			kept = append(kept, attrs)
		}
	}
	return kept
}

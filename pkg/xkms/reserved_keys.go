package xkms

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/internal/loginca"
	"github.com/jeremyhahn/go-xkms/internal/tenantca"

	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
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
func refuseReservedDestination(attrs *types.KeyAttributes) error {
	if attrs == nil {
		return nil
	}
	return refuseReservedKey(attrs.CN)
}

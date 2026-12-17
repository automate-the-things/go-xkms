package xkms

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/internal/loginca"

	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// errReservedKey refuses a user-addressable operation on a key the node
// keeps for internal use: a tenant's login CA key and its device-share
// policy key (deviceSharePolicyKeyID). No role or key policy lifts it: keys:sign, held by
// User and Operator, would otherwise let them mint login certificates, and
// a key planted under the policy key's name would become the tenant's
// policy trust anchor.
var errReservedKey = errors.New("keystore: key is reserved for internal use")

// refuseReservedKey refuses ref when it names a reserved key, in any of the
// forms a request may use: the bare name, a version of it, a tenant-prefixed
// name, or the keyname part of backend:type:algo:keyname.
func refuseReservedKey(ref string) error {
	name := ref
	if i := strings.LastIndexAny(name, ":/"); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimSpace(name)
	if base, _, ok := keyversion.Parse(name); ok {
		name = base
	}
	if loginca.IsKeyName(name) || isDeviceSharePolicyKeyName(name) {
		return fmt.Errorf("%w: %q", errReservedKey, ref)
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

// Copyright (c) 2025 Jeremy Hahn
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

package nodebackup

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

var (
	// errRemoteClient is the cause when the client is not the in-process one:
	// the node answers a connection by its credential, which no response
	// describes, so an answer cut down to one tenant looks like a whole one.
	errRemoteClient = errors.New("only the in-process client shows that its caller sees every tenant")
	// errNotSystemCaller is the cause when the context carries no
	// system-tenant identity: the node leaves the tenants its caller may not
	// see out of its answer without saying so.
	errNotSystemCaller = errors.New("the caller is not an identity of the system tenant, which alone sees every tenant")
	// errPagesDisagree is the cause when the pages of a listing do not add
	// up to the total the node reported.
	errPagesDisagree = errors.New("the pages of the listing do not add up to its total")
)

// KeyLister is the part of transport.Client the hardware key list is read
// through. ListHardwareKeys accepts only the in-process client.
type KeyLister interface {
	ListTenants(ctx context.Context) (*transport.ListTenantsResponse, error)
	ListBackends(ctx context.Context, opts ...transport.ListOption) (*transport.ListBackendsResponse, error)
	ListKeys(ctx context.Context, backend string, opts ...transport.ListOption) (*transport.ListKeysResponse, error)
}

// HardwareKey is one key held by a hardware backend, which no backup can
// carry. The node's key listing does not name a key's tenant, so two tenants'
// keys of one name on one backend are two equal-named entries.
type HardwareKey struct {
	// Backend is the backend's name on the node, BackendType its type.
	Backend     string
	BackendType string
	KeyID       string
	KeyType     string
	Algorithm   string
	// KeyVersion is the key's current version.
	KeyVersion uint32
	// PublicKeyPEM is the current version's public key. It is empty for a
	// key that has none and over a transport that does not list it.
	PublicKeyPEM string
}

// IncompleteKeyListError reports that the hardware keys of a node could not
// all be listed. No partial list accompanies it.
type IncompleteKeyListError struct {
	// Backend is the backend whose keys could not be listed, empty when the
	// failure is not one backend's.
	Backend string
	// Err is the cause.
	Err error
}

// Error implements error.
func (e *IncompleteKeyListError) Error() string {
	msg := "nodebackup: hardware key list is incomplete"
	if e.Backend != "" {
		msg += ": backend " + e.Backend
	}
	return msg + ": " + e.Err.Error()
}

// Unwrap returns the cause.
func (e *IncompleteKeyListError) Unwrap() error { return e.Err }

// ListHardwareKeys returns every key of every tenant that a hardware backend
// of the node holds, ordered by backend and key ID. A listing that fails or
// comes back short is an *IncompleteKeyListError, never a shorter list.
//
// The caller must be shown to see every tenant, so lister must be the
// in-process client over the node's own service and ctx must carry an
// identity of the system tenant. Every remote client is refused with an
// *IncompleteKeyListError: a node limits its answer to what the connection's
// credential may see, and no response tells the client which tenant that is.
func ListHardwareKeys(ctx context.Context, lister KeyLister) ([]HardwareKey, error) {
	if err := requireSeesEveryTenant(ctx, lister); err != nil {
		return nil, &IncompleteKeyListError{Err: err}
	}
	return listHardwareKeys(ctx, lister)
}

// requireSeesEveryTenant returns nil when the node's answers to lister cover
// every tenant. The in-process client hands ctx to the service, so the
// identity in ctx is the one the node answers.
func requireSeesEveryTenant(ctx context.Context, lister KeyLister) error {
	client, ok := lister.(*embedded.Transport)
	if !ok {
		return errRemoteClient
	}
	if _, ok := client.Service().(*xkms.XKMSService); !ok {
		return errRemoteClient
	}
	if id := auth.GetIdentity(ctx); id == nil || !auth.IsCrossTenant(id) {
		return errNotSystemCaller
	}
	return nil
}

// listHardwareKeys reads the list for a caller that sees every tenant.
func listHardwareKeys(ctx context.Context, lister KeyLister) ([]HardwareKey, error) {
	if _, err := lister.ListTenants(ctx); err != nil {
		return nil, &IncompleteKeyListError{Err: err}
	}

	backends, err := readAllPages(func(opts ...transport.ListOption) ([]transport.BackendInfo, transport.PageResponse, error) {
		resp, err := lister.ListBackends(ctx, opts...)
		if err != nil {
			return nil, transport.PageResponse{}, err
		}
		return resp.Backends, resp.PageResponse, nil
	})
	if err != nil {
		return nil, &IncompleteKeyListError{Err: err}
	}

	var hardware []HardwareKey
	for i := range backends {
		backend := &backends[i]
		if !backend.HardwareBacked {
			continue
		}
		keys, err := readAllPages(func(opts ...transport.ListOption) ([]transport.KeyInfo, transport.PageResponse, error) {
			resp, err := lister.ListKeys(ctx, backend.ID, opts...)
			if err != nil {
				return nil, transport.PageResponse{}, err
			}
			return resp.Keys, resp.PageResponse, nil
		})
		if err != nil {
			return nil, &IncompleteKeyListError{Backend: backend.ID, Err: err}
		}
		for j := range keys {
			hardware = append(hardware, HardwareKey{
				Backend:      backend.ID,
				BackendType:  backend.Type,
				KeyID:        keys[j].KeyID,
				KeyType:      keys[j].KeyType,
				Algorithm:    keys[j].Algorithm,
				KeyVersion:   keys[j].KeyVersion,
				PublicKeyPEM: keys[j].PublicKeyPEM,
			})
		}
	}
	slices.SortFunc(hardware, func(a, b HardwareKey) int {
		return cmp.Or(
			cmp.Compare(a.Backend, b.Backend),
			cmp.Compare(a.KeyID, b.KeyID),
			cmp.Compare(a.PublicKeyPEM, b.PublicKeyPEM),
		)
	})
	return hardware, nil
}

// ProbeHardwareKeys returns the keys of want the node no longer lists, in
// want's order. A key of the same name at a later version is the wanted key
// rotated. One at an earlier version, or with another public key at the same
// version, is another key, so the wanted one is missing. The caller must be
// one ListHardwareKeys accepts, and a node whose hardware keys cannot all be
// listed answers *IncompleteKeyListError.
func ProbeHardwareKeys(ctx context.Context, lister KeyLister, want []HardwareKey) ([]HardwareKey, error) {
	present, err := ListHardwareKeys(ctx, lister)
	if err != nil {
		return nil, err
	}

	// Each listed key accounts for one wanted key. Equal public keys are
	// paired first, so that a key without one cannot take another's match.
	found := make([]bool, len(want))
	for _, matches := range []func(a, b *HardwareKey) bool{samePublicKey, samePresentKey} {
		for i := range want {
			if found[i] {
				continue
			}
			at := slices.IndexFunc(present, func(p HardwareKey) bool { return matches(&want[i], &p) })
			if at >= 0 {
				found[i] = true
				present = slices.Delete(present, at, at+1)
			}
		}
	}

	var missing []HardwareKey
	for i := range want {
		if !found[i] {
			missing = append(missing, want[i])
		}
	}
	return missing, nil
}

// samePublicKey reports whether a and b are one key by name and public key.
func samePublicKey(a, b *HardwareKey) bool {
	return a.Backend == b.Backend && a.KeyID == b.KeyID &&
		a.PublicKeyPEM != "" && a.PublicKeyPEM == b.PublicKeyPEM
}

// samePresentKey reports whether present may be the key want names. A key's
// version only rises, and rotation gives it a new public key, so public keys
// are compared at one version only.
func samePresentKey(want, present *HardwareKey) bool {
	if want.Backend != present.Backend || want.KeyID != present.KeyID || present.KeyVersion < want.KeyVersion {
		return false
	}
	return present.KeyVersion > want.KeyVersion || want.PublicKeyPEM == "" || present.PublicKeyPEM == "" ||
		want.PublicKeyPEM == present.PublicKeyPEM
}

// readAllPages reads a listing to its end. It asks for the whole listing
// first, because not every transport hands its page metadata to the caller,
// and follows the pages of a node that answers with a page all the same.
func readAllPages[T any](fetch func(opts ...transport.ListOption) ([]T, transport.PageResponse, error)) ([]T, error) {
	all, page, err := fetch()
	if err != nil {
		return nil, err
	}
	total := page.Total
	for page.HasMore {
		next, size := page.Page+1, page.PageSize
		var items []T
		items, page, err = fetch(transport.WithPage(next), transport.WithPageSize(size))
		if err != nil {
			return nil, err
		}
		if len(items) == 0 || page.Page != next || page.Total != total {
			return nil, errPagesDisagree
		}
		all = append(all, items...)
	}
	// A transport without page metadata reports a total of zero.
	if total != 0 && len(all) != total {
		return nil, errPagesDisagree
	}
	return all, nil
}

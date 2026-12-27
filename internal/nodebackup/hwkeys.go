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
	"strconv"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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
	// errKeysChanged is the cause when a key whose current version is lost is
	// not in the listing under the version the listing should give it.
	errKeysChanged = errors.New("the keys changed while they were listed")
	// errLostKeyUnclear is the cause when several tenants' keys share a name,
	// some have lost their current version, and the listing, which names no
	// tenant, does not tell which.
	errLostKeyUnclear = errors.New("keys of several tenants share a name, and the listing does not tell which of them lost its current version")
	// errHiddenKeyUnclear is the cause when keys of several tenants share a
	// name and the service lists only some of them.
	errHiddenKeyUnclear = errors.New("keys of several tenants share a name, and the listing does not tell which of them it leaves out")
	// errNoVersionRecord is the cause when a key's first version is gone and
	// no record tells which of the others is current.
	errNoVersionRecord = errors.New("the key has later versions only, and no record of its current one")
	// errUnnamedKey is the cause when a backend holds a key that has neither
	// a label nor an ID, so that no list can name it.
	errUnnamedKey = errors.New("the backend holds a key without a name")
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
	// CurrentMissing reports that the backend does not hold the current
	// version's key: it was lost outside the node, and only other versions
	// are left.
	CurrentMissing bool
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

// KeyNameCollisionError reports two keys of one tenant that a backend holds
// under one name. The node's listing gives the name to one of them and does
// not show the other.
type KeyNameCollisionError struct {
	// Tenant is the keys' tenant, empty for the system tenant.
	Tenant string
	KeyID  string
}

// Error implements error.
func (e *KeyNameCollisionError) Error() string {
	msg := "two keys share the name " + strconv.Quote(e.KeyID)
	if e.Tenant != "" {
		msg += " in tenant " + strconv.Quote(e.Tenant)
	}
	return msg
}

// ListHardwareKeys returns every key of every tenant that a hardware backend
// of the node holds, ordered by backend and key ID. That includes the keys the
// node itself does not list: its own wrapping keys, and the secret keys other
// software put on a PKCS#11 token. A listing that fails or comes back short is
// an *IncompleteKeyListError, never a shorter list. So is one that hides a key
// behind another of the same name, with a *KeyNameCollisionError as its cause.
//
// The list is no more complete than the backend's own. The PKCS#11 backend
// returns an error when it cannot read a key, so its list is the whole token.
// The cloud and TPM backends leave out a key they cannot read and return no
// error, so for them a list without an error may lack such a key.
//
// The caller must be shown to see every tenant, so lister must be the
// in-process client over the node's own service and ctx must carry an
// identity of the system tenant. Every remote client is refused with an
// *IncompleteKeyListError: a node limits its answer to what the connection's
// credential may see, and no response tells the client which tenant that is.
func ListHardwareKeys(ctx context.Context, lister KeyLister) ([]HardwareKey, error) {
	service, err := requireSeesEveryTenant(ctx, lister)
	if err != nil {
		return nil, &IncompleteKeyListError{Err: err}
	}
	return listHardwareKeys(ctx, lister, service)
}

// requireSeesEveryTenant returns the service behind lister when its answers
// cover every tenant, else an error. The in-process client hands ctx to the
// service, so the identity in ctx is the one the node answers.
func requireSeesEveryTenant(ctx context.Context, lister KeyLister) (*xkms.XKMSService, error) {
	client, ok := lister.(*embedded.Transport)
	if !ok {
		return nil, errRemoteClient
	}
	service, ok := client.Service().(*xkms.XKMSService)
	if !ok {
		return nil, errRemoteClient
	}
	if id := auth.GetIdentity(ctx); id == nil || !auth.IsCrossTenant(id) {
		return nil, errNotSystemCaller
	}
	return service, nil
}

// listHardwareKeys reads the list for a caller that sees every tenant, and
// checks it against what the backends of service hold.
func listHardwareKeys(ctx context.Context, lister KeyLister, service *xkms.XKMSService) ([]HardwareKey, error) {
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
		listed := make([]HardwareKey, 0, len(keys))
		for j := range keys {
			listed = append(listed, HardwareKey{
				Backend:      backend.ID,
				BackendType:  backend.Type,
				KeyID:        keys[j].KeyID,
				KeyType:      keys[j].KeyType,
				Algorithm:    keys[j].Algorithm,
				KeyVersion:   keys[j].KeyVersion,
				PublicKeyPEM: keys[j].PublicKeyPEM,
			})
		}
		listed, err = checkHeldKeys(ctx, service, backend, listed)
		if err != nil {
			return nil, &IncompleteKeyListError{Backend: backend.ID, Err: err}
		}
		hardware = append(hardware, listed...)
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

// tenantKey names one key of a backend.
type tenantKey struct {
	tenant string
	keyID  string
}

// lostKey is a key whose current version the backend does not hold.
type lostKey struct {
	keyID string
	// listed is the version the node's listing gives the key: the current
	// one, or 1 when version 1 is the only one left.
	listed uint32
	// current is the version the key's record names.
	current uint32
}

// checkHeldKeys compares listed, the keys the node lists for backend, with
// the keys the backend itself holds. It returns listed with the keys that have
// lost their current version marked, and with an entry for each key the node
// does not list.
func checkHeldKeys(ctx context.Context, service *xkms.XKMSService, backend *transport.BackendInfo, listed []HardwareKey) ([]HardwareKey, error) {
	b, err := service.LookupBackend(backend.ID)
	if err != nil {
		return nil, err
	}
	held, err := heldVersions(ctx, b)
	if err != nil {
		return nil, err
	}
	hidden, err := takeHidden(held, listed, backend)
	if err != nil {
		return nil, err
	}
	lost, err := lostKeys(ctx, service.KeyVersionStore(), b, backend.ID, held)
	if err != nil {
		return nil, err
	}
	if err := markLost(listed, lost); err != nil {
		return nil, err
	}
	return append(listed, hidden...), nil
}

// takeHidden removes from held the keys listed has no entry for, and returns
// an entry for each, under the name the backend gives it. The node does not
// list its own wrapping keys, nor a secret key on a token that it did not
// make; neither is in the backup. A key created since the node's listing is
// named here too.
//
// An entry of listed carries no tenant. When the node lists some of the keys
// of one name and leaves out others, they cannot be told apart, which is an
// error.
func takeHidden(held map[tenantKey]map[uint32]*types.KeyAttributes, listed []HardwareKey, backend *transport.BackendInfo) ([]HardwareKey, error) {
	entries, holders := make(map[string]int), make(map[string]int)
	for i := range listed {
		entries[listed[i].KeyID]++
	}
	for id := range held {
		holders[id.keyID]++
	}
	var hidden []HardwareKey
	for id, versions := range held {
		if entries[id.keyID] >= holders[id.keyID] {
			continue
		}
		if entries[id.keyID] > 0 {
			return nil, errHiddenKeyUnclear
		}
		for _, attrs := range versions {
			if attrs.CN == "" {
				return nil, errUnnamedKey
			}
			hidden = append(hidden, HardwareKey{
				Backend:     backend.ID,
				BackendType: backend.Type,
				KeyID:       attrs.CN,
				KeyType:     attrs.KeyType.String(),
				Algorithm:   attrs.AlgorithmString(),
				KeyVersion:  1,
			})
		}
		delete(held, id)
	}
	return hidden, nil
}

// keyKind is what every version of one key has in common.
type keyKind struct {
	secret bool
	// noAlgorithm is set for a secret key the backend lists without an
	// algorithm, as the PKCS#11 backend does one it did not create.
	noAlgorithm bool
}

// heldVersions returns what the backend itself lists for each key, by version
// number. Two keys of one name are a *KeyNameCollisionError: two backend keys
// for one version, or a key of another kind among the versions of a key.
func heldVersions(ctx context.Context, b xkms.Backend) (map[tenantKey]map[uint32]*types.KeyAttributes, error) {
	keys, err := b.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	held := make(map[tenantKey]map[uint32]*types.KeyAttributes)
	kinds := make(map[tenantKey]keyKind)
	for _, attrs := range keys {
		if attrs == nil {
			continue
		}
		id := tenantKey{tenant: attrs.TenantID, keyID: attrs.CN}
		if qrdbsdk.IsSystemTenant(id.tenant) {
			id.tenant = ""
		}
		version := uint32(1)
		if base, n, ok := keyversion.Parse(attrs.CN); ok {
			id.keyID, version = base, n
		}
		kind := keyKind{secret: attrs.IsSymmetric() || attrs.KeyType == types.KeyTypeSecret}
		kind.noAlgorithm = kind.secret && attrs.SymmetricAlgorithm == ""
		if held[id] == nil {
			held[id], kinds[id] = make(map[uint32]*types.KeyAttributes), kind
		}
		if held[id][version] != nil || kinds[id] != kind {
			return nil, &KeyNameCollisionError{Tenant: id.tenant, KeyID: id.keyID}
		}
		held[id][version] = attrs
	}
	return held, nil
}

// lostKeys returns the keys in held, a listing of b, whose record names a
// current version b does not hold. b is registered as name. A key without a
// record was never rotated, so its first version is the current one; when b
// does not hold that version either, the record is lost, which is an error.
func lostKeys(ctx context.Context, store *keyversion.Store, b xkms.Backend, name string, held map[tenantKey]map[uint32]*types.KeyAttributes) ([]lostKey, error) {
	if store == nil {
		return nil, nil
	}
	current := make(map[tenantKey]uint32)
	recorded := make(map[tenantKey]bool)
	for id, versions := range held {
		record, found, err := store.Load(ctx, id.tenant, name, id.keyID)
		if err != nil {
			return nil, err
		}
		if versions[record.Current] == nil {
			current[id], recorded[id] = record.Current, found
		}
	}
	if len(current) == 0 {
		return nil, nil
	}

	// A rotation creates the new version's key before it records the version,
	// so a listing taken after the record was read holds every version the
	// record names.
	held, err := heldVersions(ctx, b)
	if err != nil {
		return nil, err
	}
	var lost []lostKey
	for id, version := range current {
		versions := held[id]
		if len(versions) == 0 || versions[version] != nil {
			continue
		}
		if !recorded[id] {
			return nil, &errs.Wrapped{Msg: "key " + strconv.Quote(id.keyID), Err: errNoVersionRecord}
		}
		listed := version
		if len(versions) == 1 && versions[1] != nil {
			listed = 1
		}
		lost = append(lost, lostKey{keyID: id.keyID, listed: listed, current: version})
	}
	return lost, nil
}

// markLost sets CurrentMissing, and the version the record names, on the
// entries of listed the lost keys belong to. An entry carries no tenant, so
// when more entries fit than keys are lost, they must be alike.
func markLost(listed []HardwareKey, lost []lostKey) error {
	counts := make(map[lostKey]int)
	for _, key := range lost {
		counts[key]++
	}
	for key, count := range counts {
		var fits []int
		for i := range listed {
			entry := &listed[i]
			// The listing has a public key for the current version only.
			if entry.KeyID == key.keyID && entry.KeyVersion == key.listed && !entry.CurrentMissing &&
				(key.listed != key.current || entry.PublicKeyPEM == "") {
				fits = append(fits, i)
			}
		}
		if len(fits) < count {
			return errKeysChanged
		}
		for _, i := range fits {
			if len(fits) > count && listed[i] != listed[fits[0]] {
				return errLostKeyUnclear
			}
		}
		for _, i := range fits[:count] {
			listed[i].KeyVersion, listed[i].CurrentMissing = key.current, true
			// A public key listed here is that of an earlier version.
			listed[i].PublicKeyPEM = ""
		}
	}
	return nil
}

// ProbeHardwareKeys returns the keys of want the node no longer lists, in
// want's order. A key whose current version the backend has lost is missing,
// whatever other versions are left. A key of the same name at a later version is the wanted key
// rotated. One at an earlier version, or with another public key at the same
// version, is another key, so the wanted one is missing. The caller must be
// one ListHardwareKeys accepts, and a node whose hardware keys cannot all be
// listed answers *IncompleteKeyListError.
func ProbeHardwareKeys(ctx context.Context, lister KeyLister, want []HardwareKey) ([]HardwareKey, error) {
	present, err := ListHardwareKeys(ctx, lister)
	if err != nil {
		return nil, err
	}
	present = slices.DeleteFunc(present, func(k HardwareKey) bool { return k.CurrentMissing })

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
		// Each page adds an item, so the total bounds the loop. A node that
		// promises a page beyond it, or pages without a total, has no end.
		if len(all) >= total {
			return nil, errPagesDisagree
		}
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

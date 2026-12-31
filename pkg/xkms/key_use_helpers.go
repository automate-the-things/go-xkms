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

package xkms

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// gateHelperKeyUse runs a package-level helper's use of the key kid names
// through the singleton service's shared admission and audit, so the helper
// is gated, charged and audited exactly as the service's own operation is.
//
// run is called with the attributes of the version selected under the gate
// as pick names. The event names the version that ran. sizes are the bytes
// the use processes, charged against the key's allowance.
// helperVersions names which versions of a key a helper use runs with.
type helperVersions int

const (
	// helperCurrent is the key's current version: a sign or an encrypt
	// always produces output under the newest version.
	helperCurrent helperVersions = iota
	// helperTrial is every enabled version, newest first, until one
	// succeeds: an authenticated decrypt, whose tag check rejects every
	// wrong version.
	helperTrial
	// helperSingle is the one enabled version, refused with a typed error
	// when several are enabled: an unauthenticated decrypt, which a wrong
	// version would turn into garbage instead of an error.
	helperSingle
)

// versions selects the versions of k that a use picked by p runs with.
func (p helperVersions) versions(k *versionedKey, requested uint32) ([]keyVersion, error) {
	if requested != 0 {
		// A key ID naming one version's backend key ("<key>--v<n>") pins
		// that version, whatever the operation would otherwise pick.
		return k.selectVersions(requested, false)
	}
	switch p {
	case helperTrial:
		return k.selectVersions(0, true)
	case helperSingle:
		return k.selectVersions(0, false)
	default:
		v, err := k.current()
		if err != nil {
			return nil, err
		}
		return []keyVersion{v}, nil
	}
}

func gateHelperKeyUse(ctx context.Context, kid string, op keypolicy.Operation, pick helperVersions, run func(b Backend, attrs *types.KeyAttributes) error, sizes ...uint64) error {
	return gateHelperKeyUseMetered(ctx, kid, op, pick, nil, run, sizes...)
}

// gateHelperKeyUseChecked is gateHelperKeyUse with check run inside the
// decision (see gateHelperAttrsUseChecked).
func gateHelperKeyUseChecked(ctx context.Context, kid string, op keypolicy.Operation, pick helperVersions, check, run func(b Backend, attrs *types.KeyAttributes) error, sizes ...uint64) error {
	b, attrs, err := getBackendForKID(kid)
	if err != nil {
		return err
	}
	return gateHelperAttrsUseChecked(ctx, b, attrs, op, pick, nil, check, run, sizes...)
}

// gateHelperKeyUseMetered is gateHelperKeyUse for a use whose metering
// depends on the resolved key (an encryption naming its cipher mode):
// meter, when set, picks it as the service's own operation does; nil
// meters the use by its operation alone.
func gateHelperKeyUseMetered(ctx context.Context, kid string, op keypolicy.Operation, pick helperVersions, meter func(k *versionedKey) meterMode, run func(b Backend, attrs *types.KeyAttributes) error, sizes ...uint64) error {
	b, attrs, err := getBackendForKID(kid)
	if err != nil {
		return err
	}
	return gateHelperAttrsUse(ctx, b, attrs, op, pick, meter, run, sizes...)
}

// gateHelperAttrsUse is gateHelperKeyUseMetered for a key already named by
// its backend and attributes (a handle obtained from Signer or Decrypter).
func gateHelperAttrsUse(ctx context.Context, b Backend, attrs *types.KeyAttributes, op keypolicy.Operation, pick helperVersions, meter func(k *versionedKey) meterMode, run func(b Backend, attrs *types.KeyAttributes) error, sizes ...uint64) error {
	return gateHelperAttrsUseChecked(ctx, b, attrs, op, pick, meter, nil, run, sizes...)
}

// gateHelperAttrsUseChecked is gateHelperAttrsUse with check, when set,
// run inside the decision on the version the use selected, before the use
// is charged or its event written: an error it returns refuses the use. A use
// that tries several versions runs it on each: one a policy refuses is not
// tried, and the use is refused when none is left (permittedVersions).
// systemOwnedKeyKey marks a context whose helper key use names a
// system-owned key (see withSystemOwnedKey).
type systemOwnedKeyKey struct{}

// withSystemOwnedKey returns ctx marked so the helper gate resolves the key
// it names in the system tenant, whatever the caller's tenant: a PIV slot
// key belongs to the device, and a tenant caller using it for the slot's
// own certificate is still the use's actor.
func withSystemOwnedKey(ctx context.Context) context.Context {
	return context.WithValue(ctx, systemOwnedKeyKey{}, true)
}

// systemOwnedKey reports whether ctx was marked by withSystemOwnedKey.
func systemOwnedKey(ctx context.Context) bool {
	marked, _ := ctx.Value(systemOwnedKeyKey{}).(bool)
	return marked
}

func gateHelperAttrsUseChecked(ctx context.Context, b Backend, attrs *types.KeyAttributes, op keypolicy.Operation, pick helperVersions, meter func(k *versionedKey) meterMode, check func(b Backend, attrs *types.KeyAttributes) error, run func(b Backend, attrs *types.KeyAttributes) error, sizes ...uint64) error {
	// The key is resolved within the caller's tenant only: a call with no
	// tenant reaches untenanted keys, never a tenant-owned key of the same
	// name.
	tenant := recordTenant(scopedTenantIDFromContext(ctx))
	if systemOwnedKey(ctx) {
		// A system-owned device key (a PIV slot's) is resolved in the
		// system tenant; the caller stays the use's actor.
		tenant = recordTenant("")
	}
	// The helpers are in-process calls: one with no identity of its own is
	// audited under the local service principal.
	ctx = auth.WithLocalCaller(ctx)
	svc, err := Get()
	if err != nil {
		return err
	}
	backendName := attrs.Backend
	if backendName == "" {
		backendName = svc.defaultBackendName()
	}
	keyID, requested := attrs.CN, uint32(0)
	if base, n, ok := keyversion.Parse(keyID); ok {
		keyID, requested = base, n
	}
	// A full Key ID names the key's type and algorithm as well as its
	// name; they select among keys sharing the name.
	k, err := svc.resolveKeySelected(ctx, b, backendName, keyID, tenant, kidSelector(attrs))
	if errors.Is(err, ErrKeyNotFound) {
		// The helpers have always reported a missing key with the
		// backend's sentinel; keep it in the chain.
		return fmt.Errorf("%w: %w", backend.ErrKeyNotFound, err)
	}
	if err != nil {
		return err
	}
	use := keyUse{
		// A pinned version is the one the use names, audited and refused
		// as that version; only an unpinned use tries or picks one.
		requested: requested,
		trial:     pick == helperTrial && requested == 0,
		single:    pick == helperSingle,
	}
	if op == keypolicy.OpExportKey {
		// The backend's export decides whether the key is exportable,
		// and its refusal is a denial: the export runs inside the
		// decision. Its material is discarded when the event cannot be
		// written, and CopyKey creates the copy only afterwards.
		use.inDecision = true
	}
	if op == keypolicy.OpEncrypt && requested != 0 {
		// A key's AEAD allowance counts its current version only, so an
		// encryption is enforced against the material it uses only when
		// that is the current version: one pinned to another is refused,
		// inside the decision, as an unavailable version.
		use.check = func(v keyVersion) error {
			if v.number != k.record.Current {
				return &KeyVersionNotCurrentError{KeyID: k.keyID, Version: v.number, Current: k.record.Current}
			}
			return nil
		}
	}
	if check != nil {
		prior := use.check
		use.check = func(v keyVersion) error {
			if prior != nil {
				if err := prior(v); err != nil {
					return err
				}
			}
			return check(b, v.attrs)
		}
	}
	runUse := func() (string, error) {
		versions, err := pick.versions(k, requested)
		if err != nil {
			return "", err
		}
		if check != nil && use.trial {
			// The gate has no one version to check for a trial, so its
			// versions are checked here. When the policy refuses every one,
			// the gate records its refusal as the use's one denial and
			// charges nothing. Any other error leaves the use undecided:
			// the gate returns it, writes no event and charges nothing.
			versions, err = permittedVersions(versions, func(v keyVersion) error { return check(b, v.attrs) })
			if isPolicyRefusal(err) {
				return "", err
			}
			if err != nil {
				return "", &keyUseAuditFailure{err: err}
			}
		}
		var last error
		for _, v := range versions {
			if last = run(b, v.attrs); last == nil {
				return keyVersionList(v.number), nil
			}
		}
		if len(versions) == 1 {
			return keyVersionList(versions[0].number), last
		}
		return "", last
	}
	if meter == nil {
		return svc.admitKeyRun(ctx, k, op, use, runUse, sizes...)
	}
	var known *keyUse
	if !use.trial && !use.inDecision {
		known = &use
	}
	return svc.gateKeyMetered(ctx, k, op, meter(k), func() string { return keyUseVersions(k, []keyUse{use}) }, known, runUse, nil, sizes...)
}

// kidSelector returns the type and algorithm selectors a parsed Key ID
// carries, the parameter set of a quantum algorithm included; a field the
// KID leaves empty selects any key.
func kidSelector(attrs *types.KeyAttributes) *types.KeyAttributes {
	return &types.KeyAttributes{
		KeyType:            attrs.KeyType,
		KeyAlgorithm:       attrs.KeyAlgorithm,
		SymmetricAlgorithm: attrs.SymmetricAlgorithm,
		QuantumAttributes:  attrs.QuantumAttributes,
	}
}

// resolveKeyIDIn is resolveKeyIn for a request whose key ID may be a full one,
// backend:type:algo:keyname, as the package helpers take: the type, algorithm
// and ML-DSA parameter set it names select the key, and one that names a
// backend other than the request's is refused with ErrBackendMismatch. A
// request without a backend takes the one the ID names. Any other key ID,
// one the parser refuses included, is a key's name.
func (s *XKMSService) resolveKeyIDIn(ctx context.Context, backendName, keyID string) (*versionedKey, error) {
	if !strings.Contains(keyID, ":") {
		return s.resolveKeyIn(ctx, backendName, keyID)
	}
	attrs, err := ParseKeyIDToAttributes(keyID)
	if err != nil {
		return s.resolveKeyIn(ctx, backendName, keyID)
	}
	if err := refuseWrappingKey(attrs); err != nil {
		return nil, err
	}
	if backendName == "" {
		backendName = attrs.Backend
	}
	b, resolvedName, err := s.resolveTenantBackendWithName(backendName, scopedTenantIDFromContext(ctx))
	if err != nil {
		return nil, err
	}
	// An ID names a backend by its store type, which a backend registered
	// under another name reports.
	if attrs.Backend != "" && attrs.Backend != resolvedName && string(attrs.StoreType) != reportedStoreType(b) {
		return nil, &ErrBackendLookup{Sentinel: ErrBackendMismatch, Name: attrs.Backend}
	}
	return s.resolveKeySelected(ctx, b, resolvedName, attrs.CN, viewTenant(b), kidSelector(attrs))
}

// KeyVersionNotCurrentError refuses an encryption pinned to a version other
// than the key's current one: new ciphertext is made under the current
// version only, whose allowance is the one counted.
type KeyVersionNotCurrentError struct {
	KeyID   string
	Version uint32
	Current uint32
}

func (e *KeyVersionNotCurrentError) Error() string {
	return fmt.Sprintf("key %q version %d: encryption uses the current version %d only", e.KeyID, e.Version, e.Current)
}

// AmbiguousKeyError reports a Key ID whose selectors match more than one
// key of one version in the caller's tenant: the use is refused rather
// than resolved to either key.
type AmbiguousKeyError struct {
	KeyID   string
	Version uint32
}

func (e *AmbiguousKeyError) Error() string {
	return fmt.Sprintf("key %q version %d: the key ID matches more than one key; name its type and algorithm", e.KeyID, e.Version)
}

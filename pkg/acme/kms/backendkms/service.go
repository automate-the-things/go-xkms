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

// Package backendkms is the production tenant CA key service: tenant CA
// signing keys and certificates live in an xkms key backend, scoped to their
// tenant by xkms.NewTenantScopedBackend and addressed by tenant and CA
// identifier. The signers it hands out sign inside the backend; no tenant CA
// key is held in process memory.
package backendkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	"github.com/jeremyhahn/go-xkms/internal/keyslot"
	"github.com/jeremyhahn/go-xkms/internal/tenantca"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// keyPrefix begins the name of every tenant CA key and certificate. Some
// backends treat a key's CN as global, so the name carries the tenant too.
// XKMSService refuses user-addressable operations on names with this prefix.
const keyPrefix = tenantca.KeyPrefix

// ErrBackendUnavailable is returned when no key backend is bound yet.
var ErrBackendUnavailable = errors.New("backendkms: no key backend is available for tenant CA keys")

// ErrFixedSlot is returned when the key backend puts every key it generates
// in one fixed slot, so it cannot hold one key per tenant CA.
var ErrFixedSlot = errors.New("backendkms: the key backend has a fixed key slot and cannot hold one key per tenant CA")

// ErrOtherProviderKey is returned when the name of a tenant CA's key leads to
// another key of the provider than the one recorded for the CA.
var ErrOtherProviderKey = errors.New("backendkms: the provider holds another key under the name of the tenant CA's key")

// ErrUnsupported is returned by key-state operations the backend does not
// model (a tenant CA key is either present or deleted).
var ErrUnsupported = errors.New("backendkms: operation not supported")

// Service implements kms.TenantCAKeys, kms.InspectionCAKeys and
// kms.KMSService over an xkms backend.
type Service struct {
	resolve func() (xkms.Backend, error)
	// creating serialises CreateCAKey per key name, so concurrent creations
	// of one CA cannot both pass the existing-key check and generate.
	creating nameLocks
	// lookupTimeout bounds the key lookup of a handle's signature. Zero
	// means defaultLookupTimeout.
	lookupTimeout time.Duration
}

// defaultLookupTimeout bounds the key lookup of a signature whose caller
// cannot: crypto.Signer takes no context, so without it a backend that never
// answers the lookup would hold the caller for good.
const defaultLookupTimeout = 30 * time.Second

// nameLocks is a mutex per key name, held only while a name is in use.
type nameLocks struct {
	mu    sync.Mutex
	names map[string]*nameLock
}

type nameLock struct {
	mu   sync.Mutex
	refs int
}

// lock takes name's mutex and returns its release.
func (l *nameLocks) lock(name string) func() {
	l.mu.Lock()
	if l.names == nil {
		l.names = make(map[string]*nameLock)
	}
	nl := l.names[name]
	if nl == nil {
		nl = &nameLock{}
		l.names[name] = nl
	}
	nl.refs++
	l.mu.Unlock()
	nl.mu.Lock()
	return func() {
		nl.mu.Unlock()
		l.mu.Lock()
		nl.refs--
		if nl.refs == 0 {
			delete(l.names, name)
		}
		l.mu.Unlock()
	}
}

var (
	_ kms.TenantCAKeys     = (*Service)(nil)
	_ kms.InspectionCAKeys = (*Service)(nil)
	_ kms.KMSService       = (*Service)(nil)
)

// New returns a service that resolves its backend on each call, so it can be
// built before the server binds its backends.
func New(resolve func() (xkms.Backend, error)) *Service {
	return &Service{resolve: resolve}
}

// NewForBackend returns a service over one backend.
func NewForBackend(b xkms.Backend) *Service {
	return New(func() (xkms.Backend, error) {
		if b == nil {
			return nil, ErrBackendUnavailable
		}
		return b, nil
	})
}

// KeyName is the backend name of a tenant CA's key and certificate:
// tenant-ca-<length of the tenant>-<tenant>-<CA ID>. Key names admit only
// letters, digits, '-', '_' and '.', all of which a tenant ID may hold, so no
// separator alone keeps tenants apart; the length does. No two tenant and CA
// ID pairs share a name, and KeyName(tenant, "") prefixes the names of that
// tenant's CAs alone, never those of a tenant whose ID it begins.
func KeyName(tenantID, caID string) string {
	name := scope.TenantName(tenantID)
	return keyPrefix + strconv.Itoa(len(name)) + "-" + name + "-" + caID
}

// tenantView is a tenant's scoped view of the backend, with the unscoped
// backend beside it for listing.
type tenantView struct {
	*xkms.TenantScopedBackend
	keyedBackend
	tenantID string
}

// keyedBackend is the key backend as one call to the resolver answered it.
type keyedBackend struct {
	base xkms.Backend
	// identity tells the backend from any other: its type, the name it is
	// configured under and, for a backend that keeps its keys where the
	// server is, the server.
	identity string
	// unowned is identity without the server. A record that names a backend
	// by it does not say on which server the key is.
	unowned string
	// tenantTPM opens the TPM 2.0 that makes the keys of a tenant, with the
	// function that closes it; it returns nil, nil when tenants have none of
	// their own. Nil means that the resolver's backend does not say.
	tenantTPM func(ctx context.Context, tenantID string) (pkgtpm2.TrustedPlatformModule, func() error, error)
}

// listKeys lists the backend's keys unscoped. The tenant-scoped list keeps
// only keys tagged with the tenant, and some backends (GCP KMS) list keys
// with no tenant tag, so a tenant CA key is found by its name, which carries
// the tenant and which only this service may use.
func (v *tenantView) listKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	return v.base.ListKeys(ctx)
}

func (s *Service) tenant(tenantID, caID string) (*tenantView, error) {
	if tenantID == "" || caID == "" {
		return nil, fmt.Errorf("%w: tenant and CA identifier are required", kms.ErrInvalidInput)
	}
	keyed, err := s.keyedBackend()
	if err != nil {
		return nil, err
	}
	return &tenantView{TenantScopedBackend: xkms.NewTenantScopedBackend(keyed.base, tenantID), keyedBackend: keyed, tenantID: tenantID}, nil
}

// keyedBackend resolves the key backend, which must hold a key per name, and
// its identity: the type of the backend and, when the resolver's backend
// carries one, the name it is configured under.
func (s *Service) keyedBackend() (keyedBackend, error) {
	if s == nil || s.resolve == nil {
		return keyedBackend{}, ErrBackendUnavailable
	}
	base, err := s.resolve()
	if err != nil {
		return keyedBackend{}, err
	}
	var keyed keyedBackend
	if own, ok := base.(interface {
		TenantTPM(ctx context.Context, tenantID string) (pkgtpm2.TrustedPlatformModule, func() error, error)
	}); ok {
		keyed.tenantTPM = own.TenantTPM
	}
	name, owner := "", ""
	if owned, ok := base.(interface{ KeyOwner() string }); ok {
		owner = owned.KeyOwner()
	}
	if named, ok := base.(interface {
		NamedKeyBackend() (string, xkms.Backend)
	}); ok {
		name, base = named.NamedKeyBackend()
	}
	if base == nil {
		return keyedBackend{}, ErrBackendUnavailable
	}
	// One key per CA needs a backend that stores a key per name. A backend
	// with a fixed slot (a PIV token configured with a slot) puts every key
	// in that slot, so an intermediate's generate would overwrite the root
	// or another tenant's CA key; the login CA factory refuses it the same.
	if keyslot.Fixed(base.KeyProvider()) {
		return keyedBackend{}, ErrFixedSlot
	}
	keyed.base, keyed.unowned = base, string(base.Type())
	if name != "" {
		keyed.unowned += ":" + name
	}
	keyed.identity = keyed.unowned
	if owner != "" && !oneStore(base.KeyProvider().Type()) {
		keyed.identity += "@" + owner
	}
	return keyed, nil
}

// oneStore reports whether every server that configures a backend of type at
// alike reaches the same keys: those of a service on the network. Any other
// backend may keep its keys in a device or in files of the one server.
func oneStore(at types.BackendType) bool {
	switch at {
	case types.BackendTypeAWSKMS, types.BackendTypeGCPKMS, types.BackendTypeAzureKV, types.BackendTypeVault:
		return true
	}
	return false
}

func genAttrs(b *xkms.TenantScopedBackend, name string, spec keySpec) (*types.KeyAttributes, error) {
	attrs := &types.KeyAttributes{
		CN:           name,
		KeyType:      types.KeyTypeSigning,
		StoreType:    b.Type(),
		KeyAlgorithm: spec.alg,
	}
	switch spec.alg {
	case x509.ECDSA:
		curve := spec.curve
		if curve == nil {
			curve = elliptic.P256()
		}
		attrs.ECCAttributes = &types.ECCAttributes{Curve: curve}
	case x509.RSA:
		bits := spec.rsaBits
		if bits == 0 {
			bits = 2048
		}
		attrs.RSAAttributes = &types.RSAAttributes{KeySize: bits}
	case x509.Ed25519:
	default:
		return nil, fmt.Errorf("%w: unsupported tenant CA key algorithm %s", kms.ErrInvalidInput, spec.alg)
	}
	return attrs, nil
}

// keySpec is a tenant CA key's algorithm with its size or curve. A zero
// size or nil curve means the default: RSA-2048, P-256.
type keySpec struct {
	alg     x509.PublicKeyAlgorithm
	rsaBits int
	curve   elliptic.Curve
}

// String names the spec with its size or curve, the default one where the
// spec has none, in a form parseAlgorithm reads back.
func (k keySpec) String() string {
	switch k.alg {
	case x509.ECDSA:
		if k.curve == nil {
			k.curve = elliptic.P256()
		}
		return k.alg.String() + "-" + k.curve.Params().Name
	case x509.RSA:
		if k.rsaBits == 0 {
			k.rsaBits = 2048
		}
		return k.alg.String() + "-" + strconv.Itoa(k.rsaBits)
	}
	return k.alg.String()
}

// declaredIn reports whether a backend that declares declared makes keys of
// this algorithm with its size or curve.
func (k keySpec) declaredIn(declared types.KeyAlgorithms) bool {
	switch k.alg {
	case x509.ECDSA:
		return k.curve != nil && slices.Contains(declared.ECDSACurves, k.curve.Params().Name)
	case x509.RSA:
		return slices.Contains(declared.RSAKeySizes, k.rsaBits)
	case x509.Ed25519:
		return declared.Ed25519
	}
	return false
}

// size is the spec's RSA modulus or curve size in bits, with the defaults
// applied; 0 for an algorithm of one size.
func (k keySpec) size() int {
	switch k.alg {
	case x509.ECDSA:
		if k.curve == nil {
			return elliptic.P256().Params().BitSize
		}
		return k.curve.Params().BitSize
	case x509.RSA:
		if k.rsaBits == 0 {
			return 2048
		}
		return k.rsaBits
	}
	return 0
}

// fits reports whether pub is a key of the spec's algorithm and size.
func (k keySpec) fits(pub crypto.PublicKey) bool {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		return k.alg == x509.ECDSA && p.Curve.Params().BitSize == k.size()
	case *rsa.PublicKey:
		return k.alg == x509.RSA && p.N.BitLen() == k.size()
	case ed25519.PublicKey:
		return k.alg == x509.Ed25519
	}
	return false
}

// listedSize is the RSA modulus or curve size a listed key names, or 0 when
// the listing does not say.
func listedSize(attrs *types.KeyAttributes) int {
	switch {
	case attrs.KeyAlgorithm == x509.ECDSA && attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil:
		return attrs.ECCAttributes.Curve.Params().BitSize
	case attrs.KeyAlgorithm == x509.RSA && attrs.RSAAttributes != nil:
		return attrs.RSAAttributes.KeySize
	}
	return 0
}

// CreateCAKey generates a tenant CA's signing key in the backend. A key that
// already exists under the name is refused, never replaced.
func (s *Service) CreateCAKey(ctx context.Context, tenantID, caID string, algorithm x509.PublicKeyAlgorithm) (crypto.Signer, error) {
	return s.createKey(ctx, tenantID, caID, keySpec{alg: algorithm})
}

// createKey generates a tenant CA's signing key of the given algorithm, size
// and curve.
func (s *Service) createKey(ctx context.Context, tenantID, caID string, spec keySpec) (crypto.Signer, error) {
	b, err := s.tenant(tenantID, caID)
	if err != nil {
		return nil, err
	}
	return s.createKeyIn(ctx, b, tenantID, caID, spec, nil)
}

// inspectionView is tenant for the key of an inspection authority, which is
// held in backend and nowhere else.
func (s *Service) inspectionView(tenantID, caID, backend string) (*tenantView, error) {
	b, err := s.tenant(tenantID, caID)
	if err != nil {
		return nil, err
	}
	if b.identity != backend && b.unowned != backend {
		return nil, fmt.Errorf("%w: tenant %s CA %s is in %q, the key backend is %q", kms.ErrKeyBackendChanged, tenantID, caID, backend, b.identity)
	}
	return b, nil
}

// custodyReporter returns the backend's custody reporter, or nil when it has
// none and declares that it exports no key. One that has none and exports
// keys is refused with kms.ErrKeyExportable.
func custodyReporter(base xkms.Backend) (types.KeyCustodyReporter, error) {
	provider := base.KeyProvider()
	if provider == nil {
		return nil, ErrBackendUnavailable
	}
	if reporter, ok := provider.(types.KeyCustodyReporter); ok {
		return reporter, nil
	}
	if provider.Capabilities().Export {
		return nil, fmt.Errorf("%w: backend %s exports keys", kms.ErrKeyExportable, provider.Type())
	}
	return nil, nil
}

// deletionDeferred refuses with kms.ErrKeyDeletionDeferred a backend whose
// answer to a deletion does not say that the key is gone. No backend declares
// this in its capabilities, so its type decides:
//
//   - AWS KMS schedules the deletion, 7 days ahead at the earliest, and it can
//     be cancelled until then.
//   - Google Cloud KMS sets a key version to DESTROY_SCHEDULED, and it can be
//     restored until the scheduled time.
//   - Azure Key Vault moves a deleted key to the vault's deleted keys, from
//     where it can be recovered until it is purged, which the backend does not
//     ask for.
//
// The first two say later whether a key is destroyed (destructionReporter).
// Azure Key Vault has no such answer: it finds a key neither among the keys nor
// among the deleted keys when the key is purged, and also while a deletion is
// still under way.
func deletionDeferred(base xkms.Backend) error {
	switch at := base.KeyProvider().Type(); at {
	case types.BackendTypeAWSKMS, types.BackendTypeGCPKMS, types.BackendTypeAzureKV:
		return fmt.Errorf("%w: backend %s", kms.ErrKeyDeletionDeferred, at)
	}
	return nil
}

// destructionReporter returns the provider of a backend whose deletions are not
// final (deletionDeferred) when it can be asked later whether a key is
// destroyed, or nil.
func destructionReporter(base xkms.Backend) types.KeyDestructionReporter {
	if deletionDeferred(base) == nil {
		return nil
	}
	reporter, _ := base.KeyProvider().(types.KeyDestructionReporter)
	return reporter
}

// tpmProvider is what the TPM 2.0 key provider offers beside
// types.KeyProvider: its device, and the store of its key blobs.
type tpmProvider interface {
	TPM() pkgtpm2.TrustedPlatformModule
	KeyBackend() store.KeyBackend
}

// deviceMakes reports whether the device that would make a key of tenantID in
// keyed makes keys of spec, which the backend declares. A TPM 2.0 is asked for
// its curves: the backend declares those it can use, and a device need not have
// them all. RSA with 2048 bits, the one size it declares, every TPM has. The
// tenant's own TPM is asked where it has one: its curves are not the host's. A
// backend that makes tenant keys in TPMs of their own and does not offer them
// here is not asked, and neither is the device of another backend; it answers
// when the key is made (notMadeByDevice).
func deviceMakes(ctx context.Context, keyed keyedBackend, tenantID string, spec keySpec) (makes bool, err error) {
	provider := keyed.base.KeyProvider()
	p, ok := provider.(tpmProvider)
	if !ok || spec.alg != x509.ECDSA {
		return true, nil
	}
	device := p.TPM()
	if bound, ok := provider.(xkms.TenantBoundSealer); ok && bound.TenantBoundSealing() {
		if keyed.tenantTPM == nil {
			return true, nil
		}
		own, release, openErr := keyed.tenantTPM(ctx, tenantID)
		if openErr != nil {
			return false, fmt.Errorf("backendkms: open the TPM of tenant %s: %w", tenantID, openErr)
		}
		if own == nil {
			return true, nil
		}
		defer func() {
			if closeErr := release(); closeErr != nil {
				makes, err = false, errors.Join(err, fmt.Errorf("backendkms: close the TPM of tenant %s: %w", tenantID, closeErr))
			}
		}()
		device = own
	}
	if device == nil {
		return false, ErrBackendUnavailable
	}
	curves, err := device.SupportedECCCurves()
	if err != nil {
		return false, fmt.Errorf("backendkms: read the curves of the TPM: %w", err)
	}
	return slices.Contains(curves, "NIST "+spec.curve.Params().Name), nil
}

// NonExportableBackend returns the identity of the key backend and the full
// name of algorithm. It refuses a backend that is known to export its keys or
// that has a fixed key slot, and an algorithm the backend does not declare
// (types.Capabilities.KeyAlgorithms) or the device that would make the
// tenant's key does not have (deviceMakes). A backend whose deletions are not
// final is refused too, with kms.ErrKeyDeletionDeferred. A backend that reports
// the custody of its keys is asked of the key itself, by
// CreateNonExportableCAKey.
func (s *Service) NonExportableBackend(ctx context.Context, tenantID, algorithm string) (backend, keyAlgorithm string, err error) {
	spec, err := parseAlgorithm(algorithm)
	if err != nil {
		return "", "", err
	}
	keyed, err := s.keyedBackend()
	if err != nil {
		return "", "", err
	}
	base, identity := keyed.base, keyed.identity
	if _, err := custodyReporter(base); err != nil {
		return "", "", err
	}
	if !spec.declaredIn(base.KeyProvider().Capabilities().KeyAlgorithms) {
		return "", "", fmt.Errorf("%w: key backend %s makes no %s key", kms.ErrInvalidInput, identity, spec)
	}
	if makes, err := deviceMakes(ctx, keyed, tenantID, spec); err != nil {
		return "", "", err
	} else if !makes {
		return "", "", fmt.Errorf("%w: the device of key backend %s makes no %s key", kms.ErrInvalidInput, identity, spec)
	}
	if err := deletionDeferred(base); err != nil {
		return "", "", err
	}
	return identity, spec.String(), nil
}

// CreateNonExportableCAKey generates the signing key of a tenant CA whose key
// must never leave the backend. The backend answers, not the caller: one that
// reports the custody of its keys (types.KeyCustodyReporter) must report the
// new key non-exportable, and one that reports none must declare that it
// exports no key. Anything else is refused with kms.ErrKeyExportable; a key
// whose custody is refused is deleted, after ended (removeRefused).
func (s *Service) CreateNonExportableCAKey(ctx context.Context, tenantID, caID, backend, algorithm string, ended func(context.Context) error) (crypto.Signer, error) {
	spec, err := parseAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	b, err := s.inspectionView(tenantID, caID, backend)
	if err != nil {
		return nil, err
	}
	reporter, err := custodyReporter(b.base)
	if err != nil {
		return nil, err
	}
	if err := deletionDeferred(b.base); err != nil {
		return nil, err
	}
	signer, err := s.createKeyIn(ctx, b, tenantID, caID, spec, ended)
	if notMadeByDevice(err) {
		err = fmt.Errorf("%w: %w", kms.ErrInvalidInput, err)
	}
	if err != nil || reporter == nil {
		return signer, err
	}
	if err := checkNonExportable(ctx, b, reporter, KeyName(tenantID, caID), spec); err != nil {
		err = fmt.Errorf("backendkms: tenant %s CA %s: %w", tenantID, caID, err)
		// A cancelled request still deletes the key it made.
		ctx = context.WithoutCancel(ctx)
		return nil, removeRefused(ctx, err, ended, func() error {
			return deleteConfirmed(ctx, b, tenantID, caID, spec, "")
		})
	}
	return signer, nil
}

// removeRefused deletes, with remove, a key that was made and is refused with
// err, and returns err with what failed beside it. ended, unless it is nil, is
// called first and stores that the creation has ended: after the deletion the
// key no longer shows that. When it fails the key stays.
func removeRefused(ctx context.Context, err error, ended func(context.Context) error, remove func() error) error {
	if ended != nil {
		if endErr := ended(ctx); endErr != nil {
			return errors.Join(err, fmt.Errorf("backendkms: the key is not deleted, the end of its creation was not stored: %w", endErr))
		}
	}
	return errors.Join(err, remove())
}

// unansweredError is the error of a key generation whose time ran out, or that
// was cancelled, after it was asked for, by a backend that does not say whether
// its device was asked: it may still make the key.
type unansweredError struct{ err error }

func (e unansweredError) Error() string { return e.err.Error() }

func (e unansweredError) Unwrap() error { return e.err }

// OutcomeUnknown says that the key may still be made.
func (unansweredError) OutcomeUnknown() bool { return true }

// notMadeByDevice reports whether a key was not generated because the device
// behind the backend lacks the algorithm, its size or curve. A backend that
// fails without saying so (PKCS#11) is not recognised.
func notMadeByDevice(err error) bool {
	return errors.Is(err, backend.ErrInvalidAlgorithm) || errors.Is(err, pkgtpm2.ErrAlgorithmNotSupported) || errors.Is(err, pkgtpm2.ErrCurveNotSupported) || errors.Is(err, gotpm.TPMRCCurve)
}

// DeleteNonExportableCAKey deletes the key CreateNonExportableCAKey made with
// the same arguments, and a certificate stored under its name. A backend whose
// deletions are not final (deletionDeferred) is asked for the deletion, and the
// answer is an error wrapping kms.ErrKeyDeletionDeferred, also when it no
// longer shows the key: it may still be recovered there. Only the provider's
// answer that its key providerKeyID is destroyed ends that.
func (s *Service) DeleteNonExportableCAKey(ctx context.Context, tenantID, caID, backend, algorithm, providerKeyID string) error {
	spec, err := parseAlgorithm(algorithm)
	if err != nil {
		return err
	}
	b, err := s.inspectionView(tenantID, caID, backend)
	if err != nil {
		return err
	}
	if err := checkHeldHere(ctx, b, tenantID, caID, backend); err != nil {
		return err
	}
	if err := deleteStoredCert(ctx, b, tenantID, caID); err != nil {
		return err
	}
	destroyed := false
	if reporter := destructionReporter(b.base); reporter != nil {
		if destroyed, err = providerDestroyed(ctx, b, reporter, tenantID, caID, spec, providerKeyID); err != nil {
			return fmt.Errorf("backendkms: tenant %s CA %s key: %w", tenantID, caID, err)
		}
	}
	// Asked for again when the key is destroyed: what the backend keeps of it
	// beside the provider's key goes with it.
	if err := deleteConfirmed(ctx, b, tenantID, caID, spec, providerKeyID); err != nil {
		return err
	}
	if destroyed {
		return nil
	}
	if err := deletionDeferred(b.base); err != nil {
		return fmt.Errorf("backendkms: the deletion of tenant %s CA %s key %s was asked for, not confirmed: %w", tenantID, caID, providerKeyID, err)
	}
	return nil
}

// checkHeldHere refuses to delete a key whose record does not say on which
// server it was made, unless this server holds it. That a key is not found
// here would not say that it is gone: another server with a backend of the
// same type and name may hold it in a device of its own.
func checkHeldHere(ctx context.Context, b *tenantView, tenantID, caID, recorded string) error {
	if recorded != b.unowned || oneStore(b.base.KeyProvider().Type()) {
		return nil
	}
	held, err := findKey(ctx, b, KeyName(tenantID, caID))
	if err != nil {
		return err
	}
	if held == nil {
		return fmt.Errorf("%w: tenant %s CA %s is recorded in %q with no server, and this one does not hold it", kms.ErrKeyBackendChanged, tenantID, caID, recorded)
	}
	return nil
}

// providerDestroyed reports whether the provider says that its key
// providerKeyID, recorded for a tenant CA, is destroyed. It returns an error,
// and the key must not be deleted, when no ID is recorded, the provider's
// answer cannot be read, or the provider deletes by name alone and the name of
// the CA's key now leads to another key.
func providerDestroyed(ctx context.Context, b *tenantView, reporter types.KeyDestructionReporter, tenantID, caID string, spec keySpec, providerKeyID string) (bool, error) {
	if providerKeyID == "" {
		return false, fmt.Errorf("%w: the provider shows no such key and its ID was not recorded, so it cannot say that the key is destroyed", kms.ErrKeyDeletionDeferred)
	}
	// A provider that deletes by ID leaves alone what the name leads to now.
	if _, ok := b.base.KeyProvider().(keyByIDDeleter); !ok {
		shown, err := providerKeyIDOf(ctx, b, reporter, tenantID, caID, spec)
		if err != nil {
			return false, err
		}
		if shown != "" && shown != providerKeyID {
			return false, fmt.Errorf("%w: the provider shows %s, recorded is %s", ErrOtherProviderKey, shown, providerKeyID)
		}
	}
	destroyed, err := reporter.KeyDestroyed(ctx, providerKeyID)
	if err != nil {
		return false, fmt.Errorf("ask whether %s is destroyed: %w", providerKeyID, err)
	}
	return destroyed, nil
}

// ProviderKeyID returns the provider's own identifier of the key
// CreateNonExportableCAKey made with the same arguments, or an empty one when
// the backend needs none (destructionReporter) or its provider holds no such
// key.
func (s *Service) ProviderKeyID(ctx context.Context, tenantID, caID, backend, algorithm string) (string, error) {
	spec, err := parseAlgorithm(algorithm)
	if err != nil {
		return "", err
	}
	b, err := s.inspectionView(tenantID, caID, backend)
	if err != nil {
		return "", err
	}
	reporter := destructionReporter(b.base)
	if reporter == nil {
		return "", nil
	}
	id, err := providerKeyIDOf(ctx, b, reporter, tenantID, caID, spec)
	if err != nil {
		return "", fmt.Errorf("backendkms: tenant %s CA %s key: %w", tenantID, caID, err)
	}
	return id, nil
}

// providerKeyIDOf returns the provider's identifier of the key under the name
// of a tenant CA, or an empty one when the provider holds none.
func providerKeyIDOf(ctx context.Context, b *tenantView, reporter types.KeyDestructionReporter, tenantID, caID string, spec keySpec) (string, error) {
	attrs, err := genAttrs(b.TenantScopedBackend, KeyName(tenantID, caID), spec)
	if err != nil {
		return "", err
	}
	// The provider is asked directly, past the tenant's view of the backend.
	attrs.TenantID = b.tenantID
	id, err := reporter.KeyDestructionID(ctx, attrs)
	if errors.Is(err, backend.ErrKeyNotFound) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("ask the provider for the ID of the key: %w", err)
	}
	if id == "" {
		return "", errors.New("the provider gave the key no ID")
	}
	return id, nil
}

// HeldKey returns the key of a tenant CA with the identity of the backend that
// holds it, both from one view of the key backend.
func (s *Service) HeldKey(ctx context.Context, tenantID, caID string) (kms.HeldKey, error) {
	b, err := s.tenant(tenantID, caID)
	if err != nil {
		return kms.HeldKey{}, err
	}
	held := kms.HeldKey{Backend: b.identity}
	if !oneStore(b.base.KeyProvider().Type()) {
		held.Unplaced = b.unowned
	}
	signer, err := signerIn(ctx, b, tenantID, caID)
	if err != nil {
		return held, err
	}
	public := signer.Public()
	spec, err := specOf(public)
	if err != nil {
		return held, fmt.Errorf("backendkms: tenant %s CA %s: %w", tenantID, caID, err)
	}
	held.Algorithm, held.Public = spec.String(), public
	return held, nil
}

// specOf returns the algorithm of public, with its size or curve.
func specOf(public crypto.PublicKey) (keySpec, error) {
	switch public := public.(type) {
	case *ecdsa.PublicKey:
		return keySpec{alg: x509.ECDSA, curve: public.Curve}, nil
	case *rsa.PublicKey:
		return keySpec{alg: x509.RSA, rsaBits: public.N.BitLen()}, nil
	case ed25519.PublicKey:
		return keySpec{alg: x509.Ed25519}, nil
	}
	return keySpec{}, fmt.Errorf("%w: key of type %T", kms.ErrInvalidInput, public)
}

// deleteStoredCert deletes the certificate stored under the name of a tenant
// CA's key, if there is one.
func deleteStoredCert(ctx context.Context, b *tenantView, tenantID, caID string) error {
	name := KeyName(tenantID, caID)
	if ok, err := b.CertExists(ctx, name); err != nil {
		return fmt.Errorf("backendkms: tenant %s CA %s certificate: %w", tenantID, caID, err)
	} else if ok {
		if err := b.DeleteCert(ctx, name); err != nil {
			return fmt.Errorf("backendkms: delete tenant %s CA %s certificate: %w", tenantID, caID, err)
		}
	}
	return nil
}

// keyByIDDeleter is a provider that deletes the key with its own identifier id,
// whatever key the name in attrs leads to.
type keyByIDDeleter interface {
	DeleteKeyByID(ctx context.Context, attrs *types.KeyAttributes, id string) error
}

// deleteConfirmed asks the backend to delete the key by its attributes and
// takes only its own word that the key is gone. The listing is not asked: a
// backend may leave out of it a key whose data it could not read. A provider
// that can is told to delete the key providerKeyID, when that is known: the
// name may lead to another key since it was checked.
func deleteConfirmed(ctx context.Context, b *tenantView, tenantID, caID string, spec keySpec, providerKeyID string) error {
	attrs, err := genAttrs(b.TenantScopedBackend, KeyName(tenantID, caID), spec)
	if err != nil {
		return err
	}
	byID, ok := b.base.KeyProvider().(keyByIDDeleter)
	if ok && providerKeyID != "" {
		// The provider is asked directly, past the tenant's view of the backend.
		attrs.TenantID = b.tenantID
		err = byID.DeleteKeyByID(ctx, attrs, providerKeyID)
	} else {
		err = b.DeleteKey(ctx, attrs)
	}
	for _, gone := range []error{backend.ErrKeyNotFound, xkms.ErrKeyNotFound, backenderr.ErrKeyDestroyed} {
		if errors.Is(err, gone) {
			return nil
		}
	}
	if err != nil {
		if errors.Is(err, store.ErrBlobNotFound) && tpmKeyAbsent(b, attrs, err) {
			return nil
		}
		return fmt.Errorf("backendkms: delete tenant %s CA %s key: %w", tenantID, caID, err)
	}
	return nil
}

// tpmKeyAbsent reports whether the TPM 2.0 key attrs, whose deletion failed
// with deleteErr because a blob is not there, is wholly absent: a key deleted
// before, or never made. The provider reads the private blob first, so its
// error alone does not tell such a key from one whose public blob is left.
// Both blobs are looked up, in the store whose private blob deleteErr names;
// a deletion that missed a blob of another object, the parent's say, says
// nothing of the key.
func tpmKeyAbsent(b *tenantView, attrs *types.KeyAttributes, deleteErr error) bool {
	p, ok := b.base.KeyProvider().(tpmProvider)
	if !ok {
		return false
	}
	var missed *store.BlobReadError
	if !errors.As(deleteErr, &missed) {
		return false
	}
	// The provider keeps a tenant's keys in the tenant's part of its store,
	// or in the one store it has when it knows no tenants.
	stores := []store.KeyBackend{p.KeyBackend()}
	if shared, ok := p.KeyBackend().(*store.BlobStore); ok {
		own, err := shared.Tenant(b.tenantID)
		if err != nil {
			return false
		}
		stores = append(stores, own)
	}
	for _, keys := range stores {
		if keys == nil {
			continue
		}
		_, err := keys.Get(attrs, store.FSEXT_PRIVATE_BLOB)
		var private *store.BlobReadError
		if !errors.Is(err, store.ErrBlobNotFound) || !errors.As(err, &private) || private.Name != missed.Name {
			continue
		}
		_, err = keys.Get(attrs, store.FSEXT_PUBLIC_BLOB)
		return errors.Is(err, store.ErrBlobNotFound)
	}
	return false
}

// checkNonExportable refuses the key named name unless the backend reports,
// of the key object itself, that it cannot leave the backend. An answer the
// backend cannot give is a refusal.
func checkNonExportable(ctx context.Context, b *tenantView, reporter types.KeyCustodyReporter, name string, spec keySpec) error {
	attrs, err := genAttrs(b.TenantScopedBackend, name, spec)
	if err != nil {
		return err
	}
	// The tenant the scoped view generated the key under.
	attrs.TenantID = b.tenantID
	report, err := reporter.KeyCustody(ctx, attrs)
	if err != nil {
		return fmt.Errorf("%w: read the key's custody: %w", kms.ErrKeyExportable, err)
	}
	if report.Exportability != types.KeyNonExportable {
		return fmt.Errorf("%w: backend reports the key's exportability as %q", kms.ErrKeyExportable, report.Exportability)
	}
	return nil
}

// createKeyIn is createKey in the tenant's view b. ended is called before a key
// it made is deleted again (removeRefused).
func (s *Service) createKeyIn(ctx context.Context, b *tenantView, tenantID, caID string, spec keySpec, ended func(context.Context) error) (crypto.Signer, error) {
	name := KeyName(tenantID, caID)
	unlock := s.creating.lock(name)
	defer unlock()
	existing, err := findKey(ctx, b, name)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return s.renewDestroyedKey(ctx, b, tenantID, caID, existing, spec, ended)
	}
	attrs, err := genAttrs(b.TenantScopedBackend, name, spec)
	if err != nil {
		return nil, err
	}
	// Checked here, so that a request ended before it was sent is known to have
	// made no key.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("backendkms: generate tenant %s CA %s key: %w", tenantID, caID, err)
	}
	switch spec.alg {
	case x509.ECDSA:
		_, err = b.GenerateECDSA(ctx, attrs)
	case x509.RSA:
		_, err = b.GenerateRSA(ctx, attrs)
	default:
		_, err = b.GenerateEd25519(ctx, attrs)
	}
	if err != nil {
		// A backend that knows whether its device was asked has said so.
		var known interface{ OutcomeUnknown() bool }
		if !errors.As(err, &known) && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
			err = unansweredError{err}
		}
		return nil, fmt.Errorf("backendkms: generate tenant %s CA %s key: %w", tenantID, caID, err)
	}
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		// No caller holds the new key: delete it, so the CA has no key no
		// one can use and a retry can create it.
		err = fmt.Errorf("backendkms: tenant %s CA %s signer: %w", tenantID, caID, err)
		return nil, removeRefused(ctx, err, ended, func() error { return deleteMade(ctx, b, tenantID, caID, attrs) })
	}
	return s.newHandle(tenantID, caID, signer.Public())
}

// deleteMade deletes the key attrs, which no caller was given.
func deleteMade(ctx context.Context, b *tenantView, tenantID, caID string, attrs *types.KeyAttributes) error {
	if err := b.DeleteKey(ctx, attrs); err != nil {
		return fmt.Errorf("backendkms: delete tenant %s CA %s key: %w", tenantID, caID, err)
	}
	return nil
}

// renewDestroyedKey answers a create for a CA whose key name is already
// listed. A live key refuses the create. A cloud KMS (GCP) keeps a deleted
// key's resource listed with every version destroyed, and its name cannot be
// generated again; the backend reports that key as
// backenderr.ErrKeyDestroyed. Such a key gets a fresh version through the
// key provider's own rotation, as the login CA key factory does, so a
// deleted CA can be created again under the same tenant ID.
func (s *Service) renewDestroyedKey(ctx context.Context, b *tenantView, tenantID, caID string, existing *types.KeyAttributes, spec keySpec, ended func(context.Context) error) (crypto.Signer, error) {
	if _, err := b.Signer(ctx, existing); err == nil {
		return nil, fmt.Errorf("backendkms: tenant %s CA %s already has a key", tenantID, caID)
	} else if !errors.Is(err, backenderr.ErrKeyDestroyed) {
		return nil, fmt.Errorf("backendkms: tenant %s CA %s existing key: %w", tenantID, caID, err)
	}
	// The retained resource keeps its algorithm: a new version of it is a
	// key of the requested algorithm only when the two agree.
	if existing.KeyAlgorithm != spec.alg {
		return nil, fmt.Errorf("%w: tenant %s CA %s: the destroyed key's resource is %s, not %s", kms.ErrInvalidInput, tenantID, caID, existing.KeyAlgorithm, spec.alg)
	}
	if have, want := listedSize(existing), spec.size(); have != 0 && have != want {
		return nil, fmt.Errorf("%w: tenant %s CA %s: the destroyed key's resource is %s-%d, not %s-%d", kms.ErrInvalidInput, tenantID, caID, existing.KeyAlgorithm, have, spec.alg, want)
	}
	if err := b.base.KeyProvider().RotateKey(ctx, existing); err != nil {
		return nil, fmt.Errorf("backendkms: new version of destroyed tenant %s CA %s key: %w", tenantID, caID, err)
	}
	signer, err := b.Signer(ctx, existing)
	if err != nil {
		return nil, fmt.Errorf("backendkms: tenant %s CA %s signer: %w", tenantID, caID, err)
	}
	// A listing need not name the size or curve, so the new key itself is
	// checked too; one that does not fit is destroyed again.
	if !spec.fits(signer.Public()) {
		err := fmt.Errorf("%w: tenant %s CA %s: the renewed key is not %s-%d", kms.ErrInvalidInput, tenantID, caID, spec.alg, spec.size())
		return nil, removeRefused(ctx, err, ended, func() error { return deleteMade(ctx, b, tenantID, caID, existing) })
	}
	return s.newHandle(tenantID, caID, signer.Public())
}

// newHandle returns a handle on the tenant CA key whose public key is pub.
// The handle holds its own copy: a software key's Public points into the
// private key, so handing it out would let a caller change the key itself
// and would keep the key in memory after DeleteCA.
func (s *Service) newHandle(tenantID, caID string, pub crypto.PublicKey) (crypto.Signer, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("backendkms: tenant %s CA %s public key: %w", tenantID, caID, err)
	}
	own, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("backendkms: tenant %s CA %s public key: %w", tenantID, caID, err)
	}
	return opaqueSigner{svc: s, tenantID: tenantID, caID: caID, pub: own}, nil
}

// opaqueSigner is a handle on a tenant CA key: its public key and the
// backend name of the key, never the backend's signer. A backend whose
// signer is the private key itself (the software backend) hands no caller
// the key to read, copy or decrypt with, and no handle keeps the key alive:
// each Sign resolves the key in the backend again, so once DeleteCA removes
// the key, every handle obtained before stops signing.
type opaqueSigner struct {
	svc      *Service
	tenantID string
	caID     string
	pub      crypto.PublicKey
}

// Public returns the CA key's public key.
func (o opaqueSigner) Public() crypto.PublicKey { return o.pub }

// Sign signs digest with the CA key the backend holds now under the CA's
// name, refusing when the key is gone or is no longer the one this handle
// was made for.
//
// The service's lookup timeout bounds the lookup only: listing the backend's
// keys and opening the key's signer, on a backend that honours the context
// it is given. It does not bound the signing request that follows, because
// crypto.Signer takes no context and the cloud and Vault signers start that
// request without a deadline: it ends when the backend's own client ends it.
func (o opaqueSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	timeout := o.svc.lookupTimeout
	if timeout <= 0 {
		timeout = defaultLookupTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	signer, err := o.svc.backendSigner(ctx, o.tenantID, o.caID)
	if err != nil {
		return nil, err
	}
	if !samePublicKey(signer.Public(), o.pub) {
		return nil, fmt.Errorf("%w: tenant %s CA %s key was replaced", kms.ErrKeyNotFound, o.tenantID, o.caID)
	}
	return signer.Sign(rand, digest, opts)
}

// samePublicKey reports whether a and b are the same public key.
func samePublicKey(a, b crypto.PublicKey) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

// findKey returns the attributes of the tenant's key named name, or nil when
// the tenant has none.
func findKey(ctx context.Context, b *tenantView, name string) (*types.KeyAttributes, error) {
	keys, err := b.listKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("backendkms: list keys: %w", err)
	}
	for _, k := range keys {
		// A key tagged with another tenant is never this tenant's.
		if k != nil && k.CN == name && (k.TenantID == "" || k.TenantID == b.tenantID) {
			return k, nil
		}
	}
	return nil, nil
}

// CASigner returns a handle on an existing tenant CA key.
func (s *Service) CASigner(ctx context.Context, tenantID, caID string) (crypto.Signer, error) {
	signer, err := s.backendSigner(ctx, tenantID, caID)
	if err != nil {
		return nil, err
	}
	return s.newHandle(tenantID, caID, signer.Public())
}

// backendSigner returns the backend's signer of an existing tenant CA key.
// It never leaves this package.
func (s *Service) backendSigner(ctx context.Context, tenantID, caID string) (crypto.Signer, error) {
	b, err := s.tenant(tenantID, caID)
	if err != nil {
		return nil, err
	}
	return signerIn(ctx, b, tenantID, caID)
}

// signerIn is backendSigner in the view b.
func signerIn(ctx context.Context, b *tenantView, tenantID, caID string) (crypto.Signer, error) {
	attrs, err := findKey(ctx, b, KeyName(tenantID, caID))
	if err != nil {
		return nil, err
	}
	if attrs == nil {
		return nil, fmt.Errorf("%w: tenant %s CA %s", kms.ErrKeyNotFound, tenantID, caID)
	}
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		return nil, fmt.Errorf("backendkms: tenant %s CA %s signer: %w", tenantID, caID, err)
	}
	return signer, nil
}

// StoreCACertificate saves a tenant CA's certificate beside its key.
func (s *Service) StoreCACertificate(ctx context.Context, tenantID, caID string, cert *x509.Certificate) error {
	if cert == nil {
		return fmt.Errorf("%w: certificate is required", kms.ErrInvalidInput)
	}
	b, err := s.tenant(tenantID, caID)
	if err != nil {
		return err
	}
	if err := b.SaveCert(ctx, KeyName(tenantID, caID), cert); err != nil {
		return fmt.Errorf("backendkms: save tenant %s CA %s certificate: %w", tenantID, caID, err)
	}
	return nil
}

// CACertificate returns a tenant CA's certificate.
func (s *Service) CACertificate(ctx context.Context, tenantID, caID string) (*x509.Certificate, error) {
	b, err := s.tenant(tenantID, caID)
	if err != nil {
		return nil, err
	}
	name := KeyName(tenantID, caID)
	ok, err := b.CertExists(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("backendkms: tenant %s CA %s certificate: %w", tenantID, caID, err)
	}
	if !ok {
		return nil, fmt.Errorf("%w: tenant %s CA %s certificate", kms.ErrNotFound, tenantID, caID)
	}
	cert, err := b.GetCert(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("backendkms: tenant %s CA %s certificate: %w", tenantID, caID, err)
	}
	return cert, nil
}

// DeleteCA removes a tenant CA's certificate and key.
func (s *Service) DeleteCA(ctx context.Context, tenantID, caID string) error {
	b, err := s.tenant(tenantID, caID)
	if err != nil {
		return err
	}
	if err := deleteStoredCert(ctx, b, tenantID, caID); err != nil {
		return err
	}
	attrs, err := findKey(ctx, b, KeyName(tenantID, caID))
	if err != nil || attrs == nil {
		return err
	}
	// A cloud KMS keeps a deleted key's resource listed: a key whose
	// versions are already destroyed is a key already deleted.
	if err := b.DeleteKey(ctx, attrs); err != nil && !errors.Is(err, backenderr.ErrKeyDestroyed) {
		return fmt.Errorf("backendkms: delete tenant %s CA %s key: %w", tenantID, caID, err)
	}
	return nil
}

// purposeCAID maps a KMSService key purpose to the CA identifier it names:
// the root, the tenant's purpose-addressed intermediate, or the purpose.
func purposeCAID(purpose kms.KeyPurpose) string {
	switch purpose {
	case kms.KeyPurposeTenantRootCA:
		return kms.TenantRootCAID
	case kms.KeyPurposeTenantIntermediateCA:
		return "intermediate"
	default:
		return string(purpose)
	}
}

func parseAlgorithm(algorithm string) (keySpec, error) {
	a := strings.NewReplacer("-", "", "_", "").Replace(strings.ToUpper(algorithm))
	switch a {
	case "", "EC", "ECDSA", "P256", "ECDSAP256", "ES256":
		return keySpec{alg: x509.ECDSA, curve: elliptic.P256()}, nil
	case "P384", "ECDSAP384", "ES384":
		return keySpec{alg: x509.ECDSA, curve: elliptic.P384()}, nil
	case "P521", "ECDSAP521", "ES512":
		return keySpec{alg: x509.ECDSA, curve: elliptic.P521()}, nil
	case "RSA", "RSA2048":
		return keySpec{alg: x509.RSA, rsaBits: 2048}, nil
	case "RSA3072":
		return keySpec{alg: x509.RSA, rsaBits: 3072}, nil
	case "RSA4096":
		return keySpec{alg: x509.RSA, rsaBits: 4096}, nil
	case "ED25519", "EDDSA":
		return keySpec{alg: x509.Ed25519}, nil
	}
	// A size or curve not listed is refused, never served with another key.
	return keySpec{}, fmt.Errorf("%w: unsupported key algorithm %q", kms.ErrInvalidInput, algorithm)
}

// CreateSigningKey creates the key of the tenant CA the purpose names.
func (s *Service) CreateSigningKey(ctx context.Context, tenantID string, purpose kms.KeyPurpose, algorithm string) (*kms.KeyMetadata, error) {
	spec, err := parseAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	caID := purposeCAID(purpose)
	if _, err := s.createKey(ctx, tenantID, caID, spec); err != nil {
		return nil, err
	}
	return &kms.KeyMetadata{KeyID: caID, TenantID: tenantID, Purpose: purpose, Algorithm: spec.alg.String(), Enabled: true}, nil
}

// GetSigningKey returns the signer of the tenant CA the purpose names.
func (s *Service) GetSigningKey(ctx context.Context, tenantID string, purpose kms.KeyPurpose) (crypto.Signer, error) {
	return s.CASigner(ctx, tenantID, purposeCAID(purpose))
}

// ListSigningKeys lists the tenant's CA keys; KeyID is the CA identifier.
func (s *Service) ListSigningKeys(ctx context.Context, tenantID string) ([]*kms.KeyMetadata, error) {
	b, err := s.tenant(tenantID, "list")
	if err != nil {
		return nil, err
	}
	keys, err := b.listKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("backendkms: list keys: %w", err)
	}
	prefix := KeyName(tenantID, "")
	var out []*kms.KeyMetadata
	for _, k := range keys {
		if k == nil || !strings.HasPrefix(k.CN, prefix) {
			continue
		}
		caID := strings.TrimPrefix(k.CN, prefix)
		purpose := kms.KeyPurposeTenantIntermediateCA
		switch {
		case caID == kms.TenantRootCAID:
			purpose = kms.KeyPurposeTenantRootCA
		case strings.HasPrefix(caID, kms.TenantInspectionCAIDPrefix):
			purpose = kms.KeyPurposeTenantInspectionCA
		}
		out = append(out, &kms.KeyMetadata{
			KeyID:     caID,
			TenantID:  tenantID,
			Purpose:   purpose,
			Algorithm: k.KeyAlgorithm.String(),
			Enabled:   true,
		})
	}
	return out, nil
}

// DeleteSigningKey deletes the tenant CA whose identifier is keyID.
func (s *Service) DeleteSigningKey(ctx context.Context, tenantID string, keyID string) error {
	return s.DeleteCA(ctx, tenantID, keyID)
}

// EnableSigningKey is not supported: a tenant CA key is present or deleted.
func (s *Service) EnableSigningKey(context.Context, string, string) error {
	return ErrUnsupported
}

// DisableSigningKey is not supported: a tenant CA key is present or deleted.
func (s *Service) DisableSigningKey(context.Context, string, string) error {
	return ErrUnsupported
}

// StoreCertificate saves the certificate of the tenant CA the purpose names.
func (s *Service) StoreCertificate(ctx context.Context, tenantID string, purpose kms.KeyPurpose, certDER []byte) error {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("%w: certificate: %v", kms.ErrInvalidInput, err)
	}
	return s.StoreCACertificate(ctx, tenantID, purposeCAID(purpose), cert)
}

// GetCertificate returns the DER certificate of the tenant CA the purpose
// names.
func (s *Service) GetCertificate(ctx context.Context, tenantID string, purpose kms.KeyPurpose) ([]byte, error) {
	cert, err := s.CACertificate(ctx, tenantID, purposeCAID(purpose))
	if err != nil {
		return nil, err
	}
	return cert.Raw, nil
}

// DeleteCertificate deletes the certificate of the tenant CA the purpose
// names; its key stays.
func (s *Service) DeleteCertificate(ctx context.Context, tenantID string, purpose kms.KeyPurpose) error {
	b, err := s.tenant(tenantID, purposeCAID(purpose))
	if err != nil {
		return err
	}
	if err := b.DeleteCert(ctx, KeyName(tenantID, purposeCAID(purpose))); err != nil {
		return fmt.Errorf("backendkms: delete tenant %s certificate: %w", tenantID, err)
	}
	return nil
}

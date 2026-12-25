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

package xkms

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/signing/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TenantScopedBackend wraps a Backend and ensures all operations are tenant-scoped.
// Every key operation sets attrs.TenantID to the configured tenant, and every
// certificate operation prefixes the keyID with "{tenantID}/".
type TenantScopedBackend struct {
	base     Backend
	tenantID string
}

// Verify interface compliance at compile time.
var _ Backend = (*TenantScopedBackend)(nil)

// NewTenantScopedBackend returns a Backend that scopes all operations to tenantID.
func NewTenantScopedBackend(base Backend, tenantID string) *TenantScopedBackend {
	return &TenantScopedBackend{base: base, tenantID: tenantID}
}

// viewTenant is the tenant a backend view resolves keys in: the scoped
// tenant of a *TenantScopedBackend, else "" -- the system tenant, named.
// The unscoped view is the system tenant's for every key lookup by name,
// so a lookup never answers with another tenant's key of the same name;
// its ListKeys still lists every tenant's keys.
func viewTenant(b Backend) string {
	if t, ok := b.(*TenantScopedBackend); ok {
		return recordTenant(t.tenantID)
	}
	return ""
}

// scopeAttrs returns a copy of attrs with TenantID set to this tenant.
func (t *TenantScopedBackend) scopeAttrs(attrs *types.KeyAttributes) *types.KeyAttributes {
	if attrs == nil {
		return nil
	}
	// Shallow copy so we do not mutate the caller's struct.
	copy := *attrs
	copy.TenantID = t.tenantID
	return &copy
}

// scopeCertKeyID prefixes the keyID with the tenant namespace.
func (t *TenantScopedBackend) scopeCertKeyID(keyID string) string {
	return fmt.Sprintf("%s/%s", t.tenantID, keyID)
}

// ========================================================================
// Key Operations
// ========================================================================

// GenerateRSA generates a new RSA key pair scoped to this tenant.
func (t *TenantScopedBackend) GenerateRSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return t.base.GenerateRSA(ctx, t.scopeAttrs(attrs))
}

// GenerateECDSA generates a new ECDSA key pair scoped to this tenant.
func (t *TenantScopedBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return t.base.GenerateECDSA(ctx, t.scopeAttrs(attrs))
}

// GenerateEd25519 generates a new Ed25519 key pair scoped to this tenant.
func (t *TenantScopedBackend) GenerateEd25519(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return t.base.GenerateEd25519(ctx, t.scopeAttrs(attrs))
}

// GetKey retrieves a key scoped to this tenant.
func (t *TenantScopedBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return t.base.GetKey(ctx, t.scopeAttrs(attrs))
}

// DeleteKey removes a key scoped to this tenant.
func (t *TenantScopedBackend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	return t.base.DeleteKey(ctx, t.scopeAttrs(attrs))
}

// ListKeys returns all keys managed by the underlying backend.
// Filtering by tenant is left to the underlying key provider via TenantID on KeyAttributes;
// here we return the full list as the provider itself handles namespace isolation.
func (t *TenantScopedBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	all, err := t.base.ListKeys(ctx)
	if err != nil {
		return nil, err
	}

	// A tenant-scoped view must only ever show that tenant's keys. Returning
	// the unfiltered set would let a lookup by common name — which is how
	// findKeyAttrs resolves a key ID — match another tenant's key, since a CN
	// is only unique within a tenant.
	scoped := make([]*types.KeyAttributes, 0, len(all))
	for _, attr := range all {
		if attr != nil && attr.TenantID == t.tenantID {
			scoped = append(scoped, attr)
		}
	}
	return scoped, nil
}

// RotateKey replaces an existing key scoped to this tenant.
func (t *TenantScopedBackend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return t.base.RotateKey(ctx, t.scopeAttrs(attrs))
}

// ========================================================================
// Crypto Operations
// ========================================================================

// Signer returns a crypto.Signer for the specified key, scoped to this tenant.
func (t *TenantScopedBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	return t.base.Signer(ctx, t.scopeAttrs(attrs))
}

// Decrypter returns a crypto.Decrypter for the specified key, scoped to this tenant.
func (t *TenantScopedBackend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	return t.base.Decrypter(ctx, t.scopeAttrs(attrs))
}

// ========================================================================
// Certificate Operations
// ========================================================================

// SaveCert stores a certificate under the tenant-scoped key ID.
func (t *TenantScopedBackend) SaveCert(ctx context.Context, keyID string, cert *x509.Certificate) error {
	return t.base.SaveCert(ctx, t.scopeCertKeyID(keyID), cert)
}

// GetCert retrieves a certificate by tenant-scoped key ID.
func (t *TenantScopedBackend) GetCert(ctx context.Context, keyID string) (*x509.Certificate, error) {
	return t.base.GetCert(ctx, t.scopeCertKeyID(keyID))
}

// DeleteCert removes a certificate by tenant-scoped key ID.
func (t *TenantScopedBackend) DeleteCert(ctx context.Context, keyID string) error {
	return t.base.DeleteCert(ctx, t.scopeCertKeyID(keyID))
}

// SaveCertChain stores a certificate chain under the tenant-scoped key ID.
func (t *TenantScopedBackend) SaveCertChain(ctx context.Context, keyID string, chain []*x509.Certificate) error {
	return t.base.SaveCertChain(ctx, t.scopeCertKeyID(keyID), chain)
}

// GetCertChain retrieves a certificate chain by tenant-scoped key ID.
func (t *TenantScopedBackend) GetCertChain(ctx context.Context, keyID string) ([]*x509.Certificate, error) {
	return t.base.GetCertChain(ctx, t.scopeCertKeyID(keyID))
}

// ListCerts returns all certificate IDs from the underlying backend.
func (t *TenantScopedBackend) ListCerts(ctx context.Context) ([]string, error) {
	all, err := t.base.ListCerts(ctx)
	if err != nil {
		return nil, err
	}

	// Every other certificate method addresses storage through scopeCertKeyID,
	// so the listing must apply the same namespace and hand back the
	// tenant-relative key IDs the caller uses everywhere else.
	prefix := t.tenantID + "/"
	scoped := make([]string, 0, len(all))
	for _, keyID := range all {
		if strings.HasPrefix(keyID, prefix) {
			scoped = append(scoped, strings.TrimPrefix(keyID, prefix))
		}
	}
	return scoped, nil
}

// ListCertChains returns the tenant-relative IDs of this tenant's stored
// certificate chains, as ListCerts does for its certificates.
func (t *TenantScopedBackend) ListCertChains(ctx context.Context) ([]string, error) {
	lister, ok := t.base.(certChainLister)
	if !ok {
		return nil, nil
	}
	all, err := lister.ListCertChains(ctx)
	if err != nil {
		return nil, err
	}
	prefix := t.tenantID + "/"
	scoped := make([]string, 0, len(all))
	for _, keyID := range all {
		if strings.HasPrefix(keyID, prefix) {
			scoped = append(scoped, strings.TrimPrefix(keyID, prefix))
		}
	}
	return scoped, nil
}

// CertExists checks if a certificate exists under the tenant-scoped key ID.
func (t *TenantScopedBackend) CertExists(ctx context.Context, keyID string) (bool, error) {
	return t.base.CertExists(ctx, t.scopeCertKeyID(keyID))
}

// ========================================================================
// TLS Helpers
// ========================================================================

// GetTLSCertificate returns a tls.Certificate using the tenant-scoped key ID.
func (t *TenantScopedBackend) GetTLSCertificate(ctx context.Context, keyID string, attrs *types.KeyAttributes) (tls.Certificate, error) {
	return t.base.GetTLSCertificate(ctx, t.scopeCertKeyID(keyID), t.scopeAttrs(attrs))
}

// ========================================================================
// Unified Key ID Methods
// ========================================================================

// parseKeyID parses a unified Key ID the way the base backend does and
// applies this view's tenant, so a lookup by ID resolves in this tenant
// only: never in the system tenant, and never in another tenant.
func (t *TenantScopedBackend) parseKeyID(keyID string) (*types.KeyAttributes, error) {
	attrs, err := ParseKeyIDToAttributes(keyID)
	if err != nil {
		return nil, &ErrKeyIDParse{Err: err}
	}
	expected := t.base.Type()
	if attrs.StoreType == "" {
		attrs.StoreType = expected
	} else if attrs.StoreType != expected {
		return nil, &ErrBackendLookup{
			Sentinel: ErrBackendMismatch,
			Name:     string(expected) + " (expected), " + string(attrs.StoreType) + " (got)",
		}
	}
	return t.scopeAttrs(attrs), nil
}

// GetKeyByID retrieves a key of this tenant using the unified Key ID format.
// Over a composite backend it shares the composite's by-ID lookup with this
// tenant applied, so it returns the same key type as the composite's
// GetKeyByID (a software key keeps its concrete private key).
func (t *TenantScopedBackend) GetKeyByID(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	if cb, ok := t.base.(*compositeBackend); ok {
		return cb.getKeyByID(ctx, keyID, t.scopeAttrs)
	}
	attrs, err := t.parseKeyID(keyID)
	if err != nil {
		return nil, err
	}
	key, err := t.base.GetKey(ctx, attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "retrieve", KeyID: keyID, Err: err}
	}
	return key, nil
}

// GetSignerByID retrieves a crypto.Signer for a key of this tenant using the
// unified Key ID format.
func (t *TenantScopedBackend) GetSignerByID(ctx context.Context, keyID string) (crypto.Signer, error) {
	attrs, err := t.parseKeyID(keyID)
	if err != nil {
		return nil, err
	}
	signer, err := t.base.Signer(ctx, attrs)
	if err != nil {
		return nil, &ErrCryptoOperation{Operation: "signer", KeyID: keyID, Err: err}
	}
	return signer, nil
}

// GetDecrypterByID retrieves a crypto.Decrypter for a key of this tenant
// using the unified Key ID format.
func (t *TenantScopedBackend) GetDecrypterByID(ctx context.Context, keyID string) (crypto.Decrypter, error) {
	attrs, err := t.parseKeyID(keyID)
	if err != nil {
		return nil, err
	}
	decrypter, err := t.base.Decrypter(ctx, attrs)
	if err != nil {
		return nil, &ErrCryptoOperation{Operation: "decrypter", KeyID: keyID, Err: err}
	}
	return decrypter, nil
}

// ========================================================================
// Sealing Operations
// ========================================================================

// TenantBoundSealer is implemented by a key provider that can report whether
// the objects it seals are bound to the tenant that sealed them.
type TenantBoundSealer interface {
	// TenantBoundSealing reports whether a sealed object can be unsealed
	// only in the tenant that sealed it.
	TenantBoundSealing() bool
}

// sealBound refuses a base backend whose sealing is not bound to a key.
//
// Every key-based sealer (software, PKCS#11, the cloud KMSs) derives or
// resolves its sealing key from KeyAttributes, so stamping this tenant on the
// attributes confines a blob to the tenant that sealed it. TPM 2.0 sealing is
// different: without TPM scopes the blob is a keyed-hash object under the
// platform storage root, and it unseals for anyone who presents it, whatever
// key they name. Passing that through a tenant view would let one tenant
// unseal another's blob, so the view refuses it instead (go-xkms#1228). A TPM
// backend with TPM scopes (pkg/tpmpolicy) seals each tenant's objects under
// that tenant's own storage parent, which no other tenant can authorize, and
// reports so through TenantBoundSealer.
// sealNamed refuses a tenant seal or unseal that names no object on a
// TPM2 base: without KeyAttributes the TPM seals under its own defaults,
// the system scope's Platform SRK and key store, so the call would leave
// the tenant.
func (t *TenantScopedBackend) sealNamed() error {
	if t.base.Type() == types.StoreTPM2 {
		return &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "a tenant-scoped TPM seal or unseal names its object in KeyAttributes"}
	}
	return nil
}

func (t *TenantScopedBackend) sealBound() error {
	if bound, ok := t.base.KeyProvider().(TenantBoundSealer); ok && bound.TenantBoundSealing() {
		return nil
	}
	if t.base.Type() == types.StoreTPM2 {
		return &ErrBackendUnsupported{
			Sentinel: ErrSealingNotSupported,
			Backend:  string(types.StoreTPM2),
			Detail:   "a tenant-scoped caller cannot seal or unseal on this backend",
			Cause:    ErrSealNotTenantBound,
		}
	}
	return nil
}

// Seal encrypts data under a key of this tenant. The sealing key's
// attributes are stamped with the tenant exactly as every key operation's
// are, so the key the base backend loads -- and, for a key-derived sealer,
// the key it derives -- is this tenant's and no other's.
func (t *TenantScopedBackend) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	if err := t.sealBound(); err != nil {
		return nil, err
	}
	if opts == nil || opts.KeyAttributes == nil {
		if err := t.sealNamed(); err != nil {
			return nil, err
		}
	}
	if opts == nil {
		return t.base.Seal(ctx, data, nil)
	}
	scoped := *opts
	scoped.KeyAttributes = t.scopeAttrs(opts.KeyAttributes)
	return t.base.Seal(ctx, data, &scoped)
}

// Unseal decrypts data previously sealed under a key of this tenant. The
// key is resolved within this tenant as Seal resolves it, so a blob sealed
// under another tenant's key does not unseal here.
func (t *TenantScopedBackend) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	if err := t.sealBound(); err != nil {
		return nil, err
	}
	if opts == nil || opts.KeyAttributes == nil {
		if err := t.sealNamed(); err != nil {
			return nil, err
		}
	}
	if opts == nil {
		return t.base.Unseal(ctx, sealed, nil)
	}
	scoped := *opts
	scoped.KeyAttributes = t.scopeAttrs(opts.KeyAttributes)
	return t.base.Unseal(ctx, sealed, &scoped)
}

// CanSeal returns true if the underlying backend supports sealing.
func (t *TenantScopedBackend) CanSeal() bool {
	return t.base.CanSeal()
}

// ========================================================================
// Import/Export Operations
// ========================================================================
//
// These methods make the tenant wrapper offer the import/export capability
// itself, so the one operation that takes key material from outside is scoped
// exactly like every other key operation. Before them the capability was only
// reachable through KeyProvider(), which returns the base provider and
// discards the wrapper — a tenant's import landed on the untenanted
// identifier, could silently collide with an untenanted key of the same name,
// and was invisible to the importing tenant's own ListKeys (go-xkms#163).

// importer returns the base backend's import capability, or the typed
// refusal when the base's key provider does not implement
// backend.ImportBackend.
func (t *TenantScopedBackend) importer() (keyImporter, error) {
	importer, ok := importBackendFor(t.base)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrImportExportNotSupported,
			Detail:   "tenant-scoped base backend does not support import operations",
		}
	}
	return importer, nil
}

// exporter returns the base backend's export capability, or the typed
// refusal when the base's key provider does not implement
// backend.ExportBackend.
func (t *TenantScopedBackend) exporter() (keyExporter, error) {
	exporter, ok := exportBackendFor(t.base)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrImportExportNotSupported,
			Detail:   "tenant-scoped base backend does not support export operations",
		}
	}
	return exporter, nil
}

// GetImportParameters retrieves import parameters for a key scoped to this
// tenant.
func (t *TenantScopedBackend) GetImportParameters(ctx context.Context, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.ImportParameters, error) {
	importer, err := t.importer()
	if err != nil {
		return nil, err
	}
	return importer.GetImportParameters(ctx, t.scopeAttrs(attrs), algorithm)
}

// WrapKey wraps key material for secure transport. The material carries no
// key attributes, so there is nothing to scope; the call still routes through
// the capability so a scoped backend answers it the same way an unscoped one
// does.
func (t *TenantScopedBackend) WrapKey(ctx context.Context, keyMaterial []byte, params *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	importer, err := t.importer()
	if err != nil {
		return nil, err
	}
	return importer.WrapKey(ctx, keyMaterial, params)
}

// UnwrapKey unwraps key material previously wrapped with WrapKey. As with
// WrapKey there are no key attributes to scope.
func (t *TenantScopedBackend) UnwrapKey(ctx context.Context, wrapped *backend.WrappedKeyMaterial, params *backend.ImportParameters) ([]byte, error) {
	importer, err := t.importer()
	if err != nil {
		return nil, err
	}
	return importer.UnwrapKey(ctx, wrapped, params)
}

// ImportKey imports externally generated key material scoped to this tenant.
// The stamped TenantID reaches the stored identifier and the key's metadata
// record, so the import is visible to — and only to — the tenant that made it.
func (t *TenantScopedBackend) ImportKey(ctx context.Context, attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
	importer, err := t.importer()
	if err != nil {
		return err
	}
	return importer.ImportKey(ctx, t.scopeAttrs(attrs), wrapped)
}

// ExportKey exports a key in wrapped form, scoped to this tenant.
func (t *TenantScopedBackend) ExportKey(ctx context.Context, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.WrappedKeyMaterial, error) {
	exporter, err := t.exporter()
	if err != nil {
		return nil, err
	}
	return exporter.ExportKey(ctx, t.scopeAttrs(attrs), algorithm)
}

// ExportKeyTo exports a key wrapped for a destination's own import
// parameters, scoped to this tenant.
func (t *TenantScopedBackend) ExportKeyTo(ctx context.Context, attrs *types.KeyAttributes, dstParams *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	exporter, err := t.exporter()
	if err != nil {
		return nil, err
	}
	return exporter.ExportKeyTo(ctx, t.scopeAttrs(attrs), dstParams)
}

// ExportKeyMaterial returns raw key material for an extractable symmetric key
// scoped to this tenant.
func (t *TenantScopedBackend) ExportKeyMaterial(ctx context.Context, attrs *types.KeyAttributes) ([]byte, error) {
	exporter, err := t.exporter()
	if err != nil {
		return nil, err
	}
	return exporter.ExportKeyMaterial(ctx, t.scopeAttrs(attrs))
}

// ========================================================================
// Lifecycle
// ========================================================================

// Type returns the base backend's store type. It reaches Type() without
// unwrapping to KeyProvider(), so asking a tenant-scoped view what kind of
// backend it is does not require discarding the tenant scope to get the
// answer (go-xkms#163, go-xkms#312).
func (t *TenantScopedBackend) Type() types.StoreType {
	return t.base.Type()
}

// KeyProvider returns the underlying key provider.
func (t *TenantScopedBackend) KeyProvider() types.KeyProvider {
	return t.base.KeyProvider()
}

// CertStorage returns the underlying certificate storage adapter.
func (t *TenantScopedBackend) CertStorage() certstore.CertificateStorageAdapter {
	return t.base.CertStorage()
}

// SignerStore returns the base backend's signer store wrapped in a
// tenant-scoped view. store.SignerStore keys every record -- crypto.Signer
// material and persisted signatures alike -- off KeyAttributes.CN (and
// BlobCN for signatures), never off KeyAttributes.TenantID, so the usual
// TenantID stamp scopeAttrs applies elsewhere does not by itself separate
// tenants here. tenantScopedSignerStore closes that gap the same way
// scopeCertKeyID does for certificates: by folding the tenant ID into the
// string identifier the base store actually keys its records by.
func (t *TenantScopedBackend) SignerStore() store.SignerStorer {
	base := t.base.SignerStore()
	if base == nil {
		return nil
	}
	return &tenantScopedSignerStore{base: base, tenantID: t.tenantID}
}

// tenantScopedSignerStore scopes a store.SignerStorer to one tenant by
// prefixing the signing key's CN with "{tenantID}/", exactly as
// scopeCertKeyID prefixes a certificate's key ID. Every record the base
// store computes -- crypto.Signer material via Get/Save/Delete, and
// signature records via SaveSignature/GetSignature/Checksum -- derives its
// storage key from this CN (see store.signatureKey), so the prefix alone is
// what keeps two tenants' identically-named keys and identical BlobCNs from
// colliding.
type tenantScopedSignerStore struct {
	base     store.SignerStorer
	tenantID string
}

// Verify interface compliance at compile time.
var _ store.SignerStorer = (*tenantScopedSignerStore)(nil)

// scopeAttrs returns a copy of attrs with CN prefixed by the tenant
// namespace and TenantID set, mirroring TenantScopedBackend.scopeAttrs. A
// nil attrs stays nil, so callers that pass nil (an already-invalid
// argument the base store rejects with its own typed error) see that same
// rejection rather than a nil-pointer panic here.
func (s *tenantScopedSignerStore) scopeAttrs(attrs *types.KeyAttributes) *types.KeyAttributes {
	if attrs == nil {
		return nil
	}
	scoped := *attrs
	scoped.TenantID = s.tenantID
	scoped.CN = s.tenantID + "/" + attrs.CN
	return &scoped
}

// scopeSignerOpts returns a copy of opts with KeyAttributes tenant-scoped.
// A nil opts stays nil for the same reason scopeAttrs preserves a nil attrs.
func (s *tenantScopedSignerStore) scopeSignerOpts(opts *store.SignerOpts) *store.SignerOpts {
	if opts == nil {
		return nil
	}
	scoped := *opts
	scoped.KeyAttributes = s.scopeAttrs(opts.KeyAttributes)
	return &scoped
}

// Get retrieves a crypto.Signer scoped to this tenant.
func (s *tenantScopedSignerStore) Get(attrs *types.KeyAttributes) (interface{}, error) {
	return s.base.Get(s.scopeAttrs(attrs))
}

// Save stores a crypto.Signer scoped to this tenant.
func (s *tenantScopedSignerStore) Save(attrs *types.KeyAttributes, signer interface{}) error {
	return s.base.Save(s.scopeAttrs(attrs), signer)
}

// Delete removes a crypto.Signer scoped to this tenant.
func (s *tenantScopedSignerStore) Delete(attrs *types.KeyAttributes) error {
	return s.base.Delete(s.scopeAttrs(attrs))
}

// SaveSignature persists a signature/digest record scoped to this tenant.
func (s *tenantScopedSignerStore) SaveSignature(opts *store.SignerOpts, signature, digest []byte) error {
	return s.base.SaveSignature(s.scopeSignerOpts(opts), signature, digest)
}

// GetSignature retrieves a signature/digest record scoped to this tenant.
func (s *tenantScopedSignerStore) GetSignature(opts *store.SignerOpts) (digest, signature []byte, err error) {
	return s.base.GetSignature(s.scopeSignerOpts(opts))
}

// Checksum implements types.ChecksumProvider, scoped to this tenant, so a
// types.SimpleVerifier performing IntegrityCheck against a tenant-scoped
// backend's SignerStore only ever sees that tenant's own record for a given
// KeyAttributes.CN and BlobCN.
func (s *tenantScopedSignerStore) Checksum(opts *types.VerifyOpts) ([]byte, error) {
	if opts == nil {
		return s.base.Checksum(opts)
	}
	scoped := *opts
	scoped.KeyAttributes = s.scopeAttrs(opts.KeyAttributes)
	return s.base.Checksum(&scoped)
}

// Close delegates to the underlying backend.
// The TenantScopedBackend does not own the underlying backend, so Close is
// a pass-through that allows callers to release resources when needed.
func (t *TenantScopedBackend) Close() error {
	return t.base.Close()
}

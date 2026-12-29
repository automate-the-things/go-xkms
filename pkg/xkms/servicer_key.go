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
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/validation"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// unwrapSymmetricAlgorithms maps the requested symmetric key size in bits to
// the symmetric algorithm used for a key created by UnwrapKeyByID. A zero size
// selects the AES-256-GCM default.
var unwrapSymmetricAlgorithms = map[int]types.SymmetricAlgorithm{
	0:   types.SymmetricAES256GCM,
	128: types.SymmetricAES128GCM,
	192: types.SymmetricAES192GCM,
	256: types.SymmetricAES256GCM,
}

// =========================================================================
// KeyServicer Implementation
// =========================================================================

// GenerateKey generates a new cryptographic key based on the request parameters.
// It resolves the backend, constructs key attributes from the request, and
// delegates to the appropriate generation method (RSA, ECDSA, Ed25519, or symmetric).
func (s *XKMSService) GenerateKey(ctx context.Context, req *transport.GenerateKeyRequest) (resp *transport.GenerateKeyResponse, err error) {
	if err := requireIdentity(ctx, "generate key"); err != nil {
		return nil, err
	}
	start := time.Now()
	backendName, metricsBackend := "", ""
	if req != nil {
		backendName, metricsBackend = s.operationBackend(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpGenerate, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilConfig
	}
	if req.KeyID == "" {
		return nil, ErrInvalidKeyID
	}
	if req.Algorithm == "" {
		return nil, ErrMissingAlgorithm
	}

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	b, err := s.resolveTenantBackend(backendName, scopedTenant)
	if err != nil {
		return nil, err
	}

	attrs, err := buildKeyAttributes(req, backendName, b.Type())
	if err != nil {
		return nil, err
	}
	if err := s.permitKeyCreation(ctx, b, attrs); err != nil {
		return nil, err
	}
	if err := s.refuseRotatedKeyID(ctx, scopedTenant, backendName, req.KeyID); err != nil {
		return nil, err
	}

	done, err := s.reserveKey(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	privKey, err := generateKeyWithAttributes(ctx, b, backendName, attrs)
	if err != nil {
		return nil, err
	}

	incrementKeysTotal(backendName)

	resp = &transport.GenerateKeyResponse{
		KeyID:   req.KeyID,
		KeyType: req.KeyType,
	}
	// A symmetric key has no public half to report.
	if privKey == nil {
		return resp, nil
	}
	pubPEM, err := pubKeyPEM(privKey)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "encode public key", Err: err}
	}
	resp.PublicKeyPEM = pubPEM
	return resp, nil
}

// generateKeyWithAttributes generates the key attrs describes in b, the view
// of the backend registered as backendName: a symmetric key when attrs names
// a symmetric algorithm, which returns a nil private key, and otherwise an
// RSA, ECDSA or Ed25519 key pair. GenerateKey and RotateKey both generate
// through it, so a key's later versions are made exactly as its first was.
//
// A symmetric key is generated through the backend's key provider, which a
// tenant view does not wrap, so the view's tenant is stamped on the
// attributes here: without it a tenant's symmetric key was stored as a
// system key, invisible to the tenant that created it.
func generateKeyWithAttributes(ctx context.Context, b Backend, backendName string, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if err := refuseWrappingKey(attrs); err != nil {
		return nil, err
	}
	if attrs.SymmetricAlgorithm != "" {
		if scoped, ok := b.(*TenantScopedBackend); ok {
			attrs.TenantID = scoped.tenantID
		}
		symProvider, ok := b.KeyProvider().(types.SymmetricKeyProvider)
		if !ok {
			return nil, &ErrBackendUnsupported{
				Sentinel: ErrOperationNotSupported,
				Backend:  backendName,
				Detail:   "does not support symmetric key generation",
			}
		}
		if _, err := symProvider.GenerateSymmetricKey(ctx, attrs); err != nil {
			if errors.Is(err, ErrKeyAlreadyExists) {
				return nil, &KeyExistsError{KeyID: attrs.CN}
			}
			return nil, &ErrOperationWrap{Sentinel: ErrOperationFailed, Err: err}
		}
		return nil, nil
	}

	var (
		privKey crypto.PrivateKey
		err     error
	)
	switch attrs.KeyAlgorithm {
	case x509.RSA:
		privKey, err = b.GenerateRSA(ctx, attrs)
	case x509.ECDSA:
		privKey, err = b.GenerateECDSA(ctx, attrs)
	case x509.Ed25519:
		privKey, err = b.GenerateEd25519(ctx, attrs)
	default:
		return nil, &ErrValidation{Sentinel: ErrUnsupportedKeyAlgorithm, Detail: attrs.KeyAlgorithm.String()}
	}
	// A taken name -- a live key or one pending deletion until purge -- is a
	// conflict the caller can act on, not an operation failure.
	if errors.Is(err, ErrKeyAlreadyExists) {
		return nil, &KeyExistsError{KeyID: attrs.CN}
	}
	if err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrOperationFailed, Err: err}
	}
	return privKey, nil
}

// ListKeys lists all keys in the specified backend, or across all backends
// if the backend name is empty.
//
// The listing is confined to the caller's tenant, taken from the
// authenticated identity on ctx (scopedTenantIDFromContext): a tenant sees its
// own keys and nothing else, and the page total counts only those. A
// platform-scoped caller -- no identity, or the reserved system tenant --
// sees every key, as tenantScopes defines. The REST and gRPC transports used
// to list the unscoped backend themselves, so any tenant could enumerate
// every other tenant's keys (go-xkms#1218).
//
// The list options are honoured: the response carries the requested page and
// the pagination metadata describing it. They used to be accepted and ignored,
// so every caller that asked for a page received the entire key list with a
// zero-valued PageResponse claiming it was page 0 of 0 -- which for a token
// holding thousands of keys is both the wrong answer and the expensive one.
//
// Each key on the returned page carries its public key when the backend can
// produce one. The public keys are resolved after pagination, so a caller
// asking for one page does not pay for reading every key in the backend.
//
// When no options are given the full list is returned, as before.
func (s *XKMSService) ListKeys(ctx context.Context, backendName string, opts ...transport.ListOption) (resp *transport.ListKeysResponse, err error) {
	start := time.Now()
	metricsBackend := backendName
	if metricsBackend == "" {
		metricsBackend = metricsAllBackends
	}
	defer func() { recordServiceOp(metrics.OpList, metricsBackend, start, err) }()

	tenantID, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	var listed []pagedKey

	if backendName != "" {
		if err := validation.ValidateBackendName(backendName); err != nil {
			return nil, &ErrBackendNameValidation{Err: err}
		}
		base, ok := s.backends[backendName]
		if !ok {
			return nil, &ErrBackendLookup{Sentinel: ErrBackendNotFound, Name: validation.SanitizeForLog(backendName)}
		}
		b, err := ScopeBackendToTenant(base, tenantID)
		if err != nil {
			return nil, err
		}
		keys, err := b.ListKeys(ctx)
		if err != nil {
			return nil, &ErrOperationWrap{Sentinel: ErrOperationFailed, Err: err}
		}
		if listed, err = s.appendPagedKeys(ctx, listed, b, backendName, keys); err != nil {
			return nil, err
		}
	} else {
		// Backends are visited in name order. Ranging the map directly gave a
		// different concatenation on each call, and a page boundary drawn
		// across an order that changes between requests silently skips and
		// repeats keys as the caller walks the pages.
		names := make([]string, 0, len(s.backends))
		for name := range s.backends {
			names = append(names, name)
		}
		sort.Strings(names)

		for _, name := range names {
			b, err := ScopeBackendToTenant(s.backends[name], tenantID)
			if err != nil {
				return nil, err
			}
			keys, err := b.ListKeys(ctx)
			if err != nil {
				continue
			}
			if listed, err = s.appendPagedKeys(ctx, listed, b, name, keys); err != nil {
				return nil, err
			}
		}
	}

	page, pagination := transport.ApplyPagination(listed, transport.BuildPageRequest(opts...))

	infos := make([]transport.KeyInfo, 0, len(page))
	for _, key := range page {
		info := keyInfoFromAttrs(key.attrs, key.backendName)
		info.KeyID = key.keyID
		info.KeyVersion = key.version
		if key.current {
			info.PublicKeyPEM = publicKeyPEMOf(ctx, key.backend, key.attrs)
		}
		infos = append(infos, info)
	}

	return &transport.ListKeysResponse{Keys: infos, PageResponse: pagination}, nil
}

// pagedKey is one key ListKeys found, with the tenant-scoped backend and the
// backend name it was listed from, kept together so the page can be
// paginated before any public key is read.
type pagedKey struct {
	// attrs are the attributes of the key's current version, or of another
	// of its versions when the current one's backend key is missing.
	attrs       *types.KeyAttributes
	backend     Backend
	backendName string

	// keyID is the key's ID; a version's backend name is never listed.
	keyID string

	// version is the key's current version.
	version uint32

	// current reports whether attrs are the current version's, so the
	// listing reports its public key.
	current bool
}

// keyGroup identifies one key in a backend listing: a key ID is unique only
// within its tenant.
type keyGroup struct {
	tenant string
	keyID  string
}

// appendPagedKeys appends every key in keys, as listed from b under name, to
// listed -- once per key, however many versions it has. A version's backend
// key ("K--v2") is folded into its key K and never listed on its own, and the
// key is described by its current version. A secret key whose name a key pair
// has is not listed (see keyNameHolders).
func (s *XKMSService) appendPagedKeys(ctx context.Context, listed []pagedKey, b Backend, name string, keys []*types.KeyAttributes) ([]pagedKey, error) {
	var order []keyGroup
	groups := make(map[keyGroup]map[uint32]*types.KeyAttributes)
	for _, attrs := range keyNameHolders(keys) {
		keyID, n, ok := keyversion.Parse(attrs.CN)
		if !ok {
			keyID, n = attrs.CN, 1
		}
		id := keyGroup{tenant: recordTenant(attrs.TenantID), keyID: keyID}
		if _, seen := groups[id]; !seen {
			groups[id] = make(map[uint32]*types.KeyAttributes)
			order = append(order, id)
		}
		groups[id][n] = attrs
	}

	store := s.keyVersions.load()
	for _, id := range order {
		present := groups[id]
		current := uint32(1)
		// Only a rotated key has a record, and only a rotated key has a
		// version after the first; an unrotated key costs no store read.
		if len(present) > 1 || present[1] == nil {
			if store != nil {
				rec, _, err := store.Load(ctx, id.tenant, name, id.keyID)
				if err != nil {
					return nil, err
				}
				current = rec.Current
			}
		}
		attrs, isCurrent := present[current]
		if !isCurrent {
			attrs = present[slices.Max(slices.Collect(maps.Keys(present)))]
		}
		listed = append(listed, pagedKey{
			attrs:       attrs,
			backend:     b,
			backendName: name,
			keyID:       id.keyID,
			version:     current,
			current:     isCurrent,
		})
	}
	return listed, nil
}

// publicKeyPEMOf returns attrs' public key, PEM-encoded, or "" when the key
// has none to report. A symmetric key has no public half, and a backend that
// cannot hand out a key's handle leaves the listing without it rather than
// failing the whole listing; the field is informational on every transport.
func publicKeyPEMOf(ctx context.Context, b Backend, attrs *types.KeyAttributes) string {
	// versionPublicKey falls back to the backend's signer or decrypter when
	// GetKey returns no private key, as the cloud KMS backends do for a
	// non-extractable key, so such a key still lists its public key.
	pub, err := versionPublicKey(ctx, b, attrs)
	if err != nil {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// GetKey retrieves key information for a specific key in a backend.
//
// The lookup is confined to the caller's tenant, taken from the authenticated
// identity on ctx exactly as ListKeys takes it. Another tenant's key is not
// found -- the same ErrKeyNotFound a key no tenant holds produces -- so the
// answer does not reveal that the key exists (go-xkms#1218).
//
// The key is described by its current version, whose number KeyVersion
// reports and whose public key PublicKeyPEM carries; ListKeyVersions reports
// every version's public key.
//
// GetKey is not admitted through the key's policy: it releases no key
// material and performs no operation with the key, and an operator needs a
// revoked or disabled key's description to manage it, so it stays readable.
func (s *XKMSService) GetKey(ctx context.Context, backendName, keyID string) (resp *transport.GetKeyResponse, err error) {
	if err := requireIdentity(ctx, "get key"); err != nil {
		return nil, err
	}
	start := time.Now()
	metricsBackend := s.metricsBackendName(backendName)
	defer func() { recordServiceOp(metrics.OpGet, metricsBackend, start, err) }()

	if keyID == "" {
		return nil, ErrInvalidKeyID
	}

	k, err := s.resolveKeyIn(ctx, backendName, keyID)
	if err != nil {
		return nil, err
	}
	cur, err := k.current()
	if err != nil {
		return nil, err
	}

	info := keyInfoFromAttrs(cur.attrs, k.backendName)
	info.KeyID = k.keyID
	info.KeyVersion = cur.number
	return &transport.GetKeyResponse{
		KeyInfo:      info,
		PublicKeyPEM: publicKeyPEMOf(ctx, k.backend, cur.attrs),
	}, nil
}

// DeleteKey schedules the deletion of a key from the specified backend.
//
// The lookup is confined to the caller's tenant, taken from the authenticated
// identity on ctx exactly as ListKeys takes it, so a tenant can delete only
// its own keys; another tenant's key is ErrKeyNotFound, indistinguishable
// from a key no tenant holds (go-xkms#1218).
//
// The key is not deleted at once: it goes pending deletion for the default
// window (keypolicy.DefaultDeletionWindow) and is refused every use; the
// purge deletes every version, and its version record with them, once the
// window has passed. Without a key-policy store DeleteKey is refused and the
// key is kept.
func (s *XKMSService) DeleteKey(ctx context.Context, backendName, keyID string) (err error) {
	if err := requireIdentity(ctx, "delete key"); err != nil {
		return err
	}
	start := time.Now()
	metricsBackend := s.metricsBackendName(backendName)
	defer func() { recordServiceOp(metrics.OpDelete, metricsBackend, start, err) }()

	if keyID == "" {
		return ErrInvalidKeyID
	}

	// The key waits out the default deletion window; without a policy store it is refused.
	_, err = s.scheduleKeyDeletionIn(ctx, backendName, keyID, 0)
	return err
}

// ImportKey imports externally generated key material into a backend using
// the BYOK (Bring Your Own Key) protocol.
func (s *XKMSService) ImportKey(ctx context.Context, req *transport.ImportKeyRequest) (resp *transport.ImportKeyResponse, err error) {
	if err := requireIdentity(ctx, "import key"); err != nil {
		return nil, err
	}
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpImport, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilConfig
	}
	if req.KeyID == "" {
		return nil, ErrInvalidKeyID
	}
	if err := refuseReservedKey(req.KeyID); err != nil {
		return nil, err
	}

	backendName := req.Backend
	if backendName == "" {
		backendName = s.defaultBackendName()
	}

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	b, err := s.resolveTenantBackend(backendName, scopedTenant)
	if err != nil {
		return nil, err
	}

	importer, ok := importBackendFor(b)
	if !ok {
		return nil, unsupportedHalf(backendName, backend.ErrImportNotSupported)
	}

	attrs, err := buildImportKeyAttributes(req, backendName, b.Type())
	if err != nil {
		return nil, err
	}
	if err := refuseWrappingKey(attrs); err != nil {
		return nil, err
	}
	if err := s.refuseRotatedKeyID(ctx, scopedTenant, backendName, req.KeyID); err != nil {
		return nil, err
	}

	wrapped := &backend.WrappedKeyMaterial{
		WrappedKey:  req.WrappedKeyMaterial,
		Algorithm:   backend.WrappingAlgorithm(req.Algorithm),
		ImportToken: req.ImportToken,
		Metadata:    req.Metadata,
	}

	done, err := s.reserveKey(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if err = importer.ImportKey(ctx, attrs, wrapped); err != nil {
		return nil, importInputError(err)
	}

	incrementKeysTotal(backendName)

	resp = &transport.ImportKeyResponse{
		Success: true,
		KeyID:   req.KeyID,
	}

	// Best-effort: attach the public key PEM for asymmetric imports, mirroring
	// GenerateKey's response. Symmetric material has no public key to report,
	// and a transport whose wire response carries no such field (gRPC) simply
	// ignores it.
	if !attrs.IsSymmetric() {
		if privKey, keyErr := b.GetKey(ctx, attrs); keyErr == nil {
			if pubPEM, pemErr := pubKeyPEM(privKey); pemErr == nil {
				resp.PublicKeyPEM = pubPEM
			}
		}
	}

	return resp, nil
}

// ExportKey exports a key in wrapped form for secure transport. It exports
// the key's current version.
func (s *XKMSService) ExportKey(ctx context.Context, req *transport.ExportKeyRequest) (resp *transport.ExportKeyResponse, err error) {
	if err := requireIdentity(ctx, "export key"); err != nil {
		return nil, err
	}
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpExport, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilConfig
	}
	if req.KeyID == "" {
		return nil, ErrInvalidKeyID
	}

	backendName := req.Backend
	if backendName == "" {
		backendName = s.defaultBackendName()
	}

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	b, err := s.resolveTenantBackend(backendName, scopedTenant)
	if err != nil {
		return nil, err
	}

	exporter, ok := exportBackendFor(b)
	if !ok {
		return nil, unsupportedHalf(backendName, backend.ErrExportNotSupported)
	}

	k, err := s.resolveKey(ctx, b, backendName, req.KeyID)
	if err != nil {
		return nil, err
	}
	// The version exported is the one selected under the gate, so a rotation
	// between resolution and admission exports, and audits, the new version.
	// The export runs inside the audited decision: the version's material
	// is resolved there and the backend decides whether the key is
	// exportable, so a missing version or the backend's refusal is one
	// denial, never an allow. The wrapped material is discarded when the
	// event cannot be written.
	algorithm := backend.WrappingAlgorithm(req.Algorithm)
	err = s.admitKeyRun(ctx, k, keypolicy.OpExportKey, keyUse{inDecision: true}, func() (string, error) {
		cur, err := k.current()
		if err != nil {
			return "", err
		}
		used := keyVersionList(cur.number)
		wrapped, err := exporter.ExportKey(ctx, cur.attrs, algorithm)
		if err != nil {
			return used, &ErrOperationWrap{Sentinel: ErrOperationFailed, Err: err}
		}
		// The import token names the wrapping key the backend wrapped under,
		// and the metadata describes the blob; both travel with it to
		// ImportKey. A response that dropped them returned material nothing
		// could import.
		resp = &transport.ExportKeyResponse{
			KeyID:              req.KeyID,
			WrappedKeyMaterial: wrapped.WrappedKey,
			Algorithm:          string(wrapped.Algorithm),
			ImportToken:        wrapped.ImportToken,
			Metadata:           wrapped.Metadata,
		}
		return used, nil
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// RotateKey creates the key's next version and makes it current.
//
// The new version is a new backend key, "K--v<n>", generated with the
// current version's algorithm and attributes -- on a TPM2 backend in the same
// tenant scope and bound to the same TPM policy -- so rotation never
// replaces key material in place, on any backend. Every earlier version stays
// enabled: signatures and ciphertext it produced still verify and decrypt,
// and sign and encrypt move to the new version at once. Disable or retire an
// old version with DisableKeyVersion or RetireKeyVersion.
//
// It needs the key-version store (SetKeyVersionStore); without one it returns
// ErrKeyVersionsNotConfigured.
func (s *XKMSService) RotateKey(ctx context.Context, req *transport.RotateKeyRequest) (resp *transport.RotateKeyResponse, err error) {
	if err := requireIdentity(ctx, "rotate key"); err != nil {
		return nil, err
	}
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpRotate, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilConfig
	}
	if req.KeyID == "" {
		return nil, ErrInvalidKeyID
	}

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	b, backendName, err := s.resolveTenantBackendWithName(req.Backend, scopedTenant)
	if err != nil {
		return nil, err
	}
	// A rotation creates a new version of the key's algorithm: it is new
	// use, refused as GenerateKey refuses a key the policies allow none of
	// the names of.
	if err := s.permitKeyRotation(ctx, b, backendName, req.KeyID); err != nil {
		return nil, err
	}

	// A certificate stays on the version it certifies, so the caller is told
	// to re-issue it. The certificates are read before the rotation, so a
	// failure to read them leaves the key unrotated.
	certified, err := certifiedKeys(ctx, b)
	if err != nil {
		return nil, err
	}
	rotated, err := s.rotateKey(ctx, b, backendName, req.KeyID, nil)
	if err != nil {
		return nil, err
	}
	_, reissue := certified[req.KeyID]

	resp = &transport.RotateKeyResponse{
		Success:                    true,
		KeyID:                      req.KeyID,
		KeyType:                    rotated.attrs.KeyType.String(),
		KeyVersion:                 rotated.version,
		CertificateReissueRequired: reissue,
	}
	// A rotated symmetric key has no public half to report.
	if rotated.key != nil {
		pemStr, pemErr := pubKeyPEM(rotated.key)
		if pemErr != nil {
			return nil, &ErrKeyOperation{Operation: "encode public key", KeyID: req.KeyID, Err: pemErr}
		}
		resp.PublicKeyPEM = pemStr
	}
	return resp, nil
}

// permitKeyRotation refuses the rotation of a key the caller's policies
// would refuse to create (permitKeyCreation), judged on its current
// version, before any version is made. An asymmetric version is judged by
// the algorithm parameters of its public key, the ones the next version is
// made with (nextVersionAttributes), not by the listing, which on several
// backends reports a default size or curve. With no policy store wired
// there is nothing to judge and the key is not read.
func (s *XKMSService) permitKeyRotation(ctx context.Context, b Backend, backendName, keyID string) error {
	if store, err := s.cryptoPolicyState(); err == nil && store == nil {
		return nil
	}
	k, err := s.resolveKey(ctx, b, backendName, keyID)
	if err != nil {
		return err
	}
	cur, err := k.current()
	if err != nil {
		return err
	}
	judged := cur.attrs
	if cur.attrs != nil && !cur.attrs.IsSymmetric() && checkRotatable(cur.attrs) == nil {
		measured := *cur.attrs
		if err := applyPublicKeyAlgorithm(ctx, b, cur.attrs, &measured); err != nil {
			return err
		}
		judged = &measured
	}
	return s.permitKeyCreation(ctx, b, judged)
}

// GetImportParameters retrieves the parameters needed to import a key into a backend.
func (s *XKMSService) GetImportParameters(ctx context.Context, req *transport.GetImportParametersRequest) (resp *transport.GetImportParametersResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpGetImportParameters, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilConfig
	}

	backendName := req.Backend
	if backendName == "" {
		backendName = s.defaultBackendName()
	}

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	b, err := s.resolveTenantBackend(backendName, scopedTenant)
	if err != nil {
		return nil, err
	}

	importer, ok := importBackendFor(b)
	if !ok {
		return nil, unsupportedHalf(backendName, backend.ErrImportNotSupported)
	}

	// The request's key template decides which kind of key the ceremony is
	// for, and the backend answers with a matching KeySpec -- "RSA_2048",
	// "AES_256" -- which an AWS-KMS-style import then carries back into
	// WrapKey. Only the common name used to be passed, so every ceremony was
	// negotiated for a key of unknown kind however precisely the caller had
	// described it. The template is optional here because a caller that has
	// not chosen a key kind yet can still ask for a wrapping key.
	attrs := &types.KeyAttributes{
		CN:        req.KeyID,
		Backend:   backendName,
		StoreType: b.Type(),
	}
	if req.KeyType != "" {
		if err := applyKeyTemplate(attrs, "key type", req.KeyType, req.KeySize, req.Curve); err != nil {
			return nil, err
		}
	}

	algorithm := backend.WrappingAlgorithm(req.Algorithm)
	params, err := importer.GetImportParameters(ctx, attrs, algorithm)
	if err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrOperationFailed, Err: err}
	}

	// Marshal the wrapping public key to DER
	wrappingPubKeyBytes, err := x509.MarshalPKIXPublicKey(params.WrappingPublicKey)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "marshal wrapping public key", Err: err}
	}

	resp = &transport.GetImportParametersResponse{
		WrappingPublicKey: wrappingPubKeyBytes,
		ImportToken:       params.ImportToken,
		Algorithm:         string(params.Algorithm),
		KeySpec:           params.KeySpec,
	}

	if params.ExpiresAt != nil {
		resp.ExpiresAt = params.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z")
	}

	return resp, nil
}

// CopyKey copies a key from one backend to another using secure key wrapping.
//
// The operation is metered under the destination backend: that is where the
// copy's effect lands (a new key is imported there), matching how
// GenerateKey/ImportKey meter and increment the keys-total gauge for the
// backend they write to. The source backend's own operations (export,
// lookup) are not separately metered here.
func (s *XKMSService) CopyKey(ctx context.Context, req *transport.CopyKeyRequest) (resp *transport.CopyKeyResponse, err error) {
	if err := requireIdentity(ctx, "copy key"); err != nil {
		return nil, err
	}
	start := time.Now()
	destBackend, metricsBackend := "", ""
	if req != nil {
		destBackend, metricsBackend = s.operationBackend(req.DestBackend)
	}
	defer func() { recordServiceOp(metrics.OpCopyKey, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilConfig
	}
	if req.SourceKeyID == "" || req.DestKeyID == "" {
		return nil, ErrInvalidKeyID
	}
	if err := refuseReservedKey(req.DestKeyID); err != nil {
		return nil, err
	}

	sourceBackend := req.SourceBackend
	if sourceBackend == "" {
		sourceBackend = s.defaultBackendName()
	}
	// destBackend was already resolved above, before the guard clauses, with
	// its metrics label -- s.operationBackend applies the same
	// empty-string-to-default resolution used here.

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	srcB, err := s.resolveTenantBackend(sourceBackend, scopedTenant)
	if err != nil {
		return nil, &ErrCopyKeyBackend{Role: "source", Err: err}
	}
	dstB, err := s.resolveTenantBackend(destBackend, scopedTenant)
	if err != nil {
		return nil, &ErrCopyKeyBackend{Role: "destination", Err: err}
	}

	srcExporter, ok := exportBackendFor(srcB)
	if !ok {
		return nil, unsupportedHalf(sourceBackend, backend.ErrExportNotSupported)
	}
	dstImporter, ok := importBackendFor(dstB)
	if !ok {
		return nil, unsupportedHalf(destBackend, backend.ErrImportNotSupported)
	}

	// The copy is of the source key's current version, under a new key ID
	// that starts its own version history.
	srcKey, err := s.resolveKey(ctx, srcB, sourceBackend, req.SourceKeyID)
	if err != nil {
		return nil, &ErrCopyKeyBackend{Role: "source key", Err: err}
	}
	if err := keyversion.CheckKeyID(req.DestKeyID); err != nil {
		return nil, err
	}
	if err := s.refuseRotatedKeyID(ctx, scopedTenant, destBackend, req.DestKeyID); err != nil {
		return nil, err
	}

	// The RSA-2048 floor is re-checked here directly against
	// types.ValidateRSAKeySize rather than by calling srcAttrs.Validate():
	// Validate requires fields (backend, name, store type) a copy's
	// reconstructed source attributes do not always carry, and rejected a
	// legitimate copy outright (go-xkms#1220). A key generated before the
	// floor existed, or copied in from a backend that never enforced it, is
	// refused here rather than propagated to a new backend under a new name.
	// The listed size is not trusted: the real modulus is read from the
	// source key's public key and checked, and the measured size is what the
	// destination is told (go-xkms#2510). Measuring reads the source key, so
	// it runs inside the export's decision, once the export policy has
	// admitted the caller: a caller the policy refuses never causes that
	// read. The size is checked on the version the gate selects, before the
	// use is charged, so a source refused for its size costs no allowance and
	// is audited as a denial; a source whose current version has no material
	// is refused by the gate in the same way.

	// The destination describes the same key under a new name: the store type
	// is the destination backend's, exactly as an import into it would derive
	// it, and the digest and partition travel with the material so the copy is
	// addressed the way the source was. The tenant is deliberately not set
	// here -- dstB is the caller's tenant-scoped view and its ImportKey stamps
	// it, which is the one place the stamping belongs (go-xkms#222).
	destAttrs := func(srcAttrs *types.KeyAttributes) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:                 req.DestKeyID,
			KeyAlgorithm:       srcAttrs.KeyAlgorithm,
			KeyType:            srcAttrs.KeyType,
			Backend:            destBackend,
			StoreType:          dstB.Type(),
			Hash:               srcAttrs.Hash,
			Partition:          srcAttrs.Partition,
			RSAAttributes:      srcAttrs.RSAAttributes,
			ECCAttributes:      srcAttrs.ECCAttributes,
			SymmetricAlgorithm: srcAttrs.SymmetricAlgorithm,
		}
	}
	if err := refuseWrappingKey(destAttrs(srcKey.representative())); err != nil {
		return nil, err
	}
	algorithm := backend.WrappingAlgorithmRSAES_OAEP_SHA_256
	if req.Algorithm != "" {
		algorithm = backend.WrappingAlgorithm(req.Algorithm)
	}

	// The material is wrapped for the DESTINATION's own wrapping key, not one
	// the source mints for itself. dstImportExport.GetImportParameters is the
	// same ceremony step an external BYOK import would call first; the
	// resulting ImportParameters -- and, critically, the ImportToken that
	// names them inside the destination's own state -- come from the
	// destination and only the destination. ExportKeyTo then wraps under
	// those parameters directly, so the token ImportKey receives always names
	// something the destination itself minted. This used to call ExportKey,
	// which wraps under a key the EXPORTING backend mints for itself and
	// names by ITS OWN token -- meaningless to any other backend instance's
	// ImportKey, which looks the token up in its own state and finds nothing
	// (go-xkms#154, go-xkms#222).
	//
	// The version copied is the one selected under the gate, so a rotation
	// between resolution and admission copies, and audits, the new version.
	// The material is only wrapped under the gate; the destination key is
	// created once the use's audit event is written, so a use that cannot
	// be audited leaves no copy behind.
	done, err := s.reserveKey(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	var (
		copyAttrs    *types.KeyAttributes
		copyWrapped  *backend.WrappedKeyMaterial
		measuredBits int
		measuredOf   uint32
		sizeMeasured bool
	)
	measure := func(v keyVersion) error {
		bits, err := checkCopySourceRSAKeySize(ctx, srcB, v.attrs)
		if err != nil {
			return err
		}
		measuredBits, measuredOf, sizeMeasured = bits, v.number, true
		return nil
	}
	err = s.admitKeyRun(ctx, srcKey, keypolicy.OpExportKey, keyUse{inDecision: true, check: measure}, func() (string, error) {
		v, err := srcKey.current()
		if err != nil {
			return "", err
		}
		used := keyVersionList(v.number)
		// The version copied is the one measured: anything else is
		// refused rather than copied under a size nobody checked.
		if !sizeMeasured || measuredOf != v.number {
			return used, &KeyVersionMissingError{KeyID: req.SourceKeyID, Version: measuredOf}
		}
		dstAttrs := withMeasuredRSAKeySize(destAttrs(v.attrs), measuredBits)
		dstParams, err := dstImporter.GetImportParameters(ctx, dstAttrs, algorithm)
		if err != nil {
			return used, &ErrKeyOperation{Operation: "get destination import parameters", Err: err}
		}
		wrappedKey, err := srcExporter.ExportKeyTo(ctx, v.attrs, dstParams)
		if err != nil {
			return used, &ErrKeyOperation{Operation: "export key", Err: err}
		}
		copyAttrs, copyWrapped = dstAttrs, wrappedKey
		return used, nil
	})
	if err != nil {
		return nil, err
	}
	if err := dstImporter.ImportKey(ctx, copyAttrs, copyWrapped); err != nil {
		return nil, &ErrKeyOperation{Operation: "import key", Err: err}
	}

	incrementKeysTotal(destBackend)

	return &transport.CopyKeyResponse{
		Success: true,
		KeyID:   req.DestKeyID,
	}, nil
}

// importInputError maps a backend's ImportKey or UnwrapKey refusal for the
// service. The TPM backend reports a malformed duplication blob -- one whose
// declared RSA size disagrees with its modulus, for one -- with its
// invalid-attributes sentinel: the caller's input, not a server fault, on
// either entry point.
func importInputError(err error) error {
	if errors.Is(err, tpm2backend.ErrInvalidKeyAttributes) {
		return &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: err.Error()}
	}
	return &ErrOperationWrap{Sentinel: ErrOperationFailed, Err: err}
}

// checkCopySourceRSAKeySize measures a CopyKey source RSA key's modulus from
// the public key its backend reports and refuses, with a client-facing
// *ErrValidation that keeps the typed *types.RSAKeySizeError, a modulus
// outside the project's RSA bounds (types.ValidateRSAKeySize). The listed
// size is never taken as the measured one: several backends list a key with
// no size, and the software backend lists every RSA key as 2048 bits
// (go-xkms#2510). A source whose public key cannot be read, or is not a
// usable RSA public key, is refused: its size cannot be proven. It returns
// the measured size, or 0 for a source that is not RSA.
func checkCopySourceRSAKeySize(ctx context.Context, b Backend, attrs *types.KeyAttributes) (int, error) {
	if attrs.RSAAttributes == nil && attrs.KeyAlgorithm != x509.RSA {
		return 0, nil
	}
	pub, err := backendPublicKey(ctx, b, attrs)
	if err != nil {
		return 0, &ErrKeyOperation{Operation: "read source key size", KeyID: attrs.CN, Err: err}
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok || rsaPub == nil {
		return 0, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: fmt.Sprintf(
			"source key %q is listed as RSA but its backend reports a %T public key", attrs.CN, pub)}
	}
	bits := 0
	if rsaPub.N != nil {
		bits = rsaPub.N.BitLen()
	}
	if err := types.ValidateRSAKeySize(bits); err != nil {
		return 0, &rsaKeySizeRefusal{
			validation: &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: err.Error()},
			size:       err,
		}
	}
	return bits, nil
}

// rsaKeySizeRefusal is a client-facing *ErrValidation that keeps the typed
// *types.RSAKeySizeError in its chain, so a transport classifies it as a
// validation failure and an embedded caller can still read the refused size
// with errors.As.
type rsaKeySizeRefusal struct {
	validation *ErrValidation
	size       error
}

// Error returns the validation error's message.
func (e *rsaKeySizeRefusal) Error() string { return e.validation.Error() }

// Unwrap exposes both the validation error and the typed size error.
func (e *rsaKeySizeRefusal) Unwrap() []error { return []error{e.validation, e.size} }

// withMeasuredRSAKeySize returns attrs with its RSA size set to bits, copying
// attrs and its RSA attributes rather than changing the caller's. attrs is
// returned unchanged when bits is 0 (not an RSA key) or attrs is nil.
func withMeasuredRSAKeySize(attrs *types.KeyAttributes, bits int) *types.KeyAttributes {
	if attrs == nil || bits == 0 {
		return attrs
	}
	out := *attrs
	rsaAttrs := types.RSAAttributes{}
	if attrs.RSAAttributes != nil {
		rsaAttrs = *attrs.RSAAttributes
	}
	rsaAttrs.KeySize = bits
	out.RSAAttributes = &rsaAttrs
	return &out
}

// ExportKeyMaterial exports raw symmetric key bytes for extractable keys: the
// material of the key's current version.
//
// SECURITY WARNING: this returns plaintext key material with no cryptographic
// protection. It only succeeds for symmetric keys created with exportable=true
// on a backend implementing backend.ImportExportBackend; asymmetric keys and
// hardware-resident keys are rejected by the backend. Use ExportKey for secure
// key transport between backends.
func (s *XKMSService) ExportKeyMaterial(ctx context.Context, req *transport.ExportKeyMaterialRequest) (resp *transport.ExportKeyMaterialResponse, err error) {
	if err := requireIdentity(ctx, "export key material"); err != nil {
		return nil, err
	}
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = req.Backend
	}
	defer func() { recordServiceOp(metrics.OpExportKeyMaterial, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	if req.KeyID == "" {
		return nil, requiredField("key_id")
	}
	if req.Backend == "" {
		return nil, requiredField("backend")
	}

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	b, err := s.resolveTenantBackend(req.Backend, scopedTenant)
	if err != nil {
		return nil, roleLookupError("backend", req.Backend, err)
	}

	exporter, ok := exportBackendFor(b)
	if !ok {
		return nil, unsupportedHalf(req.Backend, backend.ErrExportNotSupported)
	}

	k, err := s.resolveKey(ctx, b, req.Backend, req.KeyID)
	if err != nil {
		return nil, roleLookupError("key", req.KeyID, err)
	}
	// attrs are the exported version's, resolved inside the decision: a
	// current version whose material is gone is a denial.
	var attrs *types.KeyAttributes

	// A sensitive key's plaintext is never released, whatever the caller says.
	//
	// This is decided here rather than in each backend because it is an
	// authorization question about the key, not a capability question about the
	// store: every ImportExportBackend can physically produce the bytes, and one
	// that forgot the check would silently become the way around it. The
	// backends keep their own Exportable check as a second line.
	//
	// It matters most for a PKCS#11 caller. That module holds CKA_SENSITIVE in
	// its own object store so it can answer C_GetAttributeValue locally, and
	// that store is client-side state. attrs.Sensitive comes from the backend's
	// record, fixed when the key was created, so clearing the client's copy
	// changes nothing here.
	//
	// The refusal is part of the audited decision: the export runs inside
	// the decision, on the version selected there, so the sensitivity check
	// and the backend's own refusal of a key that is not exportable are each
	// recorded as a policy denial, never as an allow followed by the error.
	//
	// The material released is the version selected under the gate, so a
	// rotation between resolution and admission releases, and audits, the
	// new version.
	var keyMaterial []byte
	err = s.admitKeyRun(ctx, k, keypolicy.OpExportKey, keyUse{inDecision: true}, func() (string, error) {
		cur, err := k.current()
		if err != nil {
			return "", err
		}
		used := keyVersionList(cur.number)
		attrs = cur.attrs
		if attrs.Sensitive {
			return used, &ErrOperationWrap{Sentinel: ErrExportKeyMaterialFailed, Err: ErrKeySensitive}
		}
		if keyMaterial, err = exporter.ExportKeyMaterial(ctx, attrs); err != nil {
			return used, &ErrOperationWrap{Sentinel: ErrExportKeyMaterialFailed, Err: err}
		}
		return used, nil
	})
	if err != nil {
		return nil, err
	}

	// The response's KeyMaterial is caller-owned: a caller seals and wipes it
	// (the PKCS#11 module does), and over the embedded transport that caller
	// is in-process, so handing back the backend's own slice would let the
	// wipe zero the backend's stored key. Copy once here, at the ownership
	// boundary, instead of trusting every backend to return a fresh slice.
	owned := make([]byte, len(keyMaterial))
	copy(owned, keyMaterial)

	// KeySize is documented as bits, and types.SymmetricAlgorithm.KeySize()
	// already returns bits (128/192/256), so it is reported verbatim.
	return &transport.ExportKeyMaterialResponse{
		KeyMaterial: owned,
		KeyType:     string(attrs.SymmetricAlgorithm),
		KeySize:     attrs.SymmetricAlgorithm.KeySize(),
	}, nil
}

// WrapKey wraps key material for secure transport using the specified parameters.
func (s *XKMSService) WrapKey(ctx context.Context, req *transport.WrapKeyRequest) (resp *transport.WrapKeyResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpWrapKey, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilConfig
	}
	if err := refuseNonCanonicalWrapName(req.Algorithm, "wrap"); err != nil {
		return nil, err
	}
	if err := s.permitAlgorithm(ctx, cryptoagility.UseKeyServiceWrap, cryptoagility.Name(req.Algorithm)); err != nil {
		return nil, err
	}
	// The wrapping key of a by-value wrap is the caller's public key, never
	// an AES key: a size-named AES wrap or AES_GCM names a key the call does
	// not have, and is refused as the ByID verbs refuse a wrong-sized key.
	if err := checkWrapKeySize(req.Algorithm, nil); err != nil {
		return nil, err
	}

	backendName := req.Backend
	if backendName == "" {
		backendName = s.defaultBackendName()
	}

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	b, err := s.resolveTenantBackend(backendName, scopedTenant)
	if err != nil {
		return nil, err
	}

	importer, ok := importBackendFor(b)
	if !ok {
		return nil, unsupportedHalf(backendName, backend.ErrImportNotSupported)
	}

	// Parse the wrapping public key
	wrappingPubKey, err := x509.ParsePKIXPublicKey(req.WrappingPublicKey)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "parse wrapping public key", Err: err}
	}
	if rsaPub, isRSA := wrappingPubKey.(*rsa.PublicKey); isRSA {
		if err := s.permitRSAModulus(ctx, cryptoagility.UseKeyServiceWrap, rsaPub.N.BitLen()); err != nil {
			return nil, err
		}
	}

	// KeySpec comes back from GetImportParameters and names the kind of key
	// the ceremony is for. A backend whose wrapping is key-spec aware -- AWS
	// KMS most visibly -- needs it to wrap for the right target, so dropping
	// it made this method unusable for those ceremonies and forced the gRPC
	// transport to keep building its own parameters.
	params := &backend.ImportParameters{
		WrappingPublicKey: wrappingPubKey,
		ImportToken:       req.ImportToken,
		Algorithm:         backend.WrappingAlgorithm(req.Algorithm),
		KeySpec:           req.KeySpec,
	}

	wrapped, err := importer.WrapKey(ctx, req.KeyMaterial, params)
	if err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrOperationFailed, Err: err}
	}

	// The backend's import token and metadata travel with the blob to
	// ImportKey, so they are returned rather than discarded.
	return &transport.WrapKeyResponse{
		WrappedKeyMaterial: wrapped.WrappedKey,
		Algorithm:          string(wrapped.Algorithm),
		ImportToken:        wrapped.ImportToken,
		Metadata:           wrapped.Metadata,
	}, nil
}

// UnwrapKey unwraps key material that was previously wrapped.
func (s *XKMSService) UnwrapKey(ctx context.Context, req *transport.UnwrapKeyRequest) (resp *transport.UnwrapKeyResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpUnwrapKey, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilConfig
	}
	if err := refuseNonCanonicalWrapName(req.Algorithm, "unwrap"); err != nil {
		return nil, err
	}
	if err := s.permitVerifyAlgorithm(ctx, cryptoagility.UseKeyServiceWrap, cryptoagility.Name(req.Algorithm)); err != nil {
		return nil, err
	}
	// The unwrapping key is the backend's import key pair, never an AES
	// key: see WrapKey.
	if err := checkWrapKeySize(req.Algorithm, nil); err != nil {
		return nil, err
	}

	backendName := req.Backend
	if backendName == "" {
		backendName = s.defaultBackendName()
	}

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	b, err := s.resolveTenantBackend(backendName, scopedTenant)
	if err != nil {
		return nil, err
	}

	importer, ok := importBackendFor(b)
	if !ok {
		return nil, unsupportedHalf(backendName, backend.ErrImportNotSupported)
	}

	wrapped := &backend.WrappedKeyMaterial{
		WrappedKey:  req.WrappedKeyMaterial,
		Algorithm:   backend.WrappingAlgorithm(req.Algorithm),
		ImportToken: req.ImportToken,
		Metadata:    req.Metadata,
	}

	params := &backend.ImportParameters{
		Algorithm:   backend.WrappingAlgorithm(req.Algorithm),
		ImportToken: req.ImportToken,
		KeySpec:     req.KeySpec,
	}

	// A backend holding more than one wrapping key pair selects the matching
	// private key from the public key the material was wrapped under, so the
	// request may name it. It is optional: backends that key their ceremony
	// entirely off the import token do not need it.
	if len(req.WrappingPublicKey) > 0 {
		wrappingPubKey, parseErr := x509.ParsePKIXPublicKey(req.WrappingPublicKey)
		if parseErr != nil {
			return nil, &ErrKeyOperation{Operation: "parse wrapping public key", Err: parseErr}
		}
		params.WrappingPublicKey = wrappingPubKey
	}

	keyMaterial, err := importer.UnwrapKey(ctx, wrapped, params)
	if err != nil {
		return nil, importInputError(err)
	}

	return &transport.UnwrapKeyResponse{
		KeyMaterial: keyMaterial,
	}, nil
}

// WrapKeyByID wraps a server-side target key with a server-side wrapping key,
// both identified by key ID and backend. This is the service-layer primitive
// behind PKCS#11 C_WrapKey.
//
// It wraps two kinds of target, and only these:
//
//   - req.TargetKeyID: a stored exportable symmetric key -- KeyTypeSecret
//     with a SymmetricAlgorithm, created with Exportable=true -- whose current
//     version's raw material is exported here. Any other stored key, an
//     asymmetric key pair included, is refused with *ErrWrapTarget, which
//     matches ErrWrapTargetNotSymmetric, before the backend is asked to export.
//   - req.TargetKeyMaterial: plaintext the caller already holds, wrapped as
//     given.
//
// See
// wrapTargetKeyMaterial for why both forms exist and why they must converge
// here rather than in the caller. Either way the material is encrypted
// directly under the wrapping key named by req.WrappingKeyID via
// wrapKeyMaterial (servicer_wrapkey.go), so both produce the same framing and
// UnwrapKeyByID reverses both. The wrap uses the wrapping key's current
// version, which WrappingKeyVersion reports. This is deliberately independent of
// backend.ImportExportBackend.GetImportParameters/WrapKey, which serve a
// different feature (the key-IMPORT ceremony: bringing externally generated
// material into a backend) and always wrap under a freshly generated
// ephemeral key pair -- never the caller's own designated wrapping key, and
// never a symmetric one, since that ceremony's ImportParameters models only
// an RSA wrapping public key. Only the target backend needs
// backend.ImportExportBackend now, for ExportKeyMaterial.
func (s *XKMSService) WrapKeyByID(ctx context.Context, req *transport.WrapKeyByIDRequest) (resp *transport.WrapKeyByIDResponse, err error) {
	if err := requireIdentity(ctx, "wrap key by id"); err != nil {
		return nil, err
	}
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = req.WrappingKeyBackend
	}
	defer func() { recordServiceOp(metrics.OpWrapKeyByID, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	if req.WrappingKeyID == "" {
		return nil, requiredField("wrapping_key_id")
	}
	if req.WrappingKeyBackend == "" {
		return nil, requiredField("wrapping_key_backend")
	}
	if req.Algorithm == "" {
		return nil, requiredField("algorithm")
	}
	if err := refuseNonCanonicalWrapName(req.Algorithm, "wrap"); err != nil {
		return nil, err
	}
	if err := s.permitAlgorithm(ctx, cryptoagility.UseKeyServiceWrap, cryptoagility.Name(req.Algorithm)); err != nil {
		return nil, err
	}
	// The name the policy judged must be the mechanism the key runs: a
	// size-named wrap is refused under a key of another size before the
	// target is exported or a use counted.
	if err := s.precheckWrapKeySize(ctx, req); err != nil {
		return nil, err
	}
	// An RSA-OAEP wrapping key outside the RSA size range is refused before
	// either key is charged a use or the target's plaintext is exported, so
	// the refusal costs the caller nothing a corrected retry needs. The check
	// runs after the target request is validated, so a malformed or
	// unsupported target is still reported first.
	keyMaterial, err := s.wrapTargetKeyMaterialChecked(ctx, req, func() error {
		return s.checkRSAOAEPWrappingKey(ctx, req)
	})
	if err != nil {
		return nil, err
	}
	// The plaintext of the key being wrapped is the most sensitive value this
	// call touches, and every path below it can fail. Deferring the wipe is
	// what covers the failure paths too.
	defer secure.Wipe(keyMaterial)

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	wrappingBackend, err := s.resolveTenantBackend(req.WrappingKeyBackend, scopedTenant)
	if err != nil {
		return nil, roleLookupError("wrapping key backend", req.WrappingKeyBackend, err)
	}

	wrappingKey, err := s.resolveKey(ctx, wrappingBackend, req.WrappingKeyBackend, req.WrappingKeyID)
	if err != nil {
		return nil, roleLookupError("wrapping key", req.WrappingKeyID, err)
	}
	mech, err := resolveWrapMechanism(req.Algorithm, "wrap")
	if err != nil {
		return nil, err
	}
	// Only an AES-GCM wrap invokes the authenticated encryption function the
	// key's safety limit bounds; AES key wrap, AES-CBC and RSA wraps are
	// counted as uses but leave the AEAD allowance untouched.
	mode := meterNone
	if mech.kind == kindAESGCM && aeadKey(wrappingKey) {
		mode = meterFull
	}
	// A rotation of the wrapping key after the check above is followed, not
	// refused: the version admitted here is re-checked for its RSA size
	// before it is charged, and that version is the one the wrap uses, so a
	// rotation never leaves the target's spent use without a wrap.
	var wrappingVersion keyVersion
	admitted := false
	var admitCheck func(*versionedKey) error
	if mech.kind == kindRSAOAEP {
		admitCheck = func(k *versionedKey) error {
			v, err := k.current()
			if err != nil {
				return roleLookupError("wrapping key", req.WrappingKeyID, err)
			}
			pub, err := rsaOAEPWrappingPublicKey(ctx, wrappingBackend, v.attrs)
			if err != nil {
				return &ErrKeyOperation{Operation: "wrap key", KeyID: req.TargetKeyID, Err: err}
			}
			if err := s.permitRSAModulus(ctx, cryptoagility.UseKeyServiceWrap, pub.N.BitLen()); err != nil {
				return err
			}
			wrappingVersion, admitted = v, true
			return nil
		}
	}
	if err := s.meterKeyUseChecked(ctx, wrappingKey, keypolicy.OpWrapKey, mode, 0, admitCheck, uint64(len(keyMaterial))); err != nil {
		return nil, err
	}
	if !admitted {
		if wrappingVersion, err = wrappingKey.current(); err != nil {
			return nil, roleLookupError("wrapping key", req.WrappingKeyID, err)
		}
	}
	if err := checkWrapKeySize(req.Algorithm, wrappingVersion.attrs); err != nil {
		return nil, err
	}

	wrapped, err := wrapKeyMaterial(ctx, wrappingBackend, wrappingVersion.attrs, req.Algorithm, wrapParams{
		iv:        req.IV,
		aad:       req.AAD,
		tagBits:   req.TagBits,
		oaepLabel: req.OAEPLabel,
	}, keyMaterial)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "wrap key", KeyID: req.TargetKeyID, Err: err}
	}

	return &transport.WrapKeyByIDResponse{
		WrappedKey:         wrapped,
		Algorithm:          req.Algorithm,
		WrappingKeyVersion: wrappingVersion.number,
	}, nil
}

// checkRSAOAEPWrappingKey refuses, before WrapKeyByID charges or exports
// anything, an RSA-OAEP wrapping key its policy does not admit for wrapping
// or whose modulus is outside the RSA size range or below the crypto
// policy's minimum RSA modulus for key-service-wrap. The policy is checked,
// without charging a use, before the wrapping key is read. A request that is
// not an RSA-OAEP wrap passes; one naming an unknown algorithm is left to the
// wrap, which reports it.
func (s *XKMSService) checkRSAOAEPWrappingKey(ctx context.Context, req *transport.WrapKeyByIDRequest) error {
	mech, err := resolveWrapMechanism(req.Algorithm, "wrap")
	if err != nil || mech.kind != kindRSAOAEP {
		return nil
	}
	tenantID, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return err
	}
	b, err := s.resolveTenantBackend(req.WrappingKeyBackend, tenantID)
	if err != nil {
		return roleLookupError("wrapping key backend", req.WrappingKeyBackend, err)
	}
	k, err := s.resolveKey(ctx, b, req.WrappingKeyBackend, req.WrappingKeyID)
	if err != nil {
		return roleLookupError("wrapping key", req.WrappingKeyID, err)
	}
	if err := s.checkKeyPolicy(ctx, k, keypolicy.OpWrapKey); err != nil {
		return err
	}
	version, err := k.current()
	if err != nil {
		return roleLookupError("wrapping key", req.WrappingKeyID, err)
	}
	pub, err := rsaOAEPWrappingPublicKey(ctx, b, version.attrs)
	if err != nil {
		return &ErrKeyOperation{Operation: "wrap key", KeyID: req.TargetKeyID, Err: err}
	}
	return s.permitRSAModulus(ctx, cryptoagility.UseKeyServiceWrap, pub.N.BitLen())
}

// wrapTargetKeyMaterial resolves the plaintext a WrapKeyByID request names.
//
// A request identifies its target one of two ways, and exactly one must be
// used. TargetKeyID names a key resident in a backend, whose material is
// exported here; TargetKeyMaterial carries the plaintext directly, for a
// PKCS#11 C_WrapKey whose target was imported with C_CreateObject and CKA_VALUE
// and so exists only in the caller's own object store.
//
// The second form exists so both cases run through the one wrap implementation
// in servicer_wrapkey.go. A caller that encrypted such a key itself produced a
// blob framed differently from the one UnwrapKeyByID parses -- no nonce prefix
// for AES-GCM, no IV prefix for AES-CBC, and no possible blob at all for
// AES-KW, which is not an encryption mechanism -- so the wrap succeeded and the
// key was unrecoverable. It grants no capability the API lacked: a caller with
// plaintext and a wrapping key could already reach the same ciphertext through
// Encrypt.
//
// Whichever form the request took, the returned slice belongs to the caller
// and must be wiped once the wrap is done: the request-carried plaintext is
// copied rather than aliased, so that wiping it cannot reach back into a
// request the caller still holds.
func (s *XKMSService) wrapTargetKeyMaterial(ctx context.Context, req *transport.WrapKeyByIDRequest) ([]byte, error) {
	return s.wrapTargetKeyMaterialChecked(ctx, req, nil)
}

// wrapTargetKeyMaterialChecked is wrapTargetKeyMaterial with a check that runs
// once the target request is validated and resolved, but before the target is
// charged a use or its plaintext is exported. A nil check is skipped.
func (s *XKMSService) wrapTargetKeyMaterialChecked(ctx context.Context, req *transport.WrapKeyByIDRequest, beforeRelease func() error) ([]byte, error) {
	if req.TargetKeyID != "" && len(req.TargetKeyMaterial) > 0 {
		return nil, &ErrValidation{
			Sentinel: ErrInvalidKeyAttributes,
			Detail:   "target_key_id and target_key_material are mutually exclusive",
		}
	}

	if len(req.TargetKeyMaterial) > 0 {
		if beforeRelease != nil {
			if err := beforeRelease(); err != nil {
				return nil, err
			}
		}
		owned := make([]byte, len(req.TargetKeyMaterial))
		copy(owned, req.TargetKeyMaterial)
		return owned, nil
	}

	if req.TargetKeyID == "" {
		return nil, requiredField("target_key_id")
	}
	if req.TargetKeyBackend == "" {
		return nil, requiredField("target_key_backend")
	}

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	targetBackend, err := s.resolveTenantBackend(req.TargetKeyBackend, scopedTenant)
	if err != nil {
		return nil, roleLookupError("target key backend", req.TargetKeyBackend, err)
	}

	targetExporter, ok := exportBackendFor(targetBackend)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrOperationNotSupported,
			Backend:  req.TargetKeyBackend,
			Detail:   "target key backend does not support export operations",
		}
	}

	targetKey, err := s.resolveKey(ctx, targetBackend, req.TargetKeyBackend, req.TargetKeyID)
	if err != nil {
		return nil, roleLookupError("target key", req.TargetKeyID, err)
	}
	// Only symmetric keys created with Exportable=true can be released here.
	// The target's current version is the material wrapped, resolved inside
	// the decision so a version whose material is gone is a denial. The kind
	// is checked here, before the backend is asked, so every backend refuses
	// a target that is not symmetric with the same error, and that error
	// names the keys this call does wrap.
	if a := targetKey.representative(); a != nil && !a.IsSymmetric() {
		return nil, &ErrWrapTarget{KeyID: req.TargetKeyID, Err: ErrWrapTargetNotSymmetric}
	}
	if beforeRelease != nil {
		if err := beforeRelease(); err != nil {
			return nil, err
		}
		// The target may have rotated since it was read (during the
		// wrapping key's check, say): read it again so the gate selects
		// the version current at admission, not the one read before it.
		if targetKey, err = s.resolveKey(ctx, targetBackend, req.TargetKeyBackend, req.TargetKeyID); err != nil {
			return nil, roleLookupError("target key", req.TargetKeyID, err)
		}
	}
	// The wrapped key's material leaves the keystore under the wrapping key:
	// the version released is the one selected under the gate. The export
	// runs inside the decision, so the backend's refusal of a key that is
	// not exportable is audited as a denial.
	var keyMaterial []byte
	err = s.admitKeyRun(ctx, targetKey, keypolicy.OpExportKey, keyUse{inDecision: true}, func() (string, error) {
		v, err := targetKey.current()
		if err != nil {
			return "", err
		}
		used := keyVersionList(v.number)
		if !v.attrs.IsSymmetric() {
			return used, &ErrWrapTarget{KeyID: req.TargetKeyID, Err: ErrWrapTargetNotSymmetric}
		}
		if keyMaterial, err = targetExporter.ExportKeyMaterial(ctx, v.attrs); err != nil {
			return used, &ErrOperationWrap{Sentinel: ErrExportKeyMaterialFailed, Detail: "target key", Err: err}
		}
		return used, nil
	})
	if err != nil {
		return nil, err
	}
	return keyMaterial, nil
}

// UnwrapKeyByID unwraps key material with a server-side unwrapping key and
// imports the result as a new key. This is the service-layer primitive behind
// PKCS#11 C_UnwrapKey.
//
// The unwrapping key named by req.UnwrappingKeyID is used directly via
// unwrapKeyMaterial (servicer_wrapkey.go) -- never a freshly generated
// ephemeral key, and never routed through
// backend.ImportExportBackend.GetImportParameters/UnwrapKey, the unrelated
// key-IMPORT ceremony (see the WrapKeyByID doc comment for why the two must
// not be conflated). The unwrapping key version is req.UnwrappingKeyVersion
// when given; without it, an authenticated wrap (AES-KW, AES-KWP, AES-GCM,
// RSA-OAEP) tries each enabled version, newest first, and an unauthenticated
// one (AES-CBC, RSA PKCS#1 v1.5) needs the key to have exactly one enabled
// version. The recovered plaintext material is then imported into
// the target backend using the key template carried in the request, exactly
// as before.
//
// The operation is metered under the unwrapping key's backend, the same way
// WrapKeyByID is metered under the wrapping key's backend: that backend does
// the cryptographic work (the decrypt), symmetric with how Sign/Verify/
// Encrypt/Decrypt meter the backend holding the operating key. The keys-total
// gauge, in contrast, is incremented for the target backend, which is where
// the recovered key actually lands -- the two need not be the same backend.
func (s *XKMSService) UnwrapKeyByID(ctx context.Context, req *transport.UnwrapKeyByIDRequest) (resp *transport.UnwrapKeyByIDResponse, err error) {
	if err := requireIdentity(ctx, "unwrap key by id"); err != nil {
		return nil, err
	}
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = req.UnwrappingKeyBackend
	}
	defer func() { recordServiceOp(metrics.OpUnwrapKeyByID, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	if len(req.WrappedKey) == 0 {
		return nil, requiredField("wrapped_key")
	}
	if req.UnwrappingKeyID == "" {
		return nil, requiredField("unwrapping_key_id")
	}
	if req.UnwrappingKeyBackend == "" {
		return nil, requiredField("unwrapping_key_backend")
	}
	if req.Algorithm == "" {
		return nil, requiredField("algorithm")
	}
	if req.TargetKeyID == "" {
		return nil, requiredField("target_key_id")
	}
	// The destination is a key the unwrap creates: a reserved name is
	// refused, so no caller plants a key the node would treat as its own.
	if err := refuseReservedKey(req.TargetKeyID); err != nil {
		return nil, err
	}
	if req.TargetKeyBackend == "" {
		return nil, requiredField("target_key_backend")
	}
	if err := refuseNonCanonicalWrapName(req.Algorithm, "unwrap"); err != nil {
		return nil, err
	}
	if err := s.permitVerifyAlgorithm(ctx, cryptoagility.UseKeyServiceWrap, cryptoagility.Name(req.Algorithm)); err != nil {
		return nil, err
	}

	scopedTenant, err := scopedTenantIDFromContext(ctx)
	if err != nil {
		return nil, err
	}
	unwrappingBackend, err := s.resolveTenantBackend(req.UnwrappingKeyBackend, scopedTenant)
	if err != nil {
		return nil, roleLookupError("unwrapping key backend", req.UnwrappingKeyBackend, err)
	}

	// Confirm the destination can accept an import before looking up keys or
	// decrypting. Import capability is a property of the backend, not of any
	// particular key, so a request that could never succeed is refused with
	// that specific reason rather than with whichever key lookup or
	// decryption happened to fail first. The unwrapping backend is still
	// resolved first, above: it is the subject of the operation, so its
	// errors take precedence.
	targetBackend, err := s.resolveTenantBackend(req.TargetKeyBackend, scopedTenant)
	if err != nil {
		return nil, roleLookupError("target key backend", req.TargetKeyBackend, err)
	}

	targetImporter, ok := importBackendFor(targetBackend)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrOperationNotSupported,
			Backend:  req.TargetKeyBackend,
			Detail:   "target key backend does not support import operations",
		}
	}

	if err := keyversion.CheckKeyID(req.TargetKeyID); err != nil {
		return nil, err
	}

	unwrappingKey, err := s.resolveKey(ctx, unwrappingBackend, req.UnwrappingKeyBackend, req.UnwrappingKeyID)
	if err != nil {
		return nil, roleLookupError("unwrapping key", req.UnwrappingKeyID, err)
	}
	if err := checkWrapKeySize(req.Algorithm, unwrappingKey.representative()); err != nil {
		return nil, err
	}
	mech, err := resolveWrapMechanism(req.Algorithm, "unwrap")
	if err != nil {
		return nil, err
	}
	params := wrapParams{
		iv:        req.IV,
		aad:       req.AAD,
		tagBits:   req.TagBits,
		oaepLabel: req.OAEPLabel,
	}
	// The audit event records the version that unwrapped the blob.
	//
	// The recovered plaintext outlives nothing beyond the import below, so it
	// is wiped on the way out rather than left for the garbage collector. The
	// unwrap runs inside the audited decision, so the wipe is registered
	// before it: a use refused by a failed audit write after the unwrap ran
	// still wipes what the unwrap recovered.
	var keyMaterial []byte
	defer func() { secure.Wipe(keyMaterial) }()
	err = s.admitKeyRun(ctx, unwrappingKey, keypolicy.OpUnwrapKey, keyUse{requested: req.UnwrappingKeyVersion, trial: mech.authenticated(), single: !mech.authenticated()}, func() (string, error) {
		versions, err := unwrappingKey.selectVersions(req.UnwrappingKeyVersion, mech.authenticated())
		if err != nil {
			return "", err
		}
		for _, v := range versions {
			if err := checkWrapKeySize(req.Algorithm, v.attrs); err != nil {
				return "", err
			}
		}
		// Assigned straight to keyMaterial, which the deferred secure.Wipe
		// above covers on every path.
		var used uint32
		keyMaterial, used, err = unwrapFirstSuccessVersion(ctx, unwrappingBackend, versions, req.Algorithm, params, req.WrappedKey)
		if err != nil {
			return "", &ErrKeyOperation{Operation: "unwrap key", KeyID: req.TargetKeyID, Err: err}
		}
		return keyVersionList(used), nil
	})
	if err != nil {
		return nil, err
	}

	targetAttrs, err := unwrapTargetAttributes(req, len(keyMaterial), targetBackend.Type())
	if err != nil {
		return nil, err
	}
	if err := refuseWrappingKey(targetAttrs); err != nil {
		return nil, err
	}

	// The recovered material is re-wrapped under the target backend's own
	// import key and fed through its normal import ceremony, rather than
	// handed over in the clear.
	//
	// ImportKey's contract is that the material arrives wrapped with parameters
	// from GetImportParameters, and every backend enforces it. That is not an
	// obstacle to route around: for a TPM, an HSM or a cloud KMS the ceremony
	// is the whole reason plaintext key material never crosses the boundary.
	// Re-wrapping keeps C_UnwrapKey working the same way on all of them.
	done, err := s.reserveKey(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := importKeyMaterial(ctx, targetImporter, targetAttrs, keyMaterial); err != nil {
		return nil, &ErrKeyOperation{Operation: "import unwrapped key", KeyID: req.TargetKeyID, Err: err}
	}

	incrementKeysTotal(req.TargetKeyBackend)

	return &transport.UnwrapKeyByIDResponse{
		KeyID:   req.TargetKeyID,
		Backend: req.TargetKeyBackend,
		Success: true,
		Message: "key " + req.TargetKeyID + " successfully unwrapped and imported into backend " + req.TargetKeyBackend,
	}, nil
}

// importKeyMaterial stores recovered key material in a backend by running it
// through that backend's own import ceremony.
//
// The material is wrapped under a public key the backend generates for this
// purpose and only the backend can unwrap, so it is never handed over in the
// clear. RSA-OAEP with SHA-256 is the wrapping algorithm: SHA-1 is refused
// project-wide, and the hybrid RSA+AES variants exist for material too large
// for a single RSA block, which a key being unwrapped here is not.
func importKeyMaterial(ctx context.Context, target keyImporter, attrs *types.KeyAttributes, material []byte) error {
	const algorithm = backend.WrappingAlgorithmRSAES_OAEP_SHA_256

	params, err := target.GetImportParameters(ctx, attrs, algorithm)
	if err != nil {
		return &ErrKeyOperation{Operation: "obtain import parameters", KeyID: attrs.CN, Err: err}
	}

	wrapped, err := target.WrapKey(ctx, material, params)
	if err != nil {
		return &ErrKeyOperation{Operation: "wrap key material for import", KeyID: attrs.CN, Err: err}
	}

	return target.ImportKey(ctx, attrs, wrapped)
}

// unwrapTargetAttributes builds the key attributes for the key an
// UnwrapKeyByID request creates, from the request's key template.
//
// storeType is the resolved target backend's own Type(), not
// types.StoreType(req.TargetKeyBackend): the target key backend is a
// registry name, and casting it straight to StoreType named the wrong thing
// for any backend registered under a name that is not itself a store-type
// keyword (go-xkms#312) -- unlike the ParseStoreType(name) sites elsewhere in
// this file, this one did not even normalise case or reject an unknown
// keyword first.
func unwrapTargetAttributes(req *transport.UnwrapKeyByIDRequest, materialLen int, storeType types.StoreType) (*types.KeyAttributes, error) {
	attrs := &types.KeyAttributes{
		CN:         req.TargetKeyID,
		Backend:    req.TargetKeyBackend,
		StoreType:  storeType,
		Partition:  types.Partition(req.TargetPartition),
		Exportable: req.TargetExportable,
	}

	keyType := req.TargetKeyType
	if keyType == "" {
		if req.TargetKeySize <= 0 {
			return nil, requiredField("target_key_type")
		}
		// A bare key size is only meaningful for symmetric material.
		keyType = string(types.AlgorithmSymmetric)
	}

	keySize := req.TargetKeySize
	if keySize == 0 && isSymmetricKeyTypeName(keyType) {
		// PKCS#11 v3.2 §5.18.6 does not require the unwrap template to carry
		// CKA_VALUE_LEN: the recovered material's own length settles the key
		// size, and a caller unwrapping a key it did not create has no reason
		// to know that length in advance. Demanding it made C_UnwrapKey fail
		// for every template that legitimately omitted it.
		keySize = materialLen * 8
	}

	if err := applyKeyTemplate(attrs, "target key type", keyType, keySize, req.TargetCurve); err != nil {
		return nil, err
	}

	return attrs, nil
}

// =========================================================================
// Internal helpers (unique to servicer_key.go)
// =========================================================================

// errAlgorithmNotAsymmetric reports that a name does not name one of the
// asymmetric algorithms this service creates.
//
// It never reaches a caller of the service: applyAsymmetricAlgorithm's own
// callers translate it into the validation sentinel their vocabulary uses,
// because the same condition is an unsupported ALGORITHM to GenerateKey and an
// unsupported KEY TYPE to the import ceremony, and the transports map those two
// sentinels to different wire errors.
var errAlgorithmNotAsymmetric = errors.New("keystore: not an asymmetric algorithm")

// applyAsymmetricAlgorithm sets the algorithm-bearing attributes named by an
// algorithm string, a key size in bits and a curve name.
//
// The names come from types.ParseKeyAlgorithmString, so "rsa", "ecdsa" (also
// "ec" and "ecc") and "ed25519" all resolve and the service speaks one
// algorithm vocabulary. A zero key size selects RSA-2048 and an empty curve
// selects P-256, the documented defaults for an unspecified parameter.
//
// A curve that is present but unsupported is an error rather than a
// substitution. GenerateKey used to answer an unparseable curve with a P-256
// key and report success, so a caller that asked for P-384 and got a P-256 key
// had no way to tell -- a dropped parameter is not a default.
//
// Any other algorithm name returns errAlgorithmNotAsymmetric. The attributes
// are left untouched whenever an error is returned.
func applyAsymmetricAlgorithm(attrs *types.KeyAttributes, algorithm string, keySize int, curve string) error {
	switch types.ParseKeyAlgorithmString(algorithm) {
	case types.AlgorithmRSA:
		if keySize == 0 {
			keySize = types.RSAKeySize2048
		}
		attrs.KeyAlgorithm = x509.RSA
		attrs.RSAAttributes = &types.RSAAttributes{KeySize: keySize}
		return nil

	case types.AlgorithmECDSA:
		if curve == "" {
			curve = string(types.CurveP256)
		}
		parsed := parseCurveString(curve)
		if parsed == nil {
			return &ErrValidation{Sentinel: ErrInvalidCurve, Detail: "invalid curve: " + curve}
		}
		attrs.KeyAlgorithm = x509.ECDSA
		attrs.ECCAttributes = &types.ECCAttributes{Curve: parsed}
		return nil

	case types.AlgorithmEd25519:
		attrs.KeyAlgorithm = x509.Ed25519
		return nil

	default:
		return errAlgorithmNotAsymmetric
	}
}

// isSymmetricKeyTypeName reports whether a key-type string names symmetric
// material.
func isSymmetricKeyTypeName(keyType string) bool {
	return types.AlgorithmSymmetric.Equals(keyType) || types.AlgorithmAES.Equals(keyType)
}

// applyKeyTemplate sets the algorithm-bearing attributes for the key an import
// ceremony creates. ImportKey, GetImportParameters and UnwrapKeyByID all name
// their key the same way -- a key-type string plus an optional size and curve --
// so all three resolve it here and cannot drift apart.
//
// The key-type string names the ALGORITHM in these requests ("rsa", "ecdsa",
// "ed25519", "symmetric"/"aes"), not the key's purpose: the wire carries one
// field for it, and the purpose follows from it (KeyTypeSecret for symmetric
// material, KeyTypeSigning for asymmetric). A name that resolves to neither is
// rejected.
//
// The asymmetric case used to fall through to types.ParseCLIKeyType instead,
// which assigns a purpose and no algorithm at all. types.KeyAttributes.ID()
// then ended in "unknown", storing the key under an identifier nothing else
// constructs: an Ed25519 import succeeded and was reported as RSA by ListKeys
// from that point on, and every later operation missed it. An RSA import failed
// outright, its attributes claiming no algorithm at all.
//
// field is how the caller's own request spells this parameter ("key type",
// "target key type"), so the refusal names the field the caller sent rather
// than a name only this function uses.
func applyKeyTemplate(attrs *types.KeyAttributes, field, keyType string, keySize int, curve string) error {
	if isSymmetricKeyTypeName(keyType) {
		symmetric, ok := unwrapSymmetricAlgorithms[keySize]
		if !ok {
			return &ErrValidation{
				Sentinel: ErrInvalidKeyAttributes,
				Detail:   fmt.Sprintf("invalid key size for symmetric key: %d (must be 128, 192, or 256)", keySize),
			}
		}
		attrs.KeyType = types.KeyTypeSecret
		attrs.SymmetricAlgorithm = symmetric
		return validateKeyAttributes(attrs)
	}

	if err := applyAsymmetricAlgorithm(attrs, keyType, keySize, curve); err != nil {
		if errors.Is(err, errAlgorithmNotAsymmetric) {
			return &ErrValidation{Sentinel: ErrInvalidKeyType, Detail: "unsupported " + field + ": " + keyType}
		}
		return err
	}
	attrs.KeyType = types.KeyTypeSigning
	return validateKeyAttributes(attrs)
}

// validateKeyAttributes runs types.KeyAttributes.Validate and translates a
// failure into the service's own ErrValidation, so every transport maps it
// onto the same 400-class response every other validation refusal gets
// instead of falling through to a 500.
//
// buildKeyAttributes and applyKeyTemplate both call this as the last step
// before handing attributes to a backend. Before this call existed, neither
// one ran KeyAttributes.Validate at all, so an RSA request under 2048 bits
// reached PKCS#11 and TPM key generation -- and the import ceremony --
// unchecked (go-xkms#1204).
func validateKeyAttributes(attrs *types.KeyAttributes) error {
	if err := attrs.Validate(); err != nil {
		return &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: err.Error()}
	}
	return nil
}

// resolveKeyHash resolves the digest a request designates for the key it
// creates.
//
// It is ResolveHash with the "NONE" sentinel refused. NONE means "the caller
// has already produced the exact bytes to sign", which is a property of one
// operation and says nothing about a key; recording it would leave
// types.KeyAttributes.Hash at crypto.Hash(0), whose New method panics wherever
// the attribute is later used. An empty name selects the SHA-256 default,
// matching ResolveHash and the transports that already set this attribute.
func resolveKeyHash(hash string) (crypto.Hash, error) {
	h, err := ResolveHash(hash)
	if err != nil {
		return 0, err
	}
	if h == 0 {
		return 0, &ErrValidation{
			Sentinel: ErrInvalidHashFunction,
			Detail:   `hash "NONE" names no digest and cannot be a key attribute`,
		}
	}
	return h, nil
}

// guardKeyID refuses a key ID that the storage identifier cannot round trip.
//
// It sits here, where the caller's key ID first becomes a CN and therefore an
// identifier segment, because that is a boundary EVERY method crosses. The
// transport validators cover the transports that call them — REST does; MCP's
// handleGenerateKey checks only that key_id is non-empty — so a guard in each
// handler leaves the next handler to be discovered the same way (#169). The
// per-handler refusal added for MCP import in #63 was deliberately narrow and
// this is what generalises it.
//
// KeyAttributes.ID() joins its fields with ':' and parseStorageKeyID
// disambiguates by segment count, so a separator inside the CN shifts every
// field after it: "a:b" is stored as "software:tls:a:b:rsa" and read back with
// CN == "b". The operation reports success, list_keys shows a key the caller
// did not ask for, and get_key and sign cannot reach it under the name it was
// created with.
//
// A key ID ending in "--v<digits>" is refused too, with
// *keyversion.ReservedKeyIDError: version n > 1 of key K is the backend key
// "K--v<n>", so such a name belongs to a version of another key.
func guardKeyID(keyID string) error {
	if err := validation.ValidateKeyID(keyID); err != nil {
		return &ErrKeyIDValidation{Err: err}
	}
	return keyversion.CheckKeyID(keyID)
}

// buildKeyAttributes constructs a types.KeyAttributes from a GenerateKeyRequest.
//
// The key's purpose is read with types.ParseKeyType, the vocabulary the
// transports already use for the same field. It used to be read with
// types.ParseCLIKeyType, which knows six of the thirteen names: a request for a
// "ca", "attestation", "idevid" or "storage" key silently became a signing key
// here while the same string became the named purpose in every transport that
// built its own attributes. The purpose is part of types.KeyAttributes.ID(), so
// the two paths stored the same request's key in two different places.
//
// storeType is the resolved backend's own Type(), not derived from
// backendName here: a backend registered under a non-keyword name (e.g.
// "token-a") is a legal registration, and StoreType must still name its real
// kind rather than the ParseStoreType(backendName) "unknown" that used to
// reach ID() for one (go-xkms#312).
func buildKeyAttributes(req *transport.GenerateKeyRequest, backendName string, storeType types.StoreType) (*types.KeyAttributes, error) {
	if err := guardKeyID(req.KeyID); err != nil {
		return nil, err
	}

	attrs := &types.KeyAttributes{
		CN:        req.KeyID,
		Backend:   backendName,
		StoreType: storeType,
		Partition: types.Partition(req.Partition),
	}

	// A TPM policy binds a TPM2 key's authPolicy to a named policy of the
	// tenant's TPM scope. Any other backend has no such binding, so naming
	// one there is refused rather than silently ignored.
	if req.TPMPolicy != "" {
		if storeType != types.StoreTPM2 {
			return nil, &ErrValidation{Sentinel: ErrTPMPolicyNotSupported, Detail: "tpm_policy is only valid on a TPM2 backend"}
		}
		attrs.TPMPolicy = req.TPMPolicy
	}

	// The request's hash was accepted and then discarded, so a caller that
	// asked for an SHA-384 key received one whose attributes named no digest
	// at all.
	hash, err := resolveKeyHash(req.Hash)
	if err != nil {
		return nil, err
	}
	attrs.Hash = hash

	attrs.KeyType = types.ParseKeyType(req.KeyType)
	// Default to signing key type if not specified or not a purpose name.
	if attrs.KeyType == 0 {
		attrs.KeyType = types.KeyTypeSigning
	}

	// Algorithm is required (enforced by GenerateKey before this is called);
	// KeyType is a purpose, never a fallback algorithm name.
	algorithm := req.Algorithm

	// Exportability is set before the symmetric branch returns, not after the
	// asymmetric parsing. It used to be assigned only at the end of this
	// function, which the symmetric early return skipped, so every symmetric
	// key generated through this API was stored non-exportable no matter what
	// the request asked for.
	//
	// The request is the authority. PKCS#11 v3.2 Table 30 makes a secret key
	// CKA_EXTRACTABLE by default, so the PKCS#11 module sends Exportable=true
	// unless the application's template says CK_FALSE; dropping the field made
	// C_GetAttributeValue(CKA_VALUE) fail on a key whose own attributes said it
	// was readable.
	attrs.Exportable = req.Exportable

	// Sensitivity is recorded alongside exportability and for the same reason:
	// it has to be assigned before the symmetric branch returns, because that
	// branch is the one that matters. CKA_SENSITIVE only ever withholds the
	// plaintext of a secret key, and secret keys leave this function early.
	attrs.Sensitive = req.Sensitive

	// Check for symmetric algorithms first
	if symAlgo := ParseSymmetricAlgorithm(algorithm); symAlgo != "" {
		// A bare "symmetric" or "secret" name selects no cipher of its own;
		// the key size chooses one. A request that named its cipher outright
		// (e.g. "aes-128-gcm") keeps it: the size is already implied by the
		// name, and an explicit KeySize here would either repeat or silently
		// override it. Before this, {algorithm: "symmetric", key_size: 128}
		// always produced an AES-256-GCM key here while the gRPC transport's
		// own duplicate of this function chose AES-128-GCM, and an
		// unrecognised size (512) was silently widened to the default rather
		// than refused -- the exact drift go-xkms#1214 unifies.
		if isBareSymmetricName(algorithm) && req.KeySize != 0 {
			sized, ok := unwrapSymmetricAlgorithms[req.KeySize]
			if !ok {
				return nil, &ErrValidation{
					Sentinel: ErrInvalidKeyAttributes,
					Detail:   fmt.Sprintf("invalid key size for symmetric key: %d (must be 128, 192, or 256)", req.KeySize),
				}
			}
			symAlgo = sized
		}
		attrs.SymmetricAlgorithm = symAlgo
		attrs.KeyType = types.KeyTypeSecret
		if err := validateKeyAttributes(attrs); err != nil {
			return nil, err
		}
		return attrs, nil
	}

	if err := applyAsymmetricAlgorithm(attrs, algorithm, req.KeySize, req.Curve); err != nil {
		if errors.Is(err, errAlgorithmNotAsymmetric) {
			return nil, &ErrValidation{Sentinel: ErrUnsupportedKeyAlgorithm, Detail: algorithm}
		}
		return nil, err
	}

	// KeyAttributes.Validate is the layer that enforces RSAKeySize2048 as the
	// minimum RSA modulus (pkg/types/types.go). Every RSA request this
	// service builds runs through it here, so a caller that asked for
	// fewer than 2048 bits is refused before a key is ever generated on any
	// backend -- PKCS#11 and TPM included (go-xkms#1204).
	if err := validateKeyAttributes(attrs); err != nil {
		return nil, err
	}

	return attrs, nil
}

// buildImportKeyAttributes constructs key attributes from an ImportKeyRequest.
//
// req.KeyType names the algorithm, and applyKeyTemplate resolves it, so an
// import describes its key exactly as UnwrapKeyByID and GetImportParameters
// describe theirs. Only the symmetric case used to be handled here; an
// asymmetric request produced attributes carrying a purpose and no algorithm,
// which either failed the backend's key-type check (RSA) or stored the key
// under an identifier no other code path constructs (ECDSA, Ed25519). See
// applyKeyTemplate for what that cost.
//
// A symmetric request cannot be answered by the generic key-type mapping
// because types.KeyAttributes.IsSymmetric is defined as SymmetricAlgorithm !=
// "" and every backend's ImportKey dispatches on it. Without the symmetric
// branch, an AES import reached the asymmetric path and its raw key bytes were
// handed to x509.ParsePKCS8PrivateKey, so ImportKey could not import a secret
// key at all -- through any transport, for any caller.
//
// The size is taken from KeySize with AESKeySize as the fallback. Both name the
// same quantity, but only KeySize survives every transport -- the gRPC
// ImportKeyRequest message has key_size and no aes_key_size field -- so reading
// AESKeySize first would make the same call behave differently over gRPC than
// over the unix socket. A zero size selects the AES-256 default, exactly as it
// does for UnwrapKeyByID, which shares the unwrapSymmetricAlgorithms table.
//
// Exportability is set here for symmetric material rather than taken from the
// request because ImportKeyRequest carries no field for it. PKCS#11 v3.2 §4.9
// Table 30 makes a secret key CKA_EXTRACTABLE by default, and an imported key
// that the backend will not release afterwards cannot be read back with
// C_GetAttributeValue(CKA_VALUE) or wrapped as a C_WrapKey target. Callers that
// must keep a key unextractable do not import it: the PKCS#11 module refuses to
// send CKA_EXTRACTABLE=CK_FALSE material here and keeps such a key local
// instead (see Module.CreateObject), so this default never widens a protection
// an application actually asked for. Asymmetric private keys stay
// non-exportable, which is what every backend's ExportKeyMaterial requires of
// them anyway.
//
// storeType is the resolved backend's own Type(), for the same reason
// buildKeyAttributes takes it rather than deriving it from backendName
// (go-xkms#312).
func buildImportKeyAttributes(req *transport.ImportKeyRequest, backendName string, storeType types.StoreType) (*types.KeyAttributes, error) {
	if req.KeyType == "" {
		// There is no honest default. The algorithm cannot be recovered from
		// the wrapped material at this layer, and guessing one stores the key
		// under an identifier that does not describe it.
		return nil, requiredField("key_type")
	}

	if err := guardKeyID(req.KeyID); err != nil {
		return nil, err
	}

	attrs := &types.KeyAttributes{
		CN:        req.KeyID,
		Backend:   backendName,
		StoreType: storeType,
		Partition: types.Partition(req.Partition),
	}

	hash, err := resolveKeyHash(req.Hash)
	if err != nil {
		return nil, err
	}
	attrs.Hash = hash

	keySize := req.KeySize
	if keySize == 0 && isSymmetricKeyTypeName(req.KeyType) {
		keySize = req.AESKeySize
	}

	if err := applyKeyTemplate(attrs, "key type", req.KeyType, keySize, req.Curve); err != nil {
		return nil, err
	}

	ApplyImportExportability(attrs, req.Exportable, req.Sensitive)

	return attrs, nil
}

// ApplyImportExportability records an import request's exportability choice
// on the key attributes the backend will store. The symmetric metadata record
// is write-once for Exportable, so the choice made here is the key's for its
// whole lifetime.
//
// An unset choice (nil) keeps the default every import path applied before
// the request could express one: true for symmetric material, because
// PKCS#11 v3.2 Table 30 makes a secret key CKA_EXTRACTABLE by default and a
// symmetric key the backend will not release can neither be read back nor
// wrapped; false for asymmetric material, as GenerateKeyRequest's zero value
// is. An explicit choice wins for either kind of material. Sensitive is
// carried as given; it is independent of Exportable, as it is on generate.
//
// The gRPC service and the REST handler build their import attributes
// themselves and call this so the three paths cannot drift on the one flag
// that cannot be corrected after the fact.
func ApplyImportExportability(attrs *types.KeyAttributes, exportable *bool, sensitive bool) {
	if exportable != nil {
		attrs.Exportable = *exportable
	} else {
		attrs.Exportable = attrs.IsSymmetric()
	}
	attrs.Sensitive = sensitive
}

// parseCurveString converts a curve name string to an elliptic.Curve, or nil
// when the name is not one of the supported NIST curves. It delegates to
// types.ParseCurve so the project has one curve-name table.
func parseCurveString(curve string) elliptic.Curve {
	parsed, err := types.ParseCurve(curve)
	if err != nil {
		return nil
	}
	return parsed
}

// ParseSymmetricAlgorithm attempts to parse an algorithm string as a symmetric algorithm.
// Returns empty string if the algorithm is not a recognized symmetric algorithm.
//
// It is exported because the gRPC and QUIC transports each carried a private
// copy of this mapping, which is how the same algorithm name could resolve
// differently depending on which socket the request arrived on.
func ParseSymmetricAlgorithm(algo string) types.SymmetricAlgorithm {
	lower := strings.ToLower(algo)
	switch {
	case strings.Contains(lower, "aes") || strings.Contains(lower, "chacha"):
		parsed := types.ParseAEADAlgorithm(algo)
		if parsed != "" {
			return parsed.ToSymmetricAlgorithm()
		}
	case lower == "symmetric" || lower == "secret":
		return types.SymmetricAES256GCM
	}
	return ""
}

// isBareSymmetricName reports whether algorithm names symmetric material
// generically ("symmetric", "secret") rather than a specific cipher
// ("aes-256-gcm", "chacha20-poly1305"). It is GenerateKey's own vocabulary
// for "the caller named no cipher, so the key size picks one"; the import
// ceremony's equivalent bare-name vocabulary is isSymmetricKeyTypeName,
// which additionally accepts "aes" because that is what ImportKeyRequest and
// GetImportParametersRequest's key_type field has always sent for it.
func isBareSymmetricName(algorithm string) bool {
	lower := strings.ToLower(algorithm)
	return lower == "symmetric" || lower == "secret"
}

// unsupportedHalf reports that backendName cannot serve the half of the
// import/export ceremony an operation needs: half is backend.ErrExportNotSupported
// for the side that exports, backend.ErrImportNotSupported for the side that
// imports. The error matches both ErrOperationNotSupported, the service's
// capability-boundary sentinel every transport maps to 501 / Unimplemented,
// and the precise backend sentinel, so a caller can tell which half was
// missing rather than reading an undifferentiated "import/export" refusal.
func unsupportedHalf(backendName string, half error) error {
	return &ErrBackendUnsupported{
		Sentinel: ErrOperationNotSupported,
		Backend:  validation.SanitizeForLog(backendName),
		Detail:   half.Error(),
		Cause:    half,
	}
}

// keyInfoFromAttrs renders a key's attributes, as listed from backendName, as
// the transport-neutral KeyInfo every transport's key listing and lookup
// reports.
func keyInfoFromAttrs(attrs *types.KeyAttributes, backendName string) transport.KeyInfo {
	info := transport.KeyInfo{
		KeyID:     attrs.CN,
		Backend:   backendName,
		KeyType:   attrs.KeyType.String(),
		Algorithm: attrs.AlgorithmString(),
		Partition: string(attrs.Partition),
	}
	if attrs.RSAAttributes != nil {
		info.KeySize = attrs.RSAAttributes.KeySize
	}
	if attrs.ECCAttributes != nil {
		info.Curve = types.CurveName(attrs.ECCAttributes.Curve)
	}
	return info
}

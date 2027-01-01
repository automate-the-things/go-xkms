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
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/validation"
)

// ListBackends returns information about all registered backends.
// Implements the BackendServicer interface.
func (s *XKMSService) ListBackends(ctx context.Context, opts ...transport.ListOption) ([]transport.BackendInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	backends := make([]transport.BackendInfo, 0, len(s.backends))
	for id, b := range s.backends {
		if b == nil || b.KeyProvider() == nil {
			// A backend without a key provider declares nothing.
			continue
		}
		kp := b.KeyProvider()
		caps := kp.Capabilities()

		backends = append(backends, transport.BackendInfo{
			ID:             id,
			Type:           string(kp.Type()),
			HardwareBacked: caps.HardwareBacked,
			Capabilities:   capabilitiesToTransport(caps),
		})
	}

	return backends, nil
}

// GetBackend returns information about a specific backend by ID.
// Implements the BackendServicer interface.
func (s *XKMSService) GetBackend(ctx context.Context, backendID string) (*transport.BackendInfo, error) {
	if err := validation.ValidateBackendName(backendID); err != nil {
		return nil, &ErrBackendNameValidation{Err: err}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	b, ok := s.backends[backendID]
	if !ok || b == nil || b.KeyProvider() == nil {
		return nil, &ErrBackendLookup{Sentinel: ErrBackendNotFound, Name: validation.SanitizeForLog(backendID)}
	}

	kp := b.KeyProvider()
	caps := kp.Capabilities()

	return &transport.BackendInfo{
		ID:             backendID,
		Type:           string(kp.Type()),
		HardwareBacked: caps.HardwareBacked,
		Capabilities:   capabilitiesToTransport(caps),
	}, nil
}

// capabilitiesToTransport converts a types.Capabilities to a transport.BackendCapabilities.
func capabilitiesToTransport(caps types.Capabilities) transport.BackendCapabilities {
	return transport.BackendCapabilities{
		Keys:                caps.Keys,
		HardwareBacked:      caps.HardwareBacked,
		Signing:             caps.Signing,
		Decryption:          caps.Decryption,
		KeyRotation:         caps.KeyRotation,
		SymmetricEncryption: caps.SymmetricEncryption,
		Sealing:             caps.Sealing,
		Import:              caps.Import,
		Export:              caps.Export,
		KeyAgreement:        caps.KeyAgreement,
		ECIES:               caps.ECIES,
		Attestation:         caps.Attestation,
		QuantumSigning:      caps.QuantumSigning,
		KeyEncapsulation:    caps.KeyEncapsulation,
	}
}

// Algorithms reports the cryptographic algorithms this service supports
// and which of its backends provide each one. The inventory is derived
// from the backends configured on s (discoverAlgorithms), the same ones
// whose CA key the key-derived defaults are chosen under (signerKey), and
// is safe to serve before a caller has authenticated. Besides the key algorithms it
// lists signatures, hashes, AEADs, key wraps and key-encapsulation suites
// (crypto-agility contract §1). An authenticated caller also gets the set
// its tenant may use (§4): the supported names filtered by the operator
// policy and its tenant's; an anonymous caller gets none.
//
// Discovery never fails: when the caller's set cannot be computed (the
// policy store cannot be read, or a stored policy leaves a use nothing
// allowed) the caller gets the public answer without an allowed set, as an
// anonymous caller does, and the cause is logged on the server, never
// returned. The set is informative only: every use is still checked against
// both policies when it happens (cryptoagility.Allowed), so the missing set
// admits nothing.
func (s *XKMSService) Algorithms(ctx context.Context) (*transport.AlgorithmsResponse, error) {
	resp := s.discoverAlgorithms()
	if auth.GetIdentity(ctx) == nil {
		return resp, nil
	}
	allowed, err := s.callerAllowedAlgorithms(ctx, resp)
	if err != nil {
		slog.Warn("algorithm discovery: the caller's allowed set could not be computed; serving the public answer",
			slog.Any("error", err))
		return resp, nil
	}
	resp.Allowed = allowed
	return resp, nil
}

// discoverAlgorithms describes the algorithms of the backends configured on
// s, not those of the process-wide service (DiscoverAlgorithms): an instance built with
// NewService advertises what its own backends declare.
func (s *XKMSService) discoverAlgorithms() *types.AlgorithmsResponse {
	names, caps, providers := s.backendCapabilities()
	sortBackends(names)
	return buildAlgorithms(names, func(name string) (types.Capabilities, error) {
		c, ok := caps[name]
		if !ok {
			return types.Capabilities{}, ErrBackendNotFound
		}
		return c, nil
	}, func(name string) types.BackendType { return providers[name] })
}

// backendCapabilities returns the names, capabilities and key provider
// types of the backends configured on s, read under the service's read lock, which is released
// on every exit. A nil backend, or one whose key provider is nil,
// declares nothing and is left out, so an anonymous discovery request
// never dereferences it.
func (s *XKMSService) backendCapabilities() ([]BackendType, map[string]types.Capabilities, map[string]types.BackendType) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]BackendType, 0, len(s.backends))
	caps := make(map[string]types.Capabilities, len(s.backends))
	providers := make(map[string]types.BackendType, len(s.backends))
	for name, b := range s.backends {
		if b == nil {
			continue
		}
		kp := b.KeyProvider()
		if kp == nil {
			continue
		}
		providers[name] = kp.Type()
		names = append(names, BackendType(name))
		caps[name] = kp.Capabilities()
	}
	return names, caps, providers
}

// callerAllowedAlgorithms is the set the caller's tenant may use: the
// supported names of resp filtered by the operator policy and the tenant's.
func (s *XKMSService) callerAllowedAlgorithms(ctx context.Context, resp *transport.AlgorithmsResponse) (*types.AllowedAlgorithms, error) {
	tenant, err := policyTenant(ctx, "discover algorithms", "")
	if err != nil {
		return nil, err
	}
	operator, tenantPolicy, err := s.CryptoPolicies(ctx)
	if err != nil {
		return nil, err
	}
	keys := append(s.declaredBackendKeys(), s.declaredSymmetricKeys()...)
	return allowedAlgorithmsUnder(resp, keys, tenant, operator, tenantPolicy, s.tenantIssuerKey(ctx, tenant), s.signerKey())
}

// declaredBackendKeys returns the asymmetric keys the configured backends
// declare, each limited to the signatures its own backend makes with it
// (withProviderSignatures). The keys of the joined response do not say which
// backend holds which: with an RSA-2048 key on a backend that signs PSS and
// an RSA-3072 key on one that does not, a 3072-bit minimum would leave PSS
// offered although no key can make it.
func (s *XKMSService) declaredBackendKeys() []*cryptoagility.Key {
	names, caps, providers := s.backendCapabilities()
	var keys []*cryptoagility.Key
	for _, name := range names {
		own := BuildAlgorithmsResponse([]BackendType{name}, func(backend string) (types.Capabilities, error) {
			return caps[backend], nil
		})
		for _, key := range declaredKeys(own) {
			keys = append(keys, withProviderSignatures(providers[string(name)], key))
		}
	}
	return keys
}

// declaredSymmetricKeys returns the AES keys the configured backends
// declare (Capabilities.KeyAlgorithms.Symmetric), one per key size, so a
// key-service wrap under an AES key is offered only where a backend holds
// one. A ChaCha20 key wraps nothing and is left out. What a backend can
// wrap is decided by its provider's type (KeyProvider().Type()), never by
// the instance name it is registered under. WrapKeyByID performs AES-KW
// and AES-KWP with the wrapping key's raw material
// (rawSymmetricWrappingKey), which only some providers release
// (rawSymmetricBackends), and AES-GCM through the key's encrypter, whose
// nonce and tag only some providers return apart from the ciphertext
// (framedAEADBackends). An AES key carries the names it can be used with:
// every name less the wraps no backend holding that key size can perform
// (rawMaterialWraps, framedAEADWraps), so discovery never offers
// AES_256_KWP or AES_GCM on an AWS KMS key whose Raw always fails and
// whose ciphertext is one opaque blob. A key size some backend holds with
// raw material, or with a framed AEAD, keeps those wraps.
func (s *XKMSService) declaredSymmetricKeys() []*cryptoagility.Key {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw := make(map[int]bool)
	framed := make(map[int]bool)
	sizes := make(map[int]bool)
	for _, b := range s.backends {
		if b == nil {
			continue
		}
		provider := b.KeyProvider()
		if provider == nil {
			continue
		}
		// The provider's own type, never the configurable instance name
		// the backend is registered under.
		kind := provider.Type()
		for _, alg := range provider.Capabilities().KeyAlgorithms.Symmetric {
			switch alg {
			case types.SymmetricAES128GCM, types.SymmetricAES192GCM, types.SymmetricAES256GCM:
			default:
				continue
			}
			sizes[alg.KeySize()] = true
			if rawSymmetricBackends[kind] {
				raw[alg.KeySize()] = true
			}
			if framedAEADBackends[kind] {
				framed[alg.KeySize()] = true
			}
		}
	}
	var keys []*cryptoagility.Key
	for _, bits := range slices.Sorted(maps.Keys(sizes)) {
		key := &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmAES), Bits: bits}
		if !raw[bits] || !framed[bits] {
			key.Names = namesWithout(func(name cryptoagility.Name) bool {
				return (!raw[bits] && rawMaterialWraps(name)) || (!framed[bits] && framedAEADWraps(name))
			})
		}
		keys = append(keys, key)
	}
	return keys
}

// rawSymmetricBackends are the providers whose symmetric keys release their
// raw material in-process (types.SymmetricKey.Raw), the only ones
// WrapKeyByID can run AES-KW and AES-KWP under: the software backends and
// Azure Key Vault's local symmetric keys. AWS KMS, GCP KMS, Vault Transit,
// PKCS#11, TPM 2.0 and the phone keep it inside the device or service.
var rawSymmetricBackends = map[types.BackendType]bool{
	types.BackendTypeSoftware:  true,
	types.BackendTypeSymmetric: true,
	types.BackendTypeAzureKV:   true,
}

// rawMaterialWraps reports whether WrapKeyByID performs the wrap with the
// wrapping key's raw material: the mechanisms of wrapMechanisms that read
// it through rawSymmetricWrappingKey (AES-KW and AES-KWP).
func rawMaterialWraps(name cryptoagility.Name) bool {
	mech, ok := wrapMechanisms[types.KeyWrapAlgorithm(name)]
	return ok && (mech.kind == kindAESKW || mech.kind == kindAESKWP)
}

// framedAEADBackends are the providers whose AES-GCM encrypter returns the
// 12-byte nonce and the tag apart from the ciphertext
// (types.EncryptedData.Nonce and Tag), the framing wrapAESGCM needs: the
// software backends, Azure Key Vault's local symmetric keys, PKCS#11
// tokens and TPM 2.0. AWS KMS, GCP KMS, Vault Transit and the phone return
// one opaque ciphertext blob and no nonce or tag.
var framedAEADBackends = map[types.BackendType]bool{
	types.BackendTypeSoftware:  true,
	types.BackendTypeSymmetric: true,
	types.BackendTypeAzureKV:   true,
	types.BackendTypePKCS11:    true,
	types.BackendTypeSoftHSM:   true,
	types.BackendTypeTPM2:      true,
}

// framedAEADWraps reports whether WrapKeyByID performs the wrap through
// the wrapping key's encrypter and frames its nonce and tag (AES-GCM).
func framedAEADWraps(name cryptoagility.Name) bool {
	mech, ok := wrapMechanisms[types.KeyWrapAlgorithm(name)]
	return ok && mech.kind == kindAESGCM
}

// namesWithout is every name of the identifier tables (the registry's,
// LUKS2's and the formats') less the ones excluded reports: the names a key
// can be used with when some wraps or signatures cannot run under it.
func namesWithout(excluded func(cryptoagility.Name) bool) cryptoagility.Set {
	set := make(cryptoagility.Set)
	for _, ids := range [][]cryptoagility.Identifier{cryptoagility.Identifiers(),
		cryptoagility.LUKS2Identifiers(), cryptoagility.FormatIdentifiers()} {
		for _, id := range ids {
			if !excluded(id.Name) {
				set[id.Name] = struct{}{}
			}
		}
	}
	return set
}

// tenantIssuerCertificates is the optional part of TenantRecords that
// reads the certificate of the CA signing a tenant's certificates,
// resolved as ACME finalization resolves it: none for a tenant it would
// refuse, the tenant CA's KMS certificate, or the global CA only when an
// active record selects it (pkg/acme/admin
// TenantAwareAdminService.TenantIssuerCertificate). A positively absent
// issuer is an error wrapping ErrCertNotFound; any other error is a
// failed lookup.
type tenantIssuerCertificates interface {
	TenantIssuerCertificate(ctx context.Context, tenantID string) (*x509.Certificate, error)
}

// tenantIssuerKey is the key of the CA that signs the tenant's
// certificates, as the policies rate it, for the certificate-issuer
// default: the key of the certificate tenantIssuer resolves, which SignCSR
// signs under too, and nil when it cannot be read.
func (s *XKMSService) tenantIssuerKey(ctx context.Context, tenant string) *cryptoagility.Key {
	cert, err := s.tenantIssuer(ctx, tenant)
	if err != nil || cert == nil {
		return nil
	}
	key, err := cryptoagility.KeyFromPublic(cert.PublicKey)
	if err != nil {
		return nil
	}
	return key
}

// tenantIssuer is the certificate of the CA that signs the tenant's
// certificates, the one issuer algorithm discovery (tenantIssuerKey) and
// SignCSR and IssueCertificate (refuseOtherIssuer) all read. With tenant
// records that read a tenant's issuer certificate it is the one they
// resolve; without them, or when they select no issuer of their own (an
// error wrapping ErrNotConfigured: ACME disabled, or the system tenant
// with no record), every certificate is signed by the service-wide CA. A
// positively absent issuer is an error wrapping ErrCertNotFound.
func (s *XKMSService) tenantIssuer(ctx context.Context, tenant string) (*x509.Certificate, error) {
	if err := s.tenantRecordsAwaited(); err != nil {
		return nil, err
	}
	if records, ok := s.tenantRecords.load().(tenantIssuerCertificates); ok {
		cert, err := records.TenantIssuerCertificate(ctx, tenant)
		if !errors.Is(err, ErrNotConfigured) {
			return cert, err
		}
	}
	ca := s.ca.load()
	if ca == nil || !ca.IsInitialized() {
		return nil, fmt.Errorf("no CA is initialized: %w", ErrCertNotFound)
	}
	return ca.CACertificate()
}

// signerKey is the service-wide CA key, as the policies rate it: the key
// that signs transparency-log heads, and certificates when no tenant
// records resolve a tenant's own CA (tenantIssuerKey); nil when no CA is
// initialized or its key cannot be read or rated.
func (s *XKMSService) signerKey() *cryptoagility.Key {
	ca := s.ca.load()
	if ca == nil || !ca.IsInitialized() {
		return nil
	}
	cert, err := ca.CACertificate()
	if err != nil || cert == nil {
		return nil
	}
	key, err := cryptoagility.KeyFromPublic(cert.PublicKey)
	if err != nil {
		return nil
	}
	return key
}

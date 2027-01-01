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

// Package ca provides a TrustedCA implementation for certificate authority operations.
//
// # CA Lifecycle
//
// The CA struct implements the TrustedCA interface and follows a three-phase lifecycle:
//
//  1. Construction (New): Creates a CA instance with provided configuration, keystore,
//     and certificate store. The CA is not operational at this point.
//
//  2. Initialization: Choose one of:
//     - Init(): For new CAs - generates root/intermediate certificates
//     - Load(): For existing CAs - loads certificates from storage
//
//  3. Operations: Once initialized, the CA can sign CSRs, issue certificates,
//     generate CRLs, and perform other CA operations.
//
// # Thread Safety
//
// The CA implementation is fully thread-safe. All public methods use proper
// synchronization via read-write mutexes. The underlying keystore and certificate
// store also provide their own thread safety guarantees.
//
// # Example Usage
//
//	// Create configuration
//	config := ca.DefaultMultiIdentityCAConfig()
//	config.Identity[0].Subject.CommonName = "My Root CA"
//
//	// Set up storage
//	keystore, _ := xkms.New(&xkms.BackendConfig{...})
//	certStore := certstore.New(...)
//
//	// Create CA with parameters
//	params := &ca.Params{
//	    Config:    config,
//	    KeyStore:  keystore,
//	    CertStore: certStore,
//	}
//	trustedCA, err := ca.New(params)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// Initialize new CA (or use Load() for existing CA)
//	if err := trustedCA.Init(ctx); err != nil {
//	    log.Fatal(err)
//	}
//
//	// CA is now ready for operations
//	cert, err := trustedCA.IssueCertificate(ctx, &ca.CertificateRequest{...})
package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/internal/boundkey"
	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/acme/ct"
	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
)

// Params contains the parameters for creating a new CA instance.
//
// All required fields must be non-nil. Optional fields will use sensible
// defaults if not provided.
type Params struct {
	// Config contains the per-CA configuration including identity, validity,
	// and certificate extensions.
	// Required.
	Config *CAConfig

	// KeyAttributes provides the runtime key attributes for the CA's key pair.
	// Typically derived from Identity.ToKeyAttributes(ctx) when using
	// MultiIdentityCAConfig, or constructed directly.
	// Required.
	KeyAttributes *types.KeyAttributes

	// KeyStore provides cryptographic key storage and operations for
	// non-CA-signing-key paths (TLS certificate issuance, CSR signing for
	// leaf certificates, and the certificate cache). CA signing keys
	// (Identity.Keys) are always routed through BackendForStore.
	// Required.
	KeyStore xkms.Backend

	// CertStore provides certificate storage and management.
	// All CA and issued certificates are stored through this interface.
	// Required.
	CertStore certstore.CertStore

	// SerialGen provides serial number generation for certificates.
	// If nil, a memory-based serial generator is used.
	// For production use, provide a persistent serial generator.
	// Optional.
	SerialGen SerialGenerator

	// Profiles provides certificate profile management.
	// If nil, default profiles (server, client, etc.) are registered.
	// Optional.
	Profiles ProfileRegistry

	// ObjectStore provides blob storage for CA-adjacent artifacts that don't
	// fit the CertStore's CN-keyed model: cross-signed certificates, AIA
	// trust-chain cache, CRL snapshots, attestation evidence, TCG-CSR-IDEVID
	// blobs. Consumed by trust_chain.go, cross_signing.go, attestation.go
	// and tpm_enrollment.go. If nil, features that require an object store
	// return ErrObjectStoreRequired when invoked.
	// Optional.
	ObjectStore qrdbstorage.Storage

	// RevocationStore durably persists certificate revocations and the
	// derived CRL artifact in the datastore so both survive restarts and
	// replicate under Raft. Required. There is no fallback to ObjectStore or
	// to in-memory-only tracking.
	RevocationStore storage.Backend

	// Identity carries one or two CA identities for the multi-identity
	// constructors NewCA, NewParentCA, and NewIntermediateCA. Identity[0]
	// is the root; Identity[1] (if present) is the intermediate. Leave empty
	// when calling the single-identity New constructor via Config /
	// KeyAttributes. Optional.
	Identity []Identity

	// KeyStoreFactory resolves a KeyStore per-CA, keyed on the CA's
	// subject CN. When set, NewCA / NewParentCA / NewIntermediateCA invoke
	// the factory for each identity instead of using the shared KeyStore
	// field. Optional.
	KeyStoreFactory KeyStoreFactoryFunc

	// CertStoreFactory resolves a CertStore per-CA CN. See
	// KeyStoreFactory for semantics. Optional.
	CertStoreFactory CertStoreFactoryFunc

	// ObjectStoreFactory resolves an object store per-CA CN. Factories
	// may return (nil, nil) to indicate the CA has no object store.
	// Optional.
	ObjectStoreFactory ObjectStoreFactoryFunc

	// BackendForStore resolves an xkms.Backend per (CA CN, StoreType). The
	// constructors call it for every unique StoreType in the CA identity's
	// Keys and build an internal keystoreMap; every CA signing key is routed
	// to the matching backend at generation and signing time.
	//
	// Required. There is no fallback to a single shared KeyStore for every
	// StoreType: a caller with a single uniform backend supplies a factory
	// that returns it for every StoreType, making that an explicit choice
	// rather than an implicit default.
	BackendForStore BackendForStoreFunc

	// RequireKeyPassword mirrors MultiIdentityCAConfig.RequireKeyPassword for
	// the single-identity (New / NewParentCA) and multi-identity (NewCA /
	// NewIntermediateCA) constructors. When true, getOrGenerateCAKey rejects
	// an empty key password with ErrKeyPasswordRequired before any key
	// generation I/O occurs. The default (false) allows plaintext PKCS#8 keys,
	// which is appropriate when the storage layer provides equivalent
	// protection. Optional.
	RequireKeyPassword bool

	// ExpectedRootSPKI mirrors MultiIdentityCAConfig.ExpectedRootSPKI: the
	// pin of the root CA key. Optional; empty means no pin.
	ExpectedRootSPKI string

	// AuditLogger records CA lifecycle events (root/intermediate
	// initialization, CRL generation, cross-signing) per the go-xkms audit
	// write-failure policy (docs/audit-log/engineering.md): every CA
	// lifecycle action is SeveritySecurity, so a failed write refuses the
	// operation rather than let it complete unaudited. A nil logger disables
	// audit logging for the CA entirely (opt-in wiring) and is not itself a
	// failure. Optional.
	AuditLogger qrdbsdk.NodeAuditLogger

	// TransparencyLog, when set, receives a cert-issued entry for every
	// issued certificate and a revoked entry for every revocation
	// (docs/SPEC.md, transparency-log). Nil appends nothing.
	TransparencyLog tlog.Appender

	// IssuanceLog receives the cert-issued transparency log entry of every
	// certificate the CA issues through SignCSR, IssueCertificate and
	// IssueCertificateWithProfile (SPEC row transparency-log, #2661). The
	// entry is written before the certificate is stored or returned; a
	// failed append refuses the issuance (ErrIssuanceLogFailed). A CA with
	// no IssuanceLog refuses every such issuance (ErrIssuanceLogRequired)
	// unless UnloggedIssuance is set. Exclusive with UnloggedIssuance.
	IssuanceLog IssuanceLog

	// UnloggedIssuance is the explicit opt-out from the transparency log:
	// the CA issues with no log entry. It is internal: no configuration
	// setting, file key, flag or environment variable reaches it. It exists
	// for the node's CAs until the verifiable log is connected as their
	// IssuanceLog, and for tests. Building a CA with it logs nothing: its
	// builder warns (compose.BuildCA, the cluster bootstrap CA and the init
	// ceremony do). The default (false) refuses to issue without a log. Exclusive with IssuanceLog. Optional.
	UnloggedIssuance bool
}

// Validate checks that all required parameters are present.
func (p *Params) Validate() error {
	if p.Config == nil {
		return ErrInvalidConfig
	}
	if err := validateIssuanceLog(p.IssuanceLog, p.UnloggedIssuance); err != nil {
		return err
	}
	if err := p.Config.Validate(); err != nil {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf("%v", err)}
	}
	if p.KeyAttributes == nil {
		return &errs.Detail{Err: ErrInvalidConfig, Detail: "key attributes are required"}
	}
	if p.KeyStore == nil {
		return ErrKeyStoreRequired
	}
	if p.CertStore == nil {
		return ErrCertStoreRequired
	}
	if p.BackendForStore == nil {
		return ErrBackendForStoreRequired
	}
	if p.RevocationStore == nil {
		return ErrRevocationStoreRequired
	}
	return nil
}

// CA implements the TrustedCA interface for certificate authority operations.
//
// CA is designed to be embedded by higher-level CA implementations such as
// ACME servers or enterprise PKI systems. It provides all core CA functionality
// including certificate signing, issuance, revocation, and CRL generation.
//
// Thread-safe: All methods are safe for concurrent use.
type CA struct {
	// Configuration (multi-identity for internal hierarchy management)
	config *MultiIdentityCAConfig

	// caConfig is the flat per-CA configuration provided via Params.
	caConfig *CAConfig

	// inputIdentity preserves the full Identity (including its multi-key
	// configuration) as passed to NewParentCA / NewIntermediateCA / NewCA.
	// When non-nil, IssuingIdentity() returns a copy of it verbatim so that
	// the caller's multi-key slice is not lost by the flat-CAConfig round
	// trip. nil when the CA is constructed via New(*Params) directly.
	inputIdentity *Identity

	// keyAttrs holds the runtime key attributes for the CA's key pair.
	keyAttrs *types.KeyAttributes

	// Storage backends
	// keyStore backend used for non-CA-signing-key operations (TLS
	// certificates, leaf CSR signing, certificate cache).
	keyStore  xkms.Backend
	certStore certstore.CertStore

	// keystoreMap holds one xkms.Backend per StoreType for this CA instance,
	// populated by the constructors from the required Params.BackendForStore.
	// Every CA signing key is routed through this map. Read-only after
	// construction, so concurrent reads via resolveKeyBackend need no
	// synchronization.
	keystoreMap map[types.StoreType]xkms.Backend

	// identityKeystores routes each CA identity's key to the backend
	// BackendForStore resolved for that identity's common name and store
	// type, so identities of one hierarchy with distinct stores of the same
	// type (the root and the TPM endorsement intermediate) never share one.
	// nil outside NewHierarchicalCA; read-only after construction.
	identityKeystores map[string]map[types.StoreType]xkms.Backend

	// objectStore is the optional blob store for cross-signed certs, AIA
	// trust-chain cache, and attestation evidence. May be nil; features that
	// require it return ErrObjectStoreRequired in that case.
	objectStore qrdbstorage.Storage

	// revocationStore durably persists revocation records and the derived CRL
	// artifact in the datastore so both survive restarts (and replicate under
	// Raft). Always non-nil on a constructed CA: Params.Validate() rejects a
	// nil RevocationStore. There is no fallback to objectStore or to
	// in-memory-only tracking.
	revocationStore storage.Backend
	// revocationLogMu serialises completion of pending revocation-log appends.
	revocationLogMu sync.Mutex
	// revocationLogAppended holds the claims this CA appended but has not cleared yet.
	revocationLogAppended map[string]struct{}
	// deferredIssuanceMu serialises writing and flushing deferred issuance entries.
	deferredIssuanceMu sync.Mutex
	// deferredIssuanceAppended holds the deferred issuance keys this CA
	// appended to the log but could not delete yet: a later flush deletes
	// them without appending them again.
	deferredIssuanceAppended map[string]struct{}

	// Serial number generator
	serialGen SerialGenerator

	// Certificate profiles
	profiles ProfileRegistry

	// CA certificates (cached after initialization)
	rootCert         *x509.Certificate
	intermediateCert *x509.Certificate

	// issuerAncestors are the CA certificates between intermediateCert and
	// the root, nearest first, when the selected issuer is not a child of
	// the root (an offline root's deeper hierarchy, go-xkms#3061). The
	// chains served to clients carry them. Guarded by mu.
	issuerAncestors []*x509.Certificate

	// endorsementCert is the TPM endorsement intermediate's certificate,
	// verified against the root, its own key and its constraints when Init
	// creates it or Load reads it (verifyEndorsementIssuer). EK issuance and
	// EndorsementIssuerCertificate use this copy, never a fresh lookup in
	// the CN-keyed certificate store, where issuance and import can replace
	// a record. nil when the hierarchy has no such intermediate. Guarded by mu.
	endorsementCert *x509.Certificate

	// Revocation tracking
	revocations      map[string]*RevocationInfo
	revocationsMutex sync.RWMutex

	// pendingEnrollments holds TCG enrollments whose credential challenge
	// has been issued but whose activation secret has not yet returned.
	// The zero value is ready to use.
	pendingEnrollments pendingEnrollmentStore

	// pendingAKActivations holds AK certificate requests whose credential
	// challenge has been issued by BeginAKActivation but whose activation
	// secret has not yet returned. Kept apart from pendingEnrollments so an
	// id from one ceremony never completes the other. The zero value is
	// ready to use.
	pendingAKActivations pendingEnrollmentStore

	// EK credential challenges BeginEKActivation sent, and the activations
	// CompleteEKActivation verified (each spent by one IssueEKCertificate),
	// live in revocationStore, shared by every replica (#2875); a CA built
	// without one keeps them in ekActivationMemory. newEKChallenge builds the challenge; tests replace it to learn
	// the secret a TPM would recover. Nil means tpm2.NewCredentialChallenge.
	ekActivationMemory     storage.Backend
	ekActivationMemoryOnce sync.Once
	newEKChallenge         func(ekPub crypto.PublicKey, activationKeyName []byte) (*tpm2.CredentialChallenge, []byte, error)

	// clock is the time source CRL generation and staleness detection use
	// (see now() in crl_persistence.go). nil in production, which falls
	// back to time.Now(); tests inject a fixed/advancing clock to make
	// regenerate-on-read behavior deterministic instead of sleeping out a
	// real validity window.
	clock Clock

	// crlMu serializes CRL generation so each CRL number is read and persisted as one step.
	crlMu sync.Mutex

	// issueLocks serialises key acquisition and certificate publication
	// under a name with revocation cleanup under the same name (see
	// issuance_lock.go). It is shared by every CA in the process over the
	// same certificate and revocation stores; read it through
	// issuanceGuard, which resolves it on first use.
	issueLocks     *issuanceLocks
	issueLocksOnce sync.Once

	// fetchClient downloads the PKI objects certificate extensions point at
	// (AIA caIssuers certificates, CRL distribution points). nil in
	// production, which uses the address-filtered pkiFetchClient (see
	// pki_fetch.go); tests inject a client that may reach an httptest
	// server on loopback.
	fetchClient *http.Client

	// auditLogger records CA lifecycle events (see Params.AuditLogger and
	// pkg/ca/audit.go). nil disables audit logging for this CA instance.
	auditLogger qrdbsdk.NodeAuditLogger

	// transparencyLog receives the CA's transparency-log entries (see
	// Params.TransparencyLog); nil appends nothing.
	transparencyLog tlog.Appender

	// issuanceLog receives the cert-issued entry of every issued
	// certificate (see Params.IssuanceLog). nil with unloggedIssuance unset
	// refuses issuance.
	issuanceLog IssuanceLog

	// unloggedIssuance is the explicit opt-out from the transparency log
	// (see Params.UnloggedIssuance).
	unloggedIssuance bool

	// secondaryKeyErr records the error from the most recent
	// initSecondaryKeys call during Init, or nil if every secondary key
	// (Keys[1..n] of the identity) generated successfully or the identity
	// has none. Secondary-key generation is deliberately best-effort during
	// Init — the CA is usable once the primary (Keys[0]) certificate
	// exists, so a secondary-key failure must not fail Init — but the
	// failure is not discarded: it is retained here so SecondaryKeyInitError
	// lets a caller detect a partially provisioned multi-key CA instead of
	// the failure vanishing silently. Guarded by mu.
	secondaryKeyErr error

	// State management
	// Using atomic for lock-free read of initialized state
	initialized atomic.Bool

	// awaiting is true while a CA under an offline root waits for a
	// certificate the offline root signs (see offline_root.go); every
	// operation that needs a working CA then reports ErrAwaitingIssuedCA.
	awaiting atomic.Bool

	// offlineChainNotAfter is the earliest NotAfter, in Unix seconds, of
	// the active offline chain (the selected issuer, its ancestors and the
	// offline root), set when the hierarchy is activated; 0 when there is
	// none. Issuance is refused once it passes (#3405).
	offlineChainNotAfter atomic.Int64

	// offlineIssuerNotAfter maps each CA of the active offline hierarchy,
	// by common name, to the earliest NotAfter (Unix seconds) of its own
	// chain: the CA, its ancestors and the offline root. An issuer other
	// than the selected one (the TPM endorsement CA, a named cluster
	// issuer) is held to its own chain's validity (#3413).
	offlineIssuerNotAfter atomic.Pointer[map[string]int64]

	// offlineActive maps each child of the offline root, by common name, to
	// the DER of the certificate the active chain was built from. A working
	// CA whose chain expired compares it with the import claims to find a
	// renewal another node imported (#3339).
	offlineActive atomic.Pointer[map[string][]byte]

	// Mutex for write operations that modify CA state
	mu sync.RWMutex
}

// Compile-time interface compliance check
var _ TrustedCA = (*CA)(nil)

// signatureAlgorithmToName converts an x509.SignatureAlgorithm to a
// types.SignatureAlgorithmName for use in KeyConfig serialization. An unset
// algorithm stays unset, so that Identity.GetSignatureAlgorithm derives it from
// the key. One without a name here keeps its number as its name, which no
// parser knows: signing with it is refused instead of replaced.
func signatureAlgorithmToName(algo x509.SignatureAlgorithm) types.SignatureAlgorithmName {
	switch algo {
	case x509.MD2WithRSA:
		return types.SigMD2WithRSA
	case x509.MD5WithRSA:
		return types.SigMD5WithRSA
	case x509.SHA1WithRSA:
		return types.SigSHA1WithRSA
	case x509.SHA256WithRSA:
		return types.SigSHA256WithRSA
	case x509.SHA384WithRSA:
		return types.SigSHA384WithRSA
	case x509.SHA512WithRSA:
		return types.SigSHA512WithRSA
	case x509.SHA256WithRSAPSS:
		return types.SigSHA256WithRSAPSS
	case x509.SHA384WithRSAPSS:
		return types.SigSHA384WithRSAPSS
	case x509.SHA512WithRSAPSS:
		return types.SigSHA512WithRSAPSS
	case x509.DSAWithSHA1:
		return types.SigDSAWithSHA1
	case x509.DSAWithSHA256:
		return types.SigDSAWithSHA256
	case x509.ECDSAWithSHA1:
		return types.SigECDSAWithSHA1
	case x509.ECDSAWithSHA256:
		return types.SigECDSAWithSHA256
	case x509.ECDSAWithSHA384:
		return types.SigECDSAWithSHA384
	case x509.ECDSAWithSHA512:
		return types.SigECDSAWithSHA512
	case x509.PureEd25519:
		return types.SigEd25519
	case x509.UnknownSignatureAlgorithm:
		return ""
	default:
		return types.SignatureAlgorithmName(algo.String())
	}
}

// checkSignatureAlgorithmNames refuses a configured signature algorithm that no
// parser knows, at any key of the identities. Key attributes cannot carry the
// name: a misspelled one would become an unset algorithm there, and the CA
// would sign with the one that fits the key. It then refuses one that does not
// fit its key (checkSignatureAlgorithmsFit).
func checkSignatureAlgorithmNames(identities []Identity) error {
	for i := range identities {
		for _, key := range identities[i].Keys {
			if key == nil || key.SignatureAlgorithm == "" {
				continue
			}
			if _, err := types.ParseSignatureAlgorithm(string(key.SignatureAlgorithm)); err != nil {
				return &errs.Wrapped{Msg: fmt.Sprintf(
					"signature algorithm %q of CA identity %q", key.SignatureAlgorithm, identities[i].Subject.CommonName), Err: err}
			}
		}
	}
	return checkSignatureAlgorithmsFit(identities)
}

// checkSignatureAlgorithmsFit refuses with ErrInvalidConfig a signature
// algorithm named for a key that cannot sign with it, at any key of the
// identities. The one DefaultKeyConfig names passes: a configuration made from
// the default carries it beside a key of another algorithm, and its issuer
// signs with the one that fits (issuerSignatureAlgorithm). A name no parser
// knows passes too; checkSignatureAlgorithmNames and Init refuse it.
func checkSignatureAlgorithmsFit(identities []Identity) error {
	for i := range identities {
		for _, key := range identities[i].Keys {
			if key == nil || key.SignatureAlgorithm == "" {
				continue
			}
			algo, err := types.ParseSignatureAlgorithm(string(key.SignatureAlgorithm))
			if err != nil {
				continue
			}
			keyAlgorithm, err := types.ParseKeyAlgorithm(string(key.KeyAlgorithm))
			if err != nil {
				continue
			}
			if !signatureAlgorithmFits(algo, keyAlgorithm) && !inheritedMisfit(algo, keyAlgorithm) {
				return &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf(
					"signature algorithm %s does not fit the %s key of CA identity %q", algo, keyAlgorithm, identities[i].Subject.CommonName)}
			}
		}
	}
	return nil
}

// caConfigToMultiIdentity converts a flat CAConfig to a MultiIdentityCAConfig
// with a single identity. This allows callers using the flat CAConfig (e.g.,
// go-qrdb) to work with the internal multi-identity CA implementation.
func caConfigToMultiIdentity(cfg *CAConfig, keyAttrs *types.KeyAttributes) *MultiIdentityCAConfig {
	// Determine the CN
	cn := cfg.Identity
	if cfg.Subject != nil && cfg.Subject.CommonName != "" {
		cn = cfg.Subject.CommonName
	}

	// Determine store type
	storeType := cfg.StoreType
	if storeType == "" {
		storeType = types.StoreSoftware
	}

	// Build key config from key attributes
	var keys []*types.KeyConfig
	if keyAttrs != nil {
		keyConfig := &types.KeyConfig{
			KeyAlgorithm:       types.ParseKeyAlgorithmString(keyAttrs.KeyAlgorithm.String()),
			Hash:               types.ParseHashName(keyAttrs.Hash.String()),
			SignatureAlgorithm: signatureAlgorithmToName(keyAttrs.SignatureAlgorithm),
			StoreType:          storeType,
			KeyType:            types.ParseKeyTypeString(keyAttrs.KeyType.String()),
			Custody:            keyAttrs.Custody,
		}
		if keyAttrs.TPMAttributes != nil {
			keyConfig.TPMPersistentHandle = uint32(keyAttrs.TPMAttributes.PersistentHandle)
		}
		if keyAttrs.ECCAttributes != nil {
			keyConfig.ECCConfig = &types.ECCConfig{
				Curve: types.EllipticCurve(types.CurveName(keyAttrs.ECCAttributes.Curve)),
			}
		}
		if keyAttrs.RSAAttributes != nil {
			keyConfig.RSAConfig = &types.RSAConfig{
				KeySize: keyAttrs.RSAAttributes.KeySize,
			}
		}
		keys = []*types.KeyConfig{keyConfig}
	} else {
		keys = DefaultKeyConfig()
	}

	// Determine validity in years (convert from days)
	validYears := cfg.ValidityDays / 365
	if validYears <= 0 {
		if cfg.IsRootCA {
			validYears = DefaultRootValidityYears
		} else {
			validYears = DefaultIntermediateValidityYears
		}
	}

	// Build the subject
	subject := Subject{CommonName: cn}
	if cfg.Subject != nil {
		subject = *cfg.Subject
	}

	identity := Identity{
		Subject:                subject,
		Valid:                  validYears,
		Keys:                   keys,
		IsRoot:                 cfg.IsRootCA,
		CRLDistributionPoints:  cfg.CRLDistributionPoints,
		OCSPServers:            cfg.OCSPServers,
		IssuingCertificateURLs: cfg.IssuingCertificateURLs,
		PolicyIdentifiers:      cfg.PolicyIdentifiers,
		CRLValidityDays:        cfg.CRLValidityDays,
		MaxPathLength:          cfg.MaxPathLength,
		MaxPathLengthZero:      cfg.MaxPathLengthZero,
	}

	defaultValidityDays := cfg.DefaultCertValidityDays
	if defaultValidityDays <= 0 {
		defaultValidityDays = DefaultCertValidityDays
	}

	return &MultiIdentityCAConfig{
		Identity:            []Identity{identity},
		SelectedCA:          0,
		DefaultValidityDays: defaultValidityDays,
		TCGConfig:           cfg.TCGConfig,
	}
}

// carryKeyPassword copies the resolved key password of keyAttrs onto the
// first KeyConfig of identity. caConfigToMultiIdentity rebuilds the CA
// identity from the flat CAConfig, which has no password field; without this
// step every KeyAttributes later derived from the rebuilt identity (key
// generation, signer reload) would lose the caller's password. The password is
// re-sealed as a literal SecretValue (KeyConfig.Password, precedence 1 of
// Identity.ToKeyAttributes) and the transient plaintext copy is wiped.
func carryKeyPassword(ctx context.Context, identity *Identity, keyAttrs *types.KeyAttributes) error {
	if identity == nil || len(identity.Keys) == 0 || keyAttrs == nil || keyAttrs.Password == nil {
		return nil
	}
	// Borrow through WithBytes, not Bytes: Bytes returns nil both for an
	// empty password and for a retrieval failure (a TPM unseal failure, a
	// RequiredPassword placeholder), and treating a failure as "no password"
	// would let Init persist the CA key unencrypted.
	var password []byte
	if err := keyAttrs.Password.WithBytes(func(b []byte) error {
		if len(b) > 0 {
			password = append([]byte(nil), b...)
		}
		return nil
	}); err != nil {
		return &errs.Wrapped{Msg: "ca: read CA key password", Err: err}
	}
	if len(password) == 0 {
		return nil
	}
	defer secure.Wipe(password)

	sealed, err := types.NewLiteralSecretValue(ctx, password)
	if err != nil {
		return &errs.Wrapped{Msg: "ca: seal CA key password", Err: err}
	}
	identity.Keys[0].Password = sealed
	return nil
}

// New creates a new CA instance with the provided parameters.
//
// The CA is created in an uninitialized state. Call Init() to create a new CA
// with generated certificates, or Load() to load an existing CA from storage.
//
// Parameters:
//   - params: Configuration and dependencies for the CA. See Params for details.
//
// Returns an error if:
//   - Required parameters are nil (ErrKeyStoreRequired, ErrCertStoreRequired,
//     ErrBackendForStoreRequired)
//   - Configuration validation fails (ErrInvalidConfig)
//
// Thread-safe: Yes
func New(params *Params) (TrustedCA, error) {
	if params == nil {
		return nil, ErrInvalidConfig
	}

	if err := params.Validate(); err != nil {
		return nil, err
	}
	if err := checkSignatureAlgorithmNames(params.Identity); err != nil {
		return nil, err
	}

	// Convert the flat CAConfig to a MultiIdentityCAConfig for internal use
	multiConfig := caConfigToMultiIdentity(params.Config, params.KeyAttributes)
	if err := checkSignatureAlgorithmsFit(multiConfig.Identity); err != nil {
		return nil, err
	}
	if err := carryKeyPassword(context.Background(), multiConfig.IssuingIdentity(), params.KeyAttributes); err != nil {
		return nil, err
	}
	// Propagate the caller's key-password policy into the internal config so
	// getOrGenerateCAKey can enforce it without needing a separate field on CA.
	multiConfig.RequireKeyPassword = params.RequireKeyPassword
	multiConfig.ExpectedRootSPKI = params.ExpectedRootSPKI

	// Build the per-StoreType backend map. Prefer the caller-supplied
	// Identity[0] (carries the full Keys slice from NewParentCA /
	// NewIntermediateCA); fall back to the issuing identity synthesized from
	// the flat CAConfig (Keys[0] only). params.Validate() has already
	// rejected a nil params.BackendForStore, so every CA signing key is
	// routed through this map.
	cn := params.Config.Identity
	if params.Config.Subject != nil && params.Config.Subject.CommonName != "" {
		cn = params.Config.Subject.CommonName
	}
	idForMap := multiConfig.IssuingIdentity()
	if len(params.Identity) > 0 {
		idForMap = &params.Identity[0]
	}
	keystoreMap, err := buildKeystoreMap(idForMap, cn, params.BackendForStore)
	if err != nil {
		return nil, err
	}

	ca := &CA{
		config:           multiConfig,
		caConfig:         params.Config,
		keyAttrs:         params.KeyAttributes,
		keyStore:         params.KeyStore,
		certStore:        params.CertStore,
		keystoreMap:      keystoreMap,
		objectStore:      params.ObjectStore,
		revocationStore:  params.RevocationStore,
		revocations:      make(map[string]*RevocationInfo),
		auditLogger:      params.AuditLogger,
		issuanceLog:      params.IssuanceLog,
		transparencyLog:  params.TransparencyLog,
		unloggedIssuance: params.UnloggedIssuance,
	}

	// Set up serial generator (use memory storage if not provided)
	if params.SerialGen != nil {
		ca.serialGen = params.SerialGen
	} else {
		ca.serialGen = NewSerialGenerator(NewMemoryStorage())
	}

	// Set up profile registry (use defaults if not provided)
	if params.Profiles != nil {
		ca.profiles = params.Profiles
	} else {
		ca.profiles = NewDefaultProfileRegistry()
	}

	return ca, nil
}

// MultiIdentityParams contains parameters for creating a CA from a
// MultiIdentityCAConfig. This is a convenience wrapper around Params
// that automatically derives the flat CAConfig and KeyAttributes from
// the multi-identity configuration.
type MultiIdentityParams struct {
	// Config contains the multi-identity CA configuration.
	// Required.
	Config *MultiIdentityCAConfig

	// KeyStore provides cryptographic key storage and operations.
	// Required.
	KeyStore xkms.Backend

	// CertStore provides certificate storage and management.
	// Required.
	CertStore certstore.CertStore

	// SerialGen provides serial number generation for certificates.
	// Optional. If nil, a memory-based serial generator is used.
	SerialGen SerialGenerator

	// Profiles provides certificate profile management.
	// Optional. If nil, default profiles are registered.
	Profiles ProfileRegistry

	// ObjectStore provides blob storage for cross-signed certificates, AIA
	// trust-chain cache, and attestation evidence.
	// Optional. If nil, features that require it return ErrObjectStoreRequired.
	ObjectStore qrdbstorage.Storage

	// RevocationStore durably persists certificate revocations and the
	// derived CRL artifact in the datastore so both survive restarts.
	// Required. There is no fallback to ObjectStore or in-memory-only
	// tracking.
	RevocationStore storage.Backend

	// BackendForStore resolves an xkms.Backend per (CA CN, StoreType). It is
	// forwarded to the inner New() call (or, for NewHierarchicalCA, invoked
	// directly per identity) so the CA routes each key to the backend
	// matching its StoreType. Required.
	BackendForStore BackendForStoreFunc

	// AuditLogger records CA lifecycle events. See Params.AuditLogger.
	// Optional.
	AuditLogger qrdbsdk.NodeAuditLogger

	// TransparencyLog, when set, receives a cert-issued entry for every
	// issued certificate and a revoked entry for every revocation
	// (docs/SPEC.md, transparency-log). Nil appends nothing.
	TransparencyLog tlog.Appender

	// IssuanceLog receives the cert-issued transparency log entry of every
	// certificate the CA issues through SignCSR, IssueCertificate and
	// IssueCertificateWithProfile (SPEC row transparency-log, #2661). The
	// entry is written before the certificate is stored or returned; a
	// failed append refuses the issuance (ErrIssuanceLogFailed). A CA with
	// no IssuanceLog refuses every such issuance (ErrIssuanceLogRequired)
	// unless UnloggedIssuance is set. Exclusive with UnloggedIssuance.
	IssuanceLog IssuanceLog

	// UnloggedIssuance is the explicit opt-out from the transparency log:
	// the CA issues with no log entry. It is internal: no configuration
	// setting, file key, flag or environment variable reaches it. It exists
	// for the node's CAs until the verifiable log is connected as their
	// IssuanceLog, and for tests. Building a CA with it logs nothing: its
	// builder warns (compose.BuildCA, the cluster bootstrap CA and the init
	// ceremony do). The default (false) refuses to issue without a log. Exclusive with IssuanceLog. Optional.
	UnloggedIssuance bool
}

// NewFromMultiIdentityConfig creates a new CA from a MultiIdentityCAConfig.
//
// This convenience constructor derives a flat CAConfig and KeyAttributes
// from the issuing identity in the multi-identity configuration, then
// delegates to New(). This is used internally by go-xkms and by consumers
// that work with the multi-identity configuration model.
//
// A configuration with a TPM endorsement intermediate (Identity.Purpose
// "tpm-endorsement") is built by NewHierarchicalCA instead, so the
// intermediate that signs EK certificates exists beside the issuing CA; that
// path requires mp.BackendForStore and mp.RevocationStore.
//
// A configuration with ca.expected-root-spki whose issuing identity is an
// intermediate is built by NewHierarchicalCA as well, so the pin is checked
// against the root key and never against the intermediate (go-xkms#3061).
//
// Thread-safe: Yes
func NewFromMultiIdentityConfig(mp *MultiIdentityParams) (TrustedCA, error) {
	if mp == nil {
		return nil, ErrInvalidConfig
	}
	if mp.Config == nil {
		return nil, ErrInvalidConfig
	}

	// Validate the multi-identity config
	if err := mp.Config.Validate(); err != nil {
		return nil, err
	}
	// Before flattening too, which drops every key but the issuing one.
	if err := checkSignatureAlgorithmNames(mp.Config.Identity); err != nil {
		return nil, err
	}
	// Before flattening: a second root selected as the issuer would be
	// served in place of the configured offline root.
	if err := checkSingleOfflineRoot(mp.Config); err != nil {
		return nil, err
	}

	// A TPM endorsement intermediate is a sibling of the issuing identity
	// that flattening would drop, leaving EK issuance without its issuer;
	// such a hierarchy is kept whole.
	if mp.Config.EndorsementIdentity() != nil {
		return NewHierarchicalCA(mp)
	}

	// Get the issuing identity
	issuingIdentity := mp.Config.IssuingIdentity()
	if issuingIdentity == nil {
		return nil, &errs.Detail{Err: ErrInvalidConfig, Detail: "no issuing identity found"}
	}

	// ca.expected-root-spki pins the root key. Flattening to an issuing
	// intermediate would make the intermediate the CA's only identity and
	// compare the pin against its key, so a pinned hierarchy is kept whole
	// (go-xkms#3061).
	// An offline root's hierarchy is kept whole too: its children are
	// awaited from the root (go-xkms#3061).
	if (mp.Config.ExpectedRootSPKI != "" || mp.Config.RootIdentity().IsOfflineRoot()) && !issuingIdentity.IsRoot {
		return NewHierarchicalCA(mp)
	}

	// Derive KeyAttributes from the issuing identity
	keyAttrs, err := issuingIdentity.ToKeyAttributes(context.Background())
	if err != nil {
		return nil, &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf("failed to derive key attributes: %v", err)}
	}

	// Build the flat CAConfig from the issuing identity
	caConfig := &CAConfig{
		Identity:                issuingIdentity.Subject.CommonName,
		Subject:                 &issuingIdentity.Subject,
		ValidityDays:            issuingIdentity.GetValidityDays(),
		IsRootCA:                issuingIdentity.IsRoot,
		MaxPathLength:           issuingIdentity.MaxPathLength,
		MaxPathLengthZero:       issuingIdentity.MaxPathLengthZero,
		CRLDistributionPoints:   issuingIdentity.CRLDistributionPoints,
		OCSPServers:             issuingIdentity.OCSPServers,
		IssuingCertificateURLs:  issuingIdentity.IssuingCertificateURLs,
		PolicyIdentifiers:       issuingIdentity.PolicyIdentifiers,
		StoreType:               issuingIdentity.GetStoreType(),
		DefaultCertValidityDays: mp.Config.GetDefaultValidityDays(),
		CRLValidityDays:         issuingIdentity.GetCRLValidityDays(),
		TCGConfig:               mp.Config.TCGConfig,
	}

	return New(&Params{
		Config:             caConfig,
		KeyAttributes:      keyAttrs,
		KeyStore:           mp.KeyStore,
		CertStore:          mp.CertStore,
		SerialGen:          mp.SerialGen,
		Profiles:           mp.Profiles,
		ObjectStore:        mp.ObjectStore,
		RevocationStore:    mp.RevocationStore,
		BackendForStore:    mp.BackendForStore,
		RequireKeyPassword: mp.Config.RequireKeyPassword,
		ExpectedRootSPKI:   mp.Config.ExpectedRootSPKI,
		AuditLogger:        mp.AuditLogger,
		TransparencyLog:    mp.TransparencyLog,
		IssuanceLog:        mp.IssuanceLog,
		UnloggedIssuance:   mp.UnloggedIssuance,
	})
}

// NewHierarchicalCA creates a CA that PRESERVES the full multi-identity
// hierarchy (root plus every configured intermediate) rather than flattening
// to the single issuing identity the way NewFromMultiIdentityConfig does.
//
// Use this when the configuration declares more than one issuing intermediate
// — for example a platform CA and a dedicated cluster CA as siblings under
// the root — so that Init creates every intermediate and IssuerForIdentity
// can resolve any of them by common name. mp.BackendForStore is required: it
// is invoked once per unique StoreType across every configured identity to
// build the per-instance keystoreMap that routes every CA signing key to its
// backend. There is no fallback to a single shared KeyStore.
//
// The behavior is identical to NewFromMultiIdentityConfig for a config with a
// single issuing identity, so callers may use it unconditionally.
//
// Returns ErrBackendForStoreRequired when mp.BackendForStore is nil.
//
// Thread-safe: Yes
func NewHierarchicalCA(mp *MultiIdentityParams) (TrustedCA, error) {
	if mp == nil || mp.Config == nil {
		return nil, ErrInvalidConfig
	}
	if err := mp.Config.Validate(); err != nil {
		return nil, err
	}
	if err := checkSignatureAlgorithmNames(mp.Config.Identity); err != nil {
		return nil, err
	}
	if err := checkSingleOfflineRoot(mp.Config); err != nil {
		return nil, err
	}
	if mp.KeyStore == nil {
		return nil, ErrKeyStoreRequired
	}
	if mp.CertStore == nil {
		return nil, ErrCertStoreRequired
	}
	if mp.BackendForStore == nil {
		return nil, ErrBackendForStoreRequired
	}
	if mp.RevocationStore == nil {
		return nil, ErrRevocationStoreRequired
	}
	if err := validateIssuanceLog(mp.IssuanceLog, mp.UnloggedIssuance); err != nil {
		return nil, err
	}

	config := mp.Config
	config.RequireKeyPassword = mp.Config.RequireKeyPassword

	keystoreMap := make(map[types.StoreType]xkms.Backend, len(config.Identity))
	identityKeystores := make(map[string]map[types.StoreType]xkms.Backend, len(config.Identity))
	for i := range config.Identity {
		id := &config.Identity[i]
		m, err := buildKeystoreMap(id, id.Subject.CommonName, mp.BackendForStore)
		if err != nil {
			return nil, err
		}
		identityKeystores[id.Subject.CommonName] = m
		for storeType, backend := range m {
			keystoreMap[storeType] = backend
		}
	}

	instance := &CA{
		config:           config,
		keyStore:         mp.KeyStore,
		certStore:        mp.CertStore,
		keystoreMap:      keystoreMap,
		objectStore:      mp.ObjectStore,
		revocationStore:  mp.RevocationStore,
		revocations:      make(map[string]*RevocationInfo),
		auditLogger:      mp.AuditLogger,
		issuanceLog:      mp.IssuanceLog,
		transparencyLog:  mp.TransparencyLog,
		unloggedIssuance: mp.UnloggedIssuance,

		identityKeystores: identityKeystores,
	}
	if mp.SerialGen != nil {
		instance.serialGen = mp.SerialGen
	} else {
		instance.serialGen = NewSerialGenerator(NewMemoryStorage())
	}
	if mp.Profiles != nil {
		instance.profiles = mp.Profiles
	} else {
		instance.profiles = NewDefaultProfileRegistry()
	}
	return instance, nil
}

// ObjectStore returns the configured object store, or nil if none.
// Used by CA-adjacent features (cross-signing, AIA cache, attestation
// evidence, CRL snapshots) that need blob storage beyond the CN-keyed
// CertStore. Callers should check for nil and surface ErrObjectStoreRequired.
func (ca *CA) ObjectStore() qrdbstorage.Storage {
	return ca.objectStore
}

// SecondaryKeyInitError returns the error from the most recent
// initSecondaryKeys attempt made by Init, or nil when every secondary key
// (Keys[1..n] of the identity) generated successfully or the identity has
// none. Init never fails because of this error — the CA is usable once the
// primary (Keys[0]) certificate exists — so a caller that needs every
// configured key actually provisioned (not just the primary) should check
// this after Init and alert or retry out of band.
//
// Thread-safe: Yes
func (ca *CA) SecondaryKeyInitError() error {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	return ca.secondaryKeyErr
}

// caInitLocks holds one *sync.Mutex per root common name. Init and Load take
// it, always before mu, so that two CA instances of one hierarchy in this
// process, each with its own mu, cannot both pass the empty-store preflight
// and then both create a root, and never see each other's half-written
// state: Load writes too, when it provisions a TPM endorsement intermediate
// the hierarchy gained (go-xkms#3264).
var caInitLocks sync.Map

// lockCAInit locks the Init lock of rootCN and returns its unlock.
func lockCAInit(rootCN string) func() {
	v, _ := caInitLocks.LoadOrStore(rootCN, &sync.Mutex{})
	mu, _ := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// Init initializes a new Certificate Authority by generating the root
// and/or intermediate certificates based on the CA configuration.
//
// For a root CA (single identity), this generates a self-signed root certificate.
// For an intermediate CA (multiple identities), this generates the complete
// certificate hierarchy from root to the selected issuing CA.
//
// The generated certificates and keys are stored using the configured
// keystore and certificate store backends.
//
// Init runs over an empty store only. Before it writes anything it checks
// that no certificate of a configured identity (the root or any
// intermediate) and no root key is stored; if one is, Init returns
// ErrCAStateExists naming what is stored and writes nothing (go-xkms#3225).
// Under ca.expected-root-spki a root key stored with no certificate is
// re-signed when it matches the pin and refused with a RootMismatchError
// when it does not (go-xkms#3061).
//
// Returns:
//   - ErrAlreadyInitialized if the CA has already been initialized
//   - ErrCAStateExists if a configured certificate or the root key is
//     already stored
//   - ErrKeyRetrievalFailed if the keystore cannot tell whether the root
//     key exists
//   - ErrInvalidConfig if the configuration is invalid
//   - Storage errors if key generation or certificate storage fails
//
// Thread-safe: Yes, but should typically be called once during startup.
func (ca *CA) Init(ctx context.Context) error {
	// ca.mu guards this instance only: instances sharing the stores take the
	// process-wide lock of their root CN as well, so their preflights and
	// writes never interleave (go-xkms#3264). Across processes,
	// createRootCertificate refuses a root key or certificate stored since
	// the preflight.
	if root := ca.config.RootIdentity(); root != nil {
		defer lockCAInit(root.Subject.CommonName)()
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()

	if ca.initialized.Load() {
		return ErrAlreadyInitialized
	}

	// An offline root's key is not on this node: Init stores its
	// certificate and waits for the children it signs (go-xkms#3061).
	if ca.config.RootIdentity().IsOfflineRoot() {
		return ca.initOfflineRoot(ctx)
	}

	// Init creates a new CA in an empty store only. Any stored part of this
	// CA (a configured certificate or the root key) refuses it before
	// anything is written, so Init never creates a root over existing state.
	if err := ca.refuseStoredState(ctx); err != nil {
		return err
	}

	// Create root CA certificate
	if err := ca.createRootCertificate(ctx); err != nil {
		return &errs.Wrapped{Msg: "failed to create root certificate", Err: err}
	}

	// Generate any non-primary keys (Keys[1..n]) into their resolved backends.
	// This is best-effort: the CA is functional once the primary (Keys[0])
	// certificate exists, so a secondary-key failure must not fail Init.
	// initSecondaryKeys is a no-op unless a multi-key Identity was preserved
	// (NewParentCA / NewCA path) and BackendForStore routing is in play. The
	// error is not discarded, though: it is retained on ca.secondaryKeyErr
	// (see SecondaryKeyInitError) so a caller that needs every configured
	// key provisioned can detect and act on a partial failure Init itself
	// must not fail on.
	ca.secondaryKeyErr = ca.initSecondaryKeys(ctx, ca.config.RootIdentity())

	// Create intermediate CA certificates if configured
	if ca.config.HasIntermediate() {
		if err := ca.createIntermediateCertificates(ctx); err != nil {
			return &errs.Wrapped{Msg: "failed to create intermediate certificates", Err: err}
		}
	}

	// Every key exists now, so its backend can state what it signs with. The
	// stored CA stays: with the algorithm corrected, Load starts it.
	if err := ca.checkConfiguredSignatureAlgorithms(ctx); err != nil {
		return err
	}

	ca.initialized.Store(true)
	return nil
}

// wrapCertLookupError classifies a certStore.GetCertificate failure inside
// Load or Init. The certificate store's DAO reporting the entity not found
// (no certificate was ever stored under this CN) becomes
// ErrCertificateNotFound. Any other cause (a corrupt or unparseable
// persisted certificate, a backend I/O failure) is returned as a distinct
// error that does not satisfy errors.Is(_, ErrCertificateNotFound), so
// damaged existing state is never mistaken for an absent certificate
// (go-xkms#793).
//
// Load returns this ErrCertificateNotFound for the root certificate only,
// and only when neither another configured certificate nor an unpinned root
// key is stored: an empty store, the one Load failure a caller (pkg/compose
// BuildCA) may answer with Init. A certificate missing after the root
// certificate was found, or a root certificate missing while an intermediate
// certificate or the unpinned root key is stored, is a partly stored CA,
// which Load reports as ErrCAIncomplete instead (go-xkms#3225, #3264).
func wrapCertLookupError(label string, err error) error {
	if qrdbsdk.IsDAONotFound(err) {
		return &errs.Detail{Err: ErrCertificateNotFound, Detail: fmt.Sprintf("%s: %v", label, err)}
	}
	return &errs.Wrapped{Msg: fmt.Sprintf("failed to load %s", label), Err: err}
}

// incompleteCAError reports a partly stored CA: ErrCAIncomplete with detail
// naming the missing part, joined with the lookup failure that found it
// missing (go-xkms#3225). It never satisfies
// errors.Is(_, ErrCertificateNotFound).
func incompleteCAError(detail string, cause error) error {
	return &errs.Joined{Lead: ErrCAIncomplete, Detail: detail, Cause: cause}
}

// loadCAKeyError classifies a failed CA key lookup during Load, once the
// root certificate is stored. A key the backend reports as not stored
// (backend.ErrKeyNotFound) makes the CA partly stored: ErrCAIncomplete with
// missing as its detail, also satisfying ErrKeyStoreRequired. Any other
// failure means the backend cannot tell whether the key exists, and is
// ErrKeyRetrievalFailed: state that cannot be read is never counted as
// absent (go-xkms#3225). Both wrap err itself, not its text, so a caller can
// still match the backend's error by errors.Is or errors.As (go-xkms#3264).
func loadCAKeyError(missing, label string, err error) error {
	if errors.Is(err, backendpkg.ErrKeyNotFound) {
		return incompleteCAError(missing, &errs.Joined{Lead: ErrKeyStoreRequired, Detail: label + " not found", Cause: err})
	}
	return &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: label, Cause: err}
}

// loadCAKeyPublic resolves the signing key of a CA identity during Load,
// once the root certificate is stored, and returns its public key. A failed
// lookup is classified by loadCAKeyError with missing and label. The
// attributes come from openCAKeyAttributes (the same KeyTypeCA default Init
// wrote the key under, go-xkms#793), and the locked password buffers they
// carry for a password-protected identity are cleared before it returns.
func (ca *CA) loadCAKeyPublic(ctx context.Context, identity *Identity, missing, label string) (crypto.PublicKey, error) {
	attrs, owned, err := ca.openCAKeyAttributes(ctx, identity)
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to get %s attributes", label), Err: err}
	}
	defer owned.clear()
	backend, err := ca.resolveCAKeyBackend(attrs)
	if err != nil {
		return nil, err
	}
	signer, err := backend.Signer(ctx, attrs)
	if err != nil {
		return nil, loadCAKeyError(missing, label, err)
	}
	return signer.Public(), nil
}

// caKeyStored reports whether the key of a CA identity is stored. A lookup
// the backend answers with anything but backend.ErrKeyNotFound is
// ErrKeyRetrievalFailed wrapping the backend's error: a key that cannot be
// read is never counted as absent. The locked password buffers of a
// password-protected identity are cleared before it returns.
func (ca *CA) caKeyStored(ctx context.Context, identity *Identity, label string) (bool, error) {
	attrs, owned, err := ca.openCAKeyAttributes(ctx, identity)
	if err != nil {
		return false, &errs.Wrapped{Msg: fmt.Sprintf("failed to get %s attributes", label), Err: err}
	}
	defer owned.clear()
	backend, err := ca.resolveCAKeyBackend(attrs)
	if err != nil {
		return false, err
	}
	_, err = backend.GetKey(ctx, attrs)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, backendpkg.ErrKeyNotFound):
		return false, nil
	default:
		return false, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: label, Cause: err}
	}
}

// loadStoredCertificate looks up a configured CA certificate once Load has
// found the root certificate. A certificate never stored under cn makes the
// CA partly stored (ErrCAIncomplete); any other failure is classified by
// wrapCertLookupError.
func (ca *CA) loadStoredCertificate(label, cn string) (*x509.Certificate, error) {
	cert, err := ca.certStore.GetCertificate(cn)
	if err == nil {
		return cert, nil
	}
	if qrdbsdk.IsDAONotFound(err) {
		return nil, incompleteCAError(fmt.Sprintf("%s %q is missing while the root certificate is stored", label, cn), err)
	}
	return nil, wrapCertLookupError(fmt.Sprintf("%s %q", label, cn), err)
}

// storedCertificates returns the common names, among identities, whose
// certificate is stored. A lookup that fails for any reason other than "not
// found" is returned as an error: state that cannot be read is never
// counted as absent.
func (ca *CA) storedCertificates(identities []Identity) ([]string, error) {
	var stored []string
	for i := range identities {
		cn := identities[i].Subject.CommonName
		_, err := ca.certStore.GetCertificate(cn)
		switch {
		case err == nil:
			stored = append(stored, cn)
		case !qrdbsdk.IsDAONotFound(err):
			return nil, wrapCertLookupError(fmt.Sprintf("certificate %q", cn), err)
		}
	}
	return stored, nil
}

// refuseStoredState is the check Init makes before it writes anything: the
// store must hold no certificate of a configured identity (the root or any
// intermediate) and no root key. What is stored is reported as
// ErrCAStateExists, with detail naming it (go-xkms#3225). A lookup that
// cannot tell whether a certificate or the root key exists fails as well:
// a certificate lookup through wrapCertLookupError, the root key lookup as
// ErrKeyRetrievalFailed.
//
// One stored part is not refused: under ca.expected-root-spki, a root key
// stored with no configured certificate is the pinned key Init re-signs
// (go-xkms#3061). It must match the pin, or Init returns a
// RootMismatchError and writes nothing.
func (ca *CA) refuseStoredState(ctx context.Context) error {
	rootIdentity := ca.config.RootIdentity()
	if rootIdentity == nil {
		return ErrInvalidConfig
	}
	stored, err := ca.storedCertificates(ca.config.Identity)
	if err != nil {
		return err
	}
	found := make([]string, 0, len(stored)+1)
	for _, cn := range stored {
		found = append(found, fmt.Sprintf("certificate %q", cn))
	}

	// openCAKeyAttributes, not getCAKeyAttributes: the attributes carry
	// freshly allocated locked password buffers for a password-protected
	// identity, which this lookup must release whatever it finds.
	attrs, owned, err := ca.openCAKeyAttributes(ctx, rootIdentity)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to get root key attributes", Err: err}
	}
	defer owned.clear()
	backend, err := ca.resolveCAKeyBackend(attrs)
	if err != nil {
		return err
	}
	rootKey, err := backend.GetKey(ctx, attrs)
	switch {
	case err == nil:
		if len(stored) == 0 && ca.config.ExpectedRootSPKI != "" {
			// A pinned root key with no stored certificate is the
			// continuity case (go-xkms#3061): Init re-signs the pinned key
			// rather than refusing it. A key that is not the pinned one is
			// refused here, before anything is written.
			signer, ok := rootKey.(crypto.Signer)
			if !ok {
				return &errs.Message{Msg: fmt.Sprintf("root key %q does not implement crypto.Signer", attrs.CN)}
			}
			if err := ca.checkRootPin(attrs.CN, signer.Public()); err != nil {
				return err
			}
			break
		}
		found = append(found, fmt.Sprintf("root key %q", attrs.CN))
	case !errors.Is(err, backendpkg.ErrKeyNotFound):
		return &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("CA identity %q", attrs.CN), Cause: err}
	}

	if len(found) > 0 {
		return &errs.Detail{Err: ErrCAStateExists, Detail: "stored: " + strings.Join(found, ", ")}
	}
	return nil
}

// Load loads an existing Certificate Authority from storage.
//
// This retrieves the CA's certificate chain from the certificate store and
// verifies that the corresponding private keys exist in the keystore.
// After successful loading, the CA is ready for signing operations.
//
// Returns:
//   - ErrAlreadyInitialized if the CA has already been initialized
//   - ErrCertificateNotFound if the store is empty: the root certificate is
//     absent, no other configured certificate is stored and the root key is
//     not stored either (unless ca.expected-root-spki pins it, go-xkms#3061).
//     This is the only Load failure a caller may answer with Init.
//   - ErrCAIncomplete, with detail naming the missing part, if the store
//     holds only part of the CA: the root certificate is stored but the root
//     key, an intermediate certificate or an intermediate key is missing, or
//     the root certificate is missing while an intermediate certificate or
//     (with no root pin) the root key is stored. A missing key also
//     satisfies errors.Is(_, ErrKeyStoreRequired). Callers must not answer
//     it with Init (go-xkms#3225).
//   - ErrKeyRetrievalFailed if the key backend fails a CA key lookup for any
//     reason other than "not found": a key that cannot be read is never
//     reported as missing.
//   - A distinct, non-ErrCertificateNotFound error if a certificate record
//     exists but is corrupt or unreadable, or the store failed for any other
//     reason -- callers must not treat this as "not initialized"
//   - Storage errors if certificate retrieval fails
//
// Thread-safe: Yes, but should typically be called once during startup.
func (ca *CA) Load(ctx context.Context) error {
	// The Init lock before ca.mu, as in Init: Load may provision the TPM
	// endorsement intermediate, and another instance in this process must
	// not find its key before its certificate is stored (go-xkms#3264).
	if root := ca.config.RootIdentity(); root != nil {
		defer lockCAInit(root.Subject.CommonName)()
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()

	if ca.initialized.Load() {
		return ErrAlreadyInitialized
	}

	// Load root CA certificate
	rootIdentity := ca.config.RootIdentity()
	if rootIdentity == nil {
		return ErrInvalidConfig
	}

	rootCN := rootIdentity.Subject.CommonName
	rootCert, err := ca.certStore.GetCertificate(rootCN)
	if err != nil {
		if !qrdbsdk.IsDAONotFound(err) {
			return wrapCertLookupError("root certificate", err)
		}
		// The root certificate is absent. That is an empty store
		// (ErrCertificateNotFound) only when no other configured
		// certificate is stored either; an intermediate stored without
		// its root is a partly stored CA (go-xkms#3225).
		stored, storedErr := ca.storedCertificates(ca.config.IntermediateIdentities())
		if storedErr != nil {
			return storedErr
		}
		if len(stored) > 0 {
			return incompleteCAError(fmt.Sprintf("root certificate %q is missing while certificates %q are stored", rootCN, stored), err)
		}
		// Nor is a root key stored with no certificate an empty store: an
		// Init that failed after it wrote the root key left it, and Init
		// refuses over it (go-xkms#3264). Under ca.expected-root-spki that
		// key is the pinned root Init re-signs (go-xkms#3061), so the store
		// still reads as empty and the caller's Init checks it against
		// the pin. An offline root's key is never stored here and has no
		// key attributes to look up (go-xkms#3061).
		if ca.config.ExpectedRootSPKI == "" && !rootIdentity.IsOfflineRoot() {
			keyStored, keyErr := ca.caKeyStored(ctx, rootIdentity, fmt.Sprintf("root key %q", rootCN))
			if keyErr != nil {
				return keyErr
			}
			if keyStored {
				return incompleteCAError(fmt.Sprintf("root key is stored while root certificate %q is missing", rootCN), err)
			}
		}
		return wrapCertLookupError("root certificate", err)
	}
	if err := ca.checkRootPin(rootIdentity.Subject.CommonName, rootCert.PublicKey); err != nil {
		return err
	}
	ca.rootCert = rootCert

	// From here on the root certificate is stored: every missing part is a
	// partly stored CA (ErrCAIncomplete), never ErrCertificateNotFound.

	// An offline root has no signer here: the children it signed are
	// loaded, or still awaited (ErrAwaitingIssuedCA), go-xkms#3061.
	if rootIdentity.IsOfflineRoot() {
		adopted, renewed, err := checkStoredOfflineRoot(ca.config, rootCert)
		if err != nil {
			ca.rootCert = nil
			return err
		}
		if renewed {
			if err := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, rootIdentity.Subject.CommonName); err != nil {
				ca.rootCert = nil
				return err
			}
			if err := ca.certStore.StoreCertificate(adopted); err != nil {
				ca.rootCert = nil
				return &errs.Wrapped{Msg: "failed to store the renewed offline root certificate", Err: err}
			}
		}
		ca.rootCert = adopted
		_, err = ca.resumeOfflineHierarchy(ctx, true)
		return err
	}

	// Verify root key exists. getCAKeyAttributes (not the bare
	// identity.ToKeyAttributes) so a root identity whose KeyConfig leaves
	// key-type unset resolves to the same KeyTypeCA default Init used when it
	// generated and stored this same key (go-xkms#793): Load must attempt the
	// lookup with the identical attributes Init wrote under, or the lookup
	// fails KeyAttributes.Validate() before it ever reaches the keystore.
	rootPublic, err := ca.loadCAKeyPublic(ctx, rootIdentity,
		fmt.Sprintf("root key %q is missing while the root certificate is stored", rootCN), "root key")
	if err != nil {
		return err
	}
	if err := ca.checkRootPin(rootIdentity.Subject.CommonName, rootPublic); err != nil {
		return err
	}

	// Load intermediate certificates if configured
	if ca.config.HasIntermediate() {
		issuingIdentity := ca.config.IssuingIdentity()
		if issuingIdentity == nil {
			return ErrInvalidConfig
		}

		intermediateCert, err := ca.loadStoredCertificate("intermediate certificate", issuingIdentity.Subject.CommonName)
		if err != nil {
			return err
		}
		ca.intermediateCert = intermediateCert

		// Verify intermediate key exists. Same getCAKeyAttributes default-filling
		// as the root key above (go-xkms#793).
		issuingCN := issuingIdentity.Subject.CommonName
		if _, err := ca.loadCAKeyPublic(ctx, issuingIdentity,
			fmt.Sprintf("intermediate %q key is missing while the root certificate is stored", issuingCN),
			fmt.Sprintf("intermediate %q key", issuingCN)); err != nil {
			return err
		}

		// Verify EVERY other configured intermediate (certificate present and
		// key resolvable), not only the selected issuing one, so non-selected
		// identities — e.g. a dedicated cluster intermediate that signs Raft
		// transport certificates — are guaranteed usable after Load.
		for _, intermediate := range ca.config.IntermediateIdentities() {
			cn := intermediate.Subject.CommonName
			if cn == issuingIdentity.Subject.CommonName || intermediate.IsEndorsementIssuer() {
				// loadEndorsementIssuer loads and verifies the TPM
				// endorsement intermediate below.
				continue
			}
			if _, err := ca.loadStoredCertificate("intermediate certificate", cn); err != nil {
				return err
			}
			// Same getCAKeyAttributes default-filling as above (go-xkms#793).
			if _, err := ca.loadCAKeyPublic(ctx, &intermediate,
				fmt.Sprintf("intermediate %q key is missing while the root certificate is stored", cn),
				fmt.Sprintf("intermediate %q key", cn)); err != nil {
				return err
			}
		}
	}

	// The TPM endorsement intermediate is loaded after every other
	// configured part was found, so a partly stored CA fails Load before
	// loadEndorsementIssuer provisions a missing endorsement certificate.
	if err := ca.loadEndorsementIssuer(ctx, rootIdentity); err != nil {
		return err
	}

	// Replay the revocation records persisted to the revocation store. A
	// corrupt record fails Load with ErrRevocationRecordCorrupt: skipping it
	// would silently un-revoke the certificate it describes.
	if err := ca.loadPersistedRevocations(ctx); err != nil {
		return err
	}

	if err := ca.checkConfiguredSignatureAlgorithms(ctx); err != nil {
		return err
	}

	ca.initialized.Store(true)
	return nil
}

// IsInitialized returns true if the CA has been initialized.
//
// A CA is considered initialized after a successful call to either Init() or Load().
// An uninitialized CA cannot perform signing operations.
//
// Thread-safe: Yes (lock-free atomic read)
func (ca *CA) IsInitialized() bool {
	return ca.initialized.Load()
}

// =============================================================================
// crypto.Signer Implementation
// =============================================================================

// Public returns the CA's public key.
//
// This returns the public key of the issuing CA certificate, which may be
// either the root CA or an intermediate CA depending on configuration.
//
// Returns nil if the CA has not been initialized.
//
// Thread-safe: Yes
func (ca *CA) Public() crypto.PublicKey {
	ca.mu.RLock()
	defer ca.mu.RUnlock()

	cert := ca.getIssuingCertificate()
	if cert == nil {
		return nil
	}
	return cert.PublicKey
}

// Sign signs a digest using the CA's private key.
//
// This implements the crypto.Signer interface, allowing the CA to be used
// directly in contexts that require a crypto.Signer, such as TLS configuration
// or custom signing workflows.
//
// The signing operation is delegated to the underlying keystore, which may
// use hardware-backed keys (TPM, HSM) or software keys depending on configuration.
//
// Parameters:
//   - randReader: Random source for signature generation (may be nil for deterministic algorithms)
//   - digest: The message digest to sign (pre-hashed)
//   - opts: Signature options including hash function
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrSigningFailed if the signing operation fails
//
// Thread-safe: Yes
func (ca *CA) Sign(randReader io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return ca.signWith(func(signer crypto.Signer) ([]byte, error) {
		return signer.Sign(randReader, digest, opts)
	})
}

// SignMessage implements crypto.MessageSigner: it signs the whole message
// with the CA's private key. A CA key whose backend hashes the message itself
// (a phone key) signs only this way; for any other key it is Sign over the
// message's digest.
//
// Thread-safe: Yes
func (ca *CA) SignMessage(randReader io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return ca.signWith(func(signer crypto.Signer) ([]byte, error) {
		return signMessage(signer, randReader, msg, opts)
	})
}

// signWith runs sign on the CA's signer.
func (ca *CA) signWith(sign func(crypto.Signer) ([]byte, error)) ([]byte, error) {
	if err := ca.resumeAwaiting(context.Background(), true); err != nil {
		return nil, err
	}

	signer, err := ca.getSigner(context.Background())
	if err != nil {
		return nil, &errs.Detail{Err: ErrSigningFailed, Detail: fmt.Sprintf("%v", err)}
	}

	signature, err := sign(signer)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrSigningFailed, Cause: err}
	}

	return signature, nil
}

// =============================================================================
// Storage Accessors
// =============================================================================

// KeyStore returns the underlying keystore.
//
// This provides direct access to the keystore for advanced operations
// not exposed through the TrustedCA interface, such as key rotation,
// backend-specific features, or direct key management.
//
// The returned Backend should not be closed directly; the CA manages
// the lifecycle of its dependencies.
//
// Thread-safe: Yes (the Backend itself is thread-safe)
func (ca *CA) KeyStore() xkms.Backend {
	return ca.keyStore
}

// CertStore returns the certificate store.
//
// This provides direct access to the certificate store for advanced
// operations such as bulk certificate queries, direct storage access,
// or certificate store maintenance.
//
// The returned CertStore should not be closed directly; the CA manages
// the lifecycle of its dependencies.
//
// Thread-safe: Yes (the CertStore itself is thread-safe)
func (ca *CA) CertStore() certstore.CertStore {
	return ca.certStore
}

// Config returns the issuing CA identity configuration.
//
// Returns the Identity of the CA that is configured for issuing
// certificates (determined by SelectedCA in the CA configuration).
// Returns nil if no issuing identity is configured.
//
// Thread-safe: Yes
func (ca *CA) Config() *Identity {
	return ca.config.IssuingIdentity()
}

// Identity returns the CA's identity string.
//
// This is the Common Name (CN) of the issuing CA certificate and is
// used to identify the CA in logs, error messages, and certificate
// subject fields.
//
// Thread-safe: Yes
func (ca *CA) Identity() string {
	issuingIdentity := ca.config.IssuingIdentity()
	if issuingIdentity == nil {
		return ""
	}
	return issuingIdentity.Subject.CommonName
}

// =============================================================================
// Certificate Accessors
// =============================================================================

// CACertificate returns the issuing CA's certificate.
//
// For a root CA, this returns the self-signed root certificate.
// For an intermediate CA, this returns the intermediate certificate.
//
// Returns ErrNotInitialized if the CA has not been initialized.
//
// Thread-safe: Yes
func (ca *CA) CACertificate() (*x509.Certificate, error) {
	if err := ca.resumeAwaiting(context.Background(), false); err != nil {
		return nil, err
	}

	ca.mu.RLock()
	defer ca.mu.RUnlock()

	cert := ca.getIssuingCertificate()
	if cert == nil {
		return nil, ErrCertificateNotFound
	}
	return cert, nil
}

// CABundle returns the CA certificate chain in PEM format.
//
// The bundle contains all certificates in the trust chain from the
// issuing CA to the root CA, ordered from leaf to root. This format
// is suitable for inclusion in TLS configurations and certificate
// bundles.
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrInvalidCertificateChain if the chain is incomplete
//
// Thread-safe: Yes
func (ca *CA) CABundle() ([]byte, error) {
	if err := ca.resumeAwaiting(context.Background(), false); err != nil {
		return nil, err
	}

	ca.mu.RLock()
	defer ca.mu.RUnlock()

	var buf bytes.Buffer

	// Add the intermediate certificate and its ancestors below the root
	for _, cert := range ca.issuerChain() {
		if err := pem.Encode(&buf, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		}); err != nil {
			return nil, &errs.Detail{Err: ErrInvalidCertificateChain, Detail: "failed to encode intermediate certificate"}
		}
	}

	// Add root certificate
	if ca.rootCert != nil {
		if err := pem.Encode(&buf, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: ca.rootCert.Raw,
		}); err != nil {
			return nil, &errs.Detail{Err: ErrInvalidCertificateChain, Detail: "failed to encode root certificate"}
		}
	}

	if buf.Len() == 0 {
		return nil, ErrInvalidCertificateChain
	}

	return buf.Bytes(), nil
}

// =============================================================================
// Private Helper Methods
// =============================================================================

// getIssuingCertificate returns the certificate used for signing operations.
// This is either the intermediate certificate (if configured) or the root certificate.
// Must be called with mu held (read or write).
func (ca *CA) getIssuingCertificate() *x509.Certificate {
	if ca.intermediateCert != nil {
		return ca.intermediateCert
	}
	return ca.rootCert
}

// issuerChain is the selected issuer's certificate and each of its
// ancestors below the root, nearest first: every CA certificate a client
// needs between a leaf and the root. Must be called with mu held.
func (ca *CA) issuerChain() []*x509.Certificate {
	if ca.intermediateCert == nil {
		return nil
	}
	return append([]*x509.Certificate{ca.intermediateCert}, ca.issuerAncestors...)
}

// getSigner returns the crypto.Signer for the issuing CA.
// This retrieves the signer from the keystore for the currently selected CA identity.
func (ca *CA) getSigner(ctx context.Context) (crypto.Signer, error) {
	return ca.getSignerFor(ctx, ca.config.IssuingIdentity())
}

// getSignerFor returns the crypto.Signer of the given CA identity's key.
func (ca *CA) getSignerFor(ctx context.Context, issuingIdentity *Identity) (crypto.Signer, error) {
	if issuingIdentity == nil {
		return nil, ErrInvalidConfig
	}

	attrs, owned, err := ca.openCAKeyAttributes(ctx, issuingIdentity)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get signer", Err: err}
	}

	backend, err := ca.resolveCAKeyBackend(attrs)
	if err != nil {
		owned.clear()
		return nil, err
	}
	signer, err := backend.Signer(ctx, attrs)
	if err != nil {
		owned.clear()
		return nil, err
	}
	return ca.passwordScoped(ctx, issuingIdentity, owned, signer), nil
}

// getCAKeyAttributes returns KeyAttributes for the specified identity.
// If the key type is not set, it defaults to KeyTypeCA since all CA keys
// are by definition CA keys.
func (ca *CA) getCAKeyAttributes(ctx context.Context, identity *Identity) (*types.KeyAttributes, error) {
	if identity == nil {
		return nil, ErrInvalidConfig
	}
	attrs, err := identity.ToKeyAttributes(ctx)
	if err != nil {
		return nil, err
	}
	// CA keys must always have KeyTypeCA
	if attrs.KeyType == 0 {
		attrs.KeyType = types.KeyTypeCA
	}
	return attrs, nil
}

// caKeyPasswords is the set of passwords one CA key lookup allocated: the
// identity key's and those of its own configured parent chain. A backend may
// attach further parents to the attributes during its call (the TPM 2.0
// backend attaches its shared SRK attributes); those belong to the backend
// and are not in the set, so the CA never clears them.
type caKeyPasswords []types.Password

// clear releases every password in the set. Identity.ToKeyAttributes builds
// a fresh locked password per call, so a caller that discards the attributes
// must clear them, or each lookup keeps a locked buffer live until process
// exit.
func (p caKeyPasswords) clear() {
	for _, pw := range p {
		pw.Clear()
	}
}

// openCAKeyAttributes is getCAKeyAttributes for a caller that will clear
// the key passwords: it records the passwords the lookup allocated before
// any backend sees the attributes, so a later cleanup clears exactly those.
func (ca *CA) openCAKeyAttributes(ctx context.Context, identity *Identity) (*types.KeyAttributes, caKeyPasswords, error) {
	attrs, err := ca.getCAKeyAttributes(ctx, identity)
	if err != nil {
		return nil, nil, err
	}
	return attrs, keyPasswords(attrs), nil
}

// keyPasswords is the set of passwords attrs and its parent chain carry. It
// must be taken before a backend sees attrs (see caKeyPasswords).
func keyPasswords(attrs *types.KeyAttributes) caKeyPasswords {
	var owned caKeyPasswords
	for a := attrs; a != nil; a = a.Parent {
		if a.Password != nil {
			owned = append(owned, a.Password)
		}
	}
	return owned
}

// passwordScoped returns a signer that keeps no CA-owned key password live
// between signatures. A backend signer may read attrs.Password inside Sign
// (the TPM 2.0 signer does), so the password cannot be cleared when the
// lookup returns; instead each Sign resolves fresh attributes and a fresh
// backend signer, signs, and clears the passwords that lookup allocated.
// owned, the lookup's own passwords, is cleared here once signer's public
// key is taken. A lookup that allocated no password needs no scoping and
// signer is returned unchanged.
func (ca *CA) passwordScoped(ctx context.Context, identity *Identity, owned caKeyPasswords, signer crypto.Signer) crypto.Signer {
	if len(owned) == 0 {
		return signer
	}
	pub := signer.Public()
	owned.clear()
	ctx = context.WithoutCancel(ctx)
	return &passwordScopedSigner{
		pub: pub,
		open: func() (crypto.Signer, caKeyPasswords, error) {
			attrs, owned, err := ca.openCAKeyAttributes(ctx, identity)
			if err != nil {
				return nil, nil, err
			}
			backend, err := ca.resolveCAKeyBackend(attrs)
			if err != nil {
				return nil, owned, err
			}
			s, err := backend.Signer(ctx, attrs)
			return s, owned, err
		},
	}
}

// passwordScopedSigner opens the CA key, with its password, for one Sign.
type passwordScopedSigner struct {
	pub  crypto.PublicKey
	open func() (crypto.Signer, caKeyPasswords, error)
}

func (s *passwordScopedSigner) Public() crypto.PublicKey { return s.pub }

func (s *passwordScopedSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.sign(func(signer crypto.Signer) ([]byte, error) {
		return signer.Sign(r, digest, opts)
	})
}

// SignMessage implements crypto.MessageSigner, for a CA key whose backend
// hashes the message itself (a phone key).
func (s *passwordScopedSigner) SignMessage(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.sign(func(signer crypto.Signer) ([]byte, error) {
		return signMessage(signer, r, msg, opts)
	})
}

// signMessage is crypto.SignMessage, with no options read as no hash.
func signMessage(signer crypto.Signer, r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		opts = crypto.Hash(0)
	}
	return crypto.SignMessage(signer, r, msg, opts)
}

// sign opens the CA key, checks it is the pinned one and runs signWith on it.
func (s *passwordScopedSigner) sign(signWith func(crypto.Signer) ([]byte, error)) ([]byte, error) {
	signer, owned, err := s.open()
	defer owned.clear()
	if err != nil {
		return nil, &errs.Wrapped{Msg: "ca: open CA key for signing", Err: err}
	}
	// Pin the key: a lookup that now resolves another key (rotated or
	// replaced) must not sign under the public key this signer reports.
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(s.pub) {
		return nil, ErrCAKeyChanged
	}
	return signWith(signer)
}

// RootMismatchError reports a root CA key or root certificate whose public
// key is not the one ca.expected-root-spki pins. Actual is empty when no root
// key exists at all: a pinned root is never generated.
type RootMismatchError struct {
	// CN is the root identity's common name.
	CN string
	// Expected is the configured pin.
	Expected string
	// Actual is the pin of the key found, or empty when there is none.
	Actual string
}

// Error implements error.
func (e *RootMismatchError) Error() string {
	if e.Actual == "" {
		return fmt.Sprintf("ca: root %q is pinned to %s but no root key exists; a pinned root key is never generated", e.CN, e.Expected)
	}
	return fmt.Sprintf("ca: root %q is pinned to %s but its key is %s", e.CN, e.Expected, e.Actual)
}

// RootSPKIPin returns the ca.expected-root-spki pin of a public key: the hex
// SHA-256 of its DER SubjectPublicKeyInfo.
func RootSPKIPin(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", &errs.Wrapped{Msg: "failed to encode the root public key", Err: err}
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// checkRootPin refuses a root public key that is not the pinned one. A CA
// with no pin accepts every key.
func (ca *CA) checkRootPin(cn string, pub crypto.PublicKey) error {
	expected := ca.config.ExpectedRootSPKI
	if expected == "" {
		return nil
	}
	actual, err := RootSPKIPin(pub)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(expected)), []byte(actual)) != 1 {
		return &RootMismatchError{CN: cn, Expected: expected, Actual: actual}
	}
	return nil
}

// getPinnedCAKey returns the existing root key under a pin and never
// generates one: a missing key or another key is a RootMismatchError, and
// nothing is written either way.
func (ca *CA) getPinnedCAKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	backend, err := ca.resolveCAKeyBackend(attrs)
	if err != nil {
		return nil, err
	}
	privateKey, err := backend.GetKey(ctx, attrs)
	if err != nil {
		if !errors.Is(err, backendpkg.ErrKeyNotFound) {
			return nil, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("CA identity %q", attrs.CN), Cause: err}
		}
		adopted, ok, adoptErr := adoptExternalCAKey(ctx, backend, attrs)
		if adoptErr != nil {
			return nil, adoptErr
		}
		if !ok {
			return nil, &RootMismatchError{CN: attrs.CN, Expected: ca.config.ExpectedRootSPKI}
		}
		privateKey = adopted
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return nil, &errs.Message{Msg: "root key does not implement crypto.Signer"}
	}
	if err := ca.checkRootPin(attrs.CN, signer.Public()); err != nil {
		return nil, err
	}
	return privateKey, nil
}

// adoptExternalCAKey takes back a CA key held by a remote service (custody:
// external) whose metadata record was lost, and returns it with ok true. It
// returns ok false when the key is not external, the backend cannot adopt
// keys, or the remote service holds no such key: the caller then treats the
// key as missing. Any other failure, a remote key of another algorithm
// included, is an error, so the caller fails closed and never generates.
func adoptExternalCAKey(ctx context.Context, backend xkms.Backend, attrs *types.KeyAttributes) (key crypto.PrivateKey, ok bool, err error) {
	if !attrs.Custody.IsExternal() {
		return nil, false, nil
	}
	adopter, isAdopter := backend.(types.KeyAdopter)
	if !isAdopter {
		return nil, false, nil
	}
	if err := adopter.AdoptKey(ctx, attrs); err != nil {
		if errors.Is(err, backendpkg.ErrKeyNotFound) || errors.Is(err, backendpkg.ErrNotSupported) {
			return nil, false, nil
		}
		return nil, false, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("CA identity %q: adopt external key", attrs.CN), Cause: err}
	}
	key, err = backend.GetKey(ctx, attrs)
	if err != nil {
		return nil, false, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("CA identity %q: adopted key", attrs.CN), Cause: err}
	}
	return key, true, nil
}

// getOrGenerateCAKey retrieves an existing key or generates a new one if it
// doesn't exist. This makes key operations idempotent, allowing CA
// initialization to be retried without failing on "key already exists"
// errors. A key held externally whose record was lost is adopted, not
// generated again.
func (ca *CA) getOrGenerateCAKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, _, err := ca.resolveOrGenerateCAKey(ctx, attrs, true)
	return key, err
}

// createCAKey is getOrGenerateCAKey for a key Init must create itself: the
// unpinned root. A key the backend already holds, found before generation
// or reported by the backend's create as ErrKeyAlreadyExists, was written
// by another instance sharing the store since Init's preflight, and is
// refused with ErrCAStateExists instead of being reused to sign a second
// root certificate (go-xkms#3264). A key held externally whose record was
// lost is still adopted.
func (ca *CA) createCAKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, _, err := ca.resolveOrGenerateCAKey(ctx, attrs, false)
	return key, err
}

// resolveOrGenerateCAKey implements getOrGenerateCAKey (reuse true) and
// createCAKey (reuse false). created is true only when this call generated
// the key: a key found, adopted or generated by a concurrent writer belongs
// to someone else, and a caller undoing its own work must not delete it.
func (ca *CA) resolveOrGenerateCAKey(ctx context.Context, attrs *types.KeyAttributes, reuse bool) (key crypto.PrivateKey, created bool, err error) {
	// Route to the backend configured for this key's StoreType via the
	// per-instance keystoreMap built from BackendForStore.
	backend, err := ca.resolveCAKeyBackend(attrs)
	if err != nil {
		return nil, false, err
	}

	// First, try to get the existing key
	privateKey, err := backend.GetKey(ctx, attrs)
	if err == nil {
		if !reuse {
			return nil, false, &errs.Detail{Err: ErrCAStateExists, Detail: fmt.Sprintf("stored: key %q", attrs.CN)}
		}
		// Key exists, return it
		return privateKey, false, nil
	}

	// Only a genuine "key does not exist" result may fall through to
	// generation. Every backend reports that as errors.Is(err,
	// backendpkg.ErrKeyNotFound); anything else -- a TPM transient fault, a
	// PKCS#11 login failure, cloud KMS throttling, an I/O error against the
	// metadata store -- means the backend could not determine whether a key
	// already exists, and generating one anyway risks silently replacing a
	// hardware-backed CA signing key the backend merely failed to reach
	// right now. Fail closed instead.
	if !errors.Is(err, backendpkg.ErrKeyNotFound) {
		return nil, false, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("CA identity %q", attrs.CN), Cause: err}
	}

	// A key held by a remote service outlives its metadata record: after a
	// wipe it is adopted by name, never replaced by a second key.
	adopted, ok, err := adoptExternalCAKey(ctx, backend, attrs)
	if err != nil {
		return nil, false, err
	}
	if ok {
		return adopted, false, nil
	}

	// Enforce the optional password policy before any I/O: when RequireKeyPassword
	// is true an empty (nil) password is rejected so the key is never written as
	// plaintext PKCS#8. This check runs only on the generate path; retrieving an
	// already-existing key is always allowed.
	if ca.config.RequireKeyPassword && attrs.Password == nil {
		return nil, false, &errs.Detail{Err: ErrKeyPasswordRequired, Detail: fmt.Sprintf("CA identity %q must have a key password", attrs.CN)}
	}

	// Key doesn't exist, generate a new one based on algorithm
	switch attrs.KeyAlgorithm {
	case x509.RSA:
		privateKey, err = backend.GenerateRSA(ctx, attrs)
	case x509.ECDSA:
		privateKey, err = backend.GenerateECDSA(ctx, attrs)
	case x509.Ed25519:
		privateKey, err = backend.GenerateEd25519(ctx, attrs)
	default:
		return nil, false, &errs.Detail{Err: ErrInvalidKeyAlgorithm, Detail: fmt.Sprintf("unsupported key algorithm: %v", attrs.KeyAlgorithm)}
	}
	if err != nil {
		// Lost get-or-generate race: on a cluster, a sibling node generated
		// this key between our not-found read and our write (or our read
		// preceded the replicated write's visibility). The winner's key is
		// the key — fetch it.
		if errors.Is(err, backendpkg.ErrKeyAlreadyExists) {
			if !reuse {
				return nil, false, &errs.Joined{Lead: ErrCAStateExists, Detail: fmt.Sprintf("stored: key %q", attrs.CN), Cause: err}
			}
			if existing, getErr := backend.GetKey(ctx, attrs); getErr == nil {
				return existing, false, nil
			}
		}
		return nil, false, &errs.Wrapped{Msg: "failed to generate key", Err: err}
	}

	return privateKey, true, nil
}

// resolveKeyBackend returns the xkms.Backend for a key with the given
// StoreType from keystoreMap. keystoreMap is read-only after construction, so
// this is safe for concurrent use without locking.
//
// Returns ErrKeyStoreRequired when storeType has no entry in keystoreMap:
// every StoreType that appears in an identity's Keys is populated by
// buildKeystoreMap at construction time, so a miss here means attrs.StoreType
// names a backend the CA was never configured with.
func (ca *CA) resolveKeyBackend(storeType types.StoreType) (xkms.Backend, error) {
	if b, ok := ca.keystoreMap[storeType]; ok {
		return b, nil
	}
	return nil, &errs.Detail{Err: ErrKeyStoreRequired, Detail: fmt.Sprintf("no backend configured for store type %q", storeType)}
}

// resolveCAKeyBackend returns the backend of a CA identity's key: the one
// resolved for the identity named attrs.CN when the hierarchy routes keys per
// identity, else the instance backend of attrs.StoreType.
func (ca *CA) resolveCAKeyBackend(attrs *types.KeyAttributes) (xkms.Backend, error) {
	if byType, ok := ca.identityKeystores[attrs.CN]; ok {
		if b, ok := byType[attrs.StoreType]; ok {
			return b, nil
		}
	}
	return ca.resolveKeyBackend(attrs.StoreType)
}

// buildKeystoreMap iterates identity.Keys, collects the unique StoreTypes, and
// invokes factory once per unique type to populate the returned map. factory
// and identity are both required: there is no fallback to a single shared
// backend for every StoreType. An empty per-key StoreType defaults to
// types.StoreSoftware so unconfigured keys land in the software backend.
func buildKeystoreMap(
	identity *Identity,
	cn string,
	factory BackendForStoreFunc,
) (map[types.StoreType]xkms.Backend, error) {
	if factory == nil {
		return nil, ErrBackendForStoreRequired
	}
	if identity == nil {
		return nil, &errs.Detail{Err: ErrInvalidConfig, Detail: "buildKeystoreMap: identity is required"}
	}
	seen := make(map[types.StoreType]bool)
	m := make(map[types.StoreType]xkms.Backend)
	for _, kc := range identity.Keys {
		if kc == nil {
			continue
		}
		st := kc.StoreType
		if st == "" {
			st = types.StoreSoftware
		}
		if seen[st] {
			continue
		}
		seen[st] = true
		b, err := factory(cn, st)
		if err != nil {
			return nil, &errs.Wrapped{Msg: fmt.Sprintf("ca: backend factory for %q storeType %q", cn, st), Err: err}
		}
		if b == nil {
			return nil, &errs.Detail{Err: ErrKeyStoreRequired, Detail: fmt.Sprintf("BackendForStore returned nil for cn=%q storeType=%q", cn, st)}
		}
		m[st] = b
	}
	return m, nil
}

// initSecondaryKeys generates the non-primary keys (Keys[1..n]) of the given
// identity in their resolved backends. It is best-effort and called during
// Init() after the primary CA certificate is created: the CA certificate binds
// only the primary key (Keys[0]); secondary keys are pre-generated for backup,
// rotation, or algorithm-agile signing.
//
// The full multi-key slice is preserved on ca.inputIdentity (NewParentCA /
// NewCA path); the flat caConfig only retains Keys[0]. When no multi-key
// identity is present this is a no-op. Must be called with mu held.
func (ca *CA) initSecondaryKeys(ctx context.Context, identity *Identity) error {
	id := identity
	if ca.inputIdentity != nil {
		id = ca.inputIdentity
	}
	if id == nil || len(id.Keys) <= 1 {
		return nil
	}
	for i, kc := range id.Keys[1:] {
		attrs, err := types.KeyAttributesFromConfig(ctx, kc)
		if err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("ca: secondary key %d attributes", i+1), Err: err}
		}
		attrs.CN = id.Subject.CommonName
		if attrs.KeyType == 0 {
			attrs.KeyType = types.KeyTypeCA
		}
		// The key is only made or found here, never used to sign.
		owned := keyPasswords(attrs)
		_, err = ca.getOrGenerateCAKey(ctx, attrs)
		owned.clear()
		if err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("ca: generate secondary key %d (store=%s)", i+1, attrs.StoreType), Err: err}
		}
	}
	return nil
}

// rootSignatureAlgorithm is the algorithm the root signs itself with. One that
// a key of keyAlgorithm cannot sign with is refused with ErrInvalidConfig.
func rootSignatureAlgorithm(root *Identity, keyAlgorithm x509.PublicKeyAlgorithm) (x509.SignatureAlgorithm, error) {
	sigAlgo, err := root.GetSignatureAlgorithm()
	if err != nil {
		return x509.UnknownSignatureAlgorithm, err
	}
	signs, err := types.KeyAlgorithmFromSignatureAlgorithm(sigAlgo)
	if err != nil {
		return x509.UnknownSignatureAlgorithm, err
	}
	if signs != keyAlgorithm {
		return x509.UnknownSignatureAlgorithm, &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf(
			"signature algorithm %s does not fit the %s key of root %q", sigAlgo, keyAlgorithm, root.Subject.CommonName)}
	}
	return sigAlgo, nil
}

// createRootCertificate generates a self-signed root CA certificate.
// Must be called with mu held (write lock).
func (ca *CA) createRootCertificate(ctx context.Context) error {
	// No CA key or serial is created for a certificate this CA could not
	// log (#2661).
	if err := ca.checkIssuanceLog(); err != nil {
		return err
	}
	rootIdentity := ca.config.RootIdentity()
	if rootIdentity == nil {
		return ErrInvalidConfig
	}

	// Get key attributes for the root CA. The signer below may read the key
	// password when it signs and is not used after this function returns.
	attrs, owned, err := ca.openCAKeyAttributes(ctx, rootIdentity)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to get root key attributes", Err: err}
	}
	defer owned.clear()

	// An algorithm that cannot sign with the root key is refused before a
	// key or a serial number is made for it.
	sigAlgo, err := rootSignatureAlgorithm(rootIdentity, attrs.KeyAlgorithm)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to determine signature algorithm", Err: err}
	}

	// Get existing key or generate a new one (idempotent operation). A
	// pinned root is only ever found, never generated, and is checked
	// against the pin before anything below writes.
	var privateKey crypto.PrivateKey
	if ca.config.ExpectedRootSPKI != "" {
		privateKey, err = ca.getPinnedCAKey(ctx, attrs)
	} else {
		privateKey, err = ca.createCAKey(ctx, attrs)
	}
	if err != nil {
		return &errs.Wrapped{Msg: "failed to get or generate root CA key", Err: err}
	}

	// Get the signer interface
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return &errs.Message{Msg: "generated key does not implement crypto.Signer"}
	}

	// Generate serial number
	serial, err := ca.serialGen.Generate(ctx)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to generate serial number", Err: err}
	}

	// A root is a self-signed CA certificate: a nil Issuer.Certificate makes
	// the template its own parent, and the CA profile supplies the key usage,
	// basic constraints and path length every CA certificate carries.
	caProfile, err := ca.Profiles().Get(ProfileNameCA)
	if err != nil {
		return err
	}

	now := time.Now()
	validityDays := rootIdentity.GetValidityDays()

	issuer := &Issuer{Signer: signer, Identity: rootIdentity}
	cert, err := issuer.Issue(rand.Reader, &CertificateSpec{
		Serial:             serial,
		Subject:            rootIdentity.Subject.ToPkixName(),
		NotBefore:          now,
		NotAfter:           now.AddDate(0, 0, validityDays),
		SignatureAlgorithm: sigAlgo,
		Profile:            caProfile,
		Request: &CertificateRequest{
			Subject:        rootIdentity.Subject,
			SANS:           rootIdentity.SANS,
			Valid:          validityDays,
			IsCA:           true,
			MaxPathLen:     rootIdentity.MaxPathLength,
			MaxPathLenZero: rootIdentity.MaxPathLengthZero,
		},
		SANS: rootIdentity.SANS,
	})
	if err != nil {
		return &errs.Wrapped{Msg: "failed to create root certificate", Err: err}
	}
	// The certificate store replaces what is stored under a CN, so the root
	// certificate is looked up again once it is signed: one stored since
	// Init's preflight, by another instance sharing the store, is refused
	// rather than overwritten (go-xkms#3264). The lookup comes before the
	// cert-issued entry, so a refused root is not logged as issued. Within
	// one process the Init lock makes the lookup and the store one step.
	// Across processes they are two: CertStore has no create-if-absent
	// write, so a root certificate another process stores between them is
	// overwritten. That needs a pinned root, whose stored key both processes
	// sign with; an unpinned root's key is created by one of them only.
	rootCN := rootIdentity.Subject.CommonName
	if _, err := ca.certStore.GetCertificate(rootCN); err == nil {
		return &errs.Detail{Err: ErrCAStateExists, Detail: fmt.Sprintf("stored: certificate %q", rootCN)}
	} else if !qrdbsdk.IsDAONotFound(err) {
		return wrapCertLookupError(fmt.Sprintf("certificate %q", rootCN), err)
	}

	// The cert-issued entry is written before the certificate is stored or
	// returned: a certificate whose entry could not be written is refused.
	if err := ca.logIssued(ctx, cert, caProfile, ""); err != nil {
		return err
	}

	// CA_INITIALIZED is SeveritySecurity (docs/audit-log/engineering.md): the
	// audit record is written before the certificate is persisted, so a
	// failed write refuses initialization rather than leave an unaudited CA
	// root in the certificate store.
	if auditErr := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, rootIdentity.Subject.CommonName); auditErr != nil {
		return auditErr
	}

	// Store the certificate
	if err := ca.certStore.StoreCertificate(cert); err != nil {
		return &errs.Wrapped{Msg: "failed to store root certificate", Err: err}
	}

	ca.rootCert = cert
	return ca.recordCAIssued(ctx, cert)
}

// createIntermediateCertificates generates intermediate CA certificates.
// This creates certificates for all intermediate identities in the hierarchy.
// Must be called with mu held (write lock).
func (ca *CA) createIntermediateCertificates(ctx context.Context) error {
	intermediateIdentities := ca.config.IntermediateIdentities()
	if len(intermediateIdentities) == 0 {
		return nil
	}

	// Get root signer for signing intermediate certificates
	rootIdentity := ca.config.RootIdentity()
	if rootIdentity == nil {
		return ErrInvalidConfig
	}

	// Any signer opened below may read its key password when it signs a later
	// intermediate, so the passwords of all of them are released together,
	// once the hierarchy is built: no signer outlives this function.
	var owned caKeyPasswords
	defer func() { owned.clear() }()

	// openCAKeyAttributes applies the KeyTypeCA default the root key was
	// generated under, so a root whose keys leave key-type unset (the
	// default configuration) resolves its signer.
	rootAttrs, rootOwned, err := ca.openCAKeyAttributes(ctx, rootIdentity)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to get root key attributes", Err: err}
	}
	owned = append(owned, rootOwned...)

	rootBackend, err := ca.resolveCAKeyBackend(rootAttrs)
	if err != nil {
		return err
	}
	parentSigner, err := rootBackend.Signer(ctx, rootAttrs)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to get root signer", Err: err}
	}

	parentCert := ca.rootCert

	// issuersByCN tracks every CA created so far (root plus each finished
	// intermediate) so an identity's ParentCA can select its issuer by common
	// name — enabling SIBLING intermediates under the root (e.g. a platform CA
	// and a cluster CA that are both direct children of the root). Identities
	// with an empty ParentCA keep the historical sequential chaining: each is
	// signed by the previous identity in the list.
	type caIssuer struct {
		cert   *x509.Certificate
		signer crypto.Signer
	}
	issuersByCN := map[string]caIssuer{
		rootIdentity.Subject.CommonName: {cert: ca.rootCert, signer: parentSigner},
	}

	// Create each intermediate CA in order
	for i, identity := range intermediateIdentities {
		issuer := caIssuer{cert: parentCert, signer: parentSigner}
		if identity.IsEndorsementIssuer() && identity.ParentCA == "" {
			// The TPM endorsement intermediate is always a sibling under
			// the root, never chained below the previous identity.
			issuer = issuersByCN[rootIdentity.Subject.CommonName]
		}
		if identity.ParentCA != "" {
			named, ok := issuersByCN[identity.ParentCA]
			if !ok {
				return &ErrUnknownParentCA{
					Identity: identity.Subject.CommonName,
					ParentCA: identity.ParentCA,
				}
			}
			issuer = named
		}

		cert, err := ca.createSingleIntermediateCertificate(ctx, &identity, issuer.cert, issuer.signer, ca)
		if err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("failed to create intermediate CA %d", i+1), Err: err}
		}

		// CA_INITIALIZED (see createRootCertificate): the audit record is
		// written before the intermediate certificate is persisted.
		if auditErr := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, identity.Subject.CommonName); auditErr != nil {
			return auditErr
		}

		// Store the certificate
		if err := ca.certStore.StoreCertificate(cert); err != nil {
			return &errs.Wrapped{Msg: "failed to store intermediate certificate", Err: err}
		}

		// If this is the selected issuing CA, store it
		if i+1 == ca.config.SelectedCA {
			ca.intermediateCert = cert
		}

		// openCAKeyAttributes applies the KeyTypeCA default the key was
		// generated under, so an identity whose keys leave key-type unset
		// (the default TPM endorsement intermediate) resolves its signer.
		attrs, identityOwned, err := ca.openCAKeyAttributes(ctx, &identity)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to get intermediate key attributes", Err: err}
		}
		owned = append(owned, identityOwned...)

		intermediateBackend, err := ca.resolveCAKeyBackend(attrs)
		if err != nil {
			return err
		}
		intermediateSigner, err := intermediateBackend.Signer(ctx, attrs)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to get intermediate signer", Err: err}
		}

		issuersByCN[identity.Subject.CommonName] = caIssuer{cert: cert, signer: intermediateSigner}

		if identity.IsEndorsementIssuer() {
			if err := verifyEndorsementIssuer(ca.rootCert, cert, intermediateSigner.Public()); err != nil {
				return err
			}
			ca.endorsementCert = cert
		}

		// Update parent for next intermediate in chain. The TPM
		// endorsement intermediate signs EK certificates only, so it is
		// never the sequential parent of a later identity.
		if !identity.IsEndorsementIssuer() {
			parentCert = cert
			parentSigner = intermediateSigner
		}
	}

	// If no intermediate was selected, use the last one that is not the
	// TPM endorsement intermediate. SelectedCA 0 selects the root: its key
	// signs, so the root certificate stays the issuing certificate (Load
	// resolves the same pair).
	if ca.intermediateCert == nil && ca.config.SelectedCA != 0 && len(intermediateIdentities) > 0 {
		lastIdentity := &intermediateIdentities[len(intermediateIdentities)-1]
		for i := len(intermediateIdentities) - 1; i >= 0; i-- {
			if !intermediateIdentities[i].IsEndorsementIssuer() {
				lastIdentity = &intermediateIdentities[i]
				break
			}
		}
		if lastIdentity.IsEndorsementIssuer() {
			// Only the endorsement intermediate below the root: the root
			// stays the issuing CA.
			return nil
		}
		cert, err := ca.certStore.GetCertificate(lastIdentity.Subject.CommonName)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to retrieve last intermediate certificate", Err: err}
		}
		ca.intermediateCert = cert
	}

	return nil
}

// loadEndorsementIssuer reads and verifies the TPM endorsement intermediate
// during Load. A hierarchy that gained the intermediate after its root was
// created has no certificate for it yet: it is provisioned under the
// existing root, which keeps its certificate, serial and fingerprint, and no
// other CA certificate is reissued. Such a hierarchy has no endorsement key
// either. A certificate missing while its key is stored is ErrCAIncomplete
// and is never re-issued (go-xkms#3264): it is either an established issuer
// that lost its certificate, or a provisioning that was interrupted between
// the two writes, and the stores do not tell which. A provisioning that
// fails without being killed deletes its key, so it leaves neither.
//
// Load holds the Init lock, so no other instance in this process sees the
// key before the certificate. Another process sharing the stores can: its
// Load then returns ErrCAIncomplete, and succeeds once the certificate is
// stored.
func (ca *CA) loadEndorsementIssuer(ctx context.Context, rootIdentity *Identity) error {
	identity := ca.config.EndorsementIdentity()
	if identity == nil {
		return nil
	}
	cn := identity.Subject.CommonName
	cert, err := ca.certStore.GetCertificate(cn)
	if err != nil {
		if !qrdbsdk.IsDAONotFound(err) {
			return wrapCertLookupError(fmt.Sprintf("tpm endorsement intermediate %q certificate", cn), err)
		}
		// Provisioning is for a hierarchy that never had this issuer: its
		// key is not stored either. A stored key whose certificate is gone
		// is an established issuer that lost part of its state, which Load
		// reports as ErrCAIncomplete rather than re-issue it (go-xkms#3264).
		keyStored, keyErr := ca.caKeyStored(ctx, identity, fmt.Sprintf("tpm endorsement intermediate %q key", cn))
		if keyErr != nil {
			return keyErr
		}
		if keyStored {
			return incompleteCAError(fmt.Sprintf("tpm endorsement intermediate %q certificate is missing while its key is stored: "+
				"if its first provisioning was interrupted, the key never certified anything, so remove that key and load again; "+
				"otherwise restore the certificate from a backup", cn), err)
		}
		if cert, err = ca.provisionEndorsementIssuer(ctx, rootIdentity, identity); err != nil {
			return err
		}
	}
	signer, err := ca.getSignerFor(ctx, identity)
	if err != nil {
		return loadCAKeyError(fmt.Sprintf("tpm endorsement intermediate %q key is missing while the root certificate is stored", cn),
			fmt.Sprintf("tpm endorsement intermediate %q key", cn), err)
	}
	if err := verifyEndorsementIssuer(ca.rootCert, cert, signer.Public()); err != nil {
		return err
	}
	ca.endorsementCert = cert
	return nil
}

// caKeyUndoTimeout bounds the deletion of a CA key whose provisioning failed.
const caKeyUndoTimeout = 30 * time.Second

// provisionEndorsementIssuer creates the TPM endorsement intermediate's key
// and certificate under the existing root and stores both. The key is stored
// first; when a later step fails, a key this call created is deleted again,
// so the next Load starts clean instead of finding a key without a
// certificate (go-xkms#3264). Must be called with the Init lock and mu held.
func (ca *CA) provisionEndorsementIssuer(ctx context.Context, rootIdentity, identity *Identity) (cert *x509.Certificate, err error) {
	cn := identity.Subject.CommonName
	// No CA key is created for a certificate this CA could not log (#2661).
	if err := ca.checkIssuanceLog(); err != nil {
		return nil, err
	}
	rootSigner, err := ca.getSignerFor(ctx, rootIdentity)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get root signer", Err: err}
	}
	attrs, owned, err := ca.openCAKeyAttributes(ctx, identity)
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to get tpm endorsement intermediate %q key attributes", cn), Err: err}
	}
	defer owned.clear()
	// The key is created here, not by createSingleIntermediateCertificate,
	// which finds it, so that this function knows whether it is its own.
	_, created, err := ca.resolveOrGenerateCAKey(ctx, attrs, true)
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to create tpm endorsement intermediate %q key", cn), Err: err}
	}
	if created {
		defer func() {
			if err != nil {
				err = errors.Join(err, ca.undoEndorsementKey(ctx, attrs))
			}
		}()
	}

	cert, err = ca.createSingleIntermediateCertificate(ctx, identity, ca.rootCert, rootSigner, ca)
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to provision tpm endorsement intermediate %q", cn), Err: err}
	}
	if err := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, cn); err != nil {
		return nil, err
	}
	if err := ca.certStore.StoreCertificate(cert); err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to store tpm endorsement intermediate %q certificate", cn), Err: err}
	}
	return cert, nil
}

// undoEndorsementKey deletes the endorsement key a failed provisioning
// created, also when ctx is cancelled. The key is kept when a certificate is
// stored for it after all (the store reported a failure after it wrote, or
// another process finished the provisioning with this key), and when the
// certificate store cannot tell: a certificate without its key cannot be
// recovered, a key without its certificate can. Across processes the lookup
// and the deletion are two steps, so a certificate another process stores
// between them loses its key, which the next Load reports as ErrCAIncomplete.
func (ca *CA) undoEndorsementKey(ctx context.Context, attrs *types.KeyAttributes) error {
	_, err := ca.certStore.GetCertificate(attrs.CN)
	if err == nil {
		return nil
	}
	if !qrdbsdk.IsDAONotFound(err) {
		return &errs.Wrapped{Msg: fmt.Sprintf("kept the key of %q, whose certificate could not be looked up", attrs.CN), Err: err}
	}
	backend, err := ca.resolveCAKeyBackend(attrs)
	if err != nil {
		return err
	}
	undoCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), caKeyUndoTimeout)
	defer cancel()
	if err := backend.DeleteKey(undoCtx, attrs); err != nil && !errors.Is(err, backendpkg.ErrKeyNotFound) {
		return &errs.Wrapped{Msg: fmt.Sprintf("failed to delete the key of %q after its provisioning failed", attrs.CN), Err: err}
	}
	return nil
}

// verifyEndorsementIssuer checks that cert is the TPM endorsement
// intermediate root issued for the key pub: an EK-only CA (tcg-kp-
// EKCertificate extended key usage) at path length 0, signed by root,
// certifying pub. Any other certificate fails with
// ErrEndorsementIssuerInvalid.
func verifyEndorsementIssuer(root, cert *x509.Certificate, pub crypto.PublicKey) error {
	if cert == nil {
		return &errs.Detail{Err: ErrEndorsementIssuerInvalid, Detail: "no certificate"}
	}
	fail := func(detail string) error {
		return &errs.Detail{Err: ErrEndorsementIssuerInvalid, Detail: fmt.Sprintf("%q: %s", cert.Subject.CommonName, detail)}
	}
	if !isEndorsementIssuer(cert) {
		return fail("not a CA certificate with the tcg-kp-EKCertificate extended key usage")
	}
	if !cert.BasicConstraintsValid || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		return fail("path length is not 0")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fail("key usage lacks certificate signing")
	}
	if root == nil {
		return fail("no root certificate to verify it against")
	}
	if err := cert.CheckSignatureFrom(root); err != nil {
		return &errs.Joined{Lead: ErrEndorsementIssuerInvalid, Detail: fmt.Sprintf("%q is not signed by the root", cert.Subject.CommonName), Cause: err}
	}
	key, ok := pub.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !key.Equal(cert.PublicKey) {
		return fail("certificate does not certify the intermediate's key")
	}
	return nil
}

// createSingleIntermediateCertificate creates a single intermediate CA
// certificate. issuing is the CA that signs it, whose transparency log
// policy applies to it: ca itself within one hierarchy, the parent for an
// intermediate built over a separately constructed parent.
func (ca *CA) createSingleIntermediateCertificate(
	ctx context.Context,
	identity *Identity,
	parentCert *x509.Certificate,
	parentSigner crypto.Signer,
	issuing *CA,
) (*x509.Certificate, error) {
	// No CA key or serial is created for a certificate the issuing CA could
	// not log (#2661).
	if err := issuing.checkIssuanceLog(); err != nil {
		return nil, err
	}
	// Get key attributes for the intermediate CA. Only the key's public half
	// is used, and only here.
	attrs, owned, err := ca.openCAKeyAttributes(ctx, identity)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get intermediate key attributes", Err: err}
	}
	defer owned.clear()

	// Get existing key or generate a new one (idempotent operation)
	privateKey, err := ca.getOrGenerateCAKey(ctx, attrs)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get or generate intermediate CA key", Err: err}
	}

	// Get the signer interface for public key extraction
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return nil, &errs.Message{Msg: "generated key does not implement crypto.Signer"}
	}

	// Generate serial number
	serial, err := ca.serialGen.Generate(ctx)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to generate serial number", Err: err}
	}

	// Determine signature algorithm based on parent key type
	sigAlgo := determineSignatureAlgorithm(parentSigner.Public())

	// An intermediate is a CA certificate signed by its parent. It is issued
	// with the same CA profile as the root, so the two cannot drift apart.
	// The TPM endorsement intermediate takes the CA profile plus the
	// tcg-kp-EKCertificate extended key usage, at path length 0.
	// That profile is internal (never in the registry), so no general
	// issuance path can select it.
	maxPathLen, maxPathLenZero := identity.MaxPathLength, identity.MaxPathLengthZero
	var caProfile ProfileProvider
	if identity.IsEndorsementIssuer() {
		caProfile = NewTPMEndorsementCAProfile()
		maxPathLen, maxPathLenZero = 0, true
	} else {
		caProfile, err = ca.Profiles().Get(ProfileNameCA)
		if err != nil {
			return nil, err
		}
	}

	now := time.Now()
	validityDays := identity.GetValidityDays()

	issuer := &Issuer{Signer: parentSigner, Certificate: parentCert, Identity: identity}
	cert, err := issuer.Issue(rand.Reader, &CertificateSpec{
		Serial:             serial,
		Subject:            identity.Subject.ToPkixName(),
		NotBefore:          now,
		NotAfter:           now.AddDate(0, 0, validityDays),
		PublicKey:          signer.Public(),
		SignatureAlgorithm: sigAlgo,
		Profile:            caProfile,
		Request: &CertificateRequest{
			Subject:        identity.Subject,
			SANS:           identity.SANS,
			Valid:          validityDays,
			IsCA:           true,
			MaxPathLen:     maxPathLen,
			MaxPathLenZero: maxPathLenZero,
		},
		SANS: identity.SANS,
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create intermediate certificate", Err: err}
	}
	// The cert-issued entry is written to the issuing CA's log before the
	// certificate is stored or returned: a certificate whose entry could not
	// be written is refused.
	if err := issuing.logIssued(ctx, cert, caProfile, ""); err != nil {
		return nil, err
	}
	if err := ca.recordCAIssued(ctx, cert); err != nil {
		return nil, err
	}

	return cert, nil
}

// issuerSignatureAlgorithm returns the algorithm the issuer of sc signs with:
// the one configured for the identity whose key signs, or the default of the
// key when none is configured or the configured one is DefaultKeyConfig's and
// the key cannot sign with it. A key bound to one scheme, such as a TPM or KMS
// key restricted to RSA-PSS, signs with no other.
//
// ownKey is true when the CA's own key signs. A signer the caller supplies
// belongs to the configured identity of the issuer certificate's name when
// that identity's stored certificate certifies the same key; any other signer
// is a foreign issuer, of which this configuration says nothing.
func (ca *CA) issuerSignatureAlgorithm(sc *signContext, ownKey bool) (x509.SignatureAlgorithm, error) {
	var identity *Identity
	if ownKey {
		identity = ca.config.IssuingIdentity()
	} else if sc.issuingCert != nil {
		name := sc.issuingCert.Subject.CommonName
		for i := range ca.config.Identity {
			if name == "" || ca.config.Identity[i].Subject.CommonName != name {
				continue
			}
			stored, err := ca.storedCertificate(name)
			if err != nil {
				return x509.UnknownSignatureAlgorithm, err
			}
			if stored != nil && samePublicKey(stored.PublicKey, sc.signer.Public()) {
				identity = &ca.config.Identity[i]
			}
			break
		}
	}
	if identity == nil || len(identity.Keys) == 0 || identity.Keys[0].SignatureAlgorithm == "" {
		return determineSignatureAlgorithm(sc.signer.Public()), nil
	}
	configured, err := identity.GetSignatureAlgorithm()
	if err != nil {
		return x509.UnknownSignatureAlgorithm, err
	}
	derived := determineSignatureAlgorithm(sc.signer.Public())
	if signs, err := types.KeyAlgorithmFromSignatureAlgorithm(derived); err == nil && inheritedMisfit(configured, signs) {
		return derived, nil
	}
	return configured, nil
}

// determineSignatureAlgorithm returns the appropriate signature algorithm for the given public key.
func determineSignatureAlgorithm(pub crypto.PublicKey) x509.SignatureAlgorithm {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		return x509.SHA256WithRSA
	case *ecdsa.PublicKey:
		switch key.Curve.Params().BitSize {
		case 224, 256:
			return x509.ECDSAWithSHA256
		case 384:
			return x509.ECDSAWithSHA384
		case 521:
			return x509.ECDSAWithSHA512
		default:
			return x509.ECDSAWithSHA256
		}
	case ed25519.PublicKey:
		return x509.PureEd25519
	default:
		return x509.UnknownSignatureAlgorithm
	}
}

// =============================================================================
// CSR Operations
// =============================================================================

// NOTE: CreateCSR is defined in csr.go to avoid code duplication

// SignCSR signs a certificate signing request and returns the issued certificate.
//
// The CSR must be provided in PEM-encoded format. The SignOptions parameter
// allows customization of the issued certificate's validity period, key usage,
// and other attributes.
//
// If opts is nil, default options are applied based on the CA configuration.
//
// The issued certificate is automatically stored in the certificate store
// using the certificate's Common Name as the identifier.
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrInvalidCSR if the CSR is malformed or has an invalid signature
//   - ErrSigningFailed if the signing operation fails
//   - Storage errors if the certificate cannot be stored
//
// Thread-safe: Yes
func (ca *CA) SignCSR(ctx context.Context, csrPEM []byte, opts *SignOptions) (*x509.Certificate, error) {
	return ca.signCSR(ctx, csrPEM, opts, nil)
}

// signCSR is the single end-entity issuance implementation shared by SignCSR
// and IssueCertificateWithProfile.
//
// request carries the originating CertificateRequest when issuance started
// from IssueCertificateWithProfile, so the selected profile sees the caller's
// full issuance context (CA flag, path length, tenant). Direct CSR signing has
// no CertificateRequest, so one is reconstructed from the certificate spec and
// the sign options; profiles are always invoked with a non-nil request.
//
// The certificate itself is built and signed by Issuer.Issue, the single
// implementer of CA certificate creation in this project.
func (ca *CA) signCSR(ctx context.Context, csrPEM []byte, opts *SignOptions, request *CertificateRequest) (*x509.Certificate, error) {
	// A named issuer (IssuerForIdentity) is held to its own offline chain,
	// never to the selected issuer's (#3339); any other external issuer is
	// held to the selected issuer's chain, as before.
	issuerCN := ""
	if opts != nil && opts.Signer != nil && opts.IssuerCert != nil {
		if chains := ca.offlineIssuerNotAfter.Load(); chains != nil {
			if _, ok := (*chains)[opts.IssuerCert.Subject.CommonName]; ok {
				issuerCN = opts.IssuerCert.Subject.CommonName
			}
		}
	}
	if err := ca.resumeAwaitingFor(ctx, true, issuerCN); err != nil {
		return nil, err
	}

	csr, err := parseSignedCSR(csrPEM)
	if err != nil {
		return nil, err
	}

	return ca.signVerifiedCSR(ctx, csr, opts, request)
}

// parseSignedCSR parses a PEM certificate request and checks its signature,
// the requester's proof that it holds the key. Any failure is ErrInvalidCSR.
func parseSignedCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, ErrInvalidCSR
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, &errs.Detail{Err: ErrInvalidCSR, Detail: fmt.Sprintf("%v", err)}
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, &errs.Detail{Err: ErrInvalidCSR, Detail: fmt.Sprintf("invalid CSR signature: %v", err)}
	}
	return csr, nil
}

// SignPublisherCSR signs a certificate request under the publisher profile.
// It is the only entry that does: every other issuing path refuses that
// profile with ErrPublisherProfileRefused.
//
// The caller must have consumed a validated ACME dns-01 authorization for the
// DNS name csrPEM requests; the CA cannot check that. What it does check is
// the key: opts.BoundKey names a key of the CA's keystore, in the tenant
// opts.TenantID, that a KMS store holds (types.IsKMSStore) and that is the
// request's key. The store is the one the key's backend states, never the
// store type opts.BoundKey gives.
//
// opts.Profile is not read, and opts is not changed.
//
// Unlike SignCSR's, the certificate is not stored under its common name, so
// it replaces no other certificate of that DNS name. It is revoked by its
// serial number (Revoke, RevokeCert).
//
// Returns:
//   - ErrPublisherKeyResidency if opts names no bound key, its backend does
//     not state that a KMS store holds it, or the key listed under its name
//     for opts.TenantID is another key
//   - ErrBoundKeyNotFound if the keystore holds no such key, or its listing
//     does not name opts.TenantID as the key's owner: the key is another
//     tenant's, or the backend keeps no owner
//   - ErrBoundKeyMismatch if the bound key is not the request's
//   - ErrInvalidCSR if the request is malformed or has an invalid signature
//   - ErrTenantRequired if opts names no tenant
//   - the publisher profile's refusals and the errors of SignCSR
//
// Thread-safe: Yes
func (ca *CA) SignPublisherCSR(ctx context.Context, csrPEM []byte, opts *SignOptions) (*x509.Certificate, error) {
	if opts == nil || opts.BoundKey == nil {
		return nil, &errs.Detail{Err: ErrPublisherKeyResidency, Detail: "no bound key is named"}
	}
	// A backend may complete the attributes it is given, so the caller's
	// options and key attributes are copied.
	boundKey := *opts.BoundKey
	publisherOpts := *opts
	publisherOpts.BoundKey = &boundKey
	publisherOpts.resolvedProfile = NewPublisherProfile()

	// Another tenant's key gets the answer a missing key gets. Both names are
	// the caller's: keysOfOwner asks the backend whose key it is.
	if scope.TenantName(boundKey.TenantID) != scope.TenantName(opts.TenantID) {
		return nil, &errs.Detail{Err: ErrBoundKeyNotFound, Detail: boundKey.CN}
	}
	csr, err := parseSignedCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	// The key's lock is held from the residency check through issuance, which
	// takes the same lock: no operation that holds it replaces the key between.
	ctx, unlock, err := ca.issuanceGuard().lock(ctx, keyLockKey(boundKey.CN))
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := ca.checkKMSResidency(ctx, csr, boundKey); err != nil {
		return nil, err
	}
	return ca.signCSR(withListedKeyCheck(ctx), csrPEM, &publisherOpts, nil)
}

// kmsKeySigner is the signer of a KMS backend, which states the store that
// holds its key. A software key's signer is the private key itself and has no
// such statement.
type kmsKeySigner interface {
	crypto.Signer
	KMSKey() kmsprovenance.Key
}

// checkKMSResidency refuses csr unless its public key is the key attrs names
// and that key's backend states that a KMS store holds it for the tenant attrs
// names. The key is opened by the caller's attributes, which may name it by a
// PIV slot or a persistent handle, so the key the owner lists is opened on its
// own and must be the same one (checkListedKey). The statement is compared with
// the request's key itself, so a key replaced under the same name after this
// check is refused by checkBoundKey.
func (ca *CA) checkKMSResidency(ctx context.Context, csr *x509.CertificateRequest, attrs types.KeyAttributes) error {
	if ca.keyStore == nil {
		return ErrKeyStoreRequired
	}
	signer, err := ca.keyStore.Signer(boundkey.WithCurrent(ctx), &attrs)
	if errors.Is(err, backendpkg.ErrKeyNotFound) {
		return &errs.Detail{Err: ErrBoundKeyNotFound, Detail: attrs.CN}
	}
	if err != nil {
		return &errs.Wrapped{Msg: "ca: open bound key " + attrs.CN, Err: err}
	}
	kms, ok := signer.(kmsKeySigner)
	if !ok {
		return &errs.Detail{Err: ErrPublisherKeyResidency, Detail: "no backend states which store holds bound key " + attrs.CN}
	}
	key := kms.KMSKey()
	if store := key.Store(); !types.IsKMSStore(store) {
		return &errs.Detail{Err: ErrPublisherKeyResidency, Detail: fmt.Sprintf("bound key %s is held in store %q", attrs.CN, store)}
	}
	if key.Signer() == nil {
		return &errs.Detail{Err: ErrPublisherKeyResidency, Detail: "the backend names no signer for bound key " + attrs.CN}
	}
	listed, err := ca.keysOfOwner(ctx, &attrs, key.Store(), csr.PublicKeyAlgorithm)
	if err != nil {
		return err
	}
	if err := matchBoundKey(csr, key.Signer().Public(), attrs.CN); err != nil {
		return err
	}
	return ca.checkListedKey(ctx, csr, listed, attrs.CN)
}

// keysOfOwner returns the entries of the keystore's own listing that record a
// key of attrs' name, held in store, as a key of the tenant attrs names. The
// tenant in attrs is only the caller's word, and a backend without tenant
// scopes opens the same key whatever tenant it is given; such a backend lists
// its keys without a tenant, which makes them the system tenant's. The answer
// without such an entry is the one a missing key gets, ErrBoundKeyNotFound.
func (ca *CA) keysOfOwner(ctx context.Context, attrs *types.KeyAttributes, store types.StoreType, algorithm x509.PublicKeyAlgorithm) ([]*types.KeyAttributes, error) {
	// A listing may return the keys it could read beside an error: an entry
	// that names the owner stands, but a missing one proves nothing then.
	keys, err := ca.keyStore.ListKeys(boundkey.WithExact(ctx))
	var listed []*types.KeyAttributes
	for _, key := range keys {
		if key == nil || key.CN != attrs.CN || key.StoreType != store {
			continue
		}
		if key.KeyAlgorithm != x509.UnknownPublicKeyAlgorithm && key.KeyAlgorithm != algorithm {
			continue
		}
		if scope.TenantName(key.TenantID) == scope.TenantName(attrs.TenantID) {
			listed = append(listed, key)
		}
	}
	if len(listed) > 0 {
		return listed, nil
	}
	if err != nil {
		return nil, &errs.Wrapped{Msg: "ca: find the owner of bound key " + attrs.CN, Err: err}
	}
	return nil, &errs.Detail{Err: ErrBoundKeyNotFound, Detail: attrs.CN}
}

// checkListedKey refuses csr unless one of listed, the entries that record the
// bound key named cn for its owner, opens the key csr requests. Each entry is
// opened by its own attributes and, where the backend keeps one, the identity
// of the object it was read from (boundkey.WithExact). Several may share the
// name, as keys in two PIV slots do. Without a match the answer is
// ErrPublisherKeyResidency, or the error of an entry that could not be opened.
func (ca *CA) checkListedKey(ctx context.Context, csr *x509.CertificateRequest, listed []*types.KeyAttributes, cn string) error {
	var openErr error
	for _, entry := range listed {
		signer, err := ca.keyStore.Signer(boundkey.WithCurrent(boundkey.WithExact(ctx)), entry)
		switch {
		case errors.Is(err, backendpkg.ErrKeyNotFound):
			continue
		case err != nil:
			openErr = errors.Join(openErr, err)
			continue
		case signer == nil:
			continue
		}
		if matchBoundKey(csr, signer.Public(), cn) == nil {
			return nil
		}
	}
	if openErr != nil {
		return &errs.Wrapped{Msg: "ca: open the listed key " + cn, Err: openErr}
	}
	return &errs.Detail{Err: ErrPublisherKeyResidency, Detail: "bound key " + cn + " is not the key its owner lists under that name"}
}

// resolveIssuanceProfile looks name up once and refuses it with
// ErrAKProfileRefused when it is the tcg-ak or tcg-iak profile, by its name
// or by a registry key resolving to either. Generic issuance takes a public
// key without proof that it is resident in a TPM, so attestation key
// certificates are issued only by device enrollment, which loads those
// profiles itself and never reaches the generic paths (owner ruling 2026,
// #3013). The tcg-ek profile is refused the same way, with
// ErrEKProfileRefused: an EK certificate is issued only by
// IssueEKCertificate, which takes a completed credential activation and loads
// the profile itself (#2876). An empty name resolves to no profile; a failed lookup is returned.
// The provider returned is the one the caller must issue under: a second
// lookup could answer differently once the alias is re-registered.
//
// The publisher profile is refused here too (ErrPublisherProfileRefused),
// by its name, whatever the case, and by a registry key resolving to it:
// a publisher certificate names a DNS name whose control only a validated
// ACME dns-01 authorization proves, so it is issued only by SignPublisherCSR,
// which loads the profile itself (docs/SPEC.md publisher-identity).
func (ca *CA) resolveIssuanceProfile(name string) (ProfileProvider, error) {
	if isPublisherProfileName(name) {
		return nil, ErrPublisherProfileRefused
	}
	if isAKProfileName(name) {
		return nil, ErrAKProfileRefused
	}
	if isEKProfileName(name) {
		return nil, ErrEKProfileRefused
	}
	if name == "" {
		return nil, nil
	}
	provider, err := ca.Profiles().Get(name)
	if err != nil {
		return nil, err
	}
	if provider == nil {
		return nil, ErrProfileNotFound
	}
	if isAKProfileName(provider.Name()) {
		return nil, ErrAKProfileRefused
	}
	if isEKProfileName(provider.Name()) {
		return nil, ErrEKProfileRefused
	}
	if isPublisherProfileName(provider.Name()) {
		return nil, ErrPublisherProfileRefused
	}
	return provider, nil
}

// isPublisherProfileName reports whether name is the publisher profile name,
// whatever the case or surrounding space.
func isPublisherProfileName(name string) bool {
	return strings.ToLower(strings.TrimSpace(name)) == ProfileNamePublisher
}

// ProfileExtKeyUsage returns the extended key usages of the profile a
// certificate issued under name gets, resolved as issuance resolves it
// (resolveIssuanceProfile): the registered profile's, whatever name it is
// registered under, and for the empty name the default TLS leaf's
// (serverAuth and clientAuth). It implements provider.ProfileUsageCA, so
// the key service classifies the profile issuance really uses, not the
// name a request gives.
func (ca *CA) ProfileExtKeyUsage(name string) ([]x509.ExtKeyUsage, error) {
	profile, err := ca.resolveIssuanceProfile(name)
	if err != nil {
		return nil, err
	}
	if profile == nil {
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, nil
	}
	return slices.Clone(profile.ExtKeyUsage()), nil
}

// isAKProfileName reports whether name is the tcg-ak or tcg-iak profile name,
// whatever the case or surrounding space.
func isAKProfileName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case ProfileNameTCGAttestationKey, ProfileNameTCGInitialAK:
		return true
	}
	return false
}

// isEKProfileName reports whether name is the tcg-ek profile name, whatever
// the case or surrounding space.
func isEKProfileName(name string) bool {
	return strings.ToLower(strings.TrimSpace(name)) == ProfileNameTCGEndorsementKey
}

// signVerifiedCSR issues a certificate for a certificate request whose key
// the caller has already established: a parsed CSR whose signature
// checked, or a request IssueCertificateForKey assembled for a public key
// the caller vouches for.
func (ca *CA) signVerifiedCSR(ctx context.Context, csr *x509.CertificateRequest, opts *SignOptions, request *CertificateRequest) (*x509.Certificate, error) {
	// Every PKCS#10 path reaches the CA here, so this is where a CSR asking
	// for the issuer's fleet agent claim is refused.
	if err := checkCSRFleetAgentClaim(csr); err != nil {
		return nil, err
	}
	// The profile is resolved once: a caller that already resolved and checked
	// it passes the provider on, so a re-registered alias cannot change it.
	var profile ProfileProvider
	if opts != nil {
		profile = opts.resolvedProfile
		if profile == nil {
			resolved, err := ca.resolveIssuanceProfile(opts.Profile)
			if err != nil {
				return nil, err
			}
			profile = resolved
		}
	}

	// Determine the signing key and issuer certificate. When the caller
	// supplies an external Signer on SignOptions, we use it instead of the
	// CA's own key — this is the multi-tenant signing path where a tenant's
	// key issues under an umbrella CA's trust chain. An IssuerCert must also
	// be provided when Signer is non-nil; otherwise the caller's configuration
	// is invalid because x509.CreateCertificate needs a concrete issuer
	// whose SubjectKeyId populates the AuthorityKeyIdentifier extension.
	var (
		signer      crypto.Signer
		issuingCert *x509.Certificate
	)
	if opts != nil && opts.Signer != nil {
		if opts.IssuerCert == nil {
			return nil, ErrInvalidIssuer
		}
		signer = opts.Signer
		issuingCert = opts.IssuerCert
	} else {
		ca.mu.RLock()
		issuingCert = ca.getIssuingCertificate()
		ca.mu.RUnlock()

		if issuingCert == nil {
			return nil, ErrCertificateNotFound
		}

		var err error
		signer, err = ca.getSigner(ctx)
		if err != nil {
			return nil, &errs.Detail{Err: ErrSigningFailed, Detail: fmt.Sprintf("%v", err)}
		}
	}

	serial, err := ca.signingSerial(ctx, opts)
	if err != nil {
		return nil, err
	}

	// Determine validity period
	validityDays := ca.config.GetDefaultValidityDays()
	if opts != nil && opts.ValidityDays > 0 {
		validityDays = opts.ValidityDays
	}

	now := time.Now()
	notBefore := now
	if opts != nil && !opts.NotBefore.IsZero() {
		notBefore = opts.NotBefore
	}

	// Determine key usage. keyEncipherment is an RSA key usage: an ECDSA or
	// Ed25519 subject key asserts digitalSignature only (RFC 5480 §3,
	// RFC 8410 §5).
	keyUsage := x509.KeyUsageDigitalSignature
	if _, isRSA := csr.PublicKey.(*rsa.PublicKey); isRSA {
		keyUsage |= x509.KeyUsageKeyEncipherment
	}
	if opts != nil && opts.KeyUsage != 0 {
		keyUsage = opts.KeyUsage
	}

	extKeyUsage := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	if opts != nil && opts.ExtKeyUsage != nil {
		extKeyUsage = opts.ExtKeyUsage
	}

	// Resolve the requested profile. Its key usage, extended key usage and
	// default validity seed the template here; the profile's Apply runs once
	// the template is complete so extensions it owns land on the certificate.
	if profile != nil {
		keyUsage = profile.KeyUsage()
		extKeyUsage = profile.ExtKeyUsage()
		if opts.ValidityDays == 0 {
			validityDays = profile.DefaultValidity()
		}
	}

	// A caller that named no profile still gets one: the CA's TLS leaf profile
	// carrying whatever key usage and extended key usage the caller asked for.
	// Expressing the "no profile" case as a profile is what lets Issuer.Issue
	// require a profile unconditionally, so no path can bypass Profile.Apply.
	if profile == nil {
		profile = newTLSLeafProfile(keyUsage, extKeyUsage, validityDays)
	}

	// A profile that constrains the request refuses it here, before anything
	// is built from it, and a caller-bound key must be the key requested.
	if validator, ok := profile.(CSRValidator); ok {
		if err := validator.ValidateCSR(csr); err != nil {
			return nil, err
		}
	}
	// The bound key's lock is held from this check through publication and
	// the issued-key record, so a revocation cleanup of the key's other
	// certificates either finishes first or sees this certificate as a user.
	if opts != nil && opts.BoundKey != nil {
		lockedCtx, unlock, err := ca.issuanceGuard().lock(ctx, keyLockKey(opts.BoundKey.CN))
		if err != nil {
			return nil, err
		}
		defer unlock()
		ctx = lockedCtx
		if err := ca.checkBoundKey(ctx, csr, opts.BoundKey); err != nil {
			return nil, err
		}
	}

	// The lifetime: a duration, a day count, or the profile's default, and
	// never more than a lifetime-bounded profile's maximum.
	var requestedValidity time.Duration
	requestedDays := 0
	if opts != nil {
		requestedValidity = opts.Validity
		requestedDays = opts.ValidityDays
	}
	lifetime, err := resolveLifetime(profile, requestedValidity, requestedDays)
	if err != nil {
		return nil, err
	}
	notAfter := notBefore.AddDate(0, 0, validityDays)
	if lifetime > 0 {
		notAfter = notBefore.Add(lifetime)
	}

	if opts != nil && opts.RawSubject == nil && opts.RawSubjectURIs != nil {
		return nil, ErrInvalidRawSubjectURIs
	}
	if opts != nil && opts.RawSubject != nil {
		return ca.signRawSubjectCSR(ctx, csr, opts, request, profile, &signContext{
			signer:       signer,
			issuingCert:  issuingCert,
			validityDays: validityDays,
			keyUsage:     keyUsage,
			extKeyUsage:  extKeyUsage,
		}, serial, notBefore, notAfter)
	}

	if isCallerSANProfile(profile) {
		return ca.signCallerNamedCSR(ctx, csr, opts, request, &signContext{
			signer:       signer,
			issuingCert:  issuingCert,
			serial:       serial,
			notBefore:    notBefore,
			notAfter:     notAfter,
			validityDays: validityDays,
			keyUsage:     keyUsage,
			extKeyUsage:  extKeyUsage,
			profile:      profile,
		})
	}

	// Build subject
	subject := csr.Subject
	if opts != nil && opts.Subject != nil {
		subject = mergeSubjects(csr.Subject, opts.Subject)
	}

	// Assemble the subject alternative names in issuance order: the CSR's own
	// names, then the caller's additions, then the synthesized SPIFFE identity.
	dnsNames := csr.DNSNames
	emailAddresses := csr.EmailAddresses
	ipAddresses := csr.IPAddresses
	uris := csr.URIs
	if opts != nil && opts.SANS != nil {
		dnsNames = append(dnsNames, opts.SANS.DNS...)
		emailAddresses = append(emailAddresses, opts.SANS.Email...)
		ipAddresses = append(ipAddresses, opts.SANS.ParseIPs()...)
		uris = append(uris, opts.SANS.ParseURIs()...)
	}

	// Synthesize the tenant SPIFFE URI SAN, spiffe://<tenant>/<kind>/<name>,
	// when requested. This binds the issued client certificate to its tenant
	// so login can derive the tenant from the verified peer certificate: the
	// same tenant is the subject's OU[0] (StampTenant), and go-qrdb's
	// TenantFromClientCert requires the two to agree, under a cluster trust
	// domain (opts.SPIFFETrustDomain) no tenant may equal. The format is owned
	// by pkg/spiffe; we never hand-assemble the ID here.
	if opts != nil && opts.SPIFFETrustDomain != "" && opts.TenantID != "" {
		kind := opts.SPIFFEKind
		if kind == "" {
			kind = spiffe.KindUser
		}
		name := opts.SPIFFEName
		if name == "" {
			name = subject.CommonName
		}
		spiffeURI, err := spiffe.BuildURI(opts.SPIFFETrustDomain, opts.TenantID, kind, name)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrSigningFailed, Detail: "tenant SPIFFE ID", Cause: err}
		}
		uris = append(uris, spiffeURI)
	}

	spec := &CertificateSpec{
		Serial:         serial,
		Subject:        subject,
		NotBefore:      notBefore,
		NotAfter:       notAfter,
		PublicKey:      csr.PublicKey,
		Profile:        profile,
		DNSNames:       dnsNames,
		EmailAddresses: emailAddresses,
		IPAddresses:    ipAddresses,
		URIs:           uris,
	}

	return ca.issueSignedSpec(ctx, spec, csr, opts, request, &signContext{
		signer:       signer,
		issuingCert:  issuingCert,
		validityDays: validityDays,
		keyUsage:     keyUsage,
		extKeyUsage:  extKeyUsage,
	})
}

// checkBoundKey refuses csr unless its public key is the public key of the
// keystore key attrs names, compared as marshalled SubjectPublicKeyInfo. The
// key is opened as the backend's signer: a cloud backend, whose keys never
// leave it, answers GetKey with no key and no error.
//
// Returns ErrBoundKeyNotFound when the keystore holds no such key and
// ErrBoundKeyMismatch when the keys differ.
func (ca *CA) checkBoundKey(ctx context.Context, csr *x509.CertificateRequest, attrs *types.KeyAttributes) error {
	if ca.keyStore == nil {
		return ErrKeyStoreRequired
	}
	signer, err := ca.keyStore.Signer(boundkey.WithCurrent(ctx), attrs)
	if errors.Is(err, backendpkg.ErrKeyNotFound) {
		return &errs.Detail{Err: ErrBoundKeyNotFound, Detail: attrs.CN}
	}
	if err != nil {
		return &errs.Wrapped{Msg: "ca: resolve bound key " + attrs.CN, Err: err}
	}
	if signer == nil {
		return &errs.Detail{Err: ErrInvalidKeyAlgorithm, Detail: "bound key " + attrs.CN + " does not expose a public key"}
	}
	return matchBoundKey(csr, signer.Public(), attrs.CN)
}

// matchBoundKey refuses csr unless its public key is public, the public key
// of the bound key named cn, compared as marshalled SubjectPublicKeyInfo.
func matchBoundKey(csr *x509.CertificateRequest, public crypto.PublicKey, cn string) error {
	want, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return &errs.Detail{Err: ErrInvalidKeyAlgorithm, Detail: fmt.Sprintf("bound key %s: %v", cn, err)}
	}
	got, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil || !bytes.Equal(got, want) {
		return &errs.Detail{Err: ErrBoundKeyMismatch, Detail: cn}
	}
	return nil
}

// signRawSubjectCSR signs a CSR under a caller-chosen raw subject: the
// certificate carries exactly opts.RawSubject, no subject alternative name
// but opts.RawSubjectURIs, and the CSR contributes only its public key.
func (ca *CA) signRawSubjectCSR(
	ctx context.Context,
	csr *x509.CertificateRequest,
	opts *SignOptions,
	request *CertificateRequest,
	profile ProfileProvider,
	sc *signContext,
	serial *big.Int,
	notBefore, notAfter time.Time,
) (*x509.Certificate, error) {
	if opts.Subject != nil || opts.SANS != nil || len(opts.OtherNames) > 0 || opts.SPIFFETrustDomain != "" ||
		opts.SPIFFEKind != "" || opts.SPIFFEName != "" || isCallerSANProfile(profile) {
		return nil, ErrRawSubjectWithNames
	}
	uris := make([]*url.URL, 0, len(opts.RawSubjectURIs))
	for _, uri := range opts.RawSubjectURIs {
		if uri == nil {
			return nil, ErrInvalidRawSubjectURIs
		}
		clone := *uri
		uris = append(uris, &clone)
	}
	var rdns pkix.RDNSequence
	rest, err := asn1.Unmarshal(opts.RawSubject, &rdns)
	if err != nil || len(rest) != 0 || len(rdns) == 0 {
		return nil, ErrInvalidRawSubject
	}
	var subject pkix.Name
	subject.FillFromRDNSequence(&rdns)

	spec := &CertificateSpec{
		Serial:     serial,
		Subject:    subject,
		RawSubject: bytes.Clone(opts.RawSubject),
		URIs:       uris,
		NotBefore:  notBefore,
		NotAfter:   notAfter,
		PublicKey:  csr.PublicKey,
		Profile:    profile,
	}
	return ca.issueSignedSpec(ctx, spec, csr, opts, request, sc)
}

// ReserveSerial generates and records a serial number for a later SignCSR
// that names it in SignOptions.Serial. The serial is recorded as used before
// anything is signed with it, so a crash between reservation and signing
// can never hand the same serial to two certificates (RFC 5280 §4.1.2.2).
func (ca *CA) ReserveSerial(ctx context.Context) (*big.Int, error) {
	// No serial is reserved for a certificate this CA could not log (#2661).
	if err := ca.checkIssuanceLog(); err != nil {
		return nil, err
	}
	serial, err := ca.serialGen.Generate(ctx)
	if err != nil {
		return nil, &errs.Detail{Err: ErrSerialGenerationFailed, Detail: err.Error()}
	}
	return serial, nil
}

// signingSerial returns the serial a SignCSR call signs with: the caller's
// reserved serial when it names one, a freshly generated one otherwise.
func (ca *CA) signingSerial(ctx context.Context, opts *SignOptions) (*big.Int, error) {
	if opts == nil || opts.Serial == nil {
		return ca.ReserveSerial(ctx)
	}
	if err := validateReservedSerial(opts.Serial); err != nil {
		return nil, err
	}
	reserved, err := ca.serialGen.IsUsed(ctx, opts.Serial)
	if err != nil {
		return nil, &errs.Detail{Err: ErrSerialGenerationFailed, Detail: err.Error()}
	}
	if !reserved {
		return nil, &errs.Detail{Err: ErrSerialNotReserved, Detail: opts.Serial.Text(16)}
	}
	return opts.Serial, nil
}

// issueSignedSpec finishes a CSR-signed issuance: it attaches the issuance
// context the profile sees, signs through Issuer.Issue, stores the
// certificate and records its tenant. signCSR and signCallerNamedCSR both end
// here, so the two name-sourcing rules share one signing, storage and tenant
// path.
func (ca *CA) issueSignedSpec(
	ctx context.Context,
	spec *CertificateSpec,
	csr *x509.CertificateRequest,
	opts *SignOptions,
	request *CertificateRequest,
	sc *signContext,
) (*x509.Certificate, error) {
	// Profiles receive the issuance context so they can make context-sensitive
	// decisions — a CA profile reads MaxPathLen, a tenant-aware profile reads
	// TenantID.
	//
	// A caller-supplied request is copied rather than used directly, because
	// recording the CSR's requested extensions below must not mutate the value
	// the caller still holds.
	if request != nil {
		requested := *request
		spec.Request = &requested
	} else {
		spec.Request = certificateRequestFromSpec(spec, opts, sc.validityDays, sc.keyUsage, sc.extKeyUsage)
	}

	// The extensions the CSR asked for travel with the issuance context so that
	// a profile can copy the ones it understands. They are deliberately not
	// applied to the certificate here: a requester that could name its own
	// extensions would be issuing to itself. The FIDO2 attestation profile is
	// the one profile that opts in, for id-fido-gen-ce-aaguid.
	spec.Request.CSRExtensions = csr.Extensions
	tenantID := ""
	precertificate := false
	fleetAgent := false
	var linter Linter
	if opts != nil {
		spec.ExtraExtensions = opts.ExtraExtensions
		spec.OtherNames = opts.OtherNames
		tenantID = opts.TenantID
		precertificate = opts.Precertificate
		fleetAgent = opts.FleetAgent
		linter = opts.Linter
	}
	// The identity that signs, recorded on the request copy for the profile:
	// a caller-supplied Signer and IssuerCert on SignOptions, or the CA's own
	// key (nil for both). A request's own Signer and IssuerCert never count.
	ownKey := opts == nil || opts.Signer == nil
	spec.Request.issuingCA = ca
	spec.Request.issuingTenant = tenantID
	spec.Request.issuingSigner, spec.Request.issuingCert = nil, nil
	if !ownKey {
		spec.Request.issuingSigner, spec.Request.issuingCert = sc.signer, sc.issuingCert
	}
	signatureAlgorithm, err := ca.issuerSignatureAlgorithm(sc, ownKey)
	if err != nil {
		return nil, err
	}
	spec.SignatureAlgorithm = signatureAlgorithm
	// A Kubernetes CA issues only the Kubernetes profiles: Issuer.Template,
	// below, refuses any other profile under one (docs/kubernetes-pki).
	// The fleet agent claim comes only from the issuing call's FleetAgent.
	extensions, err := stampFleetAgentClaim(spec.ExtraExtensions, fleetAgent)
	if err != nil {
		return nil, err
	}
	spec.ExtraExtensions = extensions
	// A precertificate carries the RFC 6962 §3.1 poison extension, a
	// critical extension no RFC 5280 relying party accepts.
	if precertificate {
		spec.ExtraExtensions = append(slices.Clip(spec.ExtraExtensions), ct.MakePrecertPoisonExtension())
	}

	// The certificate carries its tenant as the subject's first
	// organizational unit, in place of any the CSR or the caller named.
	subject, rawSubject, err := StampTenant(tenantID, spec.Subject, spec.RawSubject)
	if err != nil {
		return nil, err
	}
	spec.Subject, spec.RawSubject = subject, rawSubject

	// Certificates signed with a caller-supplied Signer belong to a different
	// issuer whose CRL and OCSP services this CA cannot speak for, so that
	// path carries no identity and keeps whatever the caller or its profile
	// supplied.
	issuer := &Issuer{Signer: sc.signer, Certificate: sc.issuingCert, Linter: linter}
	if ownKey {
		issuer.Identity = ca.config.IssuingIdentity()
	}

	// Nothing is signed on a CA that has no transparency log to write the
	// certificate's entry to and has not opted out of logging (#2661).
	if err := ca.checkIssuanceLog(); err != nil {
		return nil, err
	}

	cert, err := issuer.Issue(rand.Reader, spec)
	if err != nil {
		return nil, err
	}

	// The bound key was compared with the request's before the signature. A
	// key deleted or replaced since, or listed for another owner, by a caller
	// that does not hold its issuance lock, leaves a certificate for a key
	// that is gone: it is dropped here, before any log, record or store names
	// it.
	if opts != nil && opts.BoundKey != nil {
		if err := ca.recheckBoundKey(ctx, csr, opts.BoundKey); err != nil {
			return nil, err
		}
	}

	// The cert-issued entry is written before the certificate is stored or
	// returned: a certificate whose entry could not be written is refused.
	// A precertificate is signed by this CA's key, so it is logged too
	// (RFC 6962 §3.1).
	if err := ca.logIssued(ctx, cert, spec.Profile, tenantID); err != nil {
		return nil, err
	}

	// A precertificate is not a certificate (RFC 6962 §3.1): its final
	// certificate, which shares its serial, is the one stored and recorded.
	if precertificate {
		return cert, nil
	}

	// Every issued certificate is appended to the issuance transparency
	// log (docs/SPEC.md, transparency-log); a failed append fails the
	// issuance with an *tlog.AppendError. The append comes before the
	// certificate is stored, so a failed append commits nothing and a retry
	// of the same common name issues afresh instead of finding a stored
	// certificate that was never logged.
	profileName := ""
	if spec.Profile != nil {
		profileName = spec.Profile.Name()
	}
	if err := ca.recordIssued(ctx, cert, profileName, tenantID); err != nil {
		return nil, err
	}

	// Store the certificate. The store is keyed by Common Name, so a
	// certificate with none cannot be stored there. Only a caller-named
	// profile issues such a certificate — an X.509-SVID needs no subject —
	// and it stays revocable: RevokeCert takes the certificate itself, and
	// its tenant is recorded below by serial. A Kubernetes certificate's
	// common name is a user or node name scoped to its cluster, which another
	// tenant's cluster may share, so it is never stored by name either: one
	// tenant's certificate would replace another's. A publisher certificate
	// is not either: its common name is a DNS name that a server, another
	// publisher certificate or the issuer itself may already be stored under.
	//
	// The record of the keystore key the certificate certifies is written
	// before the certificate becomes visible under its name, and both under
	// the issuance lock of that name: a revocation of the new certificate,
	// which takes the same lock, always reads the record. A certificate for
	// a caller-bound keystore key is recorded as a user of that key, so a
	// revocation cleanup of another certificate keeps the key.
	var keyRecord *types.KeyAttributes
	if opts != nil {
		keyRecord = opts.issuedKey
		if keyRecord == nil {
			keyRecord = opts.BoundKey
		}
	}
	publish := (cert.Subject.CommonName != "" || !isCallerSANProfile(spec.Profile)) &&
		!isClusterScopedNameProfile(spec.Profile) && !isPublisherProfileName(profileName)
	if publish {
		// Publication under the name waits for a revocation cleanup of the
		// same name; an issuance that already holds the name lock goes on.
		_, unlock, err := ca.issuanceGuard().lock(ctx, nameLockKey(certstore.CertificateKey(cert)))
		if err != nil {
			return nil, err
		}
		defer unlock()
	}
	// Record the issuing tenant so a later revoke request can be refused for
	// a caller bound to a different tenant (go-xkms#1229). This is the single
	// recording site for both direct CSR signing and keypair issuance --
	// IssueCertificateWithProfile routes through this method. It is written
	// before the certificate becomes visible, so no published certificate is
	// ever without its tenant.
	if err := ca.recordCertTenant(ctx, cert.SerialNumber, tenantID); err != nil {
		return nil, err
	}
	// A publication that fails hands the caller no certificate, so the
	// tenant record written for it is removed again: no tenant is left on
	// record as the owner of a certificate nobody received.
	rollbackTenant := func(pubErr error) error {
		if delErr := ca.deleteCertTenant(ctx, cert.SerialNumber); delErr != nil {
			return errors.Join(pubErr, delErr)
		}
		return pubErr
	}
	// A record written ahead of publication is pending until the certificate
	// is stored: a stop between the writes, or a record write that commits
	// and then fails, leaves no false user of the key.
	callerManaged := opts != nil && opts.issuedKey == nil
	if keyRecord != nil {
		if err := ca.writeIssuedKeyRecord(ctx, cert.SerialNumber, keyRecord, callerManaged, publish, cert.RawSubjectPublicKeyInfo); err != nil {
			return nil, rollbackTenant(err)
		}
	}
	// Once the certificate is stored its record is no longer pending. A
	// failure to clear the flag leaves the certificate published: a pending
	// record whose certificate is stored still counts as a user of the key.
	clearPending := func() {
		if keyRecord != nil {
			_ = ca.writeIssuedKeyRecord(ctx, cert.SerialNumber, keyRecord, callerManaged, false, cert.RawSubjectPublicKeyInfo)
		}
	}
	if publish {
		if err := ca.certStore.StoreCertificate(cert); err != nil {
			storeErr := &errs.Wrapped{Msg: "failed to store certificate", Err: err}
			// A store error does not show the certificate absent: a write
			// that committed before failing leaves it published. The records
			// are removed only once a read shows it is not stored; a stored
			// certificate is published and keeps them, and an unreadable
			// store leaves them in place rather than orphan a certificate.
			stored, readErr := ca.storedCertificate(certstore.CertificateKey(cert))
			if readErr != nil {
				return nil, errors.Join(storeErr, readErr)
			}
			if stored != nil && bytes.Equal(stored.Raw, cert.Raw) {
				clearPending()
				return cert, nil
			}
			if keyRecord != nil {
				if delErr := ca.deleteIssuedKeyRecord(ctx, cert.SerialNumber); delErr != nil {
					return nil, rollbackTenant(errors.Join(storeErr, delErr))
				}
			}
			return nil, rollbackTenant(storeErr)
		}
		clearPending()
	}

	return cert, nil
}

// recordIssued appends a cert-issued entry for cert to the issuance
// transparency log; every issuance path calls it with its final certificate.
func (ca *CA) recordIssued(ctx context.Context, cert *x509.Certificate, profile, tenantID string) error {
	if err := ca.flushDeferredIssuance(ctx); err != nil {
		return err
	}
	return tlog.AppendEntry(ctx, ca.transparencyLog, issuedEntry(cert, profile, tenantID))
}

// issuedEntry is the cert-issued log entry for cert.
func issuedEntry(cert *x509.Certificate, profile, tenantID string) tlog.CertIssued {
	sum := sha256.Sum256(cert.Raw)
	return tlog.CertIssued{
		SHA256:  hex.EncodeToString(sum[:]),
		Serial:  cert.SerialNumber.Text(16),
		Profile: profile,
		Tenant:  tenantID,
	}
}

// deferredIssuanceKeyPrefix keys the CA-certificate issuance entries waiting for the log.
const deferredIssuanceKeyPrefix = "tlog-deferred/issuance/"

// recordCAIssued appends the issuance of a CA certificate made while the CA
// initializes; when the log cannot append yet, the entry is stored and appended
// by the next flush (FlushDeferredIssuance, or the next issuance). A CA with
// no revocation store to keep the entry in fails with the append's error.
func (ca *CA) recordCAIssued(ctx context.Context, cert *x509.Certificate) error {
	if ca.transparencyLog == nil {
		return nil
	}
	entry := issuedEntry(cert, ProfileNameCA, "")
	appendErr := ca.flushDeferredIssuance(ctx)
	if appendErr == nil {
		if appendErr = tlog.AppendEntry(ctx, ca.transparencyLog, entry); appendErr == nil {
			return nil
		}
	}
	if ca.revocationStore == nil {
		return &errs.Wrapped{Msg: "ca: append CA issuance entry (no store to defer it to)", Err: appendErr}
	}
	buf, err := json.Marshal(entry)
	if err != nil {
		return &errs.Wrapped{Msg: "ca: marshal deferred issuance entry", Err: err}
	}
	ca.deferredIssuanceMu.Lock()
	defer ca.deferredIssuanceMu.Unlock()
	seq := ca.now().UTC().Format("20060102T150405.000000000Z")
	if err := ca.revocationStore.Put(ctx, deferredIssuanceKeyPrefix+seq+"-"+entry.Serial, buf); err != nil {
		return &errs.Wrapped{Msg: "ca: persist deferred issuance entry", Err: err}
	}
	return nil
}

// FlushDeferredIssuance appends the CA-certificate issuance entries stored
// while the log could not take them, so the root and intermediate are logged
// as soon as the log is up rather than at the next issuance.
func (ca *CA) FlushDeferredIssuance(ctx context.Context) error {
	return ca.flushDeferredIssuance(ctx)
}

// flushDeferredIssuance appends the stored deferred issuance entries in order,
// deleting each once appended. It scans the shared store on every call, so
// entries another node defers later are flushed too. An entry appended but
// not deleted is remembered and only deleted by the next flush, never
// appended again.
func (ca *CA) flushDeferredIssuance(ctx context.Context) error {
	if ca.transparencyLog == nil || ca.revocationStore == nil {
		return nil
	}
	ca.deferredIssuanceMu.Lock()
	defer ca.deferredIssuanceMu.Unlock()
	type pending struct {
		key   string
		entry tlog.CertIssued
	}
	var backlog []pending
	if err := ca.revocationStore.Scan(ctx, deferredIssuanceKeyPrefix, func(key string, value []byte) error {
		var e tlog.CertIssued
		if err := json.Unmarshal(value, &e); err != nil {
			return &errs.Wrapped{Msg: "ca: decode deferred issuance entry " + key, Err: err}
		}
		backlog = append(backlog, pending{key: key, entry: e})
		return nil
	}); err != nil {
		return &errs.Wrapped{Msg: "ca: scan deferred issuance entries", Err: err}
	}
	sort.Slice(backlog, func(i, j int) bool { return backlog[i].key < backlog[j].key })
	for _, p := range backlog {
		if _, appended := ca.deferredIssuanceAppended[p.key]; !appended {
			if err := tlog.AppendEntry(ctx, ca.transparencyLog, p.entry); err != nil {
				return err
			}
			if ca.deferredIssuanceAppended == nil {
				ca.deferredIssuanceAppended = make(map[string]struct{})
			}
			ca.deferredIssuanceAppended[p.key] = struct{}{}
		}
		if err := ca.revocationStore.Delete(ctx, p.key); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return &errs.Wrapped{Msg: "ca: delete deferred issuance entry", Err: err}
		}
		delete(ca.deferredIssuanceAppended, p.key)
	}
	return nil
}

// =============================================================================
// Certificate Issuance
// =============================================================================

// IssueCertificate generates a new key pair and issues a certificate.
//
// This is a convenience method that combines key generation, CSR creation,
// and certificate signing into a single operation. The generated private
// key is stored in the keystore and the certificate is stored in the
// certificate store.
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrCertificateAlreadyExists if a certificate with the same CN exists
//   - Errors from key generation or signing operations
//
// Thread-safe: Yes
func (ca *CA) IssueCertificate(ctx context.Context, request *CertificateRequest) (*IssuedCertificate, error) {
	return ca.IssueCertificateWithProfile(ctx, request, "")
}

// IssueCertificateWithProfile issues a certificate using a named profile.
//
// Profiles define standard configurations for different certificate types
// such as "server", "client", "code-signing", "ocsp-responder", etc.
// The profile specifies key usage, extended key usage, validity periods,
// and other certificate attributes.
//
// If profile is empty, the profile is determined automatically based on
// the request attributes.
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrProfileNotFound if the specified profile does not exist
//   - ErrCertificateAlreadyExists if a certificate with the same CN exists
//
// Thread-safe: Yes
func (ca *CA) IssueCertificateWithProfile(ctx context.Context, request *CertificateRequest, profile string) (*IssuedCertificate, error) {
	if err := ca.resumeAwaiting(ctx, true); err != nil {
		return nil, err
	}
	// The profile is resolved once, here, and the provider checked is the one
	// signing applies: no key is generated for a profile that is refused.
	resolvedProfile, err := ca.resolveIssuanceProfile(profile)
	if err != nil {
		return nil, err
	}
	// A Kubernetes profile issues only under a tenant's Kubernetes CA, which
	// this path never signs with: refused before any key is generated.
	if err := refuseKubernetesKeypairIssuance(resolvedProfile); err != nil {
		return nil, err
	}

	if err := request.Validate(); err != nil {
		return nil, err
	}

	// A request the resolved profile refuses, or a lifetime above its
	// maximum, is refused here: CreateCSR below may generate and persist a
	// key, and a key left behind by a refusal has no issued-key record to
	// clean it up by.
	if resolvedProfile != nil {
		if validator, ok := resolvedProfile.(requestValidator); ok {
			if err := validator.validateRequest(request); err != nil {
				return nil, err
			}
		}
		if _, err := resolveLifetime(resolvedProfile, 0, request.Valid); err != nil {
			return nil, err
		}
	}

	// Hold the name and the key from the existence check until the issued
	// key is recorded, so a revocation cleanup under the same name or key
	// waits for this issuance and then sees what it published.
	ctx, unlock, err := ca.issuanceGuard().lock(ctx, nameLockKey(request.Subject.CommonName), keyLockKey(issuanceKeyCN(request)))
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Check if certificate already exists
	exists, err := ca.certStore.GetCertificate(request.Subject.CommonName)
	if err == nil && exists != nil {
		return nil, ErrCertificateAlreadyExists
	}

	// No key is generated and no serial reserved for a certificate this CA
	// could not log (#2661).
	if err := ca.checkIssuanceLog(); err != nil {
		return nil, err
	}

	// Create CSR using the method from csr.go
	csrPEM, err := ca.CreateCSR(ctx, request)
	if err != nil {
		return nil, err
	}

	// Build sign options. The SPIFFE tenant-binding fields are forwarded so the
	// keypair-issuance path stamps the same tenant-scoped SPIFFE URI SAN as the
	// CSR-sign path. SignCSR owns the single synthesis site (spiffe.BuildURI),
	// keeping both paths DRY.
	opts := &SignOptions{
		Profile:           profile,
		ValidityDays:      request.Valid,
		KeyUsage:          request.KeyUsage,
		ExtKeyUsage:       request.ExtKeyUsage,
		SANS:              request.SANS,
		SPIFFETrustDomain: request.SPIFFETrustDomain,
		TenantID:          request.TenantID,
		SPIFFEKind:        request.SPIFFEKind,
		SPIFFEName:        request.SPIFFEName,
		ExtraExtensions:   request.ExtraExtensions,
		resolvedProfile:   resolvedProfile,
	}
	// Record the exact KeyAttributes the CA generated or resolved for this
	// certificate's key, keyed by its serial number, so a later
	// RevokeCert(..., RevokeOptions{DeleteKeys: true}) can delete precisely
	// this key instead of reconstructing incomplete attributes from the
	// certificate alone (go-xkms#751). The publication step writes the
	// record before the certificate becomes visible. Skipped when the caller
	// supplied an external Signer: CreateCSR never touched ca.keyStore for
	// that request, so there is no CA-held key to record.
	if request.Signer == nil {
		if request.KeyAttributes == nil {
			return nil, ErrInvalidKeyAttributes
		}
		opts.issuedKey = request.KeyAttributes
	}

	// Sign the CSR, forwarding the originating request so the profile sees the
	// caller's full issuance context.
	cert, err := ca.signCSR(ctx, csrPEM, opts, request)
	if err != nil {
		// The key is left in place when the transparency log entry could
		// not be written: another request, on this node or another, may
		// already hold the same key for a certificate it stored, and a
		// retry of this one reuses it.
		return nil, err
	}

	// Build response
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	caCertPEM, err := ca.CABundle()
	if err != nil {
		return nil, err
	}

	issued := &IssuedCertificate{
		Certificate:      cert,
		CertificatePEM:   certPEM,
		CACertificatePEM: caCertPEM,
		SerialNumber:     cert.SerialNumber,
		NotBefore:        cert.NotBefore,
		NotAfter:         cert.NotAfter,
	}

	return issued, nil
}

// IssueCertificateForKey issues a certificate that binds publicKey, a key the
// caller holds: the CA neither generates nor sees its private half, and no
// proof of possession is asked for, so the caller vouches that the key is the
// requester's. It honors the request's subject, SANs, key usage, validity,
// SPIFFE binding and extra extensions as IssueCertificate does, and records
// the issuance the same way.
func (ca *CA) IssueCertificateForKey(ctx context.Context, request *CertificateRequest, publicKey crypto.PublicKey) (*IssuedCertificate, error) {
	if err := ca.resumeAwaiting(ctx, true); err != nil {
		return nil, err
	}
	if publicKey == nil {
		return nil, ErrPublicKeyRequired
	}
	if err := request.Validate(); err != nil {
		return nil, err
	}
	ctx, unlock, err := ca.issuanceGuard().lock(ctx, nameLockKey(request.Subject.CommonName))
	if err != nil {
		return nil, err
	}
	defer unlock()

	// The SANs travel on the sign options alone: signVerifiedCSR appends them
	// to the request's own, so naming them on both would list each twice.
	csr := &x509.CertificateRequest{
		Subject:   request.Subject.ToPkixName(),
		PublicKey: publicKey,
	}
	opts := &SignOptions{
		ValidityDays:      request.Valid,
		KeyUsage:          request.KeyUsage,
		ExtKeyUsage:       request.ExtKeyUsage,
		SANS:              request.SANS,
		SPIFFETrustDomain: request.SPIFFETrustDomain,
		TenantID:          request.TenantID,
		SPIFFEKind:        request.SPIFFEKind,
		SPIFFEName:        request.SPIFFEName,
		ExtraExtensions:   request.ExtraExtensions,
	}
	cert, err := ca.signVerifiedCSR(ctx, csr, opts, request)
	if err != nil {
		return nil, err
	}

	caCertPEM, err := ca.CABundle()
	if err != nil {
		return nil, err
	}
	return &IssuedCertificate{
		Certificate:      cert,
		CertificatePEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
		CACertificatePEM: caCertPEM,
		SerialNumber:     cert.SerialNumber,
		NotBefore:        cert.NotBefore,
		NotAfter:         cert.NotAfter,
	}, nil
}

// =============================================================================
// Trust Chain Operations
// =============================================================================

// Verify verifies a certificate against the CA's trust chain.
//
// This performs full certificate validation including:
//   - Signature verification
//   - Validity period checking (not before, not after)
//   - Chain of trust verification
//   - Revocation checking (if CRLs are available)
//
// Returns the verified certificate chains on success.
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrInvalidCertificate if the certificate is malformed
//   - ErrCertificateExpired if the certificate has expired
//   - ErrCertificateRevoked if the certificate has been revoked
//   - ErrInvalidCertificateChain if chain validation fails
//
// When an optional cross-signing crypto.Signer is provided as the second
// argument, Verify routes through the cross-sign-aware pool builders so
// certificates anchored by a cross-signed root can be validated. Passing
// no xsigner (or a nil one) preserves the original single-root behaviour.
//
// Thread-safe: Yes
func (ca *CA) Verify(cert *x509.Certificate, xsigner ...crypto.Signer) ([][]*x509.Certificate, error) {
	if err := ca.resumeAwaiting(context.Background(), false); err != nil {
		return nil, err
	}

	if cert == nil {
		return nil, ErrInvalidCertificate
	}

	// Check if revoked. Applies to both the native path and the
	// cross-sign-aware path so a revoked cert is never accepted.
	revoked, err := ca.IsRevoked(cert.SerialNumber)
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, ErrCertificateRevoked
	}

	// Route to the cross-sign-aware path when a non-nil signer is provided.
	// The variadic slot is optional: zero elements or a single nil element
	// falls through to the native verify below.
	if len(xsigner) > 0 && xsigner[0] != nil {
		roots, err := ca.TrustedRootCertPoolWithXSigner(cert, xsigner[0])
		if err != nil {
			return nil, err
		}
		intermediates, err := ca.TrustedIntermediateCertPoolWithXSigner(cert, xsigner[0])
		if err != nil {
			return nil, err
		}
		chains, err := cert.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
		})
		if err != nil {
			return nil, &errs.Detail{Err: ErrInvalidCertificateChain, Detail: fmt.Sprintf("%v", err)}
		}
		return chains, nil
	}

	// Native path: verify against the CA's own root/intermediate pools.
	ca.mu.RLock()
	roots := x509.NewCertPool()
	if ca.rootCert != nil {
		roots.AddCert(ca.rootCert)
	}

	intermediates := x509.NewCertPool()
	for _, c := range ca.issuerChain() {
		intermediates.AddCert(c)
	}
	ca.mu.RUnlock()

	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
	}

	chains, err := cert.Verify(opts)
	if err != nil {
		return nil, &errs.Detail{Err: ErrInvalidCertificateChain, Detail: fmt.Sprintf("%v", err)}
	}

	return chains, nil
}

// =============================================================================
// Revocation Operations
// =============================================================================

// Revoke marks a certificate as revoked.
//
// The serial number identifies the certificate to revoke. The reason
// code should be one of the RFC 5280 CRLReason values.
//
// The revocation is recorded in the CA's revocation list and will be
// included in subsequently generated CRLs.
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrAlreadyRevoked if the certificate is already revoked
//
// Thread-safe: Yes
func (ca *CA) Revoke(ctx context.Context, serial *big.Int, reason int) error {
	// A revocation never provisions an offline descendant (#3413): the
	// refresh only activates a hierarchy whose certificates are all stored.
	if err := ca.resumeAwaiting(ctx, false); err != nil {
		return err
	}

	// recordRevocation performs the serial-nil guard, the already-revoked
	// check, the in-memory insertion, and object-store persistence so
	// Revoke/RevokeCert remain consistent.
	return ca.recordRevocation(ctx, serial, reason, false)
}

// GenerateCRL forces regeneration of the Certificate Revocation List and
// persists the result, even when a still-valid CRL is already published.
// This is the explicit force-refresh verb; use CRL to read the current
// artifact without paying for a signing operation on every call.
//
// The CRL contains all certificates that have been revoked by this CA.
// The CRL is signed by the CA's private key and includes the next update
// time based on the CA configuration.
//
// Returns the CRL in DER-encoded format.
//
// Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrCRLGenerationFailed if CRL generation fails
//
// Thread-safe: Yes
func (ca *CA) GenerateCRL(ctx context.Context) ([]byte, error) {
	// CRL generation is read-authorized (certs:read): it adopts the stored
	// hierarchy and never keys or issues a descendant (#3405).
	if err := ca.resumeAwaiting(ctx, false); err != nil {
		return nil, err
	}
	return ca.generateAndPersistCRL(ctx)
}

// IsRevoked checks if a certificate serial number is revoked.
//
// Returns true if the certificate with the given serial number has been
// revoked, false otherwise. A serial missing from this instance's in-memory
// map is read through to the replicated revocation store, so a revocation
// recorded by any instance in the cluster is seen (go-xkms#1116).
//
// It fails closed: the result is false only when the store definitively
// has no record for the serial. Returns:
//   - ErrNotInitialized if the CA has not been initialized
//   - ErrStorageError if the revocation store cannot be read
//   - ErrRevocationRecordCorrupt if the serial's record cannot be decoded
//
// Thread-safe: Yes
func (ca *CA) IsRevoked(serial *big.Int) (bool, error) {
	if err := ca.resumeAwaiting(context.Background(), false); err != nil {
		return false, err
	}

	if serial == nil {
		return false, nil
	}

	info, err := ca.lookupRevocation(context.Background(), serial)
	if err != nil {
		return false, err
	}
	return info != nil, nil
}

// NOTE: TLS helper methods (TLSCertificate, TLSConfig, TLSConfigWithOptions,
// ServerTLSConfig, ClientTLSConfig, MutualTLSConfig, VerifyPeerCertificate)
// are defined in tls.go to keep TLS-related functionality organized.

// =============================================================================
// Helper Functions
// =============================================================================

// mergeSubjects merges CSR subject with override subject from options.
func mergeSubjects(csrSubject pkix.Name, override *Subject) pkix.Name {
	result := csrSubject

	if override.CommonName != "" {
		result.CommonName = override.CommonName
	}
	if override.Organization != "" {
		result.Organization = []string{override.Organization}
	}
	if override.OrganizationalUnit != "" {
		result.OrganizationalUnit = []string{override.OrganizationalUnit}
	}
	if override.Country != "" {
		result.Country = []string{override.Country}
	}
	if override.Province != "" {
		result.Province = []string{override.Province}
	}
	if override.Locality != "" {
		result.Locality = []string{override.Locality}
	}

	return result
}

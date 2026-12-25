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

package compose

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/continuous"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/internal/rootsnapshot"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/oidc/credential"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	credentialspkg "github.com/jeremyhahn/go-xkms/pkg/server/credentials"
	sshbackend "github.com/jeremyhahn/go-xkms/pkg/ssh/backend"
	"github.com/jeremyhahn/go-xkms/pkg/ssh/tenancy"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	sealedstorage "github.com/jeremyhahn/go-xkms/pkg/storage/sealed"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	tpmstore "github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/vtpm"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// Storage names each feature persists under. xkmsd resolves them to
// subdirectories (or qrdb key prefixes) of its configured storage; a host
// resolves them under its own namespace. They are part of the persisted
// layout: renaming one orphans existing data.
const (
	StoragePlatformStore  = "platform-store"
	StorageCASerials      = "ca-serials"
	StorageCARevocations  = "ca-revocations"
	defaultCredentialMode = credentialspkg.StrategyManual
)

// StorageFactory opens the storage.Backend a feature persists under name
// (one of the Storage* constants).
type StorageFactory func(name string) (storage.Backend, error)

// BackendLookup resolves a crypto backend by name. XKMSService.LookupBackend
// satisfies it.
type BackendLookup func(name string) (xkms.Backend, error)

// PlatformSealer is the sealer the platform store encrypts its records
// through, and the seal strategy it implements.
type PlatformSealer struct {
	// Strategy identifies the sealer (tpm2, pkcs11, awskms, passphrase, ...).
	Strategy seal.StrategyID

	// Sealer seals and unseals platform-store records.
	Sealer types.Sealer
}

// BuildPasswordStore builds the Password Manager's system store over the
// staticpw.DatabaseName database daos serves.
func BuildPasswordStore(daos *qrdbsdk.DAOFactory) (*staticpw.DAOStore, error) {
	if daos == nil {
		return nil, &NilDependencyError{Feature: FeaturePasswords, Dependency: "DAO factory"}
	}
	store, err := staticpw.NewStore(daos)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeaturePasswords, Err: err}
	}
	return store, nil
}

// BuildKeyVersionStore builds the key-version record store over the
// keyversion.DatabaseName database daos serves. It is the one construction
// path of the store: xkmsd and an embedding host's module both build it
// here, and the XKMSService it is wired into (SetKeyVersionStore) needs it to
// rotate keys and to change the state of their versions.
func BuildKeyVersionStore(daos *qrdbsdk.DAOFactory) (*keyversion.Store, error) {
	if daos == nil {
		return nil, &NilDependencyError{Feature: FeatureKeyVersions, Dependency: "DAO factory"}
	}
	store, err := keyversion.NewStore(daos)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureKeyVersions, Err: err}
	}
	return store, nil
}

// BuildKeyPolicyStore builds the key-policy record store over the
// keypolicy.DatabaseName database daos serves. The XKMSService it is wired
// into (SetKeyPolicyStore) needs it to serve the key-management RPCs.
func BuildKeyPolicyStore(daos *qrdbsdk.DAOFactory) (*keypolicy.Store, error) {
	if daos == nil {
		return nil, &NilDependencyError{Feature: FeatureKeyPolicies, Dependency: "DAO factory"}
	}
	store, err := keypolicy.NewStore(daos)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureKeyPolicies, Err: err}
	}
	return store, nil
}

// BuildTrustRootStore builds the platform trust-root store over the
// truststore.DatabaseName database daos serves. The XKMSService it is wired
// into (SetTrustRootStore) serves it as the trust_roots module verbs.
func BuildTrustRootStore(daos *qrdbsdk.DAOFactory) (*truststore.DAOStore, error) {
	if daos == nil {
		return nil, &NilDependencyError{Feature: FeatureTrustRoots, Dependency: "DAO factory"}
	}
	store, err := truststore.NewDAOStore(daos)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureTrustRoots, Err: err}
	}
	return store, nil
}

// BuildCryptoPolicyStore builds the cryptographic agility policy store over
// the policystore.DatabaseName database daos serves. The XKMSService it is
// wired into (SetCryptoPolicyStore) serves it as the crypto_policy verbs.
func BuildCryptoPolicyStore(daos *qrdbsdk.DAOFactory) (*policystore.Store, error) {
	if daos == nil {
		return nil, &NilDependencyError{Feature: FeatureCryptoPolicies, Dependency: "DAO factory"}
	}
	store, err := policystore.New(daos)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureCryptoPolicies, Err: err}
	}
	return store, nil
}

// BuildDeviceRegistry builds the paired-device registry over the
// devicereg.DatabaseName database daos serves. The XKMSService it is wired
// into (SetDeviceRegistry) serves it as the device:* verbs.
func BuildDeviceRegistry(daos *qrdbsdk.DAOFactory) (*devicereg.Registry, error) {
	if daos == nil {
		return nil, &NilDependencyError{Feature: FeatureDevices, Dependency: "DAO factory"}
	}
	reg, err := devicereg.NewRegistry(daos)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureDevices, Err: err}
	}
	return reg, nil
}

// BuildAttestationVerdictStore builds the store of re-attestation verdicts
// over the appraisal.DatabaseName database daos serves. The XKMSService it is
// wired into (SetAttestationVerdictStore) reads it; the re-attestation engine
// a composing product runs writes the same records through a store of its own
// over the same database.
func BuildAttestationVerdictStore(daos *qrdbsdk.DAOFactory) (*continuous.Store, error) {
	if daos == nil {
		return nil, &NilDependencyError{Feature: FeatureAttestationVerdicts, Dependency: "DAO factory"}
	}
	store, err := continuous.NewStore(continuous.StoreConfig{DAOs: daos})
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureAttestationVerdicts, Err: err}
	}
	return store, nil
}

// BuildAttestationAppraiser builds the attestation Verifier's appraiser over
// the appraisal.DatabaseName database daos serves. svc, the XKMSService it is
// wired into (SetAttestationAppraiser), is its repository signing-key
// source: without it every repository-signed CoRIM fails as a ConfigError.
// issuer, when non-nil, signs the per-layer attestation results each
// appraisal issues; nil issues none. Every result is kept in the same
// database under its own identifier, and the latest result of each
// attestation key is recorded beside it (appraisal.Results). The platform
// trust-root store svc serves (SetTrustRootStore), the store the trust-root
// verbs and signed root lists act on, is resolved on each appraisal: a root
// it quarantines, removes or a signed list withdraws chains no attestation
// key, a store wired in place of another is the one read, and each
// appraisal reports the list positions it judged by (docs/SPEC.md
// trust-root-list-sync). While svc serves no trust-root store, or svc is
// nil, an appraisal that reads the platform roots fails with
// appraisal.ErrStoreUnavailable.
//
// extra are further appraisal options, applied after these: a host that
// passes appraisal.WithPlatformRoots this way replaces the served store
// above with its own, and a root that store has withdrawn anchors nothing
// the Appraiser judges.
func BuildAttestationAppraiser(daos *qrdbsdk.DAOFactory, svc *xkms.XKMSService, issuer appraisal.ResultIssuer, extra ...appraisal.Option) (*appraisal.Appraiser, error) {
	return buildAttestationAppraiser(daos, svc, issuer, nil, nil, extra...)
}

// buildAttestationAppraiser is BuildAttestationAppraiser whose appraiser
// reads composed until Wire hands it to a service: Build passes the store
// it composed, so its appraiser judges by that store, never by a store svc
// served before.
func buildAttestationAppraiser(daos *qrdbsdk.DAOFactory, svc *xkms.XKMSService, issuer appraisal.ResultIssuer, composed *truststore.DAOStore, served *atomic.Pointer[xkms.XKMSService], extra ...appraisal.Option) (*appraisal.Appraiser, error) {
	if daos == nil {
		return nil, &NilDependencyError{Feature: FeatureAttestationAppraisal, Dependency: "DAO factory"}
	}
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: daos})
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureAttestationAppraisal, Err: err}
	}
	resultStore, err := appraisal.NewDAOResultStore(daos)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureAttestationAppraisal, Err: err}
	}
	results, err := appraisal.NewResults(resultStore)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureAttestationAppraisal, Err: err}
	}
	formats, err := BuildAttestationFormats()
	if err != nil {
		return nil, err
	}
	// The endorsement kinds beside reference-signer are the root purposes
	// of the server's formats.
	opts := []appraisal.Option{appraisal.WithResults(results), appraisal.WithFormats(formats)}
	if svc != nil {
		// The tenant records' TPM endorsement intermediates, read at each
		// appraisal: xkmsd and Build both compose through here, so an EK
		// under a tenant intermediate classes by that record's current
		// status, and one under a revoked intermediate gets no root class.
		opts = append(opts, appraisal.WithSigningKeySource(svc),
			appraisal.WithTenantEndorsementIntermediates(svc.TenantEndorsementIntermediates))
	}
	if issuer != nil {
		opts = append(opts, appraisal.WithResultIssuer(issuer))
	}
	opts = append(opts, appraisal.WithPlatformRoots(appraiserPlatformRoots(svc, composed, served)))
	opts = append(opts, extra...)
	appraiser, err := appraisal.NewAppraiser(store, opts...)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureAttestationAppraisal, Err: err}
	}
	return appraiser, nil
}

// appraiserPlatformRoots returns the platform trust-root store an appraiser
// built over svc, composed and served reads. It is never nil: with neither
// a service nor a composed store every read fails with
// appraisal.ErrStoreUnavailable, so the appraiser never judges as though no
// root were withdrawn.
func appraiserPlatformRoots(svc *xkms.XKMSService, composed *truststore.DAOStore, served *atomic.Pointer[xkms.XKMSService]) truststore.PlatformRootLister {
	return activeTrustRoots{svc: svc, composed: composed, served: served}
}

// activeTrustRoots is the platform trust-root store an appraisal judges by,
// resolved on each read. Once Stores.Wire has handed the composed store to
// a service (served), that service's store is the only one read: a store
// wired in its place is read from the next appraisal on, and with none
// wired every read fails with appraisal.ErrStoreUnavailable, never falling
// back to the store first composed. Before that, composed is read, and
// only without one (BuildAttestationAppraiser) the store svc serves. An appraiser that cannot read the store cannot tell
// whether a root was withdrawn, so it never judges as though none was.
type activeTrustRoots struct {
	svc      *xkms.XKMSService
	composed *truststore.DAOStore
	served   *atomic.Pointer[xkms.XKMSService]
}

func (r activeTrustRoots) store() *truststore.DAOStore {
	if r.served != nil {
		if svc := r.served.Load(); svc != nil {
			return svc.TrustRootStore()
		}
	}
	// Build's appraiser judges by the store Build composed until Wire
	// hands that store to a service: the store the service served before
	// (a previous composition's) is never read in its place.
	if r.composed != nil {
		return r.composed
	}
	if r.svc != nil {
		return r.svc.TrustRootStore()
	}
	return nil
}

// CertificatesByPurpose returns the active store's roots of purpose.
func (r activeTrustRoots) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	store := r.store()
	if store == nil {
		return nil, errTrustRootsUnwired
	}
	return store.CertificatesByPurpose(purpose)
}

// RemovedFingerprints returns the active store's removed fingerprints.
func (r activeTrustRoots) RemovedFingerprints() ([]string, error) {
	store := r.store()
	if store == nil {
		return nil, errTrustRootsUnwired
	}
	return store.RemovedFingerprints()
}

// PlatformRootSnapshot reads the active store once, so one appraisal judges
// by one store.
func (r activeTrustRoots) PlatformRootSnapshot(ctx context.Context) (quarantined, removed []string, positions []truststore.RootListPosition, err error) {
	store := r.store()
	if store == nil {
		return nil, nil, nil, errTrustRootsUnwired
	}
	snap, err := rootsnapshot.Read[truststore.RootListPosition](ctx, store)
	if err != nil {
		return nil, nil, nil, err
	}
	return snap.Quarantined, snap.Removed, snap.Positions, nil
}

// errTrustRootsUnwired is the error of a read of activeTrustRoots while no
// trust-root store is wired.
var errTrustRootsUnwired = fmt.Errorf("platform trust-root store not wired: %w", appraisal.ErrStoreUnavailable)

// BuildTenantPasswordManager builds the per-tenant Password Manager routing:
// tenant-scoped entries go to the tenant's own go-qrdb store, which stores
// resolves behind that tenant's barrier, system entries to store. passkeyRP is the WebAuthn relying party ID (the web
// console's domain, webauthn.rp_id) vault passkeys are created for; "" leaves
// passkey factors unavailable.
func BuildTenantPasswordManager(stores qrdbsdk.TenantStoreResolver, store *staticpw.DAOStore, passkeyRP string) (*staticpw.TenantPasswordStoreManager, error) {
	if stores == nil {
		return nil, &NilDependencyError{Feature: FeatureTenantPasswords, Dependency: "tenant store resolver"}
	}
	if store == nil {
		return nil, &NilDependencyError{Feature: FeatureTenantPasswords, Dependency: "password store"}
	}
	manager, err := staticpw.NewTenantPasswordStoreManager(stores, store, staticpw.WithPasskeyRelyingParty(passkeyRP))
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureTenantPasswords, Err: err}
	}
	return manager, nil
}

// BuildPlatformStore builds the platform sealed-secret store: records are
// sealed through ps.Sealer and persisted under StoragePlatformStore.
func BuildPlatformStore(logger *slog.Logger, open StorageFactory, ps PlatformSealer) (seal.PlatformStore, error) {
	if open == nil {
		return nil, &NilDependencyError{Feature: FeaturePlatformStore, Dependency: "storage factory"}
	}
	if ps.Sealer == nil {
		return nil, &NilDependencyError{Feature: FeaturePlatformStore, Dependency: "sealer"}
	}
	logger = orDefault(logger)

	platformSealer, err := seal.NewPlatformSealer(
		logger,
		seal.SealerConfig{PreferenceOrder: []seal.StrategyID{ps.Strategy}},
		map[seal.StrategyID]types.Sealer{ps.Strategy: ps.Sealer},
	)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeaturePlatformStore, Err: err}
	}
	inner, err := open(StoragePlatformStore)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeaturePlatformStore, Err: err}
	}
	sealedBackend, err := sealedstorage.New(inner, platformSealer, nil)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeaturePlatformStore, Err: err}
	}
	store, err := seal.NewPlatformStore(sealedBackend, logger)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeaturePlatformStore, Err: err}
	}
	return store, nil
}

// BuildCredentialService builds the backend credential service for strategy
// ("" selects "manual"). The "barrier" strategy stores in barrier; every
// other non-manual strategy stores in platformStore.
func BuildCredentialService(logger *slog.Logger, strategy string, platformStore seal.PlatformStore, barrier *seal.Barrier) (*credentialspkg.Service, error) {
	if strategy == "" {
		strategy = defaultCredentialMode
	}
	svc, err := credentialspkg.New(&credentialspkg.Config{Strategy: strategy}, platformStore, barrier, orDefault(logger))
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureCredentials, Err: err}
	}
	return svc, nil
}

// BuildSSHClient builds the tenant-binding SSH client. Key generation and
// signing for a request naming a backend resolve through backends, narrowed
// to the caller's tenant, so a hardware-backed SSH key never leaves its
// device. permissions answers the ssh:service check a service-scoped address
// requires; nil closes the service scope. The SSH stores persist in the
// sshrecords.DatabaseName database daos serves.
func BuildSSHClient(daos *qrdbsdk.DAOFactory, backends BackendLookup, permissions tenancy.PermissionChecker) (sdkssh.Client, error) {
	if daos == nil {
		return nil, &NilDependencyError{Feature: FeatureSSH, Dependency: "DAO factory"}
	}
	if backends == nil {
		return nil, &NilDependencyError{Feature: FeatureSSH, Dependency: "backend lookup"}
	}
	resolver := sshbackend.ResolverFunc(func(_ context.Context, backendID string) (types.KeyProvider, error) {
		b, err := backends(backendID)
		if err != nil {
			return nil, err
		}
		return b.KeyProvider(), nil
	})
	client, err := tenancy.New(tenancy.Options{DAOs: daos, Resolver: resolver, Permissions: permissions})
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureSSH, Err: err}
	}
	return client, nil
}

// CAParams configures BuildCA.
type CAParams struct {
	// Config is the CA's identity hierarchy. Required.
	Config *ca.MultiIdentityCAConfig

	// DAOs serves the CA's certificate store database
	// (certstore.DatabaseName). Required.
	DAOs *qrdbsdk.DAOFactory

	// Storage opens the CA's serial and revocation stores. Required.
	Storage StorageFactory

	// BackendForStore resolves the keystore holding each CA key by the
	// key's store type. Required.
	BackendForStore ca.BackendForStoreFunc

	// AuditLogger records CA lifecycle events. Optional.
	AuditLogger qrdbsdk.NodeAuditLogger

	// TransparencyLog receives the CA's cert-issued and revoked entries.
	// Optional: nil appends nothing.
	TransparencyLog tlog.Appender

	// AdoptCertStore runs against the CA's certificate store after the CA is
	// constructed and before it loads, so a caller can stage certificates
	// the load must find (xkmsd's cluster-ACME first-node material).
	// Optional.
	AdoptCertStore func(certstore.CertStore) error

	// Logger receives construction diagnostics. Nil selects slog.Default().
	Logger *slog.Logger

	// IssuanceLog receives the cert-issued transparency log entry of every
	// certificate the CA issues (ca.MultiIdentityParams.IssuanceLog).
	// Exclusive with UnloggedIssuance. Optional.
	IssuanceLog ca.IssuanceLog

	// UnloggedIssuance is the CA's internal opt-out from the transparency
	// log (ca.MultiIdentityParams.UnloggedIssuance), chosen by the caller,
	// never from configuration. With neither it nor IssuanceLog the CA
	// refuses to issue. Set, BuildCA warns on Logger that the CA issues
	// without a log entry. Optional.
	UnloggedIssuance bool
}

// unloggedIssuanceWarning is the line BuildCA logs for a CA built with
// CAParams.UnloggedIssuance.
const unloggedIssuanceWarning = "ca: certificates are issued without a transparency log entry until the verifiable log is connected"

// BuildCA builds the Certificate Authority and brings it to a usable state:
// it loads the persisted hierarchy, or initializes a new one when the store
// is empty (no configured certificate has ever been persisted). A partly
// stored hierarchy, or any other load failure, fails closed rather than
// minting a second root over existing state.
func BuildCA(ctx context.Context, p CAParams) (ca.TrustedCA, error) {
	if p.Config == nil {
		return nil, &NilDependencyError{Feature: FeatureCA, Dependency: "CA configuration"}
	}
	if p.DAOs == nil {
		return nil, &NilDependencyError{Feature: FeatureCA, Dependency: "DAO factory"}
	}
	if p.Storage == nil {
		return nil, &NilDependencyError{Feature: FeatureCA, Dependency: "storage factory"}
	}
	if p.BackendForStore == nil {
		return nil, &NilDependencyError{Feature: FeatureCA, Dependency: "backend resolver"}
	}
	logger := orDefault(p.Logger)

	if err := p.Config.Validate(); err != nil {
		return nil, &CAOperationError{Operation: "validate configuration", Err: err}
	}
	if len(p.Config.Identity) == 0 {
		return nil, &CANoIdentitiesError{}
	}
	root := p.Config.Identity[0]
	if root.IsOfflineRoot() {
		// An offline root has no key here (go-xkms#3061): the CA's own
		// keystore is the issuing identity's.
		if issuing := p.Config.IssuingIdentity(); issuing != nil {
			root = *issuing
		}
	}
	keyStore, err := p.BackendForStore(root.Subject.CommonName, root.GetStoreType())
	if err != nil {
		return nil, &CAOperationError{Operation: "resolve keystore", Err: err}
	}

	certStore, err := certstore.New(&certstore.Config{DAOs: p.DAOs})
	if err != nil {
		return nil, &CAOperationError{Operation: "create certificate store", Err: err}
	}
	// Serials and revocations persist in the datastore so serial uniqueness
	// and the revocation set survive restarts (and replicate under Raft).
	serialStore, err := p.Storage(StorageCASerials)
	if err != nil {
		return nil, &CAOperationError{Operation: "open serial storage", Err: err}
	}
	revocationStore, err := p.Storage(StorageCARevocations)
	if err != nil {
		return nil, &CAOperationError{Operation: "open revocation storage", Err: err}
	}

	trustedCA, err := ca.NewFromMultiIdentityConfig(&ca.MultiIdentityParams{
		Config:           p.Config,
		KeyStore:         keyStore,
		CertStore:        certStore,
		SerialGen:        ca.NewSerialGenerator(ca.NewBackendStorage(serialStore)),
		RevocationStore:  revocationStore,
		BackendForStore:  p.BackendForStore,
		AuditLogger:      p.AuditLogger,
		IssuanceLog:      p.IssuanceLog,
		TransparencyLog:  p.TransparencyLog,
		UnloggedIssuance: p.UnloggedIssuance,
	})
	if err != nil {
		return nil, &CAOperationError{Operation: "create", Err: err}
	}
	// A CA that issues without a transparency log entry says so, on every
	// path that builds one here: the node's and an embedding host's.
	if p.UnloggedIssuance {
		logger.Warn(unloggedIssuanceWarning, "spec_row", "transparency-log")
	}

	if p.AdoptCertStore != nil {
		if err := p.AdoptCertStore(certStore); err != nil {
			return nil, &CAOperationError{Operation: "adopt staged certificates", Err: err}
		}
	}

	// Only ca.ErrCertificateNotFound means "never initialized": the store is
	// empty (the root certificate is absent, and no other configured
	// certificate and no unpinned root key is stored). Any other load
	// failure is a problem with existing state and stops start-up: ca.ErrCAIncomplete when only part
	// of the CA is stored (go-xkms#3225), a distinct error when a record is
	// unreadable (go-xkms#793). Init itself refuses with ca.ErrCAStateExists
	// over any stored certificate or root key, so a new root is never
	// created over existing state.
	//
	// Under an offline root, ca.ErrAwaitingIssuedCA from Load or Init is a
	// state, not a failed start (go-xkms#3061): the CA is returned and
	// refuses issuance until `xkmsctl ca import` brings the certificates
	// the offline root signed for the requests `xkmsctl ca requests` gives.
	if err := trustedCA.Load(ctx); err != nil {
		if errors.Is(err, ca.ErrAwaitingIssuedCA) {
			logger.Warn("CA waits for the certificates its offline root issues", "reason", err.Error())
			return trustedCA, nil
		}
		if !errors.Is(err, ca.ErrCertificateNotFound) {
			return nil, &CAOperationError{Operation: "load existing CA", Err: err}
		}
		logger.Info("No existing CA found, initializing new CA", "reason", err.Error())
		if err := trustedCA.Init(ctx); err != nil {
			if errors.Is(err, ca.ErrAwaitingIssuedCA) {
				logger.Warn("CA waits for the certificates its offline root issues", "reason", err.Error())
				return trustedCA, nil
			}
			return nil, &CAOperationError{Operation: "initialize new CA", Err: err}
		}
	}
	return trustedCA, nil
}

// TPMPolicyParams are the dependencies of the TPM policy service.
type TPMPolicyParams struct {
	// Backend is the TPM2 key backend. The service runs over its TPM,
	// Platform SRK and key store (the system scope), and is installed as its
	// scope provider, so its key operations run in the scope of each key's
	// tenant. Required.
	Backend *tpm2backend.Backend

	// DAOs serves the policy registry's go-qrdb database
	// (tpmpolicy.DatabaseName) and the database of every tenant's TPM
	// object blobs (tpmstore.DatabaseName). Required.
	DAOs *qrdbsdk.DAOFactory

	// NodeID is the deployment's node ID, the cluster replica ID
	// (cluster.node_id; 0 on a single node). The registry keeps this node's
	// records apart from those of other nodes sharing the database.
	NodeID uint64

	// VTPM configures the per-tenant vTPM supervisor. Nil leaves vtpm mode
	// unavailable: a tenant set to it is refused with
	// tpmpolicy.ErrVTPMUnavailable.
	VTPM *vtpm.Config

	// ReferenceSigner is the reference-value signer's endorsement a signed
	// CoRIM must verify under before a branch is updated from it. Nil
	// leaves those updates unavailable: they are refused with
	// tpmpolicy.ErrNoReferenceSigner.
	ReferenceSigner *refvalue.VerifyOptions

	// Logger receives the service's lifecycle events. Nil selects
	// slog.Default().
	Logger *slog.Logger
}

// BuildTPMPolicyService builds the TPM policy service (pkg/tpmpolicy) over
// the TPM2 key backend and installs it as the backend's scope provider. The
// service seals each scope's secrets with the backend's own TPM, under the
// built-in platform policy the service names on every sealed object. The
// caller closes the service at shutdown, which also removes it from the TPM.
func BuildTPMPolicyService(p TPMPolicyParams) (*tpmpolicy.Service, error) {
	if p.Backend == nil {
		return nil, &NilDependencyError{Feature: FeatureTPMPolicies, Dependency: "TPM2 backend"}
	}
	if p.DAOs == nil {
		return nil, &NilDependencyError{Feature: FeatureTPMPolicies, Dependency: "DAO factory"}
	}
	tpm, ok := p.Backend.TPM().(*pkgtpm2.TPM2)
	if !ok {
		return nil, &FeatureBuildError{Feature: FeatureTPMPolicies, Err: ErrUnsupportedTPM}
	}
	registry, err := tpmpolicy.NewRegistry(p.DAOs, p.NodeID)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureTPMPolicies, Err: err}
	}
	tenantKeys, err := tpmstore.NewBlobStore(orDefault(p.Logger), p.DAOs)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureTPMPolicies, Err: err}
	}
	svc, err := tpmpolicy.NewService(tpmpolicy.Config{
		Registry:    registry,
		TPM:         tpm,
		PlatformSRK: p.Backend.SRKAttributes(),
		Keys:        p.Backend.KeyBackend(),
		TenantKeys:  tenantKeys,
		Sealer:      tpm,
		VTPM:        p.VTPM,
		Logger:      orDefault(p.Logger),

		ReferenceSigner: p.ReferenceSigner,
	})
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureTPMPolicies, Err: err}
	}
	p.Backend.SetScopeProvider(svc)
	return svc, nil
}

// OIDCCredentialParams are BuildOIDCCredentialService's inputs.
type OIDCCredentialParams struct {
	// Registry holds the tenant barriers credentials are sealed on.
	// Required.
	Registry *seal.BarrierRegistry

	// Leases is the qrdb lease primitive (qrdbsdk.Client.Coordination()).
	// Required.
	Leases credential.Leases

	// LeaseContext derives the context the lease calls run on
	// (credential.WithLeaseContext); over an embedded node it is the node's
	// ServiceContext. Nil runs them on the caller's context.
	LeaseContext credential.CallContext

	// Audit receives credential events; nil logs them only.
	Audit qrdbsdk.NodeAuditLogger

	// SchedulerInterval is how often the leader looks for credentials due
	// for refresh; zero is credential.DefaultSchedulerInterval.
	SchedulerInterval time.Duration

	// Logger receives the service's log lines.
	Logger *slog.Logger
}

// BuildOIDCCredentialService builds the server-side OIDC credential service
// (pkg/oidc/credential) over the tenant barriers and starts its refresh
// scheduler. The caller closes the service at shutdown, which stops the
// scheduler.
func BuildOIDCCredentialService(p OIDCCredentialParams) (*credential.Service, error) {
	if p.Registry == nil {
		return nil, &NilDependencyError{Feature: FeatureOIDCCredentials, Dependency: "barrier registry"}
	}
	if p.Leases == nil {
		return nil, &NilDependencyError{Feature: FeatureOIDCCredentials, Dependency: "qrdb coordination"}
	}
	opts := []credential.Option{credential.WithLogger(orDefault(p.Logger)), credential.WithLeases(p.Leases)}
	if p.LeaseContext != nil {
		opts = append(opts, credential.WithLeaseContext(p.LeaseContext))
	}
	if p.Audit != nil {
		opts = append(opts, credential.WithAudit(p.Audit))
	}
	svc, err := credential.New(credential.RegistryBarriers(p.Registry), opts...)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureOIDCCredentials, Err: err}
	}
	svc.Start(p.SchedulerInterval)
	return svc, nil
}

// orDefault returns logger, or slog.Default() when it is nil.
func orDefault(logger *slog.Logger) *slog.Logger {
	if logger == nil {
		return slog.Default()
	}
	return logger
}

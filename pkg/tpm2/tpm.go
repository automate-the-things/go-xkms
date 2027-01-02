package tpm2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	// #nosec G505 -- SHA-1 required for TPM 2.0 specification compatibility
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	tcptpm "github.com/google/go-tpm/tpm2/transport/tcp"
	kbackend "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/tpmdev"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// SimulatorInterface abstracts the TPM simulator for conditional compilation
type SimulatorInterface interface {
	Close() error
	Transport() transport.TPM
	ReadWriter() io.ReadWriter
}

// simulatorOpener opens the TPM simulator for unit testing
var simulatorOpener func() (SimulatorInterface, error)

type TrustedPlatformModule interface {
	ActivateCredential(credentialBlob, encryptedSecret []byte) ([]byte, error)
	// AnswerCredentialChallenge answers a credential challenge built by
	// NewCredentialChallenge, using an activation key this TPM created with
	// CreateActivationKey. It generalises ActivateCredential's hardcoded IAK
	// path to any transient activation key.
	AnswerCredentialChallenge(key *ActivationKey, challenge *CredentialChallenge) ([]byte, error)
	AKProfile() (AKProfile, error)
	AlgID() tpm2.TPMAlgID
	CalculateName(algID tpm2.TPMAlgID, publicArea []byte)
	Clear(lockoutAuth []byte) error
	// ClearForReprovision returns the TPM to factory-fresh hierarchy state
	// so a new provisioning pass can start clean, trying TPM2_Clear via the
	// LOCKOUT hierarchy, then the PLATFORM hierarchy, then UEFI PPI
	// ForceClear in turn. rebootRequired is true only when the PPI path was
	// used.
	ClearForReprovision() (rebootRequired bool, err error)
	Close() error
	// CreateActivationKey creates a transient, unrestricted signing key in
	// the null hierarchy, used only to answer an EK credential challenge
	// (see AnswerCredentialChallenge) before any persistent identity key
	// exists.
	CreateActivationKey() (*ActivationKey, error)
	FactoryReset(ownerAuth []byte) error
	// FactoryResetWithClear is FactoryReset preceded by a destructive
	// TPM2_Clear via the LOCKOUT hierarchy with empty auth. Callers MUST
	// gate this behind explicit operator opt-in — it resets owner /
	// endorsement / lockout hierarchy auths and wipes all persistent
	// objects in those hierarchies. Manufacturer EK certificates in the
	// Platform hierarchy are preserved. See FactoryReset doc comment for
	// when to use which.
	FactoryResetWithClear(ownerAuth []byte) error
	ForceClear() error
	Config() *Config
	CreateECDSA(
		keyAttrs *types.KeyAttributes,
		backend store.KeyBackend,
		overwrite bool) (*ecdsa.PublicKey, error)
	CreateEK(keyAttrs *types.KeyAttributes) error
	CreateSecretKey(
		keyAttrs *types.KeyAttributes,
		backend store.KeyBackend) error
	CreateIAK(ekAttrs *types.KeyAttributes, qualifyingData []byte) (*types.KeyAttributes, error)
	DeleteIAK(ekAttrs *types.KeyAttributes) error
	CreateIDevID(akAttrs *types.KeyAttributes, ekCert *x509.Certificate, qualifyingData []byte) (*types.KeyAttributes, *TCG_CSR_IDEVID, error)
	CreatePlatformPolicy() error
	CreateRSA(
		keyAttrs *types.KeyAttributes,
		backend store.KeyBackend,
		overwrite bool) (*rsa.PublicKey, error)
	CreateKeySession(
		keyAttrs *types.KeyAttributes) (tpm2.Session, func() error, error)
	CreateSession(
		keyAttrs *types.KeyAttributes) (tpm2.Session, func() error, error)
	CreateSRK(keyAttrs *types.KeyAttributes) error
	CreateTCG_CSR_IDEVID(
		ekCert *x509.Certificate,
		akAttrs *types.KeyAttributes,
		idevidAttrs *types.KeyAttributes) (TCG_CSR_IDEVID, error)
	DeleteKey(keyAttrs *types.KeyAttributes, backend store.KeyBackend) error
	Device() string
	EK() (crypto.PublicKey, error)
	EKPublic() (tpm2.TPM2BName, tpm2.TPMTPublic, error)
	EKAttributes() (*types.KeyAttributes, error)
	EKCertificate() (*x509.Certificate, error)
	EKCertificateRSA() (*x509.Certificate, error)
	EKCertificateEC() (*x509.Certificate, error)
	EKECC() (*ecdsa.PublicKey, error)
	EKRSA() (*rsa.PublicKey, error)
	EventLog() ([]byte, error)
	FixedProperties() (*PropertiesFixed, error)
	Flush(handle tpm2.TPMHandle)
	GoldenMeasurements() ([]byte, error)
	HMACSaltedSession(
		handle tpm2.TPMHandle,
		pub tpm2.TPMTPublic,
		auth []byte) (s tpm2.Session, close func() error, err error)
	HMACSession(auth []byte) (s tpm2.Session, close func() error, err error)
	IAK() (crypto.PublicKey, error)
	IAKAttributes() (*types.KeyAttributes, error)
	IDevID() (crypto.PublicKey, error)
	IDevIDAttributes() (*types.KeyAttributes, error)
	Info() (string, error)
	IsFIPS140_2() (bool, error)
	ExtendPCR(pcrIndex int, hashAlg string, data []byte) error
	Install(soPIN types.Password, opts *InstallOptions) error
	KeyAttributes(handle tpm2.TPMHandle) (*types.KeyAttributes, error)
	LoadKeyPair(
		keyAttrs *types.KeyAttributes,
		session *tpm2.Session,
		backend store.KeyBackend) (*tpm2.LoadResponse, error)
	MakeCredential(
		akName tpm2.TPM2BName,
		secret []byte) ([]byte, []byte, []byte, error)
	MakeCredentialWithExternalEK(
		ekCert *x509.Certificate,
		iakPubBytes []byte,
		secret []byte) ([]byte, []byte, []byte, error)
	NonceSession(secret types.Password) (tpm2.Session, func() error, error)
	NVRead(keyAttrs *types.KeyAttributes, dataSize uint16) ([]byte, error)
	NVWrite(keyAttrs *types.KeyAttributes) error
	NVDefineCounter(keyAttrs *types.KeyAttributes) error
	NVDefineExtend(keyAttrs *types.KeyAttributes) error
	NVIncrement(keyAttrs *types.KeyAttributes) (uint64, error)
	NVExtend(keyAttrs *types.KeyAttributes, data []byte) error
	NVReadCounter(keyAttrs *types.KeyAttributes) (uint64, error)
	NVReadExtend(keyAttrs *types.KeyAttributes) ([]byte, error)
	NVUndefine(keyAttrs *types.KeyAttributes) error
	Open() error
	ParseEKCertificate(ekCert []byte) (*x509.Certificate, error)
	ParsedEventLog() ([]Event, error)
	ParsePublicKey(tpm2BPublic []byte) (crypto.PublicKey, error)
	PlatformPolicyDigestHash() ([]byte, error)
	PlatformPolicyDigest() (tpm2.TPM2BDigest, error)
	PlatformPolicySession(auth []byte) (tpm2.Session, func() error, error)
	PlatformQuote(keyAttrs *types.KeyAttributes) (Quote, []byte, error)
	Provision(soPIN types.Password) error
	ProvisionEKCert(hierarchyAuth, ekCert []byte) error
	ReplaceEKCert(hierarchyAuth, ekCert []byte) error
	ProvisionOwner(hierarchyAuth types.Password) (*types.KeyAttributes, error)
	Quote(pcrs []uint, nonce []byte) (Quote, error)
	CertifyKey(keyAttrs *types.KeyAttributes, nonce []byte, backend store.KeyBackend) (*CertifyResult, error)
	Random() ([]byte, error)
	RandomBytes(fixedLength int) ([]byte, error)
	RandomHex(fixedLength int) ([]byte, error)
	RandomSource() io.Reader
	Read(data []byte) (n int, err error)
	ReadHandle(handle tpm2.TPMHandle) (tpm2.TPM2BName, tpm2.TPMTPublic, error)
	ReadPCRs(pcrList []uint) ([]PCRBank, error)
	RSADecrypt(keyAttrs *types.KeyAttributes, backend store.KeyBackend, blob []byte) ([]byte, error)
	RSAEncrypt(handle tpm2.TPMHandle, name tpm2.TPM2BName, message []byte) ([]byte, error)
	SaveKeyPair(
		keyAttrs *types.KeyAttributes,
		outPrivate tpm2.TPM2BPrivate,
		outPublic tpm2.TPM2B[tpm2.TPMTPublic, *tpm2.TPMTPublic],
		backend store.KeyBackend,
		overwrite bool) error
	// Seal implements types.Sealer - seals data using the TPM
	Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error)
	// SealKey creates a sealed keyed hash key (legacy API)
	SealKey(
		keyAttrs *types.KeyAttributes,
		backend store.KeyBackend,
		overwrite bool) (*tpm2.CreateResponse, error)
	Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error)
	SetHierarchyAuth(oldSecret, newSecret types.Password, hierarchy *tpm2.TPMHandle) error
	// SetPolicyBindingResolver sets the resolver that key creation and key
	// use consult for named policies: the policy service's registry, or a
	// static resolver built from binding records. Nil clears it.
	SetPolicyBindingResolver(r PolicyBindingResolver)

	// VerifyAuth verifies the auth value on a persistent key at the given handle.
	// The TPM validates the auth by executing a lightweight command (Create)
	// with the provided authValue as the session auth.
	VerifyAuth(handle tpm2.TPMHandle, authValue []byte) error

	// ChangeAuth changes the auth value on a persistent primary key.
	// For primary keys, recreates with same template (deterministic key material)
	// and new auth, then evicts and re-persists at the same handle.
	ChangeAuth(handle tpm2.TPMHandle, currentAuth, newAuth []byte) error
	SRKPublic() (tpm2.TPM2BName, tpm2.TPMTPublic, error)
	// State classifies the TPM's current provisioning progress: TPMA_PERMANENT
	// hierarchy-auth bits, which configured persistent handles exist, and
	// whether the Platform SRK's authPolicy matches the current platform
	// policy digest.
	State() (*ProvisioningState, error)
	SSRKAttributes() (*types.KeyAttributes, error)
	PlatformSRKAttributes() (*types.KeyAttributes, error)
	// SSRK returns the Storage Root Key configuration.
	SSRK() *SRKConfig
	// PlatformKeyStore returns the platform key store, or nil if not configured.
	PlatformKeyStore() PlatformKeyStorer
	SupportedAlgorithms() ([]string, error)
	SupportedCommands() ([]string, error)
	SupportedECCCurves() ([]string, error)
	Transport() transport.TPM
	// Unseal implements types.Sealer - unseals data from the TPM
	Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error)
	// UnsealKey unseals a keyed hash key (legacy API)
	UnsealKey(keyAttrs *types.KeyAttributes, backend store.KeyBackend) ([]byte, error)
	// CanSeal implements types.Sealer - returns true if sealing is supported
	CanSeal() bool
	WriteEKCert(ekCert []byte) error

	// IDevID/IAK Certificate management
	IDevIDCertificate() (*x509.Certificate, error)
	ProvisionIDevIDCert(hierarchyAuth []byte, cert *x509.Certificate) error
	DeleteIDevIDCertificate(hierarchyAuth []byte) error
	IAKCertificate() (*x509.Certificate, error)
	ProvisionIAKCert(hierarchyAuth []byte, cert *x509.Certificate) error
	DeleteIAKCertificate(hierarchyAuth []byte) error

	// Local Attestation Key (go-xkms#715): a Restricted signing key created
	// as a child of the Platform SRK and certified by the IAK via
	// TPM2_Certify (TCG TPM 2.0 Keys for Device Identity and Attestation
	// v1.10 r9 §5.3/§6.3). xkey's TPM-backed WebAuthn/FIDO2 authenticator
	// attests with the LAK and its WebAuthn Level 2 §8.3.1 profile
	// certificate; the IAK's own TCG DevID certificate is unaffected.
	CreateLAK(ownerAuth types.Password, backend store.KeyBackend, overwrite bool) (*types.KeyAttributes, error)
	LAKAttributes() (*types.KeyAttributes, error)
	LAK() (crypto.PublicKey, error)
	CertifyLAK(nonce []byte, backend store.KeyBackend) (*CertifyResult, error)
	CertifyKeyWithLAK(keyAttrs *types.KeyAttributes, nonce []byte, backend store.KeyBackend) (*CertifyResult, error)
	LAKCertificate() (*x509.Certificate, error)
	ProvisionLAKCert(hierarchyAuth []byte, cert *x509.Certificate) error
	DeleteLAKCertificate(hierarchyAuth []byte) error

	VerifyTCGCSR(
		csr *TCG_CSR_IDEVID,
		sigAlgo x509.SignatureAlgorithm) (*types.KeyAttributes, *UNPACKED_TCG_CSR_IDEVID, error)
	VerifyTCG_CSR_IAK(
		csr *TCG_CSR_IDEVID,
		sigAlgo x509.SignatureAlgorithm) (*types.KeyAttributes, *UNPACKED_TCG_CSR_IDEVID, error)
	VerifyTCG_CSR_IDevID(
		csr *TCG_CSR_IDEVID,
		signatureAlgorithm x509.SignatureAlgorithm) (*types.KeyAttributes, *UNPACKED_TCG_CSR_IDEVID, error)
	SignValidate(
		keyAttrs *types.KeyAttributes,
		digest, validationDigest []byte) ([]byte, error)
	HashSequence(
		keyAttrs *types.KeyAttributes,
		data []byte) ([]byte, []byte, error)
	Hash(
		keyAttrs *types.KeyAttributes,
		data []byte) ([]byte, []byte, error)

	// ECDHZGen performs ECDH key agreement using TPM2_ECDH_ZGen command.
	// It computes the shared secret Z = [privateKey]Q where Q is the peer's public key.
	// The result is the X coordinate of the shared point as per NIST SP 800-56A.
	// Per TCG TPM 2.0 specification Part 3, section 14.5.
	ECDHZGen(
		keyAttrs *types.KeyAttributes,
		peerPublicKey *tpm2.TPMSECCPoint,
		backend store.KeyBackend) ([]byte, error)

	// Dictionary attack lockout management
	// DictionaryAttackLockoutReset resets the DA lockout counter using the lockout hierarchy auth.
	DictionaryAttackLockoutReset(lockoutAuth []byte) error

	// Symmetric key operations
	GenerateSymmetricKey(attrs *types.KeyAttributes) (types.SymmetricKey, error)
	GetSymmetricKey(attrs *types.KeyAttributes) (types.SymmetricKey, error)
	SymmetricEncrypter(attrs *types.KeyAttributes) (types.SymmetricEncrypter, error)
}

type Params struct {
	Backend   store.KeyBackend
	CertStore store.CertificateStorer
	Config    *Config
	FQDN      string
	// HTTPClient overrides the client used for the manufacturer EK
	// certificate service request made when Config.EK.CertDownload is true
	// (see downloadEKCertFromManufacturer). Optional: tests inject a client
	// pointed at an httptest server or one that fails the test if invoked;
	// production callers leave it nil and get http.DefaultClient, bounded by
	// the request context built from Config.EK.CertDownloadTimeout.
	HTTPClient *http.Client
	Logger     *slog.Logger
	Tracker    types.AEADSafetyTracker // Optional: AEAD safety tracker for symmetric encryption
	Transport  transport.TPM           // Optional: custom transport for testing
	// StorageCloser, when set, is closed by Close after the TPM: the key
	// store the caller opened Backend over (a file engine holds a lock-file
	// descriptor until its factory closes). NewTPM2 owns it only when it
	// returns a TPM; when it returns none, the caller closes it.
	StorageCloser io.Closer
}

type TPM2 struct {
	// operations runs the operations that hold sessions one at a time: two
	// of them together need more session and object slots than a TPM without
	// a resource manager has (see operationLock).
	operations operationLock
	algID      tpm2.TPMAlgID
	// storageCloser is Params.StorageCloser: Close closes it last.
	storageCloser io.Closer
	backend       store.KeyBackend
	certStore     store.CertificateStorer
	config        *Config
	// deviceCaps caches the algorithm and curve sets this TPM reports. The
	// answer cannot change while the device is open, and the pointer is
	// published atomically so concurrent callers share one snapshot without a
	// lock on the hot path.
	//
	// Each cache entry carries the transportGen it was read under, and is
	// served only while that generation is current: a query that read the
	// TPM Open replaced and published its answer after Open cleared the
	// cache is never served for the new TPM.
	deviceCaps atomic.Pointer[cachedCaps]
	// rsaKeyBits caches the RSA modulus sizes this TPM accepts. They are not
	// reported by any capability property, so they are learned by offering each
	// defined size to TPM2_TestParms.
	rsaKeyBits atomic.Pointer[cachedRSAKeyBits]
	// fillMu lets one caller at a time read the TPM into the caches above; a
	// caller that waited for it looks at the cache again. It is taken after
	// the transport is pinned, and nothing that holds it replaces or closes
	// the transport.
	fillMu sync.Mutex
	// transportGen counts the transports Open installed and Close ended; the
	// capability caches are bound to it.
	transportGen atomic.Uint64
	device       *os.File
	// conn is the network transport (TCP, Unix socket) the TPM opened,
	// closed by Close.
	conn        io.Closer
	ekAttrs     *types.KeyAttributes
	ekECCPubKey *ecdsa.PublicKey
	ekRSAPubKey *rsa.PublicKey
	fqdn        string
	// hash         crypto.Hash
	// httpClient overrides the client used for the manufacturer EK
	// certificate service request. Set from Params.HTTPClient; nil in
	// production, where downloadEKCertFromManufacturer falls back to
	// http.DefaultClient. See Params.HTTPClient.
	httpClient  *http.Client
	iakAttrs    *types.KeyAttributes
	idevidAttrs *types.KeyAttributes
	// cacheOwnedIAK, cacheOwnedIDevID and cacheOwnedLAK are the attributes
	// IAKAttributes, IDevIDAttributes and LAKAttributes rebuilt, whose
	// passwords the cache allocated. They outlive dropHierarchyCache, since
	// signers may still hold them, and rebuildCacheOwned reuses or releases
	// them.
	cacheOwnedIAK    *types.KeyAttributes
	cacheOwnedIDevID *types.KeyAttributes
	cacheOwnedLAK    *types.KeyAttributes
	// reopenEKAuth is the endorsement hierarchy authorization the EK held
	// when installTransport dropped it: a reconnect leaves the TPM's
	// hierarchy auth unchanged, and a persistent EK read back from the TPM
	// carries none (see EKAttributes). Every TPM2_Clear path forgets it,
	// since the clear resets that authorization.
	reopenEKAuth     types.Password
	lakAttrs         *types.KeyAttributes
	logger           *slog.Logger
	policyDigest     tpm2.TPM2BDigest
	platformKeyStore PlatformKeyStorer
	platformSRKAttrs *types.KeyAttributes
	// policyResolver supplies named, authorized policies to key creation and
	// key use (see SetPolicyBindingResolver). It is published atomically so
	// the hot session path reads it without a lock.
	policyResolver atomic.Pointer[PolicyBindingResolver]
	// callerTransport records that the transport was Params.Transport,
	// owned by the caller: Open refuses to replace it.
	callerTransport bool
	random          io.Reader
	simulator       SimulatorInterface
	ssrkAttrs       *types.KeyAttributes
	tracker         types.AEADSafetyTracker
	transport       transport.TPM
	TrustedPlatformModule
}

// Creates a new TPM2 instance by opening a socket to a
// Trusted Platform Module (TPM). When this function
// returns the TPM is ready for use.
func NewTPM2(params *Params) (TrustedPlatformModule, error) {

	// Ensure Config is not nil
	if params.Config == nil {
		cfg := DefaultConfig // Copy default config
		params.Config = &cfg
	}

	// Set default device if not specified
	if params.Config.Device == "" {
		params.Config.Device = DefaultConfig.Device
	}

	// Ensure EK config is set with defaults
	if params.Config.EK == nil {
		params.Config.EK = DefaultConfig.EK
	}

	if params.Config.EK.KeyAlgorithm == "" {
		switch {
		case params.Config.EK.RSAConfig != nil:
			params.Config.EK.KeyAlgorithm = x509.RSA.String()
		case params.Config.EK.ECCConfig != nil:
			params.Config.EK.KeyAlgorithm = x509.ECDSA.String()
		default:
			// Use default EK config if no algorithm specified
			params.Config.EK = DefaultConfig.EK
		}
	}

	// Set default Hash if not specified
	if params.Config.Hash == "" {
		params.Config.Hash = DefaultConfig.Hash
	}

	// Ensure PlatformSRK config is set with defaults
	if params.Config.PlatformSRK == nil {
		params.Config.PlatformSRK = DefaultConfig.PlatformSRK
	}

	// An unset sealing PCR set means the default; an explicit empty or
	// otherwise invalid set is refused before any transport is opened.
	if params.Config.PlatformPCRs == nil {
		params.Config.PlatformPCRs = DefaultPlatformPCRs()
	}
	if err := params.Config.PlatformPCRs.Validate(); err != nil {
		return nil, err
	}

	// Create default logger if none provided
	if params.Logger == nil {
		params.Logger = slog.Default()
	}

	var sim SimulatorInterface
	var tpmTransport transport.TPM
	var device *os.File
	// conn is a network transport (TCP, Unix socket) this TPM opened and
	// so closes.
	var conn io.Closer
	var err error

	// Use custom transport if provided (for testing)
	if params.Transport != nil {
		params.Logger.Info("Using custom TPM transport")
		tpmTransport = params.Transport
	} else {
		tpmTransport, sim, conn, device, err = openConfiguredTransport(params.Config, params.Logger)
		if err != nil && !errors.Is(err, ErrInvalidTPMTransport) {
			return nil, err
		}
	}

	hash, ok := store.AvailableHashes()[params.Config.Hash]
	if !ok {
		return nil, errors.Join(store.ErrInvalidHashFunction, closeConn(conn))
	}

	algID, err := ParseCryptoHashAlgID(hash)
	if err != nil {
		return nil, errors.Join(err, closeConn(conn))
	}

	// Initialize AEAD tracker
	tracker := params.Tracker
	if tracker == nil {
		// Check if config has a tracker
		if params.Config.Tracker != nil {
			tracker = params.Config.Tracker
		} else {
			tracker = kbackend.NewMemoryAEADTracker()
		}
	}

	live := liveTransportFor(tpmTransport)
	if l, ok := live.(*liveTransport); ok {
		if params.Transport == nil {
			l.opened = newOpenedTransport(sim, conn, device)
		} else {
			l.opened.software = params.Config.UseSimulator || params.Config.CommandAddress != ""
		}
	}

	tpm := &TPM2{
		algID:         algID,
		storageCloser: params.StorageCloser,
		logger:        params.Logger,
		backend:       params.Backend,
		certStore:     params.CertStore,
		config:        params.Config,
		device:        device,
		conn:          conn,
		fqdn:          params.FQDN,
		httpClient:    params.HTTPClient,
		// hash:         hash,
		simulator: sim,
		tracker:   tracker,
		transport: live,
		// A transport the caller supplied is the caller's: Open never
		// replaces it with one its Config names (a tenant vTPM's Config
		// copies the system TPM's).
		callerTransport: params.Transport != nil}

	if params.Config.UseEntropy {
		tpm.random = tpm
	} else {
		tpm.random = rand.Reader
	}

	// Check if the TPM is initialized by attempting to read the EK.
	// First, try the persistent EK handle (created during provisioning).
	// If that fails, fall back to checking for manufacturer EK certificate in NV RAM.
	_, err = tpm2.ReadPublic{
		ObjectHandle: tpm2.TPMHandle(params.Config.EK.Handle),
	}.Execute(tpm.transport)
	if err != nil {
		if !isTPMResponse(err) {
			return nil, tpm.noResponse(err)
		}
		// Persistent EK handle doesn't exist — always fall back to checking for
		// manufacturer EK certificate in NV RAM. TPMs return varying response codes
		// (TPM_RC_VALUE 0x184, TPM_RC_HANDLE 0x18b, or other format-1 codes) depending
		// on firmware, so we do not match specific TPMRC values.
		tpm.logger.Debug("persistent EK not found, checking NV RAM for manufacturer certificate",
			slog.String("ekHandle", fmt.Sprintf("0x%08X", params.Config.EK.Handle)),
			slog.String("readPublicError", err.Error()))

		certIndex := configuredEKCertIndex(*params.Config.EK)
		_, nvErr := tpm2.NVReadPublic{
			NVIndex: certIndex,
		}.Execute(tpm.transport)

		if nvErr != nil && !isTPMResponse(nvErr) {
			return nil, tpm.noResponse(nvErr)
		}
		if nvErr != nil {
			// Neither persistent EK nor manufacturer certificate exists
			tpm.logger.Debug("TPM not initialized: no persistent EK and no manufacturer EK certificate",
				slog.String("ekHandle", fmt.Sprintf("0x%08X", params.Config.EK.Handle)),
				slog.String("certHandle", fmt.Sprintf("0x%08X", certIndex)))
			return tpm, ErrNotInitialized
		}

		// Manufacturer EK certificate exists in NV RAM — TPM can be used for read operations
		// but provisioning is still needed to create the persistent EK key
		tpm.logger.Debug("Manufacturer EK certificate found in NV RAM",
			slog.String("certHandle", fmt.Sprintf("0x%08X", certIndex)))
	}

	return tpm, nil
}

// errCallerSuppliedTransport is returned by Open for a TPM built on a
// transport the caller supplied: only the caller can supply its
// replacement, and Open never dials the endpoint its Config names instead.
var errCallerSuppliedTransport = errors.New("tpm2: the TPM transport was supplied by the caller; build the TPM again on its replacement transport")

// Opens a new logical connection with the underlying TPM
// using an instance of this TPM2 object that's already been
// instantiated.
//
// A TPM whose transport the caller supplied (Params.Transport) is not
// reopened: its Config may name another TPM's endpoint (a tenant vTPM's
// Config copies the system TPM's), so Open refuses with
// errCallerSuppliedTransport rather than install that endpoint, and the
// caller builds the TPM again on its replacement transport.
//
// Open on a TPM that has a platform key store binds the store to the SRK of
// the TPM it reached. When that fails, the error wraps
// ErrPlatformKeyStoreNotInitialized and the cause, and the open itself is
// complete: every later command uses the new transport, the one it replaced
// is closed, and the key store, which is not bound, binds on its next use.
func (tpm *TPM2) Open() error {
	if tpm.callerTransport {
		return errCallerSuppliedTransport
	}

	// The simulator is process-wide: a second one cannot open while this
	// TPM's is live, so a live one is kept rather than reopened.
	if tpm.config.CommandAddress == "" && tpm.config.UseSimulator && tpm.hasLiveSimulator() {
		return nil
	}

	t, sim, conn, device, err := openConfiguredTransport(tpm.config, tpm.logger)
	if err != nil {
		return err
	}
	// serialise keeps the new transport's commands from overlapping.
	return tpm.installTransport(serialise(t), sim, conn, device)
}

// installTransport makes t, held by sim, conn or device, this TPM's
// transport in place of the one it had.
func (tpm *TPM2) installTransport(t transport.TPM, sim SimulatorInterface, conn io.Closer, device *os.File) error {
	// The transport and what states its provenance (the simulator, the
	// socket connection or the device file) are replaced together: a TPM
	// reopened on a socket must not keep the device or simulator of the
	// transport it replaces, nor leave them open. What was read from the
	// TPM on the replaced transport (its keys, its capabilities) may not
	// hold for the one on the new transport and is dropped.
	//
	// Commands reach the TPM through one liveTransport whose inner
	// transport is swapped under its write lock: the swap waits for every
	// command in flight and every operation that pinned the old transport
	// (pinTransport) or holds it (Hold), and the old connection is closed
	// only after they finished, so none of them loses its connection
	// mid-command or mixes answers from two TPMs.
	live := tpm.wrapTransport()
	live.hold.Lock()
	live.mu.Lock()
	if t == live {
		// Reinstalling the TPM's own transport reconnects its inner one.
		t = live.inner
	}
	old := replacedResources{simulator: tpm.simulator, conn: tpm.conn, device: tpm.device}
	live.inner = t
	live.opened = newOpenedTransport(sim, conn, device)
	tpm.simulator, tpm.conn, tpm.device = sim, conn, device
	// The generation moves with the transport, under the same lock: an
	// operation that pinned a transport reads the generation of that one.
	tpm.transportGen.Add(1)
	tpm.deviceCaps.Store(nil)
	tpm.rsaKeyBits.Store(nil)
	live.mu.Unlock()
	live.hold.Unlock()

	tpm.releaseReplaced(old, sim, conn, device)
	ekAuth := tpm.reopenEKAuth
	if tpm.ekAttrs != nil && tpm.ekAttrs.TPMAttributes != nil && tpm.ekAttrs.TPMAttributes.HierarchyAuth != nil {
		ekAuth = tpm.ekAttrs.TPMAttributes.HierarchyAuth
	}
	tpm.dropHierarchyCache()
	tpm.reopenEKAuth = ekAuth
	// An attached platform key store describes the old TPM's SRK and holds
	// credentials confirmed against it: rebind it to the new TPM. The new
	// SRK cannot be read before the swap: a TPM that serves one connection
	// at a time answers only once the old one is closed. So a failure here
	// leaves the new transport in use (see Open).
	if pks, ok := tpm.platformKeyStore.(*PlatformKeyStore); ok {
		if err := pks.rebind(); err != nil {
			return &errs.Joined{
				Lead:   ErrPlatformKeyStoreNotInitialized,
				Detail: "the TPM transport was replaced, but the key store is not bound to it",
				Cause:  err,
			}
		}
	}
	return nil
}

// liveTransport is the transport every command of a TPM2 goes through: Open
// swaps the inner transport under mu's write lock (installTransport), and a
// command holds the read lock while it runs, so the swap and the close of
// the replaced connection wait for the commands in flight.
type liveTransport struct {
	// hold keeps inner in place for a query of several commands (Hold).
	// Open and Close take its write lock before mu's. A command does not
	// take it, so a query that holds it can send on this transport while
	// one of them waits.
	hold sync.RWMutex

	mu    sync.RWMutex
	inner transport.TPM

	// opened records inner. It is swapped with inner under mu, and is the
	// zero record once Close closed it.
	opened openedTransport
}

// openedTransport records one transport of a TPM2, at the moment it was
// opened or handed in: the TPM's Config is the caller's to change and may
// name another endpoint by the time it is read.
type openedTransport struct {
	// generation tells one transport from every other one of this process,
	// of this TPM or another, one a caller supplied included. It is zero
	// only for a closed transport.
	generation uint64
	// sameHost says the transport is the in-process simulator or a TPM
	// character device of this host's kernel (see isTPMDevice). A network
	// connection or a Unix socket is not known to end on this host, nor is
	// a transport a caller supplied.
	sameHost bool
	// software says the TPM at the other end holds its keys in software: the
	// transport is the in-process simulator or a TCP connection to one. It
	// is false for any other transport, which is no evidence of hardware.
	// For a transport a caller supplied it is what the Config said when the
	// transport was handed in, since nothing else describes it.
	software bool
}

// transportGenerations is the last openedTransport.generation given out.
var transportGenerations atomic.Uint64

// newOpenedTransport records the transport held by sim, conn or device. All
// three are nil for a transport a caller supplied.
func newOpenedTransport(sim SimulatorInterface, conn io.Closer, device *os.File) openedTransport {
	_, tcp := conn.(*tcptpm.TPM)
	return openedTransport{
		generation: transportGenerations.Add(1),
		sameHost:   sim != nil || isTPMDevice(device),
		software:   sim != nil || tcp,
	}
}

// charDevices is the directory in which the kernel names every character
// device it serves by its device number.
var charDevices = "/sys/dev/char"

// isTPMDevice reports whether f is open on a TPM character device of this
// host: f itself is asked for its device number, not the path it was opened
// by, which can name anything by now, and the kernel for the driver class
// of that number.
//
// It proves that the commands written to f go to the TPM driver of the
// kernel this process runs on. It does not prove a hardware TPM: a virtual
// machine's TPM device can be a software TPM its host runs, and the
// kernel's vTPM proxy serves such a device from a process. Where the kernel
// does not answer (no sysfs, another operating system) the answer is false.
func isTPMDevice(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	number, ok := charDeviceNumber(info)
	if !ok {
		return false
	}
	class, err := os.Readlink(filepath.Join(charDevices, number, "subsystem"))
	if err != nil {
		return false
	}
	name := filepath.Base(class)
	return name == "tpm" || name == "tpmrm"
}

// charDeviceNumber returns the device number of the character device info
// describes, as the "major:minor" the kernel names it by.
func charDeviceNumber(info os.FileInfo) (string, bool) {
	if info.Mode()&os.ModeCharDevice == 0 {
		return "", false
	}
	// The type of Sys differs between operating systems, and not every one
	// has a device number.
	stat := reflect.Indirect(reflect.ValueOf(info.Sys()))
	if stat.Kind() != reflect.Struct {
		return "", false
	}
	rdev := stat.FieldByName("Rdev")
	if !rdev.IsValid() || !rdev.CanUint() {
		return "", false
	}
	return linuxDeviceNumber(rdev.Uint()), true
}

// linuxDeviceNumber splits dev as the gnu_dev_major and gnu_dev_minor
// functions of the C library do.
func linuxDeviceNumber(dev uint64) string {
	major := dev>>8&0xfff | dev>>32&^0xfff
	minor := dev&0xff | dev>>12&^0xff
	return fmt.Sprintf("%d:%d", major, minor&0xffffffff)
}

// Opened returns the generation of the transport commands reach the TPM over
// now, whether that transport is known to end on this host, and whether the
// TPM it reaches is known to hold its keys in software. The generation
// differs for every transport opened or handed in, so a caller that reads it
// before and after its commands knows whether one transport carried them all.
// It is zero, and nothing else is known, for a closed one. The TPM 2.0
// backend reads it through TPM2.Transport.
func (l *liveTransport) Opened() (generation uint64, sameHost, software bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.opened.generation, l.opened.sameHost, l.opened.software
}

// wrapTransport returns the liveTransport this TPM's commands go through for
// as long as the TPM lives. A TPM that never had a transport, or whose test
// installed its own, gets one around what it has.
func (tpm *TPM2) wrapTransport() *liveTransport {
	live, ok := tpm.transport.(*liveTransport)
	if !ok {
		live = &liveTransport{inner: tpm.transport}
		tpm.transport = live
	}
	return live
}

// connected reports whether this TPM has an open transport. The transport
// field does not tell: it keeps the wrapper of a transport that was closed.
func (tpm *TPM2) connected() bool {
	live, ok := tpm.transport.(*liveTransport)
	if !ok {
		return tpm.transport != nil
	}
	live.mu.RLock()
	defer live.mu.RUnlock()
	return live.inner != nil
}

// Hold keeps the transport in place until release is called: an Open or a
// Close waits, and the commands sent meanwhile, on this transport and through
// its TPM2, all reach one TPM. An object loaded in that time is flushed from
// the TPM that loaded it. A transport of another TPM2 this one runs over is
// held with it. The holder must not call Open, Close or Hold on the TPM until
// it has released it. The TPM 2.0 backend holds the transport through
// TPM2.Transport.
func (l *liveTransport) Hold() (release func()) {
	l.hold.RLock()
	l.mu.RLock()
	inner := l.inner
	l.mu.RUnlock()
	if s, ok := inner.(*serialTransport); ok {
		if under, ok := s.next.(*liveTransport); ok {
			releaseUnder := under.Hold()
			return func() {
				releaseUnder()
				l.hold.RUnlock()
			}
		}
	}
	return l.hold.RUnlock
}

// Send sends cmd on the current inner transport.
func (l *liveTransport) Send(cmd []byte) ([]byte, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.inner == nil {
		return nil, ErrTransportNotInitialized
	}
	return l.inner.Send(cmd)
}

// liveTransportFor wraps t, recorded as a transport of unknown place, or
// returns nil when there is no transport.
func liveTransportFor(t transport.TPM) transport.TPM {
	if t == nil {
		return nil
	}
	return &liveTransport{inner: serialise(t), opened: newOpenedTransport(nil, nil, nil)}
}

// pinTransport returns the transport an operation of several commands
// uses from start to end, and the function that ends the pin. While the pin
// is held Open cannot replace the transport, so the operation's commands
// all reach one TPM and none loses its connection. The operation must send
// on the returned transport only: a command sent through tpm.transport
// while the pin is held can deadlock against a waiting Open.
func (tpm *TPM2) pinTransport() (transport.TPM, func()) {
	t := tpm.transport
	live, ok := t.(*liveTransport)
	if !ok {
		return t, func() {}
	}
	live.mu.RLock()
	return live.inner, live.mu.RUnlock
}

// hasLiveSimulator reports whether this TPM's transport is a simulator that
// is open.
func (tpm *TPM2) hasLiveSimulator() bool {
	live := tpm.wrapTransport()
	live.mu.RLock()
	defer live.mu.RUnlock()
	return simulatorLive(tpm.simulator)
}

// replacedResources are the simulator, connection and device of a
// transport installTransport replaced.
type replacedResources struct {
	simulator SimulatorInterface
	conn      io.Closer
	device    *os.File
}

// simulatorClosed reports whether sim says it is closed.
func simulatorClosed(sim SimulatorInterface) bool {
	c, ok := sim.(interface{ IsClosed() bool })
	return ok && c.IsClosed()
}

// simulatorLive reports whether sim is open; a simulator that cannot say
// is taken as closed.
func simulatorLive(sim SimulatorInterface) bool {
	c, ok := sim.(interface{ IsClosed() bool })
	return ok && !c.IsClosed()
}

// openConfiguredTransport opens the transport cfg names, for NewTPM2 and
// Open alike: a TCP TPM at CommandAddress first, then the simulator, then
// Device (a Unix socket when it ends in ".sock", else a TPM character
// device). It returns ErrInvalidTPMTransport when cfg names none, and
// with the transport the simulator, network connection or device file
// that holds it.
func openConfiguredTransport(cfg *Config, logger *slog.Logger) (t transport.TPM, sim SimulatorInterface, conn io.Closer, device *os.File, err error) {
	switch {
	case cfg.CommandAddress != "":
		// External TPM over TCP (e.g. swtpm socket). CommandAddress carries the
		// "host:port" of the TPM command channel; PlatformAddress carries the
		// control channel (command port+1 by convention). This path is used when
		// connecting to a software TPM like swtpm in CI or integration tests.
		platAddr := cfg.PlatformAddress
		if platAddr == "" {
			// Derive platform address from command address by incrementing the port.
			// swtpm convention: command=2321, platform(ctrl)=2322.
			platAddr = platformAddressFor(cfg.CommandAddress)
		}
		logger.Info(infoOpeningPlatformAddress,
			slog.String("command", cfg.CommandAddress),
			slog.String("platform", platAddr))
		tcpTransport, tcpErr := tcptpm.Open(tcptpm.Config{
			CommandAddress:  cfg.CommandAddress,
			PlatformAddress: platAddr,
		})
		if tcpErr != nil {
			logger.Error("failed to open TCP TPM", slog.String("error", tcpErr.Error()))
			return nil, nil, nil, nil, &errs.Wrapped{Msg: fmt.Sprintf("open TCP TPM at %s", cfg.CommandAddress), Err: tcpErr}
		}
		return tcpTransport, nil, tcpTransport, nil, nil
	case cfg.UseSimulator:
		logger.Info(infoOpeningSimulator)
		sim, err = simulatorOpener()
		if err != nil {
			logger.Error("failed to open simulator", slog.String("error", err.Error()))
			return nil, nil, nil, nil, err
		}
		return sim.Transport(), sim, nil, nil, nil
	case cfg.Device != "":
		logger.Info(infoOpeningDevice, slog.String("device", cfg.Device))
		if strings.HasSuffix(cfg.Device, ".sock") {
			udsTransport, udsErr := openUnixSocket(cfg.Device)
			if udsErr != nil {
				logger.Error("failed to open unix socket", slog.String("error", udsErr.Error()))
				return nil, nil, nil, nil, udsErr
			}
			return udsTransport, nil, udsTransport, nil, nil
		}
		device, err = tpmdev.Open(cfg.Device)
		if err != nil {
			logger.Error("failed to open device", slog.String("error", err.Error()))
			return nil, nil, nil, nil, openDeviceError(err)
		}
		return transport.FromReadWriter(device), nil, nil, device, nil
	}
	return nil, nil, nil, nil, ErrInvalidTPMTransport
}

// releaseReplaced closes old, the simulator, connection and device of the
// transport Open replaced, other than the ones the new transport uses.
func (tpm *TPM2) releaseReplaced(old replacedResources, sim SimulatorInterface, conn io.Closer, device *os.File) {
	if old.device != nil && old.device != device {
		if err := old.device.Close(); err != nil {
			tpm.logger.Error("failed to close replaced device", slog.String("error", err.Error()))
		}
	}
	if old.conn != nil && old.conn != conn {
		if err := old.conn.Close(); err != nil {
			tpm.logger.Error("failed to close replaced TPM connection", slog.String("error", err.Error()))
		}
	}
	if old.simulator != nil && old.simulator != sim && !simulatorClosed(old.simulator) {
		if err := old.simulator.Close(); err != nil {
			tpm.logger.Error("failed to close replaced simulator", slog.String("error", err.Error()))
		}
	}
}

// OpenUnixSocketTransport opens a connection to a TPM via Unix domain socket.
// This is typically used for connecting to swtpm instances. The returned transport
// should be closed when no longer needed.
func OpenUnixSocketTransport(socketPath string) (transport.TPM, error) {
	return openUnixSocket(socketPath)
}

// OpenDeviceTransport opens a raw command channel to a TPM 2.0 device or Unix
// domain socket, without the EK discovery NewTPM2 performs. It is the seam
// for consumers that only need a transport.TPMCloser to drive TPM commands
// directly — such as NV-RAM-backed certificate storage — and must not pay for
// (or fail on) EK/SRK provisioning state.
//
// A path ending in ".sock" opens a Unix domain socket (e.g. swtpm); anything
// else opens the path as a character device file. The caller owns the
// returned transport and must Close it when done.
func OpenDeviceTransport(device string) (transport.TPMCloser, error) {
	if strings.HasSuffix(device, ".sock") {
		return openUnixSocket(device)
	}
	f, err := tpmdev.Open(device)
	if err != nil {
		return nil, openDeviceError(err)
	}
	return transport.FromReadWriteCloser(f), nil
}

// openDeviceError is ErrOpeningDevice, joined with the hardware-in-test
// refusal when that is why the device was not opened.
func openDeviceError(err error) error {
	if errors.Is(err, tpmdev.ErrHardwareTPMInTest) {
		return errors.Join(ErrOpeningDevice, err)
	}
	return ErrOpeningDevice
}

// isTPMResponse reports whether err is a response code the TPM returned, as
// opposed to a transport failure that never reached a TPM answer. go-tpm
// returns a TPM's answer as a bare tpm2.TPMRC; anything else (EOF, a closed
// or wrong device, a timeout) means the TPM's state is unknown.
func isTPMResponse(err error) bool {
	var rc tpm2.TPMRC
	return errors.As(err, &rc)
}

// noResponse releases what NewTPM2 opened and reports that the device never
// answered, so callers cannot mistake a dead device for an unprovisioned TPM.
func (tpm *TPM2) noResponse(err error) error {
	tpm.logger.Error("TPM did not answer", slog.String("error", err.Error()))
	// Close flushes transient handles over the transport; a dead transport
	// has none to flush and could block, so only the device is released.
	return errors.Join(ErrDeviceNoResponse, err, tpm.closeTransport(false))
}

// OpenTCPTransport opens a connection to a TPM over TCP (e.g. swtpm).
// commandAddress is "host:port" for the TPM command channel.
// platformAddress is "host:port" for the TPM platform (control) channel;
// when empty it defaults to commandAddress with port incremented by one.
func OpenTCPTransport(commandAddress, platformAddress string) (transport.TPM, error) {
	if platformAddress == "" {
		platformAddress = platformAddressFor(commandAddress)
	}
	return tcptpm.Open(tcptpm.Config{
		CommandAddress:  commandAddress,
		PlatformAddress: platformAddress,
	})
}

// splitHostPort splits a "host:port" string into its components, returning
// an error when the address is malformed or the port is not numeric.
// A bracketed IPv6 address ("[::1]:2321") is split at its last colon, as
// net.SplitHostPort splits it, and its host is returned without brackets.
func splitHostPort(addr string) (host string, port int, err error) {
	h, p, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		return "", 0, &errs.Wrapped{Msg: fmt.Sprintf("tpm2: malformed address %q", addr), Err: splitErr}
	}
	portN, convErr := strconv.ParseUint(p, 10, 16)
	if convErr != nil {
		return "", 0, &errs.Wrapped{Msg: fmt.Sprintf("tpm2: non-numeric port in %q", addr), Err: convErr}
	}
	return h, int(portN), nil
}

// platformAddressFor derives the platform (control) channel address of a
// TCP TPM from its command address: the same host, the next port (swtpm's
// convention, command=2321 and control=2322). An IPv6 host keeps its
// brackets (net.JoinHostPort). A command address that does not parse is
// returned as is, and dialing it fails.
func platformAddressFor(commandAddress string) string {
	host, port, err := splitHostPort(commandAddress)
	if err != nil {
		return commandAddress
	}
	return net.JoinHostPort(host, strconv.Itoa(port+1))
}

// Parses a tpm2.TPM2BPublic byte array and returns the crypto.PublicKey
func (tpm *TPM2) ParsePublicKey(tpm2BPublic []byte) (crypto.PublicKey, error) {
	defer tpm.lockSessions()()
	return tpm.parsePublicKeyLocked(tpm2BPublic)
}

// parsePublicKeyLocked is ParsePublicKey for a caller that holds the
// operation lock: the TPM checks the public area by loading it, which takes
// an object slot.
func (tpm *TPM2) parsePublicKeyLocked(tpm2BPublic []byte) (crypto.PublicKey, error) {

	loadRsp, err := tpm2.LoadExternal{
		Hierarchy: tpm2.TPMRHNull,
		InPublic:  tpm2.BytesAs2B[tpm2.TPMTPublic](tpm2BPublic),
	}.Execute(tpm.transport)
	if err != nil {
		return nil, err
	}
	defer tpm.Flush(loadRsp.ObjectHandle)

	pubArea, err := tpm2.ReadPublic{
		ObjectHandle: loadRsp.ObjectHandle,
	}.Execute(tpm.transport)
	if err != nil {
		tpm.logger.Error("failed to read public key", slog.String("error", err.Error()))
		return nil, err
	}

	pub, err := pubArea.OutPublic.Contents()
	if err != nil {
		return nil, err
	}

	if pub.Type == tpm2.TPMAlgRSA { //nolint:staticcheck // QF1003: if-else preferred over switch
		rsaDetail, err := pub.Parameters.RSADetail()
		if err != nil {
			return nil, err
		}
		rsaUnique, err := pub.Unique.RSA()
		if err != nil {
			return nil, err
		}
		rsaPub, err := tpm2.RSAPub(rsaDetail, rsaUnique)
		if err != nil {
			return nil, err
		}
		return rsaPub, nil

	} else if pub.Type == tpm2.TPMAlgECC {

		return eccPublicKey(pub)
	}

	return nil, store.ErrInvalidKeyAlgorithm
}

// Returns the configured TPM_ALG_ID (per TCG algorithm registry).
// See definition in Part 2: Structures, section 6.3.
func (tpm *TPM2) AlgID() tpm2.TPMAlgID {
	return tpm.algID
}

// platformPolicyPCRSelection returns the TPML_PCR_SELECTION used by every
// branch of the platform policy: the platform PCR set in the platform PCR
// bank (TCG TPM 2.0 Part 2, Section 10.6.2).
func platformPolicyPCRSelection(hashAlgID tpm2.TPMAlgID, pcrs PCRSet) tpm2.TPMLPCRSelection {
	return PolicyPCRSelection(hashAlgID, pcrs...)
}

// platformPolicyBranchDigests computes the two branch digests of the platform
// policy with trial policy calculators: branch 1 is TPM2_PolicyPCR over the
// supplied PCR selection and PCR digest, branch 2 is TPM2_PolicyAuthValue.
//
// pcrDigest is a parameter rather than a live PCR read so a caller can rebuild
// the branch digests a given object was created with. Every producer of a
// platform policy digest -- object creation, the trial digest and the live
// policy session -- routes through this one function, so the branches cannot
// drift apart.
func platformPolicyBranchDigests(
	hashAlgID tpm2.TPMAlgID,
	pcrs PCRSet,
	pcrDigest []byte) (branch1, branch2 []byte, err error) {

	pcrCalc, err := tpm2.NewPolicyCalculator(hashAlgID)
	if err != nil {
		return nil, nil, &errs.Detail{Err: ErrPlatformPolicyDigestCompute, Detail: fmt.Sprintf("%v", err)}
	}
	pcrCmd := tpm2.PolicyPCR{
		PcrDigest: tpm2.TPM2BDigest{
			Buffer: pcrDigest,
		},
		Pcrs: platformPolicyPCRSelection(hashAlgID, pcrs),
	}
	if err := pcrCmd.Update(pcrCalc); err != nil {
		return nil, nil, &errs.Detail{Err: ErrPlatformPolicyDigestCompute, Detail: fmt.Sprintf("PolicyPCR trial: %v", err)}
	}

	authCalc, err := tpm2.NewPolicyCalculator(hashAlgID)
	if err != nil {
		return nil, nil, &errs.Detail{Err: ErrPlatformPolicyDigestCompute, Detail: fmt.Sprintf("%v", err)}
	}
	authCmd := tpm2.PolicyAuthValue{}
	if err := authCmd.Update(authCalc); err != nil {
		return nil, nil, &errs.Detail{Err: ErrPlatformPolicyDigestCompute, Detail: fmt.Sprintf("PolicyAuthValue trial: %v", err)}
	}

	return pcrCalc.Hash().Digest, authCalc.Hash().Digest, nil
}

// platformPolicyORDigest computes the TPM2_PolicyOR digest over both platform
// policy branches (TCG TPM 2.0 Part 3, Section 23.6). The result is the value
// attached to an object as its AuthPolicy, and the value a policy session must
// reach before the TPM will honour it.
func platformPolicyORDigest(hashAlgID tpm2.TPMAlgID, branch1, branch2 []byte) ([]byte, error) {

	orCalc, err := tpm2.NewPolicyCalculator(hashAlgID)
	if err != nil {
		return nil, &errs.Detail{Err: ErrPlatformPolicyDigestCompute, Detail: fmt.Sprintf("%v", err)}
	}

	orCmd := tpm2.PolicyOr{
		PHashList: tpm2.TPMLDigest{
			Digests: []tpm2.TPM2BDigest{
				{Buffer: branch1},
				{Buffer: branch2},
			},
		},
	}
	if err := orCmd.Update(orCalc); err != nil {
		return nil, &errs.Detail{Err: ErrPlatformPolicyDigestCompute, Detail: fmt.Sprintf("PolicyOR trial: %v", err)}
	}

	return orCalc.Hash().Digest, nil
}

// capturePlatformPolicyPin reads the live platform PCR and records it, together
// with the PCR selection it was read from, as the pin for an object about to be
// created under the platform policy. The pin is what later lets the
// PolicyAuthValue (PIN) branch rebuild the object's PolicyPCR branch digest
// without consulting live PCRs.
func (tpm *TPM2) capturePlatformPolicyPin() (*store.PlatformPolicyPin, error) {
	return tpm.capturePlatformPolicyPinOver(tpm.config.PlatformPCRs)
}

// capturePlatformPolicyPinOver is capturePlatformPolicyPin over pcrs, in the
// platform bank, instead of the configured platform set: the pin of an
// object sealed to the platform policy plus a caller PCR selection
// (sealPCRSet). The pin records pcrs in PCRSelect, so a stored pin rebuilds
// the same policy.
func (tpm *TPM2) capturePlatformPolicyPinOver(pcrs PCRSet) (*store.PlatformPolicyPin, error) {

	hashAlgID, err := ParsePCRBankAlgID(tpm.config.PlatformPCRBank)
	if err != nil {
		return nil, &errs.Detail{Err: ErrPlatformPolicyDigestCompute, Detail: fmt.Sprintf("%v", err)}
	}

	pcrDigest, err := tpm.platformPCRDigestOver(hashAlgID, pcrs)
	if err != nil {
		return nil, &errs.Detail{Err: ErrPlatformPolicyDigestCompute, Detail: fmt.Sprintf("%v", err)}
	}

	return &store.PlatformPolicyPin{
		PCRBank:   uint16(hashAlgID),
		PCRSelect: pcrs.Mask(),
		PCRDigest: pcrDigest,
	}, nil
}

// platformPolicyDigestFromPin computes the platform policy AuthPolicy digest
// from a pin instead of from live PCRs. Called with a freshly captured pin it
// produces exactly the value PlatformPolicyDigest produces; called with a
// stored pin it reproduces the value an existing object was created with.
func platformPolicyDigestFromPin(pin *store.PlatformPolicyPin) (tpm2.TPM2BDigest, error) {

	if pin == nil {
		return tpm2.TPM2BDigest{}, &errs.Detail{
			Err:    ErrPlatformPolicyDigestCompute,
			Detail: "nil platform policy pin",
		}
	}

	hashAlgID := tpm2.TPMAlgID(pin.PCRBank)

	branch1, branch2, err := platformPolicyBranchDigests(
		hashAlgID, PCRSetFromMask(pin.PCRSelect), pin.PCRDigest)
	if err != nil {
		return tpm2.TPM2BDigest{}, err
	}

	compoundDigest, err := platformPolicyORDigest(hashAlgID, branch1, branch2)
	if err != nil {
		return tpm2.TPM2BDigest{}, err
	}

	return tpm2.TPM2BDigest{Buffer: compoundDigest}, nil
}

// platformPCRPolicyDigestFromPin computes the PolicyPCR branch of the
// platform policy alone from a pin: the authPolicy of an object sealed to
// the platform policy without a password. Such an object has no auth value
// to prove, so the PolicyAuthValue branch is left out of its policy rather
// than left open to an empty auth value.
func platformPCRPolicyDigestFromPin(pin *store.PlatformPolicyPin) (tpm2.TPM2BDigest, error) {

	if pin == nil {
		return tpm2.TPM2BDigest{}, &errs.Detail{
			Err:    ErrPlatformPolicyDigestCompute,
			Detail: "nil platform policy pin",
		}
	}

	branch1, _, err := platformPolicyBranchDigests(
		tpm2.TPMAlgID(pin.PCRBank), PCRSetFromMask(pin.PCRSelect), pin.PCRDigest)
	if err != nil {
		return tpm2.TPM2BDigest{}, err
	}
	return tpm2.TPM2BDigest{Buffer: branch1}, nil
}

// primaryPolicyPinAttrs returns the key attributes under which a persistent
// primary key's platform policy pin is recorded.
//
// A primary key has no blobs in the key store -- it is identified by the
// handle it was persisted to -- and several of them share the configured CN,
// because they are all built from the same SRK configuration and differ only
// by handle. The handle is therefore folded into the record name so their pins
// cannot overwrite one another.
//
// Only platform-policy primaries record a pin, so in practice this names the
// Platform SRK's record. The shared SRK carries no platform policy and writes
// no record; the qualification exists so that no two platform-bound primaries
// -- present or future -- can collide.
//
// Returns nil when the key carries no TPM attributes, which is also the
// condition under which no pin was ever recorded for it.
func primaryPolicyPinAttrs(attrs *types.KeyAttributes) *types.KeyAttributes {
	if attrs == nil || attrs.TPMAttributes == nil {
		return nil
	}
	pinAttrs := *attrs
	pinAttrs.CN = fmt.Sprintf("%s-%08x", attrs.CN, uint32(attrs.TPMAttributes.Handle))
	return &pinAttrs
}

// recordPrimaryPolicyPin persists a persistent primary key's platform policy
// pin to the platform key backend under its handle-qualified name, overwriting
// any record left by a previous key at the same handle.
//
// Overwriting is the correct behaviour and the reason a stale record is never
// a hazard: a pin is only ever read back for a key that uses the platform
// policy, and every creation of such a key writes its own pin first.
//
// The primary key backend is deliberate. A primary key has no blobs in any
// caller's key store -- it is platform state, identified by the handle it was
// persisted to -- so its pin has exactly one writer and one reader.
func (tpm *TPM2) recordPrimaryPolicyPin(
	keyAttrs *types.KeyAttributes,
	pin *store.PlatformPolicyPin) error {

	pinAttrs := primaryPolicyPinAttrs(keyAttrs)
	if pinAttrs == nil {
		return &errs.Detail{
			Err:    ErrPlatformPolicyDigestCompute,
			Detail: "cannot record a platform policy pin without TPM key attributes",
		}
	}

	if tpm.backend == nil {
		tpm.logger.Warn("tpm: no key backend configured to record the platform policy pin; "+
			"the password branch of this key will not survive a platform change",
			slog.String("cn", pinAttrs.CN))
		return nil
	}

	record, err := pin.MarshalBinary()
	if err != nil {
		return err
	}

	if err := tpm.backend.Save(
		pinAttrs, record, store.FSEXT_PLATFORM_POLICY, true); err != nil {

		return err
	}

	tpm.logger.Debug("tpm: platform policy pin recorded",
		slog.String("cn", pinAttrs.CN),
		slog.String("pcr_digest", fmt.Sprintf("%x", pin.PCRDigest)))

	return nil
}

// recordKeyPolicyPin persists a child key's platform policy pin beside that
// key's public and private areas, under the key's own name.
//
// Unlike a primary key, a child key already owns a name in the key store -- the
// one its blobs are written under -- so its pin shares exactly the blobs'
// collision domain and needs no further qualification: two keys that could
// overwrite one another's pin would already be overwriting one another's
// blobs. It also follows the blobs' lifetime, including deletion.
//
// backend may be nil, in which case the platform backend is used, and
// overwrite carries the caller's own overwrite policy so the record cannot
// replace a record the blobs themselves were not allowed to replace.
func (tpm *TPM2) recordKeyPolicyPin(
	keyAttrs *types.KeyAttributes,
	backend store.KeyBackend,
	pin *store.PlatformPolicyPin,
	overwrite bool) error {

	if backend == nil {
		backend = tpm.backend
	}
	if backend == nil {
		tpm.logger.Warn("tpm: no key backend configured to record the platform policy pin; "+
			"the password branch of this key will not survive a platform change",
			slog.String("cn", keyAttrs.CN))
		return nil
	}

	record, err := pin.MarshalBinary()
	if err != nil {
		return err
	}

	if err := backend.Save(
		keyAttrs, record, store.FSEXT_PLATFORM_POLICY, overwrite); err != nil {

		return err
	}

	tpm.logger.Debug("tpm: platform policy pin recorded",
		slog.String("cn", keyAttrs.CN),
		slog.String("pcr_digest", fmt.Sprintf("%x", pin.PCRDigest)))

	return nil
}

// PlatformPolicyDigest computes a PolicyOR digest that combines two policy
// branches: a PCR-based branch (PolicyPCR) and a password-based branch
// (PolicyAuthValue). This digest is used as the AuthPolicy when creating
// TPM objects with compound policy, enabling both automatic PCR-based
// unlock and manual PIN-based fallback.
//
// The computation follows the TPM 2.0 specification (Part 3, Section 23.6):
//  1. Compute Branch 1 digest: trial PolicyPCR over the live platform PCR
//  2. Compute Branch 2 digest: trial PolicyAuthValue
//  3. Compute PolicyOR over both branch digests
//
// The digest is derived from the platform PCR as it reads right now, so an
// object created with it is bound to the current platform state. Callers that
// also need to know which PCR state a created object was bound to (sealed
// objects, so their PIN branch survives a platform change) capture the pin
// with capturePlatformPolicyPin and use platformPolicyDigestFromPin instead;
// both paths compute the same digest.
func (tpm *TPM2) PlatformPolicyDigest() (tpm2.TPM2BDigest, error) {

	pin, err := tpm.capturePlatformPolicyPin()
	if err != nil {
		return tpm2.TPM2BDigest{}, err
	}

	digest, err := platformPolicyDigestFromPin(pin)
	if err != nil {
		return tpm2.TPM2BDigest{}, err
	}

	tpm.logger.Info("tpm: PlatformPolicyDigest computed",
		slog.String("digest", fmt.Sprintf("%x", digest.Buffer)))

	return digest, nil
}

// Returns the TPM device path
func (tpm *TPM2) Device() string {
	return tpm.config.Device
}

// Returns the underlying transport.TPM used to facilitate
// the logical connection to the TPM.
func (tpm *TPM2) Transport() transport.TPM {
	return tpm.transport
}

// getActiveTransientHandles queries the TPM for currently loaded transient handles
func (tpm *TPM2) getActiveTransientHandles() []tpm2.TPMHandle {
	if !tpm.connected() {
		return nil
	}

	// Query TPM for transient handles (starting from 0x80000000)
	response, err := tpm2.GetCapability{
		Capability:    tpm2.TPMCapHandles,
		Property:      uint32(0x80000000), // Transient handle range start
		PropertyCount: 16,                 // Query up to 16 handles
	}.Execute(tpm.transport)
	if err != nil {
		// If we can't query capabilities, return empty list
		tpm.logger.Debug("unable to query active handles", slog.String("error", err.Error()))
		return nil
	}

	handles, err := response.CapabilityData.Data.Handles()
	if err != nil {
		tpm.logger.Debug("unable to parse handle list", slog.String("error", err.Error()))
		return nil
	}

	return handles.Handle
}

// flushSilent flushes a handle without logging errors (for cleanup operations)
// flushSilent flushes a handle without logging errors (for cleanup operations)
func (tpm *TPM2) flushSilent(handle tpm2.TPMHandle) {
	tpm.logger.Debug("flushing handle", slog.String("handle", fmt.Sprintf("0x%x", handle)))
	_, err := tpm2.FlushContext{FlushHandle: handle}.Execute(tpm.transport)
	if err != nil {
		tpm.logger.Debug("failed to flush handle",
			slog.String("handle", fmt.Sprintf("0x%x", handle)),
			slog.String("error", err.Error()))
	}
}

// Close flushes the transient objects the TPM holds and closes its
// transport. It waits for the commands in flight and for the queries that hold
// the transport; a command sent afterwards,
// by a holder of Transport too, fails with ErrTransportNotInitialized until
// Open opens a new transport. A transport the caller supplied is not closed,
// but is let go of in the same way.
func (tpm *TPM2) Close() error {
	return tpm.closeTransport(true)
}

// closeTransport is Close, with the flush of the transient objects left out
// when flush is false.
func (tpm *TPM2) closeTransport(flush bool) error {
	tpm.logger.Info(infoClosingConnection)

	closer := tpm.closeInner(tpm.wrapTransport(), flush)
	if closer != nil {
		return closer.Close()
	}
	return nil
}

// closeInner closes live's inner transport under the write lock and returns
// the storage closer, if there is one left to call.
func (tpm *TPM2) closeInner(live *liveTransport, flush bool) io.Closer {
	// An object a query has loaded is the query's to flush.
	live.hold.Lock()
	defer live.hold.Unlock()
	if flush {
		for _, handle := range tpm.getActiveTransientHandles() {
			tpm.flushSilent(handle)
		}
	}
	live.mu.Lock()
	defer live.mu.Unlock()
	live.inner = nil
	live.opened = openedTransport{}

	if tpm.device != nil {
		if err := tpm.device.Close(); err != nil {
			tpm.logger.Error("failed to close device", slog.String("error", err.Error()))
		}
		tpm.device = nil
	}
	// A TCP TPM (swtpm) serves one connection at a time: a connection left
	// open blocks every other client of it until this process exits.
	if tpm.conn != nil {
		if err := tpm.conn.Close(); err != nil {
			tpm.logger.Error("failed to close TPM connection", slog.String("error", err.Error()))
		}
		tpm.conn = nil
	}
	if tpm.simulator != nil {
		if err := tpm.simulator.Close(); err != nil {
			tpm.logger.Error("failed to close simulator", slog.String("error", err.Error()))
		}
		tpm.simulator = nil
	}
	// What was read from the TPM ends with its connection. The generation
	// moves too, so that a query still running on the closed transport
	// cannot publish an answer that is served later.
	tpm.transportGen.Add(1)
	tpm.deviceCaps.Store(nil)
	tpm.rsaKeyBits.Store(nil)
	closer := tpm.storageCloser
	tpm.storageCloser = nil
	return closer
}

// Returns the TPM configuration per the platform configuration file
func (tpm *TPM2) Config() *Config {
	return tpm.config
}

// SSRK returns the Storage Root Key configuration from the TPM config.
func (tpm *TPM2) SSRK() *SRKConfig {
	if tpm.config == nil {
		return nil
	}
	return tpm.config.SSRK
}

// PlatformKeyStore returns the platform key store, or nil if not configured.
func (tpm *TPM2) PlatformKeyStore() PlatformKeyStorer {
	return tpm.platformKeyStore
}

// SetPlatformKeyStore sets the platform key store on the TPM instance.
func (tpm *TPM2) SetPlatformKeyStore(pks PlatformKeyStorer) {
	tpm.platformKeyStore = pks
}

// Takes ownership of the TPM by setting the Owner, Endorsement and
// Lockout hierarchy authorization passwords, as described in TCG
// TPM 2.0 Part 1 - Architecture - Section 13.8.1 - Taking Ownership
// https://trustedcomputinggroup.org/wp-content/uploads/TPM-2.0-1.83-Part-1-Architecture.pdf
//
// If the optional hierarchy is provided, only the authorization password for
// the specified hierarchy will be set. If not provided, all hierarchies will
// be set to the same authorization store.
func (tpm *TPM2) SetHierarchyAuth(oldPasswd, newPasswd types.Password, hierarchy *tpm2.TPMHandle) error {
	if !tpm.connected() {
		return ErrInstallTransportNotInitialized
	}
	if hierarchy != nil {
		var sHierarchy string
		switch *hierarchy {
		case tpm2.TPMRHLockout:
			sHierarchy = "Lockout"
		case tpm2.TPMRHEndorsement:
			sHierarchy = "Endorsement"
		case tpm2.TPMRHOwner:
			sHierarchy = "Owner"
		}
		tpm.logger.Debug("setting hierarchy authorization password", slog.String("hierarchy", sHierarchy))
	} else {
		tpm.logger.Debug("setting hierarchy authorization passwords")
	}
	var oldPassword, newPassword []byte
	if oldPasswd != nil {
		oldPassword = oldPasswd.Bytes()
	}
	if newPasswd != nil {
		newPassword = newPasswd.Bytes()
	}
	var hierarchies []tpm2.TPMHandle
	if hierarchy != nil {
		hierarchies = []tpm2.TPMHandle{
			*hierarchy,
		}
	} else {
		hierarchies = []tpm2.TPMHandle{
			tpm2.TPMRHEndorsement,
			tpm2.TPMRHLockout,
			tpm2.TPMRHOwner,
			// tpm2.TPMRHPlatform,
		}
	}
	defer tpm.lockSessions()()
	for _, hierarchy := range hierarchies {
		err := tpm.hierarchyChangeAuth(hierarchy, oldPassword, newPassword)
		if err != nil {
			// Reinstall recovery: if the empty-auth attempt failed with
			// TPM_RC_BAD_AUTH, a prior platformd run on this TPM set the
			// hierarchy auth to the current soPIN. A fresh install never
			// gets to clear the TPM (the installer doesn't PPI-clear, and
			// TPM2_Clear fails inside platformd because DA protects it).
			// So retry once using newPassword as the old auth — this
			// covers the common case where a platform is reinstalled
			// with the same soPIN and the TPM still has the prior
			// provisioning. It's a no-op if already under the right auth
			// (HierarchyChangeAuth with old==new is idempotent).
			if len(oldPassword) == 0 && len(newPassword) > 0 && isTPMBadAuth(err) {
				tpm.logger.Warn("hierarchy auth already set with soPIN; retrying with soPIN as old-auth (reinstall recovery)",
					slog.String("first_error", err.Error()))
				retryErr := tpm.hierarchyChangeAuth(hierarchy, newPassword, newPassword)
				if retryErr == nil {
					tpm.logger.Info("hierarchy auth confirmed (reinstall recovery)")
					continue
				}
				tpm.logger.Error("failed to change hierarchy auth after soPIN retry", slog.String("error", retryErr.Error()))
				return retryErr
			}
			tpm.logger.Error("failed to change hierarchy auth", slog.String("error", err.Error()))
			return err
		}
	}
	return nil
}

// hierarchyChangeAuth executes TPM2_HierarchyChangeAuth, proving oldAuth
// through a salted session bound to the hierarchy and encrypting newAuth on
// its way into the TPM (see hierarchyAuthSession).
func (tpm *TPM2) hierarchyChangeAuth(hierarchy tpm2.TPMHandle, oldAuth, newAuth []byte) error {
	session, closer, err := tpm.hierarchyAuthSession(hierarchy, oldAuth, encryptIn)
	if err != nil {
		return err
	}
	defer tpm.closeSession(closer, "HierarchyChangeAuth")
	_, err = tpm2.HierarchyChangeAuth{
		AuthHandle: tpm2.AuthHandle{
			Handle: hierarchy,
			Auth:   session,
		},
		NewAuth: tpm2.TPM2BAuth{
			Buffer: newAuth,
		},
	}.Execute(tpm.transport)
	return err
}

// isTPMBadAuth reports whether err is a TPM_RC_BAD_AUTH failure -- the
// narrower, non-DA form; it must not widen to TPM_RC_AUTH_FAIL, which is
// isTPMAuthError's job (auth.go). Both share the isTPMResponseCode
// primitive, so both classify a real TPM's format-1 response the same,
// correct way, and differ only in which canonical code they compare against.
func isTPMBadAuth(err error) bool {
	return isTPMResponseCode(err, tpm2.TPMRCBadAuth,
		"TPM_RC_BAD_AUTH", "authorization failure without DA implications")
}

// releaseEKAttrsSecrets clears the password and hierarchy auth that
// EKAttributesFromConfig allocated for attrs.
func releaseEKAttrsSecrets(attrs *types.KeyAttributes) {
	if attrs.Password != nil {
		attrs.Password.Clear()
	}
	if attrs.TPMAttributes != nil && attrs.TPMAttributes.HierarchyAuth != nil {
		attrs.TPMAttributes.HierarchyAuth.Clear()
	}
}

// Retrieve the Endorsement Key Certificate. If the EK cert-handle is 0, the EK certificate
// is managed using an internal certificate store. If an EK cert-handle is defined, the
// certificate is retrieved from TPM NVRAM, falling back to checking both RSA and EC
// standard NV indices, then the certificate store.
//
// If every local lookup fails and EKConfig.CertDownload is true, a bounded HTTPS request
// is made to the manufacturer's EK certificate service as a last resort (see
// downloadEKCertFromManufacturer). CertDownload defaults to false: an air-gapped host
// never makes this outbound call, and EKCertificate returns ErrEndorsementCertNotFound as
// soon as the local lookups are exhausted.
func (tpm *TPM2) EKCertificate() (*x509.Certificate, error) {

	tpm.logger.Debug("retrieving EK certificate")

	policyDigest, err := tpm.PlatformPolicyDigest()
	if err != nil {
		return nil, err
	}
	ekAttrs, err := EKAttributesFromConfig(*tpm.config.EK, &policyDigest, tpm.config.IDevID)
	if err != nil {
		return nil, err
	}
	// The attributes only name the certificate; their password enclaves
	// would otherwise stay locked for every lookup.
	defer releaseEKAttrsSecrets(ekAttrs)

	if tpm.config.EK.CertHandle == 0 {
		if tpm.certStore == nil {
			return nil, ErrEndorsementCertNotFound
		}
		ekCert, err := tpm.certStore.Get(ekAttrs)
		if err != nil {
			if errors.Is(err, store.ErrCertNotFound) {
				return nil, ErrEndorsementCertNotFound
			}
			return nil, err
		}
		return ekCert, nil
	}

	// Try the index the write resolves for the configured EK key type
	// first, then the standard RSA and EC locations (avoiding duplicates).
	indicesToTry := []tpm2.TPMHandle{configuredEKCertIndex(*tpm.config.EK)}
	for _, fallback := range []tpm2.TPMHandle{
		tpm2.TPMHandle(ekCertIndexRSA2048),
		tpm2.TPMHandle(ekCertIndexECCP256),
	} {
		if !slices.Contains(indicesToTry, fallback) {
			indicesToTry = append(indicesToTry, fallback)
		}
	}

	// Try each NV index until we find a valid certificate
	var lastErr error
	for _, ekCertIndex := range indicesToTry {
		cert, err := tpm.readEKCertFromNV(ekCertIndex)
		if err == nil {
			return cert, nil
		}
		lastErr = err
		tpm.logger.Debug("EK certificate not found at index, trying next",
			slog.String("index", fmt.Sprintf("0x%08X", ekCertIndex)),
			slog.String("error", err.Error()))
	}

	// Try certificate store fallback
	if tpm.certStore != nil {
		tpm.logger.Debug("NVRAM read failed, trying certificate store fallback")
		if ekCert, certErr := tpm.certStore.Get(ekAttrs); certErr == nil {
			return ekCert, nil
		}
	}

	// As a last resort, and only when explicitly enabled (EKConfig.CertDownload),
	// try downloading from the manufacturer EK certificate service. An
	// air-gapped host leaves CertDownload false -- the default -- so this
	// branch, and the outbound HTTPS request it would otherwise make, is
	// never reached; the loop below falls straight through to the
	// ErrEndorsementCertNotFound return.
	if tpm.config.EK.CertDownload {
		cert, err := tpm.downloadEKCertFromManufacturer(indicesToTry[0])
		if err == nil {
			return cert, nil
		}
		lastErr = err
	}

	// If all attempts failed, surface the canonical "not found" sentinel
	// so callers can reliably detect a missing EK certificate with
	// errors.Is(err, ErrEndorsementCertNotFound), regardless of which
	// underlying fallback (NV RAM, certificate store, manufacturer
	// download) was attempted last. The last low-level error is wrapped
	// for diagnostics rather than returned bare, since a raw TPM RC (e.g.
	// TPM_RC_HANDLE from a NV index that was never defined) is an
	// implementation detail, not a distinct error condition callers
	// should need to match on.
	if lastErr != nil {
		return nil, &errs.Detail{Err: ErrEndorsementCertNotFound, Detail: fmt.Sprintf("%v", lastErr)}
	}
	return nil, ErrEndorsementCertNotFound
}

// readEKCertFromNV reads an EK certificate from the specified NV RAM index.
// Returns the parsed certificate or an error if the certificate cannot be read.
func (tpm *TPM2) readEKCertFromNV(ekCertIndex tpm2.TPMHandle) (*x509.Certificate, error) {
	// Step 1: Read NV public area to get Name and DataSize
	nvPub, err := tpm2.NVReadPublic{
		NVIndex: ekCertIndex,
	}.Execute(tpm.transport)
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to read NV public at 0x%08X", ekCertIndex), Err: err}
	}

	// Get the NV public contents
	nvPublic, err := nvPub.NVPublic.Contents()
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get NV public contents", Err: err}
	}

	// Check if the area is readable
	if nvPublic.DataSize == 0 {
		return nil, &errs.Message{Msg: fmt.Sprintf("NV area at 0x%08X has zero size", ekCertIndex)}
	}

	// Step 2: Read NV data in chunks (TPM has max buffer size, typically 1024 bytes)
	// Use the NV index's own handle for auth (authread attribute)
	const maxNVBufferSize = 512 // Conservative chunk size for compatibility
	totalSize := nvPublic.DataSize
	certData := make([]byte, 0, totalSize)

	for offset := uint16(0); offset < totalSize; {
		chunkSize := totalSize - offset
		if chunkSize > maxNVBufferSize {
			chunkSize = maxNVBufferSize
		}

		response, err := tpm2.NVRead{
			AuthHandle: tpm2.AuthHandle{
				Handle: ekCertIndex, // Use NV index handle for authread
				Name:   nvPub.NVName,
				Auth:   tpm2.PasswordAuth(nil),
			},
			NVIndex: tpm2.AuthHandle{
				Handle: ekCertIndex,
				Name:   nvPub.NVName,
				Auth:   tpm2.PasswordAuth(nil),
			},
			Size:   chunkSize,
			Offset: offset,
		}.Execute(tpm.transport)

		if err != nil {
			return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to read NV chunk at offset %d", offset), Err: err}
		}

		certData = append(certData, response.Data.Buffer...)
		offset += chunkSize
	}

	tpm.logger.Debug("read NVRAM EK certificate",
		slog.String("index", fmt.Sprintf("0x%08X", ekCertIndex)),
		slog.Int("size", len(certData)))

	// Try to parse as PEM first, then DER
	cert, err := store.DecodePEM(certData)
	if err != nil {
		tpm.logger.Debug("not PEM encoded, trying DER", slog.String("error", err.Error()))
		return x509.ParseCertificate(certData)
	}

	return x509.ParseCertificate(cert.Bytes)
}

// EKCertificateRSA returns the RSA EK certificate from NV RAM at index 0x01C00002.
func (tpm *TPM2) EKCertificateRSA() (*x509.Certificate, error) {
	return tpm.readEKCertFromNV(tpm2.TPMHandle(ekCertIndexRSA2048))
}

// EKCertificateEC returns the EC EK certificate from NV RAM at index 0x01C0000A.
func (tpm *TPM2) EKCertificateEC() (*x509.Certificate, error) {
	return tpm.readEKCertFromNV(tpm2.TPMHandle(ekCertIndexECCP256))
}

// Signs the requested data using the key attributes
// provided by SignerOpts. Supports RSA and ECDSA.
//
// A key at a persistent handle whose TPMAttributes carry a Name signs only
// while the object at the handle has that Name.
func (tpm *TPM2) Sign(
	rand io.Reader,
	digest []byte,
	opts crypto.SignerOpts) (signature []byte, err error) {

	ksSignerOpts, ok := opts.(*store.SignerOpts)
	if !ok {
		return nil, store.ErrInvalidSignerOpts
	}

	var session tpm2.Session
	var closer func() error

	keyAttrs := ksSignerOpts.KeyAttributes

	// Default to the platform backend
	backend := tpm.backend

	// Use backend provided by signer opts
	if ksSignerOpts.Backend != nil {
		backend = ksSignerOpts.Backend
	}

	keyAttrs, end, err := tpm.lockForKey(keyAttrs)
	if err != nil {
		return nil, err
	}
	defer end()

	// Create parent session to load the key
	session, closer, err = tpm.createSessionLocked(keyAttrs)
	if err != nil {
		if closer != nil {
			if err := closer(); err != nil {
				tpm.logger.Error("failed to close session", slog.String("error", err.Error()))
			}
		}
		return nil, err
	}
	defer func() {
		if err := closer(); err != nil {
			tpm.logger.Error("failed to close session", slog.String("error", err.Error()))
		}
	}()

	var handle tpm2.TPMHandle

	// signAuth is the authorization the TPM2_Sign command runs under. Each
	// branch below answers it for the key shape it handles; a branch that
	// leaves it nil gets the key session created for a stored key pair.
	var signAuth tpm2.Session

	// signedName is the Name the object at a persistent handle must have for
	// it to sign. It is empty when the caller expects none.
	var signedName tpm2.TPM2BName

	validation := tpm2.TPMTTKHashCheck{
		Tag: tpm2.TPMSTHashCheck,
	}

	// Only an attestation key takes the ticketed path.
	//
	// A restricted signing key may sign nothing but a digest the TPM itself
	// produced, so signing external data with one means hashing it inside the
	// TPM first and presenting the TPMT_TK_HASHCHECK that TPM2_Hash returns
	// (TCG TPM 2.0 Library Part 3, section 12.1). That is correct for the IAK,
	// the AK and the LAK, which TCG "TPM 2.0 Keys for Device Identity and
	// Attestation" v1.10 r9 defines as Restricted.
	//
	// The IDevID key is the deliberate opposite: the same document creates it
	// Unrestricted precisely so a device can sign arbitrary data -- a TLS
	// CertificateVerify above all -- with its device identity, and marks the
	// two classes differently in their certificates (tcg-cap-verifiedTPMFixed
	// versus tcg-cap-verifiedTPMRestricted) "to prevent the possibility of
	// spoofing." This package agrees everywhere else: the IDevID templates in
	// types.go leave Restricted CLEAR, and VerifyTCG_CSR_IDevID rejects an
	// enrolling IDevID whose public area says otherwise.
	//
	// Routing the IDevID through the restricted case hashed the caller's digest
	// a second time, so the signature was over H(digest) and could not be
	// verified by anyone computing over digest. The IDevID case signs the
	// caller's digest directly, like any other unrestricted key.
	switch keyAttrs.KeyType {

	case types.KeyTypeAttestation, types.KeyTypeLAK:

		hashed, validationDigest, err := tpm.hashLocked(keyAttrs, digest)
		if err != nil {
			tpm.logger.Error("failed to hash data for restricted signing key",
				slog.String("error", err.Error()),
				slog.String("cn", keyAttrs.CN))
			return nil, err
		}

		// TPM2_Hash answers with a NULL ticket -- an empty digest under the
		// NULL hierarchy -- when the data it hashed begins with
		// TPM_GENERATED_VALUE, which is how the TPM refuses to certify data
		// shaped like its own attestation structures as safe for a restricted
		// key (TCG TPM 2.0 Library Part 3, section 16.1). Sending that on as
		// though it were an endorsement-hierarchy ticket asks the TPM to
		// validate a ticket it never issued, and it answers TPM_RC_TICKET
		// naming a command parameter. Refuse here instead, saying what the TPM
		// declined to do.
		if len(validationDigest) == 0 {
			tpm.logger.Error("TPM refused to certify the data as safe for a restricted signing key",
				slog.String("cn", keyAttrs.CN))
			return nil, ErrRestrictedSignRefused
		}

		// The ticket vouches for the digest the TPM computed, so that digest
		// is what gets signed.
		digest = hashed

		// TPMT_TK_HASHCHECK -- This ticket is used to indicate that
		// a digest of external data is safe to sign using a restricted
		// signing key. A restricted signing key may only sign a digest
		// that was produced by the TPM. If the digest was produced from
		// externally provided data, there needs to be an indication that the
		// data did not start with the same first octets as are used for data
		// that is generated within the TPM. This prevents "forgeries" of
		// attestation data. This ticket is used to provide the evidence that
		// the data used in the digest was checked by the TPM and is safe to
		// sign. Assuming that the external data is "safe", this type of ticket
		// is produced by TPM2_Hash() or TPM2_SequenceComplete() and used by
		// TPM2_Sign().
		validation = tpm2.TPMTTKHashCheck{
			Hierarchy: tpm2.TPMRHEndorsement,
			Digest: tpm2.TPM2BDigest{
				Buffer: validationDigest,
			},
			Tag: tpm2.TPMSTHashCheck,
		}

		handle, signedName = keyAttrs.TPMAttributes.Handle, keyAttrs.TPMAttributes.Name

		pub, err := tpm2.ReadPublic{
			ObjectHandle: handle,
		}.Execute(tpm.Transport())
		if err != nil {
			tpm.logger.Error("failed to read public key", slog.String("error", err.Error()))
			return nil, err
		}

		outPub, err := pub.OutPublic.Contents()
		if err != nil {
			tpm.logger.Error("failed to get public contents", slog.String("error", err.Error()))
			return nil, err
		}

		// An ECC attestation key signs on the common ECDSA path below,
		// under the ticket just obtained and the same empty authorization.
		if outPub.Type == tpm2.TPMAlgECC {
			signAuth = tpm2.PasswordAuth(nil)
			break
		}

		rsaDetails, err := outPub.Parameters.RSADetail()
		if err != nil {
			tpm.logger.Error("failed to get RSA details", slog.String("error", err.Error()))
			return nil, err
		}

		// An attestation or IDevID key is RSA here, and TPM2_Sign builds the
		// PKCS#1 v1.5 DigestInfo for it, so the digest algorithm has to be
		// named. These keys are restricted and therefore always name a scheme
		// of their own, which the resolution below both honours and enforces.
		// See rsaSchemeHash and rsaSignScheme.
		algo, err := rsaSchemeHash(requestedSignHash(opts), rsaDetails.Scheme, len(digest))
		if err != nil {
			tpm.logger.Error("failed to resolve signature scheme hash",
				slog.String("error", err.Error()),
				slog.String("hash", requestedSignHash(opts).String()))
			return nil, err
		}

		schemeAlg, err := rsaSignScheme(rsaDetails.Scheme, isPSSRequest(keyAttrs, ksSignerOpts))
		if err != nil {
			tpm.logger.Error("failed to resolve signature scheme",
				slog.String("error", err.Error()),
				slog.String("cn", keyAttrs.CN))
			return nil, err
		}

		signSessions, closeSignSessions, err := tpm.nameSessions(handle, pub.Name, signedName)
		if err != nil {
			return nil, err
		}
		defer tpm.closeSession(closeSignSessions, "signing key name")

		signResponse, err := tpm2.Sign{
			KeyHandle: tpm2.AuthHandle{
				Handle: handle,
				Name:   pub.Name,
				Auth:   tpm2.PasswordAuth(nil),
			},
			Digest: tpm2.TPM2BDigest{
				Buffer: digest,
			},
			InScheme: tpm2.TPMTSigScheme{
				Scheme: schemeAlg,
				Details: tpm2.NewTPMUSigScheme(
					schemeAlg, &tpm2.TPMSSchemeHash{
						HashAlg: algo,
					}),
			},
			Validation: validation,
		}.Execute(tpm.transport, signSessions...)
		if err != nil {
			return nil, err
		}

		// The signature is unpacked as the shape that was asked of the TPM,
		// which is the only shape it can be.
		var rsaSig *tpm2.TPMSSignatureRSA
		if schemeAlg == tpm2.TPMAlgRSAPSS {
			rsaSig, err = signResponse.Signature.Signature.RSAPSS()
			if err != nil {
				return nil, err
			}
		} else {
			rsaSig, err = signResponse.Signature.Signature.RSASSA()
			if err != nil {
				return nil, err
			}
		}
		return rsaSig.Sig.Buffer, nil

	case types.KeyTypeIDevID:

		// An IDevID (or LDevID) is a primary key made persistent by
		// CreateIDevID, so there is no key pair to load: it is addressed by the
		// persistent handle its configuration names, or by the one PersistKey
		// kept it at, which wins as for any other key. Everything after this
		// point -- the scheme resolution, the NULL hash-check ticket already in
		// validation, the signature unpacking -- is the ordinary unrestricted
		// signing path, which is exactly what an unrestricted key needs.
		if keyAttrs.TPMAttributes == nil {
			return nil, ErrInvalidKeyAttributes
		}
		handle, signedName = devidHandle(keyAttrs.TPMAttributes), keyAttrs.TPMAttributes.Name

		// signAuth is left nil on purpose: the USER role of an IDevID is
		// answered by createKeySession below, which presents the authValue
		// when one is set and otherwise, for a platform-bound IDevID, the
		// delegated session through the key's Policy NV Index (TCG "TPM 2.0
		// Keys for Device Identity and Attestation" v1.00 r12, sections 7.2.4
		// and 7.3). Choosing here would duplicate that rule.

	default:

		// A key kept at a persistent handle (PersistKey) is already resident
		// in the TPM: it is addressed by that handle, never loaded from blobs
		// and never flushed, so it still signs after its blobs are gone.
		if keyAttrs.TPMAttributes != nil && keyAttrs.TPMAttributes.PersistentHandle != 0 {
			handle = keyAttrs.TPMAttributes.PersistentHandle
			signedName = keyAttrs.TPMAttributes.Name
			break
		}

		// Load the keyed hash from saved context file and priv, pub keys
		key, err := tpm.loadKeyPairLocked(keyAttrs, &session, backend)
		if err != nil {
			tpm.logger.Error("failed to load key pair", slog.String("error", err.Error()))
			return nil, err
		}
		defer tpm.Flush(key.ObjectHandle)
		handle = key.ObjectHandle
	}

	pub, err := tpm2.ReadPublic{
		ObjectHandle: handle,
	}.Execute(tpm.Transport())
	if err != nil {
		tpm.logger.Error("failed to read public key", slog.String("error", err.Error()))
		return nil, err
	}

	signSessions, closeSignSessions, err := tpm.nameSessions(handle, pub.Name, signedName)
	if err != nil {
		return nil, err
	}
	defer tpm.closeSession(closeSignSessions, "signing key name")

	outPub, err := pub.OutPublic.Contents()
	if err != nil {
		tpm.logger.Error("failed to get public contents", slog.String("error", err.Error()))
		return nil, err
	}

	// The hash algorithm for the TPMT_SIG_SCHEME is resolved inside each key
	// type's branch below. It cannot be resolved here because hash "NONE"
	// (crypto.Hash(0) -- the caller has already produced the digest) has a
	// different answer per key type: for ECDSA it is the key's own scheme hash,
	// which the TPM requires inScheme to match, while for RSA it cannot be
	// honoured at all. See eccSchemeHash and rsaSchemeHash.
	requestedHash := requestedSignHash(opts)

	// Create key session to sign with, unless the branch above already answered
	// the authorization. The key's own authPolicy selects it (objectSession).
	// The backend is threaded through so the key's platform policy pin is read
	// from the same store its blobs came from, which is what lets a
	// PIN-carrying signing key still sign after the platform measurements
	// change.
	if signAuth == nil {
		session2, closer2, err2 := tpm.objectSession(keyAttrs, backend, handle)
		if err2 != nil {
			tpm.logger.Error("failed to create key session", slog.String("error", err2.Error()))
			return nil, err2
		}
		defer func() {
			if err := closer2(); err != nil {
				tpm.logger.Error("failed to close session", slog.String("error", err.Error()))
			}
		}()
		signAuth = session2
	}

	if outPub.Type == tpm2.TPMAlgRSA { //nolint:staticcheck // QF1003: if-else preferred over switch

		rsaDetails, err := outPub.Parameters.RSADetail()
		if err != nil {
			tpm.logger.Error("failed to get RSA details", slog.String("error", err.Error()))
			return nil, err
		}

		algo, err := rsaSchemeHash(requestedHash, rsaDetails.Scheme, len(digest))
		if err != nil {
			tpm.logger.Error("failed to resolve RSA signature scheme hash",
				slog.String("error", err.Error()),
				slog.String("cn", keyAttrs.CN),
				slog.String("hash", requestedHash.String()))
			return nil, err
		}

		// The padding scheme comes from the key when the key fixes one, and
		// from the request when it does not. A key created with TPM_ALG_NULL
		// can produce both PKCS#1 v1.5 and PSS signatures, which is what lets
		// one RSA key serve a certificate signed v1.5 and a TLS 1.3 handshake
		// that requires PSS.
		schemeAlg, err := rsaSignScheme(rsaDetails.Scheme, isPSSRequest(keyAttrs, ksSignerOpts))
		if err != nil {
			tpm.logger.Error("failed to resolve RSA signature scheme",
				slog.String("error", err.Error()),
				slog.String("cn", keyAttrs.CN))
			return nil, err
		}

		signResponse, err := tpm2.Sign{
			KeyHandle: tpm2.AuthHandle{
				Handle: handle,
				Name:   pub.Name,
				Auth:   signAuth,
			},
			Digest: tpm2.TPM2BDigest{
				Buffer: digest,
			},
			InScheme: tpm2.TPMTSigScheme{
				Scheme: schemeAlg,
				Details: tpm2.NewTPMUSigScheme(
					schemeAlg, &tpm2.TPMSSchemeHash{
						HashAlg: algo,
					}),
			},
			Validation: validation,
		}.Execute(tpm.transport, signSessions...)
		if err != nil {
			tpm.logger.Error("failed to sign with RSA", slog.String("error", err.Error()))
			return nil, err
		}

		var rsaSig *tpm2.TPMSSignatureRSA
		if schemeAlg == tpm2.TPMAlgRSAPSS {

			rsaSig, err = signResponse.Signature.Signature.RSAPSS()
			if err != nil {
				return nil, err
			}

			pubKey, err := tpm.parsePublicKeyLocked(pub.OutPublic.Bytes())
			if err != nil {
				return nil, err
			}

			// The salt-length check below is performed under the digest the
			// caller actually asked for. It used to be hardcoded to SHA-256,
			// which made every PSS signature over a SHA-384 or SHA-512 digest
			// fail this check rather than the TPM's.
			err = rsa.VerifyPSS(
				pubKey.(*rsa.PublicKey),
				requestedHash,
				digest,
				rsaSig.Sig.Buffer,
				&rsa.PSSOptions{
					SaltLength: rsa.PSSSaltLengthEqualsHash,
					Hash:       requestedHash,
				})
			if err != nil {
				return nil, err
			}
			fips140_2, err := tpm.IsFIPS140_2()
			if err != nil {
				return nil, err
			}
			if !fips140_2 {
				// TPM's that aren't FIPS 140-2 compliant don't sign
				// RSA-PSS using a salt length the same size as the
				// hash length, which is incompatible with TLS v1.3
				// and non-compliant with FIPS 140-2.
				//
				// The Golang crypto/rsa/pss.go doesn't expose a public
				// API to perform PSS padding, so punting on synthesizing
				// the functionality on behalf of incompatible TPMs for now.
				return nil, ErrRSAPSSNotSupported
			}

		} else {
			rsaSig, err = signResponse.Signature.Signature.RSASSA()
			if err != nil {
				return nil, err
			}
		}
		return rsaSig.Sig.Buffer, nil

	} else if outPub.Type == tpm2.TPMAlgECC {

		eccDetails, err := outPub.Parameters.ECCDetail()
		if err != nil {
			tpm.logger.Error("failed to get ECC details", slog.String("error", err.Error()))
			return nil, err
		}

		algo, err := eccSchemeHash(requestedHash, eccDetails.Scheme, len(digest))
		if err != nil {
			tpm.logger.Error("failed to resolve ECDSA signature scheme hash",
				slog.String("error", err.Error()),
				slog.String("cn", keyAttrs.CN),
				slog.String("hash", requestedHash.String()))
			return nil, err
		}

		signResponse, err := tpm2.Sign{
			KeyHandle: tpm2.AuthHandle{
				Handle: handle,
				Name:   pub.Name,
				Auth:   signAuth,
			},
			Digest: tpm2.TPM2BDigest{
				Buffer: digest,
			},
			InScheme: tpm2.TPMTSigScheme{
				Scheme: tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUSigScheme(
					tpm2.TPMAlgECDSA,
					&tpm2.TPMSSchemeHash{
						HashAlg: algo,
					},
				),
			},
			Validation: validation,
		}.Execute(tpm.Transport(), signSessions...)
		if err != nil {
			return nil, err
		}

		sig, err := signResponse.Signature.Signature.ECDSA()
		if err != nil {
			return nil, err
		}

		r := big.NewInt(0).SetBytes(sig.SignatureR.Buffer)
		s := big.NewInt(0).SetBytes(sig.SignatureS.Buffer)
		asn1Struct := struct{ R, S *big.Int }{r, s}
		return asn1.Marshal(asn1Struct)
	}

	return nil, store.ErrUnsupportedKeyAlgorithm
}

// nameSessions returns the extra sessions with which TPM2_Sign signs only with
// the key named want, and their closer. held is the Name just read at handle;
// another Name is ErrInvalidHandle. An empty want expects no Name and gets no
// session.
//
// A persistent handle names a place, and another process can put another key
// there at any time, also after held was read. The HMAC of the session covers
// the Name of the key (TCG TPM 2.0 Part 1, cpHash), so the TPM refuses the
// command when the object at the handle has another. The key's own
// authorization does not do that when it is an empty password.
func (tpm *TPM2) nameSessions(handle tpm2.TPMHandle, held, want tpm2.TPM2BName) ([]tpm2.Session, func() error, error) {
	if len(want.Buffer) == 0 {
		return nil, noopCloser, nil
	}
	if !bytes.Equal(held.Buffer, want.Buffer) {
		return nil, noopCloser, &errs.Detail{Err: ErrInvalidHandle, Detail: fmt.Sprintf("0x%08x holds another object than the key asked for", uint32(handle))}
	}
	session, closer, err := tpm.encryptionSession(encryptIn)
	if err != nil {
		return nil, noopCloser, err
	}
	return []tpm2.Session{session}, closer, nil
}

// Performs a TPM2_Hash on the requested data. If the length is greater
// than 1024 bytes, the data is hashed using HashSequence commands.
func (tpm *TPM2) Hash(
	keyAttrs *types.KeyAttributes,
	data []byte) ([]byte, []byte, error) {

	defer tpm.lockSessions()()
	return tpm.hashLocked(keyAttrs, data)
}

// hashLocked is Hash for a caller that holds the operation lock.
func (tpm *TPM2) hashLocked(
	keyAttrs *types.KeyAttributes,
	data []byte) ([]byte, []byte, error) {

	if keyAttrs == nil || keyAttrs.TPMAttributes == nil {
		return nil, nil, ErrInvalidKeyAttributes
	}

	if len(data) > 1024 {
		return tpm.hashSequenceLocked(keyAttrs, data)
	}
	h, err := tpm2.Hash{
		Hierarchy: tpm2.TPMRHEndorsement,
		HashAlg:   keyAttrs.TPMAttributes.HashAlg,
		Data: tpm2.TPM2BMaxBuffer{
			Buffer: data,
		},
	}.Execute(tpm.transport)
	if err != nil {
		return nil, nil, err
	}
	return h.OutHash.Buffer, h.Validation.Digest.Buffer, nil
}

// Performs a hash sequence using TPM2_HashSequenceStart,
// TPM2_SequenceUpdate, TPM2_SequenceComplete, producing a TPM_RH_ENDORSEMENT
// hash-check ticket.
//
// The sequence object is ephemeral and private to this call, so it is created
// with an empty authValue. It used to take the hierarchy authorization -- the
// SO PIN -- which then crossed the TPM bus in the clear on every command of
// the sequence, for nothing: the ticket's hierarchy parameter needs no
// authorization (TCG TPM 2.0 Part 3, section 17.5). go-tpm cannot put a
// session on TPM2_HashSequenceStart (its response handle is not tagged, so a
// response with an authorization area is misparsed), so encrypting a secret
// auth value was not an option either.
func (tpm *TPM2) HashSequence(
	keyAttrs *types.KeyAttributes,
	data []byte) ([]byte, []byte, error) {

	defer tpm.lockSessions()()
	return tpm.hashSequenceLocked(keyAttrs, data)
}

// hashSequenceLocked is HashSequence for a caller that holds the operation
// lock: the sequence takes an object slot until it completes.
func (tpm *TPM2) hashSequenceLocked(
	keyAttrs *types.KeyAttributes,
	data []byte) ([]byte, []byte, error) {

	var err error
	var maxDigestBuffer = 1024

	hashSequenceStart := tpm2.HashSequenceStart{
		HashAlg: keyAttrs.TPMAttributes.HashAlg,
	}
	rspHSS, err := hashSequenceStart.Execute(tpm.transport)
	if err != nil {
		return nil, nil, err
	}

	// TPM2_HashSequenceStart allocates an object slot to hold the sequence
	// context (TCG TPM 2.0 Library Part 3, section 17.3). TPM2_SequenceComplete
	// releases that slot, but only when it succeeds -- so a failure in any
	// TPM2_SequenceUpdate, or in TPM2_SequenceComplete itself, strands the slot
	// for the life of the connection. Signing an attestation payload larger than
	// one TPM2B_MAX_BUFFER is what reaches this path, and a handful of failures
	// there is enough to exhaust a real TPM's object memory.
	sequenceCompleted := false
	defer func() {
		if !sequenceCompleted {
			tpm.Flush(rspHSS.SequenceHandle)
		}
	}()

	authHandle := tpm2.AuthHandle{
		Handle: rspHSS.SequenceHandle,
		Name:   tpm2.HandleName(rspHSS.SequenceHandle),
		Auth:   tpm2.PasswordAuth(nil),
	}

	for len(data) > maxDigestBuffer {
		sequenceUpdate := tpm2.SequenceUpdate{
			SequenceHandle: authHandle,
			Buffer: tpm2.TPM2BMaxBuffer{
				Buffer: data[:maxDigestBuffer],
			},
		}
		_, err = sequenceUpdate.Execute(tpm.transport)
		if err != nil {
			return nil, nil, err
		}

		data = data[maxDigestBuffer:]
	}

	sequenceComplete := tpm2.SequenceComplete{
		SequenceHandle: authHandle,
		Buffer: tpm2.TPM2BMaxBuffer{
			Buffer: data,
		},
		Hierarchy: tpm2.TPMRHEndorsement,
	}

	rspSC, err := sequenceComplete.Execute(tpm.transport)
	if err != nil {
		return nil, nil, err
	}
	sequenceCompleted = true
	digest := rspSC.Result.Buffer

	return digest, rspSC.Validation.Digest.Buffer, nil
}

// Performs a sequential hash on the provided data using the
// hash algorithm and authorization defined by akAttrs. This
// operation uses the Handle, HashAlg, Name, SignatureAlgorithm
// and Password provided by akAttrs.
func (tpm *TPM2) SignValidate(
	keyAttrs *types.KeyAttributes,
	digest, validationDigest []byte) ([]byte, error) {

	if keyAttrs == nil {
		return nil, ErrInvalidKeyAttributes
	}

	var akAuth []byte

	if keyAttrs.Password != nil {
		akAuth = keyAttrs.Password.Bytes()
	}
	defer tpm.lockSessions()()
	akSession, closeAKSession, err := tpm.objectAuthSession(akAuth, encryptNone)
	if err != nil {
		return nil, err
	}
	defer tpm.closeSession(closeAKSession, "SignValidate")

	// Sign the digest
	var hashSig []byte
	if keyAttrs.TPMAttributes == nil || keyAttrs.TPMAttributes.Public.Type == 0 {
		return nil, ErrSignValidatePublicRequired
	}
	if keyAttrs.TPMAttributes.HashAlg == 0 {
		return nil, ErrSignValidateHashAlgRequired
	}
	public := keyAttrs.TPMAttributes.Public
	if public.Type == tpm2.TPMAlgRSA { //nolint:staticcheck // QF1003: if-else preferred over switch

		rsaDetails, err := public.Parameters.RSADetail()
		if err != nil {
			tpm.logger.Error("failed to get RSA details", slog.String("error", err.Error()))
			return nil, err
		}

		// The padding scheme comes from the key when the key fixes one, and
		// from the key's configured signature algorithm when it does not.
		// Copying the key's scheme field into inScheme verbatim was wrong for
		// exactly one shape, and it is the shape TCG "TPM 2.0 Keys for Device
		// Identity and Attestation" v1.00 r12, Template H-1 requires of an
		// IDevID: a key whose scheme is TPM_ALG_NULL names no scheme to copy,
		// and TPM2_Sign refuses a TPM_ALG_NULL inScheme on such a key with
		// TPM_RC_SCHEME -- for a key that constrains nothing, the command has
		// to say what to sign with (TCG TPM 2.0 Library Part 3, section 12.1).
		// rsaSignScheme is the same resolution the crypto.Signer path uses.
		schemeAlg, err := rsaSignScheme(rsaDetails.Scheme, store.IsRSAPSS(keyAttrs.SignatureAlgorithm))
		if err != nil {
			tpm.logger.Error("failed to resolve RSA signature scheme",
				slog.String("error", err.Error()),
				slog.String("cn", keyAttrs.CN))
			return nil, err
		}

		signResponse, err := tpm2.Sign{
			KeyHandle: tpm2.AuthHandle{
				Handle: keyAttrs.TPMAttributes.Handle,
				Name:   keyAttrs.TPMAttributes.Name,
				Auth:   akSession,
			},
			Digest: tpm2.TPM2BDigest{
				Buffer: digest,
			},
			InScheme: tpm2.TPMTSigScheme{
				Scheme: schemeAlg,
				Details: tpm2.NewTPMUSigScheme(
					schemeAlg, &tpm2.TPMSSchemeHash{
						HashAlg: keyAttrs.TPMAttributes.HashAlg,
					}),
			},
			Validation: tpm2.TPMTTKHashCheck{
				Hierarchy: tpm2.TPMRHEndorsement,
				Digest: tpm2.TPM2BDigest{
					Buffer: validationDigest,
				},
				Tag: tpm2.TPMSTHashCheck,
			},
		}.Execute(tpm.transport)
		if err != nil {
			tpm.logger.Error("failed to sign with RSA", slog.String("error", err.Error()))
			return nil, err
		}

		// The signature is unpacked as the shape that was asked of the TPM,
		// which is the only shape it can be. Deriving the two separately is
		// how a signature gets requested as one shape and read as another.
		var rsaSig *tpm2.TPMSSignatureRSA
		if schemeAlg == tpm2.TPMAlgRSAPSS {
			rsaSig, err = signResponse.Signature.Signature.RSAPSS()
			if err != nil {
				return nil, err
			}
		} else {
			rsaSig, err = signResponse.Signature.Signature.RSASSA()
			if err != nil {
				return nil, err
			}

		}
		hashSig = rsaSig.Sig.Buffer

	} else if public.Type == tpm2.TPMAlgECC {

		signResponse, err := tpm2.Sign{
			KeyHandle: tpm2.AuthHandle{
				Handle: keyAttrs.TPMAttributes.Handle,
				Name:   keyAttrs.TPMAttributes.Name,
				Auth:   akSession,
			},
			Digest: tpm2.TPM2BDigest{
				Buffer: digest,
			},
			InScheme: tpm2.TPMTSigScheme{
				Scheme: tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUSigScheme(
					tpm2.TPMAlgECDSA,
					&tpm2.TPMSSchemeHash{
						HashAlg: keyAttrs.TPMAttributes.HashAlg,
					},
				),
			},
			Validation: tpm2.TPMTTKHashCheck{
				Hierarchy: tpm2.TPMRHEndorsement,
				Digest: tpm2.TPM2BDigest{
					Buffer: validationDigest,
				},
				Tag: tpm2.TPMSTHashCheck,
			},
		}.Execute(tpm.transport)
		if err != nil {
			return nil, err
		}

		sig, err := signResponse.Signature.Signature.ECDSA()
		if err != nil {
			return nil, err
		}

		r := big.NewInt(0).SetBytes(sig.SignatureR.Buffer)
		s := big.NewInt(0).SetBytes(sig.SignatureS.Buffer)
		asn1Struct := struct{ R, S *big.Int }{r, s}

		asn1Sig, err := asn1.Marshal(asn1Struct)
		if err != nil {
			return nil, err
		}
		hashSig = asn1Sig
	}

	return hashSig, nil
}

// Retrieves the raw event log from /sys/kernel/security/tpm*/binary_bios_measurements
func (tpm *TPM2) EventLog() ([]byte, error) {
	measurementLogPath := fmt.Sprintf(
		binaryMeasurementsFileNameTemplate,
		tpm.tpmDeviceName())
	cleanPath := filepath.Clean(measurementLogPath)
	if !filepath.IsAbs(cleanPath) {
		return nil, &errs.Message{Msg: fmt.Sprintf("measurement log path must be absolute: %s", measurementLogPath)}
	}
	bytes, err := os.ReadFile(cleanPath)
	if err != nil {
		// Log at debug level - this is expected in simulator environments
		// where binary_bios_measurements doesn't exist
		tpm.logger.Debug("failed to read event log", slog.String("error", err.Error()))
		return nil, err
	}
	return bytes, nil
}

// Returns a parsed event log from /sys/kernel/security/tpm*/binary_bios_measurements
func (tpm *TPM2) ParsedEventLog() ([]Event, error) {
	measurementLogPath := fmt.Sprintf(
		binaryMeasurementsFileNameTemplate,
		tpm.tpmDeviceName())
	return ParseEventLog(measurementLogPath)
}

// Returns the name and public area for the provided handle
func (tpm *TPM2) ReadHandle(handle tpm2.TPMHandle) (tpm2.TPM2BName, tpm2.TPMTPublic, error) {
	ek, err := tpm2.ReadPublic{
		ObjectHandle: handle,
	}.Execute(tpm.transport)
	if err != nil {
		return tpm2.TPM2BName{}, tpm2.TPMTPublic{}, err
	}
	pub, err := ek.OutPublic.Contents()
	if err != nil {
		return tpm2.TPM2BName{}, tpm2.TPMTPublic{}, err
	}
	return ek.Name, *pub, nil
}

// Reads Platform Configuration Register (PCR) values across all
// supported banks with the corresponding PCR ID. This method supports SHA1,
// SHA256, SHA386, and SHA512. If one of the banks are not supported, the
// function stops processing and returns the banks that were successfully
// parsed without an error. Any other read failure returns ErrPCRRead.
func (tpm *TPM2) ReadPCRs(pcrList []uint) ([]PCRBank, error) {

	tpm.logger.Debug("reading PCR values across all supported banks")

	banks := make([]PCRBank, 0)

	// Ordered, not a map. Ranging over a map randomizes the order of the
	// returned banks on every call, so any caller indexing the result --
	// banks[0] to mean "the SHA-1 bank", say -- reads a different bank run to
	// run. That already cost this package a disabled test whose failure was
	// misattributed to test isolation. Callers should still match on
	// PCRBank.Algorithm, but the order is now at least stable and predictable.
	supportedBanks := []struct {
		name string
		algo tpm2.TPMAlgID
	}{
		{"SHA1", tpm2.TPMAlgSHA1},
		{"SHA256", tpm2.TPMAlgSHA256},
		{"SHA384", tpm2.TPMAlgSHA384},
		{"SHA512", tpm2.TPMAlgSHA512},
	}

	for _, supported := range supportedBanks {
		name, algo := supported.name, supported.algo

		tpm.logger.Debug(name)

		bank := PCRBank{
			Algorithm: name,
			PCRs:      make([]PCR, 0),
		}
		bankUnsupported := false
		for _, pcr := range pcrList {
			if pcr > maxPCRIndex {
				tpm.logger.Error("invalid PCR index",
					slog.String("bank", strings.ToLower(name)),
					slog.Uint64("pcr", uint64(pcr)))
				return nil, ErrInvalidPCRIndex
			}
			pcrRead := tpm2.PCRRead{
				PCRSelectionIn: tpm2.TPMLPCRSelection{
					PCRSelections: []tpm2.TPMSPCRSelection{
						{
							Hash:      algo,
							PCRSelect: tpm2.PCClientCompatible.PCRs(pcr),
						},
					},
				},
			}
			response, err := pcrRead.Execute(tpm.transport)
			if err != nil {
				errMsg := err.Error()
				if strings.Contains(errMsg, ErrHashAlgorithmNotSupported.Error()) ||
					strings.Contains(errMsg, "hash algorithm not supported or not appropriate") {
					tpm.logger.Warn("PCR bank not supported, skipping",
						slog.String("bank", name),
						slog.String("error", errMsg))
					bankUnsupported = true
					break
				}
				// Only an unsupported bank may be skipped. Any other failure
				// would drop a bank the TPM has from the reported PCR state.
				tpm.logger.Error("error reading PCR",
					slog.String("bank", name),
					slog.Uint64("pcr", uint64(pcr)),
					slog.String("error", errMsg))
				return nil, &errs.Joined{Lead: ErrPCRRead, Detail: fmt.Sprintf("%s bank, PCR %d", name, pcr), Cause: err}
			}
			if response == nil {
				continue
			}
			if len(response.PCRValues.Digests) == 0 {
				continue
			}
			buf := response.PCRValues.Digests[0].Buffer
			bank.PCRs = append(bank.PCRs, PCR{
				ID:    int32(pcr), // Use actual PCR index, not iteration index
				Value: buf,        // Store raw bytes, not double-encoded
			})
			tpm.logger.Debug("PCR value",
				slog.Int("pcr", int(pcr)),
				slog.String("value", fmt.Sprintf("%x", buf)))
		}
		if !bankUnsupported && len(bank.PCRs) > 0 {
			banks = append(banks, bank)
		}
	}

	return banks, nil
}

// Flushes a handle from TPM memory
func (tpm *TPM2) Flush(handle tpm2.TPMHandle) {
	tpm.logger.Debug("flushing handle", slog.String("handle", fmt.Sprintf("0x%x", handle)))
	_, err := tpm2.FlushContext{FlushHandle: handle}.Execute(tpm.transport)
	if err != nil {
		tpm.logger.Error("failed to flush handle", slog.String("error", err.Error()))
	}
}

// ekCertServiceURL builds the manufacturer EK certificate service URL for
// the supplied EK public key: base, with the URL-safe base64 SHA-256 digest
// of the key's modulus and public exponent appended, per the convention
// documented for EKConfig.CertDownloadURL. base is normally
// intelEKCertServiceURL; the caller supplies EKConfig.CertDownloadURL
// instead when it is set.
//
// Thanks, Google:
// https://github.com/google/go-attestation/blob/master/attest/tpm.go#L263
func ekCertServiceURL(base string, ekPub *rsa.PublicKey) string {
	pubHash := sha256.New()
	pubHash.Write(ekPub.N.Bytes())
	pubHash.Write([]byte{0x1, 0x00, 0x01})

	return base + url.QueryEscape(base64.URLEncoding.EncodeToString(pubHash.Sum(nil)))
}

// intelEKURL builds the compiled-in Intel EK certificate service URL for the
// supplied EK public key: the base ekCertServiceURL uses when
// EKConfig.CertDownloadURL is unset.
func intelEKURL(ekPub *rsa.PublicKey) string {
	return ekCertServiceURL(intelEKCertServiceURL, ekPub)
}

// downloadEKCertFromManufacturer downloads the EK certificate from the
// manufacturer's EK certificate service over a bounded HTTPS request. It is
// reached only when EKConfig.CertDownload is true -- EKCertificate is the
// sole caller, and it gates on that field before calling this method -- so
// an air-gapped host with the default configuration never invokes it.
func (tpm *TPM2) downloadEKCertFromManufacturer(ekCertIndex tpm2.TPMHandle) (*x509.Certificate, error) {

	attrs, err := tpm.KeyAttributes(tpm2.TPMHandle(ekIndex))
	if err != nil {
		return nil, err
	}

	ekPub := attrs.TPMAttributes.Public

	if ekPub.Type != tpm2.TPMAlgRSA {
		return nil, ErrECCEKCertUnsupported
	}

	rsaDetail, err := ekPub.Parameters.RSADetail()
	if err != nil {
		tpm.logger.Error("failed to get RSA details", slog.String("error", err.Error()))
		return nil, err
	}
	rsaUnique, err := ekPub.Unique.RSA()
	if err != nil {
		tpm.logger.Error("failed to get RSA unique", slog.String("error", err.Error()))
		return nil, err
	}
	rsaPub, err := tpm2.RSAPub(rsaDetail, rsaUnique)
	if err != nil {
		tpm.logger.Error("failed to create RSA public key", slog.String("error", err.Error()))
		return nil, err
	}

	base := intelEKCertServiceURL
	if tpm.config.EK.CertDownloadURL != "" {
		base = tpm.config.EK.CertDownloadURL
	}
	ekURL := ekCertServiceURL(base, rsaPub)
	tpm.logger.Info("downloading EK certificate", slog.String("url", ekURL))

	return tpm.fetchEKCertFromService(ekURL)
}

// ekCertDownloadTimeout returns the bound for the manufacturer EK
// certificate service request: EKConfig.CertDownloadTimeout when set to a
// positive value, or DefaultEKCertDownloadTimeout otherwise.
func (tpm *TPM2) ekCertDownloadTimeout() time.Duration {
	if tpm.config.EK.CertDownloadTimeout > 0 {
		return tpm.config.EK.CertDownloadTimeout
	}
	return DefaultEKCertDownloadTimeout
}

// ekCertHTTPClient returns the HTTP client used for the manufacturer EK
// certificate service request: the client injected via Params.HTTPClient
// (tests), or http.DefaultClient otherwise. Either way the request is
// bounded by the context fetchEKCertFromService builds from
// ekCertDownloadTimeout, not by the client's own Timeout field, so the bound
// applies uniformly regardless of which client is in use.
func (tpm *TPM2) ekCertHTTPClient() *http.Client {
	if tpm.httpClient != nil {
		return tpm.httpClient
	}
	return http.DefaultClient
}

// fetchEKCertFromService performs the bounded HTTPS GET against the
// manufacturer EK certificate service at ekURL and parses the response as a
// DER or PEM encoded X.509 certificate. The request is bounded by
// ekCertDownloadTimeout via its context, so a slow or unreachable service
// never blocks the caller indefinitely -- the air-gapped-host concern #761
// raised for the unconditional http.Get this replaces.
func (tpm *TPM2) fetchEKCertFromService(ekURL string) (*x509.Certificate, error) {
	parsedURL, err := url.Parse(ekURL)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "tpm: invalid EK certificate service URL", Err: err}
	}
	if parsedURL.Scheme != "https" {
		return nil, &errs.Message{Msg: fmt.Sprintf("tpm: only HTTPS EK certificate service URLs are allowed, got: %s", parsedURL.Scheme)}
	}

	ctx, cancel := context.WithTimeout(context.Background(), tpm.ekCertDownloadTimeout())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ekURL, nil)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "tpm: failed to build EK certificate service request", Err: err}
	}

	resp, err := tpm.ekCertHTTPClient().Do(req)
	if err != nil {
		tpm.logger.Error("failed to download EK certificate", slog.String("error", err.Error()))
		return nil, &errs.Detail{Err: ErrEKCertServiceUnreachable, Detail: err.Error()}
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			tpm.logger.Debug("failed to close EK certificate service response body", slog.String("error", cerr.Error()))
		}
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEKCertServiceResponseBytes))
	if err != nil {
		tpm.logger.Error("failed to read EK certificate service response", slog.String("error", err.Error()))
		return nil, &errs.Wrapped{Msg: "tpm: failed to read EK certificate service response", Err: err}
	}

	if resp.StatusCode != http.StatusOK {
		tpm.logger.Error("error downloading EK certificate",
			slog.Int("status_code", resp.StatusCode),
			slog.String("body", string(body)))
		return nil, &errs.Detail{Err: ErrEKCertServiceUnreachable, Detail: fmt.Sprintf("status %d", resp.StatusCode)}
	}

	der := body
	if block, _ := pem.Decode(body); block != nil {
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		tpm.logger.Error("failed to parse EK certificate service response", slog.String("error", err.Error()))
		return nil, &errs.Detail{Err: ErrEKCertServiceParseFailed, Detail: err.Error()}
	}

	return cert, nil
}

func (tpm *TPM2) tpmDeviceName() string {
	filename := filepath.Base(tpm.config.Device)
	return strings.ReplaceAll(filename, "tpmrm", "tpm")
}

// Calculates the key name of the provided public area using the specified algorithm
func CalculateName(algID tpm2.TPMAlgID, publicArea []byte) ([]byte, error) {
	var hash []byte
	switch algID {
	case tpm2.TPMAlgSHA1:
		// FIPS 140-only mode refuses SHA-1 with a *HashRefusedError.
		h, err := GetHashFunction(PCRBankSHA1)
		if err != nil {
			return nil, err
		}
		h.Write(publicArea)
		hash = h.Sum(nil)
	case tpm2.TPMAlgSHA256:
		h := sha256.New()
		h.Write(publicArea)
		hash = h.Sum(nil)
	case tpm2.TPMAlgSHA3384:
		h := sha512.New384()
		h.Write(publicArea)
		hash = h.Sum(nil)
	case tpm2.TPMAlgSHA512:
		h := sha512.New()
		h.Write(publicArea)
		hash = h.Sum(nil)
	default:
		return nil, &errs.Message{Msg: fmt.Sprintf("unsupported algorithm ID: %d", algID)}
	}

	name := make([]byte, 2+len(hash)) // 2 bytes for Algorithm ID + hash length
	binary.BigEndian.PutUint16(name, uint16(algID))
	copy(name[2:], hash) // Copy the hash into the name after the Algorithm ID

	return name, nil
}

// closeConn closes conn, a transport NewTPM2 opened, when it is not nil.
func closeConn(conn io.Closer) error {
	if conn == nil {
		return nil
	}
	return conn.Close()
}

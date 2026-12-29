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

//go:build pkcs11

package pkcs11

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/internal/devicepolicykey"
	"github.com/jeremyhahn/go-xkms/internal/keyslot"
	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/internal/loginca"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
	pivpkcs11 "github.com/jeremyhahn/go-xkms/pkg/pivcert/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/storage/hardware"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/miekg/pkcs11"
)

// PKCS#11 v3.0 Edwards curve constants
// These are defined in PKCS#11 v3.0 specification but may not be in older versions of miekg/pkcs11
const (
	CKK_EC_EDWARDS              = 0x00000040 // Edwards curve key type
	CKM_EC_EDWARDS_KEY_PAIR_GEN = 0x00001055 // Edwards curve key pair generation mechanism
	CKM_EDDSA                   = 0x00001057 // EdDSA signature mechanism
)

// PKCS#11 v3.2 post-quantum cryptography constants
// These are defined in OASIS PKCS#11 v3.2 CSD01 (pkcs11t.h) for ML-DSA and ML-KEM algorithms.
// The key type values (CKK_*) follow the official PKCS#11 v3.2 specification numbering.
// The mechanism values (CKM_*) match the standard mechanism type assignments.
const (
	// CKK_ML_DSA is the ML-DSA (FIPS 204) key type for post-quantum digital signatures.
	CKK_ML_DSA = 0x0000004A

	// CKM_ML_DSA_KEY_PAIR_GEN generates ML-DSA key pairs on the HSM.
	CKM_ML_DSA_KEY_PAIR_GEN = 0x0000001c

	// CKM_ML_DSA performs ML-DSA signing and verification on the HSM.
	CKM_ML_DSA = 0x0000001d

	// CKK_ML_KEM is the ML-KEM (FIPS 203) key type for post-quantum key encapsulation.
	CKK_ML_KEM = 0x00000049

	// CKM_ML_KEM_KEY_PAIR_GEN generates ML-KEM key pairs on the HSM.
	CKM_ML_KEM_KEY_PAIR_GEN = 0x0000000f

	// CKM_ML_KEM performs ML-KEM encapsulation and decapsulation on the HSM.
	CKM_ML_KEM = 0x00000017
)

// validAESKeySizes holds the AES key lengths in bits that FIPS 197 defines and
// that CKM_AES_KEY_GEN therefore accepts. A map keeps the check O(1) and keeps
// the accepted set in one place, so the generator and any future validator
// cannot drift apart.
var validAESKeySizes = map[int]bool{128: true, 192: true, 256: true}

// Backend implements the types.KeyProvider interface for PKCS#11 hardware security modules.
// It provides secure key storage where private keys never leave the HSM hardware.
//
// The backend uses a channel-based session pool over miekg/pkcs11 for all operations.
// This eliminates the dual-init conflict that occurred with the crypto11 wrapper library.
//
// Thread Safety:
// All operations are protected by read-write mutexes, making the backend safe for
// concurrent access from multiple goroutines.
//
// HSM Support:
// - SoftHSM (software HSM for testing)
// - YubiKey HSM
// - Thales nShield
// - Any PKCS#11 compatible HSM
type Backend struct {
	config        *Config
	p11ctx        *pkcs11.Ctx
	pool          *SessionPool
	ownsP11ctx    bool // tracks if this backend owns the *pkcs11.Ctx object (should Destroy)
	ownsP11Init   bool // tracks if this backend's own C_Initialize call succeeded (should Finalize)
	tracker       types.AEADSafetyTracker
	supportsMLDSA bool // the token generates and signs with an ML-DSA set
	supportsMLKEM bool // dynamically detected ML-KEM mechanism support

	// mldsaSets holds the ML-DSA parameter sets the token reported it can
	// generate and sign with; empty when the token reported none.
	mldsaSets []types.QuantumAlgorithm

	// supportsAESCBC, supportsAESCBCPad and supportsAESECB record whether the
	// token advertised CKM_AES_CBC, CKM_AES_CBC_PAD and CKM_AES_ECB in its
	// mechanism list (see probeQuantumMechanisms, which despite its name is
	// this backend's single mechanism-detection pass). A cipher mode whose
	// mechanism the token does not advertise is refused with a typed,
	// capability-classified error instead of reaching C_EncryptInit /
	// C_DecryptInit and failing with CKR_MECHANISM_INVALID.
	supportsAESCBC    bool
	supportsAESCBCPad bool
	supportsAESECB    bool
	slotModel         pivcert.SlotModel // nil for generic (non-PIV) tokens
	mu                sync.RWMutex

	// secretKeyUse is held for writing while a secret key is rotated and for
	// reading by every use of one, so that no use finds a key the rotation
	// then destroys. It is taken before mu.
	secretKeyUse sync.RWMutex
	types.KeyProvider
}

// NewBackend creates a new PKCS#11 backend instance.
// It validates the configuration but does not initialize the PKCS#11 context.
// Call Initialize() to set up the HSM token and Login() to authenticate.
//
// Parameters:
//   - config: PKCS#11 configuration including library path, token label, and PINs
//
// Returns an error if the configuration is invalid.
func NewBackend(config *Config) (*Backend, error) {
	if err := config.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "invalid configuration", Err: err}
	}

	// Initialize tracker
	tracker := config.Tracker
	if tracker == nil {
		tracker = backend.NewMemoryAEADTracker()
	}

	return &Backend{
		config:  config,
		tracker: tracker,
	}, nil
}

// Type returns the backend type (PKCS#11).
func (b *Backend) Type() types.BackendType {
	return backend.BackendTypePKCS11
}

// Config returns the PKCS#11 configuration.
func (b *Backend) Config() *Config {
	return b.config
}

// fixedKeySlot reports whether every key this backend generates lands in one
// slot: a YubiKey PIV token configured with Config.Slot, which resolveKeyID
// returns before any name-based ID. Such a backend holds one key, not one
// key per name. Callers ask internal/keyslot.Fixed.
func (b *Backend) fixedKeySlot() bool {
	return b.config != nil && b.config.IsYubiKeyPIV() && b.config.Slot != nil
}

func init() {
	keyslot.Register(func(provider any) (bool, bool) {
		b, ok := provider.(*Backend)
		if !ok {
			return false, false
		}
		return b.fixedKeySlot(), true
	})
}

// userPIN borrows the configured user PIN as a plain string, the shape
// miekg/pkcs11's Login and this package's session-pool helpers require. This
// is the documented third-party-SDK boundary (go-xkms#610): the plaintext
// leaves the PIN's SecretValue enclave only for the duration of this
// accessor's return value. Returns "" when no PIN is configured.
func (b *Backend) userPIN() (string, error) {
	pin, err := types.SecretValueBytes(context.Background(), b.config.PIN)
	if err != nil {
		return "", err
	}
	return string(pin), nil
}

// soPIN borrows the configured Security Officer PIN as a plain string, for
// the same miekg/pkcs11 boundary userPIN documents. Returns "" when no SO
// PIN is configured.
func (b *Backend) soPIN() (string, error) {
	pin, err := types.SecretValueBytes(context.Background(), b.config.SOPIN)
	if err != nil {
		return "", err
	}
	return string(pin), nil
}

// SlotModel returns the slot model for this backend, or nil if the token
// does not use predefined slots (e.g., generic SoftHSM tokens).
//
// A YubiKey PIV token always has one. When its slots could not be read, or
// nobody has logged in yet, the model names the slots and answers every
// question about their occupancy with the reason.
func (b *Backend) SlotModel() pivcert.SlotModel {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.slotModel == nil && b.config != nil && b.config.IsYubiKeyPIV() {
		return unreadSlots{err: ErrNotInitialized}
	}
	return b.slotModel
}

// attachSlotModel reads the slots of a YubiKey PIV token. A token whose slots
// cannot be read stays usable, so the failure is kept in the model instead of
// failing the login. Caller must hold b.mu.
func (b *Backend) attachSlotModel() {
	if !b.config.IsYubiKeyPIV() {
		return
	}
	model, err := pivpkcs11.NewPIVSlotModel(b.pool)
	if err != nil {
		b.slotModel = unreadSlots{err: &errs.Wrapped{Msg: "pkcs11: read the PIV slots", Err: err}}
		return
	}
	b.slotModel = model
}

// unreadSlots is the slot model of a PIV token whose slots were not read. It
// never calls a slot free: a key generated there would replace what it holds.
type unreadSlots struct {
	err error
}

// AllSlots returns the slots every PIV token has.
func (u unreadSlots) AllSlots() []pivcert.PIVSlot { return pivcert.AllSlots() }

// AvailableSlots returns the reason the slots are not known.
func (u unreadSlots) AvailableSlots() ([]pivcert.PIVSlot, error) { return nil, u.err }

// OccupiedSlots returns the reason the slots are not known.
func (u unreadSlots) OccupiedSlots() ([]pivcert.PIVSlot, error) { return nil, u.err }

// IsOccupied returns the reason the slots are not known.
func (u unreadSlots) IsOccupied(pivcert.PIVSlot) (bool, error) { return false, u.err }

// NextAvailable returns the reason the slots are not known.
func (u unreadSlots) NextAvailable() (pivcert.PIVSlot, error) { return "", u.err }

// SlotOccupancy returns the reason the slots are not known.
func (u unreadSlots) SlotOccupancy(pivcert.PIVSlot) (*pivcert.SlotOccupancyInfo, error) {
	return nil, u.err
}

// Refresh returns the reason the slots are not known; the next login reads
// them again.
func (u unreadSlots) Refresh() error { return u.err }

// Capabilities returns the capabilities of this backend.
// PKCS#11 is a hardware-backed security module interface.
// Quantum capabilities (QuantumSigning and KeyEncapsulation) are dynamically
// detected from the token's mechanism list during initialization.
// SecurityLevel is High - keys are protected by local HSM hardware.
//
// It takes b.mu for reading, so the caller must not hold it, and the returned
// ML-DSA sets are the caller's own copy.
func (b *Backend) Capabilities() types.Capabilities {
	b.mu.RLock()
	mldsaSets := slices.Clone(b.mldsaSets)
	b.mu.RUnlock()

	caps := types.NewHardwareCapabilities()
	caps.KeyRotation = !b.config.IsYubiKeyPIV()
	caps.SymmetricEncryption = true
	caps.Import = true // PKCS#11 supports key import
	caps.Export = true // PKCS#11 supports key export (if CKA_EXTRACTABLE=true)
	caps.QuantumSigning = len(mldsaSets) > 0

	// KeyEncapsulation stays false even on a token that advertises ML-KEM.
	//
	// The flag feeds pkg/xkms/algorithms.go, which publishes ML-KEM-1024 as an
	// algorithm this backend offers — but the backend implements no
	// encapsulate or decapsulate operation at all, and types.KeyProvider
	// defines none, so an ML-KEM key here could never be used.
	// generateQuantumKey refuses to generate one for the same reason; a key
	// already on the token can still be listed, resolved and deleted.
	// Advertising an algorithm the backend cannot perform is the defect;
	// b.supportsMLKEM is retained
	// because it correctly records what the TOKEN supports, which is what a
	// future implementation will gate on.
	//
	// Making this true requires Encapsulate/Decapsulate on the multi-backend
	// KeyProvider contract, which this project requires to ship a complete
	// implementation for every backend in one change set.
	caps.KeyEncapsulation = false

	caps.SecurityLevel = types.SecurityLevelHigh // Explicit for clarity

	// GenerateKey dispatches RSA, ECDSA and Ed25519; symmetric keys run
	// CKM_AES_KEY_GEN and CKM_AES_GCM only (see aesGCMAlgorithms).
	caps.KeyAlgorithms = types.KeyAlgorithms{
		RSAKeySizes: []int{types.RSAKeySize2048, types.RSAKeySize3072, types.RSAKeySize4096},
		ECDSACurves: []string{"P-256", "P-384", "P-521"},
		Ed25519:     true,
		Symmetric:   []types.SymmetricAlgorithm{types.SymmetricAES128GCM, types.SymmetricAES192GCM, types.SymmetricAES256GCM},
	}
	// Only the ML-DSA sets the token reported are declared; ML-KEM keys are
	// not declared, for the reason KeyEncapsulation is false above.
	caps.KeyAlgorithms.MLDSA = mldsaSets
	return caps
}

// probeQuantumMechanisms queries the mechanism list of the token that holds
// this backend's keys (see keySlotLocked) to detect support for PKCS#11 v3.2
// post-quantum mechanisms (ML-DSA and ML-KEM), and for the
// AES cipher-mode mechanisms (CKM_AES_CBC, CKM_AES_CBC_PAD, CKM_AES_ECB) the
// symmetric encrypter's non-AEAD modes need. Results are stored in
// supportsMLDSA, supportsMLKEM, supportsAESCBC, supportsAESCBCPad and
// supportsAESECB. This method is safe to call when p11ctx is nil (no-op).
//
// mldsaSets receives the ML-DSA parameter sets the token both generates and
// signs with: those inside the size ranges it reports for
// CKM_ML_DSA_KEY_PAIR_GEN and for CKM_ML_DSA, when the first carries
// CKF_GENERATE_KEY_PAIR and the second CKF_SIGN. It stays empty when a query
// fails, and supportsMLDSA is true only when it is not empty.
//
// Every one of these fields is reset first, so nothing an earlier token
// answered outlives it. The caller holds b.mu for writing.
func (b *Backend) probeQuantumMechanisms() {
	b.supportsMLDSA = false
	b.supportsMLKEM = false
	b.supportsAESCBC = false
	b.supportsAESCBCPad = false
	b.supportsAESECB = false
	b.mldsaSets = nil
	if b.p11ctx == nil {
		return
	}

	slot, err := b.keySlotLocked()
	if err != nil {
		return
	}

	mechs, err := b.p11ctx.GetMechanismList(slot)
	if err != nil {
		return
	}

	var generatesMLDSA, signsMLDSA bool
	for _, mech := range mechs {
		switch mech.Mechanism {
		case CKM_ML_DSA_KEY_PAIR_GEN:
			generatesMLDSA = true
		case CKM_ML_DSA:
			signsMLDSA = true
		case CKM_ML_KEM_KEY_PAIR_GEN:
			b.supportsMLKEM = true
		case pkcs11.CKM_AES_CBC:
			b.supportsAESCBC = true
		case pkcs11.CKM_AES_CBC_PAD:
			b.supportsAESCBCPad = true
		case pkcs11.CKM_AES_ECB:
			b.supportsAESECB = true
		}
	}

	if !generatesMLDSA || !signsMLDSA {
		return
	}
	generate, ok := b.mechanismInfoWithFlag(slot, CKM_ML_DSA_KEY_PAIR_GEN, pkcs11.CKF_GENERATE_KEY_PAIR)
	if !ok {
		return
	}
	sign, ok := b.mechanismInfoWithFlag(slot, CKM_ML_DSA, pkcs11.CKF_SIGN)
	if !ok {
		return
	}
	b.mldsaSets = mldsaSetsInRange(
		max(generate.MinKeySize, sign.MinKeySize),
		min(generate.MaxKeySize, sign.MaxKeySize),
	)
	b.supportsMLDSA = len(b.mldsaSets) > 0
}

// mechanismInfoWithFlag returns what the slot's token reports about the
// mechanism, and false when the query fails or the token does not set the flag.
func (b *Backend) mechanismInfoWithFlag(slot, mechanism, flag uint) (pkcs11.MechanismInfo, bool) {
	info, err := b.p11ctx.GetMechanismInfo(slot, []*pkcs11.Mechanism{pkcs11.NewMechanism(mechanism, nil)})
	return info, err == nil && info.Flags&flag != 0
}

// keySlot is keySlotLocked for a caller that does not hold b.mu.
func (b *Backend) keySlot() (uint, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.keySlotLocked()
}

// keySlotLocked returns the slot whose token holds this backend's keys: the
// session pool's once there is a pool, whatever slot the configuration names,
// and otherwise the slot the configuration resolves to. The mechanism probe
// and the AES operations both use it, so a mode is run on the token that was
// asked about it. The caller holds b.mu.
func (b *Backend) keySlotLocked() (uint, error) {
	if b.pool != nil {
		return b.pool.slotID, nil
	}
	return b.resolveSlot()
}

// mldsaSetsInRange returns the ML-DSA parameter sets whose public-key size lies
// between min and max, both included, smallest first.
//
// The unit is the public-key size in bytes: PKCS#11 v3.2 section 6.67 defines
// ulMinKeySize and ulMaxKeySize of the ML-DSA mechanisms that way, and FIPS 204
// fixes the sizes at 1312, 1952 and 2592 bytes. The numbers are compared as they
// are: a token that reports another unit breaks the specification, and is not
// detected here.
func mldsaSetsInRange(min, max uint) []types.QuantumAlgorithm {
	var sets []types.QuantumAlgorithm
	for _, set := range []struct {
		algorithm     types.QuantumAlgorithm
		publicKeySize uint
	}{
		{types.QuantumAlgorithmMLDSA44, 1312},
		{types.QuantumAlgorithmMLDSA65, 1952},
		{types.QuantumAlgorithmMLDSA87, 2592},
	} {
		if min <= set.publicKeySize && set.publicKeySize <= max {
			sets = append(sets, set.algorithm)
		}
	}
	return sets
}

// Get reports that key material cannot be read out of a PKCS#11 token through
// the file-oriented storage interface, for any extension.
//
// A token exists precisely so that private key material never leaves the
// device, and the public half is obtained from the crypto.Signer that Signer()
// returns rather than as opaque bytes. Since no key on the token can satisfy
// this call, it answers backend.ErrNotSupported without consulting the device:
// searching for the key first would spend a session on a lookup whose outcome
// cannot change the answer, and would report a missing key as the reason a
// supported operation failed.
func (b *Backend) Get(attrs *types.KeyAttributes, extension types.FSExtension) ([]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.pool == nil {
		return nil, ErrNotInitialized
	}

	return nil, &errs.Detail{Err: backend.ErrNotSupported, Detail: "PKCS#11 private keys cannot be exported; use Signer() for the public key"}
}

// Save stores key metadata to the PKCS#11 backend.
// Note: This doesn't store the actual key material - keys are created via GenerateKey methods
// and live only within the HSM.
//
// This method can be used to store associated metadata if needed.
func (b *Backend) Save(attrs *types.KeyAttributes, data []byte, extension types.FSExtension, overwrite bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pool == nil {
		return ErrNotInitialized
	}

	// For PKCS#11, saving key material directly is not supported
	// Keys must be generated on the HSM using GenerateRSA/GenerateECDSA
	return &errs.Detail{Err: backend.ErrNotSupported, Detail: "use GenerateKey methods to create keys on HSM"}
}

// DeleteKey removes a key from the PKCS#11 backend.
// This finds the key object and destroys it using the low-level PKCS#11 API.
//
// Note: Some HSMs may not support key deletion or may require special permissions.
// The behavior depends on the specific HSM and its configuration.
// findObjectsBatchSize is the number of object handles requested per
// C_FindObjects call. It trades round trips against the size of the handle
// buffer the token fills; it is not a limit on the result, because
// findAllObjects keeps calling until the search is exhausted.
const findObjectsBatchSize = 256

// findAllObjects returns every object on the token matching template.
//
// C_FindObjects is an iterative interface (PKCS#11 v3.0 section 5.7): each call
// returns at most the requested number of handles and must be repeated until it
// returns none. A single call therefore answers "here is a batch", not "here is
// everything", and treating it as the latter truncates the result silently,
// which a caller reads as a complete answer.
//
// The search is finalized on every path, including the error path, because a
// session that still has a search active rejects the next C_FindObjectsInit
// with CKR_OPERATION_ACTIVE.
func (b *Backend) findAllObjects(session pkcs11.SessionHandle, template []*pkcs11.Attribute) ([]pkcs11.ObjectHandle, error) {
	if err := b.p11ctx.FindObjectsInit(session, template); err != nil {
		return nil, hardware.ClearFailedPKCS11Search(b.p11ctx, session, &errs.Wrapped{Msg: "failed to init find objects", Err: err})
	}

	var objs []pkcs11.ObjectHandle
	for {
		batch, _, err := b.p11ctx.FindObjects(session, findObjectsBatchSize)
		if err != nil {
			if finalErr := b.p11ctx.FindObjectsFinal(session); finalErr != nil {
				return nil, &errs.Wrapped{Msg: "failed to find objects, and the search could not be finalized", Err: err}
			}
			return nil, &errs.Wrapped{Msg: "failed to find objects", Err: err}
		}
		if len(batch) == 0 {
			break
		}
		objs = append(objs, batch...)
	}

	if err := b.p11ctx.FindObjectsFinal(session); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to finalize find objects", Err: err}
	}
	return objs, nil
}

// findObjectsByClassAndID locates all PKCS#11 objects with the given CKA_CLASS
// and CKA_ID within an open session. Caller must hold b.mu.
func (b *Backend) findObjectsByClassAndID(session pkcs11.SessionHandle, class uint, id []byte) ([]pkcs11.ObjectHandle, error) {
	return b.findAllObjects(session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
	})
}

// keyObjectSearch finds the objects of one CKA_CLASS that belong to a key.
type keyObjectSearch struct {
	// kind names the class in an error, as "private key".
	kind     string
	template []*pkcs11.Attribute
}

// keyObjectSearches returns the searches that together find the token objects
// of the key attrs names, and no other key's: the secret key object of a
// symmetric key and its staged replacement (see stagedKeySuffix), the private
// and public key objects of any other key. An AES
// key and a key pair may share a CN, and a YubiKey PIV backend with a
// configured slot resolves every CN to that slot's CKA_ID, so a secret key is
// matched by secretKeyTemplate, never by resolveKeyID.
func (b *Backend) keyObjectSearches(attrs *types.KeyAttributes) ([]keyObjectSearch, error) {
	if isSecretKey(attrs) {
		// The staged key goes first: were it left when the key is gone, it
		// would be taken for the replacement of a finished rotation.
		return []keyObjectSearch{
			{kind: "staged secret key", template: stagedKeyTemplate(attrs)},
			{kind: "secret key", template: secretKeyTemplate(attrs)},
		}, nil
	}
	id, err := b.resolveKeyID(attrs)
	if err != nil {
		return nil, err
	}
	return []keyObjectSearch{
		{kind: "private key", template: []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		}},
		{kind: "public key", template: []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		}},
	}, nil
}

// secretKeyTemplate is the search for the secret key object attrs names. It
// matches all that GenerateSecretKey and ImportKey write to tell a key: an AES
// secret key with the key's ID in both CKA_ID and CKA_LABEL. Other software may
// keep secret keys on the same token, and a label alone would take one of them
// for the key. A key that copies the label, the ID and the type cannot be told
// apart.
func secretKeyTemplate(attrs *types.KeyAttributes) []*pkcs11.Attribute {
	id := createKeyID(attrs)
	return []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
		pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(id)),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, id),
	}
}

// isSecretKey reports whether attrs names a secret key object rather than a
// key pair.
func isSecretKey(attrs *types.KeyAttributes) bool {
	return attrs.IsSymmetric() ||
		(attrs.KeyType == types.KeyTypeSecret && attrs.KeyAlgorithm == x509.UnknownPublicKeyAlgorithm && attrs.QuantumAttributes == nil)
}

// deleteKeyInSession performs the find+destroy sequence for every object the
// searches match, then verifies the objects are gone. It
// returns an error that wraps hardware.ErrDeleteNotSupportedOnToken when an
// object survives DestroyObject, which happens on YubiKey PIV because
// libykcs11 silently no-ops the call.
func (b *Backend) deleteKeyInSession(session pkcs11.SessionHandle, searches []keyObjectSearch, cn string) error {
	found := false
	for _, search := range searches {
		objs, err := b.findAllObjects(session, search.template)
		if err != nil {
			return err
		}
		for _, obj := range objs {
			if err := b.p11ctx.DestroyObject(session, obj); err != nil {
				return &errs.Wrapped{Msg: "failed to destroy " + search.kind, Err: err}
			}
			found = true
		}
	}
	if !found {
		return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: cn}
	}

	return b.verifyKeyRemoved(session, searches, cn)
}

// verifyKeyRemoved reports an error when an object the searches match is still
// present in the session's view of the token. YubiKey PIV libykcs11 accepts
// C_DestroyObject under CKU_SO but leaves the PIV slot contents in place, so a
// successful C_DestroyObject is not evidence that the key is gone.
//
// The session matters: a token that hides private objects from the logged-in
// user type reports the key as absent no matter what, which is why DeleteKey
// repeats this check under CKU_USER after deleting under CKU_SO.
//
// A search that fails proves nothing, so its error is returned.
func (b *Backend) verifyKeyRemoved(session pkcs11.SessionHandle, searches []keyObjectSearch, cn string) error {
	for _, search := range searches {
		remaining, err := b.findAllObjects(session, search.template)
		if err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("verify that %s %q is gone", search.kind, cn), Err: err}
		}
		if len(remaining) > 0 {
			return &errs.Detail{Err: hardware.ErrDeleteNotSupportedOnToken, Detail: fmt.Sprintf("%s %q still present after DestroyObject -- token does not support deletion (YubiKey PIV slots must be overwritten or reset via 'ykman piv reset')", search.kind, cn)}
		}
	}

	return nil
}

// DeleteKey removes a private/public key pair or a secret key from the PKCS#11
// token. A key of the other kind that shares the CN is left alone.
//
// For YubiKey PIV, C_DestroyObject is rejected under CKU_USER with
// CKR_USER_TYPE_INVALID, so the delete is executed under CKU_SO
// (management key) via SessionPool.WithSOSession. Even then, libykcs11
// may silently accept the call without actually clearing the slot, so
// the operation verifies removal and returns hardware.ErrDeleteNotSupportedOnToken
// with actionable guidance when the object persists.
func (b *Backend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pool == nil {
		return ErrNotInitialized
	}

	searches, err := b.keyObjectSearches(attrs)
	if err != nil {
		return err
	}

	fn := func(session pkcs11.SessionHandle) error {
		return b.deleteKeyInSession(session, searches, attrs.CN)
	}

	// Only a PIV slot's key pair needs the management key. A CKU_SO session
	// may not see a secret key at all, so that is deleted as CKU_USER.
	if b.config.IsYubiKeyPIV() && b.config.SOPIN != nil && !isSecretKey(attrs) {
		soPIN, err := b.soPIN()
		if err != nil {
			return err
		}
		userPIN, err := b.userPIN()
		if err != nil {
			return err
		}
		if err := b.pool.WithSOSession(soPIN, userPIN, fn); err != nil {
			return err
		}
		// A CKU_SO session cannot see private objects on every token, so the
		// verification inside deleteKeyInSession may have been blind to a
		// private key that survived. Repeat it under the restored CKU_USER
		// login, where private objects are visible, so a token that quietly
		// keeps the key can never be reported as a successful deletion.
		return b.pool.WithSession(func(session pkcs11.SessionHandle) error {
			return b.verifyKeyRemoved(session, searches, attrs.CN)
		})
	}
	return b.pool.WithSession(fn)
}

// Delete removes a key from the PKCS#11 backend.
// This is an alias for DeleteKey to satisfy the Storage interface.
func (b *Backend) Delete(attrs *types.KeyAttributes) error {
	return b.DeleteKey(context.Background(), attrs)
}

// ListKeys returns the attributes of every private key and every secret key
// object on the token: algorithm, PIV slot mapping and the token's own
// exportability record. A key deleted while the listing runs is left out. When
// any other key cannot be read, the first such error is returned beside the
// keys that could be read: only a list without an error is the whole list.
func (b *Backend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.pool == nil {
		return nil, ErrNotInitialized
	}

	var results []*types.KeyAttributes
	err := b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		var firstErr error
		for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_SECRET_KEY} {
			handles, err := b.findAllObjects(session, []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			})
			if err != nil {
				return &errs.Wrapped{Msg: "list keys", Err: err}
			}
			listed, err := b.readListedKeys(session, handles, class)
			if err != nil && firstErr == nil {
				firstErr = &errs.Wrapped{Msg: "list keys", Err: err}
			}
			results = append(results, listed...)
		}
		return firstErr
	})
	return results, err
}

// readListedKeys reads the attributes of the key objects a search for the
// given CKA_CLASS returned. An object another process deleted since the search
// is no longer on the token, so it is left out, and so is the staged
// replacement of a key that is still in use. Any other object that cannot
// be read does not keep the rest from being read: the first error is returned
// beside the keys that could be.
func (b *Backend) readListedKeys(session pkcs11.SessionHandle, handles []pkcs11.ObjectHandle, class uint) ([]*types.KeyAttributes, error) {
	var listed []*types.KeyAttributes
	var firstErr error
	for _, h := range handles {
		ka, err := b.readListedKey(session, h, class)
		switch {
		case err == nil:
			listed = append(listed, ka)
		case errors.Is(err, errReplacementNotInUse):
		case !isCKR(err, pkcs11.CKR_OBJECT_HANDLE_INVALID) && firstErr == nil:
			firstErr = err
		}
	}
	return listed, firstErr
}

// readListedKey reads the attributes ListKeys reports for the key object h of
// the given CKA_CLASS.
func (b *Backend) readListedKey(session pkcs11.SessionHandle, h pkcs11.ObjectHandle, class uint) (*types.KeyAttributes, error) {
	readAttrs, err := b.p11ctx.GetAttributeValue(session, h, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil),
	})
	if err == nil {
		err = checkKeyAnswer(readAttrs, 3)
	}
	if err != nil {
		return nil, &errs.Wrapped{Msg: "read key attributes", Err: err}
	}

	ka := &types.KeyAttributes{
		StoreType: types.StorePKCS11,
	}
	keyType, label := ckULong(readAttrs[2].Value), string(readAttrs[1].Value)

	if class == pkcs11.CKO_SECRET_KEY {
		if err := b.decodeListedSecretKey(session, h, ka, keyType, readAttrs[0].Value, label); err != nil {
			return nil, err
		}
	} else {
		// Map CKA_ID to PIV slot if applicable
		if len(readAttrs[0].Value) == 1 {
			if slot, ok := pivpkcs11.CKAIDToPIVSlot(readAttrs[0].Value[0]); ok {
				ka.PIVSlot = string(slot)
			}
		}
		decodeListedLabel(ka, keyType, label)
	}

	// CKA_EXTRACTABLE and CKA_SENSITIVE are the token's own record of
	// whether this key may ever be wrapped out and whether its value
	// may ever be disclosed in plaintext (PKCS#11 3.2 Table 30) --
	// the hardware source of truth, not a value this backend keeps a
	// parallel copy of. readBoolAttribute reads each one on its own,
	// so a token that does not implement one of them still reports
	// the other correctly. An attribute the token declines to disclose is
	// reported as false, understating rather than overstating what
	// the token guarantees (see readBoolAttribute).
	ka.Exportable, err = b.readBoolAttribute(session, h, pkcs11.CKA_EXTRACTABLE)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "read CKA_EXTRACTABLE", Err: err}
	}
	ka.Sensitive, err = b.readBoolAttribute(session, h, pkcs11.CKA_SENSITIVE)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "read CKA_SENSITIVE", Err: err}
	}
	return ka, nil
}

// errShortKeyAnswer reports an answer to a read of a key's attributes that
// lacks a value the listing cannot do without.
var errShortKeyAnswer = &errs.Message{Msg: "the token left out an attribute of the key"}

// errReplacementNotInUse reports a staged key whose name still has a key.
var errReplacementNotInUse = &errs.Message{Msg: "the staged key replaces nothing yet"}

// checkKeyAnswer checks an answer to a read of want attributes, the last of
// them a number. An ID or a label may be empty; a number may not, since an
// empty one would read as zero, which is a key type of its own.
func checkKeyAnswer(attrs []*pkcs11.Attribute, want int) error {
	if len(attrs) != want || slices.Contains(attrs, nil) || len(attrs[want-1].Value) == 0 {
		return errShortKeyAnswer
	}
	return nil
}

// decodeListedSecretKey populates ka from a secret key object. An AES key in
// the form secretKeyTemplate searches for gets the CN and tenant of its label,
// and the AES-GCM algorithm of its size. A staged key is listed under the name
// it is about to get, or reported as errReplacementNotInUse while the key it
// is to replace is on the token.
//
// Any other secret key was not created here. It is listed, so that the list is
// the whole token, but without an algorithm and under a CN that is its label
// as the token has it, or its CKA_ID in hex when it has no label. Attributes
// listed that way name no key of this backend, so passing them back finds,
// uses and deletes nothing.
func (b *Backend) decodeListedSecretKey(session pkcs11.SessionHandle, h pkcs11.ObjectHandle, ka *types.KeyAttributes, keyType uint, id []byte, label string) error {
	ka.KeyType = types.KeyTypeSecret
	own := *ka
	// A staged key has the suffix in its label, and in its ID until a
	// rotation is being finished.
	name, staged := strings.CutSuffix(label, stagedKeySuffix)
	decodeListedLabel(&own, keyType, name)
	own.CN = keyIDToCN(own.CN, x509.UnknownPublicKeyAlgorithm)
	idMatches := string(id) == label || staged && string(id) == name
	if keyType != pkcs11.CKK_AES || own.CN == "" || !idMatches || createKeyID(&own) != name {
		ka.CN = label
		if label == "" {
			ka.CN = hex.EncodeToString(id)
		}
		return nil
	}
	*ka = own
	if staged {
		live, err := b.findAllObjects(session, secretKeyTemplate(&own))
		if err != nil {
			return &errs.Wrapped{Msg: "search for the key a staged key replaces", Err: err}
		}
		if len(live) > 0 {
			return errReplacementNotInUse
		}
	}

	length, err := b.p11ctx.GetAttributeValue(session, h, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, nil),
	})
	if err == nil {
		err = checkKeyAnswer(length, 1)
	}
	if err != nil {
		return &errs.Wrapped{Msg: "read CKA_VALUE_LEN", Err: err}
	}
	// The token tells the key's size, not a mode: one AES key serves GCM, CBC
	// and ECB, and the request chooses. The algorithm is the name this backend
	// has for a key of that size, not a limit on its use.
	bits := int(ckULong(length[0].Value)) * 8
	for algorithm := range aesGCMAlgorithms {
		if algorithm.KeySize() == bits {
			ka.SymmetricAlgorithm = algorithm
		}
	}
	return nil
}

// ckULong decodes a CK_ULONG attribute value. PKCS#11 returns these as the
// raw little-endian bytes of the platform's CK_ULONG, so the whole value is
// reassembled rather than assuming the interesting bits sit in the low byte.
func ckULong(value []byte) uint {
	var n uint
	for i, b := range value {
		n |= uint(b) << (8 * i)
	}
	return n
}

// keyTypeDecoder fills in the algorithm-dependent attributes of an enumerated
// key from the CKA_LABEL the generator wrote.
type keyTypeDecoder func(ka *types.KeyAttributes, label string)

// keyTypeDecoders maps CKA_KEY_TYPE to the decoder for that key type. Every
// algorithm this backend can generate must appear here: a key type that is
// missing enumerates with no algorithm at all, which then makes resolveKeyID
// compute the wrong CKA_ID and route operations such as DeleteKey to the wrong
// object (or to no object).
var keyTypeDecoders = map[uint]keyTypeDecoder{
	pkcs11.CKK_RSA: classicalKeyDecoder(x509.RSA),
	pkcs11.CKK_EC:  classicalKeyDecoder(x509.ECDSA),
	CKK_EC_EDWARDS: classicalKeyDecoder(x509.Ed25519),
	CKK_ML_DSA:     decodeQuantumKey,
	CKK_ML_KEM:     decodeQuantumKey,
}

// decodeKeyType populates ka from a token object's CKA_KEY_TYPE and CKA_LABEL.
// An unrecognized key type leaves ka carrying only its CN, which is the most
// that can be said about it.
func decodeKeyType(ka *types.KeyAttributes, keyType uint, label string) {
	decode, ok := keyTypeDecoders[keyType]
	if !ok {
		ka.CN = label
		return
	}
	decode(ka, label)
}

// classicalKeyDecoder builds the decoder for a key type that maps onto an
// x509.PublicKeyAlgorithm. CKA_LABEL carries the composite key ID createKeyID
// wrote, so the algorithm suffix is stripped back off. Without this the
// returned attributes would not resolve to the same CKA_ID and every
// enumerated key would be unaddressable.
func classicalKeyDecoder(algorithm x509.PublicKeyAlgorithm) keyTypeDecoder {
	return func(ka *types.KeyAttributes, label string) {
		ka.KeyAlgorithm = algorithm
		ka.CN = keyIDToCN(label, algorithm)
	}
}

// decodeQuantumKey recovers the CN and the post-quantum parameter set from the
// composite key ID createQuantumKeyID wrote.
//
// CKA_KEY_TYPE alone cannot answer this: CKK_ML_DSA is one key type covering
// ML-DSA-44, -65 and -87, and x509.PublicKeyAlgorithm has no ML-DSA member at
// all, so the parameter set is reported through QuantumAttributes and read back
// out of the label.
func decodeQuantumKey(ka *types.KeyAttributes, label string) {
	cn, algorithm, ok := quantumKeyIDToCN(label)
	if !ok {
		ka.CN = label
		return
	}
	ka.CN = cn
	ka.QuantumAttributes = &types.QuantumAttributes{Algorithm: algorithm}
}

// Decrypter returns a crypto.Decrypter for the specified key.
// This allows the key to be used for decryption operations without
// exposing the private key material.
func (b *Backend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	// For PKCS#11, decryption is handled through the HSM.
	// RSA signers implement crypto.Decrypter (PKCS1v15 and OAEP).
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Check if the signer also implements crypto.Decrypter
	if decrypter, ok := signer.(crypto.Decrypter); ok {
		return decrypter, nil
	}

	return nil, &errs.Detail{Err: backend.ErrOperationNotSupported, Detail: "key does not support decryption"}
}

// RotateKey replaces an AES key with a new one of the same size under the same
// name. No other key rotates here, and neither does any key on a YubiKey PIV
// token.
//
// The new key is generated under a staged name (see stagedKeySuffix), and no
// operation selects it while the old key is on the token. Destroying the old
// key commits the rotation, and the new key then takes the name. A rotation
// that stops before the commit leaves the old key in use, and the next call
// takes up the staged key. One that stops after it, with an error or with the
// process, is finished with the same staged key by the next call or by the
// first encryption or decryption: no call generates a second replacement.
//
// An extractable key is refused, because a generated key never leaves the
// token and the rotation would take the export away. The byte count of the new
// key starts at zero under the limit configured for the old one.
func (b *Backend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return ErrInvalidKeyAttributes
	}
	if !attrs.IsSymmetric() || b.config.IsYubiKeyPIV() {
		return &errs.Detail{Err: backend.ErrOperationNotSupported, Detail: "PKCS#11 rotates only AES keys, and none on a PIV token"}
	}
	if err := requireAESGCMAlgorithm(attrs.SymmetricAlgorithm); err != nil {
		return err
	}

	b.secretKeyUse.Lock()
	defer b.secretKeyUse.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pool == nil {
		return ErrNotInitialized
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		return b.rotateSecretKeyInSession(session, attrs)
	}); err != nil {
		return &errs.Wrapped{Msg: "rotate AES key " + attrs.CN, Err: err}
	}
	return nil
}

// stagedKeySuffix follows the key's name in the CKA_LABEL and CKA_ID of a
// replacement that has not taken the name yet. createKeyID ends in "." or in an
// algorithm name, so no key is ever given such a name.
const stagedKeySuffix = "#rotating"

// stagedKeyTemplate is the search for the staged replacement of the key attrs
// names. It leaves CKA_ID out: finishRotationInSession changes the ID first and
// the label last, so the label alone tells whether the key has the name.
func stagedKeyTemplate(attrs *types.KeyAttributes) []*pkcs11.Attribute {
	return []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, createKeyID(attrs)+stagedKeySuffix),
	}
}

// findLiveAndStaged searches for the key attrs names and for its staged
// replacement.
func (b *Backend) findLiveAndStaged(session pkcs11.SessionHandle, attrs *types.KeyAttributes) (live, staged []pkcs11.ObjectHandle, err error) {
	if live, err = b.findAllObjects(session, secretKeyTemplate(attrs)); err != nil {
		return nil, nil, err
	}
	if staged, err = b.findAllObjects(session, stagedKeyTemplate(attrs)); err != nil {
		return nil, nil, err
	}
	return live, staged, nil
}

// rotateSecretKeyInSession is RotateKey on a session the caller holds. Caller
// must hold b.secretKeyUse and b.mu for writing.
func (b *Backend) rotateSecretKeyInSession(session pkcs11.SessionHandle, attrs *types.KeyAttributes) error {
	live, staged, err := b.findLiveAndStaged(session, attrs)
	if err != nil {
		return err
	}
	if len(live) == 0 && len(staged) == 0 {
		return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
	}
	if len(live) > 1 || len(staged) > 1 {
		return &errs.Detail{Err: backend.ErrOperationNotSupported, Detail: fmt.Sprintf("%d keys share the name and %d replacements are staged", len(live), len(staged))}
	}
	for _, key := range slices.Concat(live, staged) {
		if err := b.requireRotatable(session, key, attrs.SymmetricAlgorithm.KeySize()); err != nil {
			return err
		}
	}
	if len(live) == 0 {
		return b.finishRotationInSession(session, attrs, staged[0])
	}
	if err := b.prepareByteCount(attrs); err != nil {
		return err
	}
	newKey, err := b.stageReplacement(session, attrs, live[0], staged)
	if err != nil {
		return err
	}
	if err := b.destroyReplacedKey(session, attrs, live[0]); err != nil {
		return err
	}
	return b.finishRotationInSession(session, attrs, newKey)
}

// requireRotatable refuses a key that is extractable or whose size is not
// bits. A token that does not tell gets the same refusal: the policy or the
// strength of the key would be lost unnoticed.
func (b *Backend) requireRotatable(session pkcs11.SessionHandle, key pkcs11.ObjectHandle, bits int) error {
	answer, err := b.p11ctx.GetAttributeValue(session, key, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, nil),
	})
	if err != nil {
		return &errs.Joined{Lead: backend.ErrOperationNotSupported, Detail: "read CKA_EXTRACTABLE and CKA_VALUE_LEN", Cause: err}
	}
	return checkRotatable(answer, bits)
}

// checkRotatable accepts only an answer to a read of CKA_EXTRACTABLE and
// CKA_VALUE_LEN that says CK_FALSE and a size of bits.
func checkRotatable(answer []*pkcs11.Attribute, bits int) error {
	if checkKeyAnswer(answer, 2) != nil || len(answer[0].Value) != 1 {
		return &errs.Joined{Lead: backend.ErrOperationNotSupported, Detail: "read CKA_EXTRACTABLE and CKA_VALUE_LEN", Cause: errShortKeyAnswer}
	}
	if answer[0].Value[0] != 0 {
		return &errs.Detail{Err: backend.ErrOperationNotSupported, Detail: "the key is extractable, and its replacement would not be"}
	}
	if held := ckULong(answer[1].Value) * 8; held != uint(bits) {
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("the key has %d bits, and a replacement of %d was requested", held, bits)}
	}
	return nil
}

// stageReplacement returns the staged key that is to replace oldKey: the one an
// earlier rotation left, or a new one. It proves that the token holds both
// apart and lets the staged one be renamed, before the old key is touched. Of
// the keys on the token it destroys only one that it generated itself.
func (b *Backend) stageReplacement(session pkcs11.SessionHandle, attrs *types.KeyAttributes, oldKey pkcs11.ObjectHandle, staged []pkcs11.ObjectHandle) (pkcs11.ObjectHandle, error) {
	stagedName := createKeyID(attrs) + stagedKeySuffix
	discard := func(pkcs11.ObjectHandle) error { return nil }
	if len(staged) == 0 {
		key, err := b.generateNamedSecretKey(session, stagedName, attrs.SymmetricAlgorithm.KeySize())
		if err != nil {
			return 0, err
		}
		staged = []pkcs11.ObjectHandle{key}
		discard = func(key pkcs11.ObjectHandle) error { return b.discardStagedKey(session, attrs, key) }
	}
	newKey := staged[0]

	heldLive, heldStaged, err := b.findLiveAndStaged(session, attrs)
	if err != nil {
		return 0, errors.Join(err, discard(newKey))
	}
	if len(heldLive) == 0 && slices.Equal(heldStaged, staged) {
		// The staged key may be the only one left, so it is not destroyed.
		return 0, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: "the old key went away when the new one was generated"}
	}
	if !slices.Equal(heldLive, []pkcs11.ObjectHandle{oldKey}) || !slices.Equal(heldStaged, staged) {
		return 0, errors.Join(
			&errs.Detail{Err: backend.ErrOperationNotSupported, Detail: "the token does not hold the old key and one replacement side by side"},
			discard(newKey))
	}
	if err := b.renameSecretKey(session, newKey, stagedName); err != nil {
		return 0, errors.Join(&errs.Joined{Lead: backend.ErrOperationNotSupported, Detail: "the token does not rename a key", Cause: err}, discard(newKey))
	}
	return newKey, nil
}

// destroyReplacedKey destroys the old key and proves by a search that no key
// has the name. On an error the staged key stays: whether the old key is
// still there may be unknown, and another process may be rotating it too.
func (b *Backend) destroyReplacedKey(session pkcs11.SessionHandle, attrs *types.KeyAttributes, oldKey pkcs11.ObjectHandle) error {
	destroyErr := ctxDestroyObject(b.p11ctx, session, oldKey)
	held, err := b.findAllObjects(session, secretKeyTemplate(attrs))
	if err != nil {
		return errors.Join(destroyErr, &errs.Wrapped{Msg: "verify that the old key is gone", Err: err})
	}
	if slices.Contains(held, oldKey) {
		if destroyErr == nil {
			destroyErr = hardware.ErrDeleteNotSupportedOnToken
		}
		return &errs.Wrapped{Msg: "destroy the old key", Err: destroyErr}
	}
	return nil
}

// finishRotationInSession gives the staged key the name of the key it replaced,
// which is gone. It can be repeated: until the label, which it writes last, is
// changed, the key is found as the staged one. Caller must hold b.secretKeyUse
// and b.mu for writing.
func (b *Backend) finishRotationInSession(session pkcs11.SessionHandle, attrs *types.KeyAttributes, staged pkcs11.ObjectHandle) error {
	err := b.prepareByteCount(attrs)
	if err == nil && b.tracker != nil {
		err = b.tracker.ResetTracking(createKeyID(attrs))
	}
	if err == nil {
		err = b.renameSecretKey(session, staged, createKeyID(attrs))
	}
	if err != nil {
		return &errs.Wrapped{Msg: "the old key is gone and the new one does not have the name yet; rotating again finishes this", Err: err}
	}
	held, err := b.findAllObjects(session, secretKeyTemplate(attrs))
	if err != nil {
		return &errs.Wrapped{Msg: "verify that the new key has the name", Err: err}
	}
	if !slices.Equal(held, []pkcs11.ObjectHandle{staged}) {
		return &errs.Detail{Err: backend.ErrOperationNotSupported, Detail: fmt.Sprintf("%d keys have the name after the new key took it", len(held))}
	}
	return nil
}

// finishRotation finishes a rotation of the key attrs names that stopped after
// the old key was destroyed. It does nothing when the name has a key.
func (b *Backend) finishRotation(attrs *types.KeyAttributes) error {
	b.secretKeyUse.Lock()
	defer b.secretKeyUse.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pool == nil {
		return ErrNotInitialized
	}
	err := b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		live, staged, err := b.findLiveAndStaged(session, attrs)
		if err != nil || len(live) > 0 || len(staged) == 0 {
			return err
		}
		if len(staged) > 1 {
			return &errs.Detail{Err: backend.ErrOperationNotSupported, Detail: fmt.Sprintf("%d replacements are staged", len(staged))}
		}
		return b.finishRotationInSession(session, attrs, staged[0])
	})
	if err != nil {
		return &errs.Wrapped{Msg: "finish the rotation of AES key " + attrs.CN, Err: err}
	}
	return nil
}

// renameSecretKey writes name to CKA_ID and then to CKA_LABEL.
func (b *Backend) renameSecretKey(session pkcs11.SessionHandle, key pkcs11.ObjectHandle, name string) error {
	if err := ctxSetAttributeValue(b.p11ctx, session, key, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(name))}); err != nil {
		return &errs.Wrapped{Msg: "set CKA_ID", Err: err}
	}
	if err := ctxSetAttributeValue(b.p11ctx, session, key, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_LABEL, name)}); err != nil {
		return &errs.Wrapped{Msg: "set CKA_LABEL", Err: err}
	}
	return nil
}

// discardStagedKey destroys the staged key of a rotation that did not happen
// and proves that it is gone.
func (b *Backend) discardStagedKey(session pkcs11.SessionHandle, attrs *types.KeyAttributes, key pkcs11.ObjectHandle) error {
	err := ctxDestroyObject(b.p11ctx, session, key)
	held, findErr := b.findAllObjects(session, stagedKeyTemplate(attrs))
	if findErr == nil && !slices.Contains(held, key) {
		return nil
	}
	if err == nil && findErr == nil {
		err = hardware.ErrDeleteNotSupportedOnToken
	}
	return &errs.Wrapped{Msg: "the unused staged key may still be on the token", Err: errors.Join(err, findErr)}
}

// errRotationUnfinished reports that a rotation destroyed the old key and
// stopped before the new one had the name.
var errRotationUnfinished = &errs.Message{Msg: "the key's rotation is not finished"}

// findKeyForUse finds the key e encrypts and decrypts with. It never returns a
// staged key: when that is all there is, the error is errRotationUnfinished,
// which withFinishedRotation handles. The name is searched for again at the
// end, since another process may have finished a rotation between the first two
// searches.
func (b *Backend) findKeyForUse(session pkcs11.SessionHandle, attrs *types.KeyAttributes) (pkcs11.ObjectHandle, error) {
	handle, err := b.findOneObject(session, secretKeyTemplate(attrs))
	if err != nil || handle != 0 {
		return handle, err
	}
	staged, err := b.findOneObject(session, stagedKeyTemplate(attrs))
	if err != nil {
		return 0, err
	}
	if staged != 0 {
		return 0, errRotationUnfinished
	}
	if handle, err = b.findOneObject(session, secretKeyTemplate(attrs)); err != nil {
		return 0, err
	}
	if handle == 0 {
		return 0, &errs.Message{Msg: fmt.Sprintf("key not found: %s", attrs.CN)}
	}
	return handle, nil
}

// prepareByteCount makes sure that the key has an AEAD byte limit: the one set
// for it stays, and a key without one gets the default, as a generated key
// does.
func (b *Backend) prepareByteCount(attrs *types.KeyAttributes) error {
	if b.tracker == nil {
		return nil
	}
	keyID := createKeyID(attrs)
	options, err := b.tracker.GetAEADOptions(keyID)
	if err == nil && options == nil {
		err = b.tracker.SetAEADOptions(keyID, types.DefaultAEADOptions())
	}
	if err != nil {
		return &errs.Wrapped{Msg: "prepare the byte count of the new key", Err: err}
	}
	return nil
}

// GenerateRandom generates cryptographically secure random bytes using the HSM's
// hardware random number generator. This provides true hardware entropy from the PKCS#11 device.
//
// Parameters:
//   - length: Number of random bytes to generate (must be > 0)
//
// Returns the random bytes or an error if generation fails.
//
// Note: Some PKCS#11 devices have limits on the maximum number of bytes that can
// be generated in a single call. If you need more than 1024 bytes, consider making
// multiple calls.
func (b *Backend) GenerateRandom(length int) ([]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.pool == nil {
		return nil, ErrNotInitialized
	}

	if length <= 0 {
		return nil, &errs.Message{Msg: fmt.Sprintf("pkcs11: invalid length %d, must be > 0", length)}
	}

	var randomBytes []byte
	err := b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		var err error
		randomBytes, err = b.p11ctx.GenerateRandom(session, length)
		if err != nil {
			return &errs.Wrapped{Msg: "pkcs11: failed to generate random bytes", Err: err}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return randomBytes, nil
}

// Close releases the PKCS#11 session pool and any associated resources.
// This method is idempotent and can be called multiple times safely.
func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	var err error
	if b.pool != nil {
		err = b.pool.Close()
		b.pool = nil
	}

	if b.p11ctx != nil && b.ownsP11ctx {
		if b.ownsP11Init {
			if finalizeErr := b.p11ctx.Finalize(); finalizeErr != nil {
				err = errors.Join(err, finalizeErr)
			}
		}
		b.p11ctx.Destroy()
		b.p11ctx = nil
	}

	return err
}

// Initialize sets up the PKCS#11 token with the provided SO PIN and user PIN.
// This is typically done once during initial token setup.
//
// For SoftHSM, this will automatically configure and initialize the token.
// For hardware HSMs, ensure the token is properly set up before calling this method.
//
// Parameters:
//   - soPIN: Security Officer PIN (administrative)
//   - userPIN: User PIN (for normal operations)
//
// Returns ErrAlreadyInitialized if the token is already initialized.
func (b *Backend) Initialize(soPIN, userPIN string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Validate PIN lengths
	if len(soPIN) < 4 {
		return ErrInvalidSOPINLength
	}
	if len(userPIN) < 4 {
		return ErrInvalidPINLength
	}

	soSecret, err := types.NewLiteralSecretValue(context.Background(), []byte(soPIN))
	if err != nil {
		return err
	}
	userSecret, err := types.NewLiteralSecretValue(context.Background(), []byte(userPIN))
	if err != nil {
		return err
	}
	b.config.SOPIN = soSecret
	b.config.PIN = userSecret

	// If pool already exists, we're already initialized
	if b.pool != nil {
		return ErrAlreadyInitialized
	}

	// Initialize token using low-level PKCS#11
	if err := b.initializeToken(soPIN, userPIN); err != nil {
		// If already initialized, that's okay
		if !errors.Is(err, ErrAlreadyInitialized) {
			return &errs.Wrapped{Msg: "failed to initialize token", Err: err}
		}
	}

	// Login to establish session pool
	return b.loginUser(userPIN)
}

// Login authenticates with the PKCS#11 token using the user PIN.
// This must be called before performing cryptographic operations.
//
// The method uses a cached context if available to avoid re-initialization.
//
// Returns an error if login fails or if the token is not initialized.
func (b *Backend) Login() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.config.PIN == nil {
		return ErrInvalidUserPIN
	}

	pin, err := b.userPIN()
	if err != nil {
		return err
	}
	return b.loginUser(pin)
}

// loginUser initializes the raw PKCS#11 context and creates the session pool.
// Must be called with mutex held.
func (b *Backend) loginUser(pin string) error {
	// Initialize raw PKCS#11 context if not already done
	if b.p11ctx == nil {
		p := pkcs11.New(b.config.Library)
		if p == nil {
			return &errs.Message{Msg: fmt.Sprintf("failed to load PKCS#11 library: %s", b.config.Library)}
		}
		// C_Initialize/C_Finalize are process-global, not per-Ctx: only the
		// backend whose call actually performed the initialization may
		// Finalize it later. A backend that attaches to a library another
		// backend already initialized (CKR_CRYPTOKI_ALREADY_INITIALIZED) must
		// leave ownsP11Init false, or Close on both backends calls C_Finalize
		// on the one shared module and the second call fails with
		// CKR_CRYPTOKI_NOT_INITIALIZED (see errors.Join on Close's return).
		// Destroying this backend's own *pkcs11.Ctx (unloading its private
		// dlopen handle) is independent of that and always safe, so
		// ownsP11ctx stays true regardless.
		ownsInit := true
		if err := p.Initialize(); err != nil {
			if !isCKR(err, pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED) {
				p.Destroy()
				return &errs.Wrapped{Msg: "failed to initialize PKCS#11", Err: err}
			}
			ownsInit = false
		}
		b.p11ctx = p
		b.ownsP11ctx = true
		b.ownsP11Init = ownsInit
	}

	// Resolve slot by token label or configured slot number
	slotID, err := b.resolveSlot()
	if err != nil {
		return &errs.Wrapped{Msg: "failed to resolve slot", Err: err}
	}

	// Create session pool
	poolSize := b.config.SessionPoolSize
	if poolSize <= 0 {
		poolSize = DefaultSessionPoolSize
	}
	pool, err := NewSessionPool(b.p11ctx, slotID, pin, poolSize)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to create session pool", Err: err}
	}
	b.pool = pool

	b.attachSlotModel()

	// Probe for quantum mechanism support after establishing context
	b.probeQuantumMechanisms()

	return nil
}

// resolveSlot determines the PKCS#11 slot ID based on configuration.
// If a slot number is configured, it is used directly. Otherwise, the slot
// is resolved by matching the token label against available tokens.
func (b *Backend) resolveSlot() (uint, error) {
	if b.config.Slot != nil {
		return uint(*b.config.Slot), nil
	}

	slots, err := b.p11ctx.GetSlotList(true)
	if err != nil {
		return 0, &errs.Wrapped{Msg: "failed to get slot list", Err: err}
	}
	if len(slots) == 0 {
		return 0, ErrTokenNotFound
	}

	// If token label is set, find the matching slot
	if b.config.TokenLabel != "" {
		for _, slot := range slots {
			tokenInfo, err := b.p11ctx.GetTokenInfo(slot)
			if err != nil {
				continue
			}
			// PKCS#11 pads token labels with spaces to 32 characters
			if strings.TrimRight(tokenInfo.Label, " ") == strings.TrimRight(b.config.TokenLabel, " ") {
				return slot, nil
			}
		}
		return 0, &errs.Detail{Err: ErrTokenNotFound, Detail: fmt.Sprintf("token label %q not found", b.config.TokenLabel)}
	}

	// Default to first available slot
	return slots[0], nil
}

// initializeToken initializes a PKCS#11 token with SO and user PINs.
// Must be called with mutex held.
func (b *Backend) initializeToken(soPIN, userPIN string) (err error) {
	// Initialize low-level PKCS#11 context
	p := pkcs11.New(b.config.Library)
	if p == nil {
		return &errs.Message{Msg: fmt.Sprintf("failed to load PKCS#11 library: %s", b.config.Library)}
	}

	if err := p.Initialize(); err != nil {
		// Check if already initialized
		if isCKR(err, pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED) {
			p.Destroy()
			return ErrAlreadyInitialized
		}
		p.Destroy()
		return &errs.Wrapped{Msg: "failed to initialize PKCS#11", Err: err}
	}

	defer p.Destroy()
	defer func() {
		if finalizeErr := p.Finalize(); finalizeErr != nil {
			err = errors.Join(err, finalizeErr)
		}
	}()

	// Get token slot
	slots, slotErr := p.GetSlotList(true)
	if slotErr != nil {
		return &errs.Wrapped{Msg: "failed to get slot list", Err: slotErr}
	}

	if len(slots) == 0 {
		return ErrTokenNotFound
	}

	slot := slots[0]
	if b.config.Slot != nil {
		slot = uint(*b.config.Slot)
	}

	// Get token info to check initialization status
	tokenInfo, infoErr := p.GetTokenInfo(slot)
	if infoErr != nil {
		return &errs.Wrapped{Msg: "failed to get token info", Err: infoErr}
	}

	// Check if token needs initialization
	if tokenInfo.Flags&pkcs11.CKF_TOKEN_INITIALIZED == 0 {
		// Initialize token
		if initErr := p.InitToken(slot, soPIN, b.config.TokenLabel); initErr != nil {
			return &errs.Wrapped{Msg: "failed to init token", Err: initErr}
		}

		// Open session and init user PIN
		session, sessionErr := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
		if sessionErr != nil {
			return &errs.Wrapped{Msg: "failed to open session", Err: sessionErr}
		}
		defer func() {
			if closeErr := p.CloseSession(session); closeErr != nil {
				err = errors.Join(err, closeErr)
			}
		}()

		// Login as SO
		if loginErr := p.Login(session, pkcs11.CKU_SO, soPIN); loginErr != nil {
			return &errs.Wrapped{Msg: "failed to login as SO", Err: loginErr}
		}
		defer func() {
			if logoutErr := p.Logout(session); logoutErr != nil {
				err = errors.Join(err, logoutErr)
			}
		}()

		// Initialize user PIN
		if pinErr := p.InitPIN(session, userPIN); pinErr != nil {
			return &errs.Wrapped{Msg: "failed to init user PIN", Err: pinErr}
		}
	} else {
		return ErrAlreadyInitialized
	}

	return nil
}

// GenerateKey dispatches key generation to the appropriate algorithm-specific method.
// Supports RSA, ECDSA, Ed25519, and ML-DSA when QuantumAttributes are specified
// and the token offers it. ML-KEM is refused with backend.ErrNotSupported.
func (b *Backend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	// Check for quantum key generation first
	if attrs.QuantumAttributes != nil {
		return b.generateQuantumKey(attrs)
	}

	switch attrs.KeyAlgorithm {
	case x509.RSA:
		return b.GenerateRSA(attrs)
	case x509.ECDSA:
		return b.GenerateECDSA(attrs)
	case x509.Ed25519:
		return b.GenerateEd25519(attrs)
	default:
		return nil, ErrUnsupportedKeyAlgorithm
	}
}

// quantumFamily describes one post-quantum algorithm family as PKCS#11 v3.2
// models it: the CKA_KEY_TYPE its keys carry, the mechanism that generates
// them, and the mechanism that uses them.
//
// One record per family is the single source of truth for every layer that has
// to agree on those numbers. Generation picks the family from the requested
// parameter set; key lookup picks the same family back out of the CKA_KEY_TYPE
// it reads off the token. Splitting that correspondence across two independent
// switch statements is what previously let generation write a key type that
// lookup did not recognise.
type quantumFamily struct {
	// name is the parameter-set prefix, for example "ML-DSA".
	name string

	// keyType is the CKA_KEY_TYPE that objects of this family carry.
	keyType uint

	// keyPairGen is the CKM_* mechanism that generates a key pair.
	keyPairGen uint

	// operation is the CKM_* mechanism that uses the key.
	operation uint

	// signs reports whether operation is a signature mechanism. ML-KEM is a
	// key-encapsulation mechanism, so C_SignInit and C_VerifyInit are not
	// defined over it and a conforming token answers CKR_MECHANISM_INVALID.
	signs bool

	// supported reports whether the probe found that the token serves this
	// family: an ML-DSA set it generates and signs with, or the ML-KEM
	// generation mechanism.
	supported func(b *Backend) bool
}

// quantumFamilyMLDSA is the ML-DSA (FIPS 204) signature family.
var quantumFamilyMLDSA = &quantumFamily{
	name:       "ML-DSA",
	keyType:    CKK_ML_DSA,
	keyPairGen: CKM_ML_DSA_KEY_PAIR_GEN,
	operation:  CKM_ML_DSA,
	signs:      true,
	supported:  func(b *Backend) bool { return b.supportsMLDSA },
}

// quantumFamilyMLKEM is the ML-KEM (FIPS 203) key-encapsulation family.
var quantumFamilyMLKEM = &quantumFamily{
	name:       "ML-KEM",
	keyType:    CKK_ML_KEM,
	keyPairGen: CKM_ML_KEM_KEY_PAIR_GEN,
	operation:  CKM_ML_KEM,
	signs:      false,
	supported:  func(b *Backend) bool { return b.supportsMLKEM },
}

// quantumFamilies holds every post-quantum family this backend implements.
var quantumFamilies = []*quantumFamily{quantumFamilyMLDSA, quantumFamilyMLKEM}

// quantumFamilyForAlgorithm returns the family that owns a parameter set such
// as "ML-DSA-65", and reports whether one was found.
func quantumFamilyForAlgorithm(algorithm string) (*quantumFamily, bool) {
	for _, family := range quantumFamilies {
		if strings.HasPrefix(algorithm, family.name) {
			return family, true
		}
	}
	return nil, false
}

// parameterSet recovers the exact parameter set a key object's identifier
// encodes, for example "ML-DSA-65" from "signing-key.ml-dsa-65".
//
// The identifier is what generateQuantumKey wrote to CKA_ID and CKA_LABEL, so
// a key this backend created always yields its parameter set. A key some other
// tool put on the token under an identifier of its own choosing yields the
// family name instead: the parameter set is reported metadata, whereas the
// mechanism that actually drives the token comes from CKA_KEY_TYPE, so an
// unrecognised identifier costs precision and not correctness.
func (f *quantumFamily) parameterSet(id []byte) string {
	if _, algorithm, ok := quantumKeyIDToCN(string(id)); ok && strings.HasPrefix(string(algorithm), f.name) {
		return string(algorithm)
	}
	return f.name
}

// generateQuantumKey generates a post-quantum key pair on the HSM using PKCS#11 v3.2 mechanisms.
// It supports ML-DSA (signing). The private key never leaves the HSM hardware; the
// returned wrapper carries the object handles, implements crypto.Signer and signs on
// the token.
//
// A parameter set Capabilities does not declare is refused before any call to the
// token, with an error that is both ErrUnsupportedKeyAlgorithm and
// backend.ErrNotSupported. That is every ML-KEM set, even on a token that lists the
// mechanism, and every ML-DSA set the token does not report that it generates and
// signs with.
func (b *Backend) generateQuantumKey(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pool == nil {
		return nil, ErrNotInitialized
	}

	if attrs.QuantumAttributes == nil {
		return nil, ErrInvalidKeyAttributes
	}

	algorithm := string(attrs.QuantumAttributes.Algorithm)

	family, ok := quantumFamilyForAlgorithm(algorithm)
	if !ok {
		return nil, &errs.Joined{Lead: ErrUnsupportedKeyAlgorithm, Detail: fmt.Sprintf("unsupported quantum algorithm: %s", algorithm), Cause: backend.ErrNotSupported}
	}
	if !family.supported(b) {
		return nil, &errs.Joined{Lead: ErrUnsupportedKeyAlgorithm, Detail: fmt.Sprintf("token does not support %s", algorithm), Cause: backend.ErrNotSupported}
	}
	// Capabilities declares no key-encapsulation set, whatever the token lists.
	if !family.signs {
		return nil, &errs.Joined{Lead: ErrUnsupportedKeyAlgorithm, Detail: fmt.Sprintf("%s keys are not declared by this backend", family.name), Cause: backend.ErrNotSupported}
	}
	// A key generated here is handed back as a signer, so only the sets the
	// token also signs with, those Capabilities declares, are requested from it.
	if family == quantumFamilyMLDSA && !slices.Contains(b.mldsaSets, attrs.QuantumAttributes.Algorithm) {
		return nil, &errs.Joined{Lead: ErrUnsupportedKeyAlgorithm, Detail: fmt.Sprintf("token does not report support for %s", algorithm), Cause: backend.ErrNotSupported}
	}

	id := []byte(createQuantumKeyID(attrs))
	publicKeyTemplate, privateKeyTemplate := quantumKeyTemplates(family.keyType, id)

	var pubHandle, privHandle pkcs11.ObjectHandle
	var value []byte
	err := b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		var err error
		pubHandle, privHandle, err = ctxGenerateQuantumKeyPair(
			b.p11ctx,
			session,
			[]*pkcs11.Mechanism{pkcs11.NewMechanism(family.keyPairGen, nil)},
			publicKeyTemplate,
			privateKeyTemplate,
		)
		if err != nil {
			return err
		}
		if value, err = quantumPublicValue(b.p11ctx, session, pubHandle); err != nil {
			return errors.Join(err, b.discardKeyPair(session, pubHandle, privHandle))
		}
		return nil
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to generate %s key pair", algorithm), Err: err}
	}

	// The same wrapper findKeyPairByID hands back for a key read off the
	// token, so a key is used through one code path whether it was just
	// generated or found later by CKA_ID.
	return newQuantumSigner(family, b.pool, pubHandle, privHandle, id, value), nil
}

// discardKeyPair destroys a key pair whose generation is reported as failed.
func (b *Backend) discardKeyPair(session pkcs11.SessionHandle, handles ...pkcs11.ObjectHandle) error {
	var failed error
	for _, handle := range handles {
		if err := ctxDestroyObject(b.p11ctx, session, handle); err != nil {
			failed = errors.Join(failed, &errs.Wrapped{Msg: "the unused new key pair is still on the token", Err: err})
		}
	}
	return failed
}

// newQuantumSigner builds the wrapper that delegates post-quantum operations on
// a key pair to the token. value is what quantumPublicValue read for the public
// key.
func newQuantumSigner(family *quantumFamily, pool *SessionPool, pubHandle, privHandle pkcs11.ObjectHandle, id, value []byte) *pkcs11MLDSASigner {
	return &pkcs11MLDSASigner{
		publicValue:   value,
		pool:          pool,
		publicHandle:  pubHandle,
		privateHandle: privHandle,
		label:         string(id),
		algorithm:     family.parameterSet(id),
		family:        family,
	}
}

// quantumPublicValue reads the encoded public key (CKA_VALUE) of a post-quantum
// public key object, in the session that found or made the object. It is nil
// when there is no such object, handle 0, or the token does not give the
// value: such a key equals no other. A handle that no longer names an object
// is an error, never a key without a value.
func quantumPublicValue(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, handle pkcs11.ObjectHandle) ([]byte, error) {
	if handle == 0 {
		return nil, nil
	}
	answer, err := ctxReadPublicValue(ctx, session, handle)
	if isCKR(err, pkcs11.CKR_ATTRIBUTE_TYPE_INVALID) {
		return nil, nil
	}
	if err != nil {
		return nil, &errs.Wrapped{Msg: "pkcs11: read post-quantum public key", Err: err}
	}
	if len(answer) != 1 || answer[0] == nil {
		return nil, nil
	}
	return bytes.Clone(answer[0].Value), nil
}

// quantumKeyTemplates builds the public and private CKA templates for a
// post-quantum key pair of the given CKA_KEY_TYPE.
//
// id is written to both CKA_ID and CKA_LABEL, which is the convention every
// generation path in this backend follows. ListKeys recovers the CN and the
// parameter set from CKA_LABEL and resolveKeyID rebuilds CKA_ID from the
// attributes it reported, so a label holding anything else -- the bare CN, for
// instance -- would enumerate a key whose reported CN resolves to a CKA_ID no
// object has, leaving every listed post-quantum key unaddressable.
//
// The private half is created CKA_SENSITIVE and CKA_PRIVATE so the key is
// unreadable and unlistable outside an authenticated session, which is the
// whole point of generating it on the token.
func quantumKeyTemplates(keyType uint, id []byte) (public, private []*pkcs11.Attribute) {
	public = []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, id),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
	}

	private = []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, id),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
	}

	return public, private
}

// GenerateRSA creates an RSA key pair on the HSM with the specified key size.
// The private key never leaves the HSM hardware.
//
// Parameters:
//   - attrs: Key attributes (CN, key type, algorithm, etc.)
//   - keySize: RSA key size in bits (e.g., 2048, 3072, 4096)
//
// Default key size is types.RSAKeySize2048 if keySize is 0. Any other size
// below types.RSAKeySize2048 is refused rather than silently promoted
// (go-xkms#1204).
func (b *Backend) GenerateRSAWithSize(attrs *types.KeyAttributes, keySize int) (crypto.Signer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Apply the default key size when none was named, then refuse anything
	// smaller than types.RSAKeySize2048 outright: a caller that named a
	// specific undersized modulus is told so, not handed an HSM key it never
	// asked for. This runs before the pool-initialized check below so the
	// refusal is reachable -- and unit-testable -- without a live HSM
	// session (go-xkms#1204).
	if keySize == 0 {
		keySize = types.RSAKeySize2048
	}
	if err := types.ValidateRSAKeySize(keySize); err != nil {
		return nil, err
	}

	if b.pool == nil {
		return nil, ErrNotInitialized
	}

	id, err := b.resolveKeyID(attrs)
	if err != nil {
		return nil, err
	}

	soPIN, err := b.soPIN()
	if err != nil {
		return nil, err
	}
	userPIN, err := b.userPIN()
	if err != nil {
		return nil, err
	}
	signer, err := generateRSAKeyPair(b.pool, id, id, keySize, b.config.IsYubiKeyPIV(), soPIN, userPIN)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to generate RSA key", Err: err}
	}

	return signer, nil
}

// GenerateRSA creates an RSA key pair on the HSM with default 2048-bit key size.
// The private key never leaves the HSM hardware.
//
// For custom key sizes, use GenerateRSAWithSize instead.
func (b *Backend) GenerateRSA(attrs *types.KeyAttributes) (crypto.Signer, error) {
	// Extract key size from attributes, default to 2048 if not specified
	keySize := 2048
	if attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize > 0 {
		keySize = attrs.RSAAttributes.KeySize
	}
	return b.GenerateRSAWithSize(attrs, keySize)
}

// GenerateECDSAWithCurve creates an ECDSA key pair on the HSM with the specified curve.
// The private key never leaves the HSM hardware.
//
// Parameters:
//   - attrs: Key attributes (CN, key type, algorithm, etc.)
//   - curve: Elliptic curve (e.g., P-256, P-384, P-521)
//
// Default curve is P-256 if curve is nil.
func (b *Backend) GenerateECDSAWithCurve(attrs *types.KeyAttributes, curve elliptic.Curve) (crypto.Signer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pool == nil {
		return nil, ErrNotInitialized
	}

	// Apply default curve if not specified
	if curve == nil || curve.Params() == nil {
		curve = elliptic.P256()
	}

	id, err := b.resolveKeyID(attrs)
	if err != nil {
		return nil, err
	}

	soPIN, err := b.soPIN()
	if err != nil {
		return nil, err
	}
	userPIN, err := b.userPIN()
	if err != nil {
		return nil, err
	}
	signer, err := generateECDSAKeyPair(b.pool, id, id, curve, b.config.IsYubiKeyPIV(), soPIN, userPIN)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to generate ECDSA key", Err: err}
	}

	return signer, nil
}

// GenerateECDSA creates an ECDSA key pair on the HSM with default P-256 curve.
// The private key never leaves the HSM hardware.
//
// For custom curves, use GenerateECDSAWithCurve instead.
func (b *Backend) GenerateECDSA(attrs *types.KeyAttributes) (crypto.Signer, error) {
	// Extract curve from attributes, default to P-256 if not specified
	var curve elliptic.Curve
	if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
		curve = attrs.ECCAttributes.Curve
	} else {
		curve = elliptic.P256()
	}
	return b.GenerateECDSAWithCurve(attrs, curve)
}

// GenerateEd25519 creates an Ed25519 key pair on the HSM.
// The private key never leaves the HSM hardware.
//
// Note: Ed25519 support requires PKCS#11 v3.0 or later and HSM support for Edwards curves.
// SoftHSM v2.6+ supports Ed25519.
func (b *Backend) GenerateEd25519(attrs *types.KeyAttributes) (crypto.Signer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.config != nil && b.config.IsYubiKeyPIV() {
		return nil, &errs.Detail{Err: ErrUnsupportedKeyAlgorithm, Detail: "YubiKey PIV does not support Ed25519 keys; use ECDSA P-256 or RSA instead"}
	}

	if b.pool == nil {
		return nil, ErrNotInitialized
	}

	id, err := b.resolveKeyID(attrs)
	if err != nil {
		return nil, err
	}

	// CKA_LABEL carries the same key ID as CKA_ID, matching the RSA, ECDSA and
	// secret key generators and the repair step the import path applies after
	// C_UnwrapKey. A generated key and an imported one must be labelled
	// identically or ListKeys reports two different names for the same key.
	label := id

	// Ed25519 OID (1.3.101.112) - RFC 8410
	ed25519OID := []byte{0x06, 0x03, 0x2b, 0x65, 0x70}

	publicKeyTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, CKK_EC_EDWARDS),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, ed25519OID),
	}

	privateKeyTemplate := ed25519PrivateKeyTemplate(label, id)

	var pubKey, privKey pkcs11.ObjectHandle
	err = b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		var err error
		pubKey, privKey, err = b.p11ctx.GenerateKeyPair(
			session,
			[]*pkcs11.Mechanism{pkcs11.NewMechanism(CKM_EC_EDWARDS_KEY_PAIR_GEN, nil)},
			publicKeyTemplate,
			privateKeyTemplate,
		)
		return err
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to generate Ed25519 key pair", Err: err}
	}

	signer, err := newEd25519Signer(b.pool, pubKey, privKey, label)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to read generated Ed25519 public key", Err: err}
	}

	return signer, nil
}

// ed25519PrivateKeyTemplate is the private-key template of a generated
// Ed25519 key labelled label under CKA_ID id. CKA_EXTRACTABLE is set here,
// never left to the token's default (see generatedKeySensitive).
func ed25519PrivateKeyTemplate(label, id []byte) []*pkcs11.Attribute {
	return []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, CKK_EC_EDWARDS),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, generatedKeyExtractable),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
	}
}

// GenerateSecretKey generates an AES secret key on the HSM.
// The secret key never leaves the HSM hardware and can be used for symmetric
// encryption/decryption operations.
//
// Supported key sizes:
//   - 128 bits (16 bytes) - AES-128
//   - 192 bits (24 bytes) - AES-192
//   - 256 bits (32 bytes) - AES-256
//
// Parameters:
//   - attrs: Key attributes (CN, key type, etc.)
//   - keySize: AES key size in bits (128, 192 or 256)
//
// Returns the object handle of the generated secret key, or an error if generation fails.
func (b *Backend) GenerateSecretKey(attrs *types.KeyAttributes, keySize int) (pkcs11.ObjectHandle, error) {
	// NOTE: Caller must hold b.mu.Lock()
	if b.pool == nil {
		return 0, ErrNotInitialized
	}

	var handle pkcs11.ObjectHandle
	err := b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		var err error
		handle, err = b.generateNamedSecretKey(session, createKeyID(attrs), keySize)
		return err
	})
	if err != nil {
		return 0, err
	}

	return handle, nil
}

// generateNamedSecretKey is GenerateSecretKey on a session the caller holds,
// with label for the CKA_LABEL and the CKA_ID.
func (b *Backend) generateNamedSecretKey(session pkcs11.SessionHandle, label string, keySize int) (pkcs11.ObjectHandle, error) {
	// FIPS 197 defines three AES key sizes and PKCS#11 CKM_AES_KEY_GEN accepts
	// all three, so refusing 192 here would reject a size the token advertises
	// as supported through CK_MECHANISM_INFO's ulMinKeySize/ulMaxKeySize range.
	if !validAESKeySizes[keySize] {
		return 0, &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("AES key size %d bits (only 128, 192 and 256 are supported)", keySize)}
	}

	valueLenBytes := uint(keySize / 8)

	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(label)),
		pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, true),
		pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, valueLenBytes),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
	}

	mechanism := []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_KEY_GEN, nil)}

	handle, err := ctxGenerateKey(b.p11ctx, session, mechanism, template)
	if err != nil {
		return 0, &errs.Wrapped{Msg: "failed to generate AES secret key", Err: err}
	}

	return handle, nil
}

// FindSecretKey finds a secret key this backend created or imported. When a
// rotation stopped after the old key was destroyed, that is its replacement.
//
// Parameters:
//   - attrs: Key attributes including the CN to search for
//
// Returns the object handle of the secret key, or an error if not found.
func (b *Backend) FindSecretKey(attrs *types.KeyAttributes) (pkcs11.ObjectHandle, error) {
	if b.pool == nil {
		return 0, ErrNotInitialized
	}

	var handle pkcs11.ObjectHandle
	err := b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		found, searchErr := b.pool.FindObjectHandle(session, secretKeyTemplate(attrs))
		if searchErr == nil && found == 0 {
			found, searchErr = b.pool.FindObjectHandle(session, stagedKeyTemplate(attrs))
		}
		if searchErr != nil {
			return &errs.Wrapped{Msg: "failed to find objects", Err: searchErr}
		}
		if found == 0 {
			return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
		}
		handle = found
		return nil
	})
	if err != nil {
		return 0, err
	}
	return handle, nil
}

// GetKey retrieves an existing private key by its attributes.
// For PKCS#11, this returns a crypto.Signer that performs operations on the HSM.
// The private key material never leaves the hardware module.
func (b *Backend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	// Delegate to Signer since PKCS#11 keys are always hardware-backed signers
	return b.Signer(ctx, attrs)
}

// GetSignerByID retrieves a crypto.Signer for the specified key by name.
func (b *Backend) GetSignerByID(keyID string) (crypto.Signer, error) {
	attrs := &types.KeyAttributes{
		CN:        keyID,
		KeyType:   backend.KEY_TYPE_SIGNING,
		StoreType: backend.STORE_PKCS11,
	}
	key, err := b.GetKey(context.Background(), attrs)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("key %s does not implement crypto.Signer", keyID)}
	}
	return signer, nil
}

// GetDecrypterByID retrieves a crypto.Decrypter for the specified key by name.
func (b *Backend) GetDecrypterByID(keyID string) (crypto.Decrypter, error) {
	attrs := &types.KeyAttributes{
		CN:        keyID,
		KeyType:   backend.KEY_TYPE_ENCRYPTION,
		StoreType: backend.STORE_PKCS11,
	}
	key, err := b.GetKey(context.Background(), attrs)
	if err != nil {
		return nil, err
	}
	decrypter, ok := key.(crypto.Decrypter)
	if !ok {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("key %s does not implement crypto.Decrypter", keyID)}
	}
	return decrypter, nil
}

// Signer returns a crypto.Signer for the specified key.
// The signer performs operations using the HSM without exposing private key material.
func (b *Backend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.pool == nil {
		return nil, ErrNotInitialized
	}

	id, err := b.resolveKeyID(attrs)
	if err != nil {
		return nil, err
	}

	signer, err := findKeyPairByID(b.pool, id)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to find key", Err: err}
	}
	if signer == nil {
		return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
	}

	return signer, nil
}

// Sign signs a digest using the specified key on the HSM.
func (b *Backend) Sign(attrs *types.KeyAttributes, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	signer, err := b.Signer(context.Background(), attrs)
	if err != nil {
		return nil, err
	}

	return signer.Sign(nil, digest, opts)
}

// Verify verifies a signature using the public key.
// Classical signatures are checked in software using the public key retrieved
// from the HSM; post-quantum signatures are checked on the token.
//
// For RSA, attrs.SignatureAlgorithm selects both the digest and the padding
// scheme; see verifyRSA for why it is required rather than defaulted. For
// ECDSA the signature is ASN.1 DER as CKM_ECDSA produces it via the signer.
// For Ed25519 the digest argument is the message itself, because Ed25519
// signs the message rather than a pre-computed digest (RFC 8032 section 4).
// For ML-DSA the digest argument is likewise the message, and the check runs
// on the token because Go's standard library has no ML-DSA public key type to
// verify against in software.
func (b *Backend) Verify(attrs *types.KeyAttributes, digest, signature []byte) error {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.pool == nil {
		return ErrNotInitialized
	}

	id, err := b.resolveKeyID(attrs)
	if err != nil {
		return err
	}

	signer, err := findKeyPairByID(b.pool, id)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to find key", Err: err}
	}
	if signer == nil {
		return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
	}

	return verifyPublicKey(signer.Public(), attrs, digest, signature)
}

// verifyPublicKey routes a signature check to the scheme that belongs to the
// public key the token handed back.
//
// It is separate from Verify so the routing can be exercised for a key type the
// test token cannot hold: SoftHSM2 refuses post-quantum objects, so the ML-DSA
// branch is unreachable through Verify itself.
func verifyPublicKey(public crypto.PublicKey, attrs *types.KeyAttributes, digest, signature []byte) error {
	switch pub := public.(type) {
	case *rsa.PublicKey:
		return verifyRSA(pub, attrs, digest, signature)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest, signature) {
			return signatureRejected()
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, digest, signature) {
			return signatureRejected()
		}
		return nil
	case *pkcs11QuantumPublicKey:
		return verifyQuantum(pub, digest, signature)
	default:
		return &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: "unsupported key type for verification"}
	}
}

// verifyQuantum checks a post-quantum signature with C_VerifyInit and C_Verify
// against the public key object on the token.
//
// The token is the only thing that can answer: the private key never left it,
// the public half is an opaque object handle rather than exportable bytes for
// any type Go models, and CKM_ML_DSA is defined over the message, so digest
// carries the message itself.
//
// A signature the token rejects is reported as a verification failure, matching
// the classical branches, while a device or session fault keeps its CKR_ detail
// so an outage is not mistaken for a bad signature.
func verifyQuantum(pub *pkcs11QuantumPublicKey, digest, signature []byte) error {
	if pub.family == nil {
		return &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: "post-quantum public key has no algorithm family"}
	}
	if !pub.family.signs {
		return &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("%s is a key encapsulation mechanism and produces no signature to verify", pub.algorithm)}
	}
	if pub.pool == nil {
		return &errs.Message{Msg: "pkcs11: session pool not initialized"}
	}

	return pub.pool.WithSession(func(session pkcs11.SessionHandle) error {
		if err := pub.pool.Ctx().VerifyInit(session, []*pkcs11.Mechanism{
			pkcs11.NewMechanism(pub.family.operation, nil),
		}, pub.handle); err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("pkcs11: %s VerifyInit", pub.algorithm), Err: err}
		}

		if err := pub.pool.Ctx().Verify(session, digest, signature); err != nil {
			if isSignatureRejection(err) {
				return signatureRejected()
			}
			return &errs.Wrapped{Msg: fmt.Sprintf("pkcs11: %s Verify", pub.algorithm), Err: err}
		}
		return nil
	})
}

// signatureRejections holds the CKR_ codes a token returns when C_Verify
// completes and the signature does not check out, as opposed to the codes that
// report the operation could not be carried out at all.
var signatureRejections = map[pkcs11.Error]bool{
	pkcs11.CKR_SIGNATURE_INVALID:   true,
	pkcs11.CKR_SIGNATURE_LEN_RANGE: true,
}

// isSignatureRejection reports whether a C_Verify error means the token
// checked the signature and found it wrong.
func isSignatureRejection(err error) bool {
	var ckr pkcs11.Error
	if !errors.As(err, &ckr) {
		return false
	}
	return signatureRejections[ckr]
}

// signatureRejected is the error of a check that completed and found the
// signature wrong, marked backend.ErrSignatureInvalid so a caller does not
// read a device or session fault as an invalid signature.
func signatureRejected() error {
	return backend.RejectSignature(&errs.Message{Msg: "signature verification failed"})
}

// rsaScheme describes how one x509.SignatureAlgorithm verifies an RSA
// signature: the digest it is defined over, and the padding scheme.
type rsaScheme struct {
	hash   crypto.Hash
	verify func(pub *rsa.PublicKey, hash crypto.Hash, digest, signature []byte) error
}

// rsaSchemes maps an RSA signature algorithm to its digest and padding scheme.
//
// The two paddings are kept apart deliberately. Verifying a PSS signature as
// PKCS#1 v1.5 (or the reverse) does not merely fail: it answers a question the
// caller did not ask, so a signature could be accepted under a scheme the
// caller never agreed to. SHA-1 algorithms are absent because a SHA-1 RSA
// signature is not a result this backend will vouch for.
var rsaSchemes = map[x509.SignatureAlgorithm]rsaScheme{
	x509.SHA256WithRSA:    {hash: crypto.SHA256, verify: verifyRSAPKCS1v15},
	x509.SHA384WithRSA:    {hash: crypto.SHA384, verify: verifyRSAPKCS1v15},
	x509.SHA512WithRSA:    {hash: crypto.SHA512, verify: verifyRSAPKCS1v15},
	x509.SHA256WithRSAPSS: {hash: crypto.SHA256, verify: verifyRSAPSS},
	x509.SHA384WithRSAPSS: {hash: crypto.SHA384, verify: verifyRSAPSS},
	x509.SHA512WithRSAPSS: {hash: crypto.SHA512, verify: verifyRSAPSS},
}

// verifyRSA verifies an RSA signature over digest using the scheme named by
// attrs.SignatureAlgorithm.
//
// The algorithm has to be stated rather than inferred. attrs.Hash names the
// digest but says nothing about the padding, and PKCS#1 v1.5 and PSS are not
// interchangeable, so defaulting to either one would decide on the caller's
// behalf which scheme a signature is accepted under. A missing or unsupported
// algorithm is reported as backend.ErrInvalidAlgorithm naming the field.
func verifyRSA(pub *rsa.PublicKey, attrs *types.KeyAttributes, digest, signature []byte) error {
	if attrs.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: "RSA verification requires KeyAttributes.SignatureAlgorithm; PKCS#1 v1.5 and PSS cannot be distinguished from the digest alone"}
	}

	scheme, ok := rsaSchemes[attrs.SignatureAlgorithm]
	if !ok {
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("unsupported RSA signature algorithm: %s", attrs.SignatureAlgorithm)}
	}

	if attrs.Hash != crypto.Hash(0) && attrs.Hash != scheme.hash {
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("KeyAttributes.Hash is %s but %s is defined over %s", attrs.Hash, attrs.SignatureAlgorithm, scheme.hash)}
	}

	if len(digest) != scheme.hash.Size() {
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("%s expects a %d byte digest, got %d", attrs.SignatureAlgorithm, scheme.hash.Size(), len(digest))}
	}

	return scheme.verify(pub, scheme.hash, digest, signature)
}

// verifyRSAPKCS1v15 verifies an RFC 8017 RSASSA-PKCS1-v1_5 signature.
func verifyRSAPKCS1v15(pub *rsa.PublicKey, hash crypto.Hash, digest, signature []byte) error {
	if err := rsa.VerifyPKCS1v15(pub, hash, digest, signature); err != nil {
		return signatureRejected()
	}
	return nil
}

// verifyRSAPSS verifies an RFC 8017 RSASSA-PSS signature.
//
// The salt length is taken from the signature (rsa.PSSSaltLengthAuto) because
// the signer's choice is recoverable from the encoding and is not part of the
// agreement between signer and verifier.
func verifyRSAPSS(pub *rsa.PublicKey, hash crypto.Hash, digest, signature []byte) error {
	opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: hash}
	if err := rsa.VerifyPSS(pub, hash, digest, signature, opts); err != nil {
		return signatureRejected()
	}
	return nil
}

// Pool returns the session pool. Returns nil if not initialized.
func (b *Backend) Pool() *SessionPool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.pool
}

// SetSessionPool allows an external manager to inject a pre-created session pool.
// This is the key integration point that eliminates the dual-init problem — the
// PKCS#11 module manager can create a pool and share it with the backend.
// The pool's slot is then the token of every key operation: KeyCustody,
// DeriveKeyECDH and DeleteKey all run on its sessions, whatever slot the
// configuration names.
func (b *Backend) SetSessionPool(pool *SessionPool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pool = pool
	b.p11ctx = pool.Ctx()
	b.ownsP11ctx = false
	b.ownsP11Init = false
	b.probeQuantumMechanisms()
}

// findKey finds a key object by its resolved CKA_ID.
// Must be called with mutex held.
//
// The CKA_ID comes from resolveKeyID, the same routing Signer uses, so a PIV
// or post-quantum key is looked up under the identifier it was created with
// rather than under a CN-and-algorithm composite it does not carry.
func (b *Backend) findKey(attrs *types.KeyAttributes) (crypto.Signer, error) {
	if b.pool == nil {
		return nil, ErrNotInitialized
	}

	id, err := b.resolveKeyID(attrs)
	if err != nil {
		return nil, err
	}

	signer, err := findKeyPairByID(b.pool, id)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to find key", Err: err}
	}
	if signer == nil {
		return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
	}

	return signer, nil
}

// signerFactory builds the wrapper that performs operations on one key pair,
// from the handles findKeyPairByID located on the token.
type signerFactory func(pool *SessionPool, pubHandle, privHandle pkcs11.ObjectHandle, id []byte) (crypto.Signer, error)

// signerFactories maps CKA_KEY_TYPE to the wrapper construction for that key
// type.
//
// Every key type keyTypeDecoders can enumerate must appear here. Signer, Sign,
// Verify and findKey all reach the token through this table, so a key type that
// is listable but missing here describes a key that can be generated and
// enumerated and then never used again.
var signerFactories = map[uint]signerFactory{
	pkcs11.CKK_RSA: newRSASigner,
	pkcs11.CKK_EC:  newECDSASigner,
	CKK_EC_EDWARDS: newEd25519Signer,
	CKK_ML_DSA:     quantumSignerFactory(quantumFamilyMLDSA),
	CKK_ML_KEM:     quantumSignerFactory(quantumFamilyMLKEM),
}

// newRSASigner builds the wrapper for an RSA key pair. The public key is read
// off the token so signatures can be verified without another lookup.
func newRSASigner(pool *SessionPool, pubHandle, privHandle pkcs11.ObjectHandle, id []byte) (crypto.Signer, error) {
	pub, err := exportRSAPublicKey(pool, pubHandle)
	if err != nil {
		return nil, err
	}
	return &pkcs11RSASigner{
		pool:          pool,
		privateHandle: privHandle,
		publicKey:     pub,
		label:         string(id),
	}, nil
}

// newECDSASigner builds the wrapper for an EC key pair.
func newECDSASigner(pool *SessionPool, pubHandle, privHandle pkcs11.ObjectHandle, id []byte) (crypto.Signer, error) {
	pub, err := exportECDSAPublicKey(pool, pubHandle)
	if err != nil {
		return nil, err
	}
	return &pkcs11ECDSASigner{
		pool:          pool,
		privateHandle: privHandle,
		publicKey:     pub,
		label:         string(id),
	}, nil
}

// newEd25519Signer builds the wrapper for an Edwards key pair. The public key
// is read off the token here, like newRSASigner and newECDSASigner do for
// their key types, so a construction failure is reported to the caller
// instead of being deferred to a later, error-swallowing Public() call.
func newEd25519Signer(pool *SessionPool, pubHandle, privHandle pkcs11.ObjectHandle, id []byte) (crypto.Signer, error) {
	pub, err := exportEd25519PublicKey(pool, pubHandle)
	if err != nil {
		return nil, err
	}
	return &pkcs11Ed25519Signer{
		pool:           pool,
		publicHandle:   pubHandle,
		privateHandle:  privHandle,
		label:          string(id),
		publicKeyBytes: pub,
	}, nil
}

// exportEd25519PublicKey reads CKA_EC_POINT off a PKCS#11 Ed25519 public key
// object and decodes it to the raw 32-byte Ed25519 public key.
func exportEd25519PublicKey(pool *SessionPool, pubHandle pkcs11.ObjectHandle) (ed25519.PublicKey, error) {
	var pub ed25519.PublicKey
	err := pool.WithSession(func(session pkcs11.SessionHandle) error {
		attrs, err := pool.Ctx().GetAttributeValue(session, pubHandle, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
		})
		if err != nil {
			return &errs.Wrapped{Msg: "pkcs11: get Ed25519 public key attributes", Err: err}
		}
		if len(attrs) == 0 || len(attrs[0].Value) == 0 {
			return &errs.Detail{Err: ErrInvalidKeyAttributes, Detail: "missing EC point"}
		}

		ecPoint := attrs[0].Value

		// CKA_EC_POINT is DER-encoded: an OCTET STRING wrapping the raw
		// 32-byte point, i.e. 0x04 0x20 <32 bytes>. Some tokens report the
		// bare point instead; both are accepted, anything else is not.
		switch {
		case len(ecPoint) == 34 && ecPoint[0] == 0x04 && ecPoint[1] == 0x20:
			pub = ed25519.PublicKey(append([]byte(nil), ecPoint[2:34]...))
		case len(ecPoint) == ed25519.PublicKeySize:
			pub = ed25519.PublicKey(append([]byte(nil), ecPoint...))
		default:
			return &errs.Detail{
				Err:    ErrInvalidKeyAttributes,
				Detail: fmt.Sprintf("CKA_EC_POINT has unexpected length %d for Ed25519", len(ecPoint)),
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pub, nil
}

// quantumSignerFactory builds the signerFactory for one post-quantum family,
// binding the family so the wrapper drives the token with the mechanism that
// belongs to the key type it was found under.
//
// The signer has no public value yet. findKeyPairByID sets the one it read in
// the session that found the public key.
func quantumSignerFactory(family *quantumFamily) signerFactory {
	return func(pool *SessionPool, pubHandle, privHandle pkcs11.ObjectHandle, id []byte) (crypto.Signer, error) {
		return newQuantumSigner(family, pool, pubHandle, privHandle, id, nil), nil
	}
}

// findKeyPairByID locates a key pair on the token by CKA_ID and returns the
// wrapper for its key type, dispatched through signerFactories.
// Returns nil, nil if no key is found.
func findKeyPairByID(pool *SessionPool, id []byte) (crypto.Signer, error) {
	var keyType uint
	var privHandle, pubHandle pkcs11.ObjectHandle
	var found bool
	var quantumValue []byte

	err := pool.WithSession(func(session pkcs11.SessionHandle) error {
		// Find private key (any type)
		priv, err := pool.FindObjectHandle(session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		})
		if err != nil {
			return &errs.Wrapped{Msg: "pkcs11: find private key", Err: err}
		}
		if priv == 0 {
			return nil // not found
		}
		privHandle = priv

		// Get key type
		attrs, err := pool.Ctx().GetAttributeValue(session, privHandle, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil),
		})
		if err != nil {
			return &errs.Wrapped{Msg: "pkcs11: GetAttributeValue for key type", Err: err}
		}
		if len(attrs) == 0 || len(attrs[0].Value) == 0 {
			return &errs.Message{Msg: "pkcs11: could not determine key type"}
		}
		keyType = ckULong(attrs[0].Value)

		// Find public key
		pub, err := pool.FindObjectHandle(session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		})
		if err != nil {
			return &errs.Wrapped{Msg: "pkcs11: find public key", Err: err}
		}
		pubHandle = pub
		found = true
		if slices.ContainsFunc(quantumFamilies, func(f *quantumFamily) bool { return f.keyType == keyType }) {
			quantumValue, err = quantumPublicValue(pool.Ctx(), session, pubHandle)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}

	newSigner, ok := signerFactories[keyType]
	if !ok {
		return nil, &errs.Detail{Err: ErrUnsupportedKeyAlgorithm, Detail: fmt.Sprintf("unknown key type 0x%04x", keyType)}
	}
	signer, err := newSigner(pool, pubHandle, privHandle, id)
	if quantum, ok := signer.(*pkcs11MLDSASigner); ok {
		quantum.publicValue = quantumValue
	}
	return signer, err
}

// resolveKeyID determines the PKCS#11 CKA_ID for a key based on:
//  1. KeyAttributes.PIVSlot (explicit PIV slot from caller) - highest priority
//  2. Config.Slot for YubiKey PIV (existing behavior)
//  3. createQuantumKeyID for post-quantum keys (CN.quantum-algorithm format)
//  4. createKeyID for generic PKCS#11 tokens (CN.algorithm format)
//
// The post-quantum branch exists because generateQuantumKey writes a CKA_ID
// built from the parameter set, not from KeyAlgorithm, which is unset for an
// ML-DSA or ML-KEM key. Without it every operation that resolves a key by
// attributes would look for "CN." and miss the object entirely.
func (b *Backend) resolveKeyID(attrs *types.KeyAttributes) ([]byte, error) {
	if attrs.PIVSlot != "" {
		slot := pivcert.PIVSlot(attrs.PIVSlot)
		if !slot.IsValid() {
			return nil, &errs.Detail{Err: ErrInvalidKeyAttributes, Detail: fmt.Sprintf("invalid PIV slot: %s", attrs.PIVSlot)}
		}
		ckaID, ok := pivpkcs11.PIVSlotToCKAID(slot)
		if !ok {
			return nil, &errs.Detail{Err: ErrInvalidKeyAttributes, Detail: fmt.Sprintf("no CKA_ID mapping for slot %s", attrs.PIVSlot)}
		}
		return []byte{ckaID}, nil
	}
	if b.config.IsYubiKeyPIV() && b.config.Slot != nil {
		return createSlotID(uint(*b.config.Slot)), nil
	}
	if attrs.QuantumAttributes != nil {
		return []byte(createQuantumKeyID(attrs)), nil
	}
	return []byte(createKeyID(attrs)), nil
}

// createKeyID generates a PKCS#11 object identifier for a key.
// Format: {CN}.{algorithm}
func createKeyID(attrs *types.KeyAttributes) string {
	var id string
	if attrs.KeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		id = fmt.Sprintf("%s.", attrs.CN)
	} else {
		id = fmt.Sprintf("%s.%s", attrs.CN, strings.ToLower(attrs.KeyAlgorithm.String()))
	}
	// Every tenant's login CA key and device-share policy key has one CN,
	// so its token ID carries its tenant: two tenants' keys are two
	// objects, and deleting one never destroys the other. Only those keys
	// take the scoped ID; every other key keeps the unscoped ID. System
	// keys are never scoped.
	if isTenantScopedKeyName(attrs.CN) && !scope.IsSystem(attrs.TenantID) {
		id = tenantKeyIDPrefix + attrs.TenantID + "/" + id
	}
	return id
}

// isTenantScopedKeyName reports whether a key named cn takes a
// tenant-scoped token ID: a login CA key or a device-share policy key, each
// of which every tenant holds under the same name.
func isTenantScopedKeyName(cn string) bool {
	return loginca.IsKeyName(cn) || devicepolicykey.IsKeyName(cn)
}

// tenantKeyIDPrefix opens the token ID (CKA_ID and CKA_LABEL) of a tenant's
// login CA key or device-share policy key: "tenant=<tenant>/<CN>.<algorithm>".
const tenantKeyIDPrefix = "tenant="

// decodeListedLabel fills ka from a listed key's CKA_KEY_TYPE and CKA_LABEL,
// the tenant included.
func decodeListedLabel(ka *types.KeyAttributes, keyType uint, label string) {
	if rest, ok := strings.CutPrefix(label, tenantKeyIDPrefix); ok {
		if tenant, name, found := strings.Cut(rest, "/"); found && tenant != "" {
			ka.TenantID = tenant
			label = name
		}
	}
	decodeKeyType(ka, keyType, label)
}

// keyIDToCN recovers the common name from a PKCS#11 object label that
// createKeyID produced. It is the exact inverse of createKeyID, so attributes
// reported by ListKeys resolve back to the CKA_ID they were read from. A
// label that was not written by createKeyID is returned unchanged.
func keyIDToCN(label string, algorithm x509.PublicKeyAlgorithm) string {
	suffix := "."
	if algorithm != x509.UnknownPublicKeyAlgorithm {
		suffix += strings.ToLower(algorithm.String())
	}
	return strings.TrimSuffix(label, suffix)
}

// createQuantumKeyID generates a PKCS#11 object identifier for a quantum key.
// Format: {CN}.{quantum-algorithm}
//
// It exists separately from createKeyID because a post-quantum key carries no
// x509.PublicKeyAlgorithm: the parameter set (ML-DSA-65, ML-KEM-768, ...) lives
// in QuantumAttributes, and it is the parameter set, not the bare key type,
// that has to be recoverable from the object on the token.
func createQuantumKeyID(attrs *types.KeyAttributes) string {
	if attrs.QuantumAttributes == nil {
		return fmt.Sprintf("%s.", attrs.CN)
	}
	return fmt.Sprintf("%s.%s", attrs.CN, strings.ToLower(string(attrs.QuantumAttributes.Algorithm)))
}

// quantumKeyIDs maps the lowercased suffix createQuantumKeyID writes back to
// the canonical parameter set. Reversing the algorithm through a table rather
// than through strings.ToUpper keeps an arbitrary label from being reported as
// a post-quantum algorithm that the stack does not implement.
var quantumKeyIDs = map[string]types.QuantumAlgorithm{
	strings.ToLower(string(types.QuantumAlgorithmMLDSA44)):   types.QuantumAlgorithmMLDSA44,
	strings.ToLower(string(types.QuantumAlgorithmMLDSA65)):   types.QuantumAlgorithmMLDSA65,
	strings.ToLower(string(types.QuantumAlgorithmMLDSA87)):   types.QuantumAlgorithmMLDSA87,
	strings.ToLower(string(types.QuantumAlgorithmMLKEM512)):  types.QuantumAlgorithmMLKEM512,
	strings.ToLower(string(types.QuantumAlgorithmMLKEM768)):  types.QuantumAlgorithmMLKEM768,
	strings.ToLower(string(types.QuantumAlgorithmMLKEM1024)): types.QuantumAlgorithmMLKEM1024,
}

// quantumKeyIDToCN splits a label that createQuantumKeyID produced back into
// its common name and parameter set. It reports false for a label that does not
// end in a known post-quantum algorithm, so a caller can fall back to treating
// the label as an opaque name instead of inventing an algorithm for it.
func quantumKeyIDToCN(label string) (string, types.QuantumAlgorithm, bool) {
	dot := strings.LastIndex(label, ".")
	if dot < 0 {
		return "", "", false
	}
	algorithm, ok := quantumKeyIDs[label[dot+1:]]
	if !ok {
		return "", "", false
	}
	return label[:dot], algorithm, true
}

// createSlotID generates a PKCS#11 CKA_ID from a YubiKey PIV slot number,
// for example slot 0x9a (Authentication) -> CKA_ID 0x01.
//
// The translation is delegated to the canonical PIV slot table in
// pkg/pivcert/pkcs11 so that a key and the certificate issued for it always
// land on the same CKA_ID. Slot numbers that table does not define keep their
// raw byte value.
func createSlotID(slot uint) []byte {
	if ckaID, ok := pivpkcs11.PIVSlotToCKAID(pivcert.PIVSlot(fmt.Sprintf("%02x", slot))); ok {
		return []byte{ckaID}
	}
	// Not a PIV slot: use the raw value.
	return []byte{byte(slot)}
}

// pkcs11Ed25519Signer implements crypto.Signer for Ed25519 keys stored in PKCS#11.
// It wraps the PKCS#11 key handles and performs signing operations using the HSM.
//
// publicKeyBytes is populated once, at construction, by exportEd25519PublicKey
// (see newEd25519Signer). Unlike the RSA and ECDSA wrappers, which have always
// read their public key eagerly, this one used to defer the HSM read to the
// first call to Public() and swallow any error, so a read failure surfaced as
// a silent nil rather than a construction error. Reading it up front, like
// the other key types, means Public() can be a total function.
type pkcs11Ed25519Signer struct {
	pool           *SessionPool
	publicHandle   pkcs11.ObjectHandle
	privateHandle  pkcs11.ObjectHandle
	label          string
	publicKeyBytes ed25519.PublicKey
}

// KeyStore names the store that holds the key, the PKCS#11 token, so pkg/image
// (image.KMSSigner) accepts this signer as a KMS key.
func (s *pkcs11Ed25519Signer) KeyStore() types.StoreType {
	return types.StorePKCS11
}

// KMSKey returns the backend's proof of the store that holds the key,
// with this signer as the one that signs (image.KMSSigner).
func (s *pkcs11Ed25519Signer) KMSKey() kmsprovenance.Key {
	return kmsprovenance.New(s.KeyStore(), s)
}

// Public returns the public key corresponding to the opaque private key. It
// never touches the HSM: the key was read and validated once, when this
// signer was constructed, so this is a pure accessor.
func (s *pkcs11Ed25519Signer) Public() crypto.PublicKey {
	return s.publicKeyBytes
}

// Sign signs the given digest using Ed25519 with the PKCS#11 private key.
// For Ed25519, the digest parameter is actually the full message, not a hash.
// Ed25519 performs its own hashing internally.
func (s *pkcs11Ed25519Signer) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	if s.pool == nil {
		return nil, &errs.Message{Msg: "pkcs11: session pool not initialized"}
	}

	var signature []byte
	err := s.pool.WithSession(func(session pkcs11.SessionHandle) error {
		if err := ctxSignInit(s.pool.Ctx(), session, []*pkcs11.Mechanism{
			pkcs11.NewMechanism(CKM_EDDSA, nil),
		}, s.privateHandle); err != nil {
			return signInitError("pkcs11: Ed25519 SignInit", err)
		}

		var err error
		signature, err = s.pool.Ctx().Sign(session, digest)
		if err != nil {
			return &errs.Wrapped{Msg: "pkcs11: Ed25519 Sign", Err: err}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return signature, nil
}

// pkcs11MLDSASigner implements crypto.Signer for ML-DSA and ML-KEM keys stored in PKCS#11.
// It wraps the PKCS#11 key handles and delegates all cryptographic operations to the HSM.
// The private key material never leaves the hardware module.
type pkcs11MLDSASigner struct {
	pool          *SessionPool
	publicHandle  pkcs11.ObjectHandle
	privateHandle pkcs11.ObjectHandle
	label         string
	algorithm     string         // e.g., "ML-DSA-44", "ML-DSA-65", "ML-KEM-768"
	family        *quantumFamily // the family whose mechanisms drive the token
	publicValue   []byte         // the encoded public key; nil when the token does not give it
	publicKey     crypto.PublicKey
	mu            sync.RWMutex
}

// KeyStore names the store that holds the key, the PKCS#11 token, so pkg/image
// (image.KMSSigner) accepts this signer as a KMS key.
func (s *pkcs11MLDSASigner) KeyStore() types.StoreType {
	return types.StorePKCS11
}

// KMSKey returns the backend's proof of the store that holds the key,
// with this signer as the one that signs (image.KMSSigner).
func (s *pkcs11MLDSASigner) KMSKey() kmsprovenance.Key {
	return kmsprovenance.New(s.KeyStore(), s)
}

// Public returns the public key corresponding to the opaque private key.
// For ML-DSA/ML-KEM, we return a pkcs11QuantumPublicKey wrapper since Go's
// standard library does not have native types for post-quantum keys.
//
// The wrapper carries the session pool as well as the handle, because a
// post-quantum signature can only be checked by the token: there is no ML-DSA
// type in Go's standard library to verify it against in software.
func (s *pkcs11MLDSASigner) Public() crypto.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.publicKey != nil {
		return s.publicKey
	}

	// Wrap the public handle in a quantum public key type
	s.publicKey = &pkcs11QuantumPublicKey{
		pool:      s.pool,
		handle:    s.publicHandle,
		algorithm: s.algorithm,
		family:    s.family,
		value:     s.publicValue,
	}
	return s.publicKey
}

// Sign signs the given digest using ML-DSA with the PKCS#11 private key.
// The signing operation is performed entirely within the HSM hardware.
//
// An ML-KEM key is refused here rather than at the token: FIPS 203 defines a
// key-encapsulation mechanism, C_SignInit is not defined over CKM_ML_KEM, and
// a caller is better served by being told that than by CKR_MECHANISM_INVALID.
func (s *pkcs11MLDSASigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.family == nil {
		return nil, &errs.Detail{Err: ErrUnsupportedKeyAlgorithm, Detail: "post-quantum signer has no algorithm family"}
	}
	if !s.family.signs {
		return nil, &errs.Detail{Err: ErrUnsupportedKeyAlgorithm, Detail: fmt.Sprintf("%s is a key encapsulation mechanism and cannot sign", s.algorithm)}
	}
	if s.pool == nil {
		return nil, &errs.Message{Msg: "pkcs11: session pool not initialized"}
	}

	var signature []byte
	err := s.pool.WithSession(func(session pkcs11.SessionHandle) error {
		key, err := s.privateKeyIn(session)
		if err != nil {
			return err
		}
		if err := ctxSignInit(s.pool.Ctx(), session, []*pkcs11.Mechanism{
			pkcs11.NewMechanism(s.family.operation, nil),
		}, key); err != nil {
			return signInitError(fmt.Sprintf("pkcs11: %s SignInit", s.algorithm), err)
		}

		signature, err = s.pool.Ctx().Sign(session, digest)
		if err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("pkcs11: %s Sign", s.algorithm), Err: err}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return signature, nil
}

// privateKeyIn finds the private key by its CKA_ID in the session that is to
// sign with it: the handle of another session may be invalid here, or name an
// object that took its place. The public key with the same ID must still have
// the value this signer shows. It is read after the private key is found, so a
// pair replaced before or between the two searches is refused.
func (s *pkcs11MLDSASigner) privateKeyIn(session pkcs11.SessionHandle) (pkcs11.ObjectHandle, error) {
	find := func(class uint) (pkcs11.ObjectHandle, error) {
		handle, err := s.pool.FindObjectHandle(session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
			pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(s.label)),
		})
		if err != nil {
			return 0, &errs.Wrapped{Msg: fmt.Sprintf("pkcs11: find %s key to sign with", s.algorithm), Err: err}
		}
		return handle, nil
	}
	private, err := find(pkcs11.CKO_PRIVATE_KEY)
	if err != nil {
		return 0, err
	}
	if private == 0 {
		return 0, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: s.label}
	}
	public, err := find(pkcs11.CKO_PUBLIC_KEY)
	if err != nil {
		return 0, err
	}
	value, err := quantumPublicValue(s.pool.Ctx(), session, public)
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(value, s.publicValue) {
		return 0, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: s.label + ": the token holds another key under this name"}
	}
	return private, nil
}

// pkcs11QuantumPublicKey wraps a PKCS#11 object handle for a quantum public key.
// Since Go's crypto library has no native ML-DSA/ML-KEM key types, this wrapper
// provides a type-safe representation that carries the algorithm metadata and
// the session pool needed to verify against the key on the token.
type pkcs11QuantumPublicKey struct {
	pool      *SessionPool
	handle    pkcs11.ObjectHandle
	algorithm string         // e.g., "ML-DSA-44", "ML-KEM-768"
	family    *quantumFamily // the family whose mechanisms drive the token
	value     []byte         // the encoded public key; nil when the token does not give it
}

// Equal reports whether x is the same public key: the same algorithm and the
// same encoded key. The handle and the pool do not count. Another login reads
// the same key through other ones, and a token may give the handle of a
// destroyed key to its replacement. A key whose value is not known equals none.
func (k *pkcs11QuantumPublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(*pkcs11QuantumPublicKey)
	return ok && k != nil && other != nil && len(k.value) > 0 &&
		k.algorithm == other.algorithm && bytes.Equal(k.value, other.value)
}

// Algorithm returns the quantum algorithm name for this public key.
func (k *pkcs11QuantumPublicKey) Algorithm() string {
	return k.algorithm
}

// Handle returns the PKCS#11 object handle for this public key.
func (k *pkcs11QuantumPublicKey) Handle() pkcs11.ObjectHandle {
	return k.handle
}

// Ensure interface is implemented at compile time
var _ types.KeyProvider = (*Backend)(nil)
var _ crypto.Signer = (*pkcs11Ed25519Signer)(nil)
var _ crypto.Signer = (*pkcs11MLDSASigner)(nil)

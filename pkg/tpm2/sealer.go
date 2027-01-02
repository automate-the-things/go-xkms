package tpm2

import (
	"context"
	"fmt"
	"strconv"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// KeyBackend is an alias for store.KeyBackend for cleaner internal use
type KeyBackend = store.KeyBackend

// Ensure TPM2 implements types.Sealer interface
var _ types.Sealer = (*TPM2)(nil)

// CanSeal returns true if this TPM backend supports sealing operations.
// TPM2 always supports sealing when properly initialized.
func (tpm *TPM2) CanSeal() bool {
	return tpm.transport != nil
}

// defaultSealKeyAttributes returns sensible default KeyAttributes for sealing
// when the caller does not provide explicit KeyAttributes. It always uses the
// Platform Storage Root Key (Platform SRK) as the parent: xkms's own sealing
// operations never use the TCG-standard Shared SRK. A TPM with no Platform
// SRK enrolled (e.g. a fresh simulator that has not been provisioned through
// PlatformKeyStore.Initialize/EnrollPlatformSRK, or first-boot provisioning)
// has nothing this method can seal to, and the caller sees that as a typed
// error rather than a silent fallback to the SSRK.
//
// A seal with a password is protected by that password alone, and one with a
// caller-computed AuthPolicy by that policy. A seal with neither is bound to
// the Platform SRK's own policy -- the platform policy when
// platform-srk.platform-policy is enabled -- so the object answers the same
// platform state its parent does; with no policy there either, the seal is
// refused with ErrSealUnprotected.
func (tpm *TPM2) defaultSealKeyAttributes(opts *types.SealOptions) (*types.KeyAttributes, error) {
	srkAttrs, err := tpm.PlatformSRKAttributes()
	if err != nil {
		return nil, &errs.Wrapped{Msg: "tpm2: no usable Platform SRK for sealing", Err: err}
	}
	attrs := &types.KeyAttributes{
		CN:     "platform-sealing-key",
		Parent: srkAttrs,
	}
	hasPassword := opts.Password != nil && len(opts.Password.Bytes()) > 0
	if !hasPassword && len(opts.AuthPolicy) == 0 {
		attrs.TPMPolicy = srkAttrs.TPMPolicy
	}
	return attrs, nil
}

// defaultUnsealKeyAttributes returns sensible default KeyAttributes for
// unsealing when the caller does not provide explicit KeyAttributes. It
// mirrors defaultSealKeyAttributes: always the Platform SRK, never the SSRK.
func (tpm *TPM2) defaultUnsealKeyAttributes(keyID string) (*types.KeyAttributes, error) {
	srkAttrs, err := tpm.PlatformSRKAttributes()
	if err != nil {
		return nil, &errs.Wrapped{Msg: "tpm2: no usable Platform SRK for unsealing", Err: err}
	}
	return &types.KeyAttributes{
		CN:     keyID,
		Parent: srkAttrs,
	}, nil
}

// sealedPCRSelectMetadata is the SealedData metadata key holding the PCR
// bitmap (platform bank) a platform-policy object was sealed over, when it
// is wider than the platform set.
const sealedPCRSelectMetadata = "tpm:pcr_select"

// applySealedPCRSelection gives keyAttrs the PCR selection recorded in the
// sealed data's metadata when the caller named none, so inline blobs sealed
// over an extra PCR open by their PCR branch with reconstructed attributes.
// A selection the caller gave is kept: the TPM checks it either way.
func (tpm *TPM2) applySealedPCRSelection(keyAttrs *types.KeyAttributes, sealed *types.SealedData) error {
	raw, ok := sealed.Metadata[sealedPCRSelectMetadata]
	if !ok {
		return nil
	}
	if keyAttrs.TPMAttributes != nil &&
		len(keyAttrs.TPMAttributes.PCRSelection.PCRSelections) > 0 {
		return nil
	}
	mask, err := strconv.ParseUint(string(raw), 0, 32)
	if err != nil || mask == 0 {
		return &errs.Detail{Err: ErrSealedObjectIncomplete,
			Detail: fmt.Sprintf("bad %s metadata", sealedPCRSelectMetadata)}
	}
	bank, err := ParsePCRBankAlgID(tpm.config.PlatformPCRBank)
	if err != nil {
		return &errs.Detail{Err: ErrPlatformPolicyDigestCompute, Detail: fmt.Sprintf("%v", err)}
	}
	if keyAttrs.TPMAttributes == nil {
		keyAttrs.TPMAttributes = &types.TPMAttributes{}
	}
	keyAttrs.TPMAttributes.PCRSelection = PolicyPCRSelection(bank, PCRSetFromMask(uint32(mask))...)
	return nil
}

// Seal encrypts/protects data using the TPM's sealing mechanism.
// The sealed object is bound to the policy keyAttrs.TPMPolicy names or the
// digest opts.AuthPolicy carries, to its password, or to both; a seal with
// neither fails with ErrSealUnprotected. An object with a policy answers only
// a policy session, whatever its password. xkms builds sessions only for its
// own platform and named policies, so an object bound to an opts.AuthPolicy
// digest is unsealed by whoever computed it (systemd-cryptsetup for a
// systemd-tpm2 LUKS token), not by Unseal.
//
// When opts is nil or opts.KeyAttributes is nil, sensible defaults are provided
// using the Platform Storage Root Key (Platform SRK) as the parent hierarchy.
// This allows callers such as the barrier's TPM2Strategy to seal data without
// needing to know TPM-specific key hierarchy details.
//
// Parameters:
//   - ctx: Context for cancellation and timeouts
//   - data: The plaintext data to seal
//   - opts: Sealing options (optional; defaults provided if nil)
//
// opts.AAD, when set, is bound into the sealed secret (bindSealAAD): Unseal
// then returns the data only for the same AAD. It costs 48 of the sealed
// object's 128 bytes, so at most 80 bytes of data seal with AAD.
//
// The operations of one TPM2 run their TPM command sequences one at a time
// (see operationLock); a TPM-backed password is resolved before that.
//
// Returns SealedData containing the TPM public/private areas, or error.
func (tpm *TPM2) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	if opts == nil {
		opts = &types.SealOptions{}
	}

	if opts.KeyAttributes == nil {
		defaultAttrs, err := tpm.defaultSealKeyAttributes(opts)
		if err != nil {
			return nil, err
		}
		opts.KeyAttributes = defaultAttrs
	}

	keyAttrs := opts.KeyAttributes

	// The plaintext is data or, when data is nil, the SealData the caller
	// preset on the key attributes; with neither, a random secret is sealed.
	// The AAD binding (see bindSealAAD) wraps whichever it is.
	preset := keyAttrs.SealData
	plaintext := data
	if plaintext == nil && preset != nil {
		plaintext = preset.Bytes()
		if plaintext == nil {
			return nil, store.ErrInvalidKeyedHashSecret
		}
		defer enclave.Wipe(plaintext)
	}
	secret, ownedSecret, err := bindSealAAD(tpm.random, plaintext, opts.AAD)
	if err != nil {
		return nil, err
	}
	if secret != nil {
		keyAttrs.SealData = types.NewSealData(secret)
	}
	if ownedSecret {
		// The envelope belongs to this call alone. Once it is sealed (or the
		// seal fails) the caller's attributes get back what they would hold
		// without it -- the data handed in, or the untouched preset -- so
		// reusing the same options seals the same plaintext again instead of
		// wrapping the envelope a second time.
		envelope := keyAttrs.SealData
		defer func() {
			enclave.Wipe(secret)
			envelope.Clear()
			keyAttrs.SealData = preset
			if data != nil {
				keyAttrs.SealData = types.NewSealData(data)
			}
		}()
	}

	// Apply password if provided. The password becomes the sealed object's
	// UserAuth authorization value (mirrors Unseal, which applies
	// opts.Password before authorizing the keyed hash session).
	if opts.Password != nil {
		keyAttrs.Password = opts.Password
	}

	// Bind the object to the caller's policy digest, if one is given. The
	// template's authPolicy makes bindObjectPolicy clear USERWITHAUTH, so
	// only a policy session reaching the digest can use the object.
	if len(opts.AuthPolicy) > 0 {
		if err := tpm.applySealAuthPolicy(keyAttrs, opts.AuthPolicy); err != nil {
			return nil, err
		}
	}

	// Get the backend - use opts.Backend if provided, otherwise use TPM instance backend
	backend := tpm.backend
	if opts.Backend != nil {
		if kb, ok := opts.Backend.(store.KeyBackend); ok {
			backend = kb
		} else {
			return nil, ErrInvalidSealBackend
		}
	}
	if backend == nil {
		return nil, ErrNoStorageBackend
	}

	// Call the internal seal operation
	sealResponse, err := tpm.sealKey(ctx, keyAttrs, backend, true)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrSealFailed, Cause: err}
	}

	// Marshal the TPM public area
	publicBytes := sealResponse.OutPublic.Bytes()

	// Build the sealed data result
	sealed := &types.SealedData{
		Backend:    types.BackendTypeTPM2,
		Ciphertext: nil, // TPM sealing doesn't produce traditional ciphertext
		TPMPublic:  publicBytes,
		TPMPrivate: sealResponse.OutPrivate.Buffer,
		KeyID:      keyAttrs.CN,
		Metadata:   make(map[string][]byte),
	}

	// Store additional metadata
	if keyAttrs.TPMAttributes != nil && keyAttrs.TPMAttributes.Handle != 0 {
		sealed.Metadata["tpm:handle"] = []byte(fmt.Sprintf("0x%x", keyAttrs.TPMAttributes.Handle))
	}
	// A platform-policy object sealed over PCRs beyond the platform set
	// records that selection, so its portable inline blobs open by their PCR
	// branch without the key store's pin or a repeated selection.
	if keyAttrs.TPMPolicy == types.TPMPolicyPlatform {
		pcrs, err := tpm.sealPCRSet(keyAttrs)
		if err != nil {
			return nil, err
		}
		if pcrs.Mask() != tpm.config.PlatformPCRs.Mask() {
			sealed.Metadata[sealedPCRSelectMetadata] = []byte(fmt.Sprintf("0x%08x", pcrs.Mask()))
		}
	}

	return sealed, nil
}

// applySealAuthPolicy installs authPolicy, a caller-computed policy digest,
// as the authPolicy of the sealed object keyAttrs describes. The digest must
// be the size of the object's name algorithm digest, or no policy session
// could ever reach it, and the object must name no TPM policy of its own.
func (tpm *TPM2) applySealAuthPolicy(keyAttrs *types.KeyAttributes, authPolicy []byte) error {
	if keyAttrs.TPMPolicy != "" {
		return &errs.Detail{Err: ErrSealAuthPolicyConflict, Detail: keyAttrs.TPMPolicy}
	}
	template := KeyedHashTemplate
	template.NameAlg = tpm.algID
	hash, err := template.NameAlg.Hash()
	if err != nil {
		return err
	}
	if len(authPolicy) != hash.Size() {
		return &errs.Detail{
			Err:    ErrSealAuthPolicySize,
			Detail: fmt.Sprintf("%d bytes, name algorithm 0x%x", len(authPolicy), template.NameAlg),
		}
	}
	template.AuthPolicy = tpm2.TPM2BDigest{Buffer: authPolicy}
	if keyAttrs.TPMAttributes == nil {
		keyAttrs.TPMAttributes = &types.TPMAttributes{}
	}
	keyAttrs.TPMAttributes.Template = template
	return nil
}

// Unseal decrypts/recovers data using the TPM's unsealing mechanism.
// For TPM backends, this requires the same PCR state as when the data was sealed.
//
// When opts is nil or opts.KeyAttributes is nil, sensible defaults are provided
// using the Platform Storage Root Key (Platform SRK) as the parent hierarchy and
// the sealed data's KeyID as the CN. This allows callers such as the barrier's
// TPM2Strategy to unseal data without needing to know TPM-specific details.
//
// Parameters:
//   - ctx: Context for cancellation and timeouts
//   - sealed: The sealed data from a previous Seal operation (TPMPublic/TPMPrivate used if set)
//   - opts: Unsealing options (optional; defaults provided if nil)
//
// Returns the original plaintext data, or error if unsealing fails.
//
// If sealed.TPMPublic and sealed.TPMPrivate are provided, they will be used directly
// instead of reading from backend storage. This allows unsealing from in-memory blobs
// without requiring prior storage of the sealed data.
//
// Sealed-data authentication: the error matches
// types.ErrSealedDataAuthentication, joined with the native cause, exactly
// when the sealed data is at fault --
//   - sealed.Backend is not TPM2 (ErrSealedDataBackendMismatch), or it
//     carries only one of TPMPublic and TPMPrivate
//     (ErrSealedObjectIncomplete);
//   - TPM2_Load refuses the object's public or private area
//     (ErrSealedObjectRejected joined with the response code): TPM_RC_INTEGRITY
//     for a tampered private area or one created under another parent or
//     TPM, TPM_RC_BINDING for mismatched areas, TPM_RC_SIZE /
//     TPM_RC_INSUFFICIENT and the other parameter-scoped codes for truncated,
//     extended or malformed areas, TPM_RC_SENSITIVE for a private area that
//     decrypts to garbage -- whether the areas came inline or from storage;
//   - the AAD bound at Seal does not match opts.AAD (see openSealAAD).
//
// Never for the environment: a cancelled or expired ctx, a missing Platform
// SRK or storage object, a transport failure, a TPM warning or resource code,
// or a TPM authorization failure of the sealed object or its parent --
// TPM_RC_POLICY_FAIL or TPM_RC_VALUE from a PCR policy whose PCRs moved,
// TPM_RC_AUTH_FAIL / TPM_RC_BAD_AUTH for a wrong UserAuth, TPM_RC_LOCKOUT.
// Those are session- or command-scoped and say nothing about the data.
func (tpm *TPM2) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	if sealed == nil {
		return nil, ErrNilSealedData
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if sealed.Backend != types.BackendTypeTPM2 {
		return nil, types.SealedDataAuthenticationError("",
			&errs.Detail{Err: ErrSealedDataBackendMismatch, Detail: fmt.Sprintf("got %s", sealed.Backend)})
	}

	if (len(sealed.TPMPublic) > 0) != (len(sealed.TPMPrivate) > 0) {
		return nil, types.SealedDataAuthenticationError("", ErrSealedObjectIncomplete)
	}

	if opts == nil {
		opts = &types.UnsealOptions{}
	}

	if opts.KeyAttributes == nil {
		defaultAttrs, err := tpm.defaultUnsealKeyAttributes(sealed.KeyID)
		if err != nil {
			return nil, err
		}
		opts.KeyAttributes = defaultAttrs
	}

	keyAttrs := opts.KeyAttributes

	// Ensure Parent (SRK) is set when caller provides KeyAttributes without it.
	// This happens when KeyAttributes are parsed from a stored KeyID string
	// which doesn't include the TPM key hierarchy.
	if keyAttrs.Parent == nil {
		srkAttrs, perr := tpm.PlatformSRKAttributes()
		if perr != nil {
			return nil, &errs.Wrapped{Msg: "tpm2: no usable Platform SRK for unsealing", Err: perr}
		}
		keyAttrs.Parent = srkAttrs
	}

	// Apply password if provided
	if opts.Password != nil {
		keyAttrs.Password = opts.Password
	}

	backend := tpm.backend
	if opts.Backend != nil {
		kb, ok := opts.Backend.(store.KeyBackend)
		if !ok {
			return nil, ErrInvalidSealBackend
		}
		backend = kb
	}

	// If TPMPublic and TPMPrivate blobs are provided in sealed data, use them
	// directly instead of reading them from backend storage. This enables
	// unsealing from in-memory blobs (e.g., loaded from EFI partition files
	// during boot). The object's policy binding record, when it has one, is
	// still read from the caller's key store. Both are present or neither is,
	// checked above.
	if len(sealed.TPMPublic) > 0 {
		if err := tpm.applySealedPCRSelection(keyAttrs, sealed); err != nil {
			return nil, types.SealedDataAuthenticationError("", err)
		}
		tpm.logger.Debug("unseal: using provided TPMPublic/TPMPrivate blobs directly")
		secret, err := tpm.unsealBlobs(ctx, keyAttrs, backend, sealed.TPMPublic, sealed.TPMPrivate)
		if err != nil {
			return nil, err
		}
		// A context that ended while the call's handles were flushed still
		// fails it: the secret is wiped, not returned.
		if err := ctx.Err(); err != nil {
			enclave.Wipe(secret)
			return nil, err
		}
		return openSealAAD(secret, opts.AAD)
	}

	if backend == nil {
		return nil, ErrNoStorageBackend
	}

	// Call the internal unseal operation
	secret, err := tpm.UnsealKey(keyAttrs, backend)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrUnsealFailed, Cause: err}
	}
	if err := ctx.Err(); err != nil {
		enclave.Wipe(secret)
		return nil, err
	}

	return openSealAAD(secret, opts.AAD)
}

// unsealBlobs runs unsealFromBlobs as one serialized operation. The operation
// ends in a deferred call: the session cryptography beneath the unseal can
// panic, and a caller that recovers must find this TPM2 usable.
func (tpm *TPM2) unsealBlobs(
	ctx context.Context,
	keyAttrs *types.KeyAttributes,
	backend store.KeyBackend,
	tpmPublic, tpmPrivate []byte) ([]byte, error) {

	attrs, end, err := tpm.lockForSeal(keyAttrs)
	if err != nil {
		return nil, err
	}
	return runSealOperation(keyAttrs, attrs, end, func() ([]byte, error) {
		return tpm.unsealFromBlobs(ctx, attrs, backend, tpmPublic, tpmPrivate)
	})
}

// SealKey creates a sealed keyed hash object under the provided Storage Root
// Key (SRK), sealing keyAttrs.SealData or a random secret. The object must be
// bound to a policy (keyAttrs.TPMPolicy), a non-empty password, or both;
// ErrSealUnprotected otherwise. An object with a policy answers only a policy
// session, whatever its password.
func (tpm *TPM2) SealKey(
	keyAttrs *types.KeyAttributes,
	backend KeyBackend,
	overwrite bool) (*tpm2.CreateResponse, error) {

	return tpm.sealKey(context.Background(), keyAttrs, backend, overwrite)
}

// sealKey is SealKey under ctx: a context that ends between TPM commands
// fails the seal with its error before the key pair is saved.
func (tpm *TPM2) sealKey(
	ctx context.Context,
	keyAttrs *types.KeyAttributes,
	backend KeyBackend,
	overwrite bool) (*tpm2.CreateResponse, error) {

	// Resolve first: an unreadable TPM-backed password reports
	// ErrPlatformPasswordUnavailable, not a seal without protection.
	attrs, end, err := tpm.lockForSeal(keyAttrs)
	if err != nil {
		return nil, err
	}
	return runSealOperation(keyAttrs, attrs, end, func() (*tpm2.CreateResponse, error) {
		if err := requireSealProtection(attrs); err != nil {
			return nil, err
		}
		return tpm.sealKeyInternal(ctx, attrs, backend, overwrite)
	})
}

// UnsealKey is the internal method that returns sealed data for a keyed hash.
// This is the original Unseal() implementation renamed for clarity.
// It uses the platform PCR Policy Session to satisfy the TPM to release the secret.
func (tpm *TPM2) UnsealKey(
	keyAttrs *types.KeyAttributes,
	backend KeyBackend) ([]byte, error) {

	attrs, end, err := tpm.lockForSeal(keyAttrs)
	if err != nil {
		return nil, err
	}
	return runSealOperation(keyAttrs, attrs, end, func() ([]byte, error) {
		return tpm.unsealKeyInternal(attrs, backend)
	})
}

// lockForSeal is lockForKey for a seal or unseal, whose caller may share
// keyAttrs with other operations. What keyAttrs holds as seal data and TPM
// attributes is read once the lock is taken (see lockShared), and the returned
// attributes are always a copy of the operation's own. The end function runs
// publish after the parent is flushed and before the lock is freed: only there
// may the operation write to keyAttrs. A panic in the flush skips publish.
func (tpm *TPM2) lockForSeal(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(publish func()), error) {
	if keyAttrs == nil {
		attrs, end, err := tpm.lockForKey(nil)
		return attrs, func(func()) { end() }, err
	}
	var beforeUnlock func()
	attrs, end, err := tpm.lockResolved(withoutOutputs(keyAttrs), resolveSealAuth, func() { beforeUnlock() })
	if err != nil {
		return keyAttrs, func(func()) {}, err
	}
	attrs.SealData = keyAttrs.SealData
	attrs.TPMAttributes = keyAttrs.TPMAttributes
	return attrs, func(publish func()) {
		beforeUnlock = publish
		end()
	}, nil
}

// runSealOperation runs a seal or unseal on attrs, the attributes lockForSeal
// returned for keyAttrs, and then end, the function lockForSeal returned with
// them. end runs also while a panic unwinds. The TPM attributes are handed to
// keyAttrs once the operation has returned, with or without an error, and its
// parent is flushed. A panic in the operation or in the flush hands nothing
// over, so keyAttrs never needs a rollback.
//
// A seal without SealData generates it, and hands it over only when it
// succeeded: of two seals that share attributes without seal data, the second
// seals what the first generated. Generated data that is not handed over is
// wiped; until then only attrs refers to it. Data the caller supplied is never
// wiped.
func runSealOperation[T any](
	keyAttrs, attrs *types.KeyAttributes,
	end func(publish func()),
	operation func() (T, error)) (T, error) {

	generates := attrs != nil && attrs.SealData == nil
	handedOver := false
	defer func() {
		if generates && !handedOver && attrs.SealData != nil {
			attrs.SealData.Clear()
		}
	}()
	publish := func() {}
	defer func() { end(publish) }()
	result, err := operation()
	publish = func() {
		copySealOutputs(keyAttrs, attrs)
		// An unseal generates nothing and leaves the caller's seal data alone.
		if generates && err == nil && attrs.SealData != nil {
			handBackSealData(keyAttrs, attrs)
			handedOver = true
		}
	}
	return result, err
}

// resolveSealAuth resolves a TPM-backed password on keyAttrs and on its
// parent before an operation takes the operation lock (see lockForKey). A
// PlatformPassword resolves its bytes by unsealing through this TPM, which
// takes that lock again: read inside the operation it would wait on itself
// forever. It
// returns the attributes the operation runs with: keyAttrs itself when no
// password needs the TPM, else a copy holding the resolved bytes, so the
// caller's attributes never change; the returned release wipes them.
func resolveSealAuth(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
	noop := func() {}
	if keyAttrs == nil {
		return nil, noop, nil
	}
	var keyPw, parentPw types.Password
	wipe := func() {
		if keyPw != nil {
			keyPw.Clear()
		}
		if parentPw != nil {
			parentPw.Clear()
		}
	}
	// Until the caller holds the release function, a failure or a panic
	// while the parent's password is unsealed wipes the key's.
	handedOver := false
	defer func() {
		if !handedOver {
			wipe()
		}
	}()
	keyPw, err := resolvedPassword(keyAttrs.Password)
	if err != nil {
		return keyAttrs, noop, err
	}
	if keyAttrs.Parent != nil {
		parentPw, err = resolvedPassword(keyAttrs.Parent.Password)
		if err != nil {
			return keyAttrs, noop, err
		}
	}
	if keyPw == nil && parentPw == nil {
		return keyAttrs, noop, nil
	}
	// Copies: the caller's attributes, and the parent's, may be shared with
	// other operations, which must keep reading the TPM-backed passwords and
	// never this operation's stand-ins, wiped when it ends.
	resolved := *keyAttrs
	if keyPw != nil {
		resolved.Password = keyPw
	}
	if parentPw != nil {
		resolvedParent := *keyAttrs.Parent
		resolvedParent.Password = parentPw
		resolved.Parent = &resolvedParent
	}
	handedOver = true
	return &resolved, wipe, nil
}

// lockShared runs lock, one of the functions that resolve the passwords of
// keyAttrs and then take the operation lock, for attributes other operations
// may share. An operation writes the seal data and the TPM attributes of its
// caller under the lock, so they are read under it too: lock gets a copy
// without them, and the operation runs with what they hold once the lock is
// taken. The returned function ends the operation.
func lockShared(
	keyAttrs *types.KeyAttributes,
	lock func(*types.KeyAttributes) (*types.KeyAttributes, func(), error)) (*types.KeyAttributes, func(), error) {

	if keyAttrs == nil {
		return lock(nil)
	}
	attrs, end, err := lock(withoutOutputs(keyAttrs))
	if err != nil {
		return keyAttrs, func() {}, err
	}
	attrs.SealData = keyAttrs.SealData
	attrs.TPMAttributes = keyAttrs.TPMAttributes
	return attrs, func() {
		copySealOutputs(keyAttrs, attrs)
		end()
	}, nil
}

// withoutOutputs copies every field of keyAttrs but the two an operation
// writes, SealData and TPMAttributes. It names the fields because a copy of the
// whole struct would read those two as well.
func withoutOutputs(keyAttrs *types.KeyAttributes) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:                 keyAttrs.CN,
		TenantID:           keyAttrs.TenantID,
		Debug:              keyAttrs.Debug,
		Hash:               keyAttrs.Hash,
		KeyAlgorithm:       keyAttrs.KeyAlgorithm,
		SymmetricAlgorithm: keyAttrs.SymmetricAlgorithm,
		KeyType:            keyAttrs.KeyType,
		Partition:          keyAttrs.Partition,
		Parent:             keyAttrs.Parent,
		Password:           keyAttrs.Password,
		TPMPolicy:          keyAttrs.TPMPolicy,
		PasswordCache:      keyAttrs.PasswordCache,
		SignatureAlgorithm: keyAttrs.SignatureAlgorithm,
		StoreType:          keyAttrs.StoreType,
		Backend:            keyAttrs.Backend,
		ECCAttributes:      keyAttrs.ECCAttributes,
		RSAAttributes:      keyAttrs.RSAAttributes,
		X25519Attributes:   keyAttrs.X25519Attributes,
		QuantumAttributes:  keyAttrs.QuantumAttributes,
		FrostAttributes:    keyAttrs.FrostAttributes,
		AEADOptions:        keyAttrs.AEADOptions,
		Exportable:         keyAttrs.Exportable,
		Sensitive:          keyAttrs.Sensitive,
		PIVSlot:            keyAttrs.PIVSlot,
		KeyOrigin:          keyAttrs.KeyOrigin,
		AttestLevel:        keyAttrs.AttestLevel,
		Custody:            keyAttrs.Custody,
		WrapAttributes:     keyAttrs.WrapAttributes,
	}
}

// copySealOutputs hands the TPM attributes an operation filled in on its
// resolved copy back to the caller's attributes; the caller's passwords are
// never touched. A seal or unseal hands them back once it has returned and its
// parent is flushed, with or without an error, and never when a panic cut it
// short (see runSealOperation). Seal data is not handed back here: only a seal
// assigns it (see handBackSealData).
func copySealOutputs(dst, src *types.KeyAttributes) {
	if dst == nil || src == nil || dst == src {
		return
	}
	// Nothing is written when the operation filled nothing in: operations
	// that only use a key may share its attributes.
	if dst.TPMAttributes != src.TPMAttributes {
		dst.TPMAttributes = src.TPMAttributes
	}
}

// handBackSealData gives the caller's attributes the seal data a seal
// assigned on its resolved copy. Only the operation that assigned it calls
// this, under the operation lock: every other operation may share the
// attributes, and seal data of any type cannot be compared to tell whether it
// changed.
func handBackSealData(dst, src *types.KeyAttributes) {
	if dst != src {
		dst.SealData = src.SealData
	}
}

// resolvedPassword returns the resolved bytes of a TPM-backed password as a
// password of their own, or nil when pw needs no TPM to resolve.
func resolvedPassword(pw types.Password) (types.Password, error) {
	platform, ok := pw.(*PlatformPassword)
	if !ok || platform == nil {
		return nil, nil
	}
	// WithBytes fails closed with ErrPlatformPasswordUnavailable when the
	// secret cannot be unsealed: an empty stand-in would authorize the seal
	// with an empty credential.
	var resolved types.Password
	err := platform.WithBytes(func(secret []byte) error {
		auth := append([]byte{}, secret...)
		defer enclave.Wipe(auth)
		var err error
		resolved, err = store.NewPassword(auth)
		return err
	})
	if err != nil {
		return nil, err
	}
	return resolved, nil
}

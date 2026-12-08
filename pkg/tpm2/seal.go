package tpm2

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// sealKeyInternal creates a new key under the provided Storage Root Key (SRK),
// optionally sealing a provided secret to the current Platform
// Golden Integrity Measurements. If a secret is not provided, a
// random AES-256 key will be generated. If the
// HandleType is marked as TPMHTTransient, the created objects handles
// are left unflushed and the caller is responsible for flushing it when
// done.
//
// This is an internal method. Use Seal() for the public types.Sealer interface.
func (tpm *TPM2) sealKeyInternal(
	ctx context.Context,
	keyAttrs *types.KeyAttributes,
	backend store.KeyBackend,
	overwrite bool) (*tpm2.CreateResponse, error) {

	if keyAttrs.Parent == nil {
		return nil, store.ErrInvalidParentAttributes
	}
	keyAttrs, unlock, lockErr := tpm.lockSeal(keyAttrs)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	var session tpm2.Session
	var closer func() error
	var err error
	var keyUserAuth, secretBytes []byte

	srkHandle := keyAttrs.Parent.TPMAttributes.Handle
	srkName, _, err := tpm.ReadHandle(srkHandle)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Set the key password authorization value if provided. An empty
	// password is no password.
	//
	// This applies under PlatformPolicy too. The platform policy of an object
	// with a password is a PolicyOR of PolicyPCR and PolicyAuthValue, and
	// CreateKeySession takes the PolicyAuthValue branch whenever the key
	// carries a password. That branch can only be satisfied by an object that
	// actually has the auth value, so the auth value is set whatever the
	// policy.
	keyUserAuth = keyAuthValue(keyAttrs)

	template := KeyedHashTemplate
	template.NameAlg = tpm.algID

	if keyAttrs.TPMAttributes == nil {
		keyAttrs.TPMAttributes = &types.TPMAttributes{
			Template: template,
		}
	}
	if keyAttrs.TPMAttributes.Template.Type == 0 {
		keyAttrs.TPMAttributes.Template = template
	}

	// The object's policy -- the platform policy, a named policy, or none --
	// and the USERWITHAUTH that goes with it (see bindObjectPolicy).
	sealTemplate := keyAttrs.TPMAttributes.Template
	policyPin, policyBinding, err := tpm.bindObjectPolicy(keyAttrs, &sealTemplate, keyUserAuth)
	if err != nil {
		return nil, err
	}
	keyAttrs.TPMAttributes.Template = sealTemplate

	if keyAttrs.SealData == nil {
		tpm.logger.Info("Generating HMAC seal data", slog.String("cn", keyAttrs.CN))
		secretBytes = make([]byte, 32) // AES-256 key
		if _, err := tpm.random.Read(secretBytes); err != nil {
			return nil, err
		}
		keyAttrs.SealData = types.NewSealData(secretBytes)
	} else {
		secretBytes = keyAttrs.SealData.Bytes()
		if secretBytes == nil {
			return nil, store.ErrInvalidKeyedHashSecret
		}
	}
	// secretBytes is this function's own copy -- SealData.Bytes copies, and
	// the generated secret is copied into keyAttrs.SealData -- so it is wiped
	// once the object is created rather than left in the heap.
	defer enclave.Wipe(secretBytes)

	session, closer, err = tpm.CreateSession(keyAttrs)
	if err != nil {
		tpm.logger.Error("failed to create session for seal", slog.String("error", err.Error()))
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		tpm.closeSession(closer, "seal parent")
		return nil, err
	}

	// The sealed secret and the object's authValue are encrypted on their
	// way into the TPM by a salted session of their own: the parent's
	// authorization may be a policy session, which cannot carry them.
	encSession, closeEncSession, err := tpm.encryptionSession(encryptIn)
	if err != nil {
		tpm.closeSession(closer, "seal parent")
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		tpm.closeSession(closeEncSession, "seal encryption")
		tpm.closeSession(closer, "seal parent")
		return nil, err
	}

	// Create a new seal key under the persisted SRK
	sealKeyResponse, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{
			Handle: srkHandle,
			Name:   srkName,
			Auth:   session,
		},
		InPublic: tpm2.New2B(keyAttrs.TPMAttributes.Template),
		InSensitive: tpm2.TPM2BSensitiveCreate{
			Sensitive: &tpm2.TPMSSensitiveCreate{
				UserAuth: tpm2.TPM2BAuth{
					Buffer: keyUserAuth,
				},
				Data: tpm2.NewTPMUSensitiveCreate(
					&tpm2.TPM2BSensitiveData{
						Buffer: secretBytes,
					},
				),
			},
		},
	}.Execute(tpm.transport, encSession)
	tpm.closeSession(closeEncSession, "seal encryption")
	if err != nil {
		tpm.closeSession(closer, "seal parent")
		tpm.logger.Error("failed to create seal key", slog.String("error", err.Error()))
		return nil, err
	}
	if err := closer(); err != nil {
		tpm.logger.Error("failed to close session", slog.String("error", err.Error()))
	} // tpm2.Create CreateSession
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Create a new tpm2.Load session
	session, closer, err = tpm.CreateSession(keyAttrs)
	if err != nil {
		tpm.logger.Error("failed to create load session", slog.String("error", err.Error()))
		return nil, err
	}
	// The load session is closed, and the loaded object flushed, before the
	// key pair is saved, so a context that ends during either is seen
	// before anything is persisted.
	closeLoad := func() {
		if closer == nil {
			return
		}
		if err := closer(); err != nil {
			tpm.logger.Error("failed to close load session", slog.String("error", err.Error()))
		}
		closer = nil
	}
	defer closeLoad()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var loadResponse *tpm2.LoadResponse
	loadResponse, err = tpm2.Load{
		ParentHandle: tpm2.AuthHandle{
			Handle: srkHandle,
			Name:   srkName,
			Auth:   session,
		},
		InPublic:  sealKeyResponse.OutPublic,
		InPrivate: sealKeyResponse.OutPrivate,
	}.Execute(tpm.transport)
	if err != nil {
		tpm.logger.Error("failed to load sealed key", slog.String("error", err.Error()))
		return nil, err
	}
	tpm.Flush(loadResponse.ObjectHandle)
	closeLoad()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	tpm.logger.Debug("tpm: key loaded to transient handle",
		slog.String("cn", keyAttrs.CN),
		slog.String("handle", Encode([]byte{byte(loadResponse.ObjectHandle >> 24), byte(loadResponse.ObjectHandle >> 16), byte(loadResponse.ObjectHandle >> 8), byte(loadResponse.ObjectHandle)})))

	tpm.logger.Debug("tpm: key Name",
		slog.String("cn", keyAttrs.CN),
		slog.String("name", Encode(loadResponse.Name.Buffer)))

	if keyAttrs.TPMAttributes == nil {
		keyAttrs.TPMAttributes = &types.TPMAttributes{
			Name:   loadResponse.Name,
			Handle: loadResponse.ObjectHandle,
		}
	} else {
		keyAttrs.TPMAttributes.Name = loadResponse.Name
		keyAttrs.TPMAttributes.Handle = loadResponse.ObjectHandle
	}

	// Save the public and private areas to blob storage
	if err := tpm.SaveKeyPair(
		keyAttrs,
		sealKeyResponse.OutPrivate,
		sealKeyResponse.OutPublic,
		backend,
		overwrite); err != nil {

		return nil, err
	}

	// Persist the platform policy pin beside the key blobs. Without it the
	// PolicyAuthValue (PIN) branch of this object could only be satisfied
	// while the platform PCR still holds the value it holds right now.
	if policyPin != nil {
		if err := tpm.recordKeyPolicyPin(
			keyAttrs, backend, policyPin, overwrite); err != nil {

			return nil, err
		}
	}

	// Record which named policy this object follows. Without it the object
	// could not be used: nothing else says which policy session to build.
	if policyBinding != nil {
		if err := tpm.recordPolicyBinding(
			keyAttrs, backend, policyBinding, overwrite); err != nil {

			return nil, err
		}
	}

	return sealKeyResponse, nil
}

// requireSealProtection returns ErrSealUnprotected when the sealed object
// keyAttrs describes would be bound to neither a policy nor a non-empty
// password. Its USER role would then answer an empty password, so anyone able
// to load it could unseal it.
// lockSeal takes sealMu for one seal or unseal of keyAttrs and returns the
// attributes the operation must use, with the function that ends it.
//
// A TPM-backed password (PlatformPassword) unseals another object on this
// TPM when it is read, which takes sealMu itself. The object's and its
// parent's passwords are therefore resolved here, before the lock, into
// in-memory passwords on a copy of keyAttrs; the operation reads only those.
// The returned function releases the lock, clears the resolved passwords and
// writes back to keyAttrs whatever the operation recorded on the copy, with
// keyAttrs' own Password and Parent left as they were.
func (tpm *TPM2) lockSeal(keyAttrs *types.KeyAttributes) (*types.KeyAttributes, func(), error) {
	// Snapshot the caller's value under keyAttrsMu only; the platform
	// password reads below run without it.
	tpm.keyAttrsMu.Lock()
	local := *keyAttrs
	var parentSnap *types.KeyAttributes
	if keyAttrs.Parent != nil {
		p := *keyAttrs.Parent
		parentSnap = &p
	}
	tpm.keyAttrsMu.Unlock()
	var resolved []types.Password
	resolve := func(p types.Password) (types.Password, error) {
		pp, ok := p.(*PlatformPassword)
		if !ok {
			return p, nil
		}
		// An unavailable platform password is an error, never an empty
		// password: empty authorization would create an object anyone can
		// open, or spend a dictionary-attack try on the object.
		secret, err := pp.read()
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrPlatformPasswordUnavailable, pp.keyAttrs.CN, err)
		}
		defer enclave.Wipe(secret)
		rp, err := types.NewPassword(secret)
		if err != nil {
			return nil, err
		}
		resolved = append(resolved, rp)
		return rp, nil
	}
	clearResolved := func() {
		for _, rp := range resolved {
			rp.Clear()
		}
	}

	var err error
	callerPassword, callerParent := local.Password, local.Parent
	if local.Password, err = resolve(callerPassword); err != nil {
		clearResolved()
		return nil, nil, err
	}
	if parentSnap != nil {
		if parentSnap.Password, err = resolve(parentSnap.Password); err != nil {
			clearResolved()
			return nil, nil, err
		}
		local.Parent = parentSnap
	}

	tpm.sealMu.Lock()
	return &local, func() {
		tpm.sealMu.Unlock()
		clearResolved()
		tpm.keyAttrsMu.Lock()
		defer tpm.keyAttrsMu.Unlock()
		local.Password = callerPassword
		local.Parent = callerParent
		*keyAttrs = local
	}, nil
}

func requireSealProtection(keyAttrs *types.KeyAttributes) error {
	if keyAttrs.TPMPolicy != "" {
		return nil
	}
	if keyAttrs.TPMAttributes != nil && len(keyAttrs.TPMAttributes.Template.AuthPolicy.Buffer) > 0 {
		return nil
	}
	// A platform password that cannot be read is that error, not an
	// unprotected object: the caller asked for a password.
	if pp, ok := keyAttrs.Password.(*PlatformPassword); ok {
		secret, err := pp.read()
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrPlatformPasswordUnavailable, pp.keyAttrs.CN, err)
		}
		defer enclave.Wipe(secret)
		if len(secret) > 0 {
			return nil
		}
	} else if keyAuthValue(keyAttrs) != nil {
		return nil
	}
	return &errs.Detail{Err: ErrSealUnprotected, Detail: keyAttrs.CN}
}

// unsealKeyInternal returns sealed data for a keyed hash using the platform
// PCR Policy Session to satisfy the TPM to release the secret.
//
// This is an internal method. Use Unseal() for the public types.Sealer interface.
func (tpm *TPM2) unsealKeyInternal(
	keyAttrs *types.KeyAttributes,
	backend store.KeyBackend) ([]byte, error) {

	if keyAttrs.Parent == nil {
		return nil, store.ErrInvalidParentAttributes
	}
	keyAttrs, unlock, lockErr := tpm.lockSeal(keyAttrs)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	var session tpm2.Session
	var closer func() error
	var err error

	// Create session from parent key attributes
	session, closer, err = tpm.CreateSession(keyAttrs)
	if err != nil {
		if closer != nil {
			if err := closer(); err != nil {
				tpm.logger.Error("failed to close session", slog.String("error", err.Error()))
			}
		}
		tpm.logger.Error("failed to create session for unseal", slog.String("error", err.Error()))
		return nil, err
	}

	// Not using defer closer() here because the session needs
	// to be flushed as soon as possible to prevent too many
	// sessions open at one time causing TPM_RC_SESSION_MEMORY

	// Load the key pair from disk using the parent session
	sealKey, err := tpm.LoadKeyPair(keyAttrs, &session, backend)
	if err != nil {
		if closer != nil {
			if err := closer(); err != nil {
				tpm.logger.Error("failed to close session", slog.String("error", err.Error()))
			}
		}
		// Log at debug level for "not found" errors - expected during fresh initialization
		if errors.Is(err, store.ErrBlobNotFound) {
			tpm.logger.Debug("key not found (expected during initialization)", slog.String("error", err.Error()))
		} else {
			tpm.logger.Error("failed to load key pair for unseal", slog.String("error", err.Error()))
		}
		return nil, classifyLoadError(err)
	}
	if err := closer(); err != nil {
		tpm.logger.Error("failed to close session", slog.String("error", err.Error()))
	}
	defer tpm.Flush(sealKey.ObjectHandle)

	// Create key session. The backend is threaded through so the object's
	// platform policy pin is read from the same store the blobs came from.
	session2, closer2, err2 := tpm.objectSession(keyAttrs, backend, sealKey.ObjectHandle)
	defer func() {
		if err := closer2(); err != nil {
			tpm.logger.Error("failed to close key session", slog.String("error", err.Error()))
		}
	}()
	if err2 != nil {
		tpm.logger.Error("failed to create key session", slog.String("error", err2.Error()))
		return nil, err2
	}

	// The sealed secret leaves the TPM encrypted under a salted session of
	// its own: the key session may answer the PCR branch of the platform
	// policy, which cannot encrypt it.
	encSession, closeEncSession, err := tpm.encryptionSession(encryptOut)
	if err != nil {
		return nil, err
	}
	defer tpm.closeSession(closeEncSession, "unseal encryption")

	// Unseal the data using the key session
	unseal, err := tpm2.Unseal{
		ItemHandle: tpm2.AuthHandle{
			Handle: sealKey.ObjectHandle,
			Name:   sealKey.Name,
			Auth:   session2,
		},
	}.Execute(tpm.transport, encSession)
	if err != nil {
		tpm.logger.Error("failed to unseal data", slog.String("error", err.Error()))
		return nil, classifyUnsealError(err)
	}

	// Set TPM attributes
	if keyAttrs.TPMAttributes == nil {
		keyAttrs.TPMAttributes = &types.TPMAttributes{
			Handle: sealKey.ObjectHandle,
			Name:   sealKey.Name,
		}
	} else {
		keyAttrs.TPMAttributes.Name = sealKey.Name
		keyAttrs.TPMAttributes.Handle = sealKey.ObjectHandle
	}

	secret := unseal.OutData.Buffer

	return secret, nil
}

// unsealFromBlobs unseals data using provided TPMPublic and TPMPrivate blobs directly,
// without reading from backend storage. This is used when the sealed data blobs are
// provided in-memory (e.g., loaded from EFI partition files during boot).
//
// This follows the same workflow as unsealKeyInternal but uses LoadKeyPairFromBlobs
// instead of LoadKeyPair.
func (tpm *TPM2) unsealFromBlobs(
	ctx context.Context,
	keyAttrs *types.KeyAttributes,
	backend store.KeyBackend,
	tpmPublic, tpmPrivate []byte) ([]byte, error) {

	if keyAttrs.Parent == nil {
		return nil, store.ErrInvalidParentAttributes
	}
	keyAttrs, unlock, lockErr := tpm.lockSeal(keyAttrs)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()

	var session tpm2.Session
	var closer func() error
	var err error

	// Create session from parent key attributes
	session, closer, err = tpm.CreateSession(keyAttrs)
	if err != nil {
		if closer != nil {
			if err := closer(); err != nil {
				tpm.logger.Error("failed to close session", slog.String("error", err.Error()))
			}
		}
		tpm.logger.Error("failed to create session for unseal from blobs", slog.String("error", err.Error()))
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		tpm.closeSession(closer, "unseal parent")
		return nil, err
	}

	// Not using defer closer() here because the session needs
	// to be flushed as soon as possible to prevent too many
	// sessions open at one time causing TPM_RC_SESSION_MEMORY

	// Load the key pair from provided blobs
	sealKey, err := tpm.LoadKeyPairFromBlobs(keyAttrs, &session, tpmPublic, tpmPrivate)
	if err != nil {
		if closer != nil {
			if err := closer(); err != nil {
				tpm.logger.Error("failed to close session", slog.String("error", err.Error()))
			}
		}
		tpm.logger.Error("failed to load key pair from blobs", slog.String("error", err.Error()))
		return nil, classifyLoadError(err)
	}
	if err := closer(); err != nil {
		tpm.logger.Error("failed to close session", slog.String("error", err.Error()))
	}
	defer tpm.Flush(sealKey.ObjectHandle)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Create key session
	tpm.logger.Info("tpm: unsealFromBlobs - creating key session",
		slog.String("tpm_policy", keyAttrs.TPMPolicy),
		slog.String("cn", keyAttrs.CN))
	session2, closer2, err2 := tpm.objectSession(keyAttrs, backend, sealKey.ObjectHandle)
	defer func() {
		if err := closer2(); err != nil {
			tpm.logger.Error("failed to close key session", slog.String("error", err.Error()))
		}
	}()
	if err2 != nil {
		tpm.logger.Error("failed to create key session for unseal from blobs", slog.String("error", err2.Error()))
		return nil, err2
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// The sealed secret leaves the TPM encrypted under a salted session of
	// its own: the key session may answer the PCR branch of the platform
	// policy, which cannot encrypt it.
	encSession, closeEncSession, err := tpm.encryptionSession(encryptOut)
	if err != nil {
		return nil, err
	}
	defer tpm.closeSession(closeEncSession, "unseal encryption")
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Unseal the data using the key session
	unseal, err := tpm2.Unseal{
		ItemHandle: tpm2.AuthHandle{
			Handle: sealKey.ObjectHandle,
			Name:   sealKey.Name,
			Auth:   session2,
		},
	}.Execute(tpm.transport, encSession)
	if err != nil {
		tpm.logger.Error("failed to unseal data from blobs", slog.String("error", err.Error()))
		return nil, classifyUnsealError(err)
	}
	if err := ctx.Err(); err != nil {
		enclave.Wipe(unseal.OutData.Buffer)
		return nil, err
	}

	// Set TPM attributes
	if keyAttrs.TPMAttributes == nil {
		keyAttrs.TPMAttributes = &types.TPMAttributes{
			Handle: sealKey.ObjectHandle,
			Name:   sealKey.Name,
		}
	} else {
		keyAttrs.TPMAttributes.Name = sealKey.Name
		keyAttrs.TPMAttributes.Handle = sealKey.ObjectHandle
	}

	secret := unseal.OutData.Buffer

	return secret, nil
}

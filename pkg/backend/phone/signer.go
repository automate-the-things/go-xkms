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

package phone

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
)

// phoneAlgorithmHashes maps each phone signature algorithm to the hash it
// is defined over. The phone key is bound to its algorithm, so a digest of
// another hash cannot be signed.
var phoneAlgorithmHashes = map[string]crypto.Hash{
	"RS256": crypto.SHA256, "RS384": crypto.SHA384, "RS512": crypto.SHA512,
	"PS256": crypto.SHA256, "PS384": crypto.SHA384, "PS512": crypto.SHA512,
	"ES256": crypto.SHA256, "ES384": crypto.SHA384, "ES512": crypto.SHA512,
}

// errDigestRefused is the refusal of a request that holds only a digest: the
// phone hashes what it is sent, so a digest would be hashed twice.
func (s *phoneSigner) errDigestRefused() error {
	return &errs.Detail{
		Err:    &errs.Joined{Lead: ErrDigestNotSupported, Cause: backend.ErrInvalidAlgorithm},
		Detail: fmt.Sprintf("phone key algorithm %s signs the whole message", s.algorithm),
	}
}

// checkOpts refuses, with backend.ErrInvalidAlgorithm, a message whose
// requested hash (opts) is not the hash the phone applies for the key's
// algorithm, or an RSA request whose padding or PSS salt length differs from
// the key's, or PSS options for a key that is no PS* key, rather than letting
// the phone sign it as its own algorithm. An algorithm that signs the message
// itself (EdDSA, ML-DSA) takes no hash.
func (s *phoneSigner) checkOpts(opts crypto.SignerOpts) error {
	if err := s.checkPureMLDSA(opts); err != nil {
		return err
	}
	var got crypto.Hash
	if opts != nil {
		got = opts.HashFunc()
	}
	want := phoneAlgorithmHashes[s.algorithm]
	if want != got {
		requested := "no hash"
		if got != 0 {
			requested = got.String()
		}
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone key algorithm %s cannot sign with %s", s.algorithm, requested)}
	}
	// An RSA phone key is bound to its padding as well: PS* signs PSS only,
	// RS* PKCS#1 v1.5 only, so a request for the other padding is refused
	// rather than answered with a signature the caller cannot verify. An ES*
	// or EdDSA key has no padding: PSS options are refused for it too.
	pss, pssRequested := opts.(*rsa.PSSOptions)
	pssKey := strings.HasPrefix(s.algorithm, "PS")
	if pssKey != pssRequested {
		padding := "PKCS#1 v1.5"
		if pssRequested {
			padding = "PSS"
		}
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone key algorithm %s cannot sign with %s padding", s.algorithm, padding)}
	}
	// local.sign has no field for a salt length and the phone's salt is as
	// long as the hash, so another length is refused. rsa.PSSSaltLengthAuto
	// is zero, which is also what a caller that names no length sends: it
	// leaves the length to the signer, and the phone's is accepted for it.
	if pssRequested {
		switch pss.SaltLength {
		case rsa.PSSSaltLengthEqualsHash, rsa.PSSSaltLengthAuto, want.Size():
		default:
			return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone key algorithm %s salts with %d bytes, cannot sign with salt length %d", s.algorithm, want.Size(), pss.SaltLength)}
		}
	}
	return nil
}

// checkPureMLDSA refuses, for an ML-DSA key, a digest or a context string: the
// phone signs the message itself under the empty context (#2405), so either
// would be answered with a signature the caller cannot verify.
func (s *phoneSigner) checkPureMLDSA(opts crypto.SignerOpts) error {
	if _, isMLDSA := mldsaParameters(s.algorithm); !isMLDSA || opts == nil {
		return nil
	}
	if o, ok := opts.(*mldsa.Options); opts.HashFunc() != 0 || (ok && o.Context != "") {
		return &errs.Joined{Lead: ErrUnsupportedAlgorithm, Cause: backend.ErrInvalidAlgorithm}
	}
	return nil
}

// phoneSigner implements crypto.MessageSigner by proxying sign operations to
// the phone. The phone hashes the message itself (its ES*, RS* and PS*
// algorithms are Android's SHA*withECDSA and SHA*withRSA signatures), so it is
// sent the whole message and never a digest.
// The private key never leaves the phone's secure hardware (TEE/StrongBox).
type phoneSigner struct {
	backend   *Backend
	keyID     string
	algorithm string           // "ES256", "ES384", "ES512", "RS256", etc.
	pubKey    crypto.PublicKey // Cached public key from phone
}

// Compile-time interface assertion.
var _ crypto.MessageSigner = (*phoneSigner)(nil)

// newPhoneSigner creates a new phoneSigner that proxies signing operations to
// the Android phone via the Backend's Noise-encrypted JSON-RPC channel.
func newPhoneSigner(backend *Backend, keyID, algorithm string, pubKey crypto.PublicKey) *phoneSigner {
	return &phoneSigner{
		backend:   backend,
		keyID:     keyID,
		algorithm: algorithm,
		pubKey:    pubKey,
	}
}

// Public returns the cached public key corresponding to the private key held
// on the phone's secure hardware.
func (s *phoneSigner) Public() crypto.PublicKey {
	return s.pubKey
}

// Sign implements crypto.Signer. A key whose algorithm hashes (ES*, RS*, PS*)
// refuses every request with ErrDigestNotSupported before anything is sent:
// Sign is given a digest, and the phone would hash it again. Use SignMessage,
// or crypto.SignMessage, with the message. An EdDSA or ML-DSA key signs the
// message itself, so Sign and SignMessage are the same for it.
func (s *phoneSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := s.checkPureMLDSA(opts); err != nil {
		return nil, err
	}
	if _, hashes := phoneAlgorithmHashes[s.algorithm]; hashes || (opts != nil && opts.HashFunc() != 0) {
		return nil, s.errDigestRefused()
	}
	return s.SignMessage(rand, digest, opts)
}

// SignMessage implements crypto.MessageSigner: it sends msg to the phone in a
// local.sign JSON-RPC request and returns the signature. The phone applies the
// hash and padding of the key's algorithm, which opts must name. A PSS salt is
// as long as the hash: opts name that length, rsa.PSSSaltLengthEqualsHash or
// none (rsa.PSSSaltLengthAuto), and any other is refused. The rand
// parameter is unused because the phone's secure hardware controls the signing
// process.
func (s *phoneSigner) SignMessage(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := s.checkOpts(opts); err != nil {
		return nil, err
	}
	params := pairingproto.LocalSignParams{
		KeyID:     s.keyID,
		Data:      msg,
		Algorithm: s.algorithm,
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.backend.config.RequestTimeout)
	defer cancel()

	resp, err := s.backend.exchangeLocalRequest(ctx, pairingproto.MethodLocalSign, params)
	if err != nil {
		// A Sender's own algorithm refusal stays a capability refusal: keep
		// it and add the shared sentinel, as for the phone's refusal below.
		if errors.Is(err, ErrUnsupportedAlgorithm) {
			return nil, &errs.Joined{Lead: err, Cause: backend.ErrInvalidAlgorithm}
		}
		// No reply came (a dropped link, a timeout, a closed backend): the
		// bare signing failure, as before phone refusals were kept.
		return nil, ErrSigningFailed
	}
	if resp.Error != nil {
		refusal := mapRPCError(resp.Error)
		// The phone's own algorithm refusal is a capability refusal, not a
		// signing failure: keep its cause and add the shared sentinel the
		// callers map to an unsupported-algorithm reply.
		if errors.Is(refusal, ErrUnsupportedAlgorithm) {
			return nil, &errs.Joined{Lead: refusal, Cause: backend.ErrInvalidAlgorithm}
		}
		// Keep the phone's refusal (a PIN, session or rate-limit answer)
		// beside ErrSigningFailed, so the caller can act on it. Only the
		// phone-only codes and the six the phone reuses carry it: a refusal
		// with any other code stays ErrSigningFailed alone, as it always was.
		if keepsSigningCause(resp.Error.Code) {
			return nil, &errs.Joined{Lead: ErrSigningFailed, Cause: refusal}
		}
		return nil, ErrSigningFailed
	}

	result, err := pairingproto.DecodeResult[pairingproto.LocalSignResult](resp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	// The caller labels the bytes with the algorithm it asked for, so a
	// signature the phone made with another algorithm (or did not name) is
	// refused rather than returned under the wrong label.
	if result.Algorithm != s.algorithm {
		// RejectSignature marks it as a bad reply of the phone, not as an
		// option of the caller.
		return nil, backend.RejectSignature(&errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone signed with algorithm %q, requested %s", result.Algorithm, s.algorithm)})
	}

	return result.Signature, nil
}

// keepsSigningCause reports whether a signing refusal with code keeps the
// phone's cause beside ErrSigningFailed: the phone-only codes
// (ErrorCodeKeyGenerationFailed down to ErrorCodePINLocked) and the six codes
// the phone reuses (-32041 to -32045 and -32054).
func keepsSigningCause(code int) bool {
	switch code {
	case pairingproto.ErrorCodeVerifyUserNotEnrolled,
		pairingproto.ErrorCodeVerifyUserLockout,
		pairingproto.ErrorCodeNotPaired,
		pairingproto.ErrorCodeVaultNotInitialized,
		pairingproto.ErrorCodeVaultCredentialRejected,
		pairingproto.ErrorCodeVaultLocked:
		return true
	}
	return code <= pairingproto.ErrorCodeKeyGenerationFailed && code >= pairingproto.ErrorCodePINLocked
}

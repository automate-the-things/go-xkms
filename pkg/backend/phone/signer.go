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

// checkHash refuses, with backend.ErrInvalidAlgorithm, a request whose hash
// (opts) differs from the hash of the key's algorithm, or an RSA request
// whose padding differs from the key's, rather than letting the phone sign
// it as its own algorithm.
func (s *phoneSigner) checkHash(opts crypto.SignerOpts) error {
	if opts == nil || opts.HashFunc() == 0 {
		return nil
	}
	want, ok := phoneAlgorithmHashes[s.algorithm]
	if ok && want != opts.HashFunc() {
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone key algorithm %s cannot sign a %s digest", s.algorithm, opts.HashFunc())}
	}
	// An RSA phone key is bound to its padding as well: PS* signs PSS only,
	// RS* PKCS#1 v1.5 only, so a request for the other padding is refused
	// rather than answered with a signature the caller cannot verify.
	_, pssRequested := opts.(*rsa.PSSOptions)
	pssKey := strings.HasPrefix(s.algorithm, "PS")
	pkcs1Key := strings.HasPrefix(s.algorithm, "RS")
	if (pssKey && !pssRequested) || (pkcs1Key && pssRequested) {
		padding := "PKCS#1 v1.5"
		if pssRequested {
			padding = "PSS"
		}
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone key algorithm %s cannot sign with %s padding", s.algorithm, padding)}
	}
	return nil
}

// refusal is the error for a request the key's algorithm does not cover. It
// matches backend.ErrInvalidAlgorithm.
func (s *phoneSigner) refusal(reason string) error {
	return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone key algorithm %s %s", s.algorithm, reason)}
}

// phoneSigner implements crypto.MessageSigner by proxying sign operations to
// the phone. The phone hashes the bytes it receives before it signs them, so
// it is sent the message and never a digest of it.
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

// SignMessage signs msg on the phone, which hashes it with the hash of the
// key's algorithm. opts must name that hash, and for an RSA key its padding;
// any other request is refused with backend.ErrInvalidAlgorithm before
// anything is sent. An Ed25519 key takes crypto.Hash(0). The rand parameter is
// unused because the phone's secure hardware controls the signing process.
func (s *phoneSigner) SignMessage(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := s.checkHash(opts); err != nil {
		return nil, err
	}
	_, hashes := phoneAlgorithmHashes[s.algorithm]
	named := opts != nil && opts.HashFunc() != 0
	if hashes && !named {
		return nil, s.refusal("needs the hash of the signature named")
	}
	if !hashes && named {
		return nil, s.refusal("does not sign with " + opts.HashFunc().String())
	}
	return s.signOnPhone(msg)
}

// Sign refuses a digest with backend.ErrInvalidAlgorithm before anything is
// sent: the phone would hash it again, and no verifier accepts that
// signature. The same holds for a key whose algorithm hashes when opts names
// no hash, since its input is then a digest the caller built. Only an
// Ed25519 key, which signs the message itself under crypto.Hash(0), is signed
// with here; every other caller uses SignMessage.
func (s *phoneSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := s.checkHash(opts); err != nil {
		return nil, err
	}
	_, hashes := phoneAlgorithmHashes[s.algorithm]
	if hashes || (opts != nil && opts.HashFunc() != 0) {
		return nil, s.refusal("signs a message, not a digest")
	}
	return s.signOnPhone(digest)
}

// signOnPhone sends data to the phone in a local.sign JSON-RPC request and
// returns the resulting signature.
func (s *phoneSigner) signOnPhone(data []byte) ([]byte, error) {
	params := pairingproto.LocalSignParams{
		KeyID:     s.keyID,
		Data:      data,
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
		return nil, &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("phone signed with algorithm %q, requested %s", result.Algorithm, s.algorithm)}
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

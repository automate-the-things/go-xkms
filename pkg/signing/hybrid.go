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

package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/binary"
	"fmt"
	"io"
	"math"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	// hybridLengthSize is the size of the length before each half of a
	// marshalled HybridSignature.
	hybridLengthSize = 4

	// classicalHalf and mldsaHalf name the halves in an error.
	classicalHalf = "classical half"
	mldsaHalf     = "ML-DSA half"
)

// HybridSigner is a crypto.Signer over two key handles, one classical and one
// ML-DSA, which may be keys of two backends. It signs one message with both.
type HybridSigner struct {
	classical crypto.Signer
	mldsa     crypto.Signer
}

// HybridPublicKey is the public key of a HybridSigner.
type HybridPublicKey struct {
	// Classical is a *rsa.PublicKey, a *ecdsa.PublicKey or an
	// ed25519.PublicKey.
	Classical crypto.PublicKey

	// MLDSA is the ML-DSA public key.
	MLDSA *mldsa.PublicKey
}

// HybridOptions are the options of HybridSigner.Sign and VerifyHybrid.
type HybridOptions struct {
	// Hash names the digest of the message the classical key signs: SHA-256,
	// SHA-384 or SHA-512 for an RSA or ECDSA key, and zero for an Ed25519
	// key, which signs the message itself.
	Hash crypto.Hash

	// PSS selects RSA-PSS and its salt length; nil selects PKCS#1 v1.5 for an
	// RSA key. Its own Hash is zero or the same as Hash above.
	PSS *rsa.PSSOptions

	// Context is the context string of the ML-DSA signature, at most 255
	// bytes. The classical signature does not cover it.
	Context string
}

// HashFunc returns zero whatever Hash is: a hybrid signer is given the message
// and not a digest, and a zero HashFunc is how crypto.SignerOpts says so.
func (opts *HybridOptions) HashFunc() crypto.Hash {
	return 0
}

// HybridSignature is the pair of signatures a HybridSigner makes over one
// message.
type HybridSignature struct {
	// Classical is the signature of the classical key.
	Classical []byte

	// MLDSA is the signature of the ML-DSA key.
	MLDSA []byte
}

// NewHybridSigner returns a signer over classical, the handle of an RSA, ECDSA
// or Ed25519 key, and mldsa, the handle of an ML-DSA key. A nil handle, two
// keys of one kind and the two in the wrong order are ErrHybridKeyPair.
func NewHybridSigner(classical, mldsa crypto.Signer) (*HybridSigner, error) {
	if classical == nil || mldsa == nil {
		return nil, &errs.Detail{Err: ErrHybridKeyPair, Detail: "a key handle is nil"}
	}
	signer := &HybridSigner{classical: classical, mldsa: mldsa}
	if _, err := signer.publicKey(); err != nil {
		return nil, err
	}
	return signer, nil
}

// Public returns the HybridPublicKey of the two handles. It is nil when a
// handle no longer names a key of its kind. Implements crypto.Signer.
func (s *HybridSigner) Public() crypto.PublicKey {
	pub, err := s.publicKey()
	if err != nil {
		return nil
	}
	return pub
}

// publicKey reads the public keys of the handles. They are read at every use,
// because a handle may follow its key through a rotation.
func (s *HybridSigner) publicKey() (HybridPublicKey, error) {
	mldsaKey, err := MLDSAPublicKey(s.mldsa.Public())
	if err != nil {
		return HybridPublicKey{}, &errs.Joined{Lead: ErrHybridKeyPair, Detail: mldsaHalf, Cause: err}
	}
	pub := HybridPublicKey{Classical: s.classical.Public(), MLDSA: mldsaKey}
	if err := pub.check(); err != nil {
		return HybridPublicKey{}, err
	}
	return pub, nil
}

// check refuses a public key that is not a pair of a classical and an ML-DSA
// key.
func (pub HybridPublicKey) check() error {
	usable := false
	switch key := pub.Classical.(type) {
	case *rsa.PublicKey:
		usable = key != nil
	case *ecdsa.PublicKey:
		usable = key != nil
	case ed25519.PublicKey:
		usable = len(key) == ed25519.PublicKeySize
	}
	if !usable {
		return &errs.Detail{Err: ErrHybridKeyPair, Detail: fmt.Sprintf("%s: %T is not a usable RSA, ECDSA or Ed25519 public key", classicalHalf, pub.Classical)}
	}
	if pub.MLDSA == nil {
		return &errs.Detail{Err: ErrHybridKeyPair, Detail: mldsaHalf + ": no public key"}
	}
	return nil
}

// Sign signs message, the whole message and not a digest of it, with both
// keys. opts is a *HybridOptions; other options, and options that do not fit
// the classical key, are refused before either key signs. The result is a
// marshalled HybridSignature. When either key fails there is no result, and
// the error names the half that failed. Implements crypto.Signer.
func (s *HybridSigner) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	hybridOpts, ok := opts.(*HybridOptions)
	if !ok {
		return nil, &errs.Detail{Err: ErrInvalidSignerOpts, Detail: fmt.Sprintf("a hybrid signer takes *HybridOptions, not %T", opts)}
	}
	pub, err := s.publicKey()
	if err != nil {
		return nil, err
	}
	pss, err := hybridOpts.fit(pub.Classical)
	if err != nil {
		return nil, err
	}

	var classicalOpts crypto.SignerOpts = hybridOpts.Hash
	if pss != nil {
		classicalOpts = pss
	}
	classicalSig, err := signHalf(classicalHalf, s.classical, rand, hybridOpts.classicalInput(message), classicalOpts)
	if err != nil {
		return nil, err
	}
	mldsaSig, err := signHalf(mldsaHalf, s.mldsa, rand, message, &mldsa.Options{Context: hybridOpts.Context})
	if err != nil {
		return nil, err
	}
	return (&HybridSignature{Classical: classicalSig, MLDSA: mldsaSig}).Marshal()
}

// signHalf makes the signature of one half. A handle that returns no signature
// and no error has failed too.
func signHalf(half string, signer crypto.Signer, rand io.Reader, input []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := signer.Sign(rand, input, opts)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrSigningFailed, Detail: half, Cause: err}
	}
	if len(sig) == 0 {
		return nil, &errs.Detail{Err: ErrSigningFailed, Detail: half + ": the key returned an empty signature"}
	}
	return sig, nil
}

// fit refuses options that do not fit the classical key or that ML-DSA does
// not allow. It returns the RSA-PSS options with their hash filled in, nil
// when PSS is not set.
func (opts *HybridOptions) fit(classical crypto.PublicKey) (*rsa.PSSOptions, error) {
	if opts == nil {
		return nil, &errs.Detail{Err: ErrInvalidSignerOpts, Detail: "hybrid options are required"}
	}
	if err := checkMLDSAContext(opts.Context); err != nil {
		return nil, err
	}

	_, hashAccepted := verifyHashes[opts.Hash]
	if _, ok := classical.(ed25519.PublicKey); ok {
		hashAccepted = opts.Hash == 0
	}
	if !hashAccepted {
		return nil, &errs.Detail{Err: ErrInvalidHashFunction, Detail: fmt.Sprintf("%v with a %T", opts.Hash, classical)}
	}

	if opts.PSS == nil {
		return nil, nil
	}
	if _, ok := classical.(*rsa.PublicKey); !ok {
		return nil, &errs.Detail{Err: ErrInvalidSignerOpts, Detail: fmt.Sprintf("RSA-PSS with a %T", classical)}
	}
	if opts.PSS.Hash != 0 && opts.PSS.Hash != opts.Hash {
		return nil, &errs.Detail{Err: ErrInvalidSignerOpts, Detail: fmt.Sprintf("RSA-PSS names %v and the options %v", opts.PSS.Hash, opts.Hash)}
	}
	return &rsa.PSSOptions{SaltLength: opts.PSS.SaltLength, Hash: opts.Hash}, nil
}

// classicalInput returns what the classical key signs: the digest Hash names,
// or the message itself when it names none.
func (opts *HybridOptions) classicalInput(message []byte) []byte {
	if opts.Hash == 0 {
		return message
	}
	h := opts.Hash.New()
	h.Write(message) // a hash.Hash never returns an error
	return h.Sum(nil)
}

// Marshal returns the two signatures as two fields, the classical one first:
// each a uint32 big-endian length and that many bytes, with nothing after the
// second. A missing half is ErrHybridSignatureMalformed.
//
// The form is the in-process result of a crypto.Signer and nothing else. No
// envelope, record or message stores or sends it: each carries the two
// signatures as its own format says.
func (sig *HybridSignature) Marshal() ([]byte, error) {
	out := make([]byte, 0, 2*hybridLengthSize+len(sig.Classical)+len(sig.MLDSA))
	out, err := appendHalf(out, classicalHalf, sig.Classical)
	if err != nil {
		return nil, err
	}
	return appendHalf(out, mldsaHalf, sig.MLDSA)
}

// appendHalf appends one length-prefixed half to out.
func appendHalf(out []byte, half string, sig []byte) ([]byte, error) {
	n := uint64(len(sig))
	if n == 0 || n > math.MaxUint32 {
		return nil, &errs.Detail{Err: ErrHybridSignatureMalformed, Detail: fmt.Sprintf("%s: %d bytes", half, n)}
	}
	out = binary.BigEndian.AppendUint32(out, uint32(n))
	return append(out, sig...), nil
}

// ParseHybridSignature reads the form Marshal writes. A missing or empty half,
// a length beyond the input and trailing bytes are ErrHybridSignatureMalformed.
// The halves of the result are slices of data, not copies.
//
// The form is used in process only, between a HybridSigner and its caller. It
// is not a format to store or to send.
func ParseHybridSignature(data []byte) (*HybridSignature, error) {
	classicalSig, rest, err := cutHalf(classicalHalf, data)
	if err != nil {
		return nil, err
	}
	mldsaSig, rest, err := cutHalf(mldsaHalf, rest)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, &errs.Detail{Err: ErrHybridSignatureMalformed, Detail: fmt.Sprintf("%d trailing bytes", len(rest))}
	}
	return &HybridSignature{Classical: classicalSig, MLDSA: mldsaSig}, nil
}

// cutHalf cuts one length-prefixed half off data and returns it and the rest.
func cutHalf(half string, data []byte) (sig, rest []byte, err error) {
	if len(data) < hybridLengthSize {
		return nil, nil, &errs.Detail{Err: ErrHybridSignatureMalformed, Detail: half + ": missing"}
	}
	n := uint64(binary.BigEndian.Uint32(data))
	data = data[hybridLengthSize:]
	if n == 0 {
		return nil, nil, &errs.Detail{Err: ErrHybridSignatureMalformed, Detail: half + ": empty"}
	}
	if n > uint64(len(data)) {
		return nil, nil, &errs.Detail{Err: ErrHybridSignatureMalformed, Detail: fmt.Sprintf("%s: length %d with %d bytes left", half, n, len(data))}
	}
	return data[:n:n], data[n:], nil
}

// VerifyHybrid checks sig, the marshalled HybridSignature of a HybridSigner,
// against pub. It succeeds only when both halves verify over the same message
// with the options the message was signed with. A half that is missing, empty,
// altered or in the other's place is refused, and the error names it.
func VerifyHybrid(pub HybridPublicKey, message, sig []byte, opts *HybridOptions) error {
	if err := pub.check(); err != nil {
		return err
	}
	pss, err := opts.fit(pub.Classical)
	if err != nil {
		return err
	}
	halves, err := ParseHybridSignature(sig)
	if err != nil {
		return err
	}
	verifier := types.NewVerifier(&types.VerifyOpts{Hash: opts.Hash, PSSOptions: pss})
	if err := verifier.Verify(pub.Classical, opts.classicalInput(message), halves.Classical); err != nil {
		return &errs.Joined{Lead: ErrVerificationFailed, Detail: classicalHalf, Cause: err}
	}
	if err := VerifyMLDSA(pub.MLDSA, message, halves.MLDSA, opts.Context); err != nil {
		return &errs.Wrapped{Msg: mldsaHalf, Err: err}
	}
	return nil
}

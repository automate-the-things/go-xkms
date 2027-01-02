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

package xkms

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The package-level Sign and Verify ask the key-service-signature policies about the
// key version they use, as the service's Sign and Verify do (permitSignature,
// permitVerifyKey). With no policy that lists the use nothing is judged.

// helperHash is the hash of a package-level Sign or Verify: SHA-256 when the
// caller names none.
func helperHash(hash crypto.Hash) crypto.Hash {
	if hash == 0 {
		return crypto.SHA256
	}
	return hash
}

// helperSignatureRequest names what a package-level Sign or Verify does with a
// key of attrs, for the policies to judge. The policies take an Ed25519 or
// ML-DSA key's pure form whatever hash is named.
func helperSignatureRequest(attrs *types.KeyAttributes, hash crypto.Hash, pss *rsa.PSSOptions) signatureRequest {
	hash = helperHash(hash)
	r := signatureRequest{hash: hash.String()}
	if pss == nil || attrs.KeyAlgorithm != x509.RSA {
		return r
	}
	r.padding = signaturePaddingPSS
	if pss.Hash != 0 && pss.Hash != hash {
		// The digest is of one hash and the padding of another: no scheme
		// has that name, so the policies permit it to nobody.
		r.hash = fmt.Sprintf("%s with PSS over %s", hash, pss.Hash)
	}
	return r
}

// handleSignatureRequest names what a Signer handle does with a key of attrs
// under opts, for the policies to judge. The handle is given a digest: options
// that name no hash say nothing of how it was made, so a raw RSA or ECDSA
// signature has no name, whatever the digest's length.
func handleSignatureRequest(attrs *types.KeyAttributes, opts crypto.SignerOpts) signatureRequest {
	hash := messageOpts(opts).HashFunc()
	r := signatureRequest{hash: hash.String()}
	switch o := opts.(type) {
	case *rsa.PSSOptions:
		if attrs.KeyAlgorithm == x509.RSA {
			r.padding = signaturePaddingPSS
		}
	case *ed25519.Options:
		r.variant = o.Context != ""
	}
	// Go's Ed25519 signers take a named hash as a request for Ed25519ph.
	r.variant = r.variant || hash != 0
	return r
}

// keySignaturesGoverned reports whether a policy of the caller lists the
// key-service-signature use.
func (s *XKMSService) keySignaturesGoverned(ctx context.Context) (bool, error) {
	operator, tenant, err := s.enforcedCryptoPolicies(ctx)
	if err != nil {
		return false, err
	}
	return cryptoagility.ListsUse(cryptoagility.UseKeyServiceSignature, operator, tenant), nil
}

// judgedHelperSigner is the policies' judgement of the key version a
// package-level Sign selected.
type judgedHelperSigner struct {
	// governed is set when a policy lists the use; the other fields are
	// empty otherwise.
	governed bool
	// name is the backend name of the version judged.
	name string
	// signer is the signer judged, nil for a quantum key: its attributes
	// name its scheme.
	signer crypto.Signer
}

// judgeHelperSigner asks the policies about a signature by the key version
// attrs name, a version other than the key's current one included.
func judgeHelperSigner(ctx context.Context, b Backend, attrs *types.KeyAttributes, opts *SignOptions) (judgedHelperSigner, error) {
	return judgeSigner(ctx, b, attrs, helperSignatureRequest(attrs, opts.Hash, opts.PSSOptions))
}

// judgeSigner is judgeHelperSigner for the signature r names.
func judgeSigner(ctx context.Context, b Backend, attrs *types.KeyAttributes, r signatureRequest) (judgedHelperSigner, error) {
	svc, err := Get()
	if err != nil {
		return judgedHelperSigner{}, err
	}
	governed, err := svc.keySignaturesGoverned(ctx)
	if err != nil || !governed {
		return judgedHelperSigner{}, err
	}
	// permitSignature judges a key's current version: attrs are given to it
	// as the only version of a key.
	k := &versionedKey{
		backend: b,
		keyID:   attrs.CN,
		record:  keyversion.Implicit(attrs.CN, attrs.Backend),
		present: map[uint32]*types.KeyAttributes{1: attrs},
	}
	judged, err := svc.permitSignature(ctx, k, r)
	if err != nil {
		return judgedHelperSigner{}, err
	}
	return judgedHelperSigner{governed: true, name: attrs.CN, signer: judged.signer}, nil
}

// open returns the signer of the key version attrs name. For a governed use it
// is the signer that was judged, and a version other than the one judged is
// refused: a rotation took place in between.
func (j judgedHelperSigner) open(ctx context.Context, b Backend, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if j.governed && j.name != attrs.CN {
		return nil, &ErrOperationWrap{Sentinel: keyversion.ErrVersionConflict, Detail: fmt.Sprintf("the policy was asked about key %q, the use selected key %q", j.name, attrs.CN)}
	}
	if j.signer != nil {
		return j.signer, nil
	}
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		return nil, &ErrCryptoOperation{Operation: "signer", Err: err}
	}
	return signer, nil
}

// helperPublicKey returns the public half of the key version attrs name.
func helperPublicKey(ctx context.Context, b Backend, attrs *types.KeyAttributes) (crypto.PublicKey, error) {
	privKey, err := b.GetKey(ctx, attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "get key", Err: err}
	}
	signer, ok := privKey.(crypto.Signer)
	if !ok {
		return nil, ErrKeySigningNotSupported
	}
	return signer.Public(), nil
}

// helperVerifyKey is the public key of one key version a package-level Verify
// tries, or the error of reading it.
type helperVerifyKey struct {
	pub crypto.PublicKey
	err error
}

// helperVerifyKeys holds the public keys the policies judged, by the backend
// name of their version: a signature is checked with the key that was judged.
type helperVerifyKeys map[string]helperVerifyKey

// judge asks the policies about a verification with the key version attrs
// name. A version whose key cannot be read is not refused here: get reports
// the error when its turn comes, and the other versions are still tried.
func (j helperVerifyKeys) judge(ctx context.Context, b Backend, attrs *types.KeyAttributes, opts *types.VerifyOpts) error {
	svc, err := Get()
	if err != nil {
		return err
	}
	governed, err := svc.keySignaturesGoverned(ctx)
	if err != nil || !governed {
		return err
	}
	pub, err := helperPublicKey(ctx, b, attrs)
	if err == nil {
		if err := svc.permitVerifyKey(ctx, attrs, pub, helperSignatureRequest(attrs, opts.Hash, opts.PSSOptions)); err != nil {
			return err
		}
	}
	j[attrs.CN] = helperVerifyKey{pub: pub, err: err}
	return nil
}

// get returns the public key judged for the key version attrs name, and reads
// it from the backend when no policy judged one.
func (j helperVerifyKeys) get(ctx context.Context, b Backend, attrs *types.KeyAttributes) (crypto.PublicKey, error) {
	if key, ok := j[attrs.CN]; ok {
		return key.pub, key.err
	}
	return helperPublicKey(ctx, b, attrs)
}

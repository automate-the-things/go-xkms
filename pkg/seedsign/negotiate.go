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

package seedsign

import (
	"crypto"
	"crypto/rsa"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// scheme is how a signature name signs a seed.
type scheme struct {
	hash crypto.Hash
	pss  bool
}

// dsseSchemes are the names a seed is signed with and verified by here:
// the ones types.NewVerifier verifies. ML-DSA names and hybrid pairs have
// no DSSE verifier yet.
var dsseSchemes = map[cryptoagility.Name]scheme{
	cryptoagility.Name(types.SigECDSAWithSHA256):  {hash: crypto.SHA256},
	cryptoagility.Name(types.SigECDSAWithSHA384):  {hash: crypto.SHA384},
	cryptoagility.Name(types.SigECDSAWithSHA512):  {hash: crypto.SHA512},
	cryptoagility.Name(types.SigEd25519):          {},
	cryptoagility.Name(types.SigSHA256WithRSA):    {hash: crypto.SHA256},
	cryptoagility.Name(types.SigSHA384WithRSA):    {hash: crypto.SHA384},
	cryptoagility.Name(types.SigSHA512WithRSA):    {hash: crypto.SHA512},
	cryptoagility.Name(types.SigSHA256WithRSAPSS): {hash: crypto.SHA256, pss: true},
	cryptoagility.Name(types.SigSHA384WithRSAPSS): {hash: crypto.SHA384, pss: true},
	cryptoagility.Name(types.SigSHA512WithRSAPSS): {hash: crypto.SHA512, pss: true},
}

// HashFor returns the digest of a scheme name: 0 for Ed25519, which signs
// the message itself. A name no seed is signed with is ErrSchemeRefused.
func HashFor(name cryptoagility.Name) (crypto.Hash, error) {
	s, ok := dsseSchemes[name]
	if !ok {
		return 0, &errs.Detail{Err: ErrSchemeRefused, Detail: strconv.Quote(string(name))}
	}
	return s.hash, nil
}

// ChooseScheme returns the scheme a seed is signed with under key: the first
// name of the ordered offer that is in allowed and that the key can produce,
// or without an offer the default of the signed-document use. With no such
// name it returns cryptoagility.ErrNoAllowedAlgorithm.
func ChooseScheme(offer []cryptoagility.Name, allowed cryptoagility.Set, key crypto.PublicKey) (cryptoagility.Name, error) {
	rated, err := cryptoagility.KeyFromPublic(key)
	if err != nil {
		return "", err
	}
	usable, err := usableSchemes(allowed, rated)
	if err != nil {
		return "", err
	}
	if len(offer) > 0 {
		return cryptoagility.Negotiate(offer, usable)
	}
	return cryptoagility.Choose(cryptoagility.UseSignedDocument, usable, nil, nil, rated)
}

// usableSchemes returns the names of allowed that sign a seed under key.
func usableSchemes(allowed cryptoagility.Set, key *cryptoagility.Key) (cryptoagility.Set, error) {
	supported := make(cryptoagility.Set, len(allowed))
	for name := range allowed {
		if _, ok := dsseSchemes[name]; ok {
			supported[name] = struct{}{}
		}
	}
	return cryptoagility.Allowed(cryptoagility.UseSignedDocument, supported, nil, nil, key)
}

// verifySignature verifies sig over message under key with the scheme.
func (s scheme) verifySignature(key crypto.PublicKey, message, sig []byte) error {
	digest := message
	if s.hash != 0 {
		h := s.hash.New()
		h.Write(message)
		digest = h.Sum(nil)
	}
	opts := &types.VerifyOpts{Hash: s.hash}
	if s.pss {
		opts.PSSOptions = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: s.hash}
	}
	return types.NewVerifier(opts).Verify(key, digest, sig)
}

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

package keyrelease

import (
	"crypto"
	_ "crypto/sha256" // registers SHA-256 for the quote carrier
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// Domain strings of the binding digests (section 3), ASCII with no
// terminator.
const (
	bindingDomainRelease = "xkms-key-release-v1"
	bindingDomainVTPM    = "xkms-vtpm-binding-v1"
	// infoDomain labels the HPKE info, apart from the binding digests.
	infoDomain = "xkms-key-release-info-v1"
)

// ReportDataSize is the size of the report-data field a confidential VM
// report carries; a shorter digest is right-padded with zeros to it.
const ReportDataSize = 64

// DefaultBindingHash is the binding hash a challenge names by default, per
// the cryptographic agility contract.
const DefaultBindingHash = "SHA-512"

// ErrNoAllowedAlgorithm is returned when no offered suite, or the binding
// hash, is in the allowed set (section 10, decision step 6).
// It is the cryptographic agility package's error, so negotiation and
// release report one name.
var ErrNoAllowedAlgorithm = cryptoagility.ErrNoAllowedAlgorithm

// bindingHashes are the binding hashes this build computes, by their
// canonical names (docs/crypto-agility/engineering.md).
var bindingHashes = map[string]func() hash.Hash{
	"SHA-384": sha512.New384,
	"SHA-512": sha512.New,
}

// Params are the call's algorithm parameters the binding digest covers:
// the binding hash name and the caller's suite offer in its order.
type Params struct {
	BindingHash string
	Suites      []Suite
}

// Encode returns the canonical encoding P of the parameters: the binding
// hash name, the number of suites, then each suite name; every name is
// preceded by its length and the count is a 16-bit big-endian integer, so
// no two parameter sets encode alike.
func (p Params) Encode() ([]byte, error) {
	if len(p.Suites) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: %d suites offered", ErrNoAllowedAlgorithm, len(p.Suites))
	}
	out, err := appendName(nil, p.BindingHash)
	if err != nil {
		return nil, err
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(p.Suites)))
	for _, s := range p.Suites {
		if out, err = appendName(out, string(s)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func appendName(out []byte, name string) ([]byte, error) {
	if name == "" || len(name) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: algorithm name of %d bytes", ErrNoAllowedAlgorithm, len(name))
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(name)))
	return append(out, name...), nil
}

// BindingDigest returns H("xkms-key-release-v1" ‖ P ‖ nonce ‖ spki), the
// report data a confidential VM's evidence carries to bind the release
// nonce, the algorithm parameters and the recipient key (DER
// SubjectPublicKeyInfo), right-padded with zeros to ReportDataSize. H is
// p.BindingHash; a hash this build does not compute returns
// ErrNoAllowedAlgorithm.
func BindingDigest(p Params, nonce, spki []byte) ([]byte, error) {
	return bindingDigest(bindingDomainRelease, p, nonce, spki)
}

// VTPMBindingDigest returns H("xkms-vtpm-binding-v1" ‖ P ‖ nonce ‖ spki),
// the binding digest of a vTPM attestation key (spki, DER
// SubjectPublicKeyInfo), right-padded with zeros to ReportDataSize. It is
// the one vTPM binding digest and the padded 64 bytes are its only form
// (section 3). It has two carriers: SNP and TDX report data carry the 64
// bytes; a host TPM's binding quote carries VTPMQuoteQualifyingData of
// them.
func VTPMBindingDigest(p Params, nonce, spki []byte) ([]byte, error) {
	return bindingDigest(bindingDomainVTPM, p, nonce, spki)
}

// quotedBankHashes are the register bank hashes a TPM quote may select: those
// pkg/attestation/evidence accepts (SHA-1 is not evidence of state).
var quotedBankHashes = map[crypto.Hash]bool{
	crypto.SHA256: true,
	crypto.SHA384: true,
	crypto.SHA512: true,
}

// VTPMQuoteQualifyingData returns the qualifying data a host TPM's binding
// quote carries: the hash, with bank, the hash of the quoted register
// bank, of the 64-byte VTPMBindingDigest. A TPM bounds qualifying data by
// its largest digest, so the 64 bytes may not fit; their hash in the
// quoted bank always does. A digest that is not ReportDataSize bytes is
// refused, and a bank a quote may not select returns ErrNoAllowedAlgorithm.
func VTPMQuoteQualifyingData(digest []byte, bank crypto.Hash) ([]byte, error) {
	if !quotedBankHashes[bank] {
		return nil, fmt.Errorf("%w: register bank %v", ErrNoAllowedAlgorithm, bank)
	}
	if len(digest) != ReportDataSize {
		return nil, fmt.Errorf("keyrelease: vTPM binding digest is %d bytes, want %d", len(digest), ReportDataSize)
	}
	h := bank.New()
	h.Write(digest)
	return h.Sum(nil), nil
}

func bindingDigest(domain string, p Params, nonce, spki []byte) ([]byte, error) {
	newHash, ok := bindingHashes[p.BindingHash]
	if !ok {
		return nil, fmt.Errorf("%w: binding hash %q", ErrNoAllowedAlgorithm, p.BindingHash)
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("%w: nonce is %d bytes, want %d", ErrReleaseNonceInvalid, len(nonce), NonceSize)
	}
	if len(spki) == 0 {
		return nil, errors.New("keyrelease: binding digest needs a recipient public key")
	}
	enc, err := p.Encode()
	if err != nil {
		return nil, err
	}
	h := newHash()
	h.Write([]byte(domain))
	h.Write(enc)
	h.Write(nonce)
	h.Write(spki)
	out := make([]byte, ReportDataSize)
	copy(out, h.Sum(nil))
	return out, nil
}

// ErrInvalidInfo is returned by Info for a blank or over-long suite, result
// identifier or key identifier.
var ErrInvalidInfo = errors.New("keyrelease: invalid release info")

// Info returns the HPKE info a release is sealed with (section 8):
// "xkms-key-release-info-v1" ‖ suite ‖ resultID ‖ keyID, each name preceded by
// its 16-bit big-endian length as in the parameters' encoding P, so no two
// releases share an info. The domain string is ASCII with no terminator. A
// release opened with another suite, result or key fails to decrypt.
func Info(suite Suite, resultID, keyID string) ([]byte, error) {
	out := []byte(infoDomain)
	for _, f := range []struct{ what, v string }{{"suite", string(suite)}, {"result identifier", resultID}, {"key identifier", keyID}} {
		if f.v == "" || len(f.v) > math.MaxUint16 {
			return nil, fmt.Errorf("%w: %s of %d bytes", ErrInvalidInfo, f.what, len(f.v))
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(f.v)))
		out = append(out, f.v...)
	}
	return out, nil
}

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

// Package placement verifies the identity document a cloud provider signs for
// one of its instances and returns the placement claims the document states:
// the provider, and where the instance runs.
//
// The claims are the provider's word, not an appraisal of hardware evidence.
// They say nothing about the platform's state, and a verified document alone
// does not show which machine presented it: the caller ties it to the
// hardware evidence by checking that the evidence carries [Binding].
//
// Verification reads the keys held in [Keys] and never the network.
package placement

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// Provider names a cloud provider. Its value is the value of the
// infrastructure_provider claim.
type Provider string

// The cloud providers.
const (
	ProviderAWS   Provider = "aws"
	ProviderGCP   Provider = "gcp"
	ProviderAzure Provider = "azure"
)

// maxDocumentSize bounds a document and its detached signature together.
const maxDocumentSize = 64 << 10

// bindingDomain labels the digest Binding returns, ASCII with no terminator.
const bindingDomain = "xkms-placement-v1"

// The reasons a document is refused. Every error [Verify] and [Keys.Put]
// return wraps one of them.
var (
	// ErrForged: the document does not carry the provider's signature under
	// a key of the cached set, or the provider signed it as another issuer.
	ErrForged = errors.New("placement: document is not signed by the provider")
	// ErrNonceMismatch: the document does not answer the appraisal's nonce.
	ErrNonceMismatch = errors.New("placement: document does not carry the nonce")
	// ErrExpired: the time is outside the validity the document states.
	ErrExpired = errors.New("placement: document is outside its validity period")
	// ErrKeysUnavailable: no current keys of the provider are held, or none
	// of the region the document names.
	ErrKeysUnavailable = errors.New("placement: no current keys of the provider")
	// ErrMalformed: the input is oversized or is not in the provider's format.
	ErrMalformed = errors.New("placement: malformed input")
	// ErrUnknownProvider: no verifier exists for the named provider.
	ErrUnknownProvider = errors.New("placement: unknown provider")
)

// Document is a provider-signed identity document as an instance obtained it.
type Document struct {
	// Provider is the provider that signed the document.
	Provider Provider `json:"provider"`
	// Document is the document's bytes. For GCP it is the instance identity
	// token in the full format, requested for the audience
	// "xkms-placement:" followed by the nonce in unpadded base64url. For AWS
	// it is the instance identity document, byte for byte as received.
	Document []byte `json:"document"`
	// Signature is the detached signature, for a provider that issues one.
	// For AWS it is the RSA-SHA256 signature, decoded from its base64 text.
	// A GCP token carries its own, and Signature is empty.
	Signature []byte `json:"signature,omitempty"`
}

// Claims are the placement claims a verified document states. An empty
// member is a claim the document does not state.
type Claims struct {
	InfrastructureProvider Provider `json:"infrastructure_provider,omitempty"`
	Region                 string   `json:"region,omitempty"`
	Zone                   string   `json:"zone,omitempty"`
	InstanceFamily         string   `json:"instance_family,omitempty"`
}

// Verify checks doc's signature against the provider's keys in keys, that it
// answers nonce and that it is valid at now, and returns the claims it
// states. A refused document yields no claim and an error that wraps the
// reason. Verify does not check that the hardware evidence carries
// [Binding]; that is the caller's check.
//
// An AWS document carries no nonce and states no validity period, so Verify
// accepts it whatever the nonce and however old it is. Only the caller's
// check of [Binding] ties it to the nonce, and the document's own age is no
// substitute for that check.
func Verify(doc Document, nonce []byte, keys *Keys, now time.Time) (Claims, error) {
	var verify func(Document, []byte, keySet, time.Time) (Claims, error)
	switch doc.Provider {
	case ProviderAWS:
		verify = verifyAWS
	case ProviderGCP:
		verify = verifyGCP
	default:
		return Claims{}, fmt.Errorf("%w: %q", ErrUnknownProvider, doc.Provider)
	}
	if err := checkSize(len(doc.Document), len(doc.Signature)); err != nil {
		return Claims{}, err
	}
	if len(nonce) == 0 {
		return Claims{}, fmt.Errorf("%w: the appraisal has no nonce", ErrNonceMismatch)
	}
	set, err := keys.current(doc.Provider, now)
	if err != nil {
		return Claims{}, err
	}
	return verify(doc, nonce, set, now)
}

// checkSize refuses an empty document, and one that with its signature is
// over maxDocumentSize.
func checkSize(document, signature int) error {
	if document == 0 {
		return fmt.Errorf("%w: empty document", ErrMalformed)
	}
	if document > maxDocumentSize || signature > maxDocumentSize-document {
		return fmt.Errorf("%w: document and signature are over %d bytes", ErrMalformed, maxDocumentSize)
	}
	return nil
}

// bindingHashes are the hashes Binding computes, by their canonical names.
// SHA-256 is one of them because a TPM bounds a quote's qualifying data by
// its largest digest.
var bindingHashes = map[string]func() hash.Hash{
	"SHA-256": sha256.New,
	"SHA-384": sha512.New384,
	"SHA-512": sha512.New,
}

// Binding returns H("xkms-placement-v1" ‖ nonce ‖ H(document)), the digest
// the hardware evidence carries (a quote's qualifying data, or the report
// data of a confidential guest) to show that the machine that signed it held
// document when it answered nonce. The nonce and the document's digest are
// each preceded by their length as a 16-bit big-endian integer. H is
// bindingHash; a hash this build does not compute returns
// cryptoagility.ErrNoAllowedAlgorithm.
func Binding(bindingHash string, nonce, document []byte) ([]byte, error) {
	newHash, ok := bindingHashes[bindingHash]
	if !ok {
		return nil, fmt.Errorf("placement: binding hash %q: %w", bindingHash, cryptoagility.ErrNoAllowedAlgorithm)
	}
	if len(nonce) == 0 || len(nonce) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: binding nonce of %d bytes", ErrMalformed, len(nonce))
	}
	if err := checkSize(len(document), 0); err != nil {
		return nil, err
	}
	d := newHash()
	d.Write(document)
	msg := []byte(bindingDomain)
	for _, field := range [][]byte{nonce, d.Sum(nil)} {
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(field)))
		msg = append(msg, field...)
	}
	h := newHash()
	h.Write(msg)
	return h.Sum(nil), nil
}

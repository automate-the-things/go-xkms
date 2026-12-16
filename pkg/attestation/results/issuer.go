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

package results

import (
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// MediaType is the JWS "typ" of a signed attestation result.
const MediaType = "ar+jwt"

// DefaultLifetime is how long a result stays valid after it is issued.
const DefaultLifetime = 5 * time.Minute

var (
	// ErrInvalidIssuer is returned for an issuer without a name or key.
	ErrInvalidIssuer = errors.New("results: invalid issuer")
	// ErrAlgorithm is returned for a signature algorithm with no JOSE
	// name or one the JWS signer does not implement, such as ML-DSA.
	ErrAlgorithm = errors.New("results: signature algorithm has no JOSE name")
	// ErrNoLayer is returned when an appraisal ran no check of any layer.
	ErrNoLayer = errors.New("results: appraisal covers no layer")
	// ErrInvalidResult is returned when a signed result does not verify,
	// is not an attestation result or is outside its validity.
	ErrInvalidResult = errors.New("results: invalid attestation result")
)

// IssuerOption configures an Issuer.
type IssuerOption func(*Issuer)

// WithLifetime sets how long issued results stay valid.
func WithLifetime(d time.Duration) IssuerOption {
	return func(i *Issuer) {
		if d > 0 {
			i.lifetime = d
		}
	}
}

// WithIssuerClock sets the issuer's clock.
func WithIssuerClock(now func() time.Time) IssuerOption {
	return func(i *Issuer) {
		if now != nil {
			i.now = now
		}
	}
}

// Issuer signs per-layer attestation results with the Verifier's key. It
// satisfies appraisal.ResultIssuer.
type Issuer struct {
	name     string
	signer   jose.Signer
	lifetime time.Duration
	now      func() time.Time
}

// joseAlgorithm maps a cryptoagility signature name to its JWS "alg".
func joseAlgorithm(sig cryptoagility.Name) (jose.SignatureAlgorithm, error) {
	v, err := cryptoagility.ToRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, sig)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrAlgorithm, err)
	}
	alg := jose.SignatureAlgorithm(v)
	switch alg {
	case jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
		jose.PS256, jose.PS384, jose.PS512, jose.RS256, jose.RS384, jose.RS512:
		return alg, nil
	default:
		// Registered for JOSE (ML-DSA) but not implemented by the JWS
		// library this package signs with.
		return "", fmt.Errorf("%w: %s is not supported for JWS signing", ErrAlgorithm, v)
	}
}

// NewIssuer returns an Issuer named name that signs with key under the
// signature algorithm sig (a cryptoagility name such as "ecdsa-sha256").
func NewIssuer(name string, key crypto.Signer, sig cryptoagility.Name, opts ...IssuerOption) (*Issuer, error) {
	if name == "" || key == nil {
		return nil, ErrInvalidIssuer
	}
	alg, err := joseAlgorithm(sig)
	if err != nil {
		return nil, err
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: alg, Key: cryptosigner.Opaque(key)},
		(&jose.SignerOptions{}).WithType(MediaType),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidIssuer, err)
	}
	if err := probe(signer, key.Public(), alg); err != nil {
		return nil, err
	}
	i := &Issuer{name: name, signer: signer, lifetime: DefaultLifetime, now: time.Now}
	for _, opt := range opts {
		opt(i)
	}
	return i, nil
}

// probe signs one payload and verifies it with pub, so a key that does not
// fit the algorithm (an Ed25519 key under ES256, a P-384 key under ES256)
// is refused when the issuer is built rather than on every appraisal.
func probe(signer jose.Signer, pub crypto.PublicKey, alg jose.SignatureAlgorithm) error {
	obj, err := signer.Sign([]byte("attestation-results probe"))
	if err != nil {
		return fmt.Errorf("%w: key does not sign under %s: %v", ErrInvalidIssuer, alg, err)
	}
	token, err := obj.CompactSerialize()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidIssuer, err)
	}
	parsed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{alg})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidIssuer, err)
	}
	if _, err := parsed.Verify(pub); err != nil {
		return fmt.Errorf("%w: key does not fit %s: %v", ErrInvalidIssuer, alg, err)
	}
	return nil
}

// Results returns the unsigned result of each layer ar covers, hardware
// first, stamped with the issuer, tenant and validity.
func (i *Issuer) Results(tenant string, ar *appraisal.AttestationResult) ([]Result, error) {
	if ar == nil {
		return nil, ErrNoLayer
	}
	out := layerResults(ar)
	if len(out) == 0 {
		return nil, ErrNoLayer
	}
	now := i.now().UTC()
	for n := range out {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return nil, err
		}
		out[n].ID = hex.EncodeToString(id)
		out[n].Issuer = i.name
		out[n].Tenant = tenant
		out[n].IssuedAt = now.Unix()
		out[n].ExpiresAt = now.Add(i.lifetime).Unix()
		out[n].AppraisedAt = ar.AppraisedAt
	}
	return out, nil
}

// IssueResults signs the result of each layer ar covers, one compact JWS
// per layer, hardware first.
func (i *Issuer) IssueResults(tenant string, ar *appraisal.AttestationResult) ([]string, error) {
	rs, err := i.Results(tenant, ar)
	if err != nil {
		return nil, err
	}
	tokens := make([]string, 0, len(rs))
	for _, r := range rs {
		payload, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		obj, err := i.signer.Sign(payload)
		if err != nil {
			return nil, fmt.Errorf("results: sign %s result: %w", r.Layer, err)
		}
		token, err := obj.CompactSerialize()
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, token)
	}
	return tokens, nil
}

// Verify checks token's signature with the Verifier's public key under
// the algorithm sig, its type and its validity at now, and returns the
// result it carries.
func Verify(token string, pub crypto.PublicKey, sig cryptoagility.Name, now time.Time) (*Result, error) {
	alg, err := joseAlgorithm(sig)
	if err != nil {
		return nil, err
	}
	obj, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{alg})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidResult, err)
	}
	if len(obj.Signatures) != 1 || obj.Signatures[0].Protected.ExtraHeaders[jose.HeaderType] != MediaType {
		return nil, fmt.Errorf("%w: not of type %s", ErrInvalidResult, MediaType)
	}
	payload, err := obj.Verify(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidResult, err)
	}
	var r Result
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidResult, err)
	}
	t := now.Unix()
	if t >= r.ExpiresAt {
		return nil, fmt.Errorf("%w: expired", ErrInvalidResult)
	}
	if t < r.IssuedAt {
		return nil, fmt.Errorf("%w: issued in the future", ErrInvalidResult)
	}
	if r.Layer == "" || r.Status != r.TrustVector.Status() {
		return nil, fmt.Errorf("%w: status does not match the trust vector", ErrInvalidResult)
	}
	return &r, nil
}

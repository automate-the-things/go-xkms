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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/encoding/jwk"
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
	// ErrUnknownKey is returned, wrapped in ErrInvalidResult, when a signed
	// result names a key id none of the verifier's keys carries.
	ErrUnknownKey = errors.New("results: no key for the result's key id")
)

// headerKeyID is the JWS protected header that carries the key id of the
// key a result is signed with (RFC 7515 §4.1.4).
const headerKeyID = "kid"

// KeyID returns the key id a result signed by pub's private key carries in
// its "kid" header: the unpadded base64url SHA-256 of pub's DER
// SubjectPublicKeyInfo, the form the session signing key's JWKS publishes
// (jwk.SPKIKeyID). A relying party derives it from each public key it
// trusts to select the key a result names.
func KeyID(pub crypto.PublicKey) (string, error) {
	kid, err := jwk.SPKIKeyID(pub)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidIssuer, err)
	}
	return kid, nil
}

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

// WithVerifierVersion sets the go-xkms version the ear.verifier-id of each
// EAR names: the version a go-xkms binary was linked with (main.Version).
// Without it, or with an empty version, the version is the go-xkms module's
// in the running program's build info.
func WithVerifierVersion(version string) IssuerOption {
	return func(i *Issuer) {
		i.verifierVersion = version
	}
}

// Issuer signs per-layer attestation results with the Verifier's key. It
// satisfies appraisal.ResultIssuer.
type Issuer struct {
	name     string
	key      crypto.Signer
	alg      jose.SignatureAlgorithm
	lifetime time.Duration
	now      func() time.Time
	// verifierVersion is the go-xkms version an EAR's ear.verifier-id
	// names; empty reads it from the build info.
	verifierVersion string
	// random is the source of each result's ID: crypto/rand outside
	// tests, a fixed stream in the wire-format golden.
	random io.Reader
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
	// The probe signs once through the key now, so a key that is
	// disabled, revoked or outside its policy at startup, or that does not
	// fit alg, stops the issuer's build (fail closed) instead of failing
	// every appraisal.
	if _, err := signToken(key, alg, []byte("attestation-results probe")); err != nil {
		return nil, err
	}
	i := &Issuer{name: name, key: key, alg: alg, lifetime: DefaultLifetime, now: time.Now, random: rand.Reader}
	for _, opt := range opts {
		opt(i)
	}
	return i, nil
}

// signToken signs payload as a compact JWS of type MediaType with the id of
// key's current public key in its "kid" header, and verifies the signature
// with that public key before returning the token. key may follow a
// rotating key's current version (xkms.SystemKeySigner), so its public key
// is read before each signature: should the key rotate between that read
// and the signature, the payload is signed once more under the new version,
// and a token whose kid does not name its signing key is never returned.
// A key that does not fit alg (an Ed25519 key under ES256) fails both
// attempts.
func signToken(key crypto.Signer, alg jose.SignatureAlgorithm, payload []byte) (string, error) {
	return signTyped(key, alg, MediaType, payload)
}

// signTyped is signToken with the JWS type typ: MediaType for a layer
// result, EARMediaType for an EAR.
func signTyped(key crypto.Signer, alg jose.SignatureAlgorithm, typ string, payload []byte) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		pub := key.Public()
		kid, err := KeyID(pub)
		if err != nil {
			return "", err
		}
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: alg, Key: cryptosigner.Opaque(key)},
			(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader(headerKeyID, kid),
		)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidIssuer, err)
		}
		obj, err := signer.Sign(payload)
		if err != nil {
			return "", fmt.Errorf("%w: key does not sign under %s: %w", ErrInvalidIssuer, alg, err)
		}
		token, err := obj.CompactSerialize()
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidIssuer, err)
		}
		parsed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{alg})
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidIssuer, err)
		}
		if _, err := parsed.Verify(pub); err != nil {
			lastErr = fmt.Errorf("%w: key does not fit %s: %w", ErrInvalidIssuer, alg, err)
			continue
		}
		return token, nil
	}
	return "", lastErr
}

// Results returns the unsigned result of each layer ar covers, hardware
// first, stamped with the issuer, tenant and validity. Every layer of one
// appraisal has jti <appraisal identifier>.<layer>: the appraisal
// identifier is ar.ID, or one drawn for the call when ar has none. A check
// whose outcome is not one of the appraisal package's words is
// ErrInvalidResult.
func (i *Issuer) Results(tenant string, ar *appraisal.AttestationResult) ([]Result, error) {
	if ar == nil {
		return nil, ErrNoLayer
	}
	if err := checkOutcomes(ar.Checks); err != nil {
		return nil, err
	}
	out := layerResults(ar)
	if len(out) == 0 {
		return nil, ErrNoLayer
	}
	appraisalID := ar.ID
	if appraisalID == "" {
		id := make([]byte, 16)
		if _, err := io.ReadFull(i.random, id); err != nil {
			return nil, err
		}
		appraisalID = hex.EncodeToString(id)
	}
	now := i.now().UTC()
	for n := range out {
		i.stamp(&out[n], tenant, appraisalID, now)
		out[n].AppraisedAt = ar.AppraisedAt
		if ar.IMAMeasurements != nil {
			// Only an appraisal that issues an os result shares its ID
			// across its results, to tie that result to the quote and
			// boot results; the payload of any other appraisal's results
			// is unchanged, and no identifier links its separately
			// disclosed layer tokens (#3471).
			out[n].Appraisal = ar.ID
		}
	}
	return out, nil
}

// stamp sets r's identifier, issuer, tenant and validity.
func (i *Issuer) stamp(r *Result, tenant, appraisalID string, now time.Time) {
	r.ID = appraisalID + "." + string(r.Layer)
	r.Issuer = i.name
	r.Tenant = tenant
	r.IssuedAt = now.Unix()
	r.ExpiresAt = now.Add(i.lifetime).Unix()
}

// hostValue is the claim a host result's tier gives the hardware of the
// virtual machines it hosts; an unknown tier is not a host result.
func hostValue(t Tier) (Value, bool) {
	switch t {
	case TierAffirming:
		return ValueAffirming, true
	case TierWarning:
		return ValueWarning, true
	case TierContraindicated:
		return ValueContraindicated, true
	default:
		return ValueNoClaim, false
	}
}

// IssueVM stamps and signs r as the vm layer result of the appraisal
// appraisalID, and returns the result signed and its compact JWS. r is the
// result of a virtual TPM: root class virtual, an approved boundary and
// host class, a state generation; a hypervisor vTPM also names the tier of
// its host's result and, in its basis, the host appraisal's identifier.
// The result is never above its host: the vector's hardware claim is the
// host's tier, or no claim when r names no host result, and the status is
// the vector's worst claim, whatever r carried. A result that breaks these rules is ErrInvalidResult.
func (i *Issuer) IssueVM(tenant, appraisalID string, r Result) (*Result, string, error) {
	if appraisalID == "" {
		return nil, "", fmt.Errorf("%w: no appraisal identifier", ErrInvalidResult)
	}
	if r.Layer != "" && r.Layer != LayerVM {
		return nil, "", fmt.Errorf("%w: layer %q is not %q", ErrInvalidResult, r.Layer, LayerVM)
	}
	if r.RootClass != claims.RootVirtual {
		return nil, "", fmt.Errorf("%w: root class %q of a vm result is not %q", ErrInvalidResult, r.RootClass, claims.RootVirtual)
	}
	if !claims.ValidVTPMBoundary(r.VTPMBoundary) {
		return nil, "", fmt.Errorf("%w: vTPM boundary %q", ErrInvalidResult, r.VTPMBoundary)
	}
	if !claims.ValidHostClass(r.HostClass) {
		return nil, "", fmt.Errorf("%w: host class %q", ErrInvalidResult, r.HostClass)
	}
	if r.VTPMGeneration == 0 {
		return nil, "", fmt.Errorf("%w: no vTPM state generation", ErrInvalidResult)
	}
	if r.HostResult != "" || r.VTPMBoundary == claims.BoundaryHypervisor {
		hardware, ok := hostValue(r.HostResult)
		if !ok {
			return nil, "", fmt.Errorf("%w: host result %q", ErrInvalidResult, r.HostResult)
		}
		if r.Basis.HostAppraisal == "" {
			return nil, "", fmt.Errorf("%w: no host appraisal identifier", ErrInvalidResult)
		}
		r.TrustVector.Hardware = hardware
	} else {
		// No host result: the issuer has no host verdict to give, and
		// takes none from the caller.
		r.TrustVector.Hardware = ValueNoClaim
	}
	r.Layer = LayerVM
	r.Status = r.TrustVector.Status()
	if r.Class == "" {
		r.Class = ClassTPM2
	}
	now := i.now().UTC()
	if r.AppraisedAt.IsZero() {
		r.AppraisedAt = now
	}
	i.stamp(&r, tenant, appraisalID, now)
	token, err := i.sign(r)
	if err != nil {
		return nil, "", err
	}
	return &r, token, nil
}

// sign signs r as a compact JWS.
func (i *Issuer) sign(r Result) (string, error) {
	payload, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	token, err := signToken(i.key, i.alg, payload)
	if err != nil {
		return "", fmt.Errorf("results: sign %s result: %w", r.Layer, err)
	}
	return token, nil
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
		token, err := i.sign(r)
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
	obj, err := parseResult(token, alg)
	if err != nil {
		return nil, err
	}
	return verifyResult(obj, pub, now)
}

// VerifyWithKeys checks token as Verify does, with the one of keys its
// "kid" header names (KeyID of each key), so a relying party that holds
// the public keys of every version of the Verifier's results key verifies
// results signed before and after a rotation. A kid no key carries is
// ErrUnknownKey. A token without a kid, signed before results carried one,
// is checked against each key in turn; a present but empty kid is
// ErrInvalidResult. A key whose KeyID fails is reported when no key matches.
func VerifyWithKeys(token string, keys []crypto.PublicKey, sig cryptoagility.Name, now time.Time) (*Result, error) {
	return verifyWithKeys(token, keys, sig, MediaType, func(obj *jose.JSONWebSignature, pub crypto.PublicKey) (*Result, error) {
		return verifyResult(obj, pub, now)
	})
}

// verifyWithKeys parses token as a compact JWS of type typ under sig and
// checks it with check under the one of keys its "kid" header names, as
// VerifyWithKeys describes. VerifyEAR shares it, except that a token of type
// EARMediaType without a kid is ErrInvalidResult.
func verifyWithKeys[T any](token string, keys []crypto.PublicKey, sig cryptoagility.Name, typ string, check func(*jose.JSONWebSignature, crypto.PublicKey) (*T, error)) (*T, error) {
	alg, err := joseAlgorithm(sig)
	if err != nil {
		return nil, err
	}
	obj, err := parseTyped(token, alg, typ)
	if err != nil {
		return nil, err
	}
	kid := obj.Signatures[0].Protected.KeyID
	if kid == "" {
		// The parsed header does not tell an absent kid from an empty one:
		// read the protected header only for a token without a kid value.
		present, err := hasProtectedKeyID(token)
		if err != nil {
			return nil, err
		}
		if present {
			// No SPKI key id is empty: a present, empty kid names no key
			// and never falls back to trying every trusted key.
			return nil, fmt.Errorf("%w: empty %q header", ErrInvalidResult, headerKeyID)
		}
		if typ == EARMediaType {
			// Every EAR was issued with a kid; only layer results were
			// ever signed without one.
			return nil, fmt.Errorf("%w: no %q header", ErrInvalidResult, headerKeyID)
		}
		lastErr := fmt.Errorf("%w: %w", ErrInvalidResult, ErrUnknownKey)
		for _, pub := range keys {
			r, err := check(obj, pub)
			if err == nil {
				return r, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	var keyErr error
	for _, pub := range keys {
		id, err := KeyID(pub)
		if err != nil {
			keyErr = errors.Join(keyErr, err)
			continue
		}
		if id == kid {
			return check(obj, pub)
		}
	}
	if keyErr != nil {
		// A key whose id cannot be derived is a verifier configuration
		// error, not the unknown key a caller refreshes its keys for.
		return nil, keyErr
	}
	return nil, fmt.Errorf("%w: %w: %q", ErrInvalidResult, ErrUnknownKey, kid)
}

// hasProtectedKeyID reports whether the protected header of the compact
// JWS token carries a "kid" member at all, which the parsed header's
// KeyID, empty for both, does not tell apart from an empty one.
func hasProtectedKeyID(token string) (bool, error) {
	protected, _, ok := strings.Cut(token, ".")
	if !ok {
		return false, fmt.Errorf("%w: not a compact JWS", ErrInvalidResult)
	}
	raw, err := base64.RawURLEncoding.DecodeString(protected)
	if err != nil {
		return false, fmt.Errorf("%w: protected header: %v", ErrInvalidResult, err)
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(raw, &header); err != nil {
		return false, fmt.Errorf("%w: protected header: %v", ErrInvalidResult, err)
	}
	_, present := header[headerKeyID]
	return present, nil
}

// parseResult parses token as a compact JWS of one signature under alg and
// of type MediaType.
func parseResult(token string, alg jose.SignatureAlgorithm) (*jose.JSONWebSignature, error) {
	return parseTyped(token, alg, MediaType)
}

// parseTyped parses token as a compact JWS of one signature under alg and
// of type typ.
func parseTyped(token string, alg jose.SignatureAlgorithm, typ string) (*jose.JSONWebSignature, error) {
	obj, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{alg})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidResult, err)
	}
	if len(obj.Signatures) != 1 || obj.Signatures[0].Protected.ExtraHeaders[jose.HeaderType] != typ {
		return nil, fmt.Errorf("%w: not of type %s", ErrInvalidResult, typ)
	}
	return obj, nil
}

// verifyResult checks obj's signature with pub and the result's validity at
// now, and returns the result it carries.
func verifyResult(obj *jose.JSONWebSignature, pub crypto.PublicKey, now time.Time) (*Result, error) {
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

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

//go:build kubernetes

// Package tokensigner serves the Kubernetes API server's external
// service-account token signer (ExternalJWTSigner, k8s.io/externaljwt). The
// tokens are signed inside the key service by a named key; the public keys of
// every enabled version are published for verification.
package tokensigner

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"
	externaljwtv1 "k8s.io/externaljwt/apis/v1"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/encoding/jwt"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/signing"
)

const (
	// MinTokenLifetime is the shortest maximum token lifetime the API server
	// accepts from a signer's metadata (600 seconds in the ExternalJWTSigner
	// v1 protocol). There is no upper bound on the metadata: the protocol's
	// one-year limit applies only to the expiration the API server computes
	// for an extended token, not to the maximum the signer announces.
	MinTokenLifetime = 10 * time.Minute

	// RefreshHint is how often the API server is told to fetch the keys
	// again: a fixed, positive whole number of seconds, as the
	// ExternalJWTSigner v1 protocol treats a zero hint as a misconfiguration.
	RefreshHint = time.Minute

	// signAttempts bounds the retries when the key rotates between the
	// header and the signature.
	signAttempts = 3

	// minRSABits is the smallest RSA modulus a version may have: RFC 7518
	// Section 3.3 requires 2048 bits or more for RS256.
	minRSABits = 2048
)

// hashOf is the digest of each algorithm the API server accepts for
// service-account tokens (k8s.io/externaljwt SignJWTResponse.header).
var hashOf = map[string]crypto.Hash{
	"RS256": crypto.SHA256,
	"ES256": crypto.SHA256,
	"ES384": crypto.SHA384,
	"ES512": crypto.SHA512,
}

// Client is what the signer needs of the key service: the version list and
// Sign. Every transport client serves both.
type Client interface {
	signing.KeyVersionLister
	Sign(ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error)
}

// Config configures a Service.
type Config struct {
	// Client reaches the key service holding the signing key.
	Client Client

	// Backend names the key service backend holding the key. Empty selects
	// the service's default, which New resolves once through a version
	// listing that names no backend; a transport that cannot resolve it
	// (REST requires the backend on every request) needs Backend set.
	Backend string

	// KeyID names the signing key. Its versions are published as
	// "<key>/<version>".
	KeyID string

	// MaxTokenLifetime is the longest token lifetime the API server may
	// request: whole seconds, at least MinTokenLifetime.
	MaxTokenLifetime time.Duration

	// OperatorPolicy and TenantPolicy are the cryptographic agility
	// policies (docs/SPEC.md, contract §4) of the operator and of the key's
	// tenant. Before every signature the current version's algorithm must
	// be in their allowed set for cryptoagility.UseServiceAccountToken; a
	// nil policy limits nothing. FetchKeys publishes a version only while
	// its algorithm, and RS256 for an RSA key, stays verifiable in each
	// policy: retired with a Retirement.VerifyUntil still ahead, or allowed.
	OperatorPolicy *cryptoagility.Policy
	TenantPolicy   *cryptoagility.Policy
}

// Service implements the ExternalJWTSigner gRPC service.
type Service struct {
	externaljwtv1.UnimplementedExternalJWTSignerServer

	client   Client
	backend  string // resolved once by New; every listing and Sign names it
	keyID    string
	lifetime time.Duration
	operator *cryptoagility.Policy
	tenant   *cryptoagility.Policy
	now      func() time.Time // the clock FetchKeys reads verification deadlines against
}

var _ externaljwtv1.ExternalJWTSignerServer = (*Service)(nil)

// New returns a signer for the key cfg names. It refuses a key whose current
// version signs with an algorithm the API server does not accept, and a key
// any enabled version of which has a public key the API server cannot
// verify with. New signs nothing: every signature the key service meters is
// one a token request asked for, and Sign binds each one to the published
// key, so a key that will not sign, or signs another scheme than it lists,
// is refused at the first token request.
func New(ctx context.Context, cfg *Config) (*Service, error) {
	if cfg == nil {
		return nil, ErrConfigRequired
	}
	if cfg.Client == nil {
		return nil, ErrClientRequired
	}
	if cfg.KeyID == "" {
		return nil, ErrKeyIDRequired
	}
	if cfg.MaxTokenLifetime < MinTokenLifetime || cfg.MaxTokenLifetime%time.Second != 0 {
		return nil, fmt.Errorf("%w: %v, want whole seconds, at least %v",
			ErrMaxTokenLifetime, cfg.MaxTokenLifetime, MinTokenLifetime)
	}
	if err := cfg.OperatorPolicy.Validate(); err != nil {
		return nil, fmt.Errorf("operator policy: %w", err)
	}
	if err := cfg.TenantPolicy.Validate(); err != nil {
		return nil, fmt.Errorf("tenant policy: %w", err)
	}
	backend := cfg.Backend
	if backend == "" {
		listed, err := cfg.Client.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{KeyID: cfg.KeyID})
		if err != nil {
			return nil, fmt.Errorf("%w: the key service did not resolve its default backend for key %s: %w", ErrBackendRequired, cfg.KeyID, err)
		}
		if backend = listed.Backend; backend == "" {
			return nil, fmt.Errorf("%w: the listing of key %s names no backend", ErrBackendRequired, cfg.KeyID)
		}
	}
	s := &Service{
		client:   cfg.Client,
		backend:  backend,
		keyID:    cfg.KeyID,
		lifetime: cfg.MaxTokenLifetime,
		operator: cfg.OperatorPolicy,
		tenant:   cfg.TenantPolicy,
		now:      time.Now,
	}
	if _, _, _, err := s.signingVersion(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// header is the JWT header the API server accepts: alg, kid and typ only.
type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// Sign signs the claims with the key's current version. The header names the
// version before the signature exists; when the key rotates in between, the
// header is built again for the new version, at most three times.
func (s *Service) Sign(ctx context.Context, req *externaljwtv1.SignJWTRequest) (*externaljwtv1.SignJWTResponse, error) {
	claims := req.GetClaims()
	if claims == "" {
		return nil, &Error{Code: codes.InvalidArgument, Err: ErrClaimsInvalid}
	}
	// The decoder skips CR and LF, so the alphabet is checked first: the
	// claims are signed as given and must be a compact JWS segment.
	if !base64URLAlphabet(claims) {
		return nil, &Error{Code: codes.InvalidArgument, Err: fmt.Errorf("%w: not base64url without padding", ErrClaimsInvalid)}
	}
	if _, err := base64.RawURLEncoding.DecodeString(claims); err != nil {
		return nil, &Error{Code: codes.InvalidArgument, Err: fmt.Errorf("%w: %v", ErrClaimsInvalid, err)}
	}
	for range signAttempts {
		resp, rotated, err := s.signOnce(ctx, claims)
		if err != nil {
			return nil, err
		}
		if !rotated {
			return resp, nil
		}
	}
	return nil, &Error{Code: codes.Unavailable, Err: ErrKeyRotating}
}

// signOnce signs with the version current when it reads the key set. It
// reports rotated when another version signed.
func (s *Service) signOnce(ctx context.Context, claims string) (*externaljwtv1.SignJWTResponse, bool, error) {
	_, key, h, err := s.signingVersion(ctx)
	if err != nil {
		return nil, false, err
	}
	scheme, err := s.allowed(key)
	if err != nil {
		return nil, false, err
	}
	encoded, err := json.Marshal(header{Alg: key.Algorithm, Kid: key.KeyID, Typ: "JWT"})
	if err != nil {
		return nil, false, withCode(codes.Internal, err)
	}
	head := base64.RawURLEncoding.EncodeToString(encoded)
	digest := h.New()
	digest.Write([]byte(head + "." + claims))
	sig, rotated, err := s.signBound(ctx, key, scheme, h, digest.Sum(nil))
	if err != nil || rotated {
		return nil, rotated, err
	}
	return &externaljwtv1.SignJWTResponse{Header: head, Signature: base64.RawURLEncoding.EncodeToString(sig)}, false, nil
}

// signingVersion reads the key set and returns its current version with the
// digest of its algorithm. The current version's algorithm must be one the
// API server accepts in a token header, and every enabled version's public
// key one it verifies with: a token is never signed while FetchKeys would
// fail to publish the keys that verify it.
func (s *Service) signingVersion(ctx context.Context) (*signing.PublicKeySet, signing.PublishedKey, crypto.Hash, error) {
	set, err := s.keySet(ctx)
	if err != nil {
		return nil, signing.PublishedKey{}, 0, err
	}
	key, err := current(set)
	if err != nil {
		return nil, signing.PublishedKey{}, 0, err
	}
	h, ok := hashOf[key.Algorithm]
	if !ok {
		return nil, signing.PublishedKey{}, 0, &Error{Code: codes.FailedPrecondition,
			Err: fmt.Errorf("%w: %s signs with %s", ErrAlgorithmUnsupported, key.KeyID, key.Algorithm)}
	}
	for _, k := range set.Keys {
		if _, err := publicKeyDER(set.Key, k); err != nil {
			return nil, signing.PublishedKey{}, 0, err
		}
	}
	return set, key, h, nil
}

// signBound has the key service sign digest with key, the version read for
// the header, under scheme, the name allowed checked against the policies.
// The request names both, so the service refuses another version or scheme
// before it signs (keyversion.ErrVersionConflict, taken as a rotation): a
// version the policies were not checked against never signs. The signature
// is then bound to key: the service must report that version, and the
// signature must verify as key.Algorithm under key.PublicKey. A key purged and recreated under the same name and
// version signs under another public key, so its signature is refused with
// ErrSignatureMismatch, whatever its algorithm. The signature is returned in
// its JWS form. It reports rotated when another version signed.
func (s *Service) signBound(ctx context.Context, key signing.PublishedKey, scheme cryptoagility.Name, h crypto.Hash, digest []byte) ([]byte, bool, error) {
	signed, err := s.client.Sign(ctx, &transport.SignRequest{
		Backend: s.backend, KeyID: s.keyID, Data: digest, Hash: h.String(), DataIsDigest: true,
		KeyVersion: key.Version, SignatureAlgorithm: string(scheme),
	})
	mismatch := func(cause error) error {
		return &Error{Code: codes.FailedPrecondition, Err: &signing.KeyVersionError{KeyID: s.keyID, Version: key.Version,
			Err: fmt.Errorf("%w: %s: %w", ErrSignatureMismatch, key.Algorithm, cause)}}
	}
	if errors.Is(err, keyversion.ErrVersionConflict) {
		// A rotation lists another version or algorithm: the header is built
		// again for it. A listing that still shows key means the key behind
		// the version is not the one listed.
		_, now, _, lerr := s.signingVersion(ctx)
		if lerr != nil {
			return nil, false, lerr
		}
		if now.Version == key.Version && now.Algorithm == key.Algorithm {
			return nil, false, mismatch(err)
		}
		return nil, true, nil
	}
	if err != nil {
		return nil, false, withCode(codes.Internal, err)
	}
	switch signed.KeyVersion {
	case 0:
		return nil, false, &Error{Code: codes.FailedPrecondition, Err: ErrSigningVersionUnreported}
	case key.Version:
	default:
		return nil, true, nil
	}
	switch pub := key.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.Algorithm != "RS256" {
			return nil, false, mismatch(fmt.Errorf("an RSA key cannot sign %s", key.Algorithm))
		}
		if err := rsa.VerifyPKCS1v15(pub, h, digest, signed.Signature); err != nil {
			return nil, false, mismatch(err)
		}
		return signed.Signature, false, nil
	case *ecdsa.PublicKey:
		sig, err := jwt.ECDSASignatureForDigest(signed.Signature, pub, digest)
		if err != nil {
			return nil, false, mismatch(err)
		}
		return sig, false, nil
	default:
		return nil, false, mismatch(fmt.Errorf("%T public key", key.PublicKey))
	}
}

// FetchKeys returns the public key of every enabled version of the key
// whose algorithm the policies leave verifiable (verifiable), while the key
// is enabled or disabled (publishedSet).
func (s *Service) FetchKeys(ctx context.Context, _ *externaljwtv1.FetchKeysRequest) (*externaljwtv1.FetchKeysResponse, error) {
	set, err := s.publishedSet(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	read := timestamppb.New(now)
	keys := make([]*externaljwtv1.Key, 0, len(set.Keys))
	for _, k := range set.Keys {
		der, err := publicKeyDER(set.Key, k)
		if err != nil {
			return nil, err
		}
		ok, err := s.verifiable(k, now)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		keys = append(keys, &externaljwtv1.Key{KeyId: k.KeyID, Key: der})
	}
	return &externaljwtv1.FetchKeysResponse{
		Keys:               keys,
		DataTimestamp:      read,
		RefreshHintSeconds: int64(RefreshHint / time.Second),
	}, nil
}

// Metadata announces the maximum token lifetime.
func (s *Service) Metadata(context.Context, *externaljwtv1.MetadataRequest) (*externaljwtv1.MetadataResponse, error) {
	return &externaljwtv1.MetadataResponse{MaxTokenExpirationSeconds: int64(s.lifetime / time.Second)}, nil
}

// allowed checks the version's algorithm against the operator and tenant
// policies for service-account tokens before anything is signed: a name
// the policies retire or leave out signs nothing. It returns the name it
// checked, the scheme the sign request then names.
func (s *Service) allowed(key signing.PublishedKey) (cryptoagility.Name, error) {
	name, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, key.Algorithm)
	if err != nil {
		return "", &Error{Code: codes.FailedPrecondition, Err: fmt.Errorf("%w: %s signs with %s: %v", ErrAlgorithmUnsupported, key.KeyID, key.Algorithm, err)}
	}
	pub, err := policyKey(key)
	if err != nil {
		return "", err
	}
	set, err := cryptoagility.Allowed(cryptoagility.UseServiceAccountToken, cryptoagility.NewSet(name), s.operator, s.tenant, pub)
	if err != nil {
		return "", withCode(codes.Internal, err)
	}
	if !set.Contains(name) {
		return "", &Error{Code: codes.FailedPrecondition,
			Err: fmt.Errorf("%w: %w: %s signs with %s", ErrAlgorithmNotAllowed, cryptoagility.ErrNoAllowedAlgorithm, key.KeyID, name)}
	}
	return name, nil
}

// verifiable reports whether the policies still let tokens be verified at
// now (contract §6) with the version's public key. That is checked for the
// algorithm the listing records for the version, and for an RSA key for
// RS256 instead: the API server verifies every token under an RSA key as
// RS256, whatever scheme the version records (an older version bound to
// PSS records PS256, which is no token algorithm). Each policy must leave
// that name verifiable (verifiableUnder). A recorded scheme other than
// RS256 must in addition stay verifiable as itself under each policy
// (recordedVerifiable): an allow-list that leaves it out, or a retirement
// past its grace period, still withdraws the key.
func (s *Service) verifiable(key signing.PublishedKey, now time.Time) (bool, error) {
	alg := key.Algorithm
	if _, ok := key.PublicKey.(*rsa.PublicKey); ok && alg != "RS256" {
		recorded, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, alg)
		if err != nil {
			return false, &Error{Code: codes.FailedPrecondition, Err: fmt.Errorf("%w: %s signs with %s: %v", ErrAlgorithmUnsupported, key.KeyID, alg, err)}
		}
		pub, err := policyKey(key)
		if err != nil {
			return false, err
		}
		for _, p := range []*cryptoagility.Policy{s.operator, s.tenant} {
			ok, err := recordedVerifiable(p, recorded, pub, now)
			if err != nil || !ok {
				return false, err
			}
		}
		alg = "RS256"
	}
	name, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, alg)
	if err != nil {
		return false, &Error{Code: codes.FailedPrecondition, Err: fmt.Errorf("%w: %s signs with %s: %v", ErrAlgorithmUnsupported, key.KeyID, alg, err)}
	}
	pub, err := policyKey(key)
	if err != nil {
		return false, err
	}
	for _, p := range []*cryptoagility.Policy{s.operator, s.tenant} {
		ok, err := verifiableUnder(p, name, pub, now)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// retiredUnder reports whether p retires name for service-account tokens
// with no verification grace left at now. A nil policy retires nothing.
// recordedVerifiable reports whether p leaves the scheme an RSA version
// records, name, verifiable at now beside RS256: a retirement of name for
// service-account tokens sets it (verifiable until its VerifyUntil, as
// verifiableUnder reads one); otherwise name must be on p's allow-list,
// when p has one, and must meet p's minimums and class under the
// version's key, pub. Those rate the recorded scheme as RS256 under the
// same key (same digest, same modulus, both classical), but under p's
// limits alone: a grace period, retirement or allow-list p gives RS256
// itself says nothing of the recorded scheme, so an RS256 grace never
// publishes a recorded scheme that fails p's minimums. A nil policy
// limits nothing.
func recordedVerifiable(p *cryptoagility.Policy, name cryptoagility.Name, pub *cryptoagility.Key, now time.Time) (bool, error) {
	if p == nil {
		return true, nil
	}
	var limits []cryptoagility.UsePolicy
	for _, up := range p.Uses {
		if up.Use != cryptoagility.UseServiceAccountToken {
			continue
		}
		for _, r := range up.Retired {
			if r.Name == name {
				return now.Before(r.VerifyUntil), nil
			}
		}
		if len(up.Allowed) > 0 && !slices.Contains(up.Allowed, name) {
			return false, nil
		}
		limits = append(limits, cryptoagility.UsePolicy{
			Use:           up.Use,
			MinStrength:   up.MinStrength,
			MinRSAModulus: up.MinRSAModulus,
			MinHashOutput: up.MinHashOutput,
			RequiredClass: up.RequiredClass,
		})
	}
	if len(limits) == 0 {
		return true, nil
	}
	rs256, err := cryptoagility.FromRegistry(cryptoagility.RegistryJOSE, cryptoagility.KindSignature, "RS256")
	if err != nil {
		return false, withCode(codes.Internal, err)
	}
	set, err := cryptoagility.Allowed(cryptoagility.UseServiceAccountToken, cryptoagility.NewSet(rs256), &cryptoagility.Policy{Uses: limits}, nil, pub)
	if err != nil {
		return false, withCode(codes.Internal, err)
	}
	return set.Contains(rs256), nil
}

// verifiableUnder reports whether p leaves tokens signed with name
// verifiable at now: p retires name for service-account tokens with a
// grace period, Retirement.VerifyUntil, not yet over -- whatever else p
// says of name, as the retirement is what sets its verification -- or p
// allows name for new use under the version's key, pub. A retirement without a grace period ends
// verification with use. A nil policy limits nothing.
func verifiableUnder(p *cryptoagility.Policy, name cryptoagility.Name, pub *cryptoagility.Key, now time.Time) (bool, error) {
	if p != nil {
		for _, up := range p.Uses {
			if up.Use != cryptoagility.UseServiceAccountToken {
				continue
			}
			for _, r := range up.Retired {
				if r.Name == name && now.Before(r.VerifyUntil) {
					return true, nil
				}
			}
		}
	}
	set, err := cryptoagility.Allowed(cryptoagility.UseServiceAccountToken, cryptoagility.NewSet(name), p, nil, pub)
	if err != nil {
		return false, withCode(codes.Internal, err)
	}
	return set.Contains(name), nil
}

// policyKey is the version's public key as the policies rate it, so their
// minimums judge its real RSA modulus or curve, not the smallest modulus
// go-xkms accepts. A key that cannot be rated signs and verifies nothing.
func policyKey(key signing.PublishedKey) (*cryptoagility.Key, error) {
	pub, err := cryptoagility.KeyFromPublic(key.PublicKey)
	if err == nil {
		_, err = pub.Strength()
	}
	if err != nil {
		return nil, &Error{Code: codes.FailedPrecondition, Err: fmt.Errorf("%w: %s: %v", ErrAlgorithmUnsupported, key.KeyID, err)}
	}
	return pub, nil
}

// keySet reads the enabled versions of the key in the backend New resolved.
func (s *Service) keySet(ctx context.Context) (*signing.PublicKeySet, error) {
	set, err := signing.KeySet(ctx, s.client, s.backend, s.keyID)
	if err != nil {
		return nil, withCode(codes.Unavailable, err)
	}
	return set, nil
}

// publishedSet is the set FetchKeys publishes. A disabled key is paused,
// not revoked: its enabled versions stay published, so tokens it already
// issued still verify, while Sign, which reads keySet, refuses it. A key in
// any other state that is not enabled publishes nothing.
func (s *Service) publishedSet(ctx context.Context) (*signing.PublicKeySet, error) {
	set, err := signing.KeySet(ctx, pausedKeyLister{s.client}, s.backend, s.keyID)
	if err != nil {
		return nil, withCode(codes.Unavailable, err)
	}
	return set, nil
}

// pausedKeyLister lists a disabled key's versions as those of an enabled
// key, so signing.KeySet derives the set a paused key still publishes.
type pausedKeyLister struct {
	signing.KeyVersionLister
}

// ListKeyVersions implements signing.KeyVersionLister.
func (l pausedKeyLister) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	resp, err := l.KeyVersionLister.ListKeyVersions(ctx, req)
	if err != nil || resp == nil || resp.KeyStatus != string(transport.KeyStatusDisabled) {
		return resp, err
	}
	paused := *resp
	paused.KeyStatus = string(transport.KeyStatusEnabled)
	return &paused, nil
}

// current is the version Sign uses.
func current(set *signing.PublicKeySet) (signing.PublishedKey, error) {
	for _, k := range set.Keys {
		if k.KeyID == set.Current {
			return k, nil
		}
	}
	return signing.PublishedKey{}, &Error{Code: codes.FailedPrecondition, Err: fmt.Errorf("%w: %s", ErrNoCurrentVersion, set.Key)}
}

// publicKeyDER is the PKIX form of a version's public key, refused unless it
// is a type the API server verifies service-account tokens with: RSA of at
// least 2048 bits, or ECDSA on P-256, P-384 or P-521. Every FetchKeys read checks it, as a
// version enabled after startup is published too.
func publicKeyDER(key string, k signing.PublishedKey) ([]byte, error) {
	fail := func(err error) error {
		return &Error{Code: codes.FailedPrecondition, Err: &signing.KeyVersionError{KeyID: key, Version: k.Version, Err: err}}
	}
	switch pub := k.PublicKey.(type) {
	case *rsa.PublicKey:
		if bits := pub.N.BitLen(); bits < minRSABits {
			return nil, fail(fmt.Errorf("%w: RSA modulus of %d bits, want at least %d", ErrAlgorithmUnsupported, bits, minRSABits))
		}
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
		default:
			return nil, fail(fmt.Errorf("%w: curve %s", ErrAlgorithmUnsupported, pub.Curve.Params().Name))
		}
	default:
		return nil, fail(fmt.Errorf("%w: %T public key", ErrAlgorithmUnsupported, k.PublicKey))
	}
	der, err := x509.MarshalPKIXPublicKey(k.PublicKey)
	if err != nil {
		return nil, withCode(codes.Internal, &signing.KeyVersionError{KeyID: key, Version: k.Version, Err: err})
	}
	return der, nil
}

// base64URLAlphabet reports whether every byte of s is in the base64url
// alphabet (RFC 4648 Section 5), with no padding and no line break.
func base64URLAlphabet(s string) bool {
	for i := range len(s) {
		switch c := s[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

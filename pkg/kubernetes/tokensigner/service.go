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
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"
	externaljwtv1 "k8s.io/externaljwt/apis/v1"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/encoding/jwt"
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

	// Backend names the key service backend holding the key; empty selects
	// the service's default.
	Backend string

	// KeyID names the signing key. Its versions are published as
	// "<key>/<version>".
	KeyID string

	// MaxTokenLifetime is the longest token lifetime the API server may
	// request: whole seconds, at least MinTokenLifetime.
	MaxTokenLifetime time.Duration
}

// Service implements the ExternalJWTSigner gRPC service.
type Service struct {
	externaljwtv1.UnimplementedExternalJWTSignerServer

	client   Client
	backend  string
	keyID    string
	lifetime time.Duration
}

var _ externaljwtv1.ExternalJWTSignerServer = (*Service)(nil)

// New returns a signer for the key cfg names. It refuses a key whose current
// version signs with an algorithm the API server does not accept.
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
	s := &Service{
		client:   cfg.Client,
		backend:  cfg.Backend,
		keyID:    cfg.KeyID,
		lifetime: cfg.MaxTokenLifetime,
	}
	set, err := s.keySet(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := current(set); err != nil {
		return nil, err
	}
	for _, k := range set.Keys {
		if _, ok := hashOf[k.Algorithm]; !ok {
			return nil, fmt.Errorf("%w: %s signs with %s", ErrAlgorithmUnsupported, k.KeyID, k.Algorithm)
		}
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
	set, err := s.keySet(ctx)
	if err != nil {
		return nil, false, err
	}
	key, err := current(set)
	if err != nil {
		return nil, false, err
	}
	h, ok := hashOf[key.Algorithm]
	if !ok {
		return nil, false, &Error{Code: codes.FailedPrecondition,
			Err: fmt.Errorf("%w: %s signs with %s", ErrAlgorithmUnsupported, key.KeyID, key.Algorithm)}
	}
	encoded, err := json.Marshal(header{Alg: key.Algorithm, Kid: key.KeyID, Typ: "JWT"})
	if err != nil {
		return nil, false, withCode(codes.Internal, err)
	}
	head := base64.RawURLEncoding.EncodeToString(encoded)
	digest := h.New()
	digest.Write([]byte(head + "." + claims))
	// The backend the listing resolved: an empty Config.Backend selects the
	// service's default, which a gRPC Sign refuses to infer.
	backend := set.Backend
	if backend == "" {
		backend = s.backend
	}
	signed, err := s.client.Sign(ctx, &transport.SignRequest{
		Backend: backend, KeyID: s.keyID, Data: digest.Sum(nil), Hash: h.String(), DataIsDigest: true,
	})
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
	sig := signed.Signature
	if key.Algorithm != "RS256" {
		if sig, err = jwt.ECDSASignatureToP1363(sig, key.PublicKey); err != nil {
			return nil, false, withCode(codes.Internal, err)
		}
	}
	return &externaljwtv1.SignJWTResponse{Header: head, Signature: base64.RawURLEncoding.EncodeToString(sig)}, false, nil
}

// FetchKeys returns the public key of every enabled version of the key.
func (s *Service) FetchKeys(ctx context.Context, _ *externaljwtv1.FetchKeysRequest) (*externaljwtv1.FetchKeysResponse, error) {
	set, err := s.keySet(ctx)
	if err != nil {
		return nil, err
	}
	read := timestamppb.Now()
	keys := make([]*externaljwtv1.Key, 0, len(set.Keys))
	for _, k := range set.Keys {
		der, err := x509.MarshalPKIXPublicKey(k.PublicKey)
		if err != nil {
			return nil, withCode(codes.Internal, &signing.KeyVersionError{KeyID: set.Key, Version: k.Version, Err: err})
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

// keySet reads the enabled versions of the key. signing.KeySet names the
// backend it lists, so an empty Config.Backend is first resolved to the
// service's default through a listing that names none.
func (s *Service) keySet(ctx context.Context) (*signing.PublicKeySet, error) {
	backend := s.backend
	if backend == "" {
		listed, err := s.client.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{KeyID: s.keyID})
		if err != nil {
			return nil, withCode(codes.Unavailable, err)
		}
		if backend = listed.Backend; backend == "" {
			return nil, withCode(codes.Unavailable, fmt.Errorf("key %s: listing names no backend: %w", s.keyID, signing.ErrBackendRequired))
		}
	}
	set, err := signing.KeySet(ctx, s.client, backend, s.keyID)
	if err != nil {
		return nil, withCode(codes.Unavailable, err)
	}
	return set, nil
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

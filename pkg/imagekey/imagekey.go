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

// Package imagekey serves the ocicrypt key-provider protocol for named
// tenant image keys (SPEC row image-key-wrap, #3064; detail
// docs/image-key-wrap/README.md).
//
// The keywrap call wraps a layer key under the tenant's image key, which
// never leaves go-xkms, and returns the annotation ocicrypt writes into
// the encrypted layer. The keyunwrap call is a key release
// (attested-key-release, pkg/keyrelease): the layer key is unwrapped
// inside go-xkms and released, sealed to the key the caller's evidence
// binds, only when the appraisal meets the image key's release condition.
// The wrap algorithm is negotiated per the cryptographic agility contract
// (docs/crypto-agility/engineering.md); default AES_256_KWP (RFC 5649).
// Rotating the image key and rewrapping changes only annotations.
package imagekey

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Errors. Every refusal is one of these, wrapped with what failed.
var (
	ErrNoTenant                = errors.New("imagekey: caller has no tenant")
	ErrNoImageKey              = errors.New("imagekey: no image key named")
	ErrImageKeyNotFound        = errors.New("imagekey: image key not found")
	ErrImageKeyExists          = errors.New("imagekey: image key exists")
	ErrImageKeyDisabled        = errors.New("imagekey: image key is not enabled")
	ErrNoReleaseCondition      = errors.New("imagekey: image key has no release condition")
	ErrUnknownOperation        = errors.New("imagekey: unknown key-provider operation")
	ErrMalformedAnnotation     = errors.New("imagekey: malformed wrapped-key annotation")
	ErrTenantMismatch          = errors.New("imagekey: annotation belongs to another tenant")
	ErrUnwrapFailed            = errors.New("imagekey: layer key unwrap failed")
	ErrNoLayerKey              = errors.New("imagekey: no layer key to wrap")
	ErrNoAppraisal             = errors.New("imagekey: unwrap without an appraisal")
	ErrAlgorithmNotImplemented = errors.New("imagekey: wrap algorithm not implemented")
)

// DefaultProvider is the key-provider name go-xkms answers to: ocicrypt's
// "provider:xkms:<image key name>" sets Parameters["xkms"].
const DefaultProvider = "xkms"

// AlgorithmParameterSuffix names the encrypt parameter carrying the
// caller's ordered wrap-algorithm offer: Parameters["xkms-alg"].
const AlgorithmParameterSuffix = "-alg"

// DefaultAlgorithm is the wrap algorithm when the caller offers none.
const DefaultAlgorithm = types.WrapAES256KWP

// implemented are the wrap algorithms this package performs.
var implemented = cryptoagility.NewSet(cryptoagility.Name(types.WrapAES256KWP))

// annotationVersion is the annotation format version.
const annotationVersion = 1

// annotation is the wrapped layer key as it rides in a layer annotation.
// It names the image key and its version, never key material in clear.
type annotation struct {
	Version    int    `json:"v"`
	Tenant     string `json:"tenant"`
	Key        string `json:"key"`
	KeyVersion int    `json:"kv"`
	Algorithm  string `json:"alg"`
	Wrapped    []byte `json:"wk"`
}

// Releaser decides a key release; *keyrelease.Releaser implements it.
type Releaser interface {
	ReleaseKey(ctx context.Context, req keyrelease.Request) (*keyrelease.Release, error)
}

// Service serves the key-provider calls for the tenants of keys.
type Service struct {
	keys     Keys
	releaser Releaser
	provider string
	allowed  cryptoagility.Set
}

// Option configures a Service.
type Option func(*Service)

// WithProvider sets the key-provider name (default DefaultProvider).
func WithProvider(name string) Option {
	return func(s *Service) {
		if name != "" {
			s.provider = name
		}
	}
}

// WithAllowed sets the allowed wrap algorithms: the operator and tenant
// policy's allowed set. The default allows DefaultAlgorithm only.
func WithAllowed(allowed cryptoagility.Set) Option {
	return func(s *Service) { s.allowed = allowed }
}

// NewService returns a Service over keys, deciding unwraps with releaser.
func NewService(keys Keys, releaser Releaser, opts ...Option) (*Service, error) {
	if keys == nil {
		return nil, errors.New("imagekey: nil key store")
	}
	if releaser == nil {
		return nil, errors.New("imagekey: nil releaser")
	}
	s := &Service{
		keys:     keys,
		releaser: releaser,
		provider: DefaultProvider,
		allowed:  cryptoagility.NewSet(cryptoagility.Name(DefaultAlgorithm)),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

// Provider returns the key-provider name the service answers to.
func (s *Service) Provider() string { return s.provider }

// negotiate picks the first offered algorithm that is allowed and
// implemented; no offer means DefaultAlgorithm.
func (s *Service) negotiate(offer []cryptoagility.Name) (types.KeyWrapAlgorithm, error) {
	if len(offer) == 0 {
		offer = []cryptoagility.Name{cryptoagility.Name(DefaultAlgorithm)}
	}
	usable := cryptoagility.Set{}
	for n := range s.allowed {
		if implemented.Contains(n) {
			usable[n] = struct{}{}
		}
	}
	n, err := cryptoagility.Negotiate(offer, usable)
	if err != nil {
		return "", fmt.Errorf("imagekey: wrap algorithm offer %v: %w", offer, err)
	}
	return types.KeyWrapAlgorithm(n), nil
}

// KeyWrap serves a keywrap call for the caller's tenant: it wraps the
// layer key in.KeyWrapParams.Optsdata under the image key named in the
// encrypt parameters and returns the annotation for the layer.
func (s *Service) KeyWrap(ctx context.Context, tenant string, in *ProtocolInput) (*ProtocolOutput, error) {
	if in == nil || in.Operation != OpKeyWrap {
		return nil, ErrUnknownOperation
	}
	if strings.TrimSpace(tenant) == "" {
		return nil, ErrNoTenant
	}
	if len(in.KeyWrapParams.Optsdata) == 0 {
		return nil, ErrNoLayerKey
	}
	var params map[string][][]byte
	if in.KeyWrapParams.Ec != nil {
		params = in.KeyWrapParams.Ec.Parameters
	}
	names := params[s.provider]
	if len(names) != 1 || len(names[0]) == 0 {
		return nil, fmt.Errorf("%w: parameter %q", ErrNoImageKey, s.provider)
	}
	name := string(names[0])
	offer := make([]cryptoagility.Name, 0, len(params[s.provider+AlgorithmParameterSuffix]))
	for _, a := range params[s.provider+AlgorithmParameterSuffix] {
		offer = append(offer, cryptoagility.Name(a))
	}
	alg, err := s.negotiate(offer)
	if err != nil {
		return nil, err
	}
	version, wrapped, err := s.keys.Wrap(ctx, tenant, name, alg, in.KeyWrapParams.Optsdata)
	if err != nil {
		return nil, err
	}
	ann, err := json.Marshal(annotation{
		Version: annotationVersion, Tenant: tenant, Key: name,
		KeyVersion: version, Algorithm: string(alg), Wrapped: wrapped,
	})
	if err != nil {
		return nil, fmt.Errorf("imagekey: encode annotation: %w", err)
	}
	return &ProtocolOutput{KeyWrapResults: KeyWrapResults{Annotation: ann}}, nil
}

// parseAnnotation decodes an annotation of the caller's tenant.
func (s *Service) parseAnnotation(tenant string, raw []byte) (*annotation, error) {
	if strings.TrimSpace(tenant) == "" {
		return nil, ErrNoTenant
	}
	var a annotation
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedAnnotation, err)
	}
	if a.Version != annotationVersion || a.Key == "" || a.KeyVersion < 1 || len(a.Wrapped) == 0 {
		return nil, ErrMalformedAnnotation
	}
	if a.Tenant != tenant {
		return nil, ErrTenantMismatch
	}
	if !s.allowed.Contains(cryptoagility.Name(a.Algorithm)) {
		return nil, fmt.Errorf("imagekey: annotation algorithm %q: %w", a.Algorithm, cryptoagility.ErrNoAllowedAlgorithm)
	}
	return &a, nil
}

// KeyUnwrap serves a keyunwrap call as a key release: the layer key of
// in.KeyUnwrapParams.Annotation is unwrapped inside go-xkms and released,
// sealed to the key appraisal binds, only when appraisal meets the image
// key's release condition. A refusal returns no key material.
func (s *Service) KeyUnwrap(ctx context.Context, tenant string, in *ProtocolInput, appraisal keyrelease.Appraisal) (*keyrelease.Release, error) {
	if in == nil || in.Operation != OpKeyUnwrap {
		return nil, ErrUnknownOperation
	}
	if appraisal == nil {
		return nil, ErrNoAppraisal
	}
	a, err := s.parseAnnotation(tenant, in.KeyUnwrapParams.Annotation)
	if err != nil {
		return nil, err
	}
	rec, err := s.keys.Record(ctx, tenant, a.Key)
	if err != nil {
		return nil, err
	}
	if rec.Policy == nil || rec.Policy.Release == nil {
		return nil, fmt.Errorf("imagekey: unwrap under %s: %w", rec.KeyID, ErrNoReleaseCondition)
	}
	layerKey, err := s.keys.Unwrap(ctx, tenant, a.Key, a.KeyVersion, types.KeyWrapAlgorithm(a.Algorithm), a.Wrapped)
	if err != nil {
		return nil, err
	}
	defer clear(layerKey)
	rel, err := s.releaser.ReleaseKey(ctx, keyrelease.Request{Record: rec, Material: layerKey, Appraisal: appraisal})
	if err != nil {
		return nil, fmt.Errorf("imagekey: release of a layer key under %s: %w", rec.KeyID, err)
	}
	return rel, nil
}

// Rewrap rewraps the layer key of an annotation under the current version
// of its image key, with the algorithm negotiated from offer, and returns
// the new annotation. The layer itself is unchanged.
func (s *Service) Rewrap(ctx context.Context, tenant string, raw []byte, offer ...cryptoagility.Name) ([]byte, error) {
	a, err := s.parseAnnotation(tenant, raw)
	if err != nil {
		return nil, err
	}
	layerKey, err := s.keys.Unwrap(ctx, tenant, a.Key, a.KeyVersion, types.KeyWrapAlgorithm(a.Algorithm), a.Wrapped)
	if err != nil {
		return nil, err
	}
	defer clear(layerKey)
	out, err := s.KeyWrap(ctx, tenant, &ProtocolInput{
		Operation: OpKeyWrap,
		KeyWrapParams: KeyWrapParams{
			Ec:       &EncryptConfig{Parameters: offerParams(s.provider, a.Key, offer)},
			Optsdata: layerKey,
		},
	})
	if err != nil {
		return nil, err
	}
	return out.KeyWrapResults.Annotation, nil
}

func offerParams(provider, key string, offer []cryptoagility.Name) map[string][][]byte {
	p := map[string][][]byte{provider: {[]byte(key)}}
	for _, n := range offer {
		p[provider+AlgorithmParameterSuffix] = append(p[provider+AlgorithmParameterSuffix], []byte(n))
	}
	return p
}

// OpenRelease is the caller's side of a keyunwrap: it opens a release with
// the private key the caller's evidence bound and returns the key-provider
// output ocicrypt reads.
func OpenRelease(priv *ecdh.PrivateKey, rel *keyrelease.Release) (*ProtocolOutput, error) {
	if priv == nil || rel == nil {
		return nil, errors.New("imagekey: open release: nil key or release")
	}
	if rel.Suite != keyrelease.SuiteDHKEMP256HKDFSHA256AES256GCM {
		return nil, fmt.Errorf("imagekey: open release: suite %q: %w", rel.Suite, cryptoagility.ErrNoAllowedAlgorithm)
	}
	k, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("imagekey: open release: %w", err)
	}
	opts, err := hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), rel.Info, rel.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("imagekey: open release of %s: %w", rel.KeyID, err)
	}
	return &ProtocolOutput{KeyUnwrapResults: KeyUnwrapResults{OptsData: opts}}, nil
}

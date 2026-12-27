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

// Package kmsplugin is the Kubernetes KMS v2 service of go-xkms: it seals
// the API server's data-key seed under a tenant key that never leaves
// go-xkms, and serves the upstream k8s.io/kms Service interface. It is
// built only with the kubernetes tag, so xkmsd and xkmsctl link none of
// k8s.io.
package kmsplugin

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"k8s.io/kms/pkg/service"
)

const (
	// APIVersion is the KMS API version Status reports.
	APIVersion = "v2"

	// Healthy is the Healthz value of a healthy Status; any other value is
	// the reason the plugin is not.
	Healthy = "ok"

	// stateEnabled is the go-xkms status of a usable key, and the state of
	// a usable key version.
	stateEnabled = "enabled"

	// probeSize is the size of the random value Status seals and opens
	// under a new key version: that of the API server's seed.
	probeSize = 32
)

// Client is the part of the go-xkms client (sdk/go) the plugin uses. The
// caller's tenant comes from its identity, so no request names one.
type Client interface {
	Encrypt(ctx context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error)
	Decrypt(ctx context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error)
	GetKey(ctx context.Context, backend, keyID string) (*transport.GetKeyResponse, error)
	ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error)
	Algorithms(ctx context.Context) (*transport.AlgorithmsResponse, error)
}

// Config configures the plugin.
type Config struct {
	// Client reaches go-xkms.
	Client Client

	// Backend names the go-xkms backend holding the keys. It is required:
	// go-xkms refuses a key request that names no backend over REST and
	// gRPC, so a plugin without one could neither encrypt nor decrypt.
	Backend string

	// EncryptKey names the key that encrypts. It also decrypts.
	EncryptKey string

	// DecryptKeys names older keys that may still decrypt. Changing the
	// algorithm means a new key, so the key it replaces is listed here until
	// every Secret is rewritten.
	DecryptKeys []string
}

// Service is the plugin's KMS v2 service. Every key_id, key status and
// policy comes from go-xkms on the call that uses it. The service remembers
// only whether the key version Status last tried can seal (probed).
type Service struct {
	client     Client
	backend    string
	encryptKey string
	decrypt    map[string]bool

	// nonceMode is the GCM nonce mode go-xkms last reported, a hint for
	// the next seal; it never decides a key_id.
	nonceMode atomic.Uint32

	// probed is the result of sealing under the key version Status last
	// tried, nil before the first one.
	probed atomic.Pointer[probeResult]
}

// probeResult says whether a version of the encryption key fills the
// plugin's ciphertext format: err is nil, or why it does not.
type probeResult struct {
	version uint32
	err     error
}

// New checks the configuration and returns the service.
func New(cfg Config) (*Service, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("%w: no go-xkms client", ErrConfig)
	}
	if cfg.Backend == "" {
		return nil, fmt.Errorf("%w: no go-xkms backend", ErrConfig)
	}
	if err := checkKeyName(cfg.EncryptKey); err != nil {
		return nil, fmt.Errorf("%w: encryption key: %v", ErrConfig, err)
	}
	decrypt := map[string]bool{cfg.EncryptKey: true}
	for _, name := range cfg.DecryptKeys {
		if err := checkKeyName(name); err != nil {
			return nil, fmt.Errorf("%w: decryption key %q: %v", ErrConfig, name, err)
		}
		decrypt[name] = true
	}
	return &Service{client: cfg.Client, backend: cfg.Backend, encryptKey: cfg.EncryptKey, decrypt: decrypt}, nil
}

// Encrypt seals data under the current version of the encryption key and
// returns the ciphertext with the key_id of the version that sealed it. It
// sends no annotations.
//
// The additional data binds the nonce mode, which go-xkms reports only
// after it seals. Encrypt seals with the mode go-xkms last reported; when
// the answer names the other mode, it seals once more with that one.
func (s *Service) Encrypt(ctx context.Context, _ string, data []byte) (*service.EncryptResponse, error) {
	if len(data) == 0 {
		return nil, ErrEmptyPlaintext
	}
	if n := headerBytes + xNonceSize + 1 + tagSize + len(data); n >= MaxCiphertextSize {
		return nil, fmt.Errorf("%w: a %d-byte plaintext seals to %d bytes or more, the limit is under %d", ErrLimit, len(data), n, MaxCiphertextSize)
	}
	mode := byte(s.nonceMode.Load())
	resp, got, err := s.seal(ctx, data, mode)
	if err == nil && got != mode {
		s.nonceMode.Store(uint32(got))
		mode = got
		resp, got, err = s.seal(ctx, data, mode)
		if err == nil && got != mode {
			err = fmt.Errorf("%w: the GCM nonce mode changed between two calls", ErrKeyService)
		}
	}
	if err != nil {
		return nil, err
	}
	ct, err := sealed{nonceMode: mode, nonce: resp.Nonce, tag: resp.Tag, body: resp.Ciphertext}.marshal()
	if err != nil {
		return nil, fmt.Errorf("kmsplugin: encrypt under %q: %w", s.encryptKey, err)
	}
	id := keyID{name: s.encryptKey, version: resp.KeyVersion}.String()
	if len(id) >= MaxKeyIDSize {
		return nil, fmt.Errorf("%w: key_id is %d bytes", ErrLimit, len(id))
	}
	return &service.EncryptResponse{Ciphertext: ct, KeyID: id}, nil
}

// seal asks go-xkms to seal data under the encryption key with the
// additional data for the given nonce mode, and returns its answer and the
// nonce mode it used.
func (s *Service) seal(ctx context.Context, data []byte, mode byte) (*transport.EncryptResponse, byte, error) {
	resp, err := s.client.Encrypt(ctx, &transport.EncryptRequest{
		Backend:        s.backend,
		KeyID:          s.encryptKey,
		Plaintext:      data,
		AdditionalData: additionalData(s.encryptKey, mode),
	})
	if err != nil {
		return nil, 0, fmt.Errorf("kmsplugin: encrypt under %q: %w", s.encryptKey, err)
	}
	if resp.KeyVersion == 0 {
		return nil, 0, fmt.Errorf("%w: encrypt under %q named no key version", ErrKeyService, s.encryptKey)
	}
	got, err := nonceModeByte(resp.GCMNonceMode)
	if err != nil {
		return nil, 0, err
	}
	return resp, got, nil
}

// Decrypt opens a ciphertext under the key and version its key_id names,
// if the configuration allows that key to decrypt and go-xkms holds it as
// an AEAD key. The algorithm is checked before go-xkms is asked to decrypt.
func (s *Service) Decrypt(ctx context.Context, _ string, req *service.DecryptRequest) ([]byte, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: no request", ErrMalformedCiphertext)
	}
	if len(req.Annotations) != 0 {
		return nil, ErrAnnotations
	}
	id, err := parseKeyID(req.KeyID)
	if err != nil {
		return nil, err
	}
	if !s.decrypt[id.name] {
		return nil, fmt.Errorf("%w: %q", ErrKeyNotListed, id.name)
	}
	ct, err := parseSealed(req.Ciphertext)
	if err != nil {
		return nil, err
	}
	if _, err := s.keyAEAD(ctx, id.name); err != nil {
		return nil, err
	}
	resp, err := s.client.Decrypt(ctx, &transport.DecryptRequest{
		Backend:        s.backend,
		KeyID:          id.name,
		KeyVersion:     id.version,
		Ciphertext:     ct.body,
		Nonce:          ct.nonce,
		Tag:            ct.tag,
		GCMNonceMode:   nonceModeString(ct.nonceMode),
		AdditionalData: additionalData(id.name, ct.nonceMode),
	})
	if err != nil {
		return nil, fmt.Errorf("kmsplugin: decrypt under %s: %w", id, err)
	}
	if resp.KeyVersion != 0 && resp.KeyVersion != id.version {
		return nil, fmt.Errorf("%w: decrypt under %s used version %d", ErrKeyService, id, resp.KeyVersion)
	}
	return resp.Plaintext, nil
}

// Status asks go-xkms on every call whether the encryption key can encrypt
// now, and reports its current version. It is unhealthy when go-xkms cannot
// be reached, the key is missing or not an AEAD key, the key or its current
// version is not enabled, the operator's or the tenant's policy does not
// allow its algorithm for a stored secret, or the key cannot fill the
// plugin's ciphertext format. An answer that leaves one of these out is
// unhealthy too.
func (s *Service) Status(ctx context.Context) (*service.StatusResponse, error) {
	id, err := s.current(ctx)
	if err == nil {
		id, err = s.probe(ctx, id)
	}
	if err != nil {
		return &service.StatusResponse{Version: APIVersion, Healthz: err.Error()}, nil
	}
	return &service.StatusResponse{Version: APIVersion, Healthz: Healthy, KeyID: id.String()}, nil
}

// current returns the key_id of the encryption key's current version, or
// why go-xkms would not encrypt under it.
func (s *Service) current(ctx context.Context) (keyID, error) {
	aead, err := s.keyAEAD(ctx, s.encryptKey)
	if err != nil {
		return keyID{}, err
	}
	versions, err := s.client.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: s.backend, KeyID: s.encryptKey})
	if err != nil {
		return keyID{}, fmt.Errorf("kmsplugin: versions of key %q: %w", s.encryptKey, err)
	}
	if versions.KeyStatus != stateEnabled {
		return keyID{}, fmt.Errorf("%w: key %q has status %q", ErrKeyNotEnabled, s.encryptKey, versions.KeyStatus)
	}
	cur := versions.CurrentVersion
	i := slices.IndexFunc(versions.Versions, func(v transport.KeyVersionInfo) bool { return v.Version == cur })
	if i < 0 {
		return keyID{}, fmt.Errorf("%w: key %q lists no current version %d", ErrKeyService, s.encryptKey, cur)
	}
	if state := versions.Versions[i].State; state != stateEnabled {
		return keyID{}, fmt.Errorf("%w: key %q version %d has state %q", ErrKeyNotEnabled, s.encryptKey, cur, state)
	}
	if err := s.checkAllowed(ctx, aead); err != nil {
		return keyID{}, err
	}
	return keyID{name: s.encryptKey, version: cur}, nil
}

// checkAllowed refuses an AEAD that the operator's and the tenant's policy
// do not both allow for a stored secret. go-xkms applies them to every call
// itself; discovery gives the set they leave this caller.
func (s *Service) checkAllowed(ctx context.Context, aead types.AEADAlgorithm) error {
	resp, err := s.client.Algorithms(ctx)
	if err != nil {
		return fmt.Errorf("kmsplugin: allowed algorithms: %w", err)
	}
	if resp.Allowed == nil {
		return ErrNoAllowedSet
	}
	for _, use := range resp.Allowed.Uses {
		if use.Use != string(cryptoagility.UseStoredSecret) {
			continue
		}
		if !slices.Contains(use.Allowed, string(aead)) {
			return fmt.Errorf("%w: key %q is %s, the policies allow %s", ErrAlgorithmNotAllowed, s.encryptKey, aead, strings.Join(use.Allowed, ", "))
		}
		return nil
	}
	return fmt.Errorf("%w: use %s is not in it", ErrNoAllowedSet, cryptoagility.UseStoredSecret)
}

// probe seals and opens one random value the first time Status meets a key
// version, so a key whose backend cannot fill the ciphertext format is
// reported before the API server stores anything under it. It returns the
// key_id that sealed, which is newer than id when the key was rotated since
// id was read.
//
// Only an answer about the key is remembered. A call that failed says
// nothing about the key, so the next Status tries again.
func (s *Service) probe(ctx context.Context, id keyID) (keyID, error) {
	if p := s.probed.Load(); p != nil && p.version == id.version {
		return id, p.err
	}
	value := make([]byte, probeSize)
	if _, err := rand.Read(value); err != nil {
		return keyID{}, fmt.Errorf("kmsplugin: random value: %w", err)
	}
	enc, err := s.Encrypt(ctx, "", value)
	if errors.Is(err, ErrMalformedCiphertext) {
		err = fmt.Errorf("%w: key %q: %w", ErrCannotSeal, s.encryptKey, err)
		s.probed.Store(&probeResult{version: id.version, err: err})
		return keyID{}, err
	}
	if err != nil {
		return keyID{}, err
	}
	opened, err := s.Decrypt(ctx, "", &service.DecryptRequest{Ciphertext: enc.Ciphertext, KeyID: enc.KeyID})
	if err != nil {
		return keyID{}, err
	}
	if !bytes.Equal(opened, value) {
		return keyID{}, fmt.Errorf("%w: %s opened another value than it sealed", ErrKeyService, enc.KeyID)
	}
	sealedBy, err := parseKeyID(enc.KeyID)
	if err != nil {
		return keyID{}, err
	}
	s.probed.Store(&probeResult{version: sealedBy.version})
	return sealedBy, nil
}

// keyAEAD returns the AEAD of a go-xkms key, or ErrNotAEAD for a key of any
// other kind.
func (s *Service) keyAEAD(ctx context.Context, name string) (types.AEADAlgorithm, error) {
	key, err := s.client.GetKey(ctx, s.backend, name)
	if err != nil {
		return "", fmt.Errorf("kmsplugin: key %q: %w", name, err)
	}
	alg := types.SymmetricAlgorithm(strings.ToLower(key.Algorithm))
	if !alg.IsValid() {
		return "", fmt.Errorf("%w: key %q is %q", ErrNotAEAD, name, key.Algorithm)
	}
	return types.ParseAEADAlgorithm(alg.String()), nil
}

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

	// proofSize is the length of the random value the first Status under a
	// key version seals and opens: that of the API server's data-key seed.
	proofSize = 32

	// currentAttempts is how often one Status reads the current version
	// when a rotation in go-xkms overtakes its proof.
	currentAttempts = 2
)

// errRotated reports a proof that a rotation overtook: go-xkms sealed under
// another version than the one just read as current, or the version that
// sealed was replaced before it opened. The caller reads the version again.
var errRotated = errors.New("kmsplugin: the key was rotated during the check")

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

// Service is the plugin's KMS v2 service. It caches no answer of go-xkms:
// every key_id and every reason to be unhealthy comes from go-xkms on the
// call that returns it.
type Service struct {
	client     Client
	backend    string
	encryptKey string
	decrypt    map[string]bool

	// nonceMode is the GCM nonce mode go-xkms last reported, a hint for
	// the next seal; it never decides a key_id.
	nonceMode atomic.Uint32

	// proven is the last version of the encryption key that sealed and
	// opened a random value, zero before the first. A failed proof is not
	// kept, so the next Status tries again.
	proven atomic.Uint32

	// ended counts the proofs that ended, failed ones too. A version read
	// during which it changed may have returned a version since replaced.
	ended atomic.Uint64

	// running is the proof that runs now, nil when none does.
	running atomic.Pointer[proof]
}

// proof is one running proof. done is closed when it ends, which wakes every
// waiting caller at once; a caller also stops waiting when its context ends.
type proof struct{ done chan struct{} }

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
	return &Service{
		client:     cfg.Client,
		backend:    cfg.Backend,
		encryptKey: cfg.EncryptKey,
		decrypt:    decrypt,
	}, nil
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
// if the configuration allows that key to decrypt and it is an AEAD key.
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
	if _, err := s.aead(ctx, id.name); err != nil {
		return nil, err
	}
	return s.open(ctx, id, ct)
}

// open asks go-xkms to open a parsed ciphertext under the named key version.
func (s *Service) open(ctx context.Context, id keyID, ct sealed) ([]byte, error) {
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

// Status asks go-xkms on every call whether an Encrypt under the encryption
// key would be allowed, and is healthy only then. It is unhealthy, with the
// reason in Healthz, when go-xkms cannot be reached, the key is missing, the
// key or its current version is not enabled, its algorithm is not an AEAD or
// is outside the set the operator's and the tenant's policies allow, or the
// key cannot seal in the plugin's format.
func (s *Service) Status(ctx context.Context) (*service.StatusResponse, error) {
	id, err := s.usable(ctx)
	if err != nil {
		return &service.StatusResponse{Version: APIVersion, Healthz: err.Error()}, nil
	}
	return &service.StatusResponse{Version: APIVersion, Healthz: Healthy, KeyID: id.String()}, nil
}

// usable returns the key_id of the encryption key's current version, or why
// an Encrypt under it would be refused. When a rotation overtakes the proof
// and the next attempt fails too, the error holds the reason of both: the
// first may be a failed open that the second attempt did not repeat.
func (s *Service) usable(ctx context.Context) (keyID, error) {
	name, err := s.aead(ctx, s.encryptKey)
	if err != nil {
		return keyID{}, err
	}
	if err := s.allowed(ctx, name); err != nil {
		return keyID{}, err
	}
	var failed error
	for range currentAttempts {
		id, err := s.currentProven(ctx)
		if err == nil {
			return id, nil
		}
		again := errors.Is(err, errRotated)
		if failed != nil {
			err = fmt.Errorf("%w (the attempt before: %w)", err, failed)
		}
		if failed = err; !again {
			break
		}
	}
	return keyID{}, failed
}

// currentProven reads the encryption key's current version and proves it.
func (s *Service) currentProven(ctx context.Context) (keyID, error) {
	before := s.ended.Load()
	id, err := s.current(ctx)
	if err != nil {
		return keyID{}, err
	}
	return s.prove(ctx, id, before)
}

// aead returns the AEAD of a key, or ErrNotAEAD when it has none.
func (s *Service) aead(ctx context.Context, name string) (types.AEADAlgorithm, error) {
	key, err := s.client.GetKey(ctx, s.backend, name)
	if err != nil {
		return "", fmt.Errorf("kmsplugin: key %q: %w", name, err)
	}
	aead, ok := aeadName(key.Algorithm)
	if !ok {
		return "", fmt.Errorf("%w: key %q is %q", ErrNotAEAD, name, key.Algorithm)
	}
	return aead, nil
}

// allowed reports why the operator's and the tenant's policies refuse the
// AEAD for stored secrets, from the allowed set go-xkms gives this caller.
func (s *Service) allowed(ctx context.Context, name types.AEADAlgorithm) error {
	resp, err := s.client.Algorithms(ctx)
	if err != nil {
		return fmt.Errorf("kmsplugin: allowed algorithms: %w", err)
	}
	if resp.Allowed != nil {
		for _, use := range resp.Allowed.Uses {
			if use.Use != string(cryptoagility.UseStoredSecret) {
				continue
			}
			if slices.Contains(use.Allowed, string(name)) {
				return nil
			}
			return fmt.Errorf("kmsplugin: key %q is %s, which the crypto policy does not allow for %s (allowed: %s): move to a key of an allowed algorithm or change the operator's or the tenant's policy",
				s.encryptKey, name, cryptoagility.UseStoredSecret, strings.Join(use.Allowed, ", "))
		}
	}
	return fmt.Errorf("%w: it reports no allowed algorithms for %s to this client certificate: check the certificate and the crypto policy store of go-xkms",
		ErrKeyService, cryptoagility.UseStoredSecret)
}

// current returns the key_id of the encryption key's current version, or
// why the key or that version is not enabled.
func (s *Service) current(ctx context.Context) (keyID, error) {
	versions, err := s.client.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: s.backend, KeyID: s.encryptKey})
	if err != nil {
		return keyID{}, fmt.Errorf("kmsplugin: versions of key %q: %w", s.encryptKey, err)
	}
	switch versions.KeyStatus {
	case string(transport.KeyStatusEnabled):
	case "":
		return keyID{}, fmt.Errorf("%w: it reports no status for key %q", ErrKeyService, s.encryptKey)
	default:
		return keyID{}, fmt.Errorf("kmsplugin: key %q is %s, not enabled: enable it or move to another key", s.encryptKey, versions.KeyStatus)
	}
	cur := versions.CurrentVersion
	for _, v := range versions.Versions {
		if v.Version != cur {
			continue
		}
		if v.State != transport.KeyVersionEnabled {
			return keyID{}, fmt.Errorf("kmsplugin: key %q version %d is %s, not enabled: enable it or rotate the key", s.encryptKey, cur, v.State)
		}
		return keyID{name: s.encryptKey, version: cur}, nil
	}
	return keyID{}, fmt.Errorf("kmsplugin: key %q lists no current version %d", s.encryptKey, cur)
}

// prove seals and opens one random value under the key's current version,
// once per version, so a key whose backend cannot fill the ciphertext format
// is reported before the API server stores anything. It returns the proven
// key_id: id, or that of a later version when the key was rotated since id
// was read. before is the count of ended proofs from before that read. Only a
// success is remembered: a failure may be a passing fault, and the next call
// proves the version again.
//
// One proof runs at a time. The calls that overlap it wait, and when it ends
// all of them read the current version again at the same time. Each then finds
// that version proven, or proves it itself when the other proof failed.
//
// A version read during which another proof ran, whether that succeeded or
// failed, may be an old one: it is neither answered from the remembered
// version nor proven, but read again. The remembered version counts only when
// no proof ran from before the read until after it was loaded. Each repeated read thus follows a proof
// of another call, and none is made once the context has ended: the call then
// returns the context's error.
//
// When a rotation overtakes the seal, the value is opened under the version
// that sealed it, which is then proven, and prove returns errRotated: the
// caller reads the current version again and finds it proven. It returns
// errRotated too, with the cause, when that open fails and the version that
// sealed is no longer current: the failure then says nothing about the
// version that is.
func (s *Service) prove(ctx context.Context, id keyID, before uint64) (keyID, error) {
	if proven, _ := s.remembered(id.version, before); proven {
		return id, nil
	}
	run := &proof{done: make(chan struct{})}
	for {
		if other := s.running.Load(); other != nil {
			select {
			case <-other.done:
			case <-ctx.Done():
			}
		}
		if err := ctx.Err(); err != nil {
			return keyID{}, fmt.Errorf("kmsplugin: waiting for the check of %s: %w", id, err)
		}
		before = s.ended.Load()
		var err error
		if id, err = s.current(ctx); err != nil {
			return keyID{}, err
		}
		proven, overtaken := s.remembered(id.version, before)
		if overtaken {
			continue
		}
		if proven {
			return id, nil
		}
		if !s.running.CompareAndSwap(nil, run) {
			continue
		}
		if s.ended.Load() == before {
			break
		}
		// Another proof ran between the check above and this call's turn:
		// read the version again before a key use is spent on it.
		s.end(run)
		run = &proof{done: make(chan struct{})}
	}
	sealer, err := s.sealAndOpen(ctx, run)
	if err != nil {
		if sealer == (keyID{}) {
			return keyID{}, err
		}
		if now, readErr := s.current(ctx); readErr == nil && now != sealer {
			err = fmt.Errorf("%w: %s sealed, %s is current: %w", errRotated, sealer, now, err)
		}
		return keyID{}, err
	}
	if sealer != id {
		return keyID{}, fmt.Errorf("%w: %s was current, %s sealed", errRotated, id, sealer)
	}
	return id, nil
}

// remembered reports whether version, read after ended was before, is the
// version remembered as proven, and whether another proof overtook that read;
// if one did, proven is false.
//
// It loads proven before it asks for an overtaking proof, and the order
// matters: when none is found then, proven did not change since before the
// version was read. The other way round, a proof could start after the
// question, be overtaken by a rotation, and store the version it sealed under,
// which is the one read here but no longer the current one.
func (s *Service) remembered(version uint32, before uint64) (proven, overtaken bool) {
	proven = s.proven.Load() == version
	if s.overtaken(before) {
		return false, true
	}
	return proven, false
}

// overtaken reports whether a proof runs now or ended since ended was before.
// It looks at running first: a proof is counted before it stops running, so
// one that ends between the two looks is seen by the second. It says nothing
// about a proof that starts later, so what a proof may change is loaded before
// it is asked.
func (s *Service) overtaken(before uint64) bool {
	return s.running.Load() != nil || s.ended.Load() != before
}

// end gives up the turn to prove and wakes the callers that wait for it.
func (s *Service) end(run *proof) {
	s.running.Store(nil)
	close(run.done)
}

// sealAndOpen is the proof itself: it seals a random value, opens it under
// the version that sealed it, remembers that version as proven, and counts and
// ends run whatever came of it. It returns the version that sealed; with an error it does so only when that
// version could not open the value.
func (s *Service) sealAndOpen(ctx context.Context, run *proof) (keyID, error) {
	defer func() {
		s.ended.Add(1)
		s.end(run)
	}()
	value := make([]byte, proofSize)
	if _, err := rand.Read(value); err != nil {
		return keyID{}, fmt.Errorf("kmsplugin: random value: %w", err)
	}
	enc, err := s.Encrypt(ctx, "", value)
	if err != nil {
		return keyID{}, fmt.Errorf("kmsplugin: key %q cannot seal for the plugin: %w", s.encryptKey, err)
	}
	sealer, err := parseKeyID(enc.KeyID)
	if err != nil {
		return keyID{}, fmt.Errorf("kmsplugin: key %q cannot seal for the plugin: %w", s.encryptKey, err)
	}
	ct, err := parseSealed(enc.Ciphertext)
	if err != nil {
		return keyID{}, fmt.Errorf("kmsplugin: key %q cannot seal for the plugin: %w", s.encryptKey, err)
	}
	got, err := s.open(ctx, sealer, ct)
	if err != nil {
		return sealer, fmt.Errorf("kmsplugin: key %q cannot open what it sealed: %w", s.encryptKey, err)
	}
	if !bytes.Equal(got, value) {
		return keyID{}, fmt.Errorf("%w: %s opened to other bytes than it sealed", ErrKeyService, sealer)
	}
	s.proven.Store(sealer.version)
	return sealer, nil
}

// aeadName returns the AEAD a go-xkms key algorithm names, as the crypto
// policy spells it, and false for any other key.
func aeadName(algorithm string) (types.AEADAlgorithm, bool) {
	switch strings.ToLower(algorithm) {
	case "aes128-gcm", "aes-128-gcm":
		return types.AEADAES128GCM, true
	case "aes192-gcm", "aes-192-gcm":
		return types.AEADAES192GCM, true
	case "aes256-gcm", "aes-256-gcm":
		return types.AEADAES256GCM, true
	case "chacha20-poly1305":
		return types.AEADChaCha20Poly1305, true
	case "xchacha20-poly1305":
		return types.AEADXChaCha20Poly1305, true
	default:
		return "", false
	}
}

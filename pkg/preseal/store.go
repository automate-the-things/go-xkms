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

// Package preseal keeps the secrets a process needs before its barrier can
// open, such as the PKCS#11 token PIN a PKCS#11 barrier logs in with.
//
// It is not a second sealed store: a Store is the platform store
// (seal.PlatformStore, go-xkms#718) composed over a go-qrdb file engine in a
// directory beside, never inside, the barriered datastore, and every record
// is protected by seal.PlatformPolicySealer (go-xkms#997) under the Platform
// SRK and the built-in platform TPM policy. A record is therefore released
// only by the TPM that sealed it, and only while the platform PCRs match
// the state it was sealed under; no PIN or operator is involved.
//
// A TPM sealed object holds at most 128 bytes, less than a cloud provider's
// credential document. So the TPM seals a random wrapping key, a new one for
// each Put, and the record keeps the secret under that key with AES-256-GCM,
// with the entry's name as additional authenticated data.
package preseal

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/aesgcm"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	sealedstorage "github.com/jeremyhahn/go-xkms/pkg/storage/sealed"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// SealCN is the common name of the TPM sealed object every record is sealed
// as. It is distinct from the barrier's and the platform store's objects so
// the three never collide on one TPM.
const SealCN = "xkms-preseal"

// PKCS11PIN is the name the PKCS#11 token user PIN is sealed under, shared
// by xkmsd's node seal and xkey's barrier.
const PKCS11PIN = seal.SecretPKCS11PIN

// VaultToken is the name the Vault token a vault node seal authenticates
// with is sealed under.
const VaultToken = seal.SecretVaultToken

// TPM is the TPM a Store seals through: a sealer that can report the
// enrolled Platform SRK. pkg/tpm2's TrustedPlatformModule satisfies it.
type TPM interface {
	types.Sealer

	// PlatformSRKAttributes returns the enrolled Platform SRK, or an error
	// when it has not been enrolled.
	PlatformSRKAttributes() (*types.KeyAttributes, error)
}

// Store holds pre-barrier secrets sealed under the platform policy.
type Store struct {
	records storage.Backend
	secrets seal.PlatformStore
}

// Open opens the Store whose records live in dir, sealing through tpm.
// The caller keeps ownership of tpm; Close releases only the records.
func Open(tpm TPM, dir string, logger *slog.Logger) (*Store, error) {
	if dir == "" {
		return nil, ErrDirRequired
	}
	records, err := storage.NewFile(dir)
	if err != nil {
		return nil, &OpenError{Dir: dir, Err: err}
	}
	store, err := New(tpm, records, logger)
	if err != nil {
		return nil, errors.Join(err, records.Close())
	}
	return store, nil
}

// New builds a Store over records, sealing through tpm. It fails when tpm
// is nil or its Platform SRK is not enrolled: go-xkms never seals under any
// other parent. Close closes records.
func New(tpm TPM, records storage.Backend, logger *slog.Logger) (*Store, error) {
	if tpm == nil {
		return nil, ErrTPMRequired
	}
	if records == nil {
		return nil, ErrRecordsRequired
	}
	psrk, err := tpm.PlatformSRKAttributes()
	if err != nil {
		return nil, &PlatformSRKError{Err: err}
	}
	sealer := seal.NewPlatformPolicySealer(tpm, SealCN, psrk)
	if !sealer.CanSeal() {
		return nil, &OpenError{Err: sealedstorage.ErrSealerNotAvailable}
	}
	secrets, err := seal.NewPlatformStore(&entryBackend{Backend: records, sealer: sealer}, logger)
	if err != nil {
		return nil, &OpenError{Err: err}
	}
	return &Store{records: records, secrets: secrets}, nil
}

// entryDomain separates the additional authenticated data of an entry from
// any other use of AES-GCM.
const entryDomain = "go-xkms/preseal/entry/"

// entry is the stored form of a secret. Both halves are in one record, so a
// Put replaces them together.
type entry struct {
	// WrappingKey is the AES-256 key of Secret, sealed by the TPM.
	WrappingKey *types.SealedData `json:"wrapping_key"`

	// Secret is the secret under the wrapping key, in the wire format of
	// pkg/crypto/aesgcm.
	Secret []byte `json:"secret"`
}

// entryBackend is the record storage as the platform store sees it: Put and
// Get protect a value as an entry bound to its key. The methods that only read
// are the record storage's own: Scan gives entries, not secrets.
type entryBackend struct {
	storage.Backend
	sealer types.Sealer
}

// Put implements storage.Backend.
func (b *entryBackend) Put(ctx context.Context, key string, value []byte) error {
	record, err := b.protect(ctx, key, value)
	if err != nil {
		return err
	}
	return b.Backend.Put(ctx, key, record)
}

// PutIfAbsent implements storage.Backend, so that no write reaches the record
// storage in the clear.
func (b *entryBackend) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	record, err := b.protect(ctx, key, value)
	if err != nil {
		return false, err
	}
	return b.Backend.PutIfAbsent(ctx, key, record)
}

// protect returns the record of value under a new wrapping key.
func (b *entryBackend) protect(ctx context.Context, key string, value []byte) ([]byte, error) {
	wrappingKey := make([]byte, aesgcm.KeySize)
	defer secure.Wipe(wrappingKey)
	if _, err := rand.Read(wrappingKey); err != nil {
		return nil, &errs.Joined{Lead: sealedstorage.ErrSealFailed, Cause: err}
	}
	secret, err := aesgcm.EncryptWithAAD(wrappingKey, value, []byte(entryDomain+key))
	if err != nil {
		return nil, &errs.Joined{Lead: sealedstorage.ErrSealFailed, Cause: err}
	}
	sealedKey, err := b.sealer.Seal(ctx, wrappingKey, nil)
	if err != nil {
		return nil, &errs.Joined{Lead: sealedstorage.ErrSealFailed, Cause: err}
	}
	record, err := json.Marshal(entry{WrappingKey: sealedKey, Secret: secret})
	if err != nil {
		return nil, &errs.Joined{Lead: sealedstorage.ErrMarshalFailed, Cause: err}
	}
	return record, nil
}

// Get implements storage.Backend. Only a failure of the TPM is a
// sealedstorage.ErrUnsealFailed.
func (b *entryBackend) Get(ctx context.Context, key string) ([]byte, error) {
	record, err := b.Backend.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	var stored entry
	if err := json.Unmarshal(record, &stored); err != nil {
		return nil, &errs.Joined{Lead: sealedstorage.ErrUnmarshalFailed, Cause: err}
	}
	if stored.WrappingKey == nil {
		return nil, &errs.Joined{Lead: sealedstorage.ErrUnmarshalFailed, Cause: errNoWrappingKey}
	}
	wrappingKey, err := b.sealer.Unseal(ctx, stored.WrappingKey, nil)
	defer secure.Wipe(wrappingKey)
	if err != nil {
		return nil, &errs.Joined{Lead: sealedstorage.ErrUnsealFailed, Cause: err}
	}
	return aesgcm.DecryptWithAAD(wrappingKey, stored.Secret, []byte(entryDomain+key))
}

// Put seals secret under name, replacing any secret already stored there. The
// secret can be longer than a TPM sealed object holds.
func (s *Store) Put(ctx context.Context, name string, secret []byte) error {
	if len(secret) == 0 {
		return &EmptySecretError{Name: name}
	}
	if err := s.secrets.Put(ctx, name, secret); err != nil {
		return &SealError{Name: name, Err: err}
	}
	return nil
}

// Get unseals the secret stored under name. A missing secret is a
// *NotFoundError; a secret the TPM refuses to release, because the platform
// PCRs or the TPM differ from the ones it was sealed under, is a
// *RefusedError. A record that was changed or cut, or that belongs to another
// name, is an error and gives no part of a secret.
func (s *Store) Get(ctx context.Context, name string) ([]byte, error) {
	secret, err := s.secrets.Get(ctx, name)
	switch {
	case err == nil:
		return secret, nil
	case errors.Is(err, seal.ErrSecretNotFound):
		return nil, &NotFoundError{Name: name}
	case errors.Is(err, sealedstorage.ErrUnsealFailed):
		return nil, &RefusedError{Name: name, Err: err}
	default:
		return nil, &UnsealError{Name: name, Err: err}
	}
}

// Close closes the record storage. The TPM is the caller's to close.
func (s *Store) Close() error {
	return s.records.Close()
}

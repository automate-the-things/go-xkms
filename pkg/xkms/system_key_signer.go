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

package xkms

import (
	"context"
	"crypto"
	"io"
	"sync"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// SystemKeySigner returns a crypto.Signer over the system tenant's key keyID
// in backendName (the default backend when empty), for a server component
// that signs with a key store key for its whole life.
//
// The signer holds no backend signer: every Sign resolves the key again,
// admits it by its key state and key policy for keypolicy.OpSign, and signs
// with its current version, as the Sign servicer does. A key disabled,
// revoked or outside its policy after this call therefore signs nothing
// more. Public returns the current version's public key.
//
// Only a system-tenant key resolves: a tenant's key of the same name is
// never used. An error is returned when the key does not resolve now.
func (s *XKMSService) SystemKeySigner(ctx context.Context, backendName, keyID string) (crypto.Signer, error) {
	signer := &systemKeySigner{svc: s, backendName: backendName, keyID: keyID}
	pub, err := signer.currentPublic(ctx)
	if err != nil {
		return nil, err
	}
	signer.pub = pub
	return signer, nil
}

// systemKeySigner is the admitted signer SystemKeySigner returns.
type systemKeySigner struct {
	svc         *XKMSService
	backendName string
	keyID       string

	mu  sync.Mutex
	pub crypto.PublicKey
}

// resolve resolves the system tenant's key afresh.
func (k *systemKeySigner) resolve(ctx context.Context) (*versionedKey, error) {
	b, backendName, err := k.svc.resolveTenantBackendWithName(k.backendName, qrdbsdk.SystemTenantID)
	if err != nil {
		return nil, err
	}
	return k.svc.resolveKeyOf(ctx, b, backendName, k.keyID, recordTenant(qrdbsdk.SystemTenantID))
}

// currentSigner returns the backend signer of v's current version.
func (k *systemKeySigner) currentSigner(ctx context.Context, v *versionedKey) (crypto.Signer, error) {
	cur, err := v.current()
	if err != nil {
		return nil, err
	}
	signer, err := v.backend.Signer(ctx, cur.attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "read system signing key", KeyID: k.keyID, Err: err}
	}
	return signer, nil
}

// currentPublic returns the public key of the key's current version.
func (k *systemKeySigner) currentPublic(ctx context.Context) (crypto.PublicKey, error) {
	v, err := k.resolve(ctx)
	if err != nil {
		return nil, err
	}
	signer, err := k.currentSigner(ctx, v)
	if err != nil {
		return nil, err
	}
	return signer.Public(), nil
}

// Public returns the public key of the key's current version. When the key
// no longer resolves it returns the last public key it resolved: no
// signature is made under it, since Sign refuses such a key.
func (k *systemKeySigner) Public() crypto.PublicKey {
	pub, err := k.currentPublic(context.Background())
	k.mu.Lock()
	defer k.mu.Unlock()
	if err == nil {
		k.pub = pub
	}
	return k.pub
}

// Sign resolves the key, admits it for keypolicy.OpSign and signs digest
// with its current version.
func (k *systemKeySigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	signer, err := k.admittedSigner()
	if err != nil {
		return nil, err
	}
	return signer.Sign(rand, digest, opts)
}

// SignMessage implements crypto.MessageSigner: it admits the key as Sign
// does and signs the whole message, for a backend that hashes the message
// itself (a phone key).
func (k *systemKeySigner) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	signer, err := k.admittedSigner()
	if err != nil {
		return nil, err
	}
	return crypto.SignMessage(signer, rand, msg, messageOpts(opts))
}

// admittedSigner resolves the key, admits it for keypolicy.OpSign and
// returns the backend signer of its current version.
func (k *systemKeySigner) admittedSigner() (crypto.Signer, error) {
	ctx := context.Background()
	v, err := k.resolve(ctx)
	if err != nil {
		return nil, err
	}
	if err := k.svc.admitKey(ctx, v, keypolicy.OpSign); err != nil {
		return nil, err
	}
	return k.currentSigner(ctx, v)
}

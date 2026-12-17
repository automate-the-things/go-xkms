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

package ca

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// sharedKeyAttrs names one software key that both subjects' issuances reuse.
func sharedKeyAttrs(t *testing.T, password string) *types.KeyAttributes {
	t.Helper()
	attrs := &types.KeyAttributes{
		CN:            "shared-key",
		StoreType:     types.StoreSoftware,
		KeyType:       types.KeyTypeTLS,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	if password != "" {
		pw, err := types.NewPasswordFromString(password)
		require.NoError(t, err)
		attrs.Password = pw
	}
	return attrs
}

func issueWithKey(t *testing.T, ca *CA, cn string, attrs *types.KeyAttributes) *x509.Certificate {
	t.Helper()
	again := *attrs
	issued, err := ca.IssueCertificate(context.Background(), &CertificateRequest{
		TenantID:      testTenant,
		Subject:       Subject{CommonName: cn},
		Valid:         365,
		KeyAttributes: &again,
	})
	require.NoError(t, err)
	return issued.Certificate
}

// TestRevokeCert_KeepsAKeyAnotherSubjectStillUses: two subjects issued
// with the same key attributes share one key. Revoking the first with
// DeleteKeys keeps the key the second still uses; revoking the second, the
// last live user, deletes it.
func TestRevokeCert_KeepsAKeyAnotherSubjectStillUses(t *testing.T) {
	ca := setupTestCA(t)
	attrs := sharedKeyAttrs(t, "")
	first := issueWithKey(t, ca, "shared-one.example.com", attrs)
	second := issueWithKey(t, ca, "shared-two.example.com", attrs)
	require.True(t, sameRevokedPublicKey(first.PublicKey, second.PublicKey), "both issuances must reuse the key")

	require.NoError(t, ca.RevokeCert(context.Background(), first, RevokeOptions{DeleteKeys: true}))
	held, err := ca.keyStore.Signer(context.Background(), attrs)
	require.NoError(t, err, "the key the unrevoked certificate uses must survive")
	assert.True(t, sameRevokedPublicKey(held.Public(), second.PublicKey))

	require.NoError(t, ca.RevokeCert(context.Background(), second, RevokeOptions{DeleteKeys: true}))
	_, err = ca.keyStore.Signer(context.Background(), attrs)
	assert.True(t, errors.Is(err, backendpkg.ErrKeyNotFound), "the last user's revocation deletes the key, got %v", err)
}

// TestRevokeCert_KeyOfARevokedSharerIsNotLive: a certificate revoked
// without DeleteKeys keeps its issued-key record, but no longer counts as a
// user of the key.
func TestRevokeCert_KeyOfARevokedSharerIsNotLive(t *testing.T) {
	ca := setupTestCA(t)
	attrs := sharedKeyAttrs(t, "")
	first := issueWithKey(t, ca, "sharer-one.example.com", attrs)
	second := issueWithKey(t, ca, "sharer-two.example.com", attrs)

	require.NoError(t, ca.RevokeCert(context.Background(), first, RevokeOptions{}))
	require.NoError(t, ca.RevokeCert(context.Background(), second, RevokeOptions{DeleteKeys: true}))
	_, err := ca.keyStore.Signer(context.Background(), attrs)
	assert.True(t, errors.Is(err, backendpkg.ErrKeyNotFound), "got %v", err)
}

// noOpenKeyStore fails any call that opens a key's private material, as a
// password-encrypted key does when its password is not supplied.
type noOpenKeyStore struct {
	xkms.Backend
}

func (k *noOpenKeyStore) Signer(context.Context, *types.KeyAttributes) (crypto.Signer, error) {
	return nil, errors.New("pkcs8: decryption password required")
}

func (k *noOpenKeyStore) GetKey(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, errors.New("pkcs8: decryption password required")
}

// TestRevokeCert_DeletesAPasswordProtectedKey: the issued-key record holds
// no password, so a key the backend cannot open is still deleted.
func TestRevokeCert_DeletesAPasswordProtectedKey(t *testing.T) {
	ca := setupTestCA(t)
	attrs := sharedKeyAttrs(t, "s3cret-key-password")
	cert := issueWithKey(t, ca, "pw-key.example.com", attrs)

	real := ca.keyStore
	ks := &noOpenKeyStore{Backend: real}
	ca.keyStore = ks
	require.NoError(t, ca.RevokeCert(context.Background(), cert, RevokeOptions{DeleteKeys: true}))

	_, err := real.Signer(context.Background(), attrs)
	assert.True(t, errors.Is(err, backendpkg.ErrKeyNotFound), "the password-protected key must be deleted, got %v", err)
	rec, err := ca.resolveIssuedKeyAttributes(context.Background(), cert.SerialNumber)
	require.NoError(t, err)
	assert.Nil(t, rec, "the issued-key record is removed with the key")
}

// unguardedCertStore is a certificate store with no conditional delete.
type unguardedCertStore struct {
	certstore.CertStore
}

// TestRevokeCert_KeepsTheCertificateOfAStoreWithoutAGuardedDelete: the
// cleanup never deletes a certificate unconditionally; on a store that
// cannot delete conditionally it keeps it and reports the cleanup error.
func TestRevokeCert_KeepsTheCertificateOfAStoreWithoutAGuardedDelete(t *testing.T) {
	ca := setupTestCA(t)
	const cn = "unguarded-store.example.com"
	cert, _ := issueServerKeyedCert(t, ca, cn)
	ca.certStore = unguardedCertStore{ca.certStore}

	err := ca.RevokeCert(context.Background(), cert, RevokeOptions{DeleteKeys: true})
	require.ErrorIs(t, err, errCertCleanupUnguarded)
	revoked, rerr := ca.IsRevoked(cert.SerialNumber)
	require.NoError(t, rerr)
	assert.True(t, revoked, "the revocation is durable despite the cleanup error")
	_, err = ca.certStore.GetCertificate(cn)
	require.NoError(t, err, "the certificate is kept, not deleted unguarded")
}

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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// passwordKeyAttrs returns key attributes for a software PKCS#8 key that
// is stored encrypted under password.
func passwordKeyAttrs(t *testing.T, keyCN, password string) *types.KeyAttributes {
	t.Helper()
	ctx := context.Background()
	sv, err := types.NewLiteralSecretValue(ctx, []byte(password))
	require.NoError(t, err)
	pw, err := types.NewPasswordFromSecretValue(ctx, sv)
	require.NoError(t, err)
	attrs := sharedKeyAttrs(keyCN)
	attrs.Password = pw
	return attrs
}

// TestRevokeCert_KeepsPasswordProtectedKey: the cleanup deletes a key only
// once it has read the stored key's public key and matched it to the
// revoked certificate. A password-protected key, whose password the
// issued-key record does not keep, cannot be opened to show that, so it is
// kept; the certificate is still revoked and deleted, and the cleanup is
// reported unfinished and stays pending with the record naming the key.
func TestRevokeCert_KeepsPasswordProtectedKey(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "password-key.example.com"
	cert := issueWithKeyAttrs(t, ca, cn, passwordKeyAttrs(t, cn, "key-password"))

	_, err := ca.keyStore.Signer(ctx, passwordKeyAttrs(t, cn, "key-password"))
	require.NoError(t, err, "the key opens with its password before revocation")

	err = ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true})
	require.ErrorIs(t, err, ErrKeyRetrievalFailed, "the unfinished cleanup is reported")

	_, err = ca.keyStore.Signer(ctx, passwordKeyAttrs(t, cn, "key-password"))
	require.NoError(t, err, "the password-protected key is kept")
	_, err = ca.certStore.GetCertificate(cn)
	require.Error(t, err, "the certificate is deleted")
	revoked, err := ca.IsRevoked(cert.SerialNumber)
	require.NoError(t, err)
	require.True(t, revoked, "the certificate is revoked")

	rec, err := ca.readIssuedKeyRecord(ctx, cert.SerialNumber)
	require.NoError(t, err)
	require.NotNil(t, rec, "the record naming the kept key stays")
	revocation, err := ca.readRevocationRecord(ctx, cert.SerialNumber)
	require.NoError(t, err)
	require.True(t, revocation.CleanupPending, "the cleanup stays pending")
}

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

// TestRevokeCert_DeletesPasswordProtectedKey: the cleanup decides whether
// to delete a key without opening it, so a password-protected key, whose
// password the issued-key record does not keep, is deleted like any other.
func TestRevokeCert_DeletesPasswordProtectedKey(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "password-key.example.com"
	cert := issueWithKeyAttrs(t, ca, cn, passwordKeyAttrs(t, cn, "key-password"))

	_, err := ca.keyStore.Signer(ctx, passwordKeyAttrs(t, cn, "key-password"))
	require.NoError(t, err, "the key opens with its password before revocation")

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}))

	_, err = ca.keyStore.Signer(ctx, passwordKeyAttrs(t, cn, "key-password"))
	require.Error(t, err, "the password-protected key is deleted")
	_, err = ca.certStore.GetCertificate(cn)
	require.Error(t, err, "the certificate is deleted")
}

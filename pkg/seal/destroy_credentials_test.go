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

package seal

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/require"
)

// TestDestroyCredentials_ZeroCredentialsIsANoOp: the zero Credentials holds a
// nil Secret, on which Secret.Destroy() panics; DestroyCredentials is a
// no-op that reports no error.
func TestDestroyCredentials_ZeroCredentialsIsANoOp(t *testing.T) {
	require.NotPanics(t, func() {
		require.NoError(t, DestroyCredentials(Credentials{}))
	})
}

// TestDestroyCredentials_EmptySecretFromCredentialsFor: CredentialsFor
// answers an empty secret with the zero Credentials, which a caller then
// destroys the same way it destroys any other.
func TestDestroyCredentials_EmptySecretFromCredentialsFor(t *testing.T) {
	for name, secret := range map[string][]byte{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			creds, err := CredentialsFor(context.Background(), secret)
			require.NoError(t, err)
			require.Nil(t, creds.Secret)
			require.NotPanics(t, func() {
				require.NoError(t, DestroyCredentials(creds))
			})
		})
	}
}

// TestDestroyCredentials_DestroysTheSecret: a credential with a secret is
// released, and the caller's borrowed slice is left as it was.
func TestDestroyCredentials_DestroysTheSecret(t *testing.T) {
	secret := []byte("correct horse battery staple")
	creds, err := CredentialsFor(context.Background(), secret)
	require.NoError(t, err)
	require.NotNil(t, creds.Secret)

	require.NoError(t, DestroyCredentials(creds))
	require.Equal(t, "correct horse battery staple", string(secret))
	opened, err := creds.Secret.Open(context.Background())
	require.ErrorIs(t, err, enclave.ErrEnclaveDestroyed, "a destroyed secret must not open")
	require.Nil(t, opened)
}

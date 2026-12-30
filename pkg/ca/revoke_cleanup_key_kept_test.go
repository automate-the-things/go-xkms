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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// otherVersionKeyStore resolves every key to another key, as a backend
// with versions does when its primary version is not the one a
// certificate certifies.
type otherVersionKeyStore struct {
	xkms.Backend
	other crypto.Signer
}

func (f *otherVersionKeyStore) Signer(context.Context, *types.KeyAttributes) (crypto.Signer, error) {
	return f.other, nil
}

// errDeleteUnavailable is the failure failingDeleteKeyStore reports.
var errDeleteUnavailable = errors.New("key delete unavailable")

// failingDeleteKeyStore fails every DeleteKey.
type failingDeleteKeyStore struct {
	xkms.Backend
}

func (f *failingDeleteKeyStore) DeleteKey(context.Context, *types.KeyAttributes) error {
	return errDeleteUnavailable
}

// TestRevokeCert_KeptKeyIsAnErrorAndKeepsRecord: a DeleteKeys revocation
// that keeps the certificate's key, because the key it resolves is not the
// certificate's or the key service fails, returns an error and leaves the
// issued-key record in place, so the key stays named and the cleanup can
// be finished.
func TestRevokeCert_KeptKeyIsAnErrorAndKeepsRecord(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cases := []struct {
		name string
		wrap func(xkms.Backend) xkms.Backend
		want error
	}{
		{
			name: "resolved version is another key",
			wrap: func(b xkms.Backend) xkms.Backend { return &otherVersionKeyStore{Backend: b, other: other} },
			want: ErrKeyCertMismatch,
		},
		{
			name: "key lookup fails",
			wrap: func(b xkms.Backend) xkms.Backend {
				keys := &cleanupSignerKeyStore{Backend: b}
				keys.fail.Store(true)
				return keys
			},
			want: errSignerUnavailable,
		},
		{
			name: "key delete fails",
			wrap: func(b xkms.Backend) xkms.Backend { return &failingDeleteKeyStore{Backend: b} },
			want: errDeleteUnavailable,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca := setupTestCA(t)
			ctx := context.Background()
			cert, attrs := issueServerKeyedCert(t, ca, "kept-key.example.com")
			keys := ca.keyStore
			ca.keyStore = tc.wrap(keys)

			err := ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true})
			require.ErrorIs(t, err, tc.want, "a kept key is reported")

			rec, err := ca.readIssuedKeyRecord(ctx, cert.SerialNumber)
			require.NoError(t, err)
			require.NotNil(t, rec, "the issued-key record stays")
			_, err = keys.Signer(ctx, attrs)
			require.NoError(t, err, "the key is kept")
		})
	}
}

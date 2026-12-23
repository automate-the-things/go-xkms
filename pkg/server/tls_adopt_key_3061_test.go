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

package server

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// adoptingBackend is a backend over a remote key service: it can write the
// lost record of a key back.
type adoptingBackend struct {
	minimalBackend
	adopted []*types.KeyAttributes
	err     error
}

func (b *adoptingBackend) AdoptKey(_ context.Context, attrs *types.KeyAttributes) error {
	b.adopted = append(b.adopted, attrs)
	return b.err
}

// keyNamingCA names the key it issued for on the request, as ca.CA does.
type keyNamingCA struct {
	*mockCAWithCert
	attrs *types.KeyAttributes
}

func (c *keyNamingCA) IssueCertificateWithProfile(ctx context.Context, request *ca.CertificateRequest, profile string) (*ca.IssuedCertificate, error) {
	request.KeyAttributes = c.attrs
	return c.mockCAWithCert.IssueCertificateWithProfile(ctx, request, profile)
}

// TestEnsureTLSServerCert_AdoptsTheKey requires the server to write back the
// record of the key its TLS certificate was issued for: after a wipe a
// remote key service still holds that key, and the certificate cannot be
// loaded without the record (go-xkms#3061).
func TestEnsureTLSServerCert_AdoptsTheKey(t *testing.T) {
	unreachable := errors.New("key service unreachable")
	for name, tc := range map[string]struct {
		adoptErr, want error
	}{
		"adopted":             {},
		"cannot adopt":        {adoptErr: backendpkg.ErrNotSupported},
		"no such remote key":  {adoptErr: backendpkg.ErrKeyNotFound},
		"service unreachable": {adoptErr: unreachable, want: unreachable},
	} {
		t.Run(name, func(t *testing.T) {
			attrs := &types.KeyAttributes{CN: "test-cn", StoreType: types.StoreAWSKMS, KeyType: types.KeyTypeTLS}
			issuer := &keyNamingCA{
				mockCAWithCert: &mockCAWithCert{
					mockTrustedCA: mockTrustedCA{initialized: true, caCert: selfSignedCert(t)},
					issuedCert:    selfSignedCert(t),
				},
				attrs: attrs,
			}
			b := &adoptingBackend{err: tc.adoptErr}
			s := newMinimalServer(t, &config.Config{
				TLS: config.TLSConfig{Enabled: true, ServerCN: "test-cn"},
				CA: &ca.MultiIdentityCAConfig{Identity: []ca.Identity{{
					Subject: ca.Subject{CommonName: "Test CA"},
				}}},
			})
			s.ctx = t.Context()
			s.backends = map[string]xkms.Backend{string(types.StoreAWSKMS): b}

			err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
			require.Equal(t, []*types.KeyAttributes{attrs}, b.adopted)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				require.Empty(t, b.savedKeyID, "no certificate is stored for a key the server cannot load")
				return
			}
			require.NoError(t, err)
			require.Equal(t, "test-cn", b.savedKeyID)
		})
	}
}

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/boundkey"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// rememberingKeyStore is a statedKeyStore that remembers the version of the key
// cn it opened first. Once rotated, the service holds the key current; only a
// caller that asks for the current version is told so.
type rememberingKeyStore struct {
	*statedKeyStore
	cn      string
	rotated bool
	current crypto.Signer
	opened  int
	stale   int
}

func (k *rememberingKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if attrs.CN == k.cn {
		k.opened++
		if !boundkey.Current(ctx) {
			k.stale++
		} else if k.rotated {
			return k.state(k.current), nil
		}
	}
	return k.statedKeyStore.Signer(ctx, attrs)
}

// TestBoundKeyCheck_AsksForTheCurrentVersion: a key rotated elsewhere, before
// the request or while the issuer signs, is not certified under its superseded
// version, although the keystore still remembers that one.
func TestBoundKeyCheck_AsksForTheCurrentVersion(t *testing.T) {
	ctx := context.Background()
	const cn = "publisher-rotated"
	for name, sign := range map[string]func(*CA, []byte, *SignOptions) (*x509.Certificate, error){
		"SignPublisherCSR": func(c *CA, csr []byte, opts *SignOptions) (*x509.Certificate, error) {
			return c.SignPublisherCSR(ctx, csr, opts)
		},
		"SignCSR": func(c *CA, csr []byte, opts *SignOptions) (*x509.Certificate, error) {
			opts.Profile = ProfileNameCodeSigning
			return c.SignCSR(ctx, csr, opts)
		},
	} {
		for when, tc := range map[string]struct{ before, during bool }{
			"no rotation":              {},
			"rotated before":           {before: true},
			"rotated while it is used": {during: true},
		} {
			t.Run(name+"/"+when, func(t *testing.T) {
				c := setupTestCA(t)
				attrs, key := tenantSoftwareKey(t, c, cn)
				request := &x509.CertificateRequest{Subject: publisherSubject}
				if name == "SignPublisherCSR" {
					request.DNSNames = []string{publisherName}
				}
				csr := codeSigningCSR(t, key, request)
				keys := &rememberingKeyStore{
					statedKeyStore: &statedKeyStore{Backend: c.keyStore, state: statedIn(types.StorePKCS11)},
					cn:             cn, rotated: tc.before, current: newECKey(t, elliptic.P256()),
				}
				c.keyStore = keys
				signed := false
				for store, backend := range c.keystoreMap {
					c.keystoreMap[store] = &statedKeyStore{Backend: backend, state: func(signer crypto.Signer) crypto.Signer {
						return signingHook{Signer: signer, signing: func() {
							signed = true
							keys.rotated = keys.rotated || tc.during
						}}
					}}
				}

				cert, err := sign(c, csr, &SignOptions{TenantID: testTenant, BoundKey: attrs})
				assert.NotZero(t, keys.opened)
				assert.Zero(t, keys.stale, "every check asks for the current version")
				assert.Equal(t, !tc.before, signed, "a key rotated before is refused before the signature")
				if !tc.before && !tc.during {
					require.NoError(t, err)
					return
				}
				require.ErrorIs(t, err, ErrBoundKeyMismatch)
				assert.Nil(t, cert)
			})
		}
	}
}

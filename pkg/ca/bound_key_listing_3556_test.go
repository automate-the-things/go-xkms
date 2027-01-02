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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/boundkey"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var errNoIdentity = errors.New("the entry names no object")

// objectKeyStore is a statedKeyStore whose listing marks each entry with the
// identity of its object. An entry is opened by that identity: objects maps it
// to the key it opens.
type objectKeyStore struct {
	*statedKeyStore
	objects map[string]crypto.Signer
}

func (k *objectKeyStore) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	keys, err := k.statedKeyStore.ListKeys(ctx)
	if boundkey.Exact(ctx) {
		for _, key := range keys {
			boundkey.Mark(key, []byte("object of "+key.CN))
		}
	}
	return keys, err
}

func (k *objectKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if !boundkey.Exact(ctx) {
		return k.statedKeyStore.Signer(ctx, attrs)
	}
	id, ok := boundkey.Identity(attrs)
	if !ok || k.objects[string(id)] == nil {
		return nil, errNoIdentity
	}
	return k.state(k.objects[string(id)]), nil
}

// TestSignPublisherCSR_OpensTheListedObject: the owner's entry is opened by
// the identity of the object it was read from, not by its name.
func TestSignPublisherCSR_OpensTheListedObject(t *testing.T) {
	ctx := context.Background()
	const cn = "publisher-object"
	c := setupTestCA(t)
	attrs, key := tenantSoftwareKey(t, c, cn)
	_, other := tenantSoftwareKey(t, c, "another-object")
	csr := codeSigningCSR(t, key, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})
	keys := &objectKeyStore{statedKeyStore: &statedKeyStore{Backend: c.keyStore, state: statedIn(types.StorePKCS11)}}
	c.keyStore = keys
	opts := &SignOptions{TenantID: testTenant, BoundKey: attrs}

	keys.objects = map[string]crypto.Signer{"object of " + cn: key}
	_, err := c.SignPublisherCSR(ctx, csr, opts)
	require.NoError(t, err)

	keys.objects = map[string]crypto.Signer{"object of " + cn: other}
	cert, err := c.SignPublisherCSR(ctx, csr, opts)
	require.ErrorIs(t, err, ErrPublisherKeyResidency, "the name opens the requested key, the listed object is another")
	assert.Nil(t, cert)

	keys.objects = nil
	cert, err = c.SignPublisherCSR(ctx, csr, opts)
	require.ErrorIs(t, err, errNoIdentity, "an entry that names no object is refused")
	assert.Nil(t, cert)
}

// changingKeyStore is a statedKeyStore whose listing change edits, once the
// issuer has signed. listed, when set, is the key every listed entry opens
// then; the caller's own handle still opens the old one.
type changingKeyStore struct {
	*statedKeyStore
	signed bool
	change func([]*types.KeyAttributes) []*types.KeyAttributes
	listed crypto.Signer
}

func (k *changingKeyStore) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	keys, err := k.statedKeyStore.ListKeys(ctx)
	if k.signed && k.change != nil {
		keys = k.change(keys)
	}
	return keys, err
}

func (k *changingKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if k.signed && k.listed != nil && boundkey.Exact(ctx) {
		return k.state(k.listed), nil
	}
	return k.statedKeyStore.Signer(ctx, attrs)
}

// TestSignPublisherCSR_ListingChangesWhileSigning: a publisher certificate is
// dropped when the owner's listing no longer records its key once it is
// signed, although the caller's handle still opens that key.
func TestSignPublisherCSR_ListingChangesWhileSigning(t *testing.T) {
	ctx := context.Background()
	const cn = "publisher-listing"
	edit := func(each func(*types.KeyAttributes) bool) func([]*types.KeyAttributes) []*types.KeyAttributes {
		return func(keys []*types.KeyAttributes) []*types.KeyAttributes {
			var kept []*types.KeyAttributes
			for _, key := range keys {
				if key.CN != cn || each(key) {
					kept = append(kept, key)
				}
			}
			return kept
		}
	}
	for name, tc := range map[string]struct {
		change func([]*types.KeyAttributes) []*types.KeyAttributes
		listed crypto.Signer
		want   error
	}{
		"unchanged": {},
		"the owner changes": {
			change: edit(func(key *types.KeyAttributes) bool { key.TenantID = "other-tenant"; return true }),
			want:   ErrBoundKeyNotFound,
		},
		"the entry is gone": {
			change: edit(func(*types.KeyAttributes) bool { return false }),
			want:   ErrBoundKeyNotFound,
		},
		"the listed name opens another key": {
			listed: newECKey(t, elliptic.P256()),
			want:   ErrPublisherKeyResidency,
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := setupTestCA(t)
			attrs, key := tenantSoftwareKey(t, c, cn)
			csr := codeSigningCSR(t, key, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})
			keys := &changingKeyStore{
				statedKeyStore: &statedKeyStore{Backend: c.keyStore, state: statedIn(types.StorePKCS11)},
				change:         tc.change, listed: tc.listed,
			}
			c.keyStore = keys
			for store, backend := range c.keystoreMap {
				c.keystoreMap[store] = &statedKeyStore{Backend: backend, state: func(signer crypto.Signer) crypto.Signer {
					return signingHook{Signer: signer, signing: func() { keys.signed = true }}
				}}
			}
			log := &tlogRecorder{}
			c.transparencyLog = log
			records, err := c.revocationStore.List(ctx, "")
			require.NoError(t, err)
			certs, err := c.certStore.ListCertificates()
			require.NoError(t, err)

			cert, err := c.SignPublisherCSR(ctx, csr, &SignOptions{TenantID: testTenant, BoundKey: attrs})
			assert.True(t, keys.signed, "the listing changes after the signature")
			if tc.want == nil {
				require.NoError(t, err)
				assert.Len(t, log.entries, 1)
				return
			}
			require.ErrorIs(t, err, tc.want)
			assert.Nil(t, cert)
			assert.Empty(t, log.entries, "no log names the certificate")
			recordsAfter, err := c.revocationStore.List(ctx, "")
			require.NoError(t, err)
			assert.ElementsMatch(t, records, recordsAfter, "no tenant or key record is written")
			certsAfter, err := c.certStore.ListCertificates()
			require.NoError(t, err)
			assert.Len(t, certsAfter, len(certs), "no certificate is stored")
		})
	}
}

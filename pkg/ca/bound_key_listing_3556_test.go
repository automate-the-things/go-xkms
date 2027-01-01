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

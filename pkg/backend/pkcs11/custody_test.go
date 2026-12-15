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

//go:build pkcs11

package pkcs11

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestKeyCustodyOfGeneratedKey is the first finding of #3103: the custody
// of a key is read from the object DeriveKeyECDH uses, resolved by CKA_ID,
// not from a listing matched by name.
func TestKeyCustodyOfGeneratedKey(t *testing.T) {
	b := newProvisionedBackend(t, "custody")
	attrs := provisionDerivableECKey(t, b, "custody-p256", elliptic.P256())

	custody, err := b.KeyCustody(context.Background(), attrs)
	require.NoError(t, err)
	require.Equal(t, types.KeyCustodyNonExportable, custody, "a token-generated EC key is sealed")

	// The same name under another algorithm resolves to another CKA_ID: the
	// custody query does not vouch for a key by its name.
	other := *attrs
	other.KeyAlgorithm = x509.RSA
	custody, err = b.KeyCustody(context.Background(), &other)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
	require.Equal(t, types.KeyCustodyUnknown, custody)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = b.KeyCustody(ctx, attrs)
	require.ErrorIs(t, err, context.Canceled)
}

// TestKeyCustodyRequiresDisclosure is the second finding of #3103: an
// undisclosed or empty extractability attribute is no evidence and never
// reads as non-exportable.
func TestKeyCustodyRequiresDisclosure(t *testing.T) {
	val := func(a uint, v ...byte) *pkcs11.Attribute { return &pkcs11.Attribute{Type: a, Value: v} }
	sealed := func() []*pkcs11.Attribute {
		return []*pkcs11.Attribute{
			val(pkcs11.CKA_EXTRACTABLE, 0),
			val(pkcs11.CKA_SENSITIVE, 1),
			val(pkcs11.CKA_NEVER_EXTRACTABLE, 1),
		}
	}

	custody, err := custodyFromValues(sealed())
	require.NoError(t, err)
	require.Equal(t, types.KeyCustodyNonExportable, custody)

	for _, tc := range []struct {
		name   string
		values func() []*pkcs11.Attribute
	}{
		{"extractable empty", func() []*pkcs11.Attribute { v := sealed(); v[0].Value = nil; return v }},
		{"sensitive missing", func() []*pkcs11.Attribute { v := sealed(); return []*pkcs11.Attribute{v[0], v[2]} }},
		{"never-extractable oversized", func() []*pkcs11.Attribute { v := sealed(); v[2].Value = []byte{1, 1}; return v }},
		{"nothing disclosed", func() []*pkcs11.Attribute { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			custody, err := custodyFromValues(tc.values())
			require.ErrorIs(t, err, ErrCustodyUndisclosed)
			require.Equal(t, types.KeyCustodyUnknown, custody)
		})
	}

	for _, tc := range []struct {
		name string
		edit func([]*pkcs11.Attribute)
	}{
		{"extractable", func(v []*pkcs11.Attribute) { v[0].Value = []byte{1} }},
		{"not sensitive", func(v []*pkcs11.Attribute) { v[1].Value = []byte{0} }},
		{"once extractable", func(v []*pkcs11.Attribute) { v[2].Value = []byte{0} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := sealed()
			tc.edit(v)
			custody, err := custodyFromValues(v)
			require.NoError(t, err)
			require.Equal(t, types.KeyCustodyExportable, custody)
		})
	}
}

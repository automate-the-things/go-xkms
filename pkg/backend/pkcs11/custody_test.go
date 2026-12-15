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
	"encoding/asn1"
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

// TestKeyCustodyOfOnceReadableKey drives the bypass the review of #3111
// names on the token: an EC key generated CKA_SENSITIVE false and
// CKA_EXTRACTABLE false (so CKA_NEVER_EXTRACTABLE is true) has a value that
// can be read; setting CKA_SENSITIVE true afterwards does not make it a key
// that never left the token, and CKA_ALWAYS_SENSITIVE false says so.
func TestKeyCustodyOfOnceReadableKey(t *testing.T) {
	b := newProvisionedBackend(t, "custody-once-readable")
	attrs := &types.KeyAttributes{
		CN:            "once-readable",
		KeyType:       backend.KEY_TYPE_TLS,
		StoreType:     backend.STORE_PKCS11,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	encodedOID, err := asn1.Marshal(namedCurveOIDs[elliptic.P256().Params().Name])
	require.NoError(t, err)
	id := []byte(createKeyID(attrs))

	require.NoError(t, b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		_, private, err := b.p11ctx.GenerateKeyPair(session,
			[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
				pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
				pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, encodedOID),
				pkcs11.NewAttribute(pkcs11.CKA_LABEL, id),
				pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
				pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
				pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
				pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, false),
				pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
				pkcs11.NewAttribute(pkcs11.CKA_DERIVE, true),
				pkcs11.NewAttribute(pkcs11.CKA_LABEL, id),
				pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			})
		if err != nil {
			return err
		}
		// The value is readable now: this is the copy outside the token.
		read, err := b.p11ctx.GetAttributeValue(session, private, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil)})
		if err != nil {
			return err
		}
		require.NotEmpty(t, read[0].Value, "a key generated not sensitive discloses its value")
		return b.p11ctx.SetAttributeValue(session, private, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true)})
	}))

	custody, err := b.KeyCustody(context.Background(), attrs)
	require.NoError(t, err)
	require.Equal(t, types.KeyCustodyExportable, custody, "a key whose value was once readable is never non-exportable")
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
			val(pkcs11.CKA_ALWAYS_SENSITIVE, 1),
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
		{"always-sensitive empty", func() []*pkcs11.Attribute { v := sealed(); v[3].Value = nil; return v }},
		{"always-sensitive missing", func() []*pkcs11.Attribute { return sealed()[:3] }},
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
		// The bypass of the review of #3111: a key generated not sensitive
		// (so its value could be read) and later set CKA_SENSITIVE true
		// still has CKA_NEVER_EXTRACTABLE true, but CKA_ALWAYS_SENSITIVE
		// false records that its value has been readable.
		{"once not sensitive", func(v []*pkcs11.Attribute) { v[3].Value = []byte{0} }},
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

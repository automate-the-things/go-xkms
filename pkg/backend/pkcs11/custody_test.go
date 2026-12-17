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
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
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
	require.Equal(t, types.KeyCustodySoftwareNonExportable, custody, "a token-generated EC key is sealed, in SoftHSM's software")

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
		{"always-sensitive missing", func() []*pkcs11.Attribute { return sealed()[:3] }},
		{"always-sensitive empty", func() []*pkcs11.Attribute { v := sealed(); v[3].Value = nil; return v }},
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

// TestKeyCustodyNeedsHardwareSlot is the second finding of #3119 and the
// third of #3131: the four custody attributes are API restrictions a
// software token sets too, and CKF_HW_SLOT only describes a physical slot,
// so a sealed key is non-exportable in hardware only when the module states
// the device performs its ECDH mechanism (CKF_HW).
func TestKeyCustodyNeedsHardwareSlot(t *testing.T) {
	sealed := types.KeyCustodyNonExportable
	// The module states the device performs CKM_ECDH1_DERIVE: hardware.
	require.Equal(t, sealed, custodyOnSlot(sealed, pkcs11.CKF_HW|pkcs11.CKF_DERIVE))
	// CKF_HW_SLOT alone, a physical slot, is no evidence of hardware key
	// protection (#3131): the value is a CK_SLOT_INFO flag, never a
	// mechanism's CKF_HW, and the key is held in software.
	require.Equal(t, types.KeyCustodySoftwareNonExportable, custodyOnSlot(sealed, pkcs11.CKF_HW_SLOT|pkcs11.CKF_DERIVE))
	require.Equal(t, types.KeyCustodySoftwareNonExportable, custodyOnSlot(sealed, pkcs11.CKF_DERIVE))
	require.Equal(t, types.KeyCustodySoftwareNonExportable, custodyOnSlot(sealed, 0))
	require.Equal(t, types.KeyCustodyExportable, custodyOnSlot(types.KeyCustodyExportable, pkcs11.CKF_HW))
	require.Equal(t, types.KeyCustodyExportable, custodyOnSlot(types.KeyCustodyExportable, 0))

	// SoftHSM performs ECDH in software (no CKF_HW): its sealed key is
	// software even if a module flagged its slot CKF_HW_SLOT.
	b := newProvisionedBackend(t, "custody-hw")
	attrs := provisionDerivableECKey(t, b, "custody-hw-p256", elliptic.P256())
	info, err := b.p11ctx.GetMechanismInfo(b.Pool().SlotID(), []*pkcs11.Mechanism{pkcs11.NewMechanism(CKM_ECDH1_DERIVE, nil)})
	require.NoError(t, err)
	require.Zero(t, info.Flags&pkcs11.CKF_HW)
	custody, err := b.KeyCustody(context.Background(), attrs)
	require.NoError(t, err)
	require.Equal(t, types.KeyCustodySoftwareNonExportable, custody)
}

// TestKeyCustodyOfOnceReadableKey is the P1 review finding on #3111: a key
// generated not sensitive and not extractable has CKA_NEVER_EXTRACTABLE
// true, its value can be read, and CKA_SENSITIVE can be turned on after.
// CKA_ALWAYS_SENSITIVE false records that, so the key is exportable.
func TestKeyCustodyOfOnceReadableKey(t *testing.T) {
	b := newProvisionedBackend(t, "custody-once-readable")
	attrs := &types.KeyAttributes{
		CN:            "custody-once-readable",
		KeyType:       backend.KEY_TYPE_TLS,
		StoreType:     backend.STORE_PKCS11,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	id, err := b.resolveKeyID(attrs)
	require.NoError(t, err)
	params, err := asn1.Marshal(curveToOID[elliptic.P256()])
	require.NoError(t, err)

	session := openWritableSession(t, b)
	_, priv, err := b.p11ctx.GenerateKeyPair(session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)},
		[]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, params),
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
			pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		})
	require.NoError(t, err)

	// A token that honours CKA_SENSITIVE alone lets the value be read now
	// (SoftHSM also refuses it for CKA_EXTRACTABLE false); then the key is
	// made sensitive, which CKA_ALWAYS_SENSITIVE false keeps on record.
	require.NoError(t, b.p11ctx.SetAttributeValue(session, priv, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true)}))

	flags, err := b.p11ctx.GetAttributeValue(session, priv, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_NEVER_EXTRACTABLE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_ALWAYS_SENSITIVE, nil),
	})
	require.NoError(t, err)
	require.Equal(t, []byte{0}, flags[0].Value)
	require.Equal(t, []byte{1}, flags[1].Value)
	require.Equal(t, []byte{1}, flags[2].Value, "the other custody flags all read sealed")
	require.Equal(t, []byte{0}, flags[3].Value, "the token records the key was once not sensitive")

	custody, err := b.KeyCustody(context.Background(), attrs)
	require.NoError(t, err)
	require.Equal(t, types.KeyCustodyExportable, custody, "a key whose value was once readable is never non-exportable")
}

// TestOneTokenForCustodyECDHAndDelete is the first finding of #3119: with a
// session pool injected on another token than the configured one, and a key
// under the same CKA_ID on both tokens, KeyCustody, DeriveKeyECDH and
// DeleteKey all act on the pool's token: the derivation matches the key the
// custody was read from, and once DeleteKey removed it no derivation
// succeeds with the configured token's key.
func TestOneTokenForCustodyECDHAndDelete(t *testing.T) {
	tokA := softhsmtest.Provision(t, "custody-a")
	tokB := softhsmtest.AddToken(t, tokA, "custody-b")

	config := testConfig(tokA.Library, tokA.Label)
	config.PIN = secrettest.Literal(t, []byte(tokA.UserPIN))
	config.SOPIN = secrettest.Literal(t, []byte(tokA.SOPIN))
	b, err := NewBackend(config)
	require.NoError(t, err)
	require.NoError(t, b.Login())
	t.Cleanup(func() { require.NoError(t, b.Close()) })

	attrs := provisionDerivableECKey(t, b, "shared-id", elliptic.P256())
	pubA := tokenECDHPublicKey(t, b, attrs)

	// Inject a pool on token B; the configuration still names token A. The
	// backend keeps finalizing the context it opened when it closes.
	own := b.Pool()
	pool, err := NewSessionPool(b.p11ctx, tokB.Slot(t, b.p11ctx), tokB.UserPIN, 2)
	require.NoError(t, err)
	b.SetSessionPool(pool)
	b.ownsP11ctx, b.ownsP11Init = true, true
	t.Cleanup(func() { require.NoError(t, own.Close()) })

	_ = provisionDerivableECKey(t, b, "shared-id", elliptic.P256())
	pubB := tokenECDHPublicKey(t, b, attrs)
	require.False(t, pubA.Equal(pubB), "the two tokens hold different keys under one CKA_ID")

	custody, err := b.KeyCustody(context.Background(), attrs)
	require.NoError(t, err)
	require.Equal(t, types.KeyCustodySoftwareNonExportable, custody)

	derive := func() ([]byte, error) {
		peer, err := ecdh.P256().GenerateKey(rand.Reader)
		require.NoError(t, err)
		got, err := b.DeriveKeyECDH(context.Background(), attrs, peer.PublicKey().Bytes(), &types.KDFParams{Algorithm: types.KDFAlgorithmRaw, KeyLength: 32})
		if err != nil {
			return nil, err
		}
		want, err := peer.ECDH(pubB)
		require.NoError(t, err)
		require.Equal(t, want, got, "the derivation uses the pool token's key, the one custody was read from")
		return got, nil
	}
	_, err = derive()
	require.NoError(t, err)

	require.NoError(t, b.DeleteKey(context.Background(), attrs))
	_, err = derive()
	require.ErrorIs(t, err, backend.ErrKeyNotFound, "no derivation with the configured token's key once the pool token's key is deleted")
	_, err = b.KeyCustody(context.Background(), attrs)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
}

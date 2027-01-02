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

package migration_test

import (
	"crypto/elliptic"
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms/migration"
)

var now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func rsaKey(bits int) *types.KeyAttributes {
	return &types.KeyAttributes{KeyType: types.KeyTypeSigning, KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: bits}, Exportable: true}
}

func ecdsaKey(curve elliptic.Curve) *types.KeyAttributes {
	return &types.KeyAttributes{KeyType: types.KeyTypeSigning, KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: curve}, Exportable: true}
}

func ed25519Key() *types.KeyAttributes {
	return &types.KeyAttributes{KeyType: types.KeyTypeSigning, KeyAlgorithm: x509.Ed25519, Exportable: true}
}

func aesKey() *types.KeyAttributes {
	return &types.KeyAttributes{KeyType: types.KeyTypeSecret, SymmetricAlgorithm: types.SymmetricAES256GCM, Exportable: true}
}

// everything is a destination's algorithms when the test is about another
// rule.
var everything = types.KeyAlgorithms{
	RSAKeySizes: []int{2048, 3072, 4096}, ECDSACurves: []string{"P-256", "P-384"}, Ed25519: true, X25519: true,
	Symmetric: []types.SymmetricAlgorithm{types.SymmetricAES256GCM},
	MLDSA:     []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA65},
}

// softwareSource is a key attrs describe in an exporting software backend.
func softwareSource(attrs *types.KeyAttributes) *migration.Source {
	return &migration.Source{Backend: "a", Type: types.BackendTypeSoftware, KeyID: "k", Version: 1, Attrs: attrs, Exports: true}
}

// TestPlan_FormFollowsSourceAndDestination checks the form for each kind of
// source and destination backend.
func TestPlan_FormFollowsSourceAndDestination(t *testing.T) {
	quantum := &types.KeyAttributes{KeyType: types.KeyTypeSigning, QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65}, Exportable: true}
	frost := ed25519Key()
	frost.FrostAttributes = &types.FrostAttributes{}
	x25519 := &types.KeyAttributes{KeyType: types.KeyTypeEncryption, X25519Attributes: &types.X25519Attributes{}, Exportable: true}

	for name, tc := range map[string]struct {
		attrs    *types.KeyAttributes
		from, to types.BackendType
		noImport bool
		form     migration.Form
		reason   string
	}{
		"software to software":        {attrs: rsaKey(2048), to: types.BackendTypeSoftware, form: migration.FormCopy},
		"software secret to software": {attrs: aesKey(), to: types.BackendTypeSoftware, form: migration.FormCopy},
		"software RSA to a token":     {attrs: rsaKey(2048), to: types.BackendTypePKCS11, form: migration.FormCopy},
		"software secret to a token":  {attrs: aesKey(), to: types.BackendTypePKCS11, form: migration.FormCopy},
		"software EC to Azure":        {attrs: ecdsaKey(elliptic.P256()), to: types.BackendTypeAzureKV, form: migration.FormCopy},
		"Ed25519 to a token": {attrs: ed25519Key(), to: types.BackendTypePKCS11, form: migration.FormRenew,
			reason: `backend "b" does not take a wrapped Ed25519 key`},
		"secret to Azure": {attrs: aesKey(), to: types.BackendTypeAzureKV, form: migration.FormRenew,
			reason: `backend "b" does not take a wrapped aes256-gcm key`},
		"software to a TPM": {attrs: rsaKey(2048), to: types.BackendTypeTPM2, form: migration.FormRenew,
			reason: `backend "b" does not take a wrapped RSA 2048 key`},
		"software to AWS": {attrs: rsaKey(2048), to: types.BackendTypeAWSKMS, form: migration.FormRenew,
			reason: `backend "b" does not take a wrapped RSA 2048 key`},
		"no import operation": {attrs: rsaKey(2048), to: types.BackendTypeSoftware, noImport: true, form: migration.FormRenew,
			reason: `backend "b" does not take a wrapped RSA 2048 key`},
		"a token releases nothing": {attrs: rsaKey(2048), from: types.BackendTypePKCS11, to: types.BackendTypeSoftware, form: migration.FormRenew,
			reason: `backend "a" does not release a key to another backend`},
		"size the destination lacks": {attrs: rsaKey(1024), to: types.BackendTypeSoftware, form: migration.FormNotMovable,
			reason: `no copy: backend "b" does not support RSA 1024; no new version: backend "b" does not support RSA 1024`},
		"curve the destination lacks": {attrs: ecdsaKey(elliptic.P521()), to: types.BackendTypeSoftware, form: migration.FormNotMovable,
			reason: `no copy: backend "b" does not support ECDSA P-521; no new version: backend "b" does not support ECDSA P-521`},
		"post-quantum": {attrs: quantum, to: types.BackendTypeSoftware, form: migration.FormNotMovable,
			reason: `no copy: backend "b" does not take a wrapped ML-DSA-65 key; no new version: a key of ML-DSA-65 has no versions`},
		"X25519": {attrs: x25519, to: types.BackendTypeSoftware, form: migration.FormNotMovable,
			reason: `no copy: backend "b" does not take a wrapped X25519 key; no new version: a key of X25519 has no versions`},
		"FROST share": {attrs: frost, to: types.BackendTypeSoftware, form: migration.FormNotMovable,
			reason: `no copy: backend "b" does not take a wrapped Ed25519 key; no new version: a key of Ed25519 has no versions`},
		"unknown algorithm": {attrs: &types.KeyAttributes{KeyType: types.KeyTypeSecret, Exportable: true}, to: types.BackendTypeSoftware, form: migration.FormNotMovable,
			reason: `no copy: backend "b" does not support unknown algorithm; no new version: backend "b" does not support unknown algorithm`},
	} {
		t.Run(name, func(t *testing.T) {
			src := softwareSource(tc.attrs)
			if tc.from != "" {
				src.Type = tc.from
			}
			dst := &migration.Destination{Backend: "b", Type: tc.to, Imports: !tc.noImport, Algorithms: everything}
			key, selected := migration.Plan(&migration.Request{Destination: "b"}, src, dst, now)
			require.True(t, selected)
			assert.Equal(t, tc.form, key.Form)
			assert.Equal(t, tc.reason, key.Reason)
			assert.Equal(t, tc.form == migration.FormRenew, key.NewAlgorithm != nil)
		})
	}
}

// TestPlan_RefusalsOfTheCaller checks that what the caller found out about a
// key decides its form.
func TestPlan_RefusalsOfTheCaller(t *testing.T) {
	dst := &migration.Destination{Backend: "b", Type: types.BackendTypeSoftware, Imports: true, Algorithms: everything}
	plan := func(change func(*migration.Source)) migration.Key {
		src := softwareSource(ecdsaKey(elliptic.P256()))
		change(src)
		key, selected := migration.Plan(&migration.Request{Destination: "b"}, src, dst, now)
		require.True(t, selected)
		return key
	}

	key := plan(func(s *migration.Source) { s.Blocked = "it is revoked" })
	assert.Equal(t, migration.FormNotMovable, key.Form)
	assert.Equal(t, "it is revoked", key.Reason)

	key = plan(func(s *migration.Source) { s.CopyRefusal = "its policy denies the export" })
	assert.Equal(t, migration.FormRenew, key.Form)
	assert.Equal(t, "its policy denies the export", key.Reason)
	assert.True(t, key.DependentsUnknown)

	key = plan(func(s *migration.Source) { s.RenewRefusal = "a certificate names it" })
	assert.Equal(t, migration.FormCopy, key.Form, "a copy needs no new version")

	key = plan(func(s *migration.Source) { s.CopyRefusal, s.RenewRefusal = "x", "y" })
	assert.Equal(t, migration.FormNotMovable, key.Form)
	assert.Equal(t, "no copy: x; no new version: y", key.Reason)

	key = plan(func(s *migration.Source) { s.Exports = false; s.Version, s.OlderVersions = 3, 2 })
	assert.Equal(t, migration.FormRenew, key.Form)
	assert.Equal(t, uint32(3), key.Version)
	assert.Equal(t, 2, key.OlderVersions)
}

// TestPlan_NewAlgorithmServesTheKeysPurpose checks which keys may change to
// which algorithm.
func TestPlan_NewAlgorithmServesTheKeysPurpose(t *testing.T) {
	p256 := migration.Algorithm{Name: "ECDSA", Curve: "P-256"}
	rsa3072 := migration.Algorithm{Name: "RSA", KeySize: 3072}
	aes := migration.Algorithm{Name: "aes256-gcm"}
	decrypts := rsaKey(2048)
	decrypts.KeyType = types.KeyTypeEncryption
	hmac := &types.KeyAttributes{KeyType: types.KeyTypeHMAC}
	x25519 := &types.KeyAttributes{KeyType: types.KeyTypeSigning, X25519Attributes: &types.X25519Attributes{}}
	frost := ed25519Key()
	frost.FrostAttributes = &types.FrostAttributes{}

	for name, tc := range map[string]struct {
		attrs *types.KeyAttributes
		to    migration.Algorithm
		form  migration.Form
	}{
		"signing RSA to ECDSA":          {rsaKey(2048), p256, migration.FormRenew},
		"decrypting RSA to larger RSA":  {decrypts, rsa3072, migration.FormRenew},
		"decrypting RSA to ECDSA":       {decrypts, p256, migration.FormNotMovable},
		"key pair to secret":            {rsaKey(2048), aes, migration.FormNotMovable},
		"secret to key pair":            {aesKey(), rsa3072, migration.FormNotMovable},
		"HMAC secret to key pair":       {hmac, p256, migration.FormNotMovable},
		"key agreement to signing":      {x25519, p256, migration.FormNotMovable},
		"FROST share to one signer":     {frost, p256, migration.FormNotMovable},
		"curve the destination has not": {rsaKey(2048), migration.Algorithm{Name: "ECDSA", Curve: "P-521"}, migration.FormNotMovable},
	} {
		t.Run(name, func(t *testing.T) {
			dst := &migration.Destination{Backend: "a", Type: types.BackendTypeSoftware, Imports: true, Algorithms: everything}
			key, selected := migration.Plan(&migration.Request{Destination: "a", NewAlgorithm: &tc.to}, softwareSource(tc.attrs), dst, now)
			require.True(t, selected)
			assert.Equal(t, tc.form, key.Form, key.Reason)
		})
	}
}

// TestPlan_Selection checks each field of a selector.
func TestPlan_Selection(t *testing.T) {
	const month = 30 * 24 * time.Hour
	dst := &migration.Destination{Backend: "b", Type: types.BackendTypeSoftware, Imports: true, Algorithms: everything}
	aged := func(since time.Time, creation bool) *migration.Source {
		src := softwareSource(rsaKey(2048))
		src.Since, src.SinceIsCreation = since, creation
		return src
	}
	unknownSize := softwareSource(&types.KeyAttributes{KeyAlgorithm: x509.RSA})

	for name, tc := range map[string]struct {
		selector migration.Selector
		src      *migration.Source
		selected bool
	}{
		"empty":                    {migration.Selector{}, softwareSource(aesKey()), true},
		"backend":                  {migration.Selector{Backend: "a"}, softwareSource(aesKey()), true},
		"other backend":            {migration.Selector{Backend: "c"}, softwareSource(aesKey()), false},
		"prefix":                   {migration.Selector{NamePrefix: "k"}, softwareSource(aesKey()), true},
		"other prefix":             {migration.Selector{NamePrefix: "z"}, softwareSource(aesKey()), false},
		"family":                   {migration.Selector{Algorithm: &migration.Algorithm{Name: "rsa"}}, softwareSource(rsaKey(2048)), true},
		"other family":             {migration.Selector{Algorithm: &migration.Algorithm{Name: "rsa"}}, softwareSource(ed25519Key()), false},
		"size":                     {migration.Selector{Algorithm: &migration.Algorithm{Name: "RSA", KeySize: 2048}}, softwareSource(rsaKey(2048)), true},
		"other size":               {migration.Selector{Algorithm: &migration.Algorithm{Name: "RSA", KeySize: 2048}}, softwareSource(rsaKey(4096)), false},
		"size alone, not RSA":      {migration.Selector{Algorithm: &migration.Algorithm{KeySize: 2048}}, softwareSource(ed25519Key()), false},
		"size not known":           {migration.Selector{Algorithm: &migration.Algorithm{Name: "RSA", KeySize: 2048}}, unknownSize, true},
		"curve alias":              {migration.Selector{Algorithm: &migration.Algorithm{Name: "ecdsa", Curve: "secp256r1"}}, softwareSource(ecdsaKey(elliptic.P256())), true},
		"other curve":              {migration.Selector{Algorithm: &migration.Algorithm{Name: "ecdsa", Curve: "P-384"}}, softwareSource(ecdsaKey(elliptic.P256())), false},
		"secret alias":             {migration.Selector{Algorithm: &migration.Algorithm{Name: "AES-256-GCM"}}, softwareSource(aesKey()), true},
		"old enough":               {migration.Selector{OlderThan: month}, aged(now.Add(-month), true), true},
		"too young":                {migration.Selector{OlderThan: month}, aged(now.Add(-month+time.Second), true), false},
		"known to exist that long": {migration.Selector{OlderThan: month}, aged(now.Add(-month), false), true},
	} {
		t.Run(name, func(t *testing.T) {
			key, selected := migration.Plan(&migration.Request{Selector: tc.selector, Destination: "b"}, tc.src, dst, now)
			assert.Equal(t, tc.selected, selected)
			assert.Equal(t, tc.selected, key.KeyID == "k")
			assert.NotContains(t, key.Reason, "age")
		})
	}

	for name, src := range map[string]*migration.Source{
		"no recorded time":     aged(time.Time{}, false),
		"recorded a day ago":   aged(now.Add(-24*time.Hour), false),
		"blocked, age unknown": {Backend: "a", KeyID: "k", Attrs: rsaKey(2048), Blocked: "revoked"},
	} {
		t.Run(name, func(t *testing.T) {
			key, selected := migration.Plan(&migration.Request{Selector: migration.Selector{OlderThan: month}, Destination: "b"}, src, dst, now)
			require.True(t, selected, "a key of unknown age is shown, not left out")
			assert.Equal(t, migration.FormNotMovable, key.Form)
			assert.Equal(t, "its age is not recorded, so the age selection cannot decide on it", key.Reason)
		})
	}
}

func TestRequest_Validate(t *testing.T) {
	require.ErrorIs(t, (&migration.Request{}).Validate(), migration.ErrNoDestination)
	require.ErrorIs(t, (&migration.Request{Destination: "b", Selector: migration.Selector{OlderThan: -1}}).Validate(), migration.ErrInvalidAge)
	same := &migration.Request{Destination: "b", Selector: migration.Selector{Backend: "b"}}
	require.ErrorIs(t, same.Validate(), migration.ErrNothingToMove)
	same.NewAlgorithm = &migration.Algorithm{Name: "Ed25519"}
	require.NoError(t, same.Validate())
	require.NoError(t, (&migration.Request{Destination: "b"}).Validate())
}

func TestAlgorithmOf_Nil(t *testing.T) {
	assert.Equal(t, migration.Algorithm{}, migration.AlgorithmOf(nil))
}

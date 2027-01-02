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

package staticpw

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/keyuse"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
)

const (
	ruleTenant = "tenant-a"
	ruleUser   = "alice"
)

var errRuleStore = errors.New("policy store is down")

// ruleBook holds each tenant's rule and the filed maker roots. A test
// changes them between calls, as an administrator does.
type ruleBook struct {
	mu    sync.Mutex
	rules map[string]FactorRule
	err   error
	roots []*x509.Certificate
	// rootsErr is returned instead of the roots.
	rootsErr error
}

func (b *ruleBook) rule(_ context.Context, tenantID string) (FactorRule, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return "", b.err
	}
	if rule, ok := b.rules[tenantID]; ok {
		return rule, nil
	}
	return FactorRuleAny, nil
}

func (b *ruleBook) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rootsErr != nil {
		return nil, b.rootsErr
	}
	if purpose != truststore.PurposeAuthenticatorMaker {
		return nil, nil
	}
	return b.roots, nil
}

func (b *ruleBook) set(tenantID string, rule FactorRule) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rules[tenantID] = rule
}

func (b *ruleBook) fail(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.err = err
}

func (b *ruleBook) file(roots ...*x509.Certificate) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roots = roots
}

func (b *ruleBook) failRoots(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rootsErr = err
}

// ruleFixture is a manager that asks a ruleBook, with one maker's root filed.
func ruleFixture(t *testing.T) (*TenantPasswordStoreManager, *ruleBook, *maker) {
	t.Helper()
	root := newMaker(t)
	book := &ruleBook{rules: map[string]FactorRule{}, roots: []*x509.Certificate{root.cert}}
	mgr, _ := newTestManager(t)
	WithVaultFactorRule(book.rule)(mgr)
	WithAuthenticatorMakerRoots(book)(mgr)
	return mgr, book, root
}

// maker is a certificate with its key: a maker's root, or a card's own
// attestation certificate.
type maker struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func ruleCATemplate(name string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
}

func newRuleKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func newMaker(t *testing.T) *maker {
	t.Helper()
	m := &maker{key: newRuleKey(t)}
	template := ruleCATemplate("Test Maker Root")
	m.cert = template
	m.cert = m.issue(t, template, m.key.Public())
	return m
}

func (m *maker) issue(t *testing.T, template *x509.Certificate, publicKey crypto.PublicKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, m.cert, publicKey, m.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// attest returns the evidence of a card of m for the slot key publicKey
// (PKIX DER), made under the given PIN policy.
func (m *maker) attest(t *testing.T, publicKey []byte, policy pivcert.PINPolicy) *keyuse.Evidence {
	t.Helper()
	pub, err := x509.ParsePKIXPublicKey(publicKey)
	require.NoError(t, err)
	card := &maker{key: newRuleKey(t)}
	card.cert = m.issue(t, ruleCATemplate("Test PIV Card"), card.key.Public())

	touch := pivcert.TouchPolicyNever
	exts, err := pivcert.BuildAttestationExtensions(&pivcert.Attestation{PINPolicy: &policy, TouchPolicy: &touch})
	require.NoError(t, err)
	slot := card.issue(t, &x509.Certificate{
		SerialNumber:    big.NewInt(2),
		Subject:         pkix.Name{CommonName: "Test PIV Attestation 9d"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(24 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: exts,
	}, pub)
	return &keyuse.Evidence{
		Format:    keyuse.FormatPIV,
		Statement: slot.Raw,
		Chain:     [][]byte{card.cert.Raw},
	}
}

// pinCard is a PIV card of m whose key needs its PIN, with the credential
// that enrols it.
func (m *maker) pinCard(t *testing.T) (*keyHolder, VaultCredential) {
	t.Helper()
	holder := newECHolder(t)
	cred := holder.enrollCred(t, FactorPIV)
	cred.Attestation = m.attest(t, cred.PublicKey, pivcert.PINPolicyAlways)
	return holder, cred
}

// pinPasskey is a passkey of an authenticator m made, with the packed
// registration that says its user was verified.
func (m *maker) pinPasskey(t *testing.T, id string, output byte) VaultCredential {
	t.Helper()
	cred := passkey(t, id, output)
	cred.Attestation = m.register(t, id, testRelyingParty)
	return cred
}

// register returns a packed WebAuthn registration (WebAuthn, sections 6.1 and
// 8.2) of a new credential named id, with the user-verified flag set.
func (m *maker) register(t *testing.T, id, relyingParty string) *keyuse.Evidence {
	t.Helper()
	const flags = 0x01 | 0x04 | 0x40 // user present, user verified, attested data
	aaguid := bytes.Repeat([]byte{0xa1}, 16)

	credentialKey := newRuleKey(t).PublicKey
	point, err := credentialKey.Bytes()
	require.NoError(t, err)
	coseKey, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]})
	require.NoError(t, err)

	rpHash := sha256.Sum256([]byte(relyingParty))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, flags, 0, 0, 0, 1)
	authData = append(authData, aaguid...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(id)))
	authData = append(authData, id...)
	authData = append(authData, coseKey...)

	clientData, err := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": base64.RawURLEncoding.EncodeToString([]byte("a registration challenge")),
		"origin":    "https://" + relyingParty,
	})
	require.NoError(t, err)

	aaguidValue, err := asn1.Marshal(aaguid)
	require.NoError(t, err)
	attestationKey := newRuleKey(t)
	leaf := m.issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject: pkix.Name{
			Country:            []string{"US"},
			Organization:       []string{"Test Maker"},
			OrganizationalUnit: []string{"Authenticator Attestation"},
			CommonName:         "Test Authenticator",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4},
			Value: aaguidValue,
		}},
	}, attestationKey.Public())

	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, attestationKey, digest[:])
	require.NoError(t, err)

	object, err := cbor.Marshal(map[string]any{
		"fmt":      "packed",
		"attStmt":  map[string]any{"alg": -7, "sig": signature, "x5c": [][]byte{leaf.Raw}},
		"authData": authData,
	})
	require.NoError(t, err)
	encode := base64.RawURLEncoding.EncodeToString
	statement, err := json.Marshal(map[string]any{
		"id":    encode([]byte(id)),
		"rawId": encode([]byte(id)),
		"type":  "public-key",
		"response": map[string]string{
			"attestationObject": encode(object),
			"clientDataJSON":    encode(clientData),
		},
	})
	require.NoError(t, err)
	return &keyuse.Evidence{Format: keyuse.FormatWebAuthn, Statement: statement}
}

func enrollRule(t *testing.T, mgr *TenantPasswordStoreManager, tenantID string, cred VaultCredential) *EnrollResult {
	t.Helper()
	res, err := mgr.EnrollFactor(t.Context(), tenantID, ruleUser, cred)
	require.NoError(t, err)
	return res
}

func ruleStore(t *testing.T, mgr *TenantPasswordStoreManager, tenantID string) Store {
	t.Helper()
	store, err := mgr.ResolveScopedStore(t.Context(), tenantID, ruleUser)
	require.NoError(t, err)
	return store
}

// requireEntriesRefused calls every operation of store that reads, writes or
// lists a personal entry, and requires each to answer want. personalID is the
// ID of a stored personal entry.
func requireEntriesRefused(t *testing.T, store Store, personalID string, want error) {
	t.Helper()
	scopedStore, ok := store.(*ScopedStore)
	require.True(t, ok)
	calls := map[string]func() error{
		"add":             func() error { return store.Add(entry("another-entry", false)) },
		"get":             func() error { _, err := store.Get(personalID); return err },
		"list personal":   func() error { _, err := scopedStore.ListByScope(ScopePersonal); return err },
		"update":          func() error { pw := entry("renamed", false); pw.ID = personalID; return store.Update(pw) },
		"delete":          func() error { return store.Delete(personalID) },
		"force delete":    func() error { return scopedStore.ForceDelete(personalID) },
		"create folder":   func() error { return scopedStore.CreateFolder("work") },
		"remove folder":   func() error { return scopedStore.RemoveFolder("work") },
		"move to folder":  func() error { return scopedStore.MoveToFolder(personalID, "work") },
		"get by its name": func() error { _, err := store.Get("personal-entry"); return err },
	}
	for name, call := range calls {
		assert.ErrorIs(t, call(), want, name)
	}
}

// requireNoPersonalListed requires every listing of all entries to leave the
// personal ones out.
func requireNoPersonalListed(t *testing.T, store Store) {
	t.Helper()
	scopedStore, ok := store.(*ScopedStore)
	require.True(t, ok)
	listings := map[string]func() ([]*StaticPassword, error){
		"list":          store.List,
		"folder":        func() ([]*StaticPassword, error) { return scopedStore.ListByFolder("") },
		"folder direct": func() ([]*StaticPassword, error) { return scopedStore.ListByFolderDirect("") },
	}
	for name, list := range listings {
		entries, err := list()
		require.NoError(t, err, name)
		for _, e := range entries {
			assert.True(t, e.Shared, "%s names a personal entry", name)
		}
	}
}

// addPersonal stores the entry "personal-entry" and returns its ID.
func addPersonal(t *testing.T, store Store) string {
	t.Helper()
	pw := entry("personal-entry", false)
	require.NoError(t, store.Add(pw))
	require.NotEmpty(t, pw.ID)
	return pw.ID
}

// storedKeyUse returns the record kept with factor id.
func storedKeyUse(t *testing.T, mgr *TenantPasswordStoreManager, id string) *keyUseRecord {
	t.Helper()
	state, err := mgr.userState(t.Context(), ruleTenant, ruleUser)
	require.NoError(t, err)
	factors, err := mgr.factors(t.Context(), state, ruleUser)
	require.NoError(t, err)
	for _, f := range factors {
		if f.ID == id {
			return f.KeyUse
		}
	}
	t.Fatalf("factor %s is not stored", id)
	return nil
}

// TestFactorRule_NilMakerRootRefuses proves a nil certificate among the
// makers' roots is an error that refuses the call, wherever it stands.
func TestFactorRule_NilMakerRootRefuses(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	book.set(ruleTenant, FactorRuleKeyWithPIN)
	_, cred := root.pinCard(t)

	for name, roots := range map[string][]*x509.Certificate{
		"alone": {nil}, "after a root": {root.cert, nil},
	} {
		book.file(roots...)
		_, err := mgr.EnrollFactor(t.Context(), ruleTenant, ruleUser, cred)
		assert.ErrorIs(t, err, errNilMakerRoot, name)
	}
	book.file(root.cert)
	enrollRule(t, mgr, ruleTenant, cred)
}

func TestFactorRule_EachTypeUnderEachValue(t *testing.T) {
	root := newMaker(t)
	stranger := newMaker(t)
	withEvidence := func(cred VaultCredential, e *keyuse.Evidence) VaultCredential {
		cred.Attestation = e
		return cred
	}
	key := func(typ FactorType) VaultCredential { return newECHolder(t).enrollCred(t, typ) }
	pinHolder, pinPIV := root.pinCard(t)
	openPIV := func(t *testing.T, f VaultFactorInfo) VaultCredential { return openWith(t, pinHolder, f) }
	openPasskey := func(t *testing.T, _ VaultFactorInfo) VaultCredential { return passkey(t, "cred-1", 7) }
	_, strangerPIV := stranger.pinCard(t)
	noPIN := key(FactorPIV)
	noPIN.Attestation = root.attest(t, noPIN.PublicKey, pivcert.PINPolicyNever)
	otherKey := key(FactorPIV)
	otherKey.Attestation = pinPIV.Attestation
	certificate := key(FactorCertificate)
	tpm := key(FactorTPM)

	for name, tc := range map[string]struct {
		cred     VaultCredential
		recorded bool
		passes   bool
		// open returns what unlocks with the factor, for one that passes.
		open func(*testing.T, VaultFactorInfo) VaultCredential
	}{
		"passphrase":                             {cred: pass(t, ruleUser)},
		"passphrase with a card's evidence":      {cred: withEvidence(pass(t, ruleUser), pinPIV.Attestation)},
		"piv that needs its PIN":                 {cred: pinPIV, recorded: true, passes: true, open: openPIV},
		"piv that never asks for a PIN":          {cred: noPIN, recorded: true},
		"piv without evidence":                   {cred: key(FactorPIV)},
		"piv of a maker not filed":               {cred: strangerPIV},
		"piv with another key's evidence":        {cred: otherKey},
		"passkey that verifies its user":         {cred: root.pinPasskey(t, "cred-1", 7), recorded: true, passes: true, open: openPasskey},
		"passkey without evidence":               {cred: passkey(t, "cred-1", 7)},
		"passkey of a maker not filed":           {cred: stranger.pinPasskey(t, "cred-1", 7)},
		"passkey with another credential's":      {cred: withEvidence(passkey(t, "cred-1", 7), root.register(t, "cred-2", testRelyingParty))},
		"passkey registered elsewhere":           {cred: withEvidence(passkey(t, "cred-1", 7), root.register(t, "cred-1", "other.example.com"))},
		"passkey with a card's evidence":         {cred: withEvidence(passkey(t, "cred-1", 7), pinPIV.Attestation)},
		"certificate":                            {cred: certificate},
		"certificate that borrows a card's word": {cred: withEvidence(certificate, root.attest(t, publicKeyOf(t, certificate), pivcert.PINPolicyAlways))},
		"tpm":                                    {cred: tpm},
		"tpm that borrows a card's word":         {cred: withEvidence(tpm, root.attest(t, tpm.PublicKey, pivcert.PINPolicyAlways))},
	} {
		t.Run(name, func(t *testing.T) {
			newRuled := func(rule FactorRule) *TenantPasswordStoreManager {
				mgr, book, _ := ruleFixture(t)
				book.file(root.cert)
				book.set(ruleTenant, rule)
				return mgr
			}

			mgr := newRuled(FactorRuleAny)
			res := enrollRule(t, mgr, ruleTenant, tc.cred)
			record := storedKeyUse(t, mgr, res.Factor.ID)
			if !tc.recorded {
				assert.Nil(t, record)
			} else {
				require.NotNil(t, record)
				assert.Equal(t, tc.cred.Attestation.Format, record.Format)
				assert.Equal(t, tc.passes, record.NeedsPIN)
				assert.Equal(t, truststore.Fingerprint(root.cert), record.RootFingerprint)
				assert.WithinDuration(t, time.Now(), record.VerifiedAt, time.Minute)
			}
			addPersonal(t, ruleStore(t, mgr, ruleTenant))

			mgr = newRuled(FactorRuleKeyWithPIN)
			enrolled, err := mgr.EnrollFactor(t.Context(), ruleTenant, ruleUser, tc.cred)
			if tc.passes {
				require.NoError(t, err)
				require.NoError(t, mgr.UnlockUser(t.Context(), ruleTenant, ruleUser, tc.open(t, enrolled.Factor)))
				addPersonal(t, ruleStore(t, mgr, ruleTenant))
				return
			}
			require.ErrorIs(t, err, ErrVaultFactorNotAllowed)
			status, err := mgr.VaultStatus(t.Context(), ruleTenant, ruleUser)
			require.NoError(t, err)
			assert.False(t, status.Initialized, "a refused enrolment writes nothing")
		})
	}
}

// publicKeyOf returns the PKIX DER of the key in cred's certificate.
func publicKeyOf(t *testing.T, cred VaultCredential) []byte {
	t.Helper()
	cert, err := x509.ParseCertificate(cred.Certificate)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	require.NoError(t, err)
	return der
}

func TestFactorRule_EarlierPassphraseOnlyAddsAKey(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	ctx := t.Context()
	earlier := enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
	id := addPersonal(t, ruleStore(t, mgr, ruleTenant))
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	book.set(ruleTenant, FactorRuleKeyWithPIN)

	require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, pass(t, ruleUser)))
	store := ruleStore(t, mgr, ruleTenant)
	requireEntriesRefused(t, store, id, ErrVaultFactorNotAllowed)
	requireNoPersonalListed(t, store)

	status, err := mgr.VaultStatus(ctx, ruleTenant, ruleUser)
	require.NoError(t, err)
	assert.True(t, status.Unlocked)
	count, err := mgr.UserStoreStatus(ctx, ruleTenant, ruleUser)
	require.NoError(t, err)
	assert.Zero(t, count.PasswordCount)

	// Locking works, and so does opening the same narrow session again.
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, pass(t, ruleUser)))

	holder, cred := root.pinCard(t)
	_, err = mgr.EnrollFactor(ctx, ruleTenant, ruleUser, passkey(t, "no-evidence", 9))
	require.ErrorIs(t, err, ErrVaultFactorNotAllowed)
	require.ErrorIs(t, mgr.RemoveFactor(ctx, ruleTenant, ruleUser, earlier.Factor.ID), ErrVaultFactorNotAllowed)

	res := enrollRule(t, mgr, ruleTenant, cred)
	locked, err := mgr.IsUserLocked(ctx, ruleTenant, ruleUser)
	require.NoError(t, err)
	assert.True(t, locked, "the session ends once the key is added")
	requireEntriesRefused(t, store, id, ErrVaultFactorNotAllowed)

	require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, holder, res.Factor)))
	got, err := ruleStore(t, mgr, ruleTenant).Get(id)
	require.NoError(t, err)
	assert.Equal(t, "personal-entry", got.Name)

	// The passphrase that no longer passes can go.
	require.NoError(t, mgr.RemoveFactor(ctx, ruleTenant, ruleUser, earlier.Factor.ID))
}

func TestFactorRule_RecoveryCodeOnlyAddsAKey(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	ctx := t.Context()
	first := enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
	id := addPersonal(t, ruleStore(t, mgr, ruleTenant))
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	book.set(ruleTenant, FactorRuleKeyWithPIN)

	_, err := mgr.RecoverVault(ctx, ruleTenant, ruleUser, []byte(first.RecoveryCode), pass(t, ruleUser))
	require.ErrorIs(t, err, ErrVaultFactorNotAllowed)

	// The refusal did not use the code up.
	holder, cred := root.pinCard(t)
	res, err := mgr.RecoverVault(ctx, ruleTenant, ruleUser, []byte(first.RecoveryCode), cred)
	require.NoError(t, err)
	assert.NotEmpty(t, res.RecoveryCode)
	assert.NotEqual(t, first.RecoveryCode, res.RecoveryCode)

	locked, err := mgr.IsUserLocked(ctx, ruleTenant, ruleUser)
	require.NoError(t, err)
	assert.True(t, locked, "recovery adds the key and opens nothing")

	require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, holder, res.Factor)))
	_, err = ruleStore(t, mgr, ruleTenant).Get(id)
	require.NoError(t, err)

	// A recovery ends the session that is open as well.
	_, second := root.pinCard(t)
	_, err = mgr.RecoverVault(ctx, ruleTenant, ruleUser, []byte(res.RecoveryCode), second)
	require.NoError(t, err)
	locked, err = mgr.IsUserLocked(ctx, ruleTenant, ruleUser)
	require.NoError(t, err)
	assert.True(t, locked)
}

func TestFactorRule_OpenSessionFollowsTheRule(t *testing.T) {
	mgr, book, _ := ruleFixture(t)
	enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
	// The store is resolved once: the rule is read at each call on it.
	store := ruleStore(t, mgr, ruleTenant)
	id := addPersonal(t, store)

	book.set(ruleTenant, FactorRuleKeyWithPIN)
	requireEntriesRefused(t, store, id, ErrVaultFactorNotAllowed)
	requireNoPersonalListed(t, store)

	book.set(ruleTenant, FactorRuleAny)
	_, err := store.Get(id)
	require.NoError(t, err)
}

func TestFactorRule_RotationIsRefused(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	ctx := t.Context()
	earlier := enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
	holder, cred := root.pinCard(t)
	key := enrollRule(t, mgr, ruleTenant, cred)
	book.set(ruleTenant, FactorRuleKeyWithPIN)

	next := pass(t, "another-user")
	_, err := mgr.RotateFactor(ctx, ruleTenant, ruleUser, earlier.Factor.ID, next)
	require.ErrorIs(t, err, ErrVaultFactorNotAllowed, "in a session that only adds a key")

	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, holder, key.Factor)))
	_, err = mgr.RotateFactor(ctx, ruleTenant, ruleUser, earlier.Factor.ID, next)
	require.ErrorIs(t, err, ErrVaultFactorNotAllowed, "in a session a key opened")
	_, err = mgr.RotateFactor(ctx, ruleTenant, ruleUser, key.Factor.ID, newECHolder(t).enrollCred(t, FactorPIV))
	require.ErrorIs(t, err, ErrVaultFactorNotAllowed, "to a key without evidence")

	// A key that passes replaces one that passes, and the session goes on.
	_, replacement := root.pinCard(t)
	rotated, err := mgr.RotateFactor(ctx, ruleTenant, ruleUser, key.Factor.ID, replacement)
	require.NoError(t, err)
	require.NotNil(t, storedKeyUse(t, mgr, rotated.Factor.ID))
	addPersonal(t, ruleStore(t, mgr, ruleTenant))
}

func TestFactorRule_LastPassingFactorStays(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	ctx := t.Context()
	holder, cred := root.pinCard(t)
	key := enrollRule(t, mgr, ruleTenant, cred)
	enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, holder, key.Factor)))
	book.set(ruleTenant, FactorRuleKeyWithPIN)

	require.ErrorIs(t, mgr.RemoveFactor(ctx, ruleTenant, ruleUser, key.Factor.ID), ErrVaultLastFactor)

	enrollRule(t, mgr, ruleTenant, root.pinPasskey(t, "cred-1", 7))
	require.NoError(t, mgr.RemoveFactor(ctx, ruleTenant, ruleUser, key.Factor.ID))
}

func TestFactorRule_WithdrawnRootNoLongerPasses(t *testing.T) {
	mgr, book, root := ruleFixture(t)
	ctx := t.Context()
	book.set(ruleTenant, FactorRuleKeyWithPIN)
	holder, cred := root.pinCard(t)
	res := enrollRule(t, mgr, ruleTenant, cred)
	require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, holder, res.Factor)))
	store := ruleStore(t, mgr, ruleTenant)
	id := addPersonal(t, store)

	book.file(newMaker(t).cert)
	requireEntriesRefused(t, store, id, ErrVaultFactorNotAllowed)
	require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
	require.NoError(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, holder, res.Factor)))
	requireEntriesRefused(t, ruleStore(t, mgr, ruleTenant), id, ErrVaultFactorNotAllowed)

	book.file(root.cert)
	_, err := ruleStore(t, mgr, ruleTenant).Get(id)
	require.NoError(t, err)
}

func TestFactorRule_UnreadableRuleRefuses(t *testing.T) {
	errRoots := errors.New("trust-root store is down")
	for name, tc := range map[string]struct {
		breakIt func(*ruleBook)
		want    error
	}{
		"the function fails":   {func(b *ruleBook) { b.fail(errRuleStore) }, errRuleStore},
		"an unknown value":     {func(b *ruleBook) { b.set(ruleTenant, "key_with_pin_and_touch") }, errUnknownFactorRule},
		"an empty value":       {func(b *ruleBook) { b.set(ruleTenant, "") }, errUnknownFactorRule},
		"the roots are unread": {func(b *ruleBook) { b.set(ruleTenant, FactorRuleKeyWithPIN); b.failRoots(errRoots) }, errRoots},
	} {
		t.Run(name, func(t *testing.T) {
			mgr, book, root := ruleFixture(t)
			ctx := t.Context()
			holder, cred := root.pinCard(t)
			res := enrollRule(t, mgr, ruleTenant, cred)
			store := ruleStore(t, mgr, ruleTenant)
			id := addPersonal(t, store)
			tc.breakIt(book)

			requireEntriesRefused(t, store, id, tc.want)
			_, err := store.List()
			require.ErrorIs(t, err, tc.want)
			_, err = store.(*ScopedStore).ListFolders()
			require.ErrorIs(t, err, tc.want)

			_, second := root.pinCard(t)
			_, err = mgr.EnrollFactor(ctx, ruleTenant, ruleUser, second)
			require.ErrorIs(t, err, tc.want)
			_, err = mgr.RotateFactor(ctx, ruleTenant, ruleUser, res.Factor.ID, second)
			require.ErrorIs(t, err, tc.want)
			require.ErrorIs(t, mgr.RemoveFactor(ctx, ruleTenant, ruleUser, res.Factor.ID), tc.want)
			_, err = mgr.RecoverVault(ctx, ruleTenant, ruleUser, []byte(res.RecoveryCode), second)
			require.ErrorIs(t, err, tc.want)
			_, err = mgr.EnrollFactor(ctx, ruleTenant, "bob", second)
			require.ErrorIs(t, err, tc.want, "a first enrolment")

			require.NoError(t, mgr.LockUser(ruleTenant, ruleUser))
			require.ErrorIs(t, mgr.UnlockUser(ctx, ruleTenant, ruleUser, openWith(t, holder, res.Factor)), tc.want)
			locked, err := mgr.IsUserLocked(ctx, ruleTenant, ruleUser)
			require.NoError(t, err)
			assert.True(t, locked)
		})
	}
}

func TestFactorRule_OneTenantDoesNotTouchAnother(t *testing.T) {
	mgr, book, _ := ruleFixture(t)
	const other = "tenant-b"
	enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
	enrollRule(t, mgr, other, pass(t, ruleUser))
	id := addPersonal(t, ruleStore(t, mgr, ruleTenant))
	otherID := addPersonal(t, ruleStore(t, mgr, other))

	book.set(ruleTenant, FactorRuleKeyWithPIN)
	requireEntriesRefused(t, ruleStore(t, mgr, ruleTenant), id, ErrVaultFactorNotAllowed)
	_, err := ruleStore(t, mgr, other).Get(otherID)
	require.NoError(t, err)
	require.NoError(t, mgr.LockUser(other, ruleUser))
	require.NoError(t, mgr.UnlockUser(t.Context(), other, ruleUser, pass(t, ruleUser)))
	addPersonalNamed(t, ruleStore(t, mgr, other), "second-entry")
}

// openWith returns the credential holder unlocks its factor with.
func openWith(t *testing.T, holder *keyHolder, factor VaultFactorInfo) VaultCredential {
	t.Helper()
	cred, err := holder.unlockCred(t, factor)
	require.NoError(t, err)
	return cred
}

func addPersonalNamed(t *testing.T, store Store, name string) {
	t.Helper()
	require.NoError(t, store.Add(entry(name, false)))
}

func TestFactorRule_SharedEntriesAreNotCovered(t *testing.T) {
	mgr, book, _ := ruleFixture(t)
	enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
	store := ruleStore(t, mgr, ruleTenant)
	addPersonal(t, store)
	book.set(ruleTenant, FactorRuleKeyWithPIN)

	shared := entry("shared-entry", true)
	require.NoError(t, store.Add(shared))
	got, err := store.Get(shared.ID)
	require.NoError(t, err)
	assert.Equal(t, "shared-entry", got.Name)
	listed, err := store.List()
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, shared.ID, listed[0].ID)
	require.NoError(t, store.Update(got))

	// A rule nobody can read does not close the shared entries either.
	book.fail(errRuleStore)
	listed, err = store.(*ScopedStore).ListByScope(ScopeShared)
	require.NoError(t, err)
	assert.Len(t, listed, 1)
	book.fail(nil)
	require.NoError(t, store.Delete(shared.ID))
}

func TestFactorRule_WithoutAFunctionAnyFactorPasses(t *testing.T) {
	mgr, _ := newTestManager(t)
	WithVaultFactorRule(nil)(mgr)
	enrollRule(t, mgr, ruleTenant, pass(t, ruleUser))
	addPersonal(t, ruleStore(t, mgr, ruleTenant))
}

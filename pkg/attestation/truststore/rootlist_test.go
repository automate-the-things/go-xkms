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

package truststore

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// testListAuthority is a root-list authority: its certificate and key.
type testListAuthority struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newTestListAuthority(t *testing.T, name string) testListAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return newTestListAuthorityOf(t, name, key)
}

// newTestListAuthorityOf is the authority whose key is key.
func newTestListAuthorityOf(t *testing.T, name string, key crypto.Signer) testListAuthority {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return testListAuthority{cert: cert, key: key}
}

func (a testListAuthority) authority(purpose CertPurpose) RootListAuthority {
	return RootListAuthority{Purpose: purpose, Certificate: a.cert}
}

// payload marshals a list of roots for purpose at sequence.
func rootListPayload(t *testing.T, purpose CertPurpose, sequence uint64, roots ...*x509.Certificate) []byte {
	t.Helper()
	list := RootList{Purpose: purpose, Sequence: sequence, IssuedAt: time.Now().UTC()}
	for _, root := range roots {
		list.Roots = append(list.Roots, root.Raw)
	}
	payload, err := json.Marshal(list)
	require.NoError(t, err)
	return payload
}

// sign returns the envelope of payload signed by the authority.
func (a testListAuthority) sign(t *testing.T, payload []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(dsse.PAE(RootListPayloadType, payload))
	sig, err := a.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	env := dsse.Envelope{
		PayloadType: RootListPayloadType,
		Payload:     payload,
		Signatures:  []dsse.Signature{{KeyID: Fingerprint(a.cert), Sig: sig}},
	}
	out, err := json.Marshal(env)
	require.NoError(t, err)
	return out
}

func (a testListAuthority) signedList(t *testing.T, purpose CertPurpose, sequence uint64, roots ...*x509.Certificate) []byte {
	t.Helper()
	return a.sign(t, rootListPayload(t, purpose, sequence, roots...))
}

func fingerprints(certs []*x509.Certificate) []string {
	out := make([]string, 0, len(certs))
	for _, cert := range certs {
		out = append(out, Fingerprint(cert))
	}
	return out
}

func TestApplyRootList_NewerListReplacesRootsInOneStep(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "TPM list authority")

	added := generateTestCert(t, "Added one by one")
	other := generateTestCert(t, "Other purpose")
	require.NoError(t, store.Add(ctx, added, purposeOpts(PurposeTPMManufacturer)))
	require.NoError(t, store.Add(ctx, other, purposeOpts(PurposeUserCA)))

	rootA := generateTestCert(t, "Root A")
	rootB := generateTestCert(t, "Root B")
	pos, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, rootA, rootB))
	require.NoError(t, err)
	assert.Equal(t, PurposeTPMManufacturer, pos.Purpose)
	assert.Equal(t, uint64(1), pos.Sequence)
	assert.Equal(t, Fingerprint(auth.cert), pos.Authority)
	assert.Len(t, pos.Digest, 64)

	got, err := store.CertificatesByPurpose(PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{Fingerprint(rootA), Fingerprint(rootB)}, fingerprints(got))

	// Another purpose's roots are untouched.
	userCAs, err := store.CertificatesByPurpose(PurposeUserCA)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(other)}, fingerprints(userCAs))

	// A newer list replaces the whole set: rootA is dropped.
	rootC := generateTestCert(t, "Root C")
	pos, err = store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 2, rootB, rootC))
	require.NoError(t, err)
	assert.Equal(t, uint64(2), pos.Sequence)
	got, err = store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{Fingerprint(rootB), Fingerprint(rootC)}, fingerprints(got))

	// The replaced roots are reported withdrawn; the carried ones are not.
	removed, err := store.RemovedFingerprints()
	require.NoError(t, err)
	assert.Contains(t, removed, Fingerprint(added))
	assert.Contains(t, removed, Fingerprint(rootA))
	assert.NotContains(t, removed, Fingerprint(rootB))
	assert.NotContains(t, removed, Fingerprint(rootC))
	assert.NotContains(t, removed, Fingerprint(other))

	held, ok, err := store.RootListPosition(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, pos, held)
	positions, err := store.RootListPositions()
	require.NoError(t, err)
	assert.Equal(t, []RootListPosition{pos}, positions)
}

func TestApplyRootList_ReaddedRootLeavesWithdrawal(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Root")
	a := auth.authority(PurposeTPMManufacturer)

	_, err := store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 1, root))
	require.NoError(t, err)
	_, err = store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 2))
	require.NoError(t, err)
	removed, err := store.RemovedFingerprints()
	require.NoError(t, err)
	assert.Contains(t, removed, Fingerprint(root))

	_, err = store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 3, root))
	require.NoError(t, err)
	removed, err = store.RemovedFingerprints()
	require.NoError(t, err)
	assert.NotContains(t, removed, Fingerprint(root))
}

// PlatformRootSnapshot takes the positions and the list withdrawals from
// one read of the list records: the snapshot names the list whose
// withdrawals it carries, beside the roots removed or quarantined one by
// one.
func TestPlatformRootSnapshot_PositionsMatchWithdrawals(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	a := auth.authority(PurposeTPMManufacturer)
	root := generateTestCert(t, "Root")
	removed := generateTestCert(t, "Removed")
	quarantined := generateTestCert(t, "Quarantined")
	require.NoError(t, store.Add(ctx, removed, purposeOpts(PurposeUserCA)))
	require.NoError(t, store.Delete(ctx, Fingerprint(removed)))
	require.NoError(t, store.Add(ctx, quarantined, purposeOpts(PurposeSynced)))

	_, err := store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 1, root))
	require.NoError(t, err)
	pos, err := store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 2))
	require.NoError(t, err)
	snap, err := store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []RootListPosition{pos}, snap.Positions)
	assert.ElementsMatch(t, []string{Fingerprint(root), Fingerprint(removed)}, snap.Removed)
	assert.Equal(t, []string{Fingerprint(quarantined)}, snap.Quarantined)

	// A newer list restores the root: the snapshot reports that list and
	// no longer withdraws it.
	pos, err = store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 3, root))
	require.NoError(t, err)
	snap, err = store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []RootListPosition{pos}, snap.Positions)
	assert.Equal(t, []string{Fingerprint(removed)}, snap.Removed)

	require.NoError(t, store.Close())
	_, err = store.platformRootSnapshot(context.Background())
	require.ErrorIs(t, err, ErrStoreClosed)
}

// Administration reads the effective root set: a purpose a signed list
// replaced lists and finds the list's roots and not the ones added one by
// one, and a change to a list-managed root is refused rather than leaving
// the list's root anchoring verification (#3105).
func TestRootListAdministration_ReflectsTheEffectiveSet(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	a := auth.authority(PurposeTPMManufacturer)

	superseded := generateTestCert(t, "Added one by one")
	both := generateTestCert(t, "In both stores")
	other := generateTestCert(t, "Other purpose")
	listed := generateTestCert(t, "Listed only")
	require.NoError(t, store.Add(ctx, superseded, purposeOpts(PurposeTPMManufacturer)))
	require.NoError(t, store.Add(ctx, both, purposeOpts(PurposeUserCA)))
	require.NoError(t, store.Add(ctx, other, purposeOpts(PurposeUserCA)))
	pos, err := store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 1, listed, both))
	require.NoError(t, err)
	held, ok, err := store.RootListPosition(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, pos, held)

	_, metas, err := store.List(ctx)
	require.NoError(t, err)
	byPurpose := map[string][]CertPurpose{}
	for _, meta := range metas {
		byPurpose[meta.Fingerprint] = append(byPurpose[meta.Fingerprint], meta.Purpose)
		if meta.Purpose == PurposeTPMManufacturer {
			assert.Equal(t, sourceRootList, meta.Source)
		}
	}
	assert.Equal(t, []CertPurpose{PurposeTPMManufacturer}, byPurpose[Fingerprint(listed)])
	assert.ElementsMatch(t, []CertPurpose{PurposeUserCA, PurposeTPMManufacturer}, byPurpose[Fingerprint(both)])
	assert.Equal(t, []CertPurpose{PurposeUserCA}, byPurpose[Fingerprint(other)])
	assert.NotContains(t, byPurpose, Fingerprint(superseded), "a superseded root is listed as current")

	cert, meta, err := store.Get(ctx, Fingerprint(listed))
	require.NoError(t, err, "a root only a list introduced is found")
	assert.Equal(t, Fingerprint(listed), Fingerprint(cert))
	assert.Equal(t, PurposeTPMManufacturer, meta.Purpose)
	assert.Equal(t, sourceRootList, meta.Source)
	_, _, err = store.Get(ctx, Fingerprint(superseded))
	require.ErrorIs(t, err, ErrCertificateNotFound)

	// A root held one by one beside a list keeps the list's grant when its
	// own is removed: see
	// TestRootList_ListCarriedRootRemovalWithdrawsTheIndividualGrantOnly.
	for name, fp := range map[string]string{"listed": Fingerprint(listed), "superseded": Fingerprint(superseded)} {
		require.ErrorIs(t, store.Delete(ctx, fp), errRootListManaged, "remove %s", name)
	}
	_, err = store.SetPurpose(ctx, Fingerprint(other), PurposeTPMManufacturer)
	require.ErrorIs(t, err, errRootListManaged, "a move into a list-managed purpose")

	// The refused root still anchors, and nothing was withdrawn.
	anchors, err := store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{Fingerprint(listed), Fingerprint(both)}, fingerprints(anchors))
	removed, err := store.RemovedFingerprints()
	require.NoError(t, err)
	assert.NotContains(t, removed, Fingerprint(both))

	// A quarantine is never refused: the listed root stops anchoring.
	for name, fp := range map[string]string{"listed": Fingerprint(listed), "superseded": Fingerprint(superseded)} {
		_, err = store.SetPurpose(ctx, fp, PurposeSynced)
		require.NoError(t, err, "quarantine %s", name)
	}
	anchors, err = store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(both)}, fingerprints(anchors))

	// A root no list manages is still removed and quarantined as before.
	_, err = store.SetPurpose(ctx, Fingerprint(other), PurposeSynced)
	require.NoError(t, err)
	require.NoError(t, store.Delete(ctx, Fingerprint(other)))
}

func TestApplyRootList_OlderOrSameListRefused(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	a := auth.authority(PurposeTPMManufacturer)
	held := generateTestCert(t, "Held")

	_, err := store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 5, held))
	require.NoError(t, err)

	for _, seq := range []uint64{4, 5} {
		_, err = store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, seq, generateTestCert(t, "Stale")))
		require.ErrorIs(t, err, ErrRootListStale, "sequence %d", seq)
	}
	got, err := store.CertificatesByPurpose(PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(held)}, fingerprints(got))
	pos, _, err := store.RootListPosition(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Equal(t, uint64(5), pos.Sequence)
}

func TestApplyRootList_UnsignedListRefused(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	env, err := json.Marshal(dsse.Envelope{
		PayloadType: RootListPayloadType,
		Payload:     rootListPayload(t, PurposeTPMManufacturer, 1, generateTestCert(t, "Root")),
	})
	require.NoError(t, err)

	_, err = store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), env)
	require.ErrorIs(t, err, ErrRootListUnsigned)
	assertNoList(t, store, PurposeTPMManufacturer)
}

func TestApplyRootList_OtherAuthorityRefused(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	configured := newTestListAuthority(t, "configured")
	other := newTestListAuthority(t, "other")
	root := generateTestCert(t, "Root")

	t.Run("signed by another key", func(t *testing.T) {
		_, err := store.ApplyRootList(ctx, configured.authority(PurposeTPMManufacturer), other.signedList(t, PurposeTPMManufacturer, 1, root))
		require.ErrorIs(t, err, ErrRootListAuthority)
	})
	t.Run("another key claiming the configured key id", func(t *testing.T) {
		var env dsse.Envelope
		require.NoError(t, json.Unmarshal(other.signedList(t, PurposeTPMManufacturer, 1, root), &env))
		env.Signatures[0].KeyID = Fingerprint(configured.cert)
		forged, err := json.Marshal(env)
		require.NoError(t, err)
		_, err = store.ApplyRootList(ctx, configured.authority(PurposeTPMManufacturer), forged)
		require.ErrorIs(t, err, ErrRootListAuthority)
	})
	t.Run("payload altered after signing", func(t *testing.T) {
		var env dsse.Envelope
		require.NoError(t, json.Unmarshal(configured.signedList(t, PurposeTPMManufacturer, 1, root), &env))
		env.Payload = rootListPayload(t, PurposeTPMManufacturer, 1, generateTestCert(t, "Swapped"))
		tampered, err := json.Marshal(env)
		require.NoError(t, err)
		_, err = store.ApplyRootList(ctx, configured.authority(PurposeTPMManufacturer), tampered)
		require.ErrorIs(t, err, ErrRootListAuthority)
	})
	t.Run("list for a purpose the authority does not issue", func(t *testing.T) {
		_, err := store.ApplyRootList(ctx, configured.authority(PurposeTPMManufacturer), configured.signedList(t, PurposeImageSigner, 1, root))
		require.ErrorIs(t, err, ErrRootListAuthority)
	})
	t.Run("no authority certificate", func(t *testing.T) {
		_, err := store.ApplyRootList(ctx, RootListAuthority{Purpose: PurposeTPMManufacturer}, configured.signedList(t, PurposeTPMManufacturer, 1, root))
		require.ErrorIs(t, err, ErrRootListAuthority)
	})
	assertNoList(t, store, PurposeTPMManufacturer)
	assertNoList(t, store, PurposeImageSigner)
}

func TestApplyRootList_InvalidListRefused(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	a := auth.authority(PurposeTPMManufacturer)

	leaf := newTestListAuthority(t, "not a CA").cert
	notCA, err := json.Marshal(RootList{Purpose: PurposeTPMManufacturer, Sequence: 1, Roots: [][]byte{leaf.Raw}})
	require.NoError(t, err)
	badDER, err := json.Marshal(RootList{Purpose: PurposeTPMManufacturer, Sequence: 1, Roots: [][]byte{[]byte("junk")}})
	require.NoError(t, err)

	cases := map[string][]byte{
		"not json":         []byte("{"),
		"sequence zero":    auth.signedList(t, PurposeTPMManufacturer, 0, generateTestCert(t, "Root")),
		"root not a CA":    auth.sign(t, notCA),
		"root not parsing": auth.sign(t, badDER),
		"payload not json": auth.sign(t, []byte("not json")),
	}
	for name, signed := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := store.ApplyRootList(ctx, a, signed)
			require.ErrorIs(t, err, ErrRootListInvalid)
		})
	}

	t.Run("wrong payload type", func(t *testing.T) {
		var env dsse.Envelope
		require.NoError(t, json.Unmarshal(auth.signedList(t, PurposeTPMManufacturer, 1), &env))
		env.PayloadType = "application/json"
		out, err := json.Marshal(env)
		require.NoError(t, err)
		_, err = store.ApplyRootList(ctx, a, out)
		require.ErrorIs(t, err, ErrRootListInvalid)
	})
	t.Run("quarantine purpose", func(t *testing.T) {
		_, err := store.ApplyRootList(ctx, auth.authority(PurposeSynced), auth.signedList(t, PurposeSynced, 1))
		require.ErrorIs(t, err, ErrNotAnchorPurpose)
	})
	assertNoList(t, store, PurposeTPMManufacturer)
}

// TestVerifyRootList_ThroughDSSE pins that a list is verified with the
// algorithm it names, and only a list that names none with the key's own.
func TestVerifyRootList_ThroughDSSE(t *testing.T) {
	auth := newTestListAuthority(t, "authority")
	a := auth.authority(PurposeTPMManufacturer)
	root := generateTestCert(t, "Root")
	es256 := cryptoagility.Name(types.SigECDSAWithSHA256)
	es384 := cryptoagility.Name(types.SigECDSAWithSHA384)
	naming := func(name cryptoagility.Name) []byte {
		payload, err := json.Marshal(RootList{Purpose: PurposeTPMManufacturer, Sequence: 1, Roots: [][]byte{root.Raw}, SignatureAlgorithm: name})
		require.NoError(t, err)
		return payload
	}
	signedBy := func(name cryptoagility.Name, keyID string) []byte {
		signer, err := dsse.NewSigner(auth.key, dsse.SignOptions{Algorithm: name, KeyID: keyID, Use: cryptoagility.UseSignedDocument})
		require.NoError(t, err)
		env, err := signer.Sign(RootListPayloadType, naming(name))
		require.NoError(t, err)
		out, err := json.Marshal(env)
		require.NoError(t, err)
		return out
	}
	id := Fingerprint(auth.cert)

	for name, signed := range map[string][]byte{
		"the key's own algorithm":            signedBy(es256, id),
		"another algorithm the key fits":     signedBy(es384, id),
		"no algorithm, the key's own signed": auth.sign(t, naming("")),
	} {
		t.Run(name, func(t *testing.T) {
			list, err := verifyRootList(a, signed)
			require.NoError(t, err)
			assert.Equal(t, []string{Fingerprint(root)}, fingerprints(list.roots))
			assert.Equal(t, id, list.position.Authority)
		})
	}
	for name, signed := range map[string][]byte{
		"signed with another algorithm than it names": auth.sign(t, naming(es384)),
		"names an algorithm of another key type":      auth.sign(t, naming(cryptoagility.Name(types.SigEd25519))),
		"names an unknown algorithm":                  auth.sign(t, naming("ML-DSA-60")),
		"keyid of another certificate":                signedBy(es256, Fingerprint(root)),
		"no keyid":                                    signedBy(es256, ""),
	} {
		t.Run(name, func(t *testing.T) {
			list, err := verifyRootList(a, signed)
			require.ErrorIs(t, err, ErrRootListAuthority)
			assert.Nil(t, list)
		})
	}
}

// TestApplyRootList_PolicyRefusesSignature checks that a list whose signature
// the operator's or the tenant's policy refuses changes nothing: neither the
// roots nor the position.
func TestVerifyRootList_MLDSA65Authority(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	auth := newTestListAuthorityOf(t, "authority", key)
	root := generateTestCert(t, "Root")
	signed := func(name cryptoagility.Name) []byte {
		payload, err := json.Marshal(RootList{Purpose: PurposeTPMManufacturer, Sequence: 1, Roots: [][]byte{root.Raw}, SignatureAlgorithm: name})
		require.NoError(t, err)
		sig, err := key.Sign(rand.Reader, dsse.PAE(RootListPayloadType, payload), crypto.Hash(0))
		require.NoError(t, err)
		out, err := json.Marshal(dsse.Envelope{
			PayloadType: RootListPayloadType,
			Payload:     payload,
			Signatures:  []dsse.Signature{{KeyID: Fingerprint(auth.cert), Sig: sig}},
		})
		require.NoError(t, err)
		return out
	}

	list, err := verifyRootList(auth.authority(PurposeTPMManufacturer), signed(cryptoagility.Name(types.QuantumAlgorithmMLDSA65)))
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(root)}, fingerprints(list.roots))

	list, err = verifyRootList(auth.authority(PurposeTPMManufacturer), signed(""))
	require.ErrorIs(t, err, ErrRootListAuthority)
	require.ErrorIs(t, err, dsse.ErrAlgorithm, "no list by an ML-DSA key goes without a name")
	assert.Nil(t, list)
}

func TestVerifyRootList_UnsupportedAuthorityKey(t *testing.T) {
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	exchange, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer := newTestListAuthority(t, "authority")
	payload, err := json.Marshal(RootList{Purpose: PurposeTPMManufacturer, Sequence: 1, SignatureAlgorithm: cryptoagility.Name(types.SigECDSAWithSHA256)})
	require.NoError(t, err)

	for want, publicKey := range map[string]crypto.PublicKey{
		"unsupported authority curve P-224":         p224.Public(),
		"unsupported authority key *ecdh.PublicKey": exchange.Public(),
	} {
		t.Run(want, func(t *testing.T) {
			authority := signer.authority(PurposeTPMManufacturer)
			authority.Certificate = &x509.Certificate{Raw: signer.cert.Raw, PublicKey: publicKey}
			_, err := verifyRootList(authority, signer.sign(t, payload))
			require.ErrorIs(t, err, ErrRootListAuthority)
			require.ErrorContains(t, err, want)
		})
	}
}

func TestApplyRootList_PolicyRefusesSignature(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	allows := func(name cryptoagility.Name) *cryptoagility.Policy {
		return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
			Use: cryptoagility.UseSignedDocument, Allowed: []cryptoagility.Name{name},
		}}}
	}
	permits := allows(cryptoagility.Name(types.SigECDSAWithSHA256))
	refuses := allows(cryptoagility.Name(types.SigECDSAWithSHA384))
	under := func(operator, tenant *cryptoagility.Policy) RootListAuthority {
		a := auth.authority(PurposeTPMManufacturer)
		a.Operator, a.Tenant = operator, tenant
		return a
	}

	held := generateTestCert(t, "Held")
	pos, err := store.ApplyRootList(ctx, under(permits, permits), auth.signedList(t, PurposeTPMManufacturer, 1, held))
	require.NoError(t, err)

	newer := auth.signedList(t, PurposeTPMManufacturer, 2, generateTestCert(t, "Newer"))
	for name, a := range map[string]RootListAuthority{
		"operator": under(refuses, permits),
		"tenant":   under(permits, refuses),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := store.ApplyRootList(ctx, a, newer)
			require.ErrorIs(t, err, ErrRootListAuthority)
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)

			roots, err := store.CertificatesByPurpose(PurposeTPMManufacturer)
			require.NoError(t, err)
			assert.Equal(t, []string{Fingerprint(held)}, fingerprints(roots))
			got, ok, err := store.RootListPosition(ctx, PurposeTPMManufacturer)
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, pos, got)
		})
	}

	pos, err = store.ApplyRootList(ctx, under(permits, nil), newer)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), pos.Sequence, "the refusals left the sequence free")
}

func TestApplyRootList_ClosedStore(t *testing.T) {
	store := newTestDAOTrustStore(t)
	auth := newTestListAuthority(t, "authority")
	require.NoError(t, store.Close())
	_, err := store.ApplyRootList(context.Background(), auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1))
	require.ErrorIs(t, err, ErrStoreClosed)
	_, err = store.RootListPositions()
	require.ErrorIs(t, err, ErrStoreClosed)
	_, _, err = store.RootListPosition(context.Background(), PurposeTPMManufacturer)
	require.ErrorIs(t, err, ErrStoreClosed)
}

// Concurrent applies of the same sequence: exactly one wins, the rest are
// stale, and the roots are those of one list, never a mix.
func TestApplyRootList_ConcurrentAppliesOneWins(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	a := auth.authority(PurposeTPMManufacturer)

	const writers = 8
	lists := make([][]byte, writers)
	rootsOf := make(map[string][]string, writers)
	for i := range lists {
		r1, r2 := generateTestCert(t, "r1"), generateTestCert(t, "r2")
		lists[i] = auth.signedList(t, PurposeTPMManufacturer, 1, r1, r2)
		rootsOf[Fingerprint(r1)] = []string{Fingerprint(r1), Fingerprint(r2)}
	}
	var wg sync.WaitGroup
	errs := make([]error, writers)
	for i := range lists {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = store.ApplyRootList(ctx, a, lists[i])
		}(i)
	}
	wg.Wait()
	wins := 0
	for _, err := range errs {
		if err == nil {
			wins++
			continue
		}
		require.True(t, errors.Is(err, ErrRootListStale), "unexpected error: %v", err)
	}
	assert.Equal(t, 1, wins)

	got, err := store.CertificatesByPurpose(PurposeTPMManufacturer)
	require.NoError(t, err)
	require.Len(t, got, 2)
	fps := fingerprints(got)
	want, ok := rootsOf[fps[0]]
	if !ok {
		want = rootsOf[fps[1]]
	}
	assert.ElementsMatch(t, want, fps)
}

func assertNoList(t *testing.T, store *DAOStore, purpose CertPurpose) {
	t.Helper()
	_, ok, err := store.RootListPosition(context.Background(), purpose)
	require.NoError(t, err)
	assert.False(t, ok, "no list may be held for %s", purpose)
}

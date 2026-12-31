//go:build integration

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

// Package trustrootlistsync_test drives SPEC row trust-root-list-sync end to
// end, in process like test/integration/trust-roots: signed trust-root lists
// applied to a truststore.DAOStore over an on-disk datastore, held across a
// restart (the store and the datastore closed and opened again on the same
// directory), and read by an attestation appraiser whose platform trust-root
// store is that DAOStore.
package trustrootlistsync_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/file"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// purpose is the purpose whose roots the lists in these tests replace.
const purpose = truststore.PurposeTPMManufacturer

// node is one server's platform trust-root store and the datastore under it.
type node struct {
	store   *truststore.DAOStore
	backend storage.Backend
}

func startNode(t *testing.T, dir string) *node {
	t.Helper()
	backend, err := file.New(dir)
	require.NoError(t, err)
	kv, err := kvadapter.New(backend)
	require.NoError(t, err)
	store, err := truststore.NewDAOStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	n := &node{store: store, backend: backend}
	t.Cleanup(n.stop)
	return n
}

// stop closes the store and the datastore; a second call is a no-op.
func (n *node) stop() {
	if n.backend == nil {
		return
	}
	_ = n.store.Close()
	_ = n.backend.Close()
	n.backend = nil
}

// restart stops n and opens its datastore again on dir.
func restart(t *testing.T, n *node, dir string) *node {
	t.Helper()
	n.stop()
	return startNode(t, dir)
}

// keyPair is a self-signed certificate and its key: a root, or a list
// authority.
type keyPair struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newKeyPair(t *testing.T, cn string, ca bool) keyPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: ca,
		IsCA:                  ca,
	}
	if ca {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return keyPair{cert: cert, key: key}
}

func newRoot(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	return newKeyPair(t, cn, true).cert
}

// listAuthority is an authority that issues signed trust-root lists.
type listAuthority keyPair

func newListAuthority(t *testing.T, cn string) listAuthority {
	t.Helper()
	return listAuthority(newKeyPair(t, cn, false))
}

// configured is the authority as a server configures it for purpose.
func (a listAuthority) configured() truststore.RootListAuthority {
	return truststore.RootListAuthority{Purpose: purpose, Certificate: a.cert}
}

func listPayload(t *testing.T, sequence uint64, roots ...*x509.Certificate) []byte {
	t.Helper()
	list := truststore.RootList{Purpose: purpose, Sequence: sequence, IssuedAt: time.Now().UTC()}
	for _, root := range roots {
		list.Roots = append(list.Roots, root.Raw)
	}
	payload, err := json.Marshal(list)
	require.NoError(t, err)
	return payload
}

func envelope(t *testing.T, payload []byte, sigs ...dsse.Signature) []byte {
	t.Helper()
	out, err := json.Marshal(dsse.Envelope{
		PayloadType: truststore.RootListPayloadType, Payload: payload, Signatures: sigs,
	})
	require.NoError(t, err)
	return out
}

// signed is the DSSE envelope of a list of roots at sequence, signed by a.
func (a listAuthority) signed(t *testing.T, sequence uint64, roots ...*x509.Certificate) []byte {
	t.Helper()
	payload := listPayload(t, sequence, roots...)
	digest := sha256.Sum256(dsse.PAE(truststore.RootListPayloadType, payload))
	sig, err := a.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	return envelope(t, payload, dsse.Signature{KeyID: truststore.Fingerprint(a.cert), Sig: sig})
}

func fingerprints(certs []*x509.Certificate) []string {
	out := make([]string, 0, len(certs))
	for _, cert := range certs {
		out = append(out, truststore.Fingerprint(cert))
	}
	return out
}

// assertHeld checks the purpose's roots and the list position n holds.
func assertHeld(t *testing.T, n *node, want truststore.RootListPosition, roots ...*x509.Certificate) {
	t.Helper()
	got, err := n.store.Anchors(context.Background(), purpose)
	require.NoError(t, err)
	assert.ElementsMatch(t, fingerprints(roots), fingerprints(got), "the purpose's roots")
	pos, ok, err := n.store.RootListPosition(context.Background(), purpose)
	require.NoError(t, err)
	require.True(t, ok, "a list position is held")
	assert.Equal(t, want, pos, "the held list position")
}

// A newer signed list replaces the purpose's roots in one step, and the
// list position it records survives a restart, where an older or equal
// list is still refused.
func TestTrustRootListSync_NewerListReplacesRootsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	n := startNode(t, dir)
	ctx := context.Background()
	auth := newListAuthority(t, "TPM list authority")

	added := newRoot(t, "Added one by one")
	otherPurpose := newRoot(t, "Other purpose")
	require.NoError(t, n.store.Add(ctx, added, &truststore.AddCertificateOptions{Purpose: purpose}))
	require.NoError(t, n.store.Add(ctx, otherPurpose, &truststore.AddCertificateOptions{Purpose: truststore.PurposeUserCA}))

	rootA, rootB, rootC := newRoot(t, "Root A"), newRoot(t, "Root B"), newRoot(t, "Root C")
	first, err := n.store.ApplyRootList(ctx, auth.configured(), auth.signed(t, 1, rootA, rootB))
	require.NoError(t, err)
	assert.Equal(t, purpose, first.Purpose)
	assert.Equal(t, uint64(1), first.Sequence)
	assert.Equal(t, truststore.Fingerprint(auth.cert), first.Authority)
	assertHeld(t, n, first, rootA, rootB)

	second, err := n.store.ApplyRootList(ctx, auth.configured(), auth.signed(t, 2, rootB, rootC))
	require.NoError(t, err)
	assert.Equal(t, uint64(2), second.Sequence)
	assert.NotEqual(t, first.Digest, second.Digest)
	assertHeld(t, n, second, rootB, rootC)

	removed, err := n.store.RemovedFingerprints()
	require.NoError(t, err)
	assert.Contains(t, removed, truststore.Fingerprint(added), "the individually added root is withdrawn")
	assert.Contains(t, removed, truststore.Fingerprint(rootA), "the root the newer list dropped is withdrawn")
	assert.NotContains(t, removed, truststore.Fingerprint(rootB))

	others, err := n.store.Anchors(ctx, truststore.PurposeUserCA)
	require.NoError(t, err)
	assert.Equal(t, []string{truststore.Fingerprint(otherPurpose)}, fingerprints(others), "another purpose's roots are untouched")

	n = restart(t, n, dir)
	assertHeld(t, n, second, rootB, rootC)
	for _, seq := range []uint64{1, 2} {
		_, err := n.store.ApplyRootList(ctx, auth.configured(), auth.signed(t, seq, rootA))
		require.ErrorIs(t, err, truststore.ErrRootListStale, "sequence %d after the restart", seq)
	}
	assertHeld(t, n, second, rootB, rootC)

	third, err := n.store.ApplyRootList(ctx, auth.configured(), auth.signed(t, 3, rootA))
	require.NoError(t, err)
	assertHeld(t, n, third, rootA)
}

// An older list, an unsigned list and a list from another authority are
// refused with typed errors, and none changes the roots or the position.
func TestTrustRootListSync_RefusedListsChangeNothing(t *testing.T) {
	dir := t.TempDir()
	n := startNode(t, dir)
	ctx := context.Background()
	auth := newListAuthority(t, "configured authority")
	other := newListAuthority(t, "other authority")

	held := newRoot(t, "Held")
	pos, err := n.store.ApplyRootList(ctx, auth.configured(), auth.signed(t, 5, held))
	require.NoError(t, err)

	offered := newRoot(t, "Offered")
	otherSigned := other.signed(t, 6, offered)
	var forged dsse.Envelope
	require.NoError(t, json.Unmarshal(otherSigned, &forged))
	forged.Signatures[0].KeyID = truststore.Fingerprint(auth.cert)
	forgedKeyID, err := json.Marshal(forged)
	require.NoError(t, err)

	refusals := []struct {
		name   string
		signed []byte
		want   error
	}{
		{"older list", auth.signed(t, 4, offered), truststore.ErrRootListStale},
		{"same position", auth.signed(t, 5, offered), truststore.ErrRootListStale},
		{"unsigned list", envelope(t, listPayload(t, 6, offered)), truststore.ErrRootListUnsigned},
		{"list from another authority", otherSigned, truststore.ErrRootListAuthority},
		{"another authority claiming the configured key id", forgedKeyID, truststore.ErrRootListAuthority},
	}
	for _, r := range refusals {
		t.Run(r.name, func(t *testing.T) {
			_, err := n.store.ApplyRootList(ctx, auth.configured(), r.signed)
			require.ErrorIs(t, err, r.want)
			assertHeld(t, n, pos, held)
		})
	}

	n = restart(t, n, dir)
	assertHeld(t, n, pos, held)
}

// appraiser is a tenant's attestation appraiser whose platform trust-root
// store is roots, with an endorsed ak-root and reference values.
type appraiser struct {
	app    *appraisal.Appraiser
	ak     *appraisaltest.AttestationKey
	pcrs   map[uint32][]byte
	tenant string
}

func newAppraiser(t *testing.T, kv qrdbsdk.KVStore, roots truststore.PlatformRootLister) *appraisal.Appraiser {
	t.Helper()
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: dao.NewStoreFactory(kv)})
	require.NoError(t, err)
	app, err := appraisal.NewAppraiser(store, appraisal.WithPlatformRoots(roots))
	require.NoError(t, err)
	return app
}

func (a *appraiser) appraise(t *testing.T) *appraisal.AttestationResult {
	t.Helper()
	nonce := []byte("trust-root-list-sync")
	quote, err := appraisaltest.SignQuote(a.ak, a.pcrs, nonce)
	require.NoError(t, err)
	result, err := a.app.AppraiseQuote(context.Background(), a.tenant, &appraisal.AppraiseQuoteRequest{
		AKCertificatePEM: a.ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
		Nonce: nonce, PCRs: a.pcrs, ReferenceValues: "golden",
	})
	require.NoError(t, err)
	return result
}

func akCertificateOutcome(result *appraisal.AttestationResult) appraisal.AppraisalOutcome {
	for _, check := range result.Checks {
		if check.Name == appraisal.AppraisalCheckAKCertificate {
			return check.Outcome
		}
	}
	return ""
}

// An appraisal reports the position of the signed list the platform store
// held when it judged the attestation key's root, and a list that drops
// that root withdraws it from the appraisal, before and after a restart.
func TestTrustRootListSync_AppraisalReportsListPosition(t *testing.T) {
	dir := t.TempDir()
	n := startNode(t, dir)
	ctx := context.Background()
	auth := newListAuthority(t, "TPM list authority")

	tenantBackend := storage.NewMemory()
	t.Cleanup(func() { _ = tenantBackend.Close() })
	tenantKV, err := kvadapter.New(tenantBackend)
	require.NoError(t, err)

	akCA, err := appraisaltest.NewAuthority("AK CA")
	require.NoError(t, err)
	rvCA, err := appraisaltest.NewAuthority("Reference Value CA")
	require.NoError(t, err)
	signerCert, signerKey, err := appraisaltest.SignerUnder(rvCA)
	require.NoError(t, err)
	ak, err := appraisaltest.IssueAttestationKey(akCA, true)
	require.NoError(t, err)
	pcrs := appraisaltest.PCRValues(0, 4, 7)
	corim, err := appraisaltest.SignCoRIM(pcrs, signerKey, []*x509.Certificate{signerCert})
	require.NoError(t, err)

	a := &appraiser{app: newAppraiser(t, tenantKV, n.store), ak: ak, pcrs: pcrs, tenant: "acme"}
	_, err = a.app.PutEndorsement(ctx, a.tenant, &appraisal.PutEndorsementRequest{Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM()})
	require.NoError(t, err)
	_, err = a.app.PutEndorsement(ctx, a.tenant, &appraisal.PutEndorsementRequest{Name: "rv-ca", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: rvCA.CertificatePEM()})
	require.NoError(t, err)
	_, err = a.app.PutReferenceValues(ctx, a.tenant, &appraisal.PutReferenceValuesRequest{Name: "golden", SignedCoRIM: corim})
	require.NoError(t, err)

	result := a.appraise(t)
	require.True(t, result.Verified, "before any list: %+v", result)
	assert.Empty(t, result.TrustRootLists, "no list is held yet")

	// A list that carries the ak-root keeps it, and the appraisal names it.
	kept, err := n.store.ApplyRootList(ctx, auth.configured(), auth.signed(t, 1, akCA.Certificate))
	require.NoError(t, err)
	result = a.appraise(t)
	require.True(t, result.Verified, "a list carrying the ak-root: %+v", result)
	assert.Equal(t, []truststore.RootListPosition{kept}, result.TrustRootLists)

	// A newer list drops the ak-root: the appraisal refuses the chain and
	// names the newer list.
	dropped, err := n.store.ApplyRootList(ctx, auth.configured(), auth.signed(t, 2, newRoot(t, "Replacement")))
	require.NoError(t, err)
	result = a.appraise(t)
	assert.False(t, result.Verified, "an ak-root the list dropped still verified: %+v", result)
	assert.NotEqual(t, appraisal.AppraisalPass, akCertificateOutcome(result))
	assert.Equal(t, []truststore.RootListPosition{dropped}, result.TrustRootLists)

	// A refused list changes neither the withdrawal nor the reported position.
	_, err = n.store.ApplyRootList(ctx, auth.configured(), auth.signed(t, 1, akCA.Certificate))
	require.ErrorIs(t, err, truststore.ErrRootListStale)
	result = a.appraise(t)
	assert.False(t, result.Verified)
	assert.Equal(t, []truststore.RootListPosition{dropped}, result.TrustRootLists)

	// After a restart the appraisal reads the same held position.
	n = restart(t, n, dir)
	a.app = newAppraiser(t, tenantKV, n.store)
	result = a.appraise(t)
	assert.False(t, result.Verified)
	assert.Equal(t, []truststore.RootListPosition{dropped}, result.TrustRootLists)
}

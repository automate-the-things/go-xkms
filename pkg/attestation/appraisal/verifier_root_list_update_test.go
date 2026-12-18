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

package appraisal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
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

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// updateListAuthority issues signed tpm-manufacturer root lists.
type updateListAuthority struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func newUpdateListAuthority(t *testing.T) *updateListAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "list authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &updateListAuthority{key: key, cert: cert}
}

func (a *updateListAuthority) authority() truststore.RootListAuthority {
	return truststore.RootListAuthority{Purpose: truststore.PurposeTPMManufacturer, Certificate: a.cert}
}

// list returns the signed list of roots at sequence.
func (a *updateListAuthority) list(t testing.TB, sequence uint64, roots ...*x509.Certificate) []byte {
	t.Helper()
	list := truststore.RootList{Purpose: truststore.PurposeTPMManufacturer, Sequence: sequence, IssuedAt: time.Now().UTC()}
	for _, root := range roots {
		list.Roots = append(list.Roots, root.Raw)
	}
	payload, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(truststore.RootListPAE(payload))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signed, err := json.Marshal(truststore.RootListEnvelope{
		PayloadType: truststore.RootListPayloadType, Payload: payload,
		Signatures: []truststore.RootListSignatureItem{{KeyID: truststore.Fingerprint(a.cert), Sig: sig}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// newListedWorld returns a world whose ak-root is endorsed and a platform
// store holding list 1, which withdraws that ak-root.
func newListedWorld(t *testing.T) (*verifierWorld, *truststore.DAOStore, *updateListAuthority) {
	t.Helper()
	w := newVerifierWorld(t)
	w.endorse(t)
	backend := storage.NewMemory()
	t.Cleanup(func() { backend.Close() })
	kv, err := kvadapter.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	store, err := truststore.NewDAOStore(dao.NewStoreFactory(kv))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err := store.Add(w.ctx, w.akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}); err != nil {
		t.Fatal(err)
	}
	auth := newUpdateListAuthority(t)
	other := newUpdateListAuthorityCA(t)
	if _, err := store.ApplyRootList(w.ctx, auth.authority(), auth.list(t, 1, other)); err != nil {
		t.Fatal(err)
	}
	return w, store, auth
}

// newUpdateListAuthorityCA returns a CA certificate a list may carry.
func newUpdateListAuthorityCA(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "other TPM root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// legacyRoots is a platform store read by its separate methods only (no
// PlatformRootSnapshot). Its first position read is followed by update,
// as if a list were committed between the appraiser's reads.
type legacyRoots struct {
	store  *truststore.DAOStore
	once   sync.Once
	update func()
	reads  int
}

func (l *legacyRoots) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	return l.store.CertificatesByPurpose(purpose)
}

func (l *legacyRoots) RemovedFingerprints() ([]string, error) { return l.store.RemovedFingerprints() }

func (l *legacyRoots) RootListPositions() ([]truststore.RootListPosition, error) {
	l.reads++
	positions, err := l.store.RootListPositions()
	l.once.Do(l.update)
	return positions, err
}

// A list committed between the position read and the withdrawal read is
// not reported as the old position: list 2 restores the ak-root list 1
// withdrew, and the appraisal that judged by list 2 reports list 2.
func TestVerifier_ListUpdateBetweenReadsReportsTheListUsed(t *testing.T) {
	w, store, auth := newListedWorld(t)
	roots := &legacyRoots{store: store}
	roots.update = func() {
		if _, err := store.ApplyRootList(w.ctx, auth.authority(), auth.list(t, 2, w.akCA.Certificate)); err != nil {
			t.Error(err)
		}
	}
	w.withPlatformRoots(t, roots)
	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if len(result.TrustRootLists) != 1 {
		t.Fatalf("appraisal reported list positions %+v, want one", result.TrustRootLists)
	}
	if got := result.TrustRootLists[0].Sequence; got != 2 || !result.Verified {
		t.Fatalf("appraisal judged by list 2 (ak-root restored) but reported sequence %d, verified %v", got, result.Verified)
	}
	if roots.reads < 3 {
		t.Fatalf("positions read %d times, want a re-read after the change", roots.reads)
	}
}

// churningRoots changes its list positions on every read.
type churningRoots struct {
	platformRoots
	sequence uint64
}

func (c *churningRoots) RootListPositions() ([]truststore.RootListPosition, error) {
	c.sequence++
	return []truststore.RootListPosition{{Purpose: truststore.PurposeTPMManufacturer, Sequence: c.sequence}}, nil
}

// A store whose lists change during every read fails the appraisal rather
// than reporting a position it may not have judged by.
func TestVerifier_ListsChangingEveryReadFailAppraisal(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	w.withPlatformRoots(t, &churningRoots{})
	_, err := w.app.AppraiseQuote(w.ctx, w.tenant, w.quoteRequest(t))
	if !errors.Is(err, errPlatformRootsChanging) {
		t.Fatalf("AppraiseQuote error %v, want %v", err, errPlatformRootsChanging)
	}
}

// unrelatedChurningRoots holds one tpm-manufacturer list and an
// image-signer list that changes on every position read.
type unrelatedChurningRoots struct {
	platformRoots
	sequence uint64
}

func (u *unrelatedChurningRoots) RootListPositions() ([]truststore.RootListPosition, error) {
	u.sequence++
	return []truststore.RootListPosition{
		{Purpose: truststore.PurposeImageSigner, Sequence: u.sequence},
		{Purpose: truststore.PurposeTPMManufacturer, Sequence: 1},
	}, nil
}

// The compatibility reader cannot tell which list a withdrawal came from,
// so it reports every list it holds: a list of another purpose changing
// during every read fails the appraisal, as a changing judged list does,
// rather than report a position the verdict may not have been judged by.
func TestVerifier_ChangingListOfAnotherPurposeFailsTheCompatibilityReader(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	w.withPlatformRoots(t, &unrelatedChurningRoots{})
	_, err := w.app.AppraiseQuote(w.ctx, w.tenant, w.quoteRequest(t))
	if !errors.Is(err, errPlatformRootsChanging) {
		t.Fatalf("AppraiseQuote error %v, want %v", err, errPlatformRootsChanging)
	}
}

// Appraisals over the trust-root store while lists are applied: every
// result reports the list it judged by. Even lists carry the ak-root and
// odd lists withdraw it, so a verdict and the reported sequence agree.
func TestVerifier_ConcurrentListUpdatesReportTheListUsed(t *testing.T) {
	w, store, auth := newListedWorld(t)
	other := newUpdateListAuthorityCA(t)
	w.withPlatformRoots(t, store)

	const lists = 12
	signed := make([][]byte, 0, lists)
	for seq := uint64(2); seq < 2+lists; seq++ {
		if seq%2 == 0 {
			signed = append(signed, auth.list(t, seq, w.akCA.Certificate))
		} else {
			signed = append(signed, auth.list(t, seq, other))
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, list := range signed {
			if _, err := store.ApplyRootList(w.ctx, auth.authority(), list); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	check := func() {
		result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
		if len(result.TrustRootLists) != 1 {
			t.Fatalf("appraisal reported list positions %+v, want one", result.TrustRootLists)
		}
		seq := result.TrustRootLists[0].Sequence
		if result.Verified != (seq%2 == 0) {
			t.Fatalf("appraisal reported list %d but verified=%v", seq, result.Verified)
		}
	}
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		check()
	}
	check()
}

// quoteRequest returns a quote appraisal request over the world's PCRs.
func (w *verifierWorld) quoteRequest(t *testing.T) *AppraiseQuoteRequest {
	t.Helper()
	quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, []byte("n"))
	if err != nil {
		t.Fatal(err)
	}
	return &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
		Nonce: []byte("n"), PCRs: w.pcrs, ReferenceValues: "golden",
	}
}

// reusingRoots is a platform store read by its separate methods only. It
// returns its list positions in one buffer it overwrites on every read,
// and applies update just before its second position read: after the
// appraiser took the withdrawals.
type reusingRoots struct {
	store  *truststore.DAOStore
	buf    []truststore.RootListPosition
	reads  int
	update func()
}

func (r *reusingRoots) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	return r.store.CertificatesByPurpose(purpose)
}

func (r *reusingRoots) RemovedFingerprints() ([]string, error) { return r.store.RemovedFingerprints() }

func (r *reusingRoots) RootListPositions() ([]truststore.RootListPosition, error) {
	r.reads++
	if r.reads == 2 {
		r.update()
	}
	held, err := r.store.RootListPositions()
	if err != nil {
		return nil, err
	}
	r.buf = append(r.buf[:0], held...)
	return r.buf, nil
}

// A store that hands back the same buffer on every position read: a list
// applied after the withdrawals were read is still seen as a change, so
// the appraisal reports the list it judged by.
func TestVerifier_ReusedPositionBufferStillSeesAChange(t *testing.T) {
	w, store, auth := newListedWorld(t)
	roots := &reusingRoots{store: store}
	roots.update = func() {
		if _, err := store.ApplyRootList(w.ctx, auth.authority(), auth.list(t, 2, w.akCA.Certificate)); err != nil {
			t.Error(err)
		}
	}
	w.withPlatformRoots(t, roots)
	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if len(result.TrustRootLists) != 1 {
		t.Fatalf("appraisal reported list positions %+v, want one", result.TrustRootLists)
	}
	if got := result.TrustRootLists[0].Sequence; got != 2 || !result.Verified {
		t.Fatalf("appraisal reported sequence %d, verified %v; list 2 restores the ak-root, so want sequence 2 and verified", got, result.Verified)
	}
}

// shufflingRoots returns the same two list positions in a different order
// on every read.
type shufflingRoots struct {
	platformRoots
	reads int
}

func (s *shufflingRoots) RootListPositions() ([]truststore.RootListPosition, error) {
	s.reads++
	positions := []truststore.RootListPosition{
		{Purpose: truststore.PurposeTPMManufacturer, Sequence: 3},
		{Purpose: truststore.PurposeSynced, Sequence: 7},
	}
	if s.reads%2 == 0 {
		positions[0], positions[1] = positions[1], positions[0]
	}
	return positions, nil
}

// Positions read in a different order name the same lists: the appraisal
// does not fail as if lists kept changing.
func TestVerifier_PositionOrderIsNotAChange(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	w.withPlatformRoots(t, &shufflingRoots{})
	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if len(result.TrustRootLists) != 2 {
		t.Fatalf("appraisal reported list positions %+v, want two", result.TrustRootLists)
	}
}


// A tenant ak-root the operator quarantined stays refused once a
// tpm-manufacturer list carries it, and the operator's attempt to remove
// the quarantined root is refused rather than put the root back in use:
// the verdict is the same before and after the removal attempt.
func TestVerifier_RemovingAQuarantinedListCarriedRootKeepsItRefused(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	backend := storage.NewMemory()
	t.Cleanup(func() { backend.Close() })
	kv, err := kvadapter.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	store, err := truststore.NewDAOStore(dao.NewStoreFactory(kv))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err := store.Add(w.ctx, w.akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeSynced}); err != nil {
		t.Fatal(err)
	}
	auth := newUpdateListAuthority(t)
	if _, err := store.ApplyRootList(w.ctx, auth.authority(), auth.list(t, 1, w.akCA.Certificate)); err != nil {
		t.Fatal(err)
	}
	w.withPlatformRoots(t, store)
	if result := w.appraise(t, w.pcrs, []byte("n"), []byte("n")); result.Verified {
		t.Fatal("a quarantined ak-root the TPM list carries verified before the removal")
	}
	if err := store.Delete(w.ctx, truststore.Fingerprint(w.akCA.Certificate)); !errors.Is(err, truststore.ErrRootListManaged) {
		t.Fatalf("removing the quarantined list-carried root: %v, want ErrRootListManaged", err)
	}
	if result := w.appraise(t, w.pcrs, []byte("n"), []byte("n")); result.Verified {
		t.Fatal("a quarantined ak-root the TPM list carries verified after the removal attempt")
	}
}

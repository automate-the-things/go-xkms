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
	"fmt"
	"math/big"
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
	// The writer reports its one outcome on applied; the test goroutine
	// receives it before it returns, so the writer never outlives the test
	// and only the test goroutine reports a failure.
	applied := make(chan error, 1)
	go func() {
		for _, list := range signed {
			if _, err := store.ApplyRootList(w.ctx, auth.authority(), list); err != nil {
				applied <- err
				return
			}
		}
		applied <- nil
	}()
	quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, []byte("n"))
	if err != nil {
		<-applied
		t.Fatal(err)
	}
	appraise := func() (*AttestationResult, error) {
		return w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
			AKCertificatePEM: w.ak.CertificatePEM(),
			Quote:            quote.Attest,
			Signature:        quote.Signature,
			Nonce:            []byte("n"),
			PCRs:             w.pcrs,
			ReferenceValues:  "golden",
		})
	}
	// check returns the list sequence an appraisal reported, or a failure.
	// A store whose lists change under every bounded read fails the
	// appraisal closed with ErrStorageRead: that is no list reported, not
	// a mismatch.
	check := func() (uint64, bool, error) {
		result, err := appraise()
		if err != nil {
			if errors.Is(err, truststore.ErrStorageRead) {
				return 0, false, nil
			}
			return 0, false, fmt.Errorf("AppraiseQuote: %w", err)
		}
		if len(result.TrustRootLists) != 1 {
			return 0, false, fmt.Errorf("appraisal reported list positions %+v, want one", result.TrustRootLists)
		}
		seq := result.TrustRootLists[0].Sequence
		if result.Verified != (seq%2 == 0) {
			return 0, false, fmt.Errorf("appraisal reported list %d but verified=%v", seq, result.Verified)
		}
		return seq, true, nil
	}
	var failure error
	var writerErr error
	for running := true; running; {
		select {
		case writerErr = <-applied:
			running = false
		default:
		}
		if _, _, err := check(); err != nil && failure == nil {
			failure = err
		}
	}
	if writerErr != nil {
		t.Fatalf("ApplyRootList: %v", writerErr)
	}
	if failure != nil {
		t.Fatal(failure)
	}
	seq, ok, err := check()
	if err != nil {
		t.Fatal(err)
	}
	if !ok || seq != 1+lists {
		t.Fatalf("appraisal after the last list reported list %d (read=%v), want %d", seq, ok, 1+lists)
	}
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

// A store that answers its quarantine and its removals only apart is never
// judged by: a root it keeps withdrawn, moving between the two on every
// read, would be missed by every pair of reads, so the appraisal fails as a
// store error rather than verify under the endorsement.
func TestVerifier_StoreWithoutSnapshotFailsAppraisal(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	w.withPlatformRoots(t, &movingWithdrawalRoots{root: w.akCA.Certificate})
	_, err := w.app.AppraiseQuote(w.ctx, w.tenant, w.quoteRequest(t))
	if !errors.Is(err, errPlatformRootsNoSnapshot) {
		t.Fatalf("AppraiseQuote error %v, want %v", err, errPlatformRootsNoSnapshot)
	}
}

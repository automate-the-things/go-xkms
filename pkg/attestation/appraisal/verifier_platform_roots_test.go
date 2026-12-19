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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/internal/rootsnapshot"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// platformRoots is a PurposeLister holding certificates by purpose.
type platformRoots struct {
	byPurpose  map[truststore.CertPurpose][]*x509.Certificate
	removed    []string
	err        error
	removedErr error
}

func (p *platformRoots) RemovedFingerprints() ([]string, error) {
	if p.removedErr != nil {
		return nil, p.removedErr
	}
	return p.removed, nil
}

// PlatformRootSnapshot reads the quarantine and the removals together, as
// the appraiser requires of a platform store.
func (p *platformRoots) PlatformRootSnapshot(context.Context) (rootsnapshot.Snapshot[truststore.RootListPosition], error) {
	certs, err := p.CertificatesByPurpose(truststore.PurposeSynced)
	if err != nil {
		return rootsnapshot.Snapshot[truststore.RootListPosition]{}, err
	}
	removed, err := p.RemovedFingerprints()
	if err != nil {
		return rootsnapshot.Snapshot[truststore.RootListPosition]{}, err
	}
	snap := rootsnapshot.Snapshot[truststore.RootListPosition]{Removed: removed}
	for _, cert := range certs {
		snap.Quarantined = append(snap.Quarantined, truststore.Fingerprint(cert))
	}
	return snap, nil
}

func (p *platformRoots) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.byPurpose[purpose], nil
}

// withPlatformRoots rebuilds the world's appraiser over the same tenant
// state, consulting roots as the platform trust-root store.
func (w *verifierWorld) withPlatformRoots(t *testing.T, roots truststore.PlatformRootLister) {
	t.Helper()
	store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(w.kv)})
	if err != nil {
		t.Fatal(err)
	}
	if w.app, err = NewAppraiser(store, WithPlatformRoots(roots)); err != nil {
		t.Fatal(err)
	}
}

func TestVerifier_PlatformQuarantinedAKRootRefused(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	w.withPlatformRoots(t, &platformRoots{byPurpose: map[truststore.CertPurpose][]*x509.Certificate{
		truststore.PurposeSynced: {w.akCA.Certificate},
	}})
	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if result.Verified || outcomeOf(result, AppraisalCheckAKCertificate) == AppraisalPass {
		t.Fatalf("a quarantined ak-root still chained the attestation key: %+v", result)
	}
}

// An endorsement intermediate the platform trust-root store holds in
// quarantine or has removed establishes no platform-rooted status: an EK
// under it gets no root class.
func TestRootClass_WithdrawnEndorsementIntermediateNotPlatformRooted(t *testing.T) {
	for name, roots := range map[string]func(w *rootClassWorld) *platformRoots{
		"quarantined": func(w *rootClassWorld) *platformRoots {
			return &platformRoots{byPurpose: map[truststore.CertPurpose][]*x509.Certificate{
				truststore.PurposeSynced: {w.intermediate.Certificate},
			}}
		},
		"removed": func(w *rootClassWorld) *platformRoots {
			return &platformRoots{removed: []string{truststore.Fingerprint(w.intermediate.Certificate)}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRootClassWorld(t)
			ek := issueEK(t, w.intermediate, false)
			w.akNamingEK(t, ek, false)
			if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))); got != claims.RootPlatformRooted {
				t.Fatalf("before the withdrawal: root class = %q, want %q", got, claims.RootPlatformRooted)
			}
			WithPlatformRoots(roots(w))(w.app)
			if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))); got != "" {
				t.Fatalf("a withdrawn endorsement intermediate: root class = %q, want none", got)
			}
		})
	}
}

// A withdrawn endorsement intermediate supplied in the EK chain does not
// carry the EK to a tenant ek-root that endorses its parent: withdrawal
// never raises an EK from platform-rooted to hardware-rooted.
func TestRootClass_WithdrawnIntermediateUnderEndorsedParentNoClass(t *testing.T) {
	for name, roots := range map[string]func(intermediate *x509.Certificate) *platformRoots{
		"quarantined": func(intermediate *x509.Certificate) *platformRoots {
			return &platformRoots{byPurpose: map[truststore.CertPurpose][]*x509.Certificate{
				truststore.PurposeSynced: {intermediate},
			}}
		},
		"removed": func(intermediate *x509.Certificate) *platformRoots {
			return &platformRoots{removed: []string{truststore.Fingerprint(intermediate)}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRootClassWorld(t)
			parent, err := appraisaltest.NewAuthority("Endorsed Platform Root")
			if err != nil {
				t.Fatal(err)
			}
			intermediate, err := appraisaltest.NewIntermediateAuthority(parent, "Endorsement Intermediate Under Endorsed Root")
			if err != nil {
				t.Fatal(err)
			}
			WithEndorsementIntermediate(intermediate.Certificate)(w.app)
			if _, err := w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "platform-parent", Kind: EndorsementEKRoot, CertificatePEM: parent.CertificatePEM()}); err != nil {
				t.Fatalf("PutEndorsement ek-root: %v", err)
			}
			ek := issueEK(t, intermediate, false)
			w.akNamingEK(t, ek, false)
			chainPEM := append(pemOf(ek), pemOf(intermediate.Certificate)...)
			if got := w.rootClassOf(t, w.quoteRequest(t, chainPEM)); got != claims.RootPlatformRooted {
				t.Fatalf("before the withdrawal: root class = %q, want %q", got, claims.RootPlatformRooted)
			}
			WithPlatformRoots(roots(intermediate.Certificate))(w.app)
			if got := w.rootClassOf(t, w.quoteRequest(t, chainPEM)); got != "" {
				t.Fatalf("a withdrawn intermediate under an endorsed parent: root class = %q, want none", got)
			}
		})
	}
}

// AppraiseHost carries the host's EK certificate and its intermediates:
// a physical host with a manufacturer-issued EK tied to its AK stores a
// hardware-rooted result, and one under the endorsement intermediate,
// delivered with it, a platform-rooted one.
func TestAppraiseHost_EKCertificateClassesStoredResult(t *testing.T) {
	for name, tc := range map[string]struct {
		issuer        func(w *rootClassWorld) *appraisaltest.Authority
		intermediates func(w *rootClassWorld) []*x509.Certificate
		want          claims.RootClass
	}{
		"manufacturer": {
			issuer: func(w *rootClassWorld) *appraisaltest.Authority { return w.manufacturer },
			want:   claims.RootHardwareRooted,
		},
		"endorsement intermediate": {
			issuer:        func(w *rootClassWorld) *appraisaltest.Authority { return w.intermediate },
			intermediates: func(w *rootClassWorld) []*x509.Certificate { return []*x509.Certificate{w.intermediate.Certificate} },
			want:          claims.RootPlatformRooted,
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRootClassWorld(t)
			results, err := NewResults(appraisaltest.NewMemoryStore())
			if err != nil {
				t.Fatal(err)
			}
			WithResults(results)(w.app)
			ek := issueEK(t, tc.issuer(w), false)
			w.akNamingEK(t, ek, false)
			nonce := []byte("host-ek-nonce")
			quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, nonce)
			if err != nil {
				t.Fatal(err)
			}
			ev := &HostEvidence{
				ReferenceValues: "golden",
				AKCertificate:   w.ak.Certificate,
				EKCertificate:   ek,
				Nonce:           nonce,
				Quoted:          quote.Attest,
				Signature:       quote.Signature,
				PCRs:            w.pcrs,
			}
			if tc.intermediates != nil {
				ev.EKIntermediates = tc.intermediates(w)
			}
			host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
			if err != nil || !host.Verified {
				t.Fatalf("AppraiseHost = %+v, %v: want verified", host, err)
			}
			rec, found, err := results.Latest(w.ctx, w.tenant, w.ak.CertificatePEM())
			if err != nil || !found {
				t.Fatalf("Latest = %+v, found %v, err %v", rec, found, err)
			}
			if rec.Result.RootClass != tc.want {
				t.Fatalf("stored host result root class = %q, want %q", rec.Result.RootClass, tc.want)
			}
		})
	}
}

func TestVerifier_PlatformRemovedAKRootRefused(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	w.withPlatformRoots(t, &platformRoots{removed: []string{truststore.Fingerprint(w.akCA.Certificate)}})
	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if result.Verified || outcomeOf(result, AppraisalCheckAKCertificate) == AppraisalPass {
		t.Fatalf("an ak-root removed from the platform store still chained the attestation key: %+v", result)
	}
}

func TestVerifier_PlatformRootsWithoutQuarantineKeepTenantEndorsement(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	w.withPlatformRoots(t, &platformRoots{byPurpose: map[truststore.CertPurpose][]*x509.Certificate{
		truststore.PurposeTPMManufacturer: {w.akCA.Certificate},
	}})
	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if !result.Verified || outcomeOf(result, AppraisalCheckAKCertificate) != AppraisalPass {
		t.Fatalf("an ak-root the platform did not quarantine was refused: %+v", result)
	}
}

func TestVerifier_PlatformRootsErrorFailsAppraisal(t *testing.T) {
	for name, roots := range map[string]*platformRoots{
		"purpose list": {err: errors.New("store down")},
		"removed list": {removedErr: errors.New("store down")},
	} {
		t.Run(name, func(t *testing.T) {
			w := newVerifierWorld(t)
			w.endorse(t)
			w.withPlatformRoots(t, roots)
			quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, []byte("n"))
			if err != nil {
				t.Fatal(err)
			}
			result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
				AKCertificatePEM: w.ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
				Nonce: []byte("n"), PCRs: w.pcrs, ReferenceValues: "golden",
			})
			if err == nil {
				t.Fatalf("a failing platform store was ignored: %+v", result)
			}
		})
	}
}

// positionedRoots is a platform store that also reports root-list positions.
type positionedRoots struct {
	platformRoots
	positions    []truststore.RootListPosition
	positionsErr error
}

func (p *positionedRoots) RootListPositions() ([]truststore.RootListPosition, error) {
	return p.positions, p.positionsErr
}

// PlatformRootSnapshot reads the withdrawals and the positions together.
func (p *positionedRoots) PlatformRootSnapshot(ctx context.Context) (rootsnapshot.Snapshot[truststore.RootListPosition], error) {
	snap, err := p.platformRoots.PlatformRootSnapshot(ctx)
	if err != nil {
		return rootsnapshot.Snapshot[truststore.RootListPosition]{}, err
	}
	if p.positionsErr != nil {
		return rootsnapshot.Snapshot[truststore.RootListPosition]{}, p.positionsErr
	}
	snap.Positions = p.positions
	return snap, nil
}

func TestVerifier_ReportsTrustRootListPosition(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	held := []truststore.RootListPosition{{Purpose: truststore.PurposeTPMManufacturer, Authority: "ab", Sequence: 7, Digest: "cd"}}
	w.withPlatformRoots(t, &positionedRoots{positions: held})
	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if !result.Verified {
		t.Fatalf("appraisal failed: %+v", result)
	}
	if !reflect.DeepEqual(result.TrustRootLists, held) {
		t.Fatalf("appraisal reported list positions %+v, want %+v", result.TrustRootLists, held)
	}
}

// The appraisal reports every list position the store's snapshot names: a
// root withdrawn by a list of another purpose is refused with that list in
// the basis.
func TestVerifier_SnapshotReportsEveryListItNames(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	held := []truststore.RootListPosition{
		{Purpose: truststore.PurposeImageSigner, Authority: "ef", Sequence: 3, Digest: "01"},
		{Purpose: truststore.PurposeTPMManufacturer, Authority: "ab", Sequence: 7, Digest: "cd"},
	}
	w.withPlatformRoots(t, &positionedRoots{
		platformRoots: platformRoots{removed: []string{truststore.Fingerprint(w.akCA.Certificate)}},
		positions:     held,
	})
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, w.quoteRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	if result.Verified {
		t.Fatalf("a withdrawn ak-root was admitted: %+v", result)
	}
	if !reflect.DeepEqual(result.TrustRootLists, held) {
		t.Fatalf("appraisal reported list positions %+v, want every list the store holds %+v", result.TrustRootLists, held)
	}
}

func TestVerifier_TrustRootListPositionErrorFailsAppraisal(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	w.withPlatformRoots(t, &positionedRoots{positionsErr: errors.New("store down")})
	quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, []byte("n"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
		Nonce: []byte("n"), PCRs: w.pcrs, ReferenceValues: "golden",
	})
	if err == nil {
		t.Fatalf("an unreadable list position was ignored: %+v", result)
	}
}

// A signed list that drops the ak-root from the platform store withdraws it,
// and the appraisal reports the list position it judged by.
func TestVerifier_SignedListWithdrawsAKRootAndReportsPosition(t *testing.T) {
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
	w.withPlatformRoots(t, store)
	if result := w.appraise(t, w.pcrs, []byte("n"), []byte("n")); !result.Verified || len(result.TrustRootLists) != 0 {
		t.Fatalf("before any list: %+v", result)
	}

	authKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "list authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &authKey.PublicKey, authKey)
	if err != nil {
		t.Fatal(err)
	}
	authCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(truststore.RootList{Purpose: truststore.PurposeTPMManufacturer, Sequence: 3})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(truststore.RootListPAE(payload))
	sig, err := ecdsa.SignASN1(rand.Reader, authKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signed, err := json.Marshal(truststore.RootListEnvelope{
		PayloadType: truststore.RootListPayloadType, Payload: payload,
		Signatures: []truststore.RootListSignatureItem{{KeyID: truststore.Fingerprint(authCert), Sig: sig}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pos, err := store.ApplyRootList(w.ctx, truststore.RootListAuthority{Purpose: truststore.PurposeTPMManufacturer, Certificate: authCert}, signed)
	if err != nil {
		t.Fatal(err)
	}

	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if result.Verified || outcomeOf(result, AppraisalCheckAKCertificate) == AppraisalPass {
		t.Fatalf("an ak-root the signed list dropped still chained the attestation key: %+v", result)
	}
	if !reflect.DeepEqual(result.TrustRootLists, []truststore.RootListPosition{pos}) {
		t.Fatalf("appraisal reported list positions %+v, want %+v", result.TrustRootLists, pos)
	}
}

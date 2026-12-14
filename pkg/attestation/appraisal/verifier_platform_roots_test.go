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
	"crypto/x509"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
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

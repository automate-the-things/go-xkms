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

package appraisal_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// AppraiseQuote signs no affirming result for the quote of a virtual TPM whose
// PCRs match the reference values: what it signs describes the boot layer only
// and names the virtual root class.
func TestAppraiser_AppraiseQuoteVirtualAKSignsNothingAffirming(t *testing.T) {
	ctx := context.Background()
	const tenant = "acme"
	akCA, err := appraisaltest.NewAuthority("AK CA")
	if err != nil {
		t.Fatal(err)
	}
	rvCA, err := appraisaltest.NewAuthority("Reference Value CA")
	if err != nil {
		t.Fatal(err)
	}
	signerCert, signerKey, err := appraisaltest.SignerUnder(rvCA)
	if err != nil {
		t.Fatal(err)
	}
	pcrs := appraisaltest.PCRValues(0, 4, 7)
	corim, err := appraisaltest.SignCoRIM(pcrs, signerKey, []*x509.Certificate{signerCert})
	if err != nil {
		t.Fatal(err)
	}
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	if err != nil {
		t.Fatal(err)
	}
	// local-keygen-ok: the verifier's result signing key, made per test.
	resultKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := cryptoagility.Name(types.SigECDSAWithSHA256)
	issuer, err := results.NewIssuer("xkms-verifier", resultKey, sig)
	if err != nil {
		t.Fatal(err)
	}
	app, err := appraisal.NewAppraiser(store, appraisal.WithResultIssuer(issuer))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []appraisal.PutEndorsementRequest{
		{Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM()},
		{Name: "rv-ca", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: rvCA.CertificatePEM()},
	} {
		if _, err := app.PutEndorsement(ctx, tenant, &e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := app.PutReferenceValues(ctx, tenant, &appraisal.PutReferenceValuesRequest{Name: "golden", SignedCoRIM: corim}); err != nil {
		t.Fatal(err)
	}

	for name, virtual := range map[string]bool{"platform AK": false, "virtual AK": true} {
		t.Run(name, func(t *testing.T) {
			policies := []x509.OID{evidence.OIDTCGVerifiedTPMRestrictedPolicy}
			if virtual {
				policies = append(policies, evidence.OIDVirtualTPMPolicy)
			}
			cert, key := certifyFor(t, akCA, &x509.Certificate{
				Subject: pkix.Name{CommonName: "attestation key"}, KeyUsage: x509.KeyUsageDigitalSignature, Policies: policies,
			})
			ak := &appraisaltest.AttestationKey{Certificate: cert, Key: key}
			nonce := []byte("quote-virtual-ak-results")
			quote, err := appraisaltest.SignQuote(ak, pcrs, nonce)
			if err != nil {
				t.Fatal(err)
			}
			result, err := app.AppraiseQuote(ctx, tenant, &appraisal.AppraiseQuoteRequest{
				AKCertificatePEM: ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
				Nonce: nonce, PCRs: pcrs, ReferenceValues: "golden",
			})
			if err != nil {
				t.Fatalf("AppraiseQuote: %v", err)
			}
			if len(result.Results) == 0 {
				t.Fatal("no signed result")
			}
			for _, token := range result.Results {
				signed, err := results.Verify(token, &resultKey.PublicKey, sig, time.Now())
				if err != nil {
					t.Fatalf("verify a signed result: %v", err)
				}
				affirming := signed.Status == results.TierAffirming
				if virtual && affirming || !virtual && signed.Layer == results.LayerBoot && !affirming {
					t.Errorf("%s layer: status = %q for a virtual TPM %v", signed.Layer, signed.Status, virtual)
				}
				if virtual && (signed.Layer != results.LayerBoot || signed.RootClass != claims.RootVirtual) {
					t.Errorf("signed %s layer with root class %q, want only the %s layer and %q",
						signed.Layer, signed.RootClass, results.LayerBoot, claims.RootVirtual)
				}
			}
		})
	}
}

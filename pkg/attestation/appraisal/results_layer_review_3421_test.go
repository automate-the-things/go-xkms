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
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The hardware and boot layers a quote appraisal signs are read back by
// the appraisal identifier and the layer, as the vm layer of a vTPM
// appraisal is: GetLayer finds each in the record kept for the whole
// appraisal, narrowed to that layer's signed result.
func TestResults_GetLayerOfQuoteAppraisal(t *testing.T) {
	ctx := context.Background()
	const tenant = "acme"
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	kept, err := appraisal.NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		t.Fatalf("results: %v", err)
	}
	// local-keygen-ok: the verifier's result signing key, made per test.
	resultKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := cryptoagility.Name(types.SigECDSAWithSHA256)
	issuer, err := results.NewIssuer("xkms-verifier", resultKey, sig)
	if err != nil {
		t.Fatalf("issuer: %v", err)
	}
	app, err := appraisal.NewAppraiser(store, appraisal.WithResults(kept), appraisal.WithResultIssuer(issuer))
	if err != nil {
		t.Fatalf("appraiser: %v", err)
	}

	akCA, err := appraisaltest.NewAuthority("AK CA")
	if err != nil {
		t.Fatal(err)
	}
	rvCA, err := appraisaltest.NewAuthority("RV CA")
	if err != nil {
		t.Fatal(err)
	}
	ak, err := appraisaltest.IssueAttestationKey(akCA, true)
	if err != nil {
		t.Fatal(err)
	}
	signerCert, signerKey, err := appraisaltest.SignerUnder(rvCA)
	if err != nil {
		t.Fatal(err)
	}
	pcrs := appraisaltest.PCRValues(0, 7)
	corim, err := appraisaltest.SignCoRIM(pcrs, signerKey, []*x509.Certificate{signerCert})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []appraisal.PutEndorsementRequest{
		{Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM()},
		{Name: "rv-ca", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: rvCA.CertificatePEM()},
	} {
		if _, err := app.PutEndorsement(ctx, tenant, &e); err != nil {
			t.Fatalf("endorse %s: %v", e.Name, err)
		}
	}
	if _, err := app.PutReferenceValues(ctx, tenant, &appraisal.PutReferenceValuesRequest{Name: "golden", SignedCoRIM: corim}); err != nil {
		t.Fatalf("reference values: %v", err)
	}
	nonce := []byte("get-layer-of-quote-appraisal")
	quote, err := appraisaltest.SignQuote(ak, pcrs, nonce)
	if err != nil {
		t.Fatal(err)
	}
	result, err := app.AppraiseQuote(ctx, tenant, &appraisal.AppraiseQuoteRequest{
		AKCertificatePEM: ak.CertificatePEM(),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            nonce,
		PCRs:             pcrs,
		ReferenceValues:  "golden",
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if !result.Verified || result.ID == "" || len(result.Results) != 2 {
		t.Fatalf("appraisal: verified=%v id=%q %d signed layers; want a verified appraisal with hardware and boot", result.Verified, result.ID, len(result.Results))
	}

	for _, layer := range []results.Layer{results.LayerHardware, results.LayerBoot} {
		got, found, err := kept.GetLayer(ctx, tenant, result.ID, string(layer))
		if err != nil || !found {
			t.Fatalf("GetLayer %s: found %v, %v; want the signed %s layer", layer, found, err, layer)
		}
		if got.ID != result.ID || len(got.Results) != 1 {
			t.Fatalf("GetLayer %s: id %q with %d signed results; want the appraisal's record with one", layer, got.ID, len(got.Results))
		}
		signed, err := results.Verify(got.Results[0], &resultKey.PublicKey, sig, time.Now())
		if err != nil {
			t.Fatalf("GetLayer %s: verify the signed result: %v", layer, err)
		}
		if signed.Layer != layer || signed.ID != appraisal.LayerResultID(result.ID, string(layer)) {
			t.Fatalf("GetLayer %s: signed layer %q jti %q", layer, signed.Layer, signed.ID)
		}
	}
	if _, found, err := kept.GetLayer(ctx, tenant, result.ID, "vm"); err != nil || found {
		t.Fatalf("vm layer of a quote appraisal: found %v, %v; want none", found, err)
	}
	if _, found, err := kept.GetLayer(ctx, "other", result.ID, string(results.LayerBoot)); err != nil || found {
		t.Fatalf("another tenant's boot layer: found %v, %v; want none", found, err)
	}
}

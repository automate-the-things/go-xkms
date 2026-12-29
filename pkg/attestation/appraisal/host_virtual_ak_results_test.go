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
	"encoding/asn1"
	"math/big"
	"slices"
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

// certifyFor signs a certificate from tmpl for a new key under ca.
func certifyFor(t *testing.T, ca *appraisaltest.Authority, tmpl *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	// local-keygen-ok: a TPM key of the test, made per test.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Certificate, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// The signed results of host evidence refused for a virtual TPM's attestation
// key say the key is a virtual TPM's: they carry its root class and have no
// hardware layer, which would describe a TPM the evidence does not show.
func TestAppraiser_AppraiseHostVirtualAKResults(t *testing.T) {
	ctx := context.Background()
	const tenant = "acme"
	issueEK := func(t *testing.T, ca *appraisaltest.Authority, policies ...x509.OID) *x509.Certificate {
		t.Helper()
		ek, _ := certifyFor(t, ca, &x509.Certificate{
			Subject:               pkix.Name{CommonName: "endorsement key"},
			KeyUsage:              x509.KeyUsageKeyAgreement,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{evidence.OIDTCGKpEKCertificate},
			BasicConstraintsValid: true,
			Policies:              policies,
		})
		return ek
	}
	akNaming := func(t *testing.T, akCA *appraisaltest.Authority, ek *x509.Certificate) *appraisaltest.AttestationKey {
		t.Helper()
		ak, err := appraisaltest.IssueAttestationKeyNamingEK(akCA, ek)
		if err != nil {
			t.Fatal(err)
		}
		return ak
	}

	for name, tc := range map[string]struct {
		keys   func(t *testing.T, akCA, endorsement *appraisaltest.Authority) (*appraisaltest.AttestationKey, *x509.Certificate)
		layers []results.Layer
		class  claims.RootClass
	}{
		"platform EK": {
			keys: func(t *testing.T, akCA, endorsement *appraisaltest.Authority) (*appraisaltest.AttestationKey, *x509.Certificate) {
				ek := issueEK(t, endorsement)
				return akNaming(t, akCA, ek), ek
			},
			layers: []results.Layer{results.LayerHardware, results.LayerBoot}, class: claims.RootPlatformRooted,
		},
		"virtual EK": {
			keys: func(t *testing.T, akCA, endorsement *appraisaltest.Authority) (*appraisaltest.AttestationKey, *x509.Certificate) {
				ek := issueEK(t, endorsement, evidence.OIDVirtualTPMPolicy)
				return akNaming(t, akCA, ek), ek
			},
			layers: []results.Layer{results.LayerBoot}, class: claims.RootVirtual,
		},
		"virtual AK": {
			keys: func(t *testing.T, akCA, _ *appraisaltest.Authority) (*appraisaltest.AttestationKey, *x509.Certificate) {
				cert, key := certifyFor(t, akCA, &x509.Certificate{
					Subject:  pkix.Name{CommonName: "virtual attestation key"},
					KeyUsage: x509.KeyUsageDigitalSignature,
					Policies: []x509.OID{evidence.OIDTCGVerifiedTPMRestrictedPolicy, evidence.OIDVirtualTPMPolicy},
				})
				return &appraisaltest.AttestationKey{Certificate: cert, Key: key}, nil
			},
			layers: []results.Layer{results.LayerBoot}, class: claims.RootVirtual,
		},
	} {
		t.Run(name, func(t *testing.T) {
			akCA, err := appraisaltest.NewAuthority("AK CA")
			if err != nil {
				t.Fatal(err)
			}
			platform, err := appraisaltest.NewAuthority("Platform Root")
			if err != nil {
				t.Fatal(err)
			}
			endorsement, err := appraisaltest.NewIntermediateAuthority(platform, "Endorsement Intermediate")
			if err != nil {
				t.Fatal(err)
			}
			store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
			if err != nil {
				t.Fatal(err)
			}
			kept, err := appraisal.NewResults(appraisaltest.NewMemoryStore())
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
			app, err := appraisal.NewAppraiser(store, appraisal.WithResults(kept), appraisal.WithResultIssuer(issuer),
				appraisal.WithEndorsementIntermediate(endorsement.Certificate))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := app.PutEndorsement(ctx, tenant, &appraisal.PutEndorsementRequest{
				Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM(),
			}); err != nil {
				t.Fatal(err)
			}

			ak, ek := tc.keys(t, akCA, endorsement)
			pcrs, nonce := appraisaltest.PCRValues(0, 7), []byte("host-virtual-ak-results")
			quote, err := appraisaltest.SignQuote(ak, pcrs, nonce)
			if err != nil {
				t.Fatal(err)
			}
			verdict, err := app.AppraiseHost(ctx, tenant, &appraisal.HostEvidence{
				AKCertificate: ak.Certificate, EKCertificate: ek,
				Quoted: quote.Attest, Signature: quote.Signature, Nonce: nonce, PCRs: pcrs,
			})
			if err != nil {
				t.Fatalf("AppraiseHost: %v", err)
			}
			akRefused := slices.ContainsFunc(verdict.Failures, func(f appraisal.HostAppraisalFailure) bool {
				return f.Check == appraisal.AppraisalCheckAKCertificate
			})
			if virtual := tc.class == claims.RootVirtual; akRefused != virtual {
				t.Fatalf("failures = %+v; attestation key refused %v, want %v", verdict.Failures, akRefused, virtual)
			}

			record, found, err := kept.Get(ctx, tenant, verdict.ResultID)
			if err != nil || !found {
				t.Fatalf("kept result: found %v, %v", found, err)
			}
			if record.RootClass != tc.class {
				t.Errorf("root class = %q, want %q", record.RootClass, tc.class)
			}
			var layers []results.Layer
			for _, token := range record.Results {
				signed, err := results.Verify(token, &resultKey.PublicKey, sig, time.Now())
				if err != nil {
					t.Fatalf("verify a signed result: %v", err)
				}
				layers = append(layers, signed.Layer)
				if signed.RootClass != tc.class {
					t.Errorf("%s layer: root class = %q, want %q", signed.Layer, signed.RootClass, tc.class)
				}
			}
			if !slices.Equal(layers, tc.layers) {
				t.Errorf("signed layers = %v, want %v", layers, tc.layers)
			}
		})
	}
}

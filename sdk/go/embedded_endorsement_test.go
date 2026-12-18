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

package xkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
)

// embeddedPlatformRootedQuote stores a tenant's endorsements and reference
// values in app and returns a genuine quote by an AK naming an EK the
// endorsement intermediate inter issued.
func embeddedPlatformRootedQuote(t *testing.T, app *AttestationAppraiser, tenant string, inter *appraisaltest.Authority) *AppraiseAttestationQuoteRequest {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	akCA, err := appraisaltest.NewAuthority("AK CA")
	must(err)
	rvCA, err := appraisaltest.NewAuthority("Reference Value CA")
	must(err)
	signerCert, signerKey, err := appraisaltest.SignerUnder(rvCA)
	must(err)
	pcrs := appraisaltest.PCRValues(0, 4, 7)
	corim, err := appraisaltest.SignCoRIM(pcrs, signerKey, []*x509.Certificate{signerCert})
	must(err)
	_, err = app.PutEndorsement(ctx, tenant, &PutAttestationEndorsementRequest{Name: "ak-ca", Kind: AttestationEndorsementAKRoot, CertificatePEM: akCA.CertificatePEM()})
	must(err)
	_, err = app.PutEndorsement(ctx, tenant, &PutAttestationEndorsementRequest{Name: "rv-ca", Kind: AttestationEndorsementReferenceSigner, CertificatePEM: rvCA.CertificatePEM()})
	must(err)
	_, err = app.PutReferenceValues(ctx, tenant, &PutAttestationReferenceValuesRequest{Name: "golden", SignedCoRIM: corim})
	must(err)

	ekDER, err := appraisaltest.EKCertificate(inter, true)
	must(err)
	sum := sha256.Sum256(ekDER)

	// local-keygen-ok: stands in for a TPM-resident attestation key.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(time.Now().UnixNano()),
		Subject:         pkix.Name{CommonName: "attestation key naming its EK"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		Policies:        []x509.OID{evidence.OIDTCGVerifiedTPMRestrictedPolicy},
		ExtraExtensions: []pkix.Extension{embeddedEKDigestSAN(t, hex.EncodeToString(sum[:]))},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, akCA.Certificate, &key.PublicKey, akCA.Key)
	must(err)
	cert, err := x509.ParseCertificate(der)
	must(err)
	ak := &appraisaltest.AttestationKey{Certificate: cert, Key: key}

	nonce := []byte("embedded-endorsement-intermediate-nonce")
	quote, err := appraisaltest.SignQuote(ak, pcrs, nonce)
	must(err)
	return &AppraiseAttestationQuoteRequest{
		AKCertificatePEM: ak.CertificatePEM(),
		EKCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ekDER}),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            nonce,
		PCRs:             pcrs,
		ReferenceValues:  "golden",
	}
}

// embeddedEKDigestSAN is a subjectAltName carrying id as a
// permanentIdentifier under the TCG EK-digest assigner.
func embeddedEKDigestSAN(t *testing.T, id string) pkix.Extension {
	t.Helper()
	marshal := func(v any) []byte {
		t.Helper()
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	value := marshal(struct {
		IdentifierValue string `asn1:"utf8"`
		Assigner        asn1.ObjectIdentifier
	}{id, asn1.ObjectIdentifier{2, 23, 133, 12, 1}})
	explicit := marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: value})
	typeID := marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 3})
	otherName := marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: append(typeID, explicit...)})
	names := marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: otherName})
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: names}
}

// The embedded service's appraiser knows the endorsement intermediate its
// config names: an EK that intermediate issued makes the quote
// platform-rooted. Without it the same quote has no root class.
func TestNewEmbeddedService_EndorsementIntermediate(t *testing.T) {
	platform, err := appraisaltest.NewAuthority("Platform Root")
	if err != nil {
		t.Fatal(err)
	}
	inter, err := appraisaltest.NewIntermediateAuthority(platform, "Endorsement Intermediate")
	if err != nil {
		t.Fatal(err)
	}

	rows := []struct {
		name         string
		intermediate *x509.Certificate
		want         claims.RootClass
	}{
		{"the configured endorsement intermediate", inter.Certificate, claims.RootPlatformRooted},
		{"no endorsement intermediate", nil, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			defer Reset()
			svc, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: t.TempDir(), EndorsementIntermediate: row.intermediate})
			if err != nil {
				t.Fatalf("NewEmbeddedService() returned error: %v", err)
			}
			app := embeddedAppraiser(t, svc)
			req := embeddedPlatformRootedQuote(t, app, "acme", inter)
			ar, err := app.AppraiseQuote(context.Background(), "acme", req)
			if err != nil {
				t.Fatalf("AppraiseQuote: %v", err)
			}
			if !ar.Verified {
				t.Fatalf("quote not verified: %+v", ar.Checks)
			}
			if ar.RootClass != row.want {
				t.Fatalf("RootClass = %q, want %q", ar.RootClass, row.want)
			}
		})
	}
}

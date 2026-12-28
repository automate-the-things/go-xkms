package vmevidence_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral/collateraltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
)

// One ASK key certified by the ARK and again by a further intermediate gives
// the leaf two paths. The lists decide which one passes, never the order in
// which the two certificates arrive, and the appraisal is held to the path
// Verify accepted.
func TestSNP_TwoCertificatesOfOneASK(t *testing.T) {
	long, _, upper, upperKey := longerChain(t)
	arkKey, _ := amdKeys(t)
	direct := reissueASK(t, long, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, long.ark, arkKey)
	report := snpReportWith(t, long, boundData(t), withHostData)

	revoking := func(cert *x509.Certificate) crlSpec {
		spec := currentCRL()
		spec.revoked = []*big.Int{cert.SerialNumber}
		return spec
	}
	ofARK := arkCRL(t, long, currentCRL())
	ofASK := askCRL(t, long, currentCRL())
	ofUpper := signCRL(t, currentCRL(), upper, upperKey)
	leafRevoked := askCRL(t, long, revoking(long.leaf))
	upperRevoked := arkCRL(t, long, revoking(upper))
	directRevoked := arkCRL(t, long, revoking(direct.ask))
	longRevoked := signCRL(t, revoking(long.ask), upper, upperKey)

	for _, order := range []struct {
		name  string
		chain [][]byte
	}{
		{"the longer path first", [][]byte{long.leaf.Raw, long.ask.Raw, direct.ask.Raw, upper.Raw}},
		{"the direct path first", [][]byte{long.leaf.Raw, direct.ask.Raw, long.ask.Raw, upper.Raw}},
	} {
		for _, tc := range []struct {
			name  string
			lists [][]byte // the tenant's collateral view
			want  error    // nil: verified, and affirmed on the ARK's list alone
		}{
			{name: "only the ARK's list", lists: [][]byte{ofARK}},
			{name: "every list", lists: [][]byte{ofARK, ofASK, ofUpper}},
			{name: "the further intermediate is revoked", lists: [][]byte{upperRevoked, ofASK, ofUpper}},
			{name: "no list", want: collateral.ErrCollateralUnavailable},
			{name: "no list of the ARK", lists: [][]byte{ofASK, ofUpper}, want: collateral.ErrCollateralUnavailable},
			{name: "the leaf is revoked", lists: [][]byte{ofARK, leafRevoked}, want: collateral.ErrRevoked},
			{name: "the leaf is revoked, every list", lists: [][]byte{ofARK, leafRevoked, ofUpper}, want: collateral.ErrRevoked},
			{name: "the leaf is revoked, no list of the ARK", lists: [][]byte{leafRevoked}, want: collateral.ErrRevoked},
			{name: "the ARK revoked the ASK, the longer path has every list", lists: [][]byte{directRevoked, ofASK, ofUpper}, want: collateral.ErrRevoked},
			{name: "the further intermediate revoked the ASK", lists: [][]byte{ofARK, longRevoked}, want: collateral.ErrRevoked},
		} {
			t.Run(order.name+", "+tc.name, func(t *testing.T) {
				v := collateralVerifier(t, long.ark, viewOf(t, testTenant, collateral.Bundle{RevocationLists: tc.lists}))
				res, err := v.Verify(context.Background(), snpEvidence(report), order.chain, boundData(t))
				if !errors.Is(err, tc.want) || (res == nil) != (tc.want != nil) {
					t.Fatalf("Verify = %+v, %v, want %v", res, err, tc.want)
				}
				if res != nil && !res.CollateralChecked {
					t.Error("CollateralChecked is false")
				}
				got, err := v.AppraiseSNP(context.Background(), collateralFor(t, long), report, order.chain, testBinding(), snpReference())
				if !errors.Is(err, tc.want) || (got == nil) != (tc.want != nil) {
					t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
				}
			})
		}

		t.Run(order.name+", only the appraisal's list revokes the leaf", func(t *testing.T) {
			v := collateralVerifier(t, long.ark, viewOf(t, testTenant, collateral.Bundle{RevocationLists: [][]byte{ofARK, ofASK, ofUpper}}))
			c := collateralFor(t, long)
			c.crls["Milan"] = [][]byte{ofARK, leafRevoked, ofUpper}
			if _, err := v.AppraiseSNP(context.Background(), c, report, order.chain, testBinding(), snpReference()); !errors.Is(err, vmevidence.ErrRevoked) {
				t.Fatalf("AppraiseSNP = %v, want ErrRevoked", err)
			}
		})
	}
}

// A TDX quote whose PCK CA has two certificates is held to the same choice.
func TestVerifyTDX_TwoCertificatesOfOnePCKCA(t *testing.T) {
	f := newTDXFixture(t)
	upperKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	ca := func(serial int64, name pkix.Name, parent *x509.Certificate, pub, signer *ecdsa.PrivateKey) *x509.Certificate {
		return mustCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               name,
			NotBefore:             f.root.NotBefore,
			NotAfter:              f.root.NotAfter,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, parent, &pub.PublicKey, signer)
	}
	upper := ca(30, pkix.Name{CommonName: "Intel SGX Upper CA", Organization: []string{"Intel Corporation"}}, f.root, upperKey, f.rootKey)
	long := ca(31, f.platformCA.Subject, upper, f.caKey, upperKey)
	now := time.Now()

	for _, order := range []struct {
		name  string
		certs []*x509.Certificate
	}{
		{"the longer path first", []*x509.Certificate{f.pck, long, f.platformCA, upper, f.root}},
		{"the direct path first", []*x509.Certificate{f.pck, f.platformCA, long, upper, f.root}},
	} {
		q := f.quote(t, testNonce, func(p *quoteParts) {
			p.pckChain = nil
			for _, c := range order.certs {
				p.pckChain = append(p.pckChain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
			}
		})
		for _, tc := range []struct {
			name string
			edit func(*collateral.Bundle)
			want error // nil: verified
		}{
			{name: "the lists of the direct path"},
			{name: "no list of the PCK CA", edit: func(b *collateral.Bundle) { b.RevocationLists = b.RevocationLists[:1] }, want: collateral.ErrCollateralUnavailable},
			{name: "the PCK is revoked", edit: func(b *collateral.Bundle) {
				b.RevocationLists[1] = collateraltest.CRL(t, f.platformCA, f.caKey, now.Add(-time.Hour), now.Add(time.Hour), f.pck.SerialNumber)
			}, want: collateral.ErrRevoked},
		} {
			t.Run(order.name+", "+tc.name, func(t *testing.T) {
				v := collateralVerifier(t, f.root, viewOf(t, testTenant, tdxBundle(t, f, tc.edit)))
				res, err := v.Verify(context.Background(), tdxEvidence(q), nil, testNonce)
				if !errors.Is(err, tc.want) || (res == nil) != (tc.want != nil) {
					t.Fatalf("Verify = %+v, %v, want %v", res, err, tc.want)
				}
			})
		}
	}
}

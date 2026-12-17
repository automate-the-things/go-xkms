package vmevidence_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/internal/collateraltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
)

const testTenant = "tenant-a"

// snpBundle is current AMD collateral for f: the ARK's list, revoking
// revoked, valid from from to to.
func snpBundle(t *testing.T, f *snpFixture, from, to time.Time, revoked ...*big.Int) collateral.Bundle {
	t.Helper()
	ark, _ := amdKeys(t)
	return collateral.Bundle{
		Certificates:    [][]byte{f.ask.Raw},
		RevocationLists: [][]byte{collateraltest.CRL(t, f.ark, ark, from, to, revoked...)},
	}
}

func viewOf(t *testing.T, tenant string, b collateral.Bundle) *collateral.View {
	t.Helper()
	c := collateral.NewCache(nil)
	if err := c.Put(tenant, b); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return c.Tenant(tenant)
}

// snpVerifier is a verifier for f with current collateral that revokes
// nothing.
func snpVerifier(t *testing.T, f *snpFixture) *vmevidence.Verifier {
	t.Helper()
	now := time.Now()
	return collateralVerifier(t, f.ark, viewOf(t, testTenant, snpBundle(t, f, now.Add(-time.Hour), now.Add(time.Hour))))
}

func collateralVerifier(t *testing.T, root *x509.Certificate, view *collateral.View) *vmevidence.Verifier {
	t.Helper()
	v, err := vmevidence.NewVerifier(newRoots(truststore.PurposeVMVendor, root), vmevidence.WithCollateral(view))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

// tdxBundle is current Intel collateral for f; edit changes it.
func tdxBundle(t *testing.T, f *tdxFixture, edit func(*collateral.Bundle)) collateral.Bundle {
	t.Helper()
	now := time.Now()
	from, to := now.Add(-time.Hour), now.Add(time.Hour)
	signerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer := mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(20),
		Subject:      pkix.Name{CommonName: "Intel SGX TCB Signing", Organization: []string{"Intel Corporation"}},
		NotBefore:    from,
		NotAfter:     to,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, f.root, &signerKey.PublicKey, f.rootKey)
	issuers := [][]byte{signer.Raw, f.root.Raw}
	b := collateral.Bundle{
		RevocationLists: [][]byte{
			collateraltest.CRL(t, f.root, f.rootKey, from, to),
			collateraltest.CRL(t, f.platformCA, f.caKey, from, to),
		},
		TCBInfo: []collateral.Signed{{
			Document: collateraltest.TCBInfo(t, signerKey, tdxPCKTCB.FMSPC, from, to,
				collateraltest.TCBLevel{SGX: tdxPCKTCB.SGX, PCESVN: tdxPCKTCB.PCESVN, Status: "SWHardeningNeeded"}),
			IssuerChain: issuers,
		}},
		QEIdentity: []collateral.Signed{{
			Document: collateraltest.QEIdentityDocument(t, signerKey, from, to, collateraltest.QEIdentity{
				MiscSelectMask: 0xFFFFFFFF,
				Attributes:     [16]byte{0x11},
				AttributesMask: [16]byte{0xFB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
				MRSigner:       [32]byte(intelTDQEMRSigner),
				ISVProdID:      tdxQEISVProdID,
				Levels:         []collateraltest.QELevel{{ISVSVN: 0, Status: "UpToDate"}},
			}),
			IssuerChain: issuers,
		}},
	}
	if edit != nil {
		edit(&b)
	}
	return b
}

func TestAppraiseSNP_WithoutCollateralIsRefused(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	report := snpReportWith(t, f, testNonce, withHostData)

	res, err := v.Verify(context.Background(), snpEvidence(report), f.chain(), testNonce)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.CollateralChecked {
		t.Fatal("Verify without a collateral cache says the collateral was checked")
	}
	_, err = v.AppraiseSNP(context.Background(), report, f.chain(), testNonce, snpReference())
	if !errors.Is(err, collateral.ErrCollateralUnavailable) {
		t.Fatalf("AppraiseSNP without collateral = %v, want ErrCollateralUnavailable", err)
	}
}

// A caller that supplies WithCollateral gets collateral checks or no
// Verifier: a nil view is refused, never a Verifier that skips them.
func TestNewVerifier_NilCollateralViewIsRefused(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	roots := newRoots(truststore.PurposeVMVendor, f.ark)
	if v, err := vmevidence.NewVerifier(roots, vmevidence.WithCollateral(nil)); err == nil || v != nil {
		t.Fatalf("NewVerifier(WithCollateral(nil)) = %v, %v; want an error", v, err)
	}
	if v, err := vmevidence.NewVerifier(roots, nil); err == nil || v != nil {
		t.Fatalf("NewVerifier(nil option) = %v, %v; want an error", v, err)
	}
	// Omitting the option keeps the signature-only Verifier.
	v, err := vmevidence.NewVerifier(roots)
	if err != nil {
		t.Fatalf("NewVerifier without collateral: %v", err)
	}
	res, err := v.Verify(context.Background(), snpEvidence(snpReportWith(t, f, testNonce, withHostData)), f.chain(), testNonce)
	if err != nil || res.CollateralChecked {
		t.Fatalf("Verify without collateral = %+v, %v; want a Result with CollateralChecked false", res, err)
	}
}

func TestAppraiseSNP_CollateralRefusals(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	report := snpReportWith(t, f, testNonce, withHostData)
	now := time.Now()
	for _, tc := range []struct {
		name string
		view *collateral.View
		want error
	}{
		{"the ASK is revoked", viewOf(t, testTenant, snpBundle(t, f, now.Add(-time.Hour), now.Add(time.Hour), f.ask.SerialNumber)), collateral.ErrRevoked},
		{"the ARK's list expired", viewOf(t, testTenant, snpBundle(t, f, now.Add(-2*time.Hour), now.Add(-time.Hour))), collateral.ErrCollateralUnavailable},
		{"only another tenant has collateral", func() *collateral.View {
			c := collateral.NewCache(nil)
			if err := c.Put("tenant-b", snpBundle(t, f, now.Add(-time.Hour), now.Add(time.Hour))); err != nil {
				t.Fatalf("Put: %v", err)
			}
			return c.Tenant(testTenant)
		}(), collateral.ErrCollateralUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := collateralVerifier(t, f.ark, tc.view)
			_, err := v.AppraiseSNP(context.Background(), report, f.chain(), testNonce, snpReference())
			if !errors.Is(err, tc.want) {
				t.Fatalf("AppraiseSNP = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifySNP_TakesTheASKFromTheCache(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	report := snpReportWith(t, f, testNonce, withHostData)
	res, err := v.Verify(context.Background(), snpEvidence(report), [][]byte{f.leaf.Raw}, testNonce)
	if err != nil {
		t.Fatalf("Verify with only the VCEK: %v", err)
	}
	if !res.CollateralChecked {
		t.Fatal("CollateralChecked is false with a collateral cache")
	}
}

func TestVerifyTDX_ReadsTheCollateral(t *testing.T) {
	f := newTDXFixture(t)
	q := f.quote(t, testNonce)

	v := collateralVerifier(t, f.root, viewOf(t, testTenant, tdxBundle(t, f, nil)))
	res, err := v.Verify(context.Background(), tdxEvidence(q), nil, testNonce)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.CollateralChecked || res.TCBStatus != "SWHardeningNeeded" {
		t.Fatalf("CollateralChecked = %v, TCBStatus = %q; want true and the TCB info's status", res.CollateralChecked, res.TCBStatus)
	}

	now := time.Now()
	for _, tc := range []struct {
		name string
		edit func(*collateral.Bundle)
		want error
	}{
		{"the PCK is revoked", func(b *collateral.Bundle) {
			b.RevocationLists[1] = collateraltest.CRL(t, f.platformCA, f.caKey, now.Add(-time.Hour), now.Add(time.Hour), f.pck.SerialNumber)
		}, collateral.ErrRevoked},
		{"no PCK list", func(b *collateral.Bundle) { b.RevocationLists = b.RevocationLists[:1] }, collateral.ErrCollateralUnavailable},
		{"no TCB info", func(b *collateral.Bundle) { b.TCBInfo = nil }, collateral.ErrCollateralUnavailable},
		{"no QE identity", func(b *collateral.Bundle) { b.QEIdentity = nil }, collateral.ErrCollateralUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := collateralVerifier(t, f.root, viewOf(t, testTenant, tdxBundle(t, f, tc.edit)))
			if _, err := v.Verify(context.Background(), tdxEvidence(q), nil, testNonce); !errors.Is(err, tc.want) {
				t.Fatalf("Verify = %v, want %v", err, tc.want)
			}
		})
	}
}

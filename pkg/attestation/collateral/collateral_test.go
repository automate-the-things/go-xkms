package collateral_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral/collateraltest"
)

const (
	tenantA = "tenant-a"
	tenantB = "tenant-b"
)

var (
	fmspc  = [6]byte{0x00, 0x90, 0x6e, 0xd5, 0x00, 0x00}
	pckTCB = collateraltest.PCKTCB{FMSPC: fmspc, SGX: [16]byte{3, 3, 2, 2, 4, 1, 0, 3}, PCESVN: 11}
	teeSVN = [16]byte{5, 0, 2}
	qeSign = [32]byte{0xdc, 0x9e, 0x2a, 0x7c}

	// tdReport is a TD under Intel's TDX module of major version 0.
	tdReport = collateral.TDReport{TEETCBSVN: teeSVN}
)

// hwID is the chip identifier extension that a VCEK carries and a VLEK does
// not.
var hwID = pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}, Value: bytes.Repeat([]byte{0xC0}, 64)}

type pki struct {
	now time.Time

	ark, ask, vcek  *x509.Certificate
	arkKey, askKey  *ecdsa.PrivateKey
	root, pcs, pck  *x509.Certificate
	tcbSigner       *x509.Certificate
	rootKey, pcsKey *ecdsa.PrivateKey
	tcbSignerKey    *ecdsa.PrivateKey
}

func genKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

func issue(t *testing.T, serial int64, cn string, ca bool, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey, exts ...pkix.Extension) *x509.Certificate {
	t.Helper()
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(serial),
		Subject:         pkix.Name{CommonName: cn},
		NotBefore:       now.Add(-time.Hour),
		NotAfter:        now.Add(48 * time.Hour),
		ExtraExtensions: exts,
	}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		tmpl.BasicConstraintsValid = true
		tmpl.IsCA = true
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatalf("create %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse %s: %v", cn, err)
	}
	return cert
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{now: time.Now()}
	p.arkKey, p.askKey = genKey(t), genKey(t)
	p.ark = issue(t, 1, "ARK-Milan", true, nil, &p.arkKey.PublicKey, p.arkKey)
	p.ask = issue(t, 2, "SEV-Milan", true, p.ark, &p.askKey.PublicKey, p.arkKey)
	vcekKey := genKey(t)
	p.vcek = issue(t, 3, "SEV-VCEK", false, p.ask, &vcekKey.PublicKey, p.askKey, hwID)

	p.rootKey, p.pcsKey, p.tcbSignerKey = genKey(t), genKey(t), genKey(t)
	p.root = issue(t, 10, "Intel SGX Root CA", true, nil, &p.rootKey.PublicKey, p.rootKey)
	p.pcs = issue(t, 11, "Intel SGX PCK Platform CA", true, p.root, &p.pcsKey.PublicKey, p.rootKey)
	pckKey := genKey(t)
	p.pck = issue(t, 12, "Intel SGX PCK Certificate", false, p.pcs, &pckKey.PublicKey, p.pcsKey, collateraltest.PCKExtension(t, pckTCB))
	p.tcbSigner = issue(t, 13, "Intel SGX TCB Signing", false, p.root, &p.tcbSignerKey.PublicKey, p.rootKey)
	return p
}

func (p *pki) amdChain() []*x509.Certificate   { return []*x509.Certificate{p.vcek, p.ask, p.ark} }
func (p *pki) intelChain() []*x509.Certificate { return []*x509.Certificate{p.pck, p.pcs, p.root} }

func (p *pki) qeIdentity() collateraltest.QEIdentity {
	return collateraltest.QEIdentity{
		MiscSelectMask: 0xFFFFFFFF,
		Attributes:     [16]byte{0x11},
		AttributesMask: [16]byte{0xFB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		MRSigner:       qeSign,
		ISVProdID:      2,
		Levels: []collateraltest.QELevel{
			{ISVSVN: 4, Status: "UpToDate"},
			{ISVSVN: 2, Status: "OutOfDate"},
			{ISVSVN: 0, Status: "Revoked"},
		},
	}
}

func (p *pki) qeReport(isvsvn uint16) collateral.QEReport {
	return collateral.QEReport{
		Attributes: [16]byte{0x11},
		MRSigner:   qeSign,
		ISVProdID:  2,
		ISVSVN:     isvsvn,
	}
}

// bundle is complete, current collateral for both PKIs.
func (p *pki) bundle(t *testing.T) collateral.Bundle {
	t.Helper()
	from, to := p.now.Add(-time.Hour), p.now.Add(24*time.Hour)
	return collateral.Bundle{
		Certificates: [][]byte{p.ask.Raw, p.ark.Raw},
		RevocationLists: [][]byte{
			collateraltest.CRL(t, p.ark, p.arkKey, from, to),
			collateraltest.CRL(t, p.root, p.rootKey, from, to),
			collateraltest.CRL(t, p.pcs, p.pcsKey, from, to),
		},
		TCBInfo: []collateral.Signed{{
			Document: collateraltest.TCBInfo(t, p.tcbSignerKey, fmspc, from, to,
				collateraltest.TCBLevel{SGX: pckTCB.SGX, PCESVN: pckTCB.PCESVN, TDX: teeSVN, Status: "UpToDate"},
				collateraltest.TCBLevel{Status: "OutOfDate"},
			),
			IssuerChain: [][]byte{p.tcbSigner.Raw, p.root.Raw},
		}},
		QEIdentity: []collateral.Signed{{
			Document:    collateraltest.QEIdentityDocument(t, p.tcbSignerKey, from, to, p.qeIdentity()),
			IssuerChain: [][]byte{p.tcbSigner.Raw, p.root.Raw},
		}},
	}
}

// appraise runs every check an appraisal makes against view at now.
func (p *pki) appraise(view *collateral.View, now time.Time) error {
	if err := view.CheckRevocation(collateral.VendorAMD, p.amdChain(), now); err != nil {
		return err
	}
	if err := view.CheckRevocation(collateral.VendorIntel, p.intelChain(), now); err != nil {
		return err
	}
	if _, err := view.CheckTDXPlatform(p.pck, tdReport, p.root, now); err != nil {
		return err
	}
	if _, err := view.CheckTDQE(p.qeReport(4), p.root, now); err != nil {
		return err
	}
	return nil
}

func newCache(t *testing.T, p *pki, tenant string, b collateral.Bundle) *collateral.Cache {
	t.Helper()
	c := collateral.NewCache(nil)
	if err := c.Put(tenant, b); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return c
}

func TestCompleteCollateralPasses(t *testing.T) {
	p := newPKI(t)
	c := newCache(t, p, tenantA, p.bundle(t))
	if err := p.appraise(c.Tenant(tenantA), p.now); err != nil {
		t.Fatalf("appraise with complete collateral: %v", err)
	}
	status, err := c.Tenant(tenantA).CheckTDXPlatform(p.pck, tdReport, p.root, p.now)
	if err != nil || status != "UpToDate" {
		t.Fatalf("CheckTDXPlatform = %q, %v; want UpToDate", status, err)
	}
	status, err = c.Tenant(tenantA).CheckTDQE(p.qeReport(3), p.root, p.now)
	if err != nil || status != "OutOfDate" {
		t.Fatalf("CheckTDQE(isvsvn 3) = %q, %v; want OutOfDate", status, err)
	}
	if got := len(c.Tenant(tenantA).Certificates()); got != 2 {
		t.Fatalf("Certificates: %d, want the 2 AMD certificates", got)
	}
}

func TestRevokedKeyIsRefused(t *testing.T) {
	p := newPKI(t)
	from, to := p.now.Add(-time.Hour), p.now.Add(24*time.Hour)
	cases := []struct {
		name string
		edit func(b *collateral.Bundle)
		want error
	}{
		{"AMD ASK revoked by the ARK", func(b *collateral.Bundle) {
			b.RevocationLists[0] = collateraltest.CRL(t, p.ark, p.arkKey, from, to, p.ask.SerialNumber)
		}, collateral.ErrRevoked},
		{"AMD VCEK on a cached ASK list", func(b *collateral.Bundle) {
			b.RevocationLists = append(b.RevocationLists, collateraltest.CRL(t, p.ask, p.askKey, from, to, p.vcek.SerialNumber))
		}, collateral.ErrRevoked},
		{"Intel PCK revoked by the platform CA", func(b *collateral.Bundle) {
			b.RevocationLists[2] = collateraltest.CRL(t, p.pcs, p.pcsKey, from, to, p.pck.SerialNumber)
		}, collateral.ErrRevoked},
		{"Intel platform CA revoked by the root", func(b *collateral.Bundle) {
			b.RevocationLists[1] = collateraltest.CRL(t, p.root, p.rootKey, from, to, p.pcs.SerialNumber)
		}, collateral.ErrRevoked},
		{"Intel TCB signing key revoked by the root", func(b *collateral.Bundle) {
			b.RevocationLists[1] = collateraltest.CRL(t, p.root, p.rootKey, from, to, p.tcbSigner.SerialNumber)
		}, collateral.ErrRevoked},
		{"the platform's TCB level is revoked", func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = collateraltest.TCBInfo(t, p.tcbSignerKey, fmspc, from, to,
				collateraltest.TCBLevel{SGX: pckTCB.SGX, PCESVN: pckTCB.PCESVN, TDX: teeSVN, Status: "Revoked"})
		}, collateral.ErrTCBStatus},
		{"the QE's level is revoked", func(b *collateral.Bundle) {
			id := p.qeIdentity()
			id.Levels = []collateraltest.QELevel{{ISVSVN: 0, Status: "Revoked"}}
			b.QEIdentity[0].Document = collateraltest.QEIdentityDocument(t, p.tcbSignerKey, from, to, id)
		}, collateral.ErrTCBStatus},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := p.bundle(t)
			tc.edit(&b)
			c := newCache(t, p, tenantA, b)
			err := p.appraise(c.Tenant(tenantA), p.now)
			if !errors.Is(err, tc.want) {
				t.Fatalf("appraise = %v, want %v", err, tc.want)
			}
		})
	}
}

// The TDX module is the one the TCB info names for its major version:
// tdxModule for 0, whose SVN the platform's levels grade, and above 0 the
// identity with its id, whose own levels grade it.
func TestTDXModuleIsGraded(t *testing.T) {
	p := newPKI(t)
	from, to := p.now.Add(-time.Hour), p.now.Add(24*time.Hour)
	intel := collateraltest.IntelModules().Module
	signer := [48]byte{0xA1, 47: 0xA2}
	debug := [8]byte{0x01}
	modules := collateraltest.TDXModules{
		Module: intel,
		Identities: []collateraltest.TDXModuleIdentity{
			{ID: "TDX_01", TDXModule: intel, Levels: []collateraltest.QELevel{
				{ISVSVN: 6, Status: "UpToDate"}, {ISVSVN: 4, Status: "OutOfDate"}, {ISVSVN: 2, Status: "Revoked"},
			}},
			{ID: "TDX_0A", TDXModule: collateraltest.TDXModule{
				MRSigner: signer, Attributes: [8]byte{0x10}, AttributesMask: [8]byte{0xF0},
			}, Levels: []collateraltest.QELevel{{ISVSVN: 0, Status: "UpToDate"}}},
			{ID: "TDX_0B", TDXModule: intel, Levels: []collateraltest.QELevel{{ISVSVN: 0, Status: "SWHardeningNeeded"}}},
		},
	}
	// The platform's level asks 5 of component 0, 0 of component 1 and 2 of
	// component 2.
	for _, tc := range []struct {
		name     string
		platform string // the level's status; UpToDate when empty
		td       collateral.TDReport
		want     string // empty: refused
	}{
		{name: "version 0", td: collateral.TDReport{TEETCBSVN: [16]byte{5, 0, 2}}, want: "UpToDate"},
		{name: "version 0 below component 0", td: collateral.TDReport{TEETCBSVN: [16]byte{4, 0, 2}}},
		{name: "version 0 of another signer", td: collateral.TDReport{TEETCBSVN: [16]byte{5, 0, 2}, MRSignerSEAM: signer}},
		{name: "version 0 with other attributes", td: collateral.TDReport{TEETCBSVN: [16]byte{5, 0, 2}, SEAMAttributes: debug}},
		{name: "version 1", td: collateral.TDReport{TEETCBSVN: [16]byte{6, 1, 2}}, want: "UpToDate"},
		{name: "version 1 of another signer", td: collateral.TDReport{TEETCBSVN: [16]byte{6, 1, 2}, MRSignerSEAM: signer}},
		{name: "version 1 with other attributes", td: collateral.TDReport{TEETCBSVN: [16]byte{6, 1, 2}, SEAMAttributes: debug}},
		{name: "version 1 out of date, below the platform's component 0", td: collateral.TDReport{TEETCBSVN: [16]byte{4, 1, 2}}, want: "OutOfDate"},
		{name: "version 1 revoked", td: collateral.TDReport{TEETCBSVN: [16]byte{3, 1, 2}}},
		{name: "version 1 below every level", td: collateral.TDReport{TEETCBSVN: [16]byte{1, 1, 2}}},
		{name: "version 1 on a platform below component 2", td: collateral.TDReport{TEETCBSVN: [16]byte{6, 1, 1}}},
		{name: "an unknown version", td: collateral.TDReport{TEETCBSVN: [16]byte{6, 2, 2}}},
		{name: "version 10 under its own signer and mask", td: collateral.TDReport{TEETCBSVN: [16]byte{0, 10, 2}, MRSignerSEAM: signer, SEAMAttributes: [8]byte{0x1F, 0xFF}}, want: "UpToDate"},
		{name: "version 10 of version 1's signer", td: collateral.TDReport{TEETCBSVN: [16]byte{0, 10, 2}, SEAMAttributes: [8]byte{0x10}}},
		{name: "a module status Intel does not define", td: collateral.TDReport{TEETCBSVN: [16]byte{0, 11, 2}}},
		{name: "a platform status Intel does not define", platform: "Fine", td: collateral.TDReport{TEETCBSVN: [16]byte{6, 1, 2}}},
		{name: "the platform worse", platform: "SWHardeningNeeded", td: collateral.TDReport{TEETCBSVN: [16]byte{6, 1, 2}}, want: "SWHardeningNeeded"},
		{name: "the module worse", platform: "SWHardeningNeeded", td: collateral.TDReport{TEETCBSVN: [16]byte{4, 1, 2}}, want: "OutOfDate"},
		{name: "the module out of date, the platform to be configured", platform: "ConfigurationNeeded", td: collateral.TDReport{TEETCBSVN: [16]byte{4, 1, 2}}, want: "OutOfDateConfigurationNeeded"},
		{name: "the module out of date, the platform to be configured and hardened", platform: "ConfigurationAndSWHardeningNeeded", td: collateral.TDReport{TEETCBSVN: [16]byte{4, 1, 2}}, want: "OutOfDateConfigurationNeeded"},
		{name: "both out of date, the platform to be configured", platform: "OutOfDateConfigurationNeeded", td: collateral.TDReport{TEETCBSVN: [16]byte{4, 1, 2}}, want: "OutOfDateConfigurationNeeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := tc.platform
			if status == "" {
				status = "UpToDate"
			}
			b := p.bundle(t)
			b.TCBInfo[0].Document = collateraltest.TCBInfoWithModules(t, p.tcbSignerKey, fmspc, from, to, modules,
				collateraltest.TCBLevel{SGX: pckTCB.SGX, PCESVN: pckTCB.PCESVN, TDX: [16]byte{5, 0, 2}, Status: status})
			got, err := newCache(t, p, tenantA, b).Tenant(tenantA).CheckTDXPlatform(p.pck, tc.td, p.root, p.now)
			if tc.want == "" {
				if !errors.Is(err, collateral.ErrTCBStatus) || got != "" {
					t.Fatalf("CheckTDXPlatform = %q, %v; want ErrTCBStatus", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("CheckTDXPlatform = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// A status Intel does not define for an enclave is no verdict on one.
func TestUndefinedQEStatusIsRefused(t *testing.T) {
	p := newPKI(t)
	for _, status := range []string{"Fine", "ConfigurationNeeded"} {
		t.Run(status, func(t *testing.T) {
			id := p.qeIdentity()
			id.Levels[0].Status = status
			b := p.bundle(t)
			b.QEIdentity[0].Document = collateraltest.QEIdentityDocument(t, p.tcbSignerKey, p.now.Add(-time.Hour), p.now.Add(24*time.Hour), id)
			got, err := newCache(t, p, tenantA, b).Tenant(tenantA).CheckTDQE(p.qeReport(4), p.root, p.now)
			if !errors.Is(err, collateral.ErrTCBStatus) || got != "" {
				t.Fatalf("CheckTDQE = %q, %v; want ErrTCBStatus", got, err)
			}
		})
	}
}

// Extensions of a list that need not name every certificate its issuer
// revoked.
var (
	deltaIndicator = pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: []byte{0x02, 0x01, 0x01}}             // BaseCRLNumber 1
	limitedScope   = pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x03, 0x81, 0x01, 0xFF}} // onlyContainsUserCerts TRUE
	lenientScope   = pkix.Extension{Id: limitedScope.Id, Value: limitedScope.Value}

	unknownCritical = pkix.Extension{Id: asn1.ObjectIdentifier{2, 999, 1}, Critical: true, Value: []byte{0x05, 0x00}}
)

// crlWith is a list of issuer that revokes nothing and carries ext.
func crlWith(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, from, to time.Time, ext pkix.Extension) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:          big.NewInt(1),
		ThisUpdate:      from,
		NextUpdate:      to,
		ExtraExtensions: []pkix.Extension{ext},
	}, issuer, key)
	if err != nil {
		t.Fatalf("create revocation list: %v", err)
	}
	return der
}

// crlWithEntry is a list of issuer that holds entry alone, revoked at from.
func crlWithEntry(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, from, to time.Time, entry x509.RevocationListEntry) []byte {
	t.Helper()
	entry.RevocationTime = from
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                from,
		NextUpdate:                to,
		RevokedCertificateEntries: []x509.RevocationListEntry{entry},
	}, issuer, key)
	if err != nil {
		t.Fatalf("create revocation list: %v", err)
	}
	return der
}

// A critical extension on any entry refuses the whole list, whichever
// certificate the entry names; a reason code, which is not critical, does
// not.
func TestCriticalEntryExtensionRefusesTheList(t *testing.T) {
	p := newPKI(t)
	from, to := p.now.Add(-time.Hour), p.now.Add(24*time.Hour)
	another := big.NewInt(77)
	critical := func(serial *big.Int) x509.RevocationListEntry {
		return x509.RevocationListEntry{SerialNumber: serial, ExtraExtensions: []pkix.Extension{unknownCritical}}
	}
	reasoned := func(serial *big.Int) x509.RevocationListEntry {
		return x509.RevocationListEntry{SerialNumber: serial, ReasonCode: 1} // keyCompromise
	}
	for i, issuer := range []struct {
		name    string
		cert    *x509.Certificate
		key     *ecdsa.PrivateKey
		subject *x509.Certificate
	}{
		{"the AMD list", p.ark, p.arkKey, p.ask},
		{"the Intel root list", p.root, p.rootKey, p.pcs},
		{"the PCK list", p.pcs, p.pcsKey, p.pck},
	} {
		for _, tc := range []struct {
			name  string
			entry x509.RevocationListEntry
			want  error // nil: passes
		}{
			{"another's entry with an unknown critical extension", critical(another), collateral.ErrCollateralUnavailable},
			{"its own entry with an unknown critical extension", critical(issuer.subject.SerialNumber), collateral.ErrCollateralUnavailable},
			{"another's entry with a reason code", reasoned(another), nil},
			{"its own entry with a reason code", reasoned(issuer.subject.SerialNumber), collateral.ErrRevoked},
		} {
			t.Run(issuer.name+", "+tc.name, func(t *testing.T) {
				b := p.bundle(t)
				b.RevocationLists[i] = crlWithEntry(t, issuer.cert, issuer.key, from, to, tc.entry)
				c := newCache(t, p, tenantA, b)
				if err := p.appraise(c.Tenant(tenantA), p.now); !errors.Is(err, tc.want) {
					t.Fatalf("appraise = %v, want %v", err, tc.want)
				}
			})
		}
	}
}

// A list authenticates only under an issuer that carries the CRL Sign key
// usage: one with no Key Usage extension is refused like one with another
// usage.
func TestListWhoseIssuerLacksCRLSignIsRefused(t *testing.T) {
	p := newPKI(t)
	view := newCache(t, p, tenantA, p.bundle(t)).Tenant(tenantA)
	// reissued is root with its key certified again under usage; zero leaves
	// the extension out.
	reissued := func(t *testing.T, root *x509.Certificate, key *ecdsa.PrivateKey, usage x509.KeyUsage) *x509.Certificate {
		t.Helper()
		tmpl := &x509.Certificate{
			SerialNumber:          root.SerialNumber,
			Subject:               root.Subject,
			NotBefore:             root.NotBefore,
			NotAfter:              root.NotAfter,
			KeyUsage:              usage,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("create certificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse certificate: %v", err)
		}
		if cert.KeyUsage != usage {
			t.Fatalf("key usage = %b, want %b", cert.KeyUsage, usage)
		}
		return cert
	}
	for _, tc := range []struct {
		name  string
		usage x509.KeyUsage
		want  error // nil: passes
	}{
		{"no Key Usage extension", 0, collateral.ErrCollateralUnavailable},
		{"Cert Sign alone", x509.KeyUsageCertSign, collateral.ErrCollateralUnavailable},
		{"Cert Sign and CRL Sign", x509.KeyUsageCertSign | x509.KeyUsageCRLSign, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			amd := []*x509.Certificate{p.vcek, p.ask, reissued(t, p.ark, p.arkKey, tc.usage)}
			if err := view.CheckRevocation(collateral.VendorAMD, amd, p.now); !errors.Is(err, tc.want) {
				t.Errorf("AMD: CheckRevocation = %v, want %v", err, tc.want)
			}
			intel := []*x509.Certificate{p.pck, p.pcs, reissued(t, p.root, p.rootKey, tc.usage)}
			if err := view.CheckRevocation(collateral.VendorIntel, intel, p.now); !errors.Is(err, tc.want) {
				t.Errorf("Intel: CheckRevocation = %v, want %v", err, tc.want)
			}
		})
	}
}

// Of an AMD chain only a VCEK issued by its product's ASK, or a VLEK issued by
// its product's ASVK, directly below the ARK goes without a list of its
// issuer.
func TestAMDChainNeedsTheListOfEveryOtherIssuer(t *testing.T) {
	p := newPKI(t)
	from, to := p.now.Add(-time.Hour), p.now.Add(24*time.Hour)
	key, leafKey := genKey(t), genKey(t)
	ca := func(cn string) *x509.Certificate {
		return issue(t, 20, cn, true, p.ark, &key.PublicKey, p.arkKey)
	}
	vcek := func(issuer *x509.Certificate, cn string) *x509.Certificate {
		return issue(t, 21, cn, false, issuer, &leafKey.PublicKey, key, hwID)
	}
	vlek := func(issuer *x509.Certificate, cn string) *x509.Certificate {
		return issue(t, 21, cn, false, issuer, &leafKey.PublicKey, key)
	}
	ask, asvk, other := ca("SEV-Milan"), ca("SEV-VLEK-Milan"), ca("SEV-Other")
	lower := issue(t, 22, "SEV-Milan", true, other, &p.askKey.PublicKey, key)
	lowerLeaf := issue(t, 23, "SEV-VCEK", false, lower, &leafKey.PublicKey, p.askKey, hwID)

	ark := collateraltest.CRL(t, p.ark, p.arkKey, from, to)
	ofLower := collateraltest.CRL(t, lower, p.askKey, from, to)
	ofOther := collateraltest.CRL(t, other, key, from, to)
	for _, tc := range []struct {
		name  string
		chain []*x509.Certificate
		lists [][]byte // beside the ARK's
		want  error    // nil: passes
	}{
		{name: "VCEK, ASK", chain: []*x509.Certificate{vcek(ask, "SEV-VCEK"), ask, p.ark}},
		{name: "VLEK, ASVK", chain: []*x509.Certificate{vlek(asvk, "SEV-VLEK"), asvk, p.ark}},
		{name: "VCEK, ASVK", chain: []*x509.Certificate{vcek(asvk, "SEV-VCEK"), asvk, p.ark}, want: collateral.ErrCollateralUnavailable},
		{name: "VLEK, ASK", chain: []*x509.Certificate{vlek(ask, "SEV-VLEK"), ask, p.ark}, want: collateral.ErrCollateralUnavailable},
		{name: "a VCEK's name without a hwID", chain: []*x509.Certificate{vlek(ask, "SEV-VCEK"), ask, p.ark}, want: collateral.ErrCollateralUnavailable},
		{name: "a VLEK's name with a hwID", chain: []*x509.Certificate{vcek(asvk, "SEV-VLEK"), asvk, p.ark}, want: collateral.ErrCollateralUnavailable},
		{name: "another name with a hwID, ASK", chain: []*x509.Certificate{vcek(ask, "SEV-Other"), ask, p.ark}, want: collateral.ErrCollateralUnavailable},
		{name: "another name without a hwID, ASVK", chain: []*x509.Certificate{vlek(asvk, "SEV-Other"), asvk, p.ark}, want: collateral.ErrCollateralUnavailable},
		{name: "VCEK, unknown issuer", chain: []*x509.Certificate{vcek(other, "SEV-VCEK"), other, p.ark}, want: collateral.ErrCollateralUnavailable},
		{name: "VCEK, unknown issuer with a list", chain: []*x509.Certificate{vcek(other, "SEV-VCEK"), other, p.ark}, lists: [][]byte{ofOther}},
		{name: "longer chain, only the leaf's list", chain: []*x509.Certificate{lowerLeaf, lower, other, p.ark}, lists: [][]byte{ofLower}, want: collateral.ErrCollateralUnavailable},
		{name: "longer chain, no list for the leaf", chain: []*x509.Certificate{lowerLeaf, lower, other, p.ark}, lists: [][]byte{ofOther}, want: collateral.ErrCollateralUnavailable},
		{name: "longer chain, every list", chain: []*x509.Certificate{lowerLeaf, lower, other, p.ark}, lists: [][]byte{ofLower, ofOther}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := newCache(t, p, tenantA, collateral.Bundle{RevocationLists: append([][]byte{ark}, tc.lists...)}).Tenant(tenantA)
			if err := view.CheckRevocation(collateral.VendorAMD, tc.chain, p.now); !errors.Is(err, tc.want) {
				t.Fatalf("CheckRevocation = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestMissingOrExpiredIsNeverAPass(t *testing.T) {
	p := newPKI(t)
	from, to := p.now.Add(-time.Hour), p.now.Add(24*time.Hour)
	stale, ended := p.now.Add(-48*time.Hour), p.now.Add(-time.Minute)
	future := p.now.Add(time.Hour)
	other := genKey(t)
	cases := []struct {
		name string
		edit func(b *collateral.Bundle)
	}{
		{"no collateral at all", func(b *collateral.Bundle) { *b = collateral.Bundle{} }},
		{"no AMD list from the ARK", func(b *collateral.Bundle) { b.RevocationLists = b.RevocationLists[1:] }},
		{"the AMD list expired", func(b *collateral.Bundle) {
			b.RevocationLists[0] = collateraltest.CRL(t, p.ark, p.arkKey, stale, ended)
		}},
		{"the AMD list is not yet valid", func(b *collateral.Bundle) {
			b.RevocationLists[0] = collateraltest.CRL(t, p.ark, p.arkKey, future, future.Add(time.Hour))
		}},
		{"the AMD list is signed by another key", func(b *collateral.Bundle) {
			b.RevocationLists[0] = collateraltest.CRL(t, p.ark, other, from, to)
		}},
		{"no Intel root list", func(b *collateral.Bundle) {
			b.RevocationLists = append(b.RevocationLists[:1], b.RevocationLists[2])
		}},
		{"no PCK list", func(b *collateral.Bundle) { b.RevocationLists = b.RevocationLists[:2] }},
		{"the PCK list expired", func(b *collateral.Bundle) {
			b.RevocationLists[2] = collateraltest.CRL(t, p.pcs, p.pcsKey, stale, ended)
		}},
		{"the AMD list is a delta list", func(b *collateral.Bundle) {
			b.RevocationLists[0] = crlWith(t, p.ark, p.arkKey, from, to, deltaIndicator)
		}},
		{"the AMD list has a limited scope", func(b *collateral.Bundle) {
			b.RevocationLists[0] = crlWith(t, p.ark, p.arkKey, from, to, limitedScope)
		}},
		{"the AMD list has a limited scope not marked critical", func(b *collateral.Bundle) {
			b.RevocationLists[0] = crlWith(t, p.ark, p.arkKey, from, to, lenientScope)
		}},
		{"the AMD list has an unknown critical extension", func(b *collateral.Bundle) {
			b.RevocationLists[0] = crlWith(t, p.ark, p.arkKey, from, to, unknownCritical)
		}},
		{"the Intel root list is a delta list", func(b *collateral.Bundle) {
			b.RevocationLists[1] = crlWith(t, p.root, p.rootKey, from, to, deltaIndicator)
		}},
		{"the Intel root list has a limited scope", func(b *collateral.Bundle) {
			b.RevocationLists[1] = crlWith(t, p.root, p.rootKey, from, to, limitedScope)
		}},
		{"the Intel root list has a limited scope not marked critical", func(b *collateral.Bundle) {
			b.RevocationLists[1] = crlWith(t, p.root, p.rootKey, from, to, lenientScope)
		}},
		{"the PCK list is a delta list", func(b *collateral.Bundle) {
			b.RevocationLists[2] = crlWith(t, p.pcs, p.pcsKey, from, to, deltaIndicator)
		}},
		{"the PCK list has a limited scope", func(b *collateral.Bundle) {
			b.RevocationLists[2] = crlWith(t, p.pcs, p.pcsKey, from, to, limitedScope)
		}},
		{"the PCK list has a limited scope not marked critical", func(b *collateral.Bundle) {
			b.RevocationLists[2] = crlWith(t, p.pcs, p.pcsKey, from, to, lenientScope)
		}},
		{"no TCB info", func(b *collateral.Bundle) { b.TCBInfo = nil }},
		{"TCB info for another FMSPC", func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = collateraltest.TCBInfo(t, p.tcbSignerKey, [6]byte{1}, from, to,
				collateraltest.TCBLevel{Status: "UpToDate"})
		}},
		{"the TCB info expired", func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = collateraltest.TCBInfo(t, p.tcbSignerKey, fmspc, stale, ended,
				collateraltest.TCBLevel{Status: "UpToDate"})
		}},
		{"the TCB info is signed by another key", func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = collateraltest.TCBInfo(t, other, fmspc, from, to,
				collateraltest.TCBLevel{Status: "UpToDate"})
		}},
		{"the TCB info signer is not under the root", func(b *collateral.Bundle) {
			b.TCBInfo[0].IssuerChain = [][]byte{p.ask.Raw, p.ark.Raw}
		}},
		{"the TCB info is signed by a PCK certificate's key", func(b *collateral.Bundle) {
			key := genKey(t)
			cert := issue(t, 20, "Intel SGX PCK Certificate", false, p.pcs, &key.PublicKey, p.pcsKey)
			b.TCBInfo[0] = collateral.Signed{
				Document:    collateraltest.TCBInfo(t, key, fmspc, from, to, collateraltest.TCBLevel{Status: "UpToDate"}),
				IssuerChain: [][]byte{cert.Raw, p.pcs.Raw, p.root.Raw},
			}
		}},
		{"the TCB info signer is named by a CA below the root", func(b *collateral.Bundle) {
			key := genKey(t)
			cert := issue(t, 21, "Intel SGX TCB Signing", false, p.pcs, &key.PublicKey, p.pcsKey)
			b.TCBInfo[0] = collateral.Signed{
				Document:    collateraltest.TCBInfo(t, key, fmspc, from, to, collateraltest.TCBLevel{Status: "UpToDate"}),
				IssuerChain: [][]byte{cert.Raw, p.pcs.Raw, p.root.Raw},
			}
		}},
		{"the TCB info signer is a CA", func(b *collateral.Bundle) {
			key := genKey(t)
			cert := issue(t, 23, "Intel SGX TCB Signing", true, p.root, &key.PublicKey, p.rootKey)
			b.TCBInfo[0] = collateral.Signed{
				Document:    collateraltest.TCBInfo(t, key, fmspc, from, to, collateraltest.TCBLevel{Status: "UpToDate"}),
				IssuerChain: [][]byte{cert.Raw, p.root.Raw},
			}
		}},
		{"the QE identity is signed by another certificate of the root", func(b *collateral.Bundle) {
			key := genKey(t)
			cert := issue(t, 22, "Intel SGX Other Signing", false, p.root, &key.PublicKey, p.rootKey)
			b.QEIdentity[0] = collateral.Signed{
				Document:    collateraltest.QEIdentityDocument(t, key, from, to, p.qeIdentity()),
				IssuerChain: [][]byte{cert.Raw, p.root.Raw},
			}
		}},
		{"no QE identity", func(b *collateral.Bundle) { b.QEIdentity = nil }},
		{"the QE identity expired", func(b *collateral.Bundle) {
			b.QEIdentity[0].Document = collateraltest.QEIdentityDocument(t, p.tcbSignerKey, stale, ended, p.qeIdentity())
		}},
		{"the QE identity is signed by another key", func(b *collateral.Bundle) {
			b.QEIdentity[0].Document = collateraltest.QEIdentityDocument(t, other, from, to, p.qeIdentity())
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := p.bundle(t)
			tc.edit(&b)
			c := newCache(t, p, tenantA, b)
			err := p.appraise(c.Tenant(tenantA), p.now)
			if !errors.Is(err, collateral.ErrCollateralUnavailable) {
				t.Fatalf("appraise = %v, want ErrCollateralUnavailable", err)
			}
		})
	}

	t.Run("collateral that was current expires in the cache", func(t *testing.T) {
		c := newCache(t, p, tenantA, p.bundle(t))
		err := p.appraise(c.Tenant(tenantA), p.now.Add(25*time.Hour))
		if !errors.Is(err, collateral.ErrCollateralUnavailable) {
			t.Fatalf("appraise after the lists' end = %v, want ErrCollateralUnavailable", err)
		}
	})
	t.Run("a QE or platform matching no level", func(t *testing.T) {
		c := newCache(t, p, tenantA, p.bundle(t))
		id := p.qeReport(4)
		id.MRSigner = [32]byte{1}
		if _, err := c.Tenant(tenantA).CheckTDQE(id, p.root, p.now); err == nil {
			t.Fatal("CheckTDQE passed a QE of another signer")
		}
	})
}

type countingFetcher struct {
	calls  int
	bundle collateral.Bundle
}

func (f *countingFetcher) Fetch(_ context.Context, _ string) (collateral.Bundle, error) {
	f.calls++
	return f.bundle, nil
}

type refusingTransport struct{ t *testing.T }

func (r refusingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.t.Errorf("appraisal used the network: %s", req.URL)
	return nil, errors.New("no network during appraisal")
}

func TestAppraisalUsesNoNetwork(t *testing.T) {
	p := newPKI(t)
	saved := http.DefaultTransport
	http.DefaultTransport = refusingTransport{t}
	t.Cleanup(func() { http.DefaultTransport = saved })

	f := &countingFetcher{bundle: p.bundle(t)}
	c := collateral.NewCache(f)

	// An empty cache refuses; it never fetches to fill itself.
	if err := p.appraise(c.Tenant(tenantA), p.now); !errors.Is(err, collateral.ErrCollateralUnavailable) {
		t.Fatalf("appraise on an empty cache = %v, want ErrCollateralUnavailable", err)
	}
	if f.calls != 0 {
		t.Fatalf("appraisal called the fetcher %d times", f.calls)
	}

	// Only Refresh, which the host runs outside appraisal, fetches.
	if err := c.Refresh(context.Background(), tenantA); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if f.calls != 1 {
		t.Fatalf("Refresh called the fetcher %d times, want 1", f.calls)
	}
	if err := p.appraise(c.Tenant(tenantA), p.now); err != nil {
		t.Fatalf("appraise after Refresh: %v", err)
	}
	if f.calls != 1 {
		t.Fatalf("appraisal called the fetcher: %d calls", f.calls)
	}

	if err := collateral.NewCache(nil).Refresh(context.Background(), tenantA); err == nil {
		t.Fatal("Refresh without a fetcher returned no error")
	}
}

func TestCacheIsPerTenant(t *testing.T) {
	p := newPKI(t)
	from, to := p.now.Add(-time.Hour), p.now.Add(24*time.Hour)
	c := newCache(t, p, tenantA, p.bundle(t))

	if err := p.appraise(c.Tenant(tenantB), p.now); !errors.Is(err, collateral.ErrCollateralUnavailable) {
		t.Fatalf("tenant B appraised on tenant A's collateral: %v", err)
	}
	if n := len(c.Tenant(tenantB).Certificates()); n != 0 {
		t.Fatalf("tenant B sees %d of tenant A's certificates", n)
	}

	revoking := p.bundle(t)
	revoking.RevocationLists[2] = collateraltest.CRL(t, p.pcs, p.pcsKey, from.Add(time.Minute), to, p.pck.SerialNumber)
	if err := c.Put(tenantB, revoking); err != nil {
		t.Fatalf("Put tenant B: %v", err)
	}
	if err := p.appraise(c.Tenant(tenantB), p.now); !errors.Is(err, collateral.ErrRevoked) {
		t.Fatalf("tenant B = %v, want ErrRevoked", err)
	}
	if err := p.appraise(c.Tenant(tenantA), p.now); err != nil {
		t.Fatalf("tenant B's list reached tenant A: %v", err)
	}

	if err := c.Put("", p.bundle(t)); err == nil {
		t.Fatal("Put for no tenant returned no error")
	}
}

func TestPutRefusesMalformedCollateral(t *testing.T) {
	p := newPKI(t)
	// without renames a field, so the document no longer states it.
	without := func(doc []byte, field string) []byte {
		out := bytes.ReplaceAll(doc, []byte(`"`+field+`"`), []byte(`"unstated"`))
		if bytes.Equal(out, doc) {
			t.Fatalf("the document has no %q", field)
		}
		return out
	}
	// withoutIn renames the first field that follows after in the document.
	withoutIn := func(doc []byte, after, field string) []byte {
		at := bytes.Index(doc, []byte(`"`+after+`"`))
		if at < 0 || !bytes.Contains(doc[at:], []byte(`"`+field+`"`)) {
			t.Fatalf("the document has no %q after %q", field, after)
		}
		return append(bytes.Clone(doc[:at]), bytes.Replace(doc[at:], []byte(`"`+field+`"`), []byte(`"unstated"`), 1)...)
	}
	from, to := p.now.Add(-time.Hour), p.now.Add(24*time.Hour)
	// modules is a TCB info document that says edit of the TDX modules.
	modules := func(edit func(m *collateraltest.TDXModules)) func(b *collateral.Bundle) {
		return func(b *collateral.Bundle) {
			m := collateraltest.IntelModules(1)
			edit(&m)
			b.TCBInfo[0].Document = collateraltest.TCBInfoWithModules(t, p.tcbSignerKey, fmspc, from, to, m, collateraltest.TCBLevel{Status: "UpToDate"})
		}
	}
	lacking := func(after, field string) func(b *collateral.Bundle) {
		return func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = withoutIn(b.TCBInfo[0].Document, after, field)
		}
	}
	replaced := func(old, repl string) func(b *collateral.Bundle) {
		return func(b *collateral.Bundle) {
			doc := bytes.Replace(b.TCBInfo[0].Document, []byte(old), []byte(repl), 1)
			if bytes.Equal(doc, b.TCBInfo[0].Document) {
				t.Fatalf("the document has no %s", old)
			}
			b.TCBInfo[0].Document = doc
		}
	}
	zeros := strings.Repeat("00", 48)
	cases := map[string]func(b *collateral.Bundle){
		"an SGX component without its SVN":                lacking("sgxtcbcomponents", "svn"),
		"a TDX component without its SVN":                 lacking("tdxtcbcomponents", "svn"),
		"a platform level without its status":             lacking("tcbLevels", "tcbStatus"),
		"no tdxModule":                                    lacking("tcbLevels", "tdxModule"),
		"a tdxModule without its MRSIGNER":                lacking("tdxModule", "mrsigner"),
		"a tdxModule without its attributes":              lacking("tdxModule", "attributes"),
		"a tdxModule without its attributes mask":         lacking("tdxModule", "attributesMask"),
		"a tdxModule with a short MRSIGNER":               replaced(`"tdxModule":{"mrsigner":"`+zeros, `"tdxModule":{"mrsigner":"`+zeros[2:]),
		"a tdxModule whose MRSIGNER is not hex":           replaced(`"tdxModule":{"mrsigner":"00`, `"tdxModule":{"mrsigner":"zz`),
		"no tdxModuleIdentities":                          lacking("tdxModule", "tdxModuleIdentities"),
		"a module identity without its id":                lacking("tdxModuleIdentities", "id"),
		"a module identity without its MRSIGNER":          lacking("tdxModuleIdentities", "mrsigner"),
		"a module identity without its attributes":        lacking("tdxModuleIdentities", "attributes"),
		"a module identity without its attributes mask":   lacking("tdxModuleIdentities", "attributesMask"),
		"a module identity without its levels":            lacking("tdxModuleIdentities", "tcbLevels"),
		"a module identity level without its ISVSVN":      lacking("tdxModuleIdentities", "isvsvn"),
		"a module identity level without its status":      lacking("tdxModuleIdentities", "tcbStatus"),
		"a module identity whose id names no version":     modules(func(m *collateraltest.TDXModules) { m.Identities[0].ID = "TDX_1" }),
		"a module identity whose id has no TDX_":          modules(func(m *collateraltest.TDXModules) { m.Identities[0].ID = "01" }),
		"two module identities of the same major version": modules(func(m *collateraltest.TDXModules) { m.Identities = append(m.Identities, m.Identities[0]) }),
		"a TCB level without its SGX components": func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = without(b.TCBInfo[0].Document, "sgxtcbcomponents")
		},
		"a TCB level without its TDX components": func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = without(b.TCBInfo[0].Document, "tdxtcbcomponents")
		},
		"a TCB component without its SVN": func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = without(b.TCBInfo[0].Document, "svn")
		},
		"a TCB level without its PCESVN": func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = without(b.TCBInfo[0].Document, "pcesvn")
		},
		"a TCB level without its status": func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = without(b.TCBInfo[0].Document, "tcbStatus")
		},
		"a QE level without its ISVSVN": func(b *collateral.Bundle) {
			b.QEIdentity[0].Document = without(b.QEIdentity[0].Document, "isvsvn")
		},
		"a QE level without its status": func(b *collateral.Bundle) {
			b.QEIdentity[0].Document = without(b.QEIdentity[0].Document, "tcbStatus")
		},
		"a certificate":  func(b *collateral.Bundle) { b.Certificates = [][]byte{{1, 2}} },
		"a list":         func(b *collateral.Bundle) { b.RevocationLists = [][]byte{{1, 2}} },
		"a TCB info":     func(b *collateral.Bundle) { b.TCBInfo[0].Document = []byte("{}") },
		"a QE identity":  func(b *collateral.Bundle) { b.QEIdentity[0].Document = []byte(`{"enclaveIdentity":1}`) },
		"a signer chain": func(b *collateral.Bundle) { b.TCBInfo[0].IssuerChain = nil },
		"a non-TDX level": func(b *collateral.Bundle) {
			b.TCBInfo[0].Document = []byte(`{"tcbInfo":{"id":"SGX"},"signature":"00"}`)
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			c := newCache(t, p, tenantA, p.bundle(t))
			b := p.bundle(t)
			edit(&b)
			if err := c.Put(tenantA, b); !errors.Is(err, collateral.ErrMalformed) {
				t.Fatalf("Put = %v, want ErrMalformed", err)
			}
			// A refused bundle leaves the tenant's collateral as it was.
			if err := p.appraise(c.Tenant(tenantA), p.now); err != nil {
				t.Fatalf("appraise after a refused Put: %v", err)
			}
		})
	}
}

// TestPutKeepsItsOwnBytes proves the cache does not share memory with the
// bundle: a caller that reuses its buffers after Put changes nothing.
func TestPutKeepsItsOwnBytes(t *testing.T) {
	p := newPKI(t)
	signed := func(docs []collateral.Signed) [][]byte {
		var bufs [][]byte
		for _, d := range docs {
			bufs = append(append(bufs, d.Document), d.IssuerChain...)
		}
		return bufs
	}
	cases := map[string]func(b collateral.Bundle) [][]byte{
		"certificates":     func(b collateral.Bundle) [][]byte { return b.Certificates },
		"revocation lists": func(b collateral.Bundle) [][]byte { return b.RevocationLists },
		"TCB info":         func(b collateral.Bundle) [][]byte { return signed(b.TCBInfo) },
		"QE identity":      func(b collateral.Bundle) [][]byte { return signed(b.QEIdentity) },
	}
	for name, buffers := range cases {
		t.Run(name, func(t *testing.T) {
			b := p.bundle(t)
			// The bundle's certificates are the PKI's own bytes, which the
			// checks below compare with.
			cloneAll(b.Certificates)
			for _, docs := range [][]collateral.Signed{b.TCBInfo, b.QEIdentity} {
				for _, d := range docs {
					cloneAll(d.IssuerChain)
				}
			}
			c := newCache(t, p, tenantA, b)
			for _, buf := range buffers(b) {
				clear(buf)
			}
			if err := p.appraise(c.Tenant(tenantA), p.now); err != nil {
				t.Errorf("appraise after the caller cleared its buffers: %v", err)
			}
			wantAMDCertificates(t, p, c)
		})
	}
}

// TestCertificatesReturnsCopies proves a caller that changes a returned
// certificate, its bytes or its parsed key, does not change the cache.
func TestCertificatesReturnsCopies(t *testing.T) {
	p := newPKI(t)
	b := p.bundle(t)
	cloneAll(b.Certificates)
	c := newCache(t, p, tenantA, b)

	for _, cert := range c.Tenant(tenantA).Certificates() {
		cert.PublicKey.(*ecdsa.PublicKey).Curve = nil
		clear(cert.Raw)
		cert.Subject.CommonName = "changed"
	}
	wantAMDCertificates(t, p, c)
}

func cloneAll(bufs [][]byte) {
	for i := range bufs {
		bufs[i] = bytes.Clone(bufs[i])
	}
}

// wantAMDCertificates checks tenant A's view returns the ASK and ARK as put.
func wantAMDCertificates(t *testing.T, p *pki, c *collateral.Cache) {
	t.Helper()
	got := c.Tenant(tenantA).Certificates()
	want := []*x509.Certificate{p.ask, p.ark}
	if len(got) != len(want) {
		t.Fatalf("Certificates: %d, want %d", len(got), len(want))
	}
	for i := range want {
		if !got[i].Equal(want[i]) || got[i].Subject.CommonName != want[i].Subject.CommonName {
			t.Errorf("certificate %d (%s) is not the one put", i, want[i].Subject.CommonName)
			continue
		}
		if !want[i].PublicKey.(*ecdsa.PublicKey).Equal(got[i].PublicKey) {
			t.Errorf("certificate %d (%s) has another public key", i, want[i].Subject.CommonName)
		}
	}
}

package vmevidence_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
)

const caWithLists = x509.KeyUsageCertSign | x509.KeyUsageCRLSign

// listOf returns issuer's current list, which revokes the given certificates.
func listOf(t *testing.T, issuer *x509.Certificate, key crypto.Signer, revoked ...*x509.Certificate) []byte {
	t.Helper()
	spec := currentCRL()
	for _, cert := range revoked {
		spec.revoked = append(spec.revoked, cert.SerialNumber)
	}
	return signCRL(t, spec, issuer, key)
}

// listView is the tenant's view of a cache that holds only lists.
func listView(t *testing.T, lists ...[]byte) *collateral.View {
	t.Helper()
	return viewOf(t, testTenant, collateral.Bundle{RevocationLists: lists})
}

// rootsVerifier returns a Verifier over several vm-vendor roots.
func rootsVerifier(t *testing.T, view *collateral.View, roots ...*x509.Certificate) *vmevidence.Verifier {
	t.Helper()
	v, err := vmevidence.NewVerifier(newRoots(truststore.PurposeVMVendor, roots...), vmevidence.WithCollateral(view))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

// changingRoots puts a bundle into the cache each time the roots are read, as
// a refresh during a verification would.
type changingRoots struct {
	truststore.PurposeLister
	change func()
}

func (r changingRoots) CertificatesByPurpose(p truststore.CertPurpose) ([]*x509.Certificate, error) {
	r.change()
	return r.PurposeLister.CertificatesByPurpose(p)
}

// Neither state of the cache accepts the evidence: the first holds no list,
// and in the second the ASK's key is revoked on the longer path. A
// verification that read the certificates of the first and the lists of the
// second would accept it.
func TestSNP_RefreshDuringVerify(t *testing.T) {
	long, _, upper, upperKey := longerChain(t)
	arkKey, _ := amdKeys(t)
	direct := reissueASK(t, long, caWithLists, long.ark, arkKey)
	before := collateral.Bundle{Certificates: [][]byte{direct.ask.Raw}}
	after := collateral.Bundle{
		Certificates:    [][]byte{long.ask.Raw, upper.Raw},
		RevocationLists: [][]byte{listOf(t, long.ark, arkKey), listOf(t, upper, upperKey, long.ask)},
	}
	cache := collateral.NewCache(nil)
	put := func(b collateral.Bundle) {
		if err := cache.Put(testTenant, b); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	put(before)
	roots := changingRoots{newRoots(truststore.PurposeVMVendor, long.ark), func() { put(after) }}
	v, err := vmevidence.NewVerifier(roots, vmevidence.WithCollateral(cache.Tenant(testTenant)))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	report := snpReportWith(t, long, boundData(t), withHostData)
	for _, want := range []error{collateral.ErrCollateralUnavailable, collateral.ErrRevoked} {
		if res, err := v.Verify(context.Background(), snpEvidence(report), [][]byte{long.leaf.Raw}, boundData(t)); !errors.Is(err, want) {
			t.Fatalf("Verify = %+v, %v, want %v", res, err, want)
		}
	}
}

// The appraisal's own lists revoke a certificate on a path Verify did not
// choose: the key rule holds for them as it does for the tenant's view.
func TestAppraiseSNP_ListRevokesOnAnotherPath(t *testing.T) {
	long, _, upper, upperKey := longerChain(t)
	arkKey, askKey := amdKeys(t)
	direct := reissueASK(t, long, caWithLists, long.ark, arkKey)
	report := snpReportWith(t, long, boundData(t), withHostData)
	ofARK, ofASK := listOf(t, long.ark, arkKey), listOf(t, long.ask, askKey)
	stale := currentCRL()
	stale.revoked = []*big.Int{long.ask.SerialNumber}
	stale.nextUpdate = time.Now().Add(-time.Minute)

	for name, chain := range map[string][][]byte{
		"the longer path first": {long.leaf.Raw, long.ask.Raw, direct.ask.Raw, upper.Raw},
		"the direct path first": {long.leaf.Raw, direct.ask.Raw, long.ask.Raw, upper.Raw},
	} {
		for _, tc := range []struct {
			name  string
			lists [][]byte
			want  error
		}{
			{"the ASK's key", [][]byte{ofARK, listOf(t, upper, upperKey, long.ask)}, vmevidence.ErrRevoked},
			{"a key the accepted path does not have", [][]byte{listOf(t, long.ark, arkKey, upper)}, nil},
			{"the ASK's key, on a stale list", [][]byte{ofARK, signCRL(t, stale, upper, upperKey)}, nil},
			{"the ASK's key, on a list another key signed", [][]byte{ofARK, listOf(t, upper, arkKey, long.ask)}, nil},
		} {
			t.Run(name+", "+tc.name, func(t *testing.T) {
				v := rootsVerifier(t, listView(t, ofARK, ofASK, listOf(t, upper, upperKey)), long.ark)
				c := collateralFor(t, long)
				c.crls["Milan"] = tc.lists
				got, err := v.AppraiseSNP(context.Background(), c, report, chain, testBinding(), snpReference())
				if !errors.Is(err, tc.want) || (got == nil) != (tc.want != nil) {
					t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
				}
			})
		}
	}
}

// twoProducts is a leaf whose ASK both ARK-Milan and ARK-Genoa certified: two
// paths of one length, each under its own product.
func twoProducts(t *testing.T) (milan, genoa *snpFixture) {
	t.Helper()
	arkKey, _ := amdKeys(t)
	spec := defaultLeaf()
	milan = newSNPFixture(t, spec)
	spec.rootName = &pkix.Name{CommonName: "ARK-Genoa", Organization: []string{"Advanced Micro Devices"}}
	other := newSNPFixture(t, spec)
	genoa = reissueASK(t, milan, caWithLists, other.ark, arkKey)
	genoa.ark = other.ark
	return milan, genoa
}

// Each product's list revokes the ASK in turn. One of the two paths is not
// the accepted one, and its product's list counts too.
func TestAppraiseSNP_ListOfAnotherProduct(t *testing.T) {
	milan, genoa := twoProducts(t)
	arkKey, askKey := amdKeys(t)
	ofASK := listOf(t, milan.ask, askKey)
	ofMilan, ofGenoa := listOf(t, milan.ark, arkKey), listOf(t, genoa.ark, arkKey)
	report := snpReportWith(t, milan, boundData(t), withHostData)
	v := rootsVerifier(t, listView(t, ofMilan, ofGenoa, ofASK), milan.ark, genoa.ark)
	chain := [][]byte{milan.leaf.Raw, milan.ask.Raw, genoa.ask.Raw}

	for _, tc := range []struct {
		name         string
		milan, genoa [][]byte
		want         error
	}{
		{"neither", [][]byte{ofMilan, ofASK}, [][]byte{ofGenoa, ofASK}, nil},
		{"Milan's", [][]byte{listOf(t, milan.ark, arkKey, milan.ask), ofASK}, [][]byte{ofGenoa, ofASK}, vmevidence.ErrRevoked},
		{"Genoa's", [][]byte{ofMilan, ofASK}, [][]byte{listOf(t, genoa.ark, arkKey, genoa.ask), ofASK}, vmevidence.ErrRevoked},
		{"Milan's do not parse", [][]byte{{0x30}}, [][]byte{ofGenoa, ofASK}, vmevidence.ErrCollateral},
		{"Genoa's do not parse", [][]byte{ofMilan, ofASK}, [][]byte{{0x30}}, vmevidence.ErrCollateral},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := collateralFor(t, milan, genoa)
			c.crls["Milan"], c.crls["Genoa"] = tc.milan, tc.genoa
			got, err := v.AppraiseSNP(context.Background(), c, report, chain, testBinding(), snpReference())
			if !errors.Is(err, tc.want) || (got == nil) != (tc.want != nil) {
				t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// failingReads is a cache whose read of one product's lists fails.
type failingReads struct {
	fakeCollateral
	product string
}

func (c failingReads) Snapshot(context.Context) (vmevidence.SNPCollateral, error) { return c, nil }

func (c failingReads) AMDCRLs(ctx context.Context, product string) ([][]byte, error) {
	if product == c.product {
		return nil, errStoreDown
	}
	return c.fakeCollateral.AMDCRLs(ctx, product)
}

// The accepted path ends at ARK-Milan, whose list is valid. That the cache
// holds no list of ARK-Genoa, where the other path ends, refuses nothing; that
// it cannot say what it holds refuses the report.
func TestAppraiseSNP_ReadOfAnotherProduct(t *testing.T) {
	milan, genoa := twoProducts(t)
	arkKey, _ := amdKeys(t)
	report := snpReportWith(t, milan, boundData(t), withHostData)
	// The tenant's view holds Milan's list alone, so Milan's path is the
	// accepted one.
	v := rootsVerifier(t, listView(t, listOf(t, milan.ark, arkKey)), milan.ark, genoa.ark)
	chain := [][]byte{milan.leaf.Raw, milan.ask.Raw, genoa.ask.Raw}
	c := collateralFor(t, milan)

	got, err := v.AppraiseSNP(context.Background(), c, report, chain, testBinding(), snpReference())
	if err != nil {
		t.Fatalf("no list of Genoa: AppraiseSNP: %v", err)
	}
	if got.Product != "Milan" {
		t.Fatalf("Product = %q, want Milan", got.Product)
	}
	got, err = v.AppraiseSNP(context.Background(), failingReads{c, "Genoa"}, report, chain, testBinding(), snpReference())
	if !errors.Is(err, vmevidence.ErrCollateral) || !errors.Is(err, errStoreDown) || got != nil {
		t.Fatalf("a failed read of Genoa's lists: AppraiseSNP = %+v, %v, want ErrCollateral", got, err)
	}
}

// A root of the store named "ARK-" names no product. It anchors nothing, so a
// second path to it neither stops the path to ARK-Milan nor hides what a list
// says of that one.
func TestAppraiseSNP_SecondPathToARootWithoutProduct(t *testing.T) {
	arkKey, _ := amdKeys(t)
	milan := newSNPFixture(t, defaultLeaf())
	spec := defaultLeaf()
	spec.rootName = &pkix.Name{CommonName: "ARK-", Organization: []string{"Advanced Micro Devices"}}
	unnamed := newSNPFixture(t, spec).ark
	second := reissueASK(t, milan, caWithLists, unnamed, arkKey).ask
	report := snpReportWith(t, milan, boundData(t), withHostData)
	ofMilan := listOf(t, milan.ark, arkKey)
	both := []*x509.Certificate{milan.ark, unnamed}

	for _, tc := range []struct {
		name  string
		roots []*x509.Certificate
		chain [][]byte
		list  []byte
		want  error
	}{
		{"the path to ARK-Milan passes", both, [][]byte{milan.leaf.Raw, milan.ask.Raw, second.Raw}, ofMilan, nil},
		{"the path to ARK-Milan is revoked", both, [][]byte{milan.leaf.Raw, milan.ask.Raw, second.Raw}, listOf(t, milan.ark, arkKey, milan.ask), vmevidence.ErrRevoked},
		{"no path to ARK-Milan", both, [][]byte{milan.leaf.Raw, second.Raw}, ofMilan, vmevidence.ErrChain},
		{"no other root", []*x509.Certificate{unnamed}, [][]byte{milan.leaf.Raw, second.Raw}, ofMilan, vmevidence.ErrChain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := rootsVerifier(t, listView(t, ofMilan), tc.roots...)
			c := collateralFor(t, milan)
			c.crls["Milan"] = [][]byte{tc.list}
			got, err := v.AppraiseSNP(context.Background(), c, report, tc.chain, testBinding(), snpReference())
			if !errors.Is(err, tc.want) || (got == nil) != (tc.want != nil) {
				t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// Of two paths of one length the certificates' bytes decide, not the order in
// which the certificates arrive.
func TestSNP_PathsOfOneLength(t *testing.T) {
	milan, genoa := twoProducts(t)
	arkKey, askKey := amdKeys(t)
	lists := [][]byte{listOf(t, milan.ark, arkKey), listOf(t, genoa.ark, arkKey), listOf(t, milan.ask, askKey)}
	report := snpReportWith(t, milan, boundData(t), withHostData)
	c := collateralFor(t, milan, genoa)
	c.crls["Milan"], c.crls["Genoa"] = lists, lists
	want := "Milan"
	if bytes.Compare(genoa.ask.Raw, milan.ask.Raw) < 0 {
		want = "Genoa"
	}
	for name, chain := range map[string][][]byte{
		"Milan first": {milan.leaf.Raw, milan.ask.Raw, genoa.ask.Raw},
		"Genoa first": {milan.leaf.Raw, genoa.ask.Raw, milan.ask.Raw},
	} {
		t.Run(name, func(t *testing.T) {
			v := rootsVerifier(t, listView(t, lists...), milan.ark, genoa.ark)
			got, err := v.AppraiseSNP(context.Background(), c, report, chain, testBinding(), snpReference())
			if err != nil {
				t.Fatalf("AppraiseSNP: %v", err)
			}
			if got.Product != want {
				t.Errorf("Product = %q, want %q", got.Product, want)
			}
		})
	}
}

// The leaf's issuer is a root of the store on one path and an intermediate of
// ARK-Milan on the other. Milan's revocation of that key refuses the leaf,
// although no path has the key both below its root and in a passing chain.
func TestSNP_RevokedIssuerKeyEndsAPath(t *testing.T) {
	arkKey, askKey := amdKeys(t)
	spec := defaultLeaf()
	spec.issuerName = "ARK-Genoa"
	f := newSNPFixture(t, spec)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(40),
		Subject:               f.ask.Subject,
		NotBefore:             f.ask.NotBefore,
		NotAfter:              f.ask.NotAfter,
		KeyUsage:              caWithLists,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.SHA384WithRSAPSS,
	}
	root := mustCert(t, tmpl, tmpl, &askKey.PublicKey, askKey)
	genoa := *f
	genoa.ark = root
	report := snpReportWith(t, f, boundData(t), withHostData)
	chain := [][]byte{f.leaf.Raw, f.ask.Raw}
	ofIssuer := listOf(t, root, askKey)
	clean, revoking := listOf(t, f.ark, arkKey), listOf(t, f.ark, arkKey, f.ask)

	for _, tc := range []struct {
		name            string
		view, appraisal []byte // ARK-Milan's list
		verify, want    error
	}{
		{"no list revokes it", clean, clean, nil, nil},
		{"the tenant's view", revoking, clean, collateral.ErrRevoked, collateral.ErrRevoked},
		{"the appraisal's list", clean, revoking, nil, vmevidence.ErrRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := rootsVerifier(t, listView(t, ofIssuer, tc.view), f.ark, root)
			if res, err := v.Verify(context.Background(), snpEvidence(report), chain, boundData(t)); !errors.Is(err, tc.verify) {
				t.Errorf("Verify = %+v, %v, want %v", res, err, tc.verify)
			}
			c := collateralFor(t, f, &genoa)
			c.crls["Milan"], c.crls["Genoa"] = [][]byte{tc.appraisal}, [][]byte{ofIssuer}
			if got, err := v.AppraiseSNP(context.Background(), c, report, chain, testBinding(), snpReference()); !errors.Is(err, tc.want) {
				t.Errorf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// A list that is missing or stale low in the chain hides no revocation that a
// valid list states higher up, and stays a refusal of its own without one.
func TestAppraiseSNP_FaultyListHidesNoRevocation(t *testing.T) {
	f, chain, upper, upperKey := longerChain(t)
	arkKey, askKey := amdKeys(t)
	report := snpReportWith(t, f, boundData(t), withHostData)
	ofARK, ofUpper, ofASK := listOf(t, f.ark, arkKey), listOf(t, upper, upperKey), listOf(t, f.ask, askKey)
	upperRevoked, askRevoked := listOf(t, f.ark, arkKey, upper), listOf(t, upper, upperKey, f.ask)
	spec := currentCRL()
	spec.nextUpdate = time.Now().Add(-time.Minute)
	staleASK := signCRL(t, spec, f.ask, askKey)

	for _, tc := range []struct {
		name  string
		lists [][]byte
		want  error
	}{
		{"every list", [][]byte{ofARK, ofUpper, ofASK}, nil},
		{"none of the ASK", [][]byte{ofARK, ofUpper}, vmevidence.ErrCollateral},
		{"none of the ASK, the ASK is revoked", [][]byte{ofARK, askRevoked}, vmevidence.ErrRevoked},
		{"only the ARK's, which revokes the further intermediate", [][]byte{upperRevoked}, vmevidence.ErrRevoked},
		{"a stale one of the ASK", [][]byte{ofARK, ofUpper, staleASK}, vmevidence.ErrCollateral},
		{"a stale one of the ASK, the ASK is revoked", [][]byte{ofARK, askRevoked, staleASK}, vmevidence.ErrRevoked},
		{"one that does not parse", [][]byte{{0x30}, ofARK, ofUpper, ofASK}, vmevidence.ErrCollateral},
		{"one that does not parse, the ASK is revoked", [][]byte{{0x30}, ofARK, askRevoked}, vmevidence.ErrRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := rootsVerifier(t, listView(t, ofARK, ofUpper, ofASK), f.ark)
			c := collateralFor(t, f)
			c.crls["Milan"] = tc.lists
			got, err := v.AppraiseSNP(context.Background(), c, report, chain, testBinding(), snpReference())
			if !errors.Is(err, tc.want) || (got == nil) != (tc.want != nil) {
				t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// The direct ASK certificate lacks the CRL Sign usage, so the ASK's list
// fails the shortest path; the longer one, whose certificate of that key has
// the usage, passes.
func TestSNP_LongerPathPassesAfterTheShortestFails(t *testing.T) {
	long, _, upper, upperKey := longerChain(t)
	arkKey, askKey := amdKeys(t)
	direct := reissueASK(t, long, x509.KeyUsageCertSign, long.ark, arkKey)
	report := snpReportWith(t, long, boundData(t), withHostData)
	lists := [][]byte{listOf(t, long.ark, arkKey), listOf(t, upper, upperKey), listOf(t, long.ask, askKey)}
	c := collateralFor(t, long)
	c.crls["Milan"] = lists

	for _, tc := range []struct {
		name  string
		chain [][]byte
		want  error
	}{
		{"the shortest path alone", [][]byte{long.leaf.Raw, direct.ask.Raw}, collateral.ErrCollateralUnavailable},
		{"the longer path first", [][]byte{long.leaf.Raw, long.ask.Raw, direct.ask.Raw, upper.Raw}, nil},
		{"the direct path first", [][]byte{long.leaf.Raw, direct.ask.Raw, long.ask.Raw, upper.Raw}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := rootsVerifier(t, listView(t, lists...), long.ark)
			res, err := v.Verify(context.Background(), snpEvidence(report), tc.chain, boundData(t))
			if !errors.Is(err, tc.want) || (res == nil) != (tc.want != nil) {
				t.Errorf("Verify = %+v, %v, want %v", res, err, tc.want)
			}
			got, err := v.AppraiseSNP(context.Background(), c, report, tc.chain, testBinding(), snpReference())
			if !errors.Is(err, tc.want) || (got == nil) != (tc.want != nil) {
				t.Errorf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// The clock passes the expiry of the lists, the TCB info and the QE identity
// after its first readings. One quote is judged at one time, so where the
// clock moves decides nothing.
func TestVerifyTDX_OneEvaluationTime(t *testing.T) {
	f := newTDXFixture(t)
	q := f.quote(t, testNonce)
	view := viewOf(t, testTenant, tdxBundle(t, f, nil))
	start := time.Now()
	for before := 1; before <= 3; before++ {
		v := collateralVerifier(t, f.root, view)
		readings := 0
		vmevidence.SetClock(v, func() time.Time {
			readings++
			if readings > before {
				return start.Add(2 * time.Hour)
			}
			return start
		})
		if _, err := v.Verify(context.Background(), tdxEvidence(q), nil, testNonce); err != nil {
			t.Errorf("the clock moves after reading %d: %v", before, err)
		}
	}
}

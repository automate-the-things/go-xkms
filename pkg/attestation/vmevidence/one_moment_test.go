package vmevidence_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/veraison/corim/corim"
	cose "github.com/veraison/go-cose"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
)

// Snapshot returns c itself: no test changes a fakeCollateral while an
// appraisal reads it.
func (c fakeCollateral) Snapshot(context.Context) (vmevidence.SNPCollateral, error) { return c, nil }

// changingCollateral is a cache that a refresh takes from its first state to
// its second once changeAfter reads were made.
type changingCollateral struct {
	states      [2]fakeCollateral
	changeAfter int
	reads       int
}

func (c *changingCollateral) now() fakeCollateral {
	if c.reads > c.changeAfter {
		return c.states[1]
	}
	return c.states[0]
}

func (c *changingCollateral) Snapshot(context.Context) (vmevidence.SNPCollateral, error) {
	return heldCollateral{state: c.now(), cache: c}, nil
}

func (c *changingCollateral) AMDCRLs(ctx context.Context, product string) ([][]byte, error) {
	c.reads++
	return c.now().AMDCRLs(ctx, product)
}

func (c *changingCollateral) ReferenceValues(ctx context.Context, name string) ([]byte, error) {
	c.reads++
	return c.now().ReferenceValues(ctx, name)
}

func (c *changingCollateral) ReferenceSigners(ctx context.Context) ([]*x509.Certificate, []crypto.PublicKey, error) {
	c.reads++
	return c.now().ReferenceSigners(ctx)
}

// heldCollateral is one state of a changingCollateral. Its reads count too,
// so the cache changes behind a snapshot that is being read.
type heldCollateral struct {
	state fakeCollateral
	cache *changingCollateral
}

func (h heldCollateral) Snapshot(context.Context) (vmevidence.SNPCollateral, error) { return h, nil }

func (h heldCollateral) AMDCRLs(ctx context.Context, product string) ([][]byte, error) {
	h.cache.reads++
	return h.state.AMDCRLs(ctx, product)
}

func (h heldCollateral) ReferenceValues(ctx context.Context, name string) ([]byte, error) {
	h.cache.reads++
	return h.state.ReferenceValues(ctx, name)
}

func (h heldCollateral) ReferenceSigners(ctx context.Context) ([]*x509.Certificate, []crypto.PublicKey, error) {
	h.cache.reads++
	return h.state.ReferenceSigners(ctx)
}

// Each state of the cache refuses the report. An appraisal that took one part
// from the first and another from the second would accept it, so wherever
// between its reads the cache changes, it gives the answer of the first.
func TestAppraiseSNP_RefreshDuringAppraisal(t *testing.T) {
	milan, genoa := twoProducts(t)
	arkKey, _ := amdKeys(t)
	ofMilan, ofGenoa := listOf(t, milan.ark, arkKey), listOf(t, genoa.ark, arkKey)
	milanRevokes, genoaRevokes := listOf(t, milan.ark, arkKey, milan.ask), listOf(t, genoa.ark, arkKey, genoa.ask)
	report := snpReportWith(t, milan, boundData(t), withHostData)
	chain := [][]byte{milan.leaf.Raw, milan.ask.Raw, genoa.ask.Raw}
	// The tenant's view holds no list of ARK-Genoa, so Milan's path is the
	// accepted one.
	v := rootsVerifier(t, listView(t, ofMilan), milan.ark, genoa.ark)

	complete := collateralFor(t, milan, genoa)
	state := func(ofMilan, ofGenoa []byte, edit func(*fakeCollateral)) fakeCollateral {
		c := complete
		c.crls = map[string][][]byte{"Milan": {ofMilan}, "Genoa": {ofGenoa}}
		if edit != nil {
			edit(&c)
		}
		return c
	}
	noValues := func(c *fakeCollateral) { c.corims = nil }
	otherSigner := func(c *fakeCollateral) { c.signers = []crypto.PublicKey{&otherRecipientKey.PublicKey} }

	if _, err := v.AppraiseSNP(context.Background(), state(ofMilan, ofGenoa, nil), report, chain, testBinding(), snpReference()); err != nil {
		t.Fatalf("AppraiseSNP with the parts that accept the report: %v", err)
	}
	for _, tc := range []struct {
		name   string
		states [2]fakeCollateral
		want   [2]error
	}{
		{"the lists of two products",
			[2]fakeCollateral{state(ofMilan, genoaRevokes, nil), state(milanRevokes, ofGenoa, nil)},
			[2]error{vmevidence.ErrRevoked, vmevidence.ErrRevoked}},
		{"the lists and the reference values",
			[2]fakeCollateral{state(ofMilan, ofGenoa, noValues), state(milanRevokes, ofGenoa, nil)},
			[2]error{vmevidence.ErrReference, vmevidence.ErrRevoked}},
		{"the reference values and their signers",
			[2]fakeCollateral{state(ofMilan, ofGenoa, otherSigner), state(ofMilan, ofGenoa, noValues)},
			[2]error{vmevidence.ErrReferenceSigner, vmevidence.ErrReference}},
	} {
		for after := range 4 {
			t.Run(fmt.Sprintf("%s, a change after read %d", tc.name, after), func(t *testing.T) {
				c := &changingCollateral{states: tc.states, changeAfter: after}
				if got, err := v.AppraiseSNP(context.Background(), c, report, chain, testBinding(), snpReference()); !errors.Is(err, tc.want[0]) {
					t.Errorf("during the change: AppraiseSNP = %+v, %v, want %v", got, err, tc.want[0])
				}
				if got, err := v.AppraiseSNP(context.Background(), tc.states[1], report, chain, testBinding(), snpReference()); !errors.Is(err, tc.want[1]) {
					t.Errorf("after the change: AppraiseSNP = %+v, %v, want %v", got, err, tc.want[1])
				}
			})
		}
	}
}

// snapshotOf is a cache whose snapshot is state and err.
type snapshotOf struct {
	fakeCollateral
	state vmevidence.SNPCollateral
	err   error
}

func (c snapshotOf) Snapshot(context.Context) (vmevidence.SNPCollateral, error) {
	return c.state, c.err
}

// A cache that gives no snapshot refuses the report, whatever its live
// contents say.
func TestAppraiseSNP_RefusesWithoutSnapshot(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	complete := collateralFor(t, f)
	report := snpReportWith(t, f, boundData(t), withHostData)
	for name, c := range map[string]snapshotOf{
		"an error": {fakeCollateral: complete, state: complete, err: errStoreDown},
		"none":     {fakeCollateral: complete},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := snpVerifier(t, f).AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), snpReference())
			if !errors.Is(err, vmevidence.ErrCollateral) || !errors.Is(err, c.err) && c.err != nil {
				t.Fatalf("AppraiseSNP = %+v, %v, want ErrCollateral", got, err)
			}
		})
	}
}

// clockAfter reads first once and later from then on.
func clockAfter(first, later time.Time) func() time.Time {
	now := first
	return func() time.Time {
		at := now
		now = later
		return at
	}
}

// The chain ends during the appraisal, and a list or the signed reference
// values are valid only after that. At no time is everything valid, so the
// report is refused at each.
func TestAppraiseSNP_OneEvaluationTime(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	arkKey, _ := amdKeys(t)
	report := snpReportWith(t, f, boundData(t), withHostData)
	before, begins, after := f.leaf.NotAfter.Add(-time.Minute), f.leaf.NotAfter.Add(time.Minute), f.leaf.NotAfter.Add(time.Hour)
	expires := f.leaf.NotAfter.Add(24 * time.Hour)
	list := func(from time.Time) []byte {
		return signCRL(t, crlSpec{thisUpdate: from, nextUpdate: expires}, f.ark, arkKey)
	}
	values := func(from time.Time) []byte {
		t.Helper()
		c := corim.NewUnsignedCorim()
		if err := c.FromCBOR(unsignedSNPCoRIM(t, snpLaunch("Milan", swid.Sha384, measurement()))); err != nil {
			t.Fatalf("read the unsigned corim: %v", err)
		}
		unsigned, err := c.SetRimValidity(expires, &from).ToCBOR()
		if err != nil {
			t.Fatalf("unsigned corim: %v", err)
		}
		signed, err := refvalue.Sign(context.Background(), unsigned, refSignerKey, cose.AlgorithmES256, "tenant reference signer")
		if err != nil {
			t.Fatalf("sign corim: %v", err)
		}
		return signed
	}
	current := f.leaf.NotBefore

	for _, tc := range []struct {
		name         string
		list, values []byte
		want         error // at the time before the chain ends
	}{
		{"everything is valid before the chain ends", list(current), values(current), nil},
		{"the list begins after the chain ends", list(begins), values(current), vmevidence.ErrCollateral},
		{"the reference values begin after the chain ends", list(current), values(begins), vmevidence.ErrReferenceSigner},
	} {
		for _, clock := range []struct {
			name string
			now  func() time.Time
			want error
		}{
			{"the clock moves", clockAfter(before, after), tc.want},
			{"before", clockAfter(before, before), tc.want},
			{"after", clockAfter(after, after), vmevidence.ErrChain},
		} {
			t.Run(tc.name+", "+clock.name, func(t *testing.T) {
				v := rootsVerifier(t, listView(t, list(current)), f.ark)
				vmevidence.SetClock(v, clock.now)
				c := collateralFor(t, f)
				c.crls["Milan"] = [][]byte{tc.list}
				c.corims["snp-guest"] = tc.values
				got, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), snpReference())
				if !errors.Is(err, clock.want) || (got == nil) != (clock.want != nil) {
					t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, clock.want)
				}
			})
		}
	}
}

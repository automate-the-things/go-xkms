package workloadidentity

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/ca/attestext"
)

var (
	testNow    = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	launch     = sha256.Sum256([]byte("unit launch"))
	otherDigit = sha256.Sum256([]byte("other launch"))
	registers  = sha256.Sum256([]byte("registers"))
)

type fakeResults struct {
	results map[string]Result
	err     error
}

func (f fakeResults) Result(_ context.Context, tenant, id string) (Result, error) {
	if f.err != nil {
		return Result{}, f.err
	}
	r, ok := f.results[id]
	if !ok || r.Tenant != tenant {
		return Result{}, ErrResultNotFound
	}
	return r, nil
}

type fakeReleases struct {
	signed map[string][]byte // service -> digest
	err    error
}

func (f fakeReleases) Signed(_ context.Context, _, service string, digest []byte) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	d, ok := f.signed[service]
	return ok && string(d) == string(digest), nil
}

func affirming() Result {
	return Result{
		ID:                 "res-1",
		Tenant:             "acme",
		Node:               "spiffe://xkms.cluster/node/n1",
		Affirming:          true,
		AppraisedAt:        testNow.Add(-5 * time.Minute),
		ValidUntil:         testNow.Add(55 * time.Minute),
		LaunchRegisters:    LaunchRegisters{Algorithm: crypto.SHA256, Digest: registers[:]},
		LaunchMeasurements: [][]byte{otherDigit[:], launch[:]},
	}
}

func gateWith(res Result) *Gate {
	return NewGate(
		fakeResults{results: map[string]Result{res.ID: res}},
		fakeReleases{signed: map[string][]byte{"web.default": launch[:]}},
		WithClock(func() time.Time { return testNow }),
	)
}

func attestedRequest() Request {
	return Request{
		Tenant:            "acme",
		Caller:            "spiffe://xkms.cluster/node/n1",
		Service:           "web.default",
		ResultID:          "res-1",
		LaunchMeasurement: launch[:],
		Required:          true,
	}
}

func TestDecide_AffirmingResultGrantsEvidenceAndDefaultLifetime(t *testing.T) {
	g, err := gateWith(affirming()).Decide(context.Background(), attestedRequest())
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if g.Lifetime != time.Hour {
		t.Fatalf("lifetime = %v, want 1h", g.Lifetime)
	}
	if g.Evidence == nil || g.Evidence.VerdictID != "res-1" {
		t.Fatalf("evidence = %+v, want result res-1", g.Evidence)
	}
	exts, err := g.Extensions()
	if err != nil || len(exts) != 1 {
		t.Fatalf("Extensions = %v, %v", exts, err)
	}
	got, ok, err := attestext.ParseAttestationEvidenceExtension(&x509.Certificate{Extensions: exts})
	if err != nil || !ok {
		t.Fatalf("parse extension: %v", err)
	}
	if got.VerdictID != "res-1" || string(got.PCRDigest) != string(registers[:]) || !got.AttestedAt.Equal(testNow.Add(-5*time.Minute)) {
		t.Fatalf("extension = %+v", got)
	}
}

func TestDecide_Refusals(t *testing.T) {
	cases := []struct {
		name string
		res  func(*Result)
		req  func(*Request)
		want error
	}{
		{"required without result", nil, func(r *Request) { r.ResultID, r.LaunchMeasurement = "", nil }, ErrSVIDAttestationRequired},
		{"result without measurement", nil, func(r *Request) { r.LaunchMeasurement = nil }, ErrSVIDAttestationRequired},
		{"measurement without result", nil, func(r *Request) { r.ResultID = "" }, ErrSVIDAttestationRequired},
		{"unknown result", nil, func(r *Request) { r.ResultID = "res-404" }, ErrSVIDAttestationNotAffirming},
		{"other tenant's result", nil, func(r *Request) { r.Tenant = "other" }, ErrSVIDAttestationNotAffirming},
		{"other node's result", nil, func(r *Request) { r.Caller = "spiffe://xkms.cluster/node/n2" }, ErrSVIDAttestationNotAffirming},
		{"no caller", nil, func(r *Request) { r.Caller = "" }, ErrSVIDAttestationNotAffirming},
		{"not affirming", func(r *Result) { r.Affirming = false }, nil, ErrSVIDAttestationNotAffirming},
		{"expired", func(r *Result) { r.ValidUntil = testNow }, nil, ErrSVIDAttestationNotAffirming},
		{"no validity", func(r *Result) { r.ValidUntil = time.Time{} }, nil, ErrSVIDAttestationNotAffirming},
		{"appraised in the future", func(r *Result) { r.AppraisedAt = testNow.Add(time.Minute) }, nil, ErrSVIDAttestationNotAffirming},
		{"no appraisal time", func(r *Result) { r.AppraisedAt = time.Time{} }, nil, ErrSVIDAttestationNotAffirming},
		{"bad launch registers", func(r *Result) { r.LaunchRegisters.Digest = nil }, nil, ErrSVIDAttestationNotAffirming},
		{"measurement not in log", func(r *Result) { r.LaunchMeasurements = [][]byte{otherDigit[:]} }, nil, ErrSVIDLaunchMeasurementAbsent},
		{"empty log", func(r *Result) { r.LaunchMeasurements = nil }, nil, ErrSVIDLaunchMeasurementAbsent},
		{"release of another service", nil, func(r *Request) { r.Service = "db.default" }, ErrSVIDReleaseNotSigned},
		{"lifetime over 24h", nil, func(r *Request) { r.Lifetime = 24*time.Hour + time.Second }, ErrSVIDLifetimeInvalid},
		{"negative lifetime", nil, func(r *Request) { r.Lifetime = -time.Second }, ErrSVIDLifetimeInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, req := affirming(), attestedRequest()
			if tc.res != nil {
				tc.res(&res)
			}
			if tc.req != nil {
				tc.req(&req)
			}
			g, err := gateWith(res).Decide(context.Background(), req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if g.Evidence != nil || g.Lifetime != 0 {
				t.Fatalf("refusal returned a grant: %+v", g)
			}
		})
	}
}

func TestDecide_NotRequiredWithoutResultIsPlainIssuance(t *testing.T) {
	req := attestedRequest()
	req.Required, req.ResultID, req.LaunchMeasurement, req.Lifetime = false, "", nil, 2*time.Hour
	g, err := gateWith(affirming()).Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if g.Evidence != nil || g.Lifetime != 2*time.Hour {
		t.Fatalf("grant = %+v, want no evidence, 2h", g)
	}
	if exts, err := g.Extensions(); err != nil || exts != nil {
		t.Fatalf("Extensions = %v, %v, want none", exts, err)
	}
}

func TestDecide_NotRequiredStillJudgesACarriedResult(t *testing.T) {
	res := affirming()
	res.Affirming = false
	req := attestedRequest()
	req.Required = false
	if _, err := gateWith(res).Decide(context.Background(), req); !errors.Is(err, ErrSVIDAttestationNotAffirming) {
		t.Fatalf("err = %v, want ErrSVIDAttestationNotAffirming", err)
	}
}

func TestDecide_RenewalReappraises(t *testing.T) {
	res := affirming()
	results := fakeResults{results: map[string]Result{res.ID: res}}
	gate := NewGate(results, fakeReleases{signed: map[string][]byte{"web.default": launch[:]}},
		WithClock(func() time.Time { return testNow }))
	if _, err := gate.Decide(context.Background(), attestedRequest()); err != nil {
		t.Fatalf("first issuance: %v", err)
	}
	// The node's result stops being affirming: the renewal is refused.
	res.Affirming = false
	results.results[res.ID] = res
	if _, err := gate.Decide(context.Background(), attestedRequest()); !errors.Is(err, ErrSVIDAttestationNotAffirming) {
		t.Fatalf("renewal err = %v, want ErrSVIDAttestationNotAffirming", err)
	}
}

func TestDecide_UnreadableStoresRefuse(t *testing.T) {
	boom := errors.New("store down")
	clock := WithClock(func() time.Time { return testNow })
	signed := fakeReleases{signed: map[string][]byte{"web.default": launch[:]}}
	ok := fakeResults{results: map[string]Result{"res-1": affirming()}}
	for name, gate := range map[string]*Gate{
		"no results store":  NewGate(nil, signed, clock),
		"no releases store": NewGate(ok, nil, clock),
		"results error":     NewGate(fakeResults{err: boom}, signed, clock),
		"releases error":    NewGate(ok, fakeReleases{err: boom}, clock),
	} {
		t.Run(name, func(t *testing.T) {
			g, err := gate.Decide(context.Background(), attestedRequest())
			if !errors.Is(err, ErrAppraisalUnavailable) || g.Evidence != nil {
				t.Fatalf("Decide = %+v, %v, want ErrAppraisalUnavailable", g, err)
			}
		})
	}
	// Without an attestation result and without the requirement, no store
	// is consulted.
	req := Request{Tenant: "acme", Service: "web.default"}
	if _, err := NewGate(nil, nil).Decide(context.Background(), req); err != nil {
		t.Fatalf("plain issuance without stores: %v", err)
	}
}

func TestLifetime(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{0: time.Hour, time.Minute: time.Minute, MaxLifetime: MaxLifetime} {
		if got, err := Lifetime(in); err != nil || got != want {
			t.Fatalf("Lifetime(%v) = %v, %v, want %v", in, got, err, want)
		}
	}
}

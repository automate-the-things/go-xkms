package workloadidentity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

const (
	testNode  = "spiffe://acme/node/n1"
	otherNode = "spiffe://acme/node/n2"
	// infraNode is a node enrolled in another tenant than the identity's.
	infraNode = "spiffe://infra/node/n1"
)

var (
	testNow    = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	value      = sha256.Sum256([]byte("instance"))
	otherValue = sha256.Sum256([]byte("another instance"))
	registers  = sha256.Sum256([]byte("registers"))
)

// fakeResults answers as a store does: a result of another node is not
// found. A test gives it one result of a node, the current one.
type fakeResults struct {
	results map[string]Result
	err     error
}

func (f fakeResults) Result(_ context.Context, node, id string) (Result, error) {
	if f.err != nil {
		return Result{}, f.err
	}
	r, ok := f.results[id]
	if !ok || r.Node != node {
		return Result{}, ErrResultNotFound
	}
	return r, nil
}

// signedValue is one reference value of a signed set: the service its
// environment's model names, and the value it lists on a register.
type signedValue struct {
	model string
	pcr   int
	bank  string
	value []byte
}

type setID struct{ owner, name string }

type fakeReleases struct {
	sets  map[setID][]signedValue
	err   error
	asked *int
}

func (f fakeReleases) Signed(_ context.Context, entry LogEntry, service string) (bool, error) {
	if f.asked != nil {
		*f.asked++
	}
	if f.err != nil {
		return false, f.err
	}
	for _, v := range f.sets[setID{entry.SetOwner, entry.SetName}] {
		if v.model == service && v.pcr == entry.PCR && v.bank == entry.Bank && bytes.Equal(v.value, entry.Value) {
			return true, nil
		}
	}
	return false, nil
}

// webSet is the tenant's signed set "web-1.4", which lists value for the
// service web.default.
func webSet() map[setID][]signedValue {
	return map[setID][]signedValue{
		{"acme", "web-1.4"}: {{model: "web.default", pcr: 11, bank: "sha256", value: value[:]}},
	}
}

func entryOf(v []byte, owner, name string) LogEntry {
	return LogEntry{PCR: 11, Bank: "sha256", Value: v, SetOwner: owner, SetName: name, Proven: true, Listed: true}
}

func affirming() Result {
	return Result{
		ID:           "res-1",
		Node:         testNode,
		Affirming:    true,
		EvidenceAt:   testNow.Add(-6 * time.Minute),
		AppraisedAt:  testNow.Add(-5 * time.Minute),
		ValidUntil:   testNow.Add(4 * time.Minute),
		LogRegisters: LogRegisters{Algorithm: crypto.SHA256, Digest: registers[:]},
		LogEntries:   []LogEntry{entryOf(otherValue[:], "globex", "db-2"), entryOf(value[:], "acme", "web-1.4")},
	}
}

func testClock() Option { return WithClock(func() time.Time { return testNow }) }

func gateWith(res Result) *Gate {
	return NewGate(fakeResults{results: map[string]Result{res.ID: res}}, fakeReleases{sets: webSet()}, testClock())
}

func attestedRequest() Request {
	return Request{
		Tenant:   "acme",
		Caller:   testNode,
		Service:  "web.default",
		ResultID: "res-1",
		LogValue: value[:],
		Required: true,
	}
}

// wantRefusal checks the error and that no grant came with it.
func wantRefusal(t *testing.T, g Grant, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
	if g.Evidence != nil || g.Lifetime != 0 {
		t.Fatalf("refusal returned a grant: %+v", g)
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
	got, ok, err := ca.ParseAttestationEvidenceExtension(&x509.Certificate{Extensions: exts})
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
		{"required, neither field", nil, func(r *Request) { r.ResultID, r.LogValue = "", nil }, ErrSVIDAttestationRequired},
		{"unknown result", nil, func(r *Request) { r.ResultID = "res-404" }, ErrSVIDAttestationNotAffirming},
		{"other node's result", nil, func(r *Request) { r.Caller = otherNode }, ErrSVIDAttestationNotAffirming},
		{"no caller", nil, func(r *Request) { r.Caller = "" }, ErrSVIDAttestationNotAffirming},
		{"no caller and a result of no node", func(r *Result) { r.Node = "" }, func(r *Request) { r.Caller = "" }, ErrSVIDAttestationNotAffirming},
		{"not affirming", func(r *Result) { r.Affirming = false }, nil, ErrSVIDAttestationNotAffirming},
		{"expired", func(r *Result) { r.ValidUntil = testNow }, nil, ErrSVIDAttestationNotAffirming},
		{"no validity", func(r *Result) { r.ValidUntil = time.Time{} }, nil, ErrSVIDAttestationNotAffirming},
		{"appraised in the future", func(r *Result) { r.AppraisedAt = testNow.Add(time.Minute) }, nil, ErrSVIDAttestationNotAffirming},
		{"no appraisal time", func(r *Result) { r.AppraisedAt = time.Time{} }, nil, ErrSVIDAttestationNotAffirming},
		{"evidence from the future", func(r *Result) { r.EvidenceAt = testNow.Add(time.Minute) }, nil, ErrSVIDAttestationNotAffirming},
		{"no evidence time", func(r *Result) { r.EvidenceAt = time.Time{} }, nil, ErrSVIDAttestationNotAffirming},
		{"evidence too old", func(r *Result) { r.EvidenceAt = testNow.Add(-31 * time.Minute) }, nil, ErrSVIDAttestationNotAffirming},
		{"bad log registers", func(r *Result) { r.LogRegisters.Digest = nil }, nil, ErrSVIDAttestationNotAffirming},
		{"value not in the log", func(r *Result) { r.LogEntries = r.LogEntries[:1] }, nil, ErrSVIDLogValueAbsent},
		{"empty log", func(r *Result) { r.LogEntries = nil }, nil, ErrSVIDLogValueAbsent},
		{"release of another service", nil, func(r *Request) { r.Service = "db.default" }, ErrSVIDReleaseNotSigned},
		{"no tenant and a set of no owner", func(r *Result) { r.LogEntries[1].SetOwner = "" }, func(r *Request) { r.Tenant = "" }, ErrSVIDReleaseNotSigned},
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
			wantRefusal(t, g, err, tc.want)
		})
	}
}

func TestDecide_ValueNeitherProvenNorListed(t *testing.T) {
	for name, change := range map[string]func(*LogEntry){
		"absent":                func(e *LogEntry) { e.Value = otherValue[:] },
		"proven and not listed": func(e *LogEntry) { e.Listed = false },
		"listed and not proven": func(e *LogEntry) { e.Proven = false },
		"neither":               func(e *LogEntry) { e.Proven, e.Listed = false, false },
	} {
		t.Run(name, func(t *testing.T) {
			res := affirming()
			change(&res.LogEntries[1])
			g, err := gateWith(res).Decide(context.Background(), attestedRequest())
			wantRefusal(t, g, err, ErrSVIDLogValueAbsent)
		})
	}
	// Two entries of the value, one only proven and one only listed, are
	// not one entry that is both.
	t.Run("split over two entries", func(t *testing.T) {
		res := affirming()
		proven, listed := res.LogEntries[1], res.LogEntries[1]
		proven.Listed, listed.Proven = false, false
		res.LogEntries = []LogEntry{proven, listed}
		g, err := gateWith(res).Decide(context.Background(), attestedRequest())
		wantRefusal(t, g, err, ErrSVIDLogValueAbsent)
	})
}

func TestDecide_SetOfAnotherTenantRefused(t *testing.T) {
	// The other tenant signed a set that names this tenant's service.
	sets := map[setID][]signedValue{{"globex", "web-1.4"}: webSet()[setID{"acme", "web-1.4"}]}
	res := affirming()
	res.LogEntries[1].SetOwner = "globex"
	asked := 0
	gate := NewGate(fakeResults{results: map[string]Result{res.ID: res}}, fakeReleases{sets: sets, asked: &asked}, testClock())
	g, err := gate.Decide(context.Background(), attestedRequest())
	wantRefusal(t, g, err, ErrSVIDReleaseNotSigned)
	if asked != 0 {
		t.Fatalf("another tenant's set was read %d times", asked)
	}
	if strings.Contains(err.Error(), "globex") {
		t.Fatalf("the refusal names the other tenant: %v", err)
	}

	// The same value under a set of this tenant, later in the log, counts.
	res.LogEntries = append(res.LogEntries, entryOf(value[:], "acme", "web-1.4"))
	if _, err := gateWith(res).Decide(context.Background(), attestedRequest()); err != nil {
		t.Fatalf("value also under the tenant's own set: %v", err)
	}
}

func TestDecide_NodeOfAnotherTenantServesThisOne(t *testing.T) {
	res := affirming()
	res.Node = infraNode
	req := attestedRequest()
	req.Caller = infraNode
	g, err := gateWith(res).Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if g.Evidence == nil || g.Evidence.VerdictID != "res-1" {
		t.Fatalf("evidence = %+v, want result res-1", g.Evidence)
	}
}

func TestDecide_SetNamesNoServiceOrAnother(t *testing.T) {
	for _, tc := range []struct{ name, model, service string }{
		{"no service", "", "web.default"},
		{"another service", "db.default", "web.default"},
		{"the service in another namespace", "web.prod", "web.default"},
		{"no service, and none asked for", "", ""},
		{"a model that is no service name", "SEV-SNP", "SEV-SNP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sets := webSet()
			sets[setID{"acme", "web-1.4"}][0].model = tc.model
			gate := NewGate(fakeResults{results: map[string]Result{"res-1": affirming()}}, fakeReleases{sets: sets}, testClock())
			req := attestedRequest()
			req.Service = tc.service
			g, err := gate.Decide(context.Background(), req)
			wantRefusal(t, g, err, ErrSVIDReleaseNotSigned)
		})
	}
}

func TestDecide_ValueWithdrawnSinceTheResult(t *testing.T) {
	sets := webSet()
	asked := 0
	gate := NewGate(fakeResults{results: map[string]Result{"res-1": affirming()}}, fakeReleases{sets: sets, asked: &asked}, testClock())
	if _, err := gate.Decide(context.Background(), attestedRequest()); err != nil {
		t.Fatalf("before the withdrawal: %v", err)
	}
	// The result still says the value is listed; the set no longer does.
	delete(sets, setID{"acme", "web-1.4"})
	g, err := gate.Decide(context.Background(), attestedRequest())
	wantRefusal(t, g, err, ErrSVIDReleaseNotSigned)

	// Many instances of one value under one set are one question.
	res := affirming()
	for range 50 {
		res.LogEntries = append(res.LogEntries, res.LogEntries[1])
	}
	asked = 0
	gate = NewGate(fakeResults{results: map[string]Result{"res-1": res}}, fakeReleases{sets: sets, asked: &asked}, testClock())
	g, err = gate.Decide(context.Background(), attestedRequest())
	wantRefusal(t, g, err, ErrSVIDReleaseNotSigned)
	if asked != 1 {
		t.Fatalf("one set was asked %d times", asked)
	}
}

func TestDecide_EvidenceOlderThanHalfTheLifetime(t *testing.T) {
	for _, lifetime := range []time.Duration{time.Hour, 20 * time.Minute, 24 * time.Hour} {
		t.Run(lifetime.String(), func(t *testing.T) {
			req := attestedRequest()
			req.Lifetime = lifetime
			res := affirming()
			res.ValidUntil = testNow.Add(time.Hour)

			res.EvidenceAt = testNow.Add(-lifetime / 2)
			g, err := gateWith(res).Decide(context.Background(), req)
			if err != nil || g.Lifetime != lifetime {
				t.Fatalf("evidence of half the lifetime: %+v, %v", g, err)
			}

			// A recent appraisal of old evidence does not make it younger.
			res.EvidenceAt, res.AppraisedAt = testNow.Add(-lifetime/2-time.Second), testNow
			g, err = gateWith(res).Decide(context.Background(), req)
			wantRefusal(t, g, err, ErrSVIDAttestationNotAffirming)
			wantRefusal(t, g, err, ErrSVIDEvidenceTooOld)
		})
	}

	// Past its validity a round is wanted too, however long the lifetime.
	res := affirming()
	res.ValidUntil = testNow
	g, err := gateWith(res).Decide(context.Background(), attestedRequest())
	wantRefusal(t, g, err, ErrSVIDEvidenceTooOld)

	// A round does not help a node that has no standing for another reason.
	res.Affirming = false
	g, err = gateWith(res).Decide(context.Background(), attestedRequest())
	wantRefusal(t, g, err, ErrSVIDAttestationNotAffirming)
	if errors.Is(err, ErrSVIDEvidenceTooOld) {
		t.Fatalf("a result that is not affirming asks for a round: %v", err)
	}
}

// carelessResults returns what it holds for the identifier, whoever asks.
type carelessResults struct{ res Result }

func (c carelessResults) Result(context.Context, string, string) (Result, error) { return c.res, nil }

func TestDecide_OneAnswerForUnknownAndForeignResults(t *testing.T) {
	otherNodes, otherTenants, stale := affirming(), affirming(), affirming()
	otherNodes.Node = otherNode
	otherTenants.Node = infraNode
	stale.Node, stale.Affirming, stale.ValidUntil = otherNode, false, testNow.Add(-time.Hour)
	want := ""
	for _, tc := range []struct {
		name  string
		store Results
	}{
		{"unknown", fakeResults{}},
		{"unknown, with the store's own words", fakeResults{err: fmt.Errorf("held for %s: %w", otherNode, ErrResultNotFound)}},
		{"another node's", carelessResults{otherNodes}},
		{"another tenant's", carelessResults{otherTenants}},
		{"another node's, not affirming and old", carelessResults{stale}},
	} {
		asked := 0
		g, err := NewGate(tc.store, fakeReleases{sets: webSet(), asked: &asked}, testClock()).Decide(context.Background(), attestedRequest())
		wantRefusal(t, g, err, ErrSVIDAttestationNotAffirming)
		if errors.Is(err, ErrResultNotFound) || errors.Is(err, ErrSVIDEvidenceTooOld) {
			t.Errorf("%s: the error's type tells the cases apart: %v", tc.name, err)
		}
		if want == "" {
			want = err.Error()
		}
		if err.Error() != want {
			t.Errorf("%s: %q, want the one answer %q", tc.name, err, want)
		}
		if asked != 0 {
			t.Errorf("%s: a signed set was read", tc.name)
		}
	}
}

func TestDecide_OneFieldWithoutTheOtherRefused(t *testing.T) {
	for _, required := range []bool{true, false} {
		for name, change := range map[string]func(*Request){
			"result without value": func(r *Request) { r.LogValue = nil },
			"value without result": func(r *Request) { r.ResultID = "" },
		} {
			t.Run(fmt.Sprintf("%s, required %t", name, required), func(t *testing.T) {
				req := attestedRequest()
				req.Required = required
				change(&req)
				g, err := gateWith(affirming()).Decide(context.Background(), req)
				wantRefusal(t, g, err, ErrSVIDAttestationRequired)
			})
		}
	}
}

func TestDecide_NotRequiredWithoutResultIsPlainIssuance(t *testing.T) {
	req := attestedRequest()
	req.Required, req.ResultID, req.LogValue, req.Lifetime = false, "", nil, 2*time.Hour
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
	gate := NewGate(results, fakeReleases{sets: webSet()}, testClock())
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

// resultHistory keeps every result of a node, the newest last, and answers
// for the newest alone.
type resultHistory map[string][]Result

func (h resultHistory) Result(_ context.Context, node, id string) (Result, error) {
	if all := h[node]; len(all) > 0 && all[len(all)-1].ID == id {
		return all[len(all)-1], nil
	}
	return Result{}, ErrResultNotFound
}

func TestDecide_SupersededResultIsUnknown(t *testing.T) {
	// Both results are affirming and recent; only the older one's log holds
	// the value.
	older, newer := affirming(), affirming()
	older.ID = "res-0"
	newer.EvidenceAt, newer.AppraisedAt = testNow.Add(-2*time.Minute), testNow.Add(-time.Minute)
	newer.LogEntries = newer.LogEntries[:1]
	store := resultHistory{testNode: {older}}
	asked := 0
	gate := NewGate(store, fakeReleases{sets: webSet(), asked: &asked}, testClock())
	req := attestedRequest()
	req.ResultID = older.ID
	if _, err := gate.Decide(context.Background(), req); err != nil {
		t.Fatalf("while it is the current result: %v", err)
	}

	store[testNode] = append(store[testNode], newer)
	asked = 0
	g, err := gate.Decide(context.Background(), req)
	wantRefusal(t, g, err, ErrSVIDAttestationNotAffirming)
	if asked != 0 {
		t.Fatalf("a signed set was read %d times for a superseded result", asked)
	}
	_, unknown := NewGate(fakeResults{}, fakeReleases{}, testClock()).Decide(context.Background(), req)
	if errors.Is(err, ErrSVIDEvidenceTooOld) || err.Error() != unknown.Error() {
		t.Fatalf("superseded: %v, want the answer for an unknown result: %v", err, unknown)
	}
	req.ResultID = newer.ID
	g, err = gate.Decide(context.Background(), req)
	wantRefusal(t, g, err, ErrSVIDLogValueAbsent)
}

// slowReleases takes the given time for each answer.
type slowReleases struct {
	fakeReleases
	now  *time.Time
	each time.Duration
}

func (r slowReleases) Signed(ctx context.Context, entry LogEntry, service string) (bool, error) {
	*r.now = r.now.Add(r.each)
	return r.fakeReleases.Signed(ctx, entry, service)
}

func TestDecide_EvidenceExpiresDuringTheDecision(t *testing.T) {
	for name, change := range map[string]func(*Result, time.Time){
		"end of the validity": func(r *Result, last time.Time) { r.ValidUntil = last.Add(time.Nanosecond) },
		"half of the lifetime": func(r *Result, last time.Time) {
			r.ValidUntil, r.EvidenceAt = testNow.Add(time.Hour), last.Add(-DefaultLifetime/2)
		},
	} {
		t.Run(name, func(t *testing.T) {
			// Two sets are asked, a minute each; only the second lists the
			// value, and it is asked twice more at the end. The evidence counts
			// until four minutes from now, so the last answer decides.
			res := affirming()
			res.LogEntries = append([]LogEntry{entryOf(value[:], "acme", "web-1.3")}, res.LogEntries...)
			change(&res, testNow.Add(4*time.Minute))
			decide := func(each time.Duration) (Grant, error) {
				now := testNow
				return NewGate(
					fakeResults{results: map[string]Result{res.ID: res}},
					slowReleases{fakeReleases: fakeReleases{sets: webSet()}, now: &now, each: each},
					WithClock(func() time.Time { return now }),
				).Decide(context.Background(), attestedRequest())
			}
			if _, err := decide(time.Minute); err != nil {
				t.Fatalf("answers just inside the limit: %v", err)
			}
			g, err := decide(time.Minute + time.Nanosecond)
			wantRefusal(t, g, err, ErrSVIDAttestationNotAffirming)
			wantRefusal(t, g, err, ErrSVIDEvidenceTooOld)
		})
	}
}

// releasesDuring runs during before it answers, as a signed set that takes its
// time while something else changes.
type releasesDuring struct {
	fakeReleases
	during func()
}

func (r releasesDuring) Signed(ctx context.Context, entry LogEntry, service string) (bool, error) {
	r.during()
	return r.fakeReleases.Signed(ctx, entry, service)
}

// storeFunc is a Results of one function.
type storeFunc func(node, id string) (Result, error)

func (f storeFunc) Result(_ context.Context, node, id string) (Result, error) { return f(node, id) }

// The grant rests on the node's current result as it is after the last signed
// set was asked.
func TestDecide_ResultReplacedDuringTheDecision(t *testing.T) {
	boom := errors.New("store down")
	change := func(f func(*Result)) func() (Result, error) {
		return func() (Result, error) {
			res := affirming()
			f(&res)
			return res, nil
		}
	}
	// A store that answers only for the current result does not know the
	// identifier once a newer result has taken its place.
	newer := func(f func(*Result)) func() (Result, error) {
		return func() (Result, error) {
			res := affirming()
			res.ID = "res-2"
			f(&res)
			return resultHistory{testNode: {affirming(), res}}.Result(context.Background(), testNode, "res-1")
		}
	}
	_, unknown := NewGate(fakeResults{}, fakeReleases{}, testClock()).Decide(context.Background(), attestedRequest())
	for _, tc := range []struct {
		name string
		then func() (Result, error)
		want error
		// text is the whole refusal, where one is prescribed.
		text string
	}{
		{"a newer affirming one without the workload", newer(func(r *Result) { r.LogEntries = r.LogEntries[:1] }), ErrSVIDAttestationNotAffirming, unknown.Error()},
		{"a newer one that is not affirming", newer(func(r *Result) { r.Affirming = false }), ErrSVIDAttestationNotAffirming, unknown.Error()},
		{"a store that answers with another identifier", change(func(r *Result) { r.ID = "res-2" }), ErrSVIDAttestationNotAffirming, unknown.Error()},
		{"a store that answers with another node's", change(func(r *Result) { r.Node = otherNode }), ErrSVIDAttestationNotAffirming, unknown.Error()},
		{"the standing ended", change(func(r *Result) { r.Affirming = false }), ErrSVIDAttestationNotAffirming, ""},
		{"the workload is gone from the log", change(func(r *Result) { r.LogEntries = r.LogEntries[:1] }), ErrSVIDLogValueAbsent, ""},
		{"the entry is no longer proven", change(func(r *Result) { r.LogEntries[1].Proven = false }), ErrSVIDLogValueAbsent, ""},
		{"the entry is no longer listed", change(func(r *Result) { r.LogEntries[1].Listed = false }), ErrSVIDLogValueAbsent, ""},
		{"the value is under a set that was not asked", change(func(r *Result) { r.LogEntries[1].SetName = "web-1.5" }), ErrSVIDLogValueAbsent, ""},
		{"the value is on a register that was not asked", change(func(r *Result) { r.LogEntries[1].PCR = 12 }), ErrSVIDLogValueAbsent, ""},
		{"the store fails", func() (Result, error) { return Result{}, boom }, ErrAppraisalUnavailable, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := change(func(*Result) {})
			gate := NewGate(
				storeFunc(func(string, string) (Result, error) { return current() }),
				releasesDuring{fakeReleases{sets: webSet()}, func() { current = tc.then }},
				testClock(),
			)
			g, err := gate.Decide(context.Background(), attestedRequest())
			wantRefusal(t, g, err, tc.want)
			if errors.Is(err, ErrSVIDEvidenceTooOld) || errors.Is(err, ErrResultNotFound) {
				t.Errorf("the refusal says more than it may: %v", err)
			}
			if tc.text != "" && err.Error() != tc.text {
				t.Errorf("refusal = %q, want the one for an unknown result %q", err, tc.text)
			}
		})
	}
}

// A clock that is set back during the decision does not make evidence from the
// future look recent.
func TestDecide_ClockSetBackDuringTheDecision(t *testing.T) {
	for _, tc := range []struct {
		name    string
		back    time.Duration
		refused bool
	}{
		{"to the appraisal", 5 * time.Minute, false},
		{"before the appraisal", 5*time.Minute + time.Nanosecond, true},
		{"before the evidence", 6*time.Minute + time.Nanosecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// In the last case only the evidence may lie in the future.
			res := affirming()
			if tc.back > 6*time.Minute {
				res.AppraisedAt = res.EvidenceAt.Add(-time.Minute)
			}
			now := testNow
			gate := NewGate(
				fakeResults{results: map[string]Result{res.ID: res}},
				releasesDuring{fakeReleases{sets: webSet()}, func() { now = testNow.Add(-tc.back) }},
				WithClock(func() time.Time { return now }),
			)
			g, err := gate.Decide(context.Background(), attestedRequest())
			if !tc.refused {
				if err != nil {
					t.Fatalf("Decide: %v", err)
				}
				return
			}
			wantRefusal(t, g, err, ErrSVIDAttestationNotAffirming)
			if errors.Is(err, ErrSVIDEvidenceTooOld) {
				t.Fatalf("a time in the future asks for a new round: %v", err)
			}
		})
	}
}

// The clock may also move while the result is read the last time: its times are
// judged by a reading made after that.
func TestDecide_ClockMovesDuringTheLastRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		// evidence is the time of the evidence and the appraisal, and move how
		// far the clock moves, both from testNow on.
		evidence, move time.Duration
		refused, old   bool
	}{
		{"forward, just inside the validity", -5 * time.Minute, 4*time.Minute - time.Nanosecond, false, false},
		{"forward, to the end of the validity", -5 * time.Minute, 4 * time.Minute, true, true},
		{"back, to the evidence", -5 * time.Minute, -5 * time.Minute, false, false},
		{"back, before the evidence", -5 * time.Minute, -5*time.Minute - time.Nanosecond, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := affirming()
			res.EvidenceAt, res.AppraisedAt = testNow.Add(tc.evidence), testNow.Add(tc.evidence)
			if tc.refused && !tc.old {
				// Only the evidence may lie in the future.
				res.AppraisedAt = res.EvidenceAt.Add(-time.Minute)
			}
			now, reads := testNow, 0
			gate := NewGate(
				storeFunc(func(string, string) (Result, error) {
					if reads++; reads == 3 {
						now = testNow.Add(tc.move)
					}
					return res, nil
				}),
				fakeReleases{sets: webSet()},
				WithClock(func() time.Time { return now }),
			)
			g, err := gate.Decide(context.Background(), attestedRequest())
			if reads != 3 {
				t.Fatalf("the result was read %d times, want 3", reads)
			}
			if !tc.refused {
				if err != nil {
					t.Fatalf("Decide: %v", err)
				}
				return
			}
			wantRefusal(t, g, err, ErrSVIDAttestationNotAffirming)
			if old := errors.Is(err, ErrSVIDEvidenceTooOld); old != tc.old {
				t.Fatalf("asks for a new round = %t, want %t: %v", old, tc.old, err)
			}
		})
	}
}

// A signed set that changes while the result is read the second time decides
// by what it says after that read. The refusals keep their order there.
func TestDecide_ReleaseWithdrawnDuringTheSecondRead(t *testing.T) {
	boom := errors.New("store down")
	old := func(r *Result) { r.EvidenceAt = testNow.Add(-31 * time.Minute) }
	badRegisters := func(r *Result) { r.LogRegisters.Digest = nil }
	for _, tc := range []struct {
		name string
		// result changes the second result, and releases answers after it.
		result   []func(*Result)
		releases fakeReleases
		want     error
	}{
		{"still signed", nil, fakeReleases{sets: webSet()}, nil},
		{"withdrawn", nil, fakeReleases{}, ErrSVIDReleaseNotSigned},
		{"the store fails", nil, fakeReleases{err: boom}, ErrAppraisalUnavailable},
		{"the store fails with the word of a refusal", nil, fakeReleases{err: ErrSVIDReleaseNotSigned}, ErrAppraisalUnavailable},
		{"withdrawn, registers that do not encode, old", []func(*Result){badRegisters, old}, fakeReleases{}, ErrSVIDReleaseNotSigned},
		{"withdrawn, and the entry is gone", []func(*Result){func(r *Result) { r.LogEntries = r.LogEntries[:1] }}, fakeReleases{}, ErrSVIDLogValueAbsent},
		{"withdrawn, and the standing ended", []func(*Result){func(r *Result) { r.Affirming = false }}, fakeReleases{}, ErrSVIDAttestationNotAffirming},
	} {
		t.Run(tc.name, func(t *testing.T) {
			releases, reads := fakeReleases{sets: webSet()}, 0
			gate := NewGate(
				storeFunc(func(string, string) (Result, error) {
					res := affirming()
					if reads++; reads == 2 {
						releases = tc.releases
						for _, change := range tc.result {
							change(&res)
						}
					}
					return res, nil
				}),
				releasesFunc(func(entry LogEntry, service string) (bool, error) {
					return releases.Signed(context.Background(), entry, service)
				}),
				testClock(),
			)
			g, err := gate.Decide(context.Background(), attestedRequest())
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Decide: %v", err)
				}
				return
			}
			wantRefusal(t, g, err, tc.want)
			if errors.Is(err, ErrSVIDEvidenceTooOld) {
				t.Fatalf("a new round would not help: %v", err)
			}
		})
	}
}

// What happens to the result while the signed set gives the answer between the
// last two reads decides too: that answer counts only for a result that stayed
// the same around it.
func TestDecide_ResultChangesBetweenTheLastTwoReads(t *testing.T) {
	boom := errors.New("store down")
	_, unknown := NewGate(fakeResults{}, fakeReleases{}, testClock()).Decide(context.Background(), attestedRequest())
	for _, tc := range []struct {
		name string
		// change is made to the result, newer takes its place and err is the
		// store's, all during that call; withdrawn is the call's answer.
		change    func(*Result)
		newer     bool
		err       error
		withdrawn bool
		want      error
		text      string
	}{
		{name: "nothing happens"},
		{name: "put on hold", change: func(r *Result) { r.Affirming = false }, want: ErrSVIDAttestationNotAffirming},
		{name: "put on hold, and the release withdrawn", change: func(r *Result) { r.Affirming = false }, withdrawn: true, want: ErrSVIDAttestationNotAffirming},
		{name: "superseded", newer: true, want: ErrSVIDAttestationNotAffirming, text: unknown.Error()},
		{name: "the store fails", err: boom, want: ErrAppraisalUnavailable},
		{name: "the entry is gone", change: func(r *Result) { r.LogEntries = r.LogEntries[:1] }, want: ErrSVIDLogValueAbsent},
		{name: "the entry is no longer listed", change: func(r *Result) { r.LogEntries[1].Listed = false }, want: ErrSVIDLogValueAbsent},
		{name: "other registers in the same buffer", change: func(r *Result) { copy(r.LogRegisters.Digest, otherValue[:]) }, want: ErrSVIDAttestationNotAffirming},
		{name: "another appraisal time", change: func(r *Result) { r.AppraisedAt = r.AppraisedAt.Add(time.Second) }, want: ErrSVIDAttestationNotAffirming},
		{name: "an earlier appraisal time", change: func(r *Result) { r.AppraisedAt = r.AppraisedAt.Add(-time.Second) }, want: ErrSVIDAttestationNotAffirming},
		{name: "a later evidence time", change: func(r *Result) { r.EvidenceAt = r.EvidenceAt.Add(time.Second) }, want: ErrSVIDAttestationNotAffirming},
		{name: "an earlier evidence time", change: func(r *Result) { r.EvidenceAt = r.EvidenceAt.Add(-time.Second) }, want: ErrSVIDAttestationNotAffirming},
		{name: "a later end of the validity", change: func(r *Result) { r.ValidUntil = r.ValidUntil.Add(time.Second) }, want: ErrSVIDAttestationNotAffirming},
		{name: "an earlier end of the validity", change: func(r *Result) { r.ValidUntil = r.ValidUntil.Add(-time.Second) }, want: ErrSVIDAttestationNotAffirming},
		{name: "the release withdrawn", withdrawn: true, want: ErrSVIDReleaseNotSigned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := affirming()
			res.LogRegisters.Digest = bytes.Clone(registers[:])
			history := resultHistory{testNode: {res}}
			var storeErr error
			reads, calls := 0, 0
			gate := NewGate(
				storeFunc(func(node, id string) (Result, error) {
					reads++
					if storeErr != nil {
						return Result{}, storeErr
					}
					return history.Result(context.Background(), node, id)
				}),
				releasesFunc(func(entry LogEntry, service string) (bool, error) {
					if calls++; calls != 2 {
						return fakeReleases{sets: webSet()}.Signed(context.Background(), entry, service)
					}
					storeErr = tc.err
					if tc.change != nil {
						// The log is copied: the slice of an earlier read stays as it was.
						now := history[testNode][0]
						now.LogEntries = append([]LogEntry(nil), now.LogEntries...)
						tc.change(&now)
						history[testNode] = []Result{now}
					}
					if tc.newer {
						newer := affirming()
						newer.ID = "res-2"
						history[testNode] = append(history[testNode], newer)
					}
					return !tc.withdrawn, nil
				}),
				testClock(),
			)
			g, err := gate.Decide(context.Background(), attestedRequest())
			// Only a result that stayed the same is worth a last question to the set.
			wantCalls := 2
			if tc.want == nil {
				wantCalls = 3
			}
			if calls != wantCalls || reads != 3 {
				t.Fatalf("the set was asked %d times and the result read %d times, want %d and 3", calls, reads, wantCalls)
			}
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Decide: %v", err)
				}
				return
			}
			wantRefusal(t, g, err, tc.want)
			if errors.Is(err, ErrSVIDEvidenceTooOld) || errors.Is(err, ErrResultNotFound) {
				t.Errorf("the refusal says more than it may: %v", err)
			}
			if tc.text != "" && err.Error() != tc.text {
				t.Errorf("refusal = %q, want the one for an unknown result %q", err, tc.text)
			}
		})
	}
}

// A signed set that cannot be read is an outage, whatever the read of the result
// after it says.
func TestDecide_SignedSetOutageIsNotHiddenByTheResult(t *testing.T) {
	boom, other := errors.New("store down"), errors.New("result store down")
	for name, after := range map[string]func(*Result) error{
		"the entry is still there":      func(*Result) error { return nil },
		"the entry is gone":             func(r *Result) error { r.LogEntries = r.LogEntries[:1]; return nil },
		"the entry is no longer listed": func(r *Result) error { r.LogEntries[1].Listed = false; return nil },
		"superseded":                    func(*Result) error { return ErrResultNotFound },
		"another identifier":            func(r *Result) error { r.ID = "res-2"; return nil },
		"put on hold":                   func(r *Result) error { r.Affirming = false; return nil },
		"changed times":                 func(r *Result) error { r.ValidUntil = r.ValidUntil.Add(time.Second); return nil },
		"the result store fails too":    func(*Result) error { return other },
	} {
		t.Run(name, func(t *testing.T) {
			failed, calls, reads := false, 0, 0
			gate := NewGate(
				storeFunc(func(string, string) (Result, error) {
					reads++
					res := affirming()
					if failed {
						if err := after(&res); err != nil {
							return Result{}, err
						}
					}
					return res, nil
				}),
				releasesFunc(func(LogEntry, string) (bool, error) {
					if calls++; calls == 2 {
						failed = true
						return false, boom
					}
					return true, nil
				}),
				testClock(),
			)
			g, err := gate.Decide(context.Background(), attestedRequest())
			wantRefusal(t, g, err, ErrAppraisalUnavailable)
			wantRefusal(t, g, err, boom)
			if errors.Is(err, ErrSVIDLogValueAbsent) || errors.Is(err, ErrSVIDAttestationNotAffirming) {
				t.Fatalf("an outage is reported as a refusal: %v", err)
			}
			if calls != 2 || reads != 3 {
				t.Fatalf("the set was asked %d times and the result read %d times, want 2 and 3", calls, reads)
			}
		})
	}
}

// The outage of the last question to the signed set is not hidden either, by a
// clock that was set back before the appraisal meanwhile.
func TestDecide_LastOutageIsNotHiddenByTheStanding(t *testing.T) {
	boom := errors.New("store down")
	now, calls := testNow, 0
	gate := NewGate(
		fakeResults{results: map[string]Result{"res-1": affirming()}},
		releasesFunc(func(LogEntry, string) (bool, error) {
			if calls++; calls == 3 {
				now = testNow.Add(-time.Hour)
				return false, boom
			}
			return true, nil
		}),
		WithClock(func() time.Time { return now }),
	)
	g, err := gate.Decide(context.Background(), attestedRequest())
	wantRefusal(t, g, err, ErrAppraisalUnavailable)
	wantRefusal(t, g, err, boom)
	if errors.Is(err, ErrSVIDAttestationNotAffirming) {
		t.Fatalf("an outage is reported as a refusal: %v", err)
	}
}

// A result that had grown too old when the signed set was last asked is not made
// good by a later time in the read that follows.
func TestDecide_LaterTimesDoNotRenewAnOldResult(t *testing.T) {
	for name, old := range map[string]func(*Result){
		"end of the validity": func(r *Result) { r.ValidUntil = testNow.Add(-time.Second) },
		"evidence time":       func(r *Result) { r.EvidenceAt = testNow.Add(-DefaultLifetime/2 - time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			reads := 0
			gate := NewGate(
				storeFunc(func(string, string) (Result, error) {
					res := affirming()
					if reads++; reads == 2 {
						old(&res)
					}
					return res, nil
				}),
				fakeReleases{sets: webSet()},
				testClock(),
			)
			g, err := gate.Decide(context.Background(), attestedRequest())
			wantRefusal(t, g, err, ErrSVIDAttestationNotAffirming)
			if errors.Is(err, ErrSVIDEvidenceTooOld) {
				t.Fatalf("a changed result asks for a new round: %v", err)
			}
		})
	}
}

// callHooks runs a function at the start of the numbered call of each store, as
// something that happens while the call is pending: the answer is the one after
// it.
type callHooks struct {
	result, signed map[int]func(context.Context) error
}

// gate returns a gate whose stores answer from history and *sets.
func (h callHooks) gate(history resultHistory, sets *map[setID][]signedValue) (gate *Gate, reads, calls *int) {
	reads, calls = new(int), new(int)
	run := func(ctx context.Context, hooks map[int]func(context.Context) error, n *int) error {
		*n++
		if hook := hooks[*n]; hook != nil {
			return hook(ctx)
		}
		return nil
	}
	return NewGate(
		hookedResults(func(ctx context.Context, node, id string) (Result, error) {
			if err := run(ctx, h.result, reads); err != nil {
				return Result{}, err
			}
			return history.Result(ctx, node, id)
		}),
		hookedReleases(func(ctx context.Context, entry LogEntry, service string) (bool, error) {
			if err := run(ctx, h.signed, calls); err != nil {
				return false, err
			}
			return fakeReleases{sets: *sets}.Signed(ctx, entry, service)
		}),
		testClock(),
	), reads, calls
}

type hookedResults func(ctx context.Context, node, id string) (Result, error)

func (f hookedResults) Result(ctx context.Context, node, id string) (Result, error) {
	return f(ctx, node, id)
}

type hookedReleases func(ctx context.Context, entry LogEntry, service string) (bool, error)

func (f hookedReleases) Signed(ctx context.Context, entry LogEntry, service string) (bool, error) {
	return f(ctx, entry, service)
}

// A release withdrawn while any read of the result is pending grounds nothing,
// the last read included.
func TestDecide_ReleaseWithdrawnDuringAnyRead(t *testing.T) {
	for read := 1; read <= 3; read++ {
		t.Run(fmt.Sprintf("read %d", read), func(t *testing.T) {
			sets := webSet()
			gate, reads, _ := callHooks{result: map[int]func(context.Context) error{
				read: func(context.Context) error { sets = nil; return nil },
			}}.gate(resultHistory{testNode: {affirming()}}, &sets)
			g, err := gate.Decide(context.Background(), attestedRequest())
			wantRefusal(t, g, err, ErrSVIDReleaseNotSigned)
			if *reads < read {
				t.Fatalf("the result was read %d times, the withdrawal never happened", *reads)
			}
		})
	}
}

// A result replaced while the signed set is asked grounds nothing as long as the
// result is read after it. The last answer of the set is after the moment the
// grant rests on, at which the result was current: this is the end of what Decide
// promises.
func TestDecide_ResultReplacedDuringAnySignedCall(t *testing.T) {
	for call := 1; call <= 3; call++ {
		t.Run(fmt.Sprintf("call %d", call), func(t *testing.T) {
			sets, history := webSet(), resultHistory{testNode: {affirming()}}
			gate, reads, calls := callHooks{signed: map[int]func(context.Context) error{
				call: func(context.Context) error {
					newer := affirming()
					newer.ID = "res-2"
					history[testNode] = append(history[testNode], newer)
					return nil
				},
			}}.gate(history, &sets)
			g, err := gate.Decide(context.Background(), attestedRequest())
			if *calls != call {
				t.Fatalf("the set was asked %d times, want %d", *calls, call)
			}
			if call < 3 {
				wantRefusal(t, g, err, ErrSVIDAttestationNotAffirming)
				return
			}
			if err != nil || *reads != 3 {
				t.Fatalf("Decide after %d reads: %v", *reads, err)
			}
			// The next decision sees the change.
			g, err = gate.Decide(context.Background(), attestedRequest())
			wantRefusal(t, g, err, ErrSVIDAttestationNotAffirming)
		})
	}
}

// A store that never answers is given up after decisionLimit, in whichever call.
func TestDecide_StoreThatNeverAnswers(t *testing.T) {
	never := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	for n := 1; n <= 3; n++ {
		for store, hooks := range map[string]callHooks{
			"result":     {result: map[int]func(context.Context) error{n: never}},
			"signed set": {signed: map[int]func(context.Context) error{n: never}},
		} {
			t.Run(fmt.Sprintf("%s, call %d", store, n), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					sets := webSet()
					gate, _, _ := hooks.gate(resultHistory{testNode: {affirming()}}, &sets)
					began := time.Now()
					g, err := gate.Decide(context.Background(), attestedRequest())
					wantRefusal(t, g, err, ErrAppraisalUnavailable)
					wantRefusal(t, g, err, context.DeadlineExceeded)
					if took := time.Since(began); took != decisionLimit {
						t.Fatalf("refused after %v, want %v", took, decisionLimit)
					}
				})
			})
		}
	}
}

// The answers a grant rests on are no older than decisionLimit, also when the
// stores do not look at their context and the gate's clock stands still.
// The closing calls share one limit: a store that hangs after slow answers is
// given up when that limit ends, not a whole limit later.
func TestDecide_ClosingCallsShareOneLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sets := webSet()
		gate, _, _ := callHooks{
			result: map[int]func(context.Context) error{2: func(context.Context) error { time.Sleep(decisionLimit / 2); return nil }},
			signed: map[int]func(context.Context) error{3: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }},
		}.gate(resultHistory{testNode: {affirming()}}, &sets)
		began := time.Now()
		g, err := gate.Decide(context.Background(), attestedRequest())
		wantRefusal(t, g, err, ErrAppraisalUnavailable)
		wantRefusal(t, g, err, context.DeadlineExceeded)
		if took := time.Since(began); took != decisionLimit {
			t.Fatalf("refused after %v, want %v", took, decisionLimit)
		}
	})
}

func TestDecide_ClosingAnswersTakeTooLong(t *testing.T) {
	for _, tc := range []struct {
		name string
		each time.Duration
		res  func(*Result)
		want error
	}{
		{"just inside the limit", decisionLimit/4 - time.Nanosecond, nil, nil},
		{"at the limit", decisionLimit / 4, nil, ErrAppraisalUnavailable},
		{"past the limit", decisionLimit/4 + time.Nanosecond, nil, ErrAppraisalUnavailable},
		{"past the limit, on old evidence", decisionLimit/4 + time.Nanosecond, func(r *Result) { r.ValidUntil = testNow }, ErrAppraisalUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				slow := func(context.Context) error { time.Sleep(tc.each); return nil }
				closing := map[int]func(context.Context) error{2: slow, 3: slow}
				res, sets := affirming(), webSet()
				if tc.res != nil {
					tc.res(&res)
				}
				gate, _, _ := callHooks{result: closing, signed: closing}.gate(resultHistory{testNode: {res}}, &sets)
				g, err := gate.Decide(context.Background(), attestedRequest())
				if tc.want == nil {
					if err != nil {
						t.Fatalf("Decide: %v", err)
					}
					return
				}
				wantRefusal(t, g, err, tc.want)
				if errors.Is(err, ErrSVIDEvidenceTooOld) {
					t.Fatalf("slow stores ask for a new round: %v", err)
				}
			})
		})
	}
}

// An answer that comes after its deadline is not used in any call, whatever it
// says, also when the store does not look at its context.
func TestDecide_LateAnswerIsNotUsed(t *testing.T) {
	boom := errors.New("store down")
	answers := map[string]map[string]error{
		"result":     {"success": nil, "refusal": ErrResultNotFound, "failure": boom},
		"signed set": {"success": nil, "refusal": nil, "failure": boom},
	}
	for store, byName := range answers {
		for name, answer := range byName {
			for n := 1; n <= 3; n++ {
				for wait, late := range map[time.Duration]bool{decisionLimit - time.Nanosecond: false, decisionLimit: true, decisionLimit + time.Nanosecond: true} {
					t.Run(fmt.Sprintf("%s, %s, call %d, after %v", store, name, n, wait), func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							sets := webSet()
							hooks := map[int]func(context.Context) error{n: func(context.Context) error {
								time.Sleep(wait)
								if store == "signed set" && name == "refusal" {
									sets = nil
								}
								return answer
							}}
							h := callHooks{result: hooks}
							if store == "signed set" {
								h = callHooks{signed: hooks}
							}
							gate, _, _ := h.gate(resultHistory{testNode: {affirming()}}, &sets)
							g, err := gate.Decide(context.Background(), attestedRequest())
							if late {
								wantRefusal(t, g, err, ErrAppraisalUnavailable)
								wantRefusal(t, g, err, context.DeadlineExceeded)
							}
							if refused := errors.Is(err, ErrSVIDAttestationNotAffirming) || errors.Is(err, ErrSVIDReleaseNotSigned); refused != (!late && name == "refusal") {
								t.Fatalf("an ordinary refusal = %t: %v", refused, err)
							}
							if granted := err == nil; granted != (!late && name == "success") {
								t.Fatalf("granted = %t: %v", granted, err)
							}
						})
					})
				}
			}
		}
	}
}

// lateEnd is a context that ends at once by its Err and its cause, and whose Done
// channel, through which a context derived from it learns of the end, is closed
// later.
type lateEnd struct {
	context.Context
	done chan struct{}
}

func (c lateEnd) Done() <-chan struct{} { return c.done }

// The caller's own context ends while a store is asked: the answer is not used,
// and the refusal carries the caller's cause.
func TestDecide_CallersContextEndsDuringACall(t *testing.T) {
	gone := errors.New("the caller has gone")
	const limit = decisionLimit / 2
	for end, begin := range map[string]func() (ctx context.Context, end func(), stop func()){
		"cancelled": func() (context.Context, func(), func()) {
			ctx, cancel := context.WithCancelCause(context.Background())
			return ctx, func() { cancel(gone) }, func() { cancel(nil) }
		},
		"past its deadline": func() (context.Context, func(), func()) {
			ctx, cancel := context.WithTimeoutCause(context.Background(), limit, gone)
			return ctx, func() { time.Sleep(limit + time.Nanosecond) }, cancel
		},
		"cancelled, passed on late": func() (context.Context, func(), func()) {
			ctx, cancel := context.WithCancelCause(context.Background())
			late := lateEnd{ctx, make(chan struct{})}
			return late, func() {
				cancel(gone)
				time.AfterFunc(time.Second, func() { close(late.done) })
			}, func() { cancel(nil) }
		},
	} {
		for _, store := range []string{"result", "signed set"} {
			for _, refusal := range []bool{false, true} {
				for n := 1; n <= 3; n++ {
					t.Run(fmt.Sprintf("%s, %s, refusal %t, call %d", end, store, refusal, n), func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							ctx, end, stop := begin()
							defer stop()
							sets := webSet()
							var h callHooks
							if store == "result" {
								h.result = map[int]func(context.Context) error{n: func(context.Context) error {
									end()
									if refusal {
										return ErrResultNotFound
									}
									return nil
								}}
							} else {
								h.signed = map[int]func(context.Context) error{n: func(context.Context) error {
									end()
									if refusal {
										sets = nil
									}
									return nil
								}}
							}
							gate, reads, calls := h.gate(resultHistory{testNode: {affirming()}}, &sets)
							g, err := gate.Decide(ctx, attestedRequest())
							wantRefusal(t, g, err, ErrAppraisalUnavailable)
							wantRefusal(t, g, err, gone)
							if errors.Is(err, ErrSVIDAttestationNotAffirming) || errors.Is(err, ErrSVIDReleaseNotSigned) || errors.Is(err, ErrResultNotFound) {
								t.Fatalf("a late answer is reported as a refusal: %v", err)
							}
							if store == "result" && *reads != n || store != "result" && *calls != n {
								t.Fatalf("the result was read %d times and the set asked %d times, want %d of the %s", *reads, *calls, n, store)
							}
						})
					})
				}
			}
		}
	}
}

// lateTimer is a context whose deadline has passed and whose timer has not fired
// yet.
type lateTimer struct {
	context.Context
	deadline time.Time
}

func (c lateTimer) Deadline() (time.Time, bool) { return c.deadline, true }

func TestDecide_DeadlineCountsBeforeItsTimerFires(t *testing.T) {
	ctx := lateTimer{context.Background(), time.Now().Add(-time.Second)}
	if ctx.Err() != nil {
		t.Fatalf("the timer has fired: %v", ctx.Err())
	}
	g, err := gateWith(affirming()).Decide(ctx, attestedRequest())
	wantRefusal(t, g, err, ErrAppraisalUnavailable)
	wantRefusal(t, g, err, context.DeadlineExceeded)
}

// releasesFunc is a Releases of one function.
type releasesFunc func(entry LogEntry, service string) (bool, error)

func (f releasesFunc) Signed(_ context.Context, entry LogEntry, service string) (bool, error) {
	return f(entry, service)
}

// A store of results may write each result into one buffer: the approved entry
// is not changed by the second read, so another value there is not taken for
// it, even one the set lists too.
func TestDecide_ResultStoreReusesItsBuffer(t *testing.T) {
	set := setID{"acme", "web-1.4"}
	sets := webSet()
	sets[set] = append(sets[set], signedValue{model: "web.default", pcr: 11, bank: "sha256", value: otherValue[:]})
	for name, second := range map[string][]byte{"the same value": value[:], "another value": otherValue[:]} {
		t.Run(name, func(t *testing.T) {
			buffer, reads := bytes.Clone(value[:]), 0
			gate := NewGate(
				storeFunc(func(string, string) (Result, error) {
					if reads++; reads == 2 {
						copy(buffer, second)
					}
					res := affirming()
					res.LogEntries = []LogEntry{entryOf(buffer, set.owner, set.name)}
					return res, nil
				}),
				fakeReleases{sets: sets},
				testClock(),
			)
			g, err := gate.Decide(context.Background(), attestedRequest())
			if bytes.Equal(second, value[:]) {
				if err != nil {
					t.Fatalf("Decide: %v", err)
				}
				return
			}
			wantRefusal(t, g, err, ErrSVIDLogValueAbsent)
		})
	}
}

// The grant keeps its own copy of the register digest: a store that writes the
// next result into the same buffer does not change the certificate's evidence.
func TestDecide_GrantOutlivesTheStoresBuffer(t *testing.T) {
	buffer := bytes.Clone(registers[:])
	store := storeFunc(func(node, id string) (Result, error) {
		res := affirming()
		res.Node, res.ID = node, id
		digest := registers
		if node == otherNode {
			digest = otherValue
		}
		copy(buffer, digest[:])
		res.LogRegisters.Digest = buffer
		return res, nil
	})
	g, err := NewGate(store, fakeReleases{sets: webSet()}, testClock()).Decide(context.Background(), attestedRequest())
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	before, err := g.Extensions()
	if err != nil || len(before) != 1 {
		t.Fatalf("Extensions = %v, %v", before, err)
	}
	if _, err := store.Result(context.Background(), otherNode, "res-2"); err != nil {
		t.Fatalf("read another result: %v", err)
	}
	after, err := g.Extensions()
	if err != nil || len(after) != 1 {
		t.Fatalf("Extensions after another result was read = %v, %v", after, err)
	}
	if !bytes.Equal(before[0].Value, after[0].Value) || !bytes.Equal(g.Evidence.PCRDigest, registers[:]) {
		t.Fatalf("the evidence changed with the store's buffer: digest %x, want %x", g.Evidence.PCRDigest, registers)
	}
}

// Old evidence asks for a new round only when a round would help.
func TestDecide_OldEvidenceHidesNoOtherFailure(t *testing.T) {
	boom := errors.New("store down")
	for age, old := range map[string]func(*Result){
		"older than half of the lifetime": func(r *Result) {
			r.EvidenceAt, r.ValidUntil = testNow.Add(-31*time.Minute), testNow.Add(time.Hour)
		},
		"past its validity": func(r *Result) { r.ValidUntil = testNow },
	} {
		for _, tc := range []struct {
			name     string
			res      func(*Result)
			releases fakeReleases
			want     error
		}{
			{"age alone", nil, fakeReleases{sets: webSet()}, ErrSVIDEvidenceTooOld},
			{"absent value", func(r *Result) { r.LogEntries = r.LogEntries[:1] }, fakeReleases{sets: webSet()}, ErrSVIDLogValueAbsent},
			{"withdrawn release", nil, fakeReleases{}, ErrSVIDReleaseNotSigned},
			{"unreadable signed set", nil, fakeReleases{err: boom}, ErrAppraisalUnavailable},
			{"registers that do not encode", func(r *Result) { r.LogRegisters.Digest = nil }, fakeReleases{sets: webSet()}, ErrSVIDAttestationNotAffirming},
		} {
			t.Run(age+", "+tc.name, func(t *testing.T) {
				res := affirming()
				old(&res)
				if tc.res != nil {
					tc.res(&res)
				}
				gate := NewGate(fakeResults{results: map[string]Result{res.ID: res}}, tc.releases, testClock())
				g, err := gate.Decide(context.Background(), attestedRequest())
				wantRefusal(t, g, err, tc.want)
				if tooOld := errors.Is(err, ErrSVIDEvidenceTooOld); tooOld != (tc.want == ErrSVIDEvidenceTooOld) {
					t.Fatalf("asks for a new round = %t: %v", tooOld, err)
				}
			})
		}
	}
}

func TestDecide_UnreadableStoresRefuse(t *testing.T) {
	boom := errors.New("store down")
	clock := testClock()
	signed := fakeReleases{sets: webSet()}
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

package workloadidentity

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

const (
	testNode  = "spiffe://xkms.cluster/node/n1"
	otherNode = "spiffe://xkms.cluster/node/n2"
	testBank  = "sha256"
)

var (
	testNow    = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	value      = sha256.Sum256([]byte("the instance"))
	otherValue = sha256.Sum256([]byte("another instance"))
	registers  = sha256.Sum256([]byte("registers"))
)

// fakeResults holds results by identifier and answers for the node they
// belong to, as the seam asks of a store.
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

// anyNodeResults hands out whatever result it holds, whoever asks.
type anyNodeResults struct{ res Result }

func (f anyNodeResults) Result(context.Context, string, string) (Result, error) { return f.res, nil }

// listing is one reference value of a signed set.
type listing struct {
	owner, set, bank string
	register         int
	value            string
}

// fakeSets are the signed sets as they are now: the services each reference
// value names.
type fakeSets struct {
	services map[listing][]string
	err      error
	asked    *int
}

func (f fakeSets) Services(_ context.Context, e LogEntry) ([]string, error) {
	if f.asked != nil {
		*f.asked++
	}
	if f.err != nil {
		return nil, f.err
	}
	return f.services[listingOf(e)], nil
}

func listingOf(e LogEntry) listing {
	return listing{owner: e.SetOwner, set: e.SetName, bank: e.Bank, register: e.Register, value: string(e.Value)}
}

func entryOf(v [32]byte) LogEntry {
	return LogEntry{Register: 14, Bank: testBank, Value: v[:], SetOwner: "acme", SetName: "releases", Proven: true, Listed: true}
}

func affirming() Result {
	return Result{
		ID:           "res-1",
		Tenant:       "acme",
		Node:         testNode,
		Affirming:    true,
		EvidenceAt:   testNow.Add(-6 * time.Minute),
		AppraisedAt:  testNow.Add(-5 * time.Minute),
		ValidUntil:   testNow.Add(4 * time.Minute),
		LogRegisters: LogRegisters{Algorithm: crypto.SHA256, Digest: registers[:]},
		LogEntries:   []LogEntry{entryOf(otherValue), entryOf(value)},
	}
}

// setsFor is the tenant's set that lists the value for the services.
func setsFor(services ...string) fakeSets {
	return fakeSets{services: map[listing][]string{listingOf(entryOf(value)): services}}
}

func atTestNow() Option { return WithClock(func() time.Time { return testNow }) }

func gateWith(res Result) *Gate {
	return NewGate(fakeResults{results: map[string]Result{res.ID: res}}, setsFor("web.default"), atTestNow())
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

func mustRefuse(t *testing.T, gate *Gate, req Request, want error) error {
	t.Helper()
	g, err := gate.Decide(context.Background(), req)
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
	if g.Evidence != nil || g.Lifetime != 0 {
		t.Fatalf("refusal returned a grant: %+v", g)
	}
	return err
}

func mustGrant(t *testing.T, gate *Gate, req Request) Grant {
	t.Helper()
	g, err := gate.Decide(context.Background(), req)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if g.Evidence == nil || g.Evidence.VerdictID != req.ResultID {
		t.Fatalf("evidence = %+v, want result %s", g.Evidence, req.ResultID)
	}
	return g
}

// causeOf is the audit cause of a refusal, which its text must not hold.
func causeOf(t *testing.T, err error) string {
	t.Helper()
	var refusal *RefusalError
	if !errors.As(err, &refusal) || refusal.Cause == "" {
		t.Fatalf("err = %v, want a RefusalError with a cause", err)
	}
	if strings.Contains(err.Error(), refusal.Cause) {
		t.Fatalf("the refusal %q tells its cause", err)
	}
	return refusal.Cause
}

func TestDecide_AffirmingResultGrantsEvidenceAndDefaultLifetime(t *testing.T) {
	g := mustGrant(t, gateWith(affirming()), attestedRequest())
	if g.Lifetime != time.Hour {
		t.Fatalf("lifetime = %v, want 1h", g.Lifetime)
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

// One case for each error of engineering.md section 3, and each way a
// result of the caller's own may not ground a certificate.
func TestDecide_Refusals(t *testing.T) {
	cases := []struct {
		name string
		res  func(*Result)
		req  func(*Request)
		want error
	}{
		{"required without result", nil, func(r *Request) { r.ResultID, r.LogValue = "", nil }, ErrSVIDAttestationRequired},
		{"no caller", nil, func(r *Request) { r.Caller = "" }, ErrSVIDAttestationNotAffirming},
		{"not affirming", func(r *Result) { r.Affirming = false }, nil, ErrSVIDAttestationNotAffirming},
		{"no validity", func(r *Result) { r.ValidUntil = time.Time{} }, nil, ErrSVIDAttestationNotAffirming},
		{"appraised in the future", func(r *Result) { r.AppraisedAt = testNow.Add(time.Minute) }, nil, ErrSVIDAttestationNotAffirming},
		{"no appraisal time", func(r *Result) { r.AppraisedAt = time.Time{} }, nil, ErrSVIDAttestationNotAffirming},
		{"evidence of the future", func(r *Result) { r.EvidenceAt = testNow.Add(time.Minute) }, nil, ErrSVIDAttestationNotAffirming},
		{"no evidence time", func(r *Result) { r.EvidenceAt = time.Time{} }, nil, ErrSVIDAttestationNotAffirming},
		{"bad log registers", func(r *Result) { r.LogRegisters.Digest = nil }, nil, ErrSVIDAttestationNotAffirming},
		{"past its freshness", func(r *Result) { r.ValidUntil = testNow }, nil, ErrSVIDEvidenceTooOld},
		{"value not in the log", func(r *Result) { r.LogEntries = r.LogEntries[:1] }, nil, ErrSVIDLogValueAbsent},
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
			err := mustRefuse(t, gateWith(res), req, tc.want)
			// Only old evidence is cured by a new round.
			if got, want := errors.Is(err, ErrSVIDEvidenceTooOld), errors.Is(tc.want, ErrSVIDEvidenceTooOld); got != want {
				t.Fatalf("err = %v: asks for a round = %v, want %v", err, got, want)
			}
		})
	}
}

func TestDecide_OneFieldWithoutTheOtherRefused(t *testing.T) {
	for name, drop := range map[string]func(*Request){
		"result without value": func(r *Request) { r.LogValue = nil },
		"value without result": func(r *Request) { r.ResultID = "" },
	} {
		for _, required := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				req := attestedRequest()
				req.Required = required
				drop(&req)
				mustRefuse(t, gateWith(affirming()), req, ErrSVIDAttestationRequired)
			})
		}
	}
}

func TestDecide_ValueNeitherProvenNorListed(t *testing.T) {
	with := func(proven, listed bool) LogEntry {
		e := entryOf(value)
		e.Proven, e.Listed = proven, listed
		return e
	}
	for name, entries := range map[string][]LogEntry{
		"empty log":                        nil,
		"absent":                           {entryOf(otherValue)},
		"proven and not listed":            {with(true, false)},
		"listed and not proven":            {with(false, true)},
		"proven in one, listed in another": {with(true, false), with(false, true)},
	} {
		t.Run(name, func(t *testing.T) {
			res := affirming()
			res.LogEntries = entries
			causeOf(t, mustRefuse(t, gateWith(res), attestedRequest(), ErrSVIDLogValueAbsent))
		})
	}
	// An entry that proves nothing does not spoil one that does.
	res := affirming()
	res.LogEntries = []LogEntry{with(false, true), with(true, false), with(true, true)}
	mustGrant(t, gateWith(res), attestedRequest())
}

func TestDecide_SetOfAnotherTenantRefused(t *testing.T) {
	foreign := entryOf(value)
	foreign.SetOwner = "globex"
	res := affirming()
	res.LogEntries = []LogEntry{foreign}
	// The other tenant's set lists the value for a service of that name.
	sets := setsFor("web.default")
	sets.services[listingOf(foreign)] = []string{"web.default"}
	results := fakeResults{results: map[string]Result{res.ID: res}}
	gate := NewGate(results, sets, atTestNow())
	err := mustRefuse(t, gate, attestedRequest(), ErrSVIDReleaseNotSigned)
	causeOf(t, err)
	// The refusal reads like that of a value the tenant did not sign.
	unsigned := mustRefuse(t, NewGate(fakeResults{results: map[string]Result{"res-1": affirming()}}, setsFor(), atTestNow()), attestedRequest(), ErrSVIDReleaseNotSigned)
	if err.Error() != unsigned.Error() {
		t.Fatalf("refusals differ: %q and %q", err, unsigned)
	}
	// Two entries with no owner and a request with no tenant do not meet.
	ownerless := entryOf(value)
	ownerless.SetOwner = ""
	res.LogEntries = []LogEntry{ownerless}
	results.results[res.ID] = res
	sets.services[listingOf(ownerless)] = []string{"web.default"}
	req := attestedRequest()
	req.Tenant = ""
	mustRefuse(t, gate, req, ErrSVIDReleaseNotSigned)
	// The same value under the tenant's own set as well is granted.
	res.LogEntries = []LogEntry{foreign, entryOf(value)}
	results.results[res.ID] = res
	mustGrant(t, gate, attestedRequest())
}

func TestDecide_NodeOfAnotherTenantServesThisOne(t *testing.T) {
	res := affirming()
	res.Tenant = "platform"
	mustGrant(t, gateWith(res), attestedRequest())
}

func TestDecide_SetNamesNoServiceOrAnother(t *testing.T) {
	results := fakeResults{results: map[string]Result{"res-1": affirming()}}
	for name, tc := range map[string]struct {
		services []string
		service  string
	}{
		"no service":                        {[]string{""}, "web.default"},
		"another service":                   {[]string{"db.default"}, "web.default"},
		"the name in another namespace":     {[]string{"web.staging"}, "web.default"},
		"no service named or asked for":     {[]string{""}, ""},
		"another service and an empty name": {[]string{"db.default", ""}, "web.default"},
	} {
		t.Run(name, func(t *testing.T) {
			req := attestedRequest()
			req.Service = tc.service
			causeOf(t, mustRefuse(t, NewGate(results, setsFor(tc.services...), atTestNow()), req, ErrSVIDReleaseNotSigned))
		})
	}
	// One value may be signed for several services.
	mustGrant(t, NewGate(results, setsFor("db.default", "web.default"), atTestNow()), attestedRequest())
}

func TestDecide_ValueWithdrawnSinceTheResult(t *testing.T) {
	sets := setsFor("web.default")
	gate := NewGate(fakeResults{results: map[string]Result{"res-1": affirming()}}, sets, atTestNow())
	mustGrant(t, gate, attestedRequest())
	// The result still says listed; the set no longer lists the value.
	delete(sets.services, listingOf(entryOf(value)))
	mustRefuse(t, gate, attestedRequest(), ErrSVIDReleaseNotSigned)
	// It lists the value on another register, and in another bank.
	elsewhere := entryOf(value)
	elsewhere.Register = 11
	sets.services[listingOf(elsewhere)] = []string{"web.default"}
	elsewhere = entryOf(value)
	elsewhere.Bank = "sha384"
	sets.services[listingOf(elsewhere)] = []string{"web.default"}
	mustRefuse(t, gate, attestedRequest(), ErrSVIDReleaseNotSigned)
}

func TestDecide_EverySetOfTheValueIsAskedOnce(t *testing.T) {
	inSecond := entryOf(value)
	inSecond.SetName = "hotfixes"
	res := affirming()
	res.LogEntries = []LogEntry{entryOf(value), entryOf(value), entryOf(value), inSecond}
	asked := 0
	sets := fakeSets{services: map[listing][]string{listingOf(inSecond): {"web.default"}}, asked: &asked}
	gate := NewGate(fakeResults{results: map[string]Result{res.ID: res}}, sets, atTestNow())
	mustGrant(t, gate, attestedRequest())
	if asked != 2 {
		t.Fatalf("the sets were asked %d times, want once for each of 2", asked)
	}
}

func TestDecide_EvidenceOlderThanHalfTheLifetime(t *testing.T) {
	for _, tc := range []struct {
		lifetime, half time.Duration
	}{
		{0, 30 * time.Minute}, // the default of one hour
		{time.Hour, 30 * time.Minute},
		{20 * time.Minute, 10 * time.Minute},
		{24 * time.Hour, 12 * time.Hour},
	} {
		t.Run(tc.lifetime.String(), func(t *testing.T) {
			req := attestedRequest()
			req.Lifetime = tc.lifetime
			res := affirming()
			res.ValidUntil = testNow.Add(24 * time.Hour) // a window wider than any lifetime
			res.EvidenceAt = testNow.Add(-tc.half + time.Second)
			mustGrant(t, gateWith(res), req)
			// At exactly half, where a renewal is due, it is too old, though
			// the appraisal was a moment ago.
			for _, age := range []time.Duration{tc.half, tc.half + time.Second} {
				res.EvidenceAt, res.AppraisedAt = testNow.Add(-age), testNow
				err := mustRefuse(t, gateWith(res), req, ErrSVIDEvidenceTooOld)
				if !errors.Is(err, ErrSVIDAttestationNotAffirming) {
					t.Fatalf("err = %v, want ErrSVIDAttestationNotAffirming as well", err)
				}
				causeOf(t, err)
			}
		})
	}
}

func TestDecide_OneAnswerForUnknownAndForeignResults(t *testing.T) {
	foreign := affirming()
	foreign.Node = otherNode
	otherTenant := foreign
	otherTenant.Tenant = "globex"
	// What the foreign result is worth must not show either.
	bad := otherTenant
	bad.Affirming = false
	old := otherTenant
	old.ValidUntil = testNow

	want := mustRefuse(t, NewGate(fakeResults{}, setsFor("web.default"), atTestNow()), attestedRequest(), ErrSVIDAttestationNotAffirming)
	causeOf(t, want)
	for name, res := range map[string]Result{
		"another node's":                    foreign,
		"another tenant's":                  otherTenant,
		"another tenant's, not affirming":   bad,
		"another tenant's, on old evidence": old,
	} {
		for store, results := range map[string]Results{
			"a store that answers for the node": fakeResults{results: map[string]Result{res.ID: res}},
			"a store that does not":             anyNodeResults{res},
		} {
			t.Run(name+", "+store, func(t *testing.T) {
				err := mustRefuse(t, NewGate(results, setsFor("web.default"), atTestNow()), attestedRequest(), ErrSVIDAttestationNotAffirming)
				if err.Error() != want.Error() {
					t.Fatalf("answer = %q, want that of an unknown result, %q", err, want)
				}
				if errors.Is(err, ErrResultNotFound) || errors.Is(err, ErrSVIDEvidenceTooOld) {
					t.Fatalf("err = %v tells results apart", err)
				}
				causeOf(t, err)
			})
		}
	}
	// A store that answers with another result than the one named.
	other := affirming()
	other.ID = "res-2"
	err := mustRefuse(t, NewGate(anyNodeResults{other}, setsFor("web.default"), atTestNow()), attestedRequest(), ErrSVIDAttestationNotAffirming)
	if err.Error() != want.Error() {
		t.Fatalf("answer = %q, want %q", err, want)
	}
	// A request with no caller does not own a result with no node.
	nobodys := affirming()
	nobodys.Node = ""
	req := attestedRequest()
	req.Caller = ""
	err = mustRefuse(t, NewGate(anyNodeResults{nobodys}, setsFor("web.default"), atTestNow()), req, ErrSVIDAttestationNotAffirming)
	if err.Error() != want.Error() {
		t.Fatalf("answer = %q, want %q", err, want)
	}
	// The audit record tells whose it was.
	err = mustRefuse(t, NewGate(anyNodeResults{otherTenant}, setsFor(), atTestNow()), attestedRequest(), ErrSVIDAttestationNotAffirming)
	if cause := causeOf(t, err); !strings.Contains(cause, otherNode) || !strings.Contains(cause, "globex") {
		t.Fatalf("cause = %q, want the node and its tenant", cause)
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
	mustRefuse(t, gateWith(res), req, ErrSVIDAttestationNotAffirming)
}

func TestDecide_RenewalReappraises(t *testing.T) {
	now := testNow
	res := affirming()
	res.EvidenceAt, res.ValidUntil = testNow, testNow.Add(24*time.Hour)
	results := fakeResults{results: map[string]Result{res.ID: res}}
	gate := NewGate(results, setsFor("web.default"), WithClock(func() time.Time { return now }))
	first := mustGrant(t, gate, attestedRequest())
	// The renewal is due at half the lifetime: the evidence of the first
	// certificate does not ground it, evidence of a new round does.
	now = testNow.Add(first.Lifetime / 2)
	mustRefuse(t, gate, attestedRequest(), ErrSVIDEvidenceTooOld)
	renewed := res
	renewed.ID, renewed.EvidenceAt, renewed.AppraisedAt = "res-2", now, now
	results.results[renewed.ID] = renewed
	req := attestedRequest()
	req.ResultID = "res-2"
	mustGrant(t, gate, req)
	// The node loses its standing: the renewal is refused.
	renewed.Affirming = false
	results.results[renewed.ID] = renewed
	mustRefuse(t, gate, req, ErrSVIDAttestationNotAffirming)
}

func TestDecide_UnreadableStoresRefuse(t *testing.T) {
	boom := errors.New("store down")
	signed := setsFor("web.default")
	ok := fakeResults{results: map[string]Result{"res-1": affirming()}}
	for name, gate := range map[string]*Gate{
		"no gate":          nil,
		"empty gate":       {},
		"no results store": NewGate(nil, signed, atTestNow()),
		"no sets store":    NewGate(ok, nil, atTestNow()),
	} {
		t.Run(name, func(t *testing.T) {
			mustRefuse(t, gate, attestedRequest(), ErrAppraisalUnavailable)
		})
	}
	for name, gate := range map[string]*Gate{
		"results error": NewGate(fakeResults{err: boom}, signed, atTestNow()),
		"sets error":    NewGate(ok, fakeSets{err: boom}, atTestNow()),
	} {
		t.Run(name, func(t *testing.T) {
			err := mustRefuse(t, gate, attestedRequest(), ErrAppraisalUnavailable)
			if cause := causeOf(t, err); !strings.Contains(cause, boom.Error()) {
				t.Fatalf("cause = %q, want the store's error", cause)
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

package continuous

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// recordingPublisher hands each verdict to a channel and keeps a copy.
type recordingPublisher struct {
	mu       sync.Mutex
	verdicts []Verdict
	ch       chan Verdict
}

func newRecordingPublisher(buffer int) *recordingPublisher {
	return &recordingPublisher{ch: make(chan Verdict, buffer)}
}

func (p *recordingPublisher) Publish(_ context.Context, v Verdict) {
	p.mu.Lock()
	p.verdicts = append(p.verdicts, v)
	p.mu.Unlock()
	p.ch <- v
}

func (p *recordingPublisher) all() []Verdict {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Verdict(nil), p.verdicts...)
}

// fakeTicker is a Ticker the test drives by hand.
type fakeTicker struct {
	ch      chan time.Time
	stopped bool
	mu      sync.Mutex
}

func (f *fakeTicker) C() <-chan time.Time { return f.ch }

func (f *fakeTicker) Stop() {
	f.mu.Lock()
	f.stopped = true
	f.mu.Unlock()
}

// staticInventory lists fixed tenants and devices.
type staticInventory map[string][]string

func (s staticInventory) Tenants(context.Context) ([]string, error) {
	tenants := make([]string, 0, len(s))
	for tenant := range s {
		tenants = append(tenants, tenant)
	}
	return tenants, nil
}

func (s staticInventory) Devices(_ context.Context, tenant string) ([]string, error) {
	return s[tenant], nil
}

// failingInventory fails on the step named by failOn.
type failingInventory struct{ failOn string }

func (f failingInventory) Tenants(context.Context) ([]string, error) {
	if f.failOn == "tenants" {
		return nil, errors.New("inventory down")
	}
	return []string{"acme"}, nil
}

func (f failingInventory) Devices(context.Context, string) ([]string, error) {
	return nil, errors.New("devices down")
}

// errSource fails every collection.
type errSource struct{}

func (errSource) Collect(context.Context, string, string, []byte) (*appraisal.AppraiseQuoteRequest, error) {
	return nil, errors.New("device unreachable")
}

// errAppraiser fails every appraisal call.
type errAppraiser struct{}

func (errAppraiser) AppraiseQuote(context.Context, string, *appraisal.AppraiseQuoteRequest) (*appraisal.AttestationResult, error) {
	return nil, errors.New("store unreachable")
}

func fixedClock() func() time.Time {
	var mu sync.Mutex
	at := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		at = at.Add(time.Second)
		return at
	}
}

func newEngine(t *testing.T, w *world, cfg Config) *Engine {
	t.Helper()
	if cfg.Source == nil {
		cfg.Source = w.source
	}
	if cfg.Appraiser == nil {
		cfg.Appraiser = w.app
	}
	if cfg.Store == nil {
		cfg.Store = newTestStore(t)
	}
	if cfg.EnrolledKeys == nil {
		cfg.EnrolledKeys = w.keys
	}
	if cfg.Now == nil {
		cfg.Now = fixedClock()
	}
	engine, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return engine
}

func TestEngine_ReattestOnDemandPassAndFail(t *testing.T) {
	w := newWorld(t)
	pub := newRecordingPublisher(4)
	store := newTestStore(t)
	engine := newEngine(t, w, Config{Store: store, Publishers: []Publisher{pub}})
	ctx := context.Background()

	pass, err := engine.Reattest(ctx, w.tenant, "dev-good")
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	if !pass.Verified || pass.Result == nil || !pass.Result.Verified || pass.Cause != "" {
		t.Fatalf("genuine evidence verdict = %+v, want verified", pass)
	}

	w.source.tamper("dev-bad")
	fail, err := engine.Reattest(ctx, w.tenant, "dev-bad")
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	if fail.Verified || fail.Result == nil || fail.Result.Verified || fail.Cause == "" {
		t.Fatalf("tampered evidence verdict = %+v, want unverified with a cause", fail)
	}
	if fail.Tenant != w.tenant || fail.DeviceID != "dev-bad" || fail.At.IsZero() {
		t.Fatalf("verdict identity = %+v", fail)
	}

	latest, err := store.LatestVerdict(ctx, w.tenant, "dev-good")
	if err != nil {
		t.Fatalf("LatestVerdict: %v", err)
	}
	if !latest.Verified || !latest.At.Equal(pass.At) {
		t.Fatalf("stored verdict = %+v, want %+v", latest, pass)
	}
	if got := pub.all(); len(got) != 2 || got[0].DeviceID != "dev-good" || got[1].DeviceID != "dev-bad" {
		t.Fatalf("published = %+v, want both verdicts in order", got)
	}
}

func TestEngine_FreshNoncePerRun(t *testing.T) {
	w := newWorld(t)
	engine := newEngine(t, w, Config{})
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := engine.Reattest(ctx, w.tenant, "dev-1"); err != nil {
			t.Fatalf("Reattest %d: %v", i, err)
		}
	}
	nonces := w.source.noncesFor("dev-1")
	if len(nonces) != 2 {
		t.Fatalf("nonces = %d, want 2", len(nonces))
	}
	if len(nonces[0]) != NonceSize || bytes.Equal(nonces[0], nonces[1]) {
		t.Fatalf("nonces %x and %x are not two fresh %d-byte nonces", nonces[0], nonces[1], NonceSize)
	}
}

// replaySource answers the first challenge honestly, then ignores every fresh
// challenge and replays the recorded signed quote with its old nonce.
type replaySource struct {
	inner    *fixtureSource
	mu       sync.Mutex
	recorded *appraisal.AppraiseQuoteRequest
}

func (s *replaySource) Collect(ctx context.Context, tenant, deviceID string, nonce []byte) (*appraisal.AppraiseQuoteRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recorded != nil {
		replay := *s.recorded
		return &replay, nil
	}
	req, err := s.inner.Collect(ctx, tenant, deviceID, nonce)
	if err != nil {
		return nil, err
	}
	recorded := *req
	s.recorded = &recorded
	return req, nil
}

func TestEngine_ReplayedQuoteWithOldNonceIsUnverified(t *testing.T) {
	w := newWorld(t)
	store := newTestStore(t)
	pub := newRecordingPublisher(4)
	source := &replaySource{inner: w.source}
	engine := newEngine(t, w, Config{Source: source, Store: store, Publishers: []Publisher{pub}})
	ctx := context.Background()
	first, err := engine.Reattest(ctx, w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("first Reattest: %v", err)
	}
	if !first.Verified {
		t.Fatalf("first verdict = %+v, want verified for an honest quote", first)
	}
	replayed, err := engine.Reattest(ctx, w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("replayed Reattest: %v", err)
	}
	if replayed.Verified || replayed.Cause == "" {
		t.Fatalf("replayed verdict = %+v, want unverified with a cause", replayed)
	}
	stored, err := store.LatestVerdict(ctx, w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("LatestVerdict: %v", err)
	}
	if stored == nil || stored.Verified {
		t.Fatalf("stored verdict = %+v, want unverified", stored)
	}
	published := pub.all()
	if len(published) != 2 || published[1].Verified {
		t.Fatalf("published verdicts = %+v, want the second unverified", published)
	}
}

func TestEngine_CollectErrorIsAnUnverifiedVerdict(t *testing.T) {
	w := newWorld(t)
	pub := newRecordingPublisher(1)
	store := newTestStore(t)
	engine := newEngine(t, w, Config{Source: errSource{}, Store: store, Publishers: []Publisher{pub}})
	ctx := context.Background()

	v, err := engine.Reattest(ctx, w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	if v.Verified || v.Result != nil || v.Cause == "" {
		t.Fatalf("verdict = %+v, want unverified with a collect cause", v)
	}
	stored, err := store.LatestVerdict(ctx, w.tenant, "dev-1")
	if err != nil || stored.Verified || stored.Cause != v.Cause {
		t.Fatalf("stored = %+v, %v; want the unverified verdict", stored, err)
	}
	if len(pub.all()) != 1 {
		t.Fatal("the unverified verdict was not published")
	}
}

func TestEngine_AppraisalErrorIsAnUnverifiedVerdict(t *testing.T) {
	w := newWorld(t)
	engine := newEngine(t, w, Config{Appraiser: errAppraiser{}})
	v, err := engine.Reattest(context.Background(), w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	if v.Verified || v.Cause == "" {
		t.Fatalf("verdict = %+v, want unverified with an appraisal cause", v)
	}
}

func TestEngine_ReattestRefusesBadInput(t *testing.T) {
	w := newWorld(t)
	engine := newEngine(t, w, Config{})
	ctx := context.Background()
	if _, err := engine.Reattest(ctx, "", "dev-1"); err == nil {
		t.Fatal("empty tenant accepted")
	}
	if _, err := engine.Reattest(ctx, w.tenant, ""); err == nil {
		t.Fatal("empty device accepted")
	}
}

func TestEngine_ReattestFailsWhenNoNonce(t *testing.T) {
	w := newWorld(t)
	engine := newEngine(t, w, Config{Rand: bytes.NewReader(nil)})
	if _, err := engine.Reattest(context.Background(), w.tenant, "dev-1"); err == nil {
		t.Fatal("Reattest without randomness succeeded")
	}
}

func TestEngine_RunVisitsEachDeviceOncePerTick(t *testing.T) {
	w := newWorld(t)
	inventory := staticInventory{"acme": {"dev-1", "dev-2"}, "globex": {"dev-3"}}
	pub := newRecordingPublisher(16)
	ticker := &fakeTicker{ch: make(chan time.Time)}
	var interval time.Duration
	engine := newEngine(t, w, Config{
		Inventory:  inventory,
		Publishers: []Publisher{pub},
		Interval:   time.Minute,
		NewTicker: func(d time.Duration) Ticker {
			interval = d
			return ticker
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engine.Run(ctx) }()

	for pass := 1; pass <= 2; pass++ {
		ticker.ch <- time.Now()
		seen := map[string]int{}
		for i := 0; i < 3; i++ {
			v := <-pub.ch
			seen[v.Tenant+"/"+v.DeviceID]++
		}
		for _, key := range []string{"acme/dev-1", "acme/dev-2", "globex/dev-3"} {
			if seen[key] != 1 {
				t.Fatalf("pass %d visited %s %d times (%v)", pass, key, seen[key], seen)
			}
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
	if interval != time.Minute {
		t.Fatalf("ticker interval = %v, want 1m", interval)
	}
	ticker.mu.Lock()
	stopped := ticker.stopped
	ticker.mu.Unlock()
	if !stopped {
		t.Fatal("Run did not stop its ticker")
	}
	if n := len(w.source.noncesFor("dev-1")); n != 2 {
		t.Fatalf("dev-1 collected %d times over two passes, want 2", n)
	}
}

func TestEngine_PassReportsInventoryFailures(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	for _, failOn := range []string{"tenants", "devices"} {
		engine := newEngine(t, w, Config{Inventory: failingInventory{failOn: failOn}, Interval: time.Minute})
		if err := engine.Pass(ctx); err == nil {
			t.Fatalf("Pass with %s failing succeeded", failOn)
		}
	}
}

func TestEngine_PassStopsOnCancel(t *testing.T) {
	w := newWorld(t)
	engine := newEngine(t, w, Config{Inventory: staticInventory{"acme": {"dev-1"}}, Interval: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := engine.Pass(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Pass = %v, want context.Canceled", err)
	}
}

func TestEngine_RunNeedsInventoryAndInterval(t *testing.T) {
	w := newWorld(t)
	engine := newEngine(t, w, Config{})
	if err := engine.Run(context.Background()); err == nil {
		t.Fatal("Run without an inventory and interval succeeded")
	}
}

func TestEngine_RunDefaultTicker(t *testing.T) {
	w := newWorld(t)
	engine := newEngine(t, w, Config{Inventory: staticInventory{}, Interval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := engine.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
}

func TestNewEngine_RefusesIncompleteConfig(t *testing.T) {
	w := newWorld(t)
	store := newTestStore(t)
	for name, cfg := range map[string]Config{
		"source":        {Appraiser: w.app, Store: store, EnrolledKeys: w.keys},
		"appraiser":     {Source: w.source, Store: store, EnrolledKeys: w.keys},
		"store":         {Source: w.source, Appraiser: w.app, EnrolledKeys: w.keys},
		"enrolled keys": {Source: w.source, Appraiser: w.app, Store: store},
		"interval":      {Source: w.source, Appraiser: w.app, Store: store, EnrolledKeys: w.keys, Interval: -time.Second},
	} {
		if _, err := NewEngine(cfg); err == nil {
			t.Fatalf("NewEngine without a valid %s succeeded", name)
		} else {
			var ce *ConfigError
			if !errors.As(err, &ce) || ce.Error() == "" {
				t.Fatalf("NewEngine(%s) = %v, want a *ConfigError", name, err)
			}
		}
	}
}

// TestEngine_QuoteFromAnotherDeviceIsUnverified proves a verdict is bound to
// the device it names: an honest quote under the tenant's AK root, signed
// by a key other than the one enrolled for the requested device, is an
// unverified verdict, stored and published as such (docs/SPEC.md:82).
func TestEngine_QuoteFromAnotherDeviceIsUnverified(t *testing.T) {
	w := newWorld(t)
	other, err := appraisaltest.IssueAttestationKey(w.akCA, true)
	if err != nil {
		t.Fatal(err)
	}
	w.keys.enrol("dev-2", other.Key.Public())
	store := newTestStore(t)
	pub := newRecordingPublisher(2)
	engine := newEngine(t, w, Config{Store: store, Publishers: []Publisher{pub}})
	ctx := context.Background()

	bound, err := engine.Reattest(ctx, w.tenant, "dev-1")
	if err != nil || !bound.Verified {
		t.Fatalf("Reattest(dev-1) = %+v, %v; want verified for the enrolled key", bound, err)
	}
	v, err := engine.Reattest(ctx, w.tenant, "dev-2")
	if err != nil {
		t.Fatalf("Reattest(dev-2): %v", err)
	}
	if v.Verified || !strings.Contains(v.Cause, "enrolled") {
		t.Fatalf("verdict = %+v, want unverified naming the enrolled key", v)
	}
	stored, err := store.LatestVerdict(ctx, w.tenant, "dev-2")
	if err != nil || stored == nil || stored.Verified {
		t.Fatalf("stored = %+v, %v; want the unverified verdict", stored, err)
	}
	if published := pub.all(); len(published) != 2 || published[1].Verified {
		t.Fatalf("published = %+v, want the second unverified", published)
	}
}

// nilSource returns no evidence and no error.
type nilSource struct{}

func (nilSource) Collect(context.Context, string, string, []byte) (*appraisal.AppraiseQuoteRequest, error) {
	return nil, nil
}

// absentAppraiser reports evidence absent, not forged.
type absentAppraiser struct{}

func (absentAppraiser) AppraiseQuote(context.Context, string, *appraisal.AppraiseQuoteRequest) (*appraisal.AttestationResult, error) {
	return &appraisal.AttestationResult{}, nil
}

func TestEngine_NoEvidenceAndAbsentEvidenceAreUnverified(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	for name, cfg := range map[string]Config{
		"no evidence":     {Source: nilSource{}},
		"absent evidence": {Appraiser: absentAppraiser{}},
	} {
		v, err := newEngine(t, w, cfg).Reattest(ctx, w.tenant, "dev-1")
		if err != nil {
			t.Fatalf("%s: Reattest: %v", name, err)
		}
		if v.Verified || v.Cause == "" {
			t.Fatalf("%s: verdict = %+v, want unverified with a cause", name, v)
		}
	}
}

func TestEngine_RunReportsAPassErrorAndKeepsTicking(t *testing.T) {
	w := newWorld(t)
	ticker := &fakeTicker{ch: make(chan time.Time, 2)}
	failures := make(chan error, 2)
	engine := newEngine(t, w, Config{
		Inventory:   failingInventory{failOn: "tenants"},
		Interval:    time.Minute,
		NewTicker:   func(time.Duration) Ticker { return ticker },
		OnPassError: func(err error) { failures <- err },
	})
	ticker.ch <- time.Now()
	ticker.ch <- time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engine.Run(ctx) }()
	for range 2 {
		if err := <-failures; err == nil {
			t.Fatal("OnPassError got a nil error")
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
}

// tenantFailingInventory lists tenants from inv but fails Devices for the
// tenants in fail, and fails Tenants on its first call when failFirst.
type tenantFailingInventory struct {
	inv       staticInventory
	fail      map[string]bool
	failFirst bool
	mu        sync.Mutex
	calls     int
}

func (f *tenantFailingInventory) Tenants(ctx context.Context) ([]string, error) {
	f.mu.Lock()
	f.calls++
	first := f.calls == 1
	f.mu.Unlock()
	if f.failFirst && first {
		return nil, errors.New("inventory down")
	}
	return f.inv.Tenants(ctx)
}

func (f *tenantFailingInventory) Devices(ctx context.Context, tenant string) ([]string, error) {
	if f.fail[tenant] {
		return nil, errors.New("devices down for " + tenant)
	}
	return f.inv.Devices(ctx, tenant)
}

// TestPass_VisitsRemainingTenantsAfterInventoryError: one tenant's failed
// lookup and one device's failed save do not stop the pass for the rest
// (Codex P1 on #2111, engine.go:208).
func TestPass_VisitsRemainingTenantsAfterInventoryError(t *testing.T) {
	w := newWorld(t)
	store := newTestStore(t)
	inv := &tenantFailingInventory{
		inv:  staticInventory{"acme": {"dev-1"}, "globex": {"bad device", "dev-9"}},
		fail: map[string]bool{"acme": true},
	}
	engine := newEngine(t, w, Config{Store: store, Inventory: inv, Interval: time.Minute})
	ctx := context.Background()
	err := engine.Pass(ctx)
	if err == nil {
		t.Fatal("Pass hid the failed tenant and device")
	}
	var ie *InputError
	if !errors.As(err, &ie) {
		t.Fatalf("Pass = %v, want the device ID *InputError among its errors", err)
	}
	if _, err := store.LatestVerdict(ctx, "globex", "dev-9"); err != nil {
		t.Fatalf("globex/dev-9 was not visited after the failures: %v", err)
	}
}

// TestRun_ContinuesAfterFailedPass: a pass that fails reaches OnPassError
// and the next tick still re-attests.
func TestRun_ContinuesAfterFailedPass(t *testing.T) {
	w := newWorld(t)
	ticker := &fakeTicker{ch: make(chan time.Time, 2)}
	pub := newRecordingPublisher(1)
	failures := make(chan error, 1)
	engine := newEngine(t, w, Config{
		Inventory:   &tenantFailingInventory{inv: staticInventory{"acme": {"dev-1"}}, failFirst: true},
		Interval:    time.Minute,
		NewTicker:   func(time.Duration) Ticker { return ticker },
		OnPassError: func(err error) { failures <- err },
		Publishers:  []Publisher{pub},
	})
	ticker.ch <- time.Now()
	ticker.ch <- time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- engine.Run(ctx) }()
	select {
	case v := <-pub.ch:
		if v.DeviceID != "dev-1" {
			t.Fatalf("published %+v, want dev-1", v)
		}
	case err := <-done:
		t.Fatalf("Run ended after the failed pass: %v", err)
	}
	if err := <-failures; err == nil {
		t.Fatal("the failed pass was not reported")
	}
	cancel()
	<-done
}

// stallingSource never answers for the devices in stall until its context
// ends, and quotes honestly for the rest.
type stallingSource struct {
	inner *fixtureSource
	stall map[string]bool
}

func (s stallingSource) Collect(ctx context.Context, tenant, deviceID string, nonce []byte) (*appraisal.AppraiseQuoteRequest, error) {
	if s.stall[deviceID] {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.inner.Collect(ctx, tenant, deviceID, nonce)
}

// TestPass_SlowDeviceDoesNotBlockOthers: Config.DeviceTimeout bounds one
// device; its timeout verdict is stored and the pass goes on (Codex P1 on
// #2111, engine.go:186).
func TestPass_SlowDeviceDoesNotBlockOthers(t *testing.T) {
	w := newWorld(t)
	store := newTestStore(t)
	pub := newRecordingPublisher(2)
	engine := newEngine(t, w, Config{
		Source:     stallingSource{inner: w.source, stall: map[string]bool{"dev-a": true}},
		Store:      store,
		Publishers: []Publisher{pub},
		Inventory:  staticInventory{"acme": {"dev-a", "dev-b"}},
		Interval:   time.Minute,
		// dev-a stalls until this timeout; dev-b must finish inside it on a
		// loaded machine, so it is far above a healthy collect+appraise.
		DeviceTimeout: 2 * time.Second,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := engine.Pass(ctx); err != nil {
		t.Fatalf("Pass: %v", err)
	}
	slow, err := store.LatestVerdict(ctx, "acme", "dev-a")
	if err != nil || slow.Verified || slow.Cause == "" {
		t.Fatalf("dev-a = %+v, %v; want an unverified timeout verdict", slow, err)
	}
	if fast, err := store.LatestVerdict(ctx, "acme", "dev-b"); err != nil || !fast.Verified {
		t.Fatalf("dev-b = %+v, %v; want verified after the stalled device", fast, err)
	}
	if len(pub.all()) != 2 {
		t.Fatalf("published %d verdicts, want 2", len(pub.all()))
	}
	_, err = NewEngine(Config{Source: w.source, Appraiser: w.app, Store: store, EnrolledKeys: w.keys, DeviceTimeout: -time.Second})
	var ce *ConfigError
	if !errors.As(err, &ce) || ce.Field != "DeviceTimeout" {
		t.Fatalf("a negative DeviceTimeout: got %v, want a ConfigError on DeviceTimeout", err)
	}
}

// TestPass_UnsetDeviceTimeoutTakesDefault: a Config without DeviceTimeout
// still bounds each device, so one stalled device cannot hold a scheduled
// pass. The default is shortened here so the test does not wait for it.
func TestPass_UnsetDeviceTimeoutTakesDefault(t *testing.T) {
	saved := defaultDeviceTimeout
	// dev-b must finish inside it on a loaded machine, as in the test above.
	defaultDeviceTimeout = 2 * time.Second
	t.Cleanup(func() { defaultDeviceTimeout = saved })

	w := newWorld(t)
	store := newTestStore(t)
	engine := newEngine(t, w, Config{
		Source:    stallingSource{inner: w.source, stall: map[string]bool{"dev-a": true}},
		Store:     store,
		Inventory: staticInventory{"acme": {"dev-a", "dev-b"}},
		Interval:  time.Minute,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := engine.Pass(ctx); err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if ctx.Err() != nil {
		t.Fatalf("the pass ran until its caller's deadline; want the stalled device bounded by the default")
	}
	slow, err := store.LatestVerdict(ctx, "acme", "dev-a")
	if err != nil || slow.Verified || slow.Cause != CauseTimeout {
		t.Fatalf("dev-a = %+v, %v; want an unverified %q verdict", slow, err, CauseTimeout)
	}
	if fast, err := store.LatestVerdict(ctx, "acme", "dev-b"); err != nil || !fast.Verified {
		t.Fatalf("dev-b = %+v, %v; want verified after the stalled device", fast, err)
	}
	if DefaultDeviceTimeout != 30*time.Second {
		t.Fatalf("DefaultDeviceTimeout = %v, want 30s", DefaultDeviceTimeout)
	}
}

func TestEngine_PassStopsOnAReattestError(t *testing.T) {
	w := newWorld(t)
	engine := newEngine(t, w, Config{Inventory: staticInventory{"acme": {"bad device"}}, Interval: time.Minute})
	var ie *InputError
	if err := engine.Pass(context.Background()); !errors.As(err, &ie) {
		t.Fatalf("Pass = %v, want the device ID *InputError", err)
	}
}

// reusingSource quotes honestly, then reuses the nonce buffer it was given
// as a decoder would, overwriting the challenge bytes.
type reusingSource struct{ inner *fixtureSource }

func (s reusingSource) Collect(ctx context.Context, tenant, deviceID string, nonce []byte) (*appraisal.AppraiseQuoteRequest, error) {
	req, err := s.inner.Collect(ctx, tenant, deviceID, nonce)
	if err != nil {
		return nil, err
	}
	req.Nonce = append([]byte(nil), nonce...)
	for i := range nonce {
		nonce[i] = 0
	}
	return req, nil
}

// TestEngine_FetcherMutatingItsNonceCannotChangeTheChallenge: the verifier
// keeps its challenge private; Collect gets a copy (Codex P1 on #2111).
func TestEngine_FetcherMutatingItsNonceCannotChangeTheChallenge(t *testing.T) {
	w := newWorld(t)
	engine := newEngine(t, w, Config{Source: reusingSource{inner: w.source}})
	v, err := engine.Reattest(context.Background(), w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	if !v.Verified {
		t.Fatalf("verdict = %+v, want verified: the challenge was overwritten through Collect", v)
	}
}

// nilResultAppraiser returns no result and no error.
type nilResultAppraiser struct{}

func (nilResultAppraiser) AppraiseQuote(context.Context, string, *appraisal.AppraiseQuoteRequest) (*appraisal.AttestationResult, error) {
	return nil, nil
}

// TestEngine_NilAppraisalIsAnUnverifiedVerdict: an appraiser that returns
// nothing yields a stored, published unverified verdict, not a panic.
func TestEngine_NilAppraisalIsAnUnverifiedVerdict(t *testing.T) {
	w := newWorld(t)
	store := newTestStore(t)
	pub := newRecordingPublisher(1)
	engine := newEngine(t, w, Config{Appraiser: nilResultAppraiser{}, Store: store, Publishers: []Publisher{pub}})
	ctx := context.Background()
	v, err := engine.Reattest(ctx, w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	if v.Verified || v.Cause == "" {
		t.Fatalf("verdict = %+v, want unverified with a cause", v)
	}
	if stored, err := store.LatestVerdict(ctx, w.tenant, "dev-1"); err != nil || stored.Verified {
		t.Fatalf("stored = %+v, %v; want the unverified verdict", stored, err)
	}
	if len(pub.all()) != 1 {
		t.Fatal("the unverified verdict was not published")
	}
}

func TestEngine_RunOnTheDefaultTicker(t *testing.T) {
	w := newWorld(t)
	pub := newRecordingPublisher(64)
	engine := newEngine(t, w, Config{
		Inventory:  staticInventory{"acme": {"dev-1"}},
		Interval:   time.Millisecond,
		Publishers: []Publisher{pub},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engine.Run(ctx) }()
	if v := <-pub.ch; v.DeviceID != "dev-1" || !v.Verified {
		t.Fatalf("verdict = %+v, want dev-1 verified", v)
	}
	cancel()
	go func() {
		for range pub.ch {
		}
	}()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
}

// sharedInventory hands out its own tenant slice, as an inventory backed by
// a cached list would.
type sharedInventory struct {
	tenants []string
	devices map[string][]string
}

func (s *sharedInventory) Tenants(context.Context) ([]string, error) { return s.tenants, nil }

func (s *sharedInventory) Devices(_ context.Context, tenant string) ([]string, error) {
	return s.devices[tenant], nil
}

func TestPass_LeavesTheInventoryTenantOrderAlone(t *testing.T) {
	w := newWorld(t)
	inv := &sharedInventory{
		tenants: []string{"globex", "acme"},
		devices: map[string][]string{"acme": {"dev-a"}, "globex": {"dev-g"}},
	}
	e := newEngine(t, w, Config{Inventory: inv})
	if err := e.Pass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if inv.tenants[0] != "globex" || inv.tenants[1] != "acme" {
		t.Fatalf("the pass reordered the inventory's tenant slice: %v", inv.tenants)
	}
}

// lateAppraiser appraises honestly but answers only after its context ends,
// as a backend that ignores cancellation would.
type lateAppraiser struct{ inner Appraiser }

func (a lateAppraiser) AppraiseQuote(ctx context.Context, tenant string, req *appraisal.AppraiseQuoteRequest) (*appraisal.AttestationResult, error) {
	<-ctx.Done()
	return a.inner.AppraiseQuote(context.Background(), tenant, req)
}

// TestEngine_AppraisalPastTheDeadlineIsATimeout: a success that arrives
// after DeviceTimeout is a timeout verdict, never a verified one.
func TestEngine_AppraisalPastTheDeadlineIsATimeout(t *testing.T) {
	w := newWorld(t)
	store := newTestStore(t)
	engine := newEngine(t, w, Config{
		Appraiser: lateAppraiser{inner: w.app},
		Store:     store,
		// Collection must finish inside this timeout on a loaded machine so
		// the late appraisal, not the collect, is what times out.
		DeviceTimeout: 2 * time.Second,
	})
	ctx := context.Background()
	v, err := engine.Reattest(ctx, w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	if v.Verified || v.Result != nil || v.Cause != "timeout" {
		t.Fatalf("verdict = %+v, want an unverified timeout", v)
	}
	if stored, err := store.LatestVerdict(ctx, w.tenant, "dev-1"); err != nil || stored.Verified {
		t.Fatalf("stored = %+v, %v; want the unverified timeout", stored, err)
	}
}

// leakySource fails with a backend error that carries a signed URL.
type leakySource struct{}

const leakyURL = "https://evidence.example/quote?token=s3cr3t&sig=abc"

func (leakySource) Collect(context.Context, string, string, []byte) (*appraisal.AppraiseQuoteRequest, error) {
	return nil, errors.New("Get \"" + leakyURL + "\": connection refused")
}

// TestEngine_CauseCarriesNoBackendErrorText: a verdict's cause is a stable,
// caller-safe phrase; the collector's error text, here a URL with a query
// string, reaches neither the returned nor the stored verdict.
func TestEngine_CauseCarriesNoBackendErrorText(t *testing.T) {
	w := newWorld(t)
	store := newTestStore(t)
	engine := newEngine(t, w, Config{Source: leakySource{}, Store: store})
	ctx := context.Background()
	v, err := engine.Reattest(ctx, w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	stored, err := store.LatestVerdict(ctx, w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("LatestVerdict: %v", err)
	}
	for name, cause := range map[string]string{"returned": v.Cause, "stored": stored.Cause} {
		if strings.Contains(cause, "token=") || strings.Contains(cause, "evidence.example") {
			t.Fatalf("%s cause %q carries the backend error text", name, cause)
		}
		if cause != "collection failed" {
			t.Fatalf("%s cause = %q, want %q", name, cause, "collection failed")
		}
	}
}

package selfdefence

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// recordingWiper records the tenants whose keys it was asked to wipe. It
// stands for the backend that zeroizes tenant keys; it wipes nothing.
type recordingWiper struct {
	mu      sync.Mutex
	tenants []string
	err     error
}

func (w *recordingWiper) WipeTenantKeys(_ context.Context, tenant string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tenants = append(w.tenants, tenant)
	return w.err
}

func (w *recordingWiper) calls() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.tenants...)
}

// recordingSink records every decision it is given.
type recordingSink struct {
	mu        sync.Mutex
	decisions []Decision
	err       error
}

func (s *recordingSink) RecordDecision(_ context.Context, d Decision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decisions = append(s.decisions, d)
	return s.err
}

func (s *recordingSink) outcomes() []Outcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Outcome, len(s.decisions))
	for i, d := range s.decisions {
		out[i] = d.Outcome
	}
	return out
}

func (s *recordingSink) last() Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.decisions[len(s.decisions)-1]
}

// guardFixture is a guard for tenant-a with three tenant signers under one
// trust root and a signer of tenant-b under the same root.
type guardFixture struct {
	root    *testCA
	guard   *Guard
	verify  *Verifier
	wiper   *recordingWiper
	sink    *recordingSink
	state   *memState
	signers []*testSigner
	other   *testSigner
}

func newGuardFixture(t *testing.T, quorum int) *guardFixture {
	t.Helper()
	root := newTestCA(t, "root")
	f := &guardFixture{
		root:   root,
		verify: newTestVerifier(t, rootsOf(root.cert)),
		wiper:  &recordingWiper{},
		sink:   &recordingSink{},
		state:  &memState{},
		signers: []*testSigner{
			root.signer(t, "tenant-a"), root.signer(t, "tenant-a"), root.signer(t, "tenant-a"),
		},
		other: root.signer(t, "tenant-b"),
	}
	f.guard = f.restart(t, quorum)
	return f
}

// restart returns a new guard over the fixture's state store, as the device
// builds one after a power cycle or a process restart.
func (f *guardFixture) restart(t *testing.T, quorum int) *Guard {
	t.Helper()
	g, err := NewGuard(GuardConfig{
		Tenant:   "tenant-a",
		State:    f.state,
		Verifier: f.verify,
		Quorum:   quorum,
		Wiper:    f.wiper,
		Audit:    f.sink,
		Now:      func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// memState is a StateStore in memory; a test shares one between guards to
// model a restart.
type memState struct {
	mu      sync.Mutex
	st      LockdownState
	loadErr error
	saveErr error
}

func (m *memState) LoadLockdown() (LockdownState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.st, m.loadErr
}

func (m *memState) SaveLockdown(st LockdownState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.saveErr != nil {
		return m.saveErr
	}
	m.st = st
	return nil
}

func (m *memState) saved() LockdownState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.st
}

func (f *guardFixture) policy(t *testing.T, tenant string, signer *testSigner, payload string) *VerifiedPolicy {
	t.Helper()
	a := Artefact{Payload: []byte(payload), Signatures: []Signature{signer.sign(t, KindPolicy, []byte(payload))}}
	p, err := f.verify.VerifyPolicy(tenant, a)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *guardFixture) unlock(t *testing.T, st UnlockStatement, signers ...*testSigner) Artefact {
	t.Helper()
	payload, err := st.Payload()
	if err != nil {
		t.Fatal(err)
	}
	a := Artefact{Payload: payload}
	for _, s := range signers {
		a.Signatures = append(a.Signatures, s.sign(t, KindUnlock, payload))
	}
	return a
}

func (f *guardFixture) lockdown(t *testing.T) string {
	t.Helper()
	p := f.policy(t, "tenant-a", f.signers[0], `{"tenant":"tenant-a"}`)
	if err := f.guard.Respond(context.Background(), p, Incident{}); err != nil {
		t.Fatalf("Respond lockdown: %v", err)
	}
	episode, locked := f.guard.LockedDown()
	if !locked || episode == "" {
		t.Fatalf("LockedDown = %q, %v; want locked with an episode", episode, locked)
	}
	return episode
}

func assertLocked(t *testing.T, g *Guard) {
	t.Helper()
	if err := g.CheckKeyOperation(); !errors.Is(err, ErrLockedDown) {
		t.Fatalf("CheckKeyOperation = %v, want ErrLockedDown", err)
	}
	if err := g.CheckUnseal(); !errors.Is(err, ErrLockedDown) {
		t.Fatalf("CheckUnseal = %v, want ErrLockedDown", err)
	}
}

func assertOpen(t *testing.T, g *Guard) {
	t.Helper()
	if err := g.CheckKeyOperation(); err != nil {
		t.Fatalf("CheckKeyOperation = %v, want nil", err)
	}
	if err := g.CheckUnseal(); err != nil {
		t.Fatalf("CheckUnseal = %v, want nil", err)
	}
}

func assertOutcomes(t *testing.T, s *recordingSink, want ...Outcome) {
	t.Helper()
	got := s.outcomes()
	if len(got) != len(want) {
		t.Fatalf("audit outcomes = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("audit outcomes = %v, want %v", got, want)
		}
	}
}

func TestNewGuardRefusesMissingConfig(t *testing.T) {
	v := newTestVerifier(t, rootsOf())
	tests := []struct {
		name string
		cfg  GuardConfig
		want error
	}{
		{"no tenant", GuardConfig{Verifier: v, Quorum: 1, State: &memState{}}, ErrNoTenant},
		{"no verifier", GuardConfig{Tenant: "tenant-a", Quorum: 1, State: &memState{}}, ErrNoVerifier},
		{"no quorum", GuardConfig{Tenant: "tenant-a", Verifier: v, State: &memState{}}, ErrBadQuorum},
		{"no state store", GuardConfig{Tenant: "tenant-a", Verifier: v, Quorum: 1}, ErrNoState},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewGuard(tt.cfg); !errors.Is(err, tt.want) {
				t.Fatalf("NewGuard = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestLockdownSurvivesRestart proves a guard restarted over the same state
// store stays locked down in the same episode until a quorum-signed unlock
// of that episode, and that the unlock survives a restart too.
func TestLockdownSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	f := newGuardFixture(t, 2)
	episode := f.lockdown(t)
	if st := f.state.saved(); !st.Locked || st.Episode != episode {
		t.Fatalf("saved state = %+v, want locked in episode %s", st, episode)
	}

	restarted := f.restart(t, 2)
	if got, locked := restarted.LockedDown(); !locked || got != episode {
		t.Fatalf("restarted LockedDown = %q, %v; want %q, true", got, locked, episode)
	}
	assertLocked(t, restarted)

	st := UnlockStatement{Tenant: "tenant-a", Episode: episode}
	if err := restarted.Unlock(ctx, f.unlock(t, st, f.signers[0])); !errors.As(err, new(*QuorumError)) {
		t.Fatalf("Unlock below quorum = %v, want QuorumError", err)
	}
	assertLocked(t, f.restart(t, 2))
	if err := restarted.Unlock(ctx, f.unlock(t, st, f.signers[0], f.signers[1])); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if st := f.state.saved(); st.Locked {
		t.Fatalf("saved state after unlock = %+v, want open", st)
	}
	assertOpen(t, f.restart(t, 2))
}

func TestNewGuardRefusesBadState(t *testing.T) {
	v := newTestVerifier(t, rootsOf())
	tests := []struct {
		name  string
		state *memState
	}{
		{"load fails", &memState{loadErr: errors.New("flash unreadable")}},
		{"locked down with no episode", &memState{st: LockdownState{Locked: true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, err := NewGuard(GuardConfig{Tenant: "tenant-a", State: tt.state, Verifier: v, Quorum: 1})
			var se *StateError
			if g != nil || !errors.As(err, &se) || se.Op != "load" {
				t.Fatalf("NewGuard = %v, %v; want load StateError", g, err)
			}
		})
	}
}

func TestLockdownStateSaveFails(t *testing.T) {
	ctx := context.Background()
	in := Incident{Signals: []Signal{{Source: "tamper-mesh", Deterministic: true}}}
	for _, tc := range []struct {
		policy string
		want   Outcome
	}{
		{`{"tenant":"tenant-a"}`, OutcomeLockedDown},
		{`{"tenant":"tenant-a","response":"key-wipe"}`, OutcomeWipeRefused},
	} {
		f := newGuardFixture(t, 1)
		f.state.saveErr = errors.New("flash full")
		err := f.guard.Respond(ctx, f.policy(t, "tenant-a", f.signers[0], tc.policy), in)
		var se *StateError
		if !errors.As(err, &se) || se.Op != "save" || !errors.Is(err, f.state.saveErr) {
			t.Fatalf("Respond %s = %v, want save StateError", tc.policy, err)
		}
		assertLocked(t, f.guard)
		if calls := f.wiper.calls(); len(calls) != 0 {
			t.Fatalf("wiper called %v though the lockdown was not saved", calls)
		}
		if d := f.sink.last(); d.Outcome != tc.want || d.Reason == "" {
			t.Fatalf("decision = %+v, want %s with a reason", d, tc.want)
		}
	}
}

func TestUnlockStateSaveFailsStaysLocked(t *testing.T) {
	f := newGuardFixture(t, 1)
	episode := f.lockdown(t)
	f.state.saveErr = errors.New("flash full")
	err := f.guard.Unlock(context.Background(), f.unlock(t, UnlockStatement{Tenant: "tenant-a", Episode: episode}, f.signers[0]))
	var se *StateError
	if !errors.As(err, &se) || se.Op != "save" {
		t.Fatalf("Unlock = %v, want save StateError", err)
	}
	assertLocked(t, f.guard)
	if st := f.state.saved(); !st.Locked || st.Episode != episode {
		t.Fatalf("saved state = %+v, want still locked in %s", st, episode)
	}
	if d := f.sink.last(); d.Outcome != OutcomeUnlockRefused {
		t.Fatalf("decision = %+v, want unlock-refused", d)
	}
}

// TestUnlockRefusesSignatureOfAnotherKind proves an unlock statement signed
// as a policy or a script does not lift a lockdown.
func TestUnlockRefusesSignatureOfAnotherKind(t *testing.T) {
	for _, kind := range []Kind{KindPolicy, KindScript} {
		f := newGuardFixture(t, 1)
		payload, err := UnlockStatement{Tenant: "tenant-a", Episode: f.lockdown(t)}.Payload()
		if err != nil {
			t.Fatal(err)
		}
		a := Artefact{Payload: payload, Signatures: []Signature{f.signers[0].sign(t, kind, payload)}}
		if err := f.guard.Unlock(context.Background(), a); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("Unlock signed as %s = %v, want ErrBadSignature", kind, err)
		}
		assertLocked(t, f.guard)
	}
}

func TestGuardStartsOpen(t *testing.T) {
	f := newGuardFixture(t, 2)
	assertOpen(t, f.guard)
	if _, locked := f.guard.LockedDown(); locked {
		t.Fatal("new guard is locked down")
	}
}

func TestLockdownRefusesKeyOperationsAndUnseal(t *testing.T) {
	f := newGuardFixture(t, 2)
	episode := f.lockdown(t)
	assertLocked(t, f.guard)
	assertOutcomes(t, f.sink, OutcomeLockedDown)
	d := f.sink.last()
	if d.Tenant != "tenant-a" || d.Response != ResponseLockdown || d.Episode != episode || !d.Time.Equal(testNow) {
		t.Fatalf("decision = %+v", d)
	}
	if len(d.Signers) != 1 || d.Signers[0] == "" {
		t.Fatalf("decision signers = %v, want the policy signer", d.Signers)
	}
}

func TestLockdownAgainKeepsEpisode(t *testing.T) {
	f := newGuardFixture(t, 2)
	episode := f.lockdown(t)
	if again := f.lockdown(t); again != episode {
		t.Fatalf("episode changed on a second lockdown: %q -> %q", episode, again)
	}
}

func TestUnlockNeedsQuorumOfDistinctSigners(t *testing.T) {
	f := newGuardFixture(t, 2)
	episode := f.lockdown(t)
	st := UnlockStatement{Tenant: "tenant-a", Episode: episode}
	ctx := context.Background()

	var qe *QuorumError
	err := f.guard.Unlock(ctx, f.unlock(t, st, f.signers[0]))
	if !errors.As(err, &qe) || qe.Need != 2 || qe.Have != 1 {
		t.Fatalf("one signer: Unlock = %v, want QuorumError 2/1", err)
	}
	assertLocked(t, f.guard)

	// One signer signing twice counts once.
	err = f.guard.Unlock(ctx, f.unlock(t, st, f.signers[1], f.signers[1]))
	if !errors.As(err, &qe) || qe.Have != 1 {
		t.Fatalf("duplicate signer: Unlock = %v, want QuorumError have 1", err)
	}
	assertLocked(t, f.guard)

	if err := f.guard.Unlock(ctx, f.unlock(t, st, f.signers[1], f.signers[2])); err != nil {
		t.Fatalf("quorum: Unlock = %v", err)
	}
	assertOpen(t, f.guard)
	assertOutcomes(t, f.sink, OutcomeLockedDown, OutcomeUnlockRefused, OutcomeUnlockRefused, OutcomeUnlocked)
	if d := f.sink.last(); d.Episode != episode || len(d.Signers) != 2 {
		t.Fatalf("unlock decision = %+v", d)
	}
}

func TestUnlockCountsOneKeyUnderTwoCertificatesOnce(t *testing.T) {
	f := newGuardFixture(t, 2)
	episode := f.lockdown(t)
	// A second certificate for signers[0]'s key from the same root.
	twin := f.root.certify(t, f.signers[0].key, testNow.Add(time.Hour), "tenant-a")
	st := UnlockStatement{Tenant: "tenant-a", Episode: episode}

	var qe *QuorumError
	if err := f.guard.Unlock(context.Background(), f.unlock(t, st, f.signers[0], twin)); !errors.As(err, &qe) || qe.Have != 1 {
		t.Fatalf("Unlock = %v, want QuorumError have 1", err)
	}
	assertLocked(t, f.guard)
}

func TestUnlockRefusals(t *testing.T) {
	ctx := context.Background()
	var signerErr *SignerError

	t.Run("not locked down", func(t *testing.T) {
		f := newGuardFixture(t, 1)
		st := UnlockStatement{Tenant: "tenant-a", Episode: "none"}
		if err := f.guard.Unlock(ctx, f.unlock(t, st, f.signers[0])); !errors.Is(err, ErrNotLockedDown) {
			t.Fatalf("Unlock = %v, want ErrNotLockedDown", err)
		}
	})
	t.Run("signer of another tenant", func(t *testing.T) {
		f := newGuardFixture(t, 1)
		st := UnlockStatement{Tenant: "tenant-a", Episode: f.lockdown(t)}
		if err := f.guard.Unlock(ctx, f.unlock(t, st, f.signers[0], f.other)); !errors.As(err, &signerErr) {
			t.Fatalf("Unlock = %v, want SignerError", err)
		}
		assertLocked(t, f.guard)
	})
	t.Run("statement for another tenant", func(t *testing.T) {
		f := newGuardFixture(t, 1)
		st := UnlockStatement{Tenant: "tenant-b", Episode: f.lockdown(t)}
		if err := f.guard.Unlock(ctx, f.unlock(t, st, f.signers[0])); !errors.Is(err, ErrTenantMismatch) {
			t.Fatalf("Unlock = %v, want ErrTenantMismatch", err)
		}
		assertLocked(t, f.guard)
	})
	t.Run("statement for an earlier episode", func(t *testing.T) {
		f := newGuardFixture(t, 1)
		old := f.lockdown(t)
		if err := f.guard.Unlock(ctx, f.unlock(t, UnlockStatement{Tenant: "tenant-a", Episode: old}, f.signers[0])); err != nil {
			t.Fatal(err)
		}
		f.lockdown(t)
		if err := f.guard.Unlock(ctx, f.unlock(t, UnlockStatement{Tenant: "tenant-a", Episode: old}, f.signers[0])); !errors.Is(err, ErrStaleUnlock) {
			t.Fatalf("replayed Unlock = %v, want ErrStaleUnlock", err)
		}
		assertLocked(t, f.guard)
	})
	t.Run("malformed statement", func(t *testing.T) {
		f := newGuardFixture(t, 1)
		f.lockdown(t)
		payload := []byte(`{"tenant":"tenant-a","episode":"x","extra":1}`)
		a := Artefact{Payload: payload, Signatures: []Signature{f.signers[0].sign(t, KindUnlock, payload)}}
		if err := f.guard.Unlock(ctx, a); !errors.Is(err, ErrMalformedUnlock) {
			t.Fatalf("Unlock = %v, want ErrMalformedUnlock", err)
		}
		assertLocked(t, f.guard)
	})
}

func TestKeyWipeRefusedWithoutDeterministicSignal(t *testing.T) {
	f := newGuardFixture(t, 2)
	p := f.policy(t, "tenant-a", f.signers[0], `{"tenant":"tenant-a","response":"key-wipe"}`)
	in := Incident{Signals: []Signal{{Source: "npu-anomaly", Deterministic: false}}}

	err := f.guard.Respond(context.Background(), p, in)
	if !errors.Is(err, ErrWipeNotCorroborated) {
		t.Fatalf("Respond = %v, want ErrWipeNotCorroborated", err)
	}
	if calls := f.wiper.calls(); len(calls) != 0 {
		t.Fatalf("wiper called %v without a deterministic signal", calls)
	}
	assertLocked(t, f.guard)
	assertOutcomes(t, f.sink, OutcomeWipeRefused)
	if d := f.sink.last(); len(d.Signals) != 1 || d.Response != ResponseKeyWipe {
		t.Fatalf("decision = %+v", d)
	}
}

func TestKeyWipeWithDeterministicSignal(t *testing.T) {
	f := newGuardFixture(t, 2)
	p := f.policy(t, "tenant-a", f.signers[0], `{"tenant":"tenant-a","response":"key-wipe"}`)
	in := Incident{Signals: []Signal{{Source: "npu-anomaly"}, {Source: "tamper-mesh", Deterministic: true}}}

	if err := f.guard.Respond(context.Background(), p, in); err != nil {
		t.Fatalf("Respond = %v", err)
	}
	if calls := f.wiper.calls(); len(calls) != 1 || calls[0] != "tenant-a" {
		t.Fatalf("wiper calls = %v, want [tenant-a]", calls)
	}
	assertLocked(t, f.guard)
	assertOutcomes(t, f.sink, OutcomeWipeStarted, OutcomeWiped)
}

func TestKeyWipeWithoutWiperRefused(t *testing.T) {
	f := newGuardFixture(t, 2)
	g, err := NewGuard(GuardConfig{Tenant: "tenant-a", State: &memState{}, Verifier: f.verify, Quorum: 1, Audit: f.sink})
	if err != nil {
		t.Fatal(err)
	}
	p := f.policy(t, "tenant-a", f.signers[0], `{"tenant":"tenant-a","response":"key-wipe"}`)
	in := Incident{Signals: []Signal{{Source: "tamper-mesh", Deterministic: true}}}
	if err := g.Respond(context.Background(), p, in); !errors.Is(err, ErrNoWiper) {
		t.Fatalf("Respond = %v, want ErrNoWiper", err)
	}
	assertLocked(t, g)
	assertOutcomes(t, f.sink, OutcomeWipeRefused)
}

func TestKeyWipeFailureStaysLocked(t *testing.T) {
	f := newGuardFixture(t, 2)
	f.wiper.err = errors.New("zeroize failed")
	p := f.policy(t, "tenant-a", f.signers[0], `{"tenant":"tenant-a","response":"key-wipe"}`)
	in := Incident{Signals: []Signal{{Source: "tamper-mesh", Deterministic: true}}}

	err := f.guard.Respond(context.Background(), p, in)
	var we *WipeError
	if !errors.As(err, &we) || !errors.Is(err, f.wiper.err) || we.Tenant != "tenant-a" {
		t.Fatalf("Respond = %v, want WipeError wrapping the backend error", err)
	}
	assertLocked(t, f.guard)
	assertOutcomes(t, f.sink, OutcomeWipeStarted, OutcomeWipeFailed)
}

// TestKeyWipeNotStartedWhenAuditFails: no wipe happens unrecorded.
func TestKeyWipeNotStartedWhenAuditFails(t *testing.T) {
	f := newGuardFixture(t, 2)
	f.sink.err = errors.New("log unavailable")
	p := f.policy(t, "tenant-a", f.signers[0], `{"tenant":"tenant-a","response":"key-wipe"}`)
	in := Incident{Signals: []Signal{{Source: "tamper-mesh", Deterministic: true}}}

	err := f.guard.Respond(context.Background(), p, in)
	var ae *AuditError
	if !errors.As(err, &ae) || !errors.Is(err, f.sink.err) {
		t.Fatalf("Respond = %v, want AuditError", err)
	}
	if calls := f.wiper.calls(); len(calls) != 0 {
		t.Fatalf("wiper called %v though the decision was not recorded", calls)
	}
	assertLocked(t, f.guard)
}

func TestLockdownAppliedWhenAuditFails(t *testing.T) {
	f := newGuardFixture(t, 2)
	f.sink.err = errors.New("log unavailable")
	p := f.policy(t, "tenant-a", f.signers[0], `{"tenant":"tenant-a"}`)

	var ae *AuditError
	if err := f.guard.Respond(context.Background(), p, Incident{}); !errors.As(err, &ae) {
		t.Fatalf("Respond = %v, want AuditError", err)
	}
	assertLocked(t, f.guard)
}

func TestRespondRefusesUnverifiedOrForeignPolicy(t *testing.T) {
	f := newGuardFixture(t, 2)
	ctx := context.Background()
	if err := f.guard.Respond(ctx, nil, Incident{}); !errors.Is(err, ErrUnverifiedPolicy) {
		t.Fatalf("nil policy: Respond = %v, want ErrUnverifiedPolicy", err)
	}
	if err := f.guard.Respond(ctx, &VerifiedPolicy{}, Incident{}); !errors.Is(err, ErrUnverifiedPolicy) {
		t.Fatalf("zero policy: Respond = %v, want ErrUnverifiedPolicy", err)
	}
	foreign := f.policy(t, "tenant-b", f.other, `{"tenant":"tenant-b","response":"key-wipe"}`)
	in := Incident{Signals: []Signal{{Source: "tamper-mesh", Deterministic: true}}}
	if err := f.guard.Respond(ctx, foreign, in); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("foreign policy: Respond = %v, want ErrTenantMismatch", err)
	}
	if calls := f.wiper.calls(); len(calls) != 0 {
		t.Fatalf("wiper called %v for another tenant's policy", calls)
	}
	assertOpen(t, f.guard)
	assertOutcomes(t, f.sink, OutcomePolicyRefused, OutcomePolicyRefused, OutcomePolicyRefused)
}

func TestGuardWithoutAuditSink(t *testing.T) {
	f := newGuardFixture(t, 1)
	g, err := NewGuard(GuardConfig{Tenant: "tenant-a", State: &memState{}, Verifier: f.verify, Quorum: 1})
	if err != nil {
		t.Fatal(err)
	}
	p := f.policy(t, "tenant-a", f.signers[0], `{"tenant":"tenant-a"}`)
	if err := g.Respond(context.Background(), p, Incident{}); err != nil {
		t.Fatalf("Respond = %v", err)
	}
	episode, _ := g.LockedDown()
	if err := g.Unlock(context.Background(), f.unlock(t, UnlockStatement{Tenant: "tenant-a", Episode: episode}, f.signers[0])); err != nil {
		t.Fatalf("Unlock = %v", err)
	}
	assertOpen(t, g)
}

func TestGuardChecksRaceWithResponses(t *testing.T) {
	f := newGuardFixture(t, 1)
	p := f.policy(t, "tenant-a", f.signers[0], `{"tenant":"tenant-a"}`)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = f.guard.CheckKeyOperation()
				_ = f.guard.CheckUnseal()
				_, _ = f.guard.LockedDown()
			}
		}()
	}
	for j := 0; j < 10; j++ {
		if err := f.guard.Respond(context.Background(), p, Incident{}); err != nil {
			t.Error(err)
		}
		episode, _ := f.guard.LockedDown()
		if err := f.guard.Unlock(context.Background(), f.unlock(t, UnlockStatement{Tenant: "tenant-a", Episode: episode}, f.signers[0])); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	assertOpen(t, f.guard)
}

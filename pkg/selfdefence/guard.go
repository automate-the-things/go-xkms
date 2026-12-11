package selfdefence

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// KeyWiper is the backend that zeroizes a tenant's keys. The caller passes
// it to NewGuard; the guard never wipes keys by itself. It must not call
// back into the Guard.
type KeyWiper interface {
	WipeTenantKeys(ctx context.Context, tenant string) error
}

// AuditSink records every response decision. It is the seam for the
// transparency-log append (#1601): until that row lands the caller passes
// its own sink, or nil for none. It must not call back into the Guard.
type AuditSink interface {
	RecordDecision(ctx context.Context, d Decision) error
}

// Outcome is what a decision did.
type Outcome string

const (
	// OutcomeLockedDown: the guard is locked down.
	OutcomeLockedDown Outcome = "locked-down"
	// OutcomeWipeRefused: a key wipe was refused and the guard locked down.
	OutcomeWipeRefused Outcome = "wipe-refused"
	// OutcomeWipeStarted: the guard locked down and is calling the KeyWiper.
	OutcomeWipeStarted Outcome = "wipe-started"
	// OutcomeWiped: the KeyWiper returned success; the guard stays locked down.
	OutcomeWiped Outcome = "wiped"
	// OutcomeWipeFailed: the KeyWiper returned an error; the guard stays
	// locked down.
	OutcomeWipeFailed Outcome = "wipe-failed"
	// OutcomePolicyRefused: Respond was given no verified policy of the
	// guard's tenant; nothing changed.
	OutcomePolicyRefused Outcome = "policy-refused"
	// OutcomeUnlocked: a quorum-signed unlock lifted the lockdown.
	OutcomeUnlocked Outcome = "unlocked"
	// OutcomeUnlockRefused: an unlock was refused; nothing changed.
	OutcomeUnlockRefused Outcome = "unlock-refused"
)

// Signal is one signal of an incident, as the device reports it.
type Signal struct {
	// Source names the signal's origin (for example a tamper mesh or an
	// anomaly detector).
	Source string `json:"source"`
	// Deterministic is true for a signal that reports a physical or
	// cryptographic fact (a tamper switch, a failed secure-boot check)
	// rather than a heuristic score.
	Deterministic bool `json:"deterministic"`
}

// Incident is what the device detected, with the signals that report it.
type Incident struct {
	Signals []Signal
}

// corroborated reports whether a deterministic signal is present.
func (in Incident) corroborated() bool {
	for _, s := range in.Signals {
		if s.Deterministic {
			return true
		}
	}
	return false
}

// Decision is one response decision, as the guard hands it to the AuditSink.
type Decision struct {
	Time     time.Time
	Tenant   string
	Episode  string
	Response Response
	Outcome  Outcome
	Signals  []Signal
	// Signers are the KeyIDs of the verified signers of the policy or the
	// unlock.
	Signers []string
	// Reason is the refusal or failure, empty on success.
	Reason string
}

// UnlockStatement is the payload of an unlock: it names the tenant and the
// lockdown episode it lifts, so an unlock cannot be replayed against a later
// lockdown.
type UnlockStatement struct {
	Tenant  string `json:"tenant"`
	Episode string `json:"episode"`
}

// Payload returns the statement's JSON encoding, the bytes each tenant
// signer signs.
func (s UnlockStatement) Payload() ([]byte, error) {
	return json.Marshal(s)
}

func parseUnlock(payload []byte) (UnlockStatement, error) {
	var st UnlockStatement
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return UnlockStatement{}, fmt.Errorf("%w: %v", ErrMalformedUnlock, err)
	}
	if dec.More() {
		return UnlockStatement{}, fmt.Errorf("%w: trailing data", ErrMalformedUnlock)
	}
	if st.Tenant == "" || st.Episode == "" {
		return UnlockStatement{}, fmt.Errorf("%w: tenant and episode are required", ErrMalformedUnlock)
	}
	return st, nil
}

// LockdownState is a guard's lockdown state as a StateStore keeps it.
type LockdownState struct {
	Locked  bool   `json:"locked"`
	Episode string `json:"episode,omitempty"`
}

// StateStore keeps a guard's lockdown state across restarts: NewGuard loads
// it, and the guard saves it before a lockdown takes effect for the caller
// and before an unlock lifts the lockdown. On the device it must survive a
// power cycle. It must not call back into the Guard.
type StateStore interface {
	LoadLockdown() (LockdownState, error)
	SaveLockdown(LockdownState) error
}

// GuardConfig configures a Guard.
type GuardConfig struct {
	// Tenant is the tenant whose keys the guard defends. Required.
	Tenant string
	// State keeps the lockdown across restarts. Required: a guard restarted
	// in a lockdown comes back locked down in the same episode.
	State StateStore
	// Verifier verifies unlock signatures. Required.
	Verifier *Verifier
	// Quorum is k: the number of distinct tenant signers an unlock needs.
	// Required, at least 1.
	Quorum int
	// Wiper zeroizes the tenant's keys; nil refuses every key wipe.
	Wiper KeyWiper
	// Audit records every decision; nil records none.
	Audit AuditSink
	// Now returns the decision time; nil is time.Now.
	Now func() time.Time
}

// Guard holds one tenant's response state on the device. Key operations
// and unseal ask CheckKeyOperation and CheckUnseal first.
type Guard struct {
	tenant string
	verify *Verifier
	quorum int
	state  StateStore
	wiper  KeyWiper
	audit  AuditSink
	now    func() time.Time

	// op serialises Respond and Unlock, including their calls to the
	// KeyWiper and the AuditSink.
	op sync.Mutex
	// mu guards the state the checks read.
	mu      sync.RWMutex
	locked  bool
	episode string
}

// NewGuard returns a Guard for cfg in the lockdown state cfg.State holds:
// open, or locked down in the stored episode. A state that cannot be loaded,
// or a lockdown with no episode, refuses with *StateError.
func NewGuard(cfg GuardConfig) (*Guard, error) {
	if cfg.Tenant == "" {
		return nil, ErrNoTenant
	}
	if cfg.Verifier == nil {
		return nil, ErrNoVerifier
	}
	if cfg.Quorum < 1 {
		return nil, fmt.Errorf("%w: %d", ErrBadQuorum, cfg.Quorum)
	}
	if cfg.State == nil {
		return nil, ErrNoState
	}
	st, err := cfg.State.LoadLockdown()
	if err != nil {
		return nil, &StateError{Op: "load", Err: err}
	}
	if st.Locked && st.Episode == "" {
		return nil, &StateError{Op: "load", Err: errors.New("locked down with no episode")}
	}
	if !st.Locked {
		st.Episode = ""
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Guard{
		tenant:  cfg.Tenant,
		verify:  cfg.Verifier,
		quorum:  cfg.Quorum,
		state:   cfg.State,
		wiper:   cfg.Wiper,
		audit:   cfg.Audit,
		now:     now,
		locked:  st.Locked,
		episode: st.Episode,
	}, nil
}

// CheckKeyOperation returns ErrLockedDown while the guard is locked down.
func (g *Guard) CheckKeyOperation() error { return g.check("key operation") }

// CheckUnseal returns ErrLockedDown while the guard is locked down.
func (g *Guard) CheckUnseal() error { return g.check("unseal") }

func (g *Guard) check(what string) error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.locked {
		return fmt.Errorf("%w: %s refused for tenant %q (episode %s)", ErrLockedDown, what, g.tenant, g.episode)
	}
	return nil
}

// LockedDown returns the current lockdown episode and whether the guard is
// locked down.
func (g *Guard) LockedDown() (episode string, locked bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.episode, g.locked
}

// lockdown locks the guard down, saves the lockdown to the StateStore and
// returns the episode. A guard already locked down keeps its episode (and
// saves it again). A failed save returns *StateError with the guard locked
// down in memory.
func (g *Guard) lockdown() (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.locked {
		g.locked = true
		g.episode = rand.Text()
	}
	if err := g.state.SaveLockdown(LockdownState{Locked: true, Episode: g.episode}); err != nil {
		return g.episode, &StateError{Op: "save", Err: err}
	}
	return g.episode, nil
}

// Respond applies a verified policy of the guard's tenant to an incident.
//
// Lockdown locks the guard down. Key wipe locks the guard down, then, only
// when the incident carries a deterministic signal, a KeyWiper is configured
// and the wipe-started decision was recorded, calls the KeyWiper; the guard
// stays locked down whatever the wipe returns. A refused wipe returns
// ErrWipeNotCorroborated or ErrNoWiper with the guard locked down. An audit
// failure is returned as *AuditError, joined to any other error; the
// response is applied all the same, except that a wipe is not started. The
// lockdown is saved to the StateStore before Respond returns; a failed save
// is returned as *StateError with the guard locked down in memory and no
// wipe started.
func (g *Guard) Respond(ctx context.Context, p *VerifiedPolicy, in Incident) error {
	g.op.Lock()
	defer g.op.Unlock()

	d := Decision{Tenant: g.tenant, Signals: append([]Signal(nil), in.Signals...)}
	if p == nil || p.policy.Tenant == "" {
		d.Outcome, d.Reason = OutcomePolicyRefused, ErrUnverifiedPolicy.Error()
		return errors.Join(ErrUnverifiedPolicy, g.record(ctx, d))
	}
	d.Response, d.Signers = p.Response(), keyIDs(p.signers)
	if p.Tenant() != g.tenant {
		err := fmt.Errorf("%w: policy of %q applied to %q", ErrTenantMismatch, p.Tenant(), g.tenant)
		d.Outcome, d.Reason = OutcomePolicyRefused, err.Error()
		return errors.Join(err, g.record(ctx, d))
	}

	episode, serr := g.lockdown()
	d.Episode = episode
	if serr != nil {
		// Locked down in memory, but a restart would lift it: start no wipe.
		d.Outcome, d.Reason = OutcomeLockedDown, serr.Error()
		if p.Response() == ResponseKeyWipe {
			d.Outcome = OutcomeWipeRefused
		}
		return errors.Join(serr, g.record(ctx, d))
	}
	// VerifyPolicy admits only lockdown and key wipe.
	if p.Response() == ResponseKeyWipe {
		return g.wipe(ctx, d, in)
	}
	d.Outcome = OutcomeLockedDown
	return g.record(ctx, d)
}

// wipe runs a key wipe for a guard already locked down.
func (g *Guard) wipe(ctx context.Context, d Decision, in Incident) error {
	var refusal error
	switch {
	case !in.corroborated():
		refusal = ErrWipeNotCorroborated
	case g.wiper == nil:
		refusal = ErrNoWiper
	}
	if refusal != nil {
		d.Outcome, d.Reason = OutcomeWipeRefused, refusal.Error()
		return errors.Join(refusal, g.record(ctx, d))
	}

	d.Outcome = OutcomeWipeStarted
	if err := g.record(ctx, d); err != nil {
		return err
	}
	if err := g.wiper.WipeTenantKeys(ctx, g.tenant); err != nil {
		we := &WipeError{Tenant: g.tenant, Err: err}
		d.Time, d.Outcome, d.Reason = time.Time{}, OutcomeWipeFailed, we.Error()
		return errors.Join(we, g.record(ctx, d))
	}
	d.Time, d.Outcome = time.Time{}, OutcomeWiped
	return g.record(ctx, d)
}

// Unlock lifts the lockdown with a, an UnlockStatement for the guard's
// tenant and current episode signed by at least Quorum distinct tenant
// signers. Every signature must verify as a KindUnlock artefact
// (Verifier.VerifyArtefact), and the open state is saved to the StateStore
// before the lockdown lifts; one key
// counts once however many signatures or certificates carry it. A refused
// unlock leaves the guard locked down.
func (g *Guard) Unlock(ctx context.Context, a Artefact) error {
	g.op.Lock()
	defer g.op.Unlock()

	episode, locked := g.LockedDown()
	d := Decision{Tenant: g.tenant, Episode: episode, Outcome: OutcomeUnlockRefused}
	refuse := func(err error) error {
		d.Reason = err.Error()
		return errors.Join(err, g.record(ctx, d))
	}
	if !locked {
		return refuse(ErrNotLockedDown)
	}
	st, err := parseUnlock(a.Payload)
	if err != nil {
		return refuse(err)
	}
	if st.Tenant != g.tenant {
		return refuse(fmt.Errorf("%w: unlock of %q presented to %q", ErrTenantMismatch, st.Tenant, g.tenant))
	}
	if st.Episode != episode {
		return refuse(fmt.Errorf("%w: unlock of episode %s, lockdown is %s", ErrStaleUnlock, st.Episode, episode))
	}
	signers, err := g.verify.VerifyArtefact(g.tenant, KindUnlock, a)
	if err != nil {
		return refuse(err)
	}
	d.Signers = keyIDs(signers)
	if len(signers) < g.quorum {
		return refuse(&QuorumError{Need: g.quorum, Have: len(signers)})
	}
	// Save first: a restart after a failed save must not find the guard
	// open, and a guard that cannot save stays locked down.
	if err := g.state.SaveLockdown(LockdownState{}); err != nil {
		return refuse(&StateError{Op: "save", Err: err})
	}

	g.mu.Lock()
	g.locked, g.episode = false, ""
	g.mu.Unlock()
	d.Outcome = OutcomeUnlocked
	return g.record(ctx, d)
}

// record hands d to the audit sink, stamping the time when unset.
func (g *Guard) record(ctx context.Context, d Decision) error {
	if g.audit == nil {
		return nil
	}
	if d.Time.IsZero() {
		d.Time = g.now()
	}
	if err := g.audit.RecordDecision(ctx, d); err != nil {
		return &AuditError{Outcome: d.Outcome, Err: err}
	}
	return nil
}

func keyIDs(signers []Signer) []string {
	ids := make([]string, len(signers))
	for i, s := range signers {
		ids[i] = s.KeyID
	}
	return ids
}

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package client

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
)

// challengeCleanupTimeout bounds one cleanup. A cleanup outlives the caller's
// context, so it needs a limit of its own.
const challengeCleanupTimeout = 30 * time.Second

// Challenge solver errors
var (
	ErrNoSolverRegistered     = errors.New("acme-client: no solver registered for challenge type")
	ErrNoChallengeSupported   = errors.New("acme-client: no supported challenge type found in authorization")
	ErrNilAuthorization       = errors.New("acme-client: nil authorization provided")
	ErrNilChallenge           = errors.New("acme-client: nil challenge provided")
	ErrEmptyDomain            = errors.New("acme-client: empty domain provided")
	ErrEmptyKeyAuth           = errors.New("acme-client: empty key authorization provided")
	ErrSolverAlreadyExists    = errors.New("acme-client: solver already registered for this type")
	ErrResolverClosed         = errors.New("acme-client: resolver has been closed")
	ErrInvalidChallengeStatus = errors.New("acme-client: challenge has invalid status")
	ErrChallengeCleanupFailed = errors.New("acme-client: challenge cleanup failed")
)

// ChallengeCleanupError reports a failure to clean up challenge-provisioned
// state (e.g. a DNS TXT record or an HTTP-01 token) after a challenge
// completes. It wraps ErrChallengeCleanupFailed so callers can match it with
// errors.Is.
type ChallengeCleanupError struct {
	ChallengeType string
	Domain        string
	Err           error
}

// Error implements the error interface.
func (e *ChallengeCleanupError) Error() string {
	return fmt.Sprintf("acme-client: %s: failed to clean up challenge state for %q: %v",
		e.ChallengeType, e.Domain, e.Err)
}

// Unwrap returns the underlying cause.
func (e *ChallengeCleanupError) Unwrap() error {
	return e.Err
}

// Is reports whether target is ErrChallengeCleanupFailed.
func (e *ChallengeCleanupError) Is(target error) bool {
	return target == ErrChallengeCleanupFailed
}

// ChallengeSolver defines the interface for solving ACME challenges.
// Implementations are responsible for presenting proof of domain control
// and cleaning up after challenge completion.
type ChallengeSolver interface {
	// Type returns the challenge type this solver handles (e.g., "http-01", "dns-01").
	Type() string

	// Solve presents the challenge response for the given domain.
	// The keyAuth parameter is the key authorization string (token.thumbprint).
	// This method should present the challenge response and return once ready
	// for validation (e.g., DNS record is propagated).
	Solve(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error

	// Cleanup removes any resources created during Solve.
	// This should be called after challenge verification completes,
	// regardless of success or failure.
	Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error
}

// ChallengeResolver manages challenge solvers and coordinates challenge resolution.
// It maintains a registry of solvers by challenge type and selects the best
// available solver based on configured preferences.
type ChallengeResolver struct {
	solvers     map[string]ChallengeSolver
	preferences []string
	// outstanding holds the setups that were not cleaned up yet, oldest first.
	// A challenge has several when it was solved again before its cleanup.
	// Close keeps them.
	outstanding map[challengeKey][]*solvedChallenge
	mu          sync.RWMutex
	closed      atomic.Bool
}

// challengeKey identifies a challenge. The type is part of it because a server
// may offer one token under several types. The domain is the canonical one for
// a DNS name, and the exact text for every other identifier.
type challengeKey struct {
	challengeType, domain, token string
	// dnsName keeps a DNS name apart from another identifier of the same text.
	dnsName bool
}

// solvedChallenge is one setup: what one Solve of the resolver had its solver
// create. Its address is its identity. The solver finds it with setupFrom in
// Solve and in Cleanup, so that it can tell two setups of one challenge apart,
// also when another solver wraps it.
type solvedChallenge struct {
	solver ChallengeSolver
	key    challengeKey
	// domain is the domain as the authorization spelled it.
	domain string
	// challenge is a copy made before solving, so that nobody else can change
	// what is cleaned up.
	challenge *acme.Challenge
	// tracked is set by a solver that remembers which setup its state belongs
	// to, once Solve reached it for this setup.
	tracked atomic.Bool
	// rollBackEnds is the deadline of the rollback a solver made during a
	// failing Solve. The cleanup that follows ends by then too.
	rollBackEnds atomic.Pointer[time.Time]
}

// setupContextKey is the context key of the *solvedChallenge worked on.
type setupContextKey struct{}

// solverCall is one running call of a resolver to a solver.
type solverCall struct {
	// ctx is the context of the resolver's call. It bounds the call also when a
	// wrapping solver passed on another context.
	ctx   context.Context
	setup *solvedChallenge
}

// callsByChallenge maps the *acme.Challenge a resolver hands to a solver to its
// *solverCall, for as long as the solver call runs. Each such call has a
// challenge of its own, so the address names the setup also when a wrapping
// solver drops the context.
var callsByChallenge sync.Map

// callSolver runs call for solved, with a context and a copy of challenge that
// setupFrom finds solved by. It returns the copy as call left it.
func callSolver(
	ctx context.Context,
	solved *solvedChallenge,
	challenge *acme.Challenge,
	call func(context.Context, *acme.Challenge) error,
) (*acme.Challenge, error) {
	own := cloneChallenge(challenge)
	callsByChallenge.Store(own, &solverCall{ctx: ctx, setup: solved})
	defer callsByChallenge.Delete(own)
	err := call(context.WithValue(ctx, setupContextKey{}, solved), own)
	return own, err
}

// setupFrom returns the setup a solver call with ctx and challenge is about,
// or nil when neither comes from a resolver.
func setupFrom(ctx context.Context, challenge *acme.Challenge) *solvedChallenge {
	if solved, ok := ctx.Value(setupContextKey{}).(*solvedChallenge); ok {
		return solved
	}
	if call := callFrom(challenge); call != nil {
		return call.setup
	}
	return nil
}

// callFrom returns the running resolver's call that handed out challenge, or
// nil when there is none.
func callFrom(challenge *acme.Challenge) *solverCall {
	value, _ := callsByChallenge.Load(challenge)
	call, _ := value.(*solverCall)
	return call
}

// withinCall returns ctx for a solver call with ctx and challenge. When only
// challenge names the setup, ctx is one a wrapping solver made: the context
// returned then also ends when that of the resolver's call does.
func withinCall(ctx context.Context, challenge *acme.Challenge) (context.Context, context.CancelFunc) {
	call := callFrom(challenge)
	if call == nil || ctx.Value(setupContextKey{}) != nil {
		return ctx, func() {}
	}
	deadline, bounded := call.ctx.Deadline()
	var cancel context.CancelFunc
	if bounded {
		ctx, cancel = context.WithDeadline(ctx, deadline)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	stop := context.AfterFunc(call.ctx, func() {
		// ctx has the same deadline, and reports it as such by itself.
		if !bounded || !errors.Is(call.ctx.Err(), context.DeadlineExceeded) {
			cancel()
		}
	})
	return ctx, func() {
		stop()
		cancel()
	}
}

// cloneChallenge returns a copy of challenge that shares no payload with it.
func cloneChallenge(challenge *acme.Challenge) *acme.Challenge {
	clone := *challenge
	clone.Payload = slices.Clone(challenge.Payload)
	return &clone
}

// NewChallengeResolver creates a new ChallengeResolver with default preferences.
// The default preference order is: dns-01, http-01, tls-alpn-01.
// This order prefers dns-01 as it supports wildcard certificates and doesn't
// require exposing any ports.
func NewChallengeResolver() *ChallengeResolver {
	return &ChallengeResolver{
		solvers:     make(map[string]ChallengeSolver),
		outstanding: make(map[challengeKey][]*solvedChallenge),
		preferences: []string{
			string(ChallengeTypeDNS01),
			string(ChallengeTypeHTTP01),
			string(ChallengeTypeTLSALPN01),
		},
	}
}

// RegisterSolver adds a solver for a specific challenge type.
// If a solver for the same type is already registered, it will be replaced.
func (r *ChallengeResolver) RegisterSolver(solver ChallengeSolver) error {
	if solver == nil {
		return ErrNilChallenge
	}

	if r.closed.Load() {
		return ErrResolverClosed
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.solvers[solver.Type()] = solver
	return nil
}

// RegisterSolverStrict adds a solver for a specific challenge type.
// Returns an error if a solver for the same type is already registered.
func (r *ChallengeResolver) RegisterSolverStrict(solver ChallengeSolver) error {
	if solver == nil {
		return ErrNilChallenge
	}

	if r.closed.Load() {
		return ErrResolverClosed
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.solvers[solver.Type()]; exists {
		return ErrSolverAlreadyExists
	}

	r.solvers[solver.Type()] = solver
	return nil
}

// UnregisterSolver removes a solver for a specific challenge type.
// Returns true if a solver was removed, false if no solver was registered.
func (r *ChallengeResolver) UnregisterSolver(challengeType string) bool {
	if r.closed.Load() {
		return false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.solvers[challengeType]; exists {
		delete(r.solvers, challengeType)
		return true
	}
	return false
}

// SetPreferences sets the ordered preference for challenge types.
// When multiple challenge types are available, the resolver will select
// the first type in this list that has a registered solver.
func (r *ChallengeResolver) SetPreferences(types ...string) {
	if r.closed.Load() {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.preferences = make([]string, len(types))
	copy(r.preferences, types)
}

// GetPreferences returns the current challenge type preferences.
func (r *ChallengeResolver) GetPreferences() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]string, len(r.preferences))
	copy(result, r.preferences)
	return result
}

// GetSolver returns the solver for a specific challenge type.
// Returns nil and false if no solver is registered for the type.
func (r *ChallengeResolver) GetSolver(challengeType string) (ChallengeSolver, bool) {
	if r.closed.Load() {
		return nil, false
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	solver, exists := r.solvers[challengeType]
	return solver, exists
}

// HasSolver returns true if a solver is registered for the given challenge type.
func (r *ChallengeResolver) HasSolver(challengeType string) bool {
	_, exists := r.GetSolver(challengeType)
	return exists
}

// ListSolvers returns the types of all registered solvers.
func (r *ChallengeResolver) ListSolvers() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	types := make([]string, 0, len(r.solvers))
	for t := range r.solvers {
		types = append(types, t)
	}
	return types
}

// SolverCount returns the number of registered solvers.
func (r *ChallengeResolver) SolverCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.solvers)
}

// SelectChallenge selects the best challenge from the authorization based on
// registered solvers and preferences. Returns the selected challenge and its
// solver, or an error if no suitable challenge is found.
func (r *ChallengeResolver) SelectChallenge(authz *acme.Authorization) (*acme.Challenge, ChallengeSolver, error) {
	if authz == nil {
		return nil, nil, ErrNilAuthorization
	}

	if r.closed.Load() {
		return nil, nil, ErrResolverClosed
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	// Build a map of available challenges by type
	challenges := make(map[string]*acme.Challenge)
	for _, c := range authz.Challenges {
		if c != nil && c.Status != acme.StatusInvalid {
			challenges[c.Type] = c
		}
	}

	// Select based on preferences
	for _, preferredType := range r.preferences {
		if challenge, available := challenges[preferredType]; available {
			if solver, registered := r.solvers[preferredType]; registered {
				return challenge, solver, nil
			}
		}
	}

	// Fall back to any registered solver
	for challengeType, challenge := range challenges {
		if solver, registered := r.solvers[challengeType]; registered {
			return challenge, solver, nil
		}
	}

	return nil, nil, ErrNoChallengeSupported
}

// Solve finds and executes the best available solver for the authorization.
// It selects a challenge based on preferences, solves it, and returns the
// selected challenge for further processing (e.g., accepting with ACME server).
//
// When solving fails, what the solver had set up by then is cleaned up before
// Solve returns, and a cleanup failure is joined into the returned error as a
// *ChallengeCleanupError. After a success, cleanup is up to the caller.
//
// Until a cleanup succeeded, the resolver keeps the solver it used, so that
// Cleanup reaches that solver. When a challenge is solved again before then,
// each of its setups is kept, and Cleanup cleans up all of them.
func (r *ChallengeResolver) Solve(ctx context.Context, authz *acme.Authorization, keyAuth string) (*acme.Challenge, error) {
	challenge, _, err := r.solve(ctx, authz, keyAuth)
	return challenge, err
}

// solve is Solve, and also returns the setup it made.
func (r *ChallengeResolver) solve(ctx context.Context, authz *acme.Authorization, keyAuth string) (*acme.Challenge, *solvedChallenge, error) {
	if authz == nil {
		return nil, nil, ErrNilAuthorization
	}

	if keyAuth == "" {
		return nil, nil, ErrEmptyKeyAuth
	}

	if r.closed.Load() {
		return nil, nil, ErrResolverClosed
	}

	// Extract domain from authorization
	domain := authz.Identifier.Value
	if domain == "" {
		return nil, nil, ErrEmptyDomain
	}

	// Select the best challenge and solver
	challenge, solver, err := r.SelectChallenge(authz)
	if err != nil {
		return nil, nil, err
	}
	solved := &solvedChallenge{
		solver:    solver,
		key:       keyOf(domain, challenge, authz.Identifier.Type == string(AuthzTypeDNS)),
		domain:    domain,
		challenge: cloneChallenge(challenge),
	}

	// Solve the challenge
	own, err := callSolver(ctx, solved, challenge, func(ctx context.Context, own *acme.Challenge) error {
		return solver.Solve(ctx, domain, own, keyAuth)
	})
	// What the solver changed in its copy, such as the payload to accept the
	// challenge with, is for the caller.
	if !reflect.DeepEqual(own, solved.challenge) {
		*challenge = *own
	}
	if err != nil {
		r.keep(solved)
		if cleanupErr := r.cleanUpSolved(ctx, solved); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		return nil, nil, err
	}

	// A solver that retried may have rolled back an earlier attempt. That does
	// not limit the cleanup of what it holds now.
	solved.rollBackEnds.Store(nil)
	r.keep(solved)
	return challenge, solved, nil
}

// keyOf returns the key of challenge for domain. A DNS name has the same key
// however it is spelled. Letter case and a trailing dot can tell two other
// identifiers apart, such as those of devices, so their text is kept.
func keyOf(domain string, challenge *acme.Challenge, dnsName bool) challengeKey {
	if dnsName {
		domain = canonicalDomain(domain)
	}
	return challengeKey{challengeType: challenge.Type, domain: domain, token: challenge.Token, dnsName: dnsName}
}

// setupsOf returns the outstanding setups of challenge for domain. The caller
// does not say what kind of identifier domain is, so one with exactly this text
// that is not a DNS name goes first.
func (r *ChallengeResolver) setupsOf(domain string, challenge *acme.Challenge) []*solvedChallenge {
	r.mu.RLock()
	defer r.mu.RUnlock()
	setups := r.outstanding[keyOf(domain, challenge, false)]
	if len(setups) == 0 {
		setups = r.outstanding[keyOf(domain, challenge, true)]
	}
	return slices.Clone(setups)
}

// keep records solved as outstanding, beside the earlier setups of the
// challenge. Each stays until its own cleanup succeeded, also when one solver
// made several: only that solver knows whether they share what it created.
func (r *ChallengeResolver) keep(solved *solvedChallenge) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.outstanding[solved.key] = append(r.outstanding[solved.key], solved)
}

// forget drops solved from the outstanding setups, and no other setup of the
// challenge.
func (r *ChallengeResolver) forget(solved *solvedChallenge) {
	r.mu.Lock()
	defer r.mu.Unlock()
	setups := slices.DeleteFunc(r.outstanding[solved.key], func(other *solvedChallenge) bool {
		return other == solved
	})
	if len(setups) == 0 {
		delete(r.outstanding, solved.key)
		return
	}
	r.outstanding[solved.key] = setups
}

// cleanUpSolved has the solver of solved remove what it set up. It runs even
// when ctx has ended, for at most challengeCleanupTimeout. The time a rollback
// inside a failed Solve took counts towards that. A failure leaves
// provisioned state (e.g. a DNS TXT record) behind, so it is returned, as a
// *ChallengeCleanupError, for the caller to join into its result, and the
// setup stays outstanding.
func (r *ChallengeResolver) cleanUpSolved(ctx context.Context, solved *solvedChallenge) error {
	cleanupCtx, cancel := cleanupContext(ctx)
	defer cancel()
	if ends := solved.rollBackEnds.Load(); ends != nil {
		var cancelEarlier context.CancelFunc
		cleanupCtx, cancelEarlier = context.WithDeadline(cleanupCtx, *ends)
		defer cancelEarlier()
	}

	if err := r.cleanUpSetup(cleanupCtx, solved); err != nil {
		return &ChallengeCleanupError{
			ChallengeType: solved.key.challengeType,
			Domain:        solved.domain,
			Err:           err,
		}
	}
	return nil
}

// cleanUpSetup has the solver of solved remove what it set up within ctx, and
// forgets the setup once the solver reports success.
func (r *ChallengeResolver) cleanUpSetup(ctx context.Context, solved *solvedChallenge) error {
	// The solver gets a copy, so that a retry starts from the same challenge.
	_, err := callSolver(ctx, solved, solved.challenge, func(ctx context.Context, own *acme.Challenge) error {
		return solved.solver.Cleanup(ctx, solved.domain, own)
	})
	if err != nil {
		return err
	}
	r.forget(solved)
	return nil
}

// cleanupContext returns a context for a cleanup: it keeps the values of ctx
// but not its cancellation or deadline, and ends after
// challengeCleanupTimeout.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), challengeCleanupTimeout)
}

// SolveWithCleanup solves the challenge, runs afterSolve, and cleans the
// challenge up on every path: when solving fails, when afterSolve fails, and
// when ctx has ended by then. This is useful for wrapping the entire
// challenge acceptance workflow. A cleanup failure is joined into the
// returned error as a *ChallengeCleanupError; Cleanup can then be called for
// the challenge again. What afterSolve does to authz or to its challenge has
// no effect on what is cleaned up.
func (r *ChallengeResolver) SolveWithCleanup(
	ctx context.Context,
	authz *acme.Authorization,
	keyAuth string,
	afterSolve func(ctx context.Context, challenge *acme.Challenge) error,
) (err error) {
	challenge, solved, err := r.solve(ctx, authz, keyAuth)
	if err != nil {
		return err
	}

	defer func() {
		if cleanupErr := r.cleanUpSolved(ctx, solved); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
	}()

	// Execute the after-solve function (typically accepting the challenge)
	if afterSolve != nil {
		return afterSolve(ctx, challenge)
	}

	return nil
}

// Cleanup performs cleanup for a specific challenge.
// This should be called after challenge verification completes.
//
// It goes to the solver that solved the challenge, even if that solver has
// been replaced or unregistered, or the resolver closed, since. If the
// challenge was solved several times, each setup is cleaned up by the solver
// that made it, the last one first, so one solver can be called more than
// once. A failed Cleanup can be called again and then goes to the setups that
// failed. A DNS name finds its setups in any letter case and with or without a
// trailing dot, every other identifier only by its exact text. A challenge this
// resolver did not solve, or has cleaned up already, goes to the solver
// registered for its type. The solver always gets a copy, so challenge is not
// changed.
func (r *ChallengeResolver) Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error {
	if challenge == nil {
		return ErrNilChallenge
	}

	if domain == "" {
		return ErrEmptyDomain
	}

	if setups := r.setupsOf(domain, challenge); len(setups) > 0 {
		var errs []error
		for _, solved := range slices.Backward(setups) {
			errs = append(errs, r.cleanUpSetup(ctx, solved))
		}
		return errors.Join(errs...)
	}

	solver, exists := r.GetSolver(challenge.Type)
	if !exists {
		return ErrNoSolverRegistered
	}

	return solver.Cleanup(ctx, domain, cloneChallenge(challenge))
}

// Close marks the resolver as closed and prevents further operations.
// The registered solvers are cleared to allow garbage collection. Close does
// not clean up outstanding challenges: Cleanup still works for those, and
// their solvers are kept until it succeeded.
func (r *ChallengeResolver) Close() error {
	if r.closed.Swap(true) {
		return nil // Already closed
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// Clear solvers to allow GC
	r.solvers = make(map[string]ChallengeSolver)
	r.preferences = nil

	return nil
}

// IsClosed returns true if the resolver has been closed.
func (r *ChallengeResolver) IsClosed() bool {
	return r.closed.Load()
}

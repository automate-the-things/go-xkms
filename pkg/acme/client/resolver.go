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

// setupTracker is a solver that knows whether it still holds what Solve set
// up for a challenge. After a failed Solve the resolver asks it first, so a
// solver that already removed its own state is not cleaned up a second time.
type setupTracker interface {
	holdsSetup(domain string, challenge *acme.Challenge) bool
}

// ChallengeResolver manages challenge solvers and coordinates challenge resolution.
// It maintains a registry of solvers by challenge type and selects the best
// available solver based on configured preferences.
type ChallengeResolver struct {
	solvers     map[string]ChallengeSolver
	preferences []string
	// outstanding holds the challenges that were set up and not cleaned up
	// yet. Close keeps them.
	outstanding map[challengeKey]*solvedChallenge
	mu          sync.RWMutex
	closed      atomic.Bool
}

// challengeKey identifies a challenge. The type is part of it because a server
// may offer one token under several types.
type challengeKey struct {
	challengeType, domain, token string
}

// solvedChallenge is a challenge and the solver that set it up.
type solvedChallenge struct {
	solver    ChallengeSolver
	key       challengeKey
	challenge *acme.Challenge
}

// NewChallengeResolver creates a new ChallengeResolver with default preferences.
// The default preference order is: dns-01, http-01, tls-alpn-01.
// This order prefers dns-01 as it supports wildcard certificates and doesn't
// require exposing any ports.
func NewChallengeResolver() *ChallengeResolver {
	return &ChallengeResolver{
		solvers:     make(map[string]ChallengeSolver),
		outstanding: make(map[challengeKey]*solvedChallenge),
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
// Cleanup reaches that solver. A challenge that is solved again before then is
// cleaned up by the solver used last.
func (r *ChallengeResolver) Solve(ctx context.Context, authz *acme.Authorization, keyAuth string) (*acme.Challenge, error) {
	solved, err := r.solve(ctx, authz, keyAuth)
	if err != nil {
		return nil, err
	}
	return solved.challenge, nil
}

// solve is Solve, and returns the challenge together with its solver.
func (r *ChallengeResolver) solve(ctx context.Context, authz *acme.Authorization, keyAuth string) (*solvedChallenge, error) {
	if authz == nil {
		return nil, ErrNilAuthorization
	}

	if keyAuth == "" {
		return nil, ErrEmptyKeyAuth
	}

	if r.closed.Load() {
		return nil, ErrResolverClosed
	}

	// Extract domain from authorization
	domain := authz.Identifier.Value
	if domain == "" {
		return nil, ErrEmptyDomain
	}

	// Select the best challenge and solver
	challenge, solver, err := r.SelectChallenge(authz)
	if err != nil {
		return nil, err
	}
	solved := &solvedChallenge{
		solver:    solver,
		key:       keyOf(domain, challenge),
		challenge: challenge,
	}

	// Solve the challenge
	if err := solver.Solve(ctx, domain, challenge, keyAuth); err != nil {
		if tracker, ok := solver.(setupTracker); ok && !tracker.holdsSetup(domain, challenge) {
			return nil, err
		}
		r.keep(solved)
		if cleanupErr := r.cleanUpSolved(ctx, solved); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		return nil, err
	}

	r.keep(solved)
	return solved, nil
}

// keyOf returns the key of challenge for domain.
func keyOf(domain string, challenge *acme.Challenge) challengeKey {
	return challengeKey{challengeType: challenge.Type, domain: domain, token: challenge.Token}
}

// keep records solved as outstanding.
func (r *ChallengeResolver) keep(solved *solvedChallenge) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.outstanding[solved.key] = solved
}

// forget drops solved from the outstanding challenges, unless the challenge
// has been solved again since.
func (r *ChallengeResolver) forget(solved *solvedChallenge) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.outstanding[solved.key] == solved {
		delete(r.outstanding, solved.key)
	}
}

// cleanUpSolved has the solver of solved remove what it set up. It runs even
// when ctx has ended, for at most challengeCleanupTimeout. A failure leaves
// provisioned state (e.g. a DNS TXT record) behind, so it is returned, as a
// *ChallengeCleanupError, for the caller to join into its result, and the
// challenge stays outstanding.
func (r *ChallengeResolver) cleanUpSolved(ctx context.Context, solved *solvedChallenge) error {
	cleanupCtx, cancel := cleanupContext(ctx)
	defer cancel()

	if err := solved.solver.Cleanup(cleanupCtx, solved.key.domain, solved.challenge); err != nil {
		return &ChallengeCleanupError{
			ChallengeType: solved.key.challengeType,
			Domain:        solved.key.domain,
			Err:           err,
		}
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
// the challenge again. What afterSolve does to authz has no effect on the
// domain that is cleaned up.
func (r *ChallengeResolver) SolveWithCleanup(
	ctx context.Context,
	authz *acme.Authorization,
	keyAuth string,
	afterSolve func(ctx context.Context, challenge *acme.Challenge) error,
) (err error) {
	solved, err := r.solve(ctx, authz, keyAuth)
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
		return afterSolve(ctx, solved.challenge)
	}

	return nil
}

// Cleanup performs cleanup for a specific challenge.
// This should be called after challenge verification completes.
//
// It goes to the solver that solved the challenge, even if that solver has
// been replaced or unregistered, or the resolver closed, since. A failed
// Cleanup can be called again. A challenge this resolver did not solve, or has
// cleaned up already, goes to the solver registered for its type.
func (r *ChallengeResolver) Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error {
	if challenge == nil {
		return ErrNilChallenge
	}

	if domain == "" {
		return ErrEmptyDomain
	}

	r.mu.RLock()
	solved := r.outstanding[keyOf(domain, challenge)]
	r.mu.RUnlock()
	if solved != nil {
		if err := solved.solver.Cleanup(ctx, domain, challenge); err != nil {
			return err
		}
		r.forget(solved)
		return nil
	}

	solver, exists := r.GetSolver(challenge.Type)
	if !exists {
		return ErrNoSolverRegistered
	}

	return solver.Cleanup(ctx, domain, challenge)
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

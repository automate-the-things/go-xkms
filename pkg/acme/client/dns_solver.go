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
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// DNS solver errors
var (
	ErrNilProvider           = errors.New("acme-client: nil DNS provider")
	ErrDNSRecordNotPresent   = errors.New("acme-client: DNS record not present")
	ErrDNSRecordCleanup      = errors.New("acme-client: failed to cleanup DNS record")
	ErrDNSPropagationTimeout = errors.New("acme-client: DNS propagation timeout")
	ErrDNSSolverClosed       = errors.New("acme-client: DNS solver has been closed")
)

// errUnknownOwner is returned by Cleanup when it cannot tell which setup it is
// for, or which record that setup has, while there are records that may be
// another caller's.
var errUnknownOwner = errors.New("acme-client: dns-01: cannot tell whose the TXT record is: " +
	"a wrapping solver passed on neither the context nor the challenge it was given")

// DNSCleanupError reports a failure to remove a DNS-01 challenge TXT record.
// It wraps ErrDNSRecordCleanup so callers can match it with errors.Is,
// leaving a stale record visible instead of silently dropped.
type DNSCleanupError struct {
	Domain string
	Err    error
}

// Error implements the error interface.
func (e *DNSCleanupError) Error() string {
	return fmt.Sprintf("acme-client: dns-01: failed to clean up TXT record for %q: %v", e.Domain, e.Err)
}

// Unwrap returns the underlying cause.
func (e *DNSCleanupError) Unwrap() error {
	return e.Err
}

// Is reports whether target is ErrDNSRecordCleanup.
func (e *DNSCleanupError) Is(target error) bool {
	return target == ErrDNSRecordCleanup
}

// DNSSolverOption is a functional option for configuring a DNSSolver.
type DNSSolverOption func(*DNSSolver)

// WithPropagationWait sets the propagation wait duration.
// This is the time to wait for DNS changes to propagate before returning
// from Solve(). If zero, no propagation wait is performed.
func WithPropagationWait(d time.Duration) DNSSolverOption {
	return func(s *DNSSolver) {
		s.propagationWait = d
	}
}

// WithPropagationCheck enables propagation checking with the specified
// timeout and polling interval. When enabled, Solve() will verify that
// the DNS record is resolvable before returning.
func WithPropagationCheck(timeout, interval time.Duration) DNSSolverOption {
	return func(s *DNSSolver) {
		s.propagationTimeout = timeout
		s.propagationInterval = interval
		s.checkPropagation = true
	}
}

// WithNameservers sets custom nameservers for propagation checking.
func WithNameservers(nameservers []string) DNSSolverOption {
	return func(s *DNSSolver) {
		s.nameservers = nameservers
	}
}

// WithRecordTTL sets the TTL for DNS records created by this solver.
func WithRecordTTL(ttl int) DNSSolverOption {
	return func(s *DNSSolver) {
		s.recordTTL = ttl
	}
}

// DNSSolver implements ChallengeSolver for dns-01 challenges using a DNS provider.
// It provisions TXT records at _acme-challenge.<domain> with the challenge response.
type DNSSolver struct {
	provider            providers.Provider
	propagationWait     time.Duration
	propagationTimeout  time.Duration
	propagationInterval time.Duration
	checkPropagation    bool
	nameservers         []string
	recordTTL           int
	closed              atomic.Bool

	// setups holds what each Solve had the provider create and nobody has
	// cleaned up yet, oldest first. Several can share one provider record.
	// recordLocks holds one lock for each DNS name in use, by fqdn. All values
	// of a name take turns, because a provider may keep them in one record set
	// that it reads and replaces as a whole. recordsMu guards both, and is never
	// held during a provider call.
	recordsMu   sync.RWMutex
	setups      []*recordInfo
	recordLocks map[string]*recordLock
}

// providerRecord identifies a TXT record at the provider. Two setups with the
// same one share the record, whichever token they came from. The fqdn comes
// from buildACMEChallengeFQDN, so that it is the same for every spelling of
// the domain.
type providerRecord struct {
	fqdn, value string
}

// recordInfo is one setup: what one Solve asked the provider for. Its address
// is its identity. It owns the provider record until its cleanup, or the
// rollback of its Solve.
type recordInfo struct {
	providerRecord
	// domain is the domain as the caller of Solve spelled it.
	domain string
	// key is the buildRecordKey of the challenge.
	key string
	// setup is the resolver's setup the record belongs to, or nil when Solve
	// was not called by a resolver.
	setup *solvedChallenge
	// released is set once the owner has let go of the record. The owner is
	// still tracked after that only while the record waits for its deletion,
	// or when the deletion failed. recordsMu guards it.
	released bool
}

// recordLock orders the provider calls for one DNS name. Unlike a mutex it can
// be waited for with a context.
type recordLock struct {
	held  chan struct{} // holds one element while the lock is taken
	users int           // callers that hold it or wait for it
}

// NewDNSSolver creates a new DNSSolver with the given provider.
// The provider is used to create and remove DNS TXT records.
func NewDNSSolver(provider providers.Provider, opts ...DNSSolverOption) (*DNSSolver, error) {
	if provider == nil {
		return nil, ErrNilProvider
	}

	s := &DNSSolver{
		provider:            provider,
		propagationWait:     0,
		propagationTimeout:  providers.PropagationTimeout,
		propagationInterval: providers.PropagationPoll,
		checkPropagation:    false,
		nameservers:         providers.DefaultNameservers,
		recordTTL:           providers.DefaultTTL,
		recordLocks:         make(map[string]*recordLock),
	}

	for _, opt := range opts {
		opt(s)
	}

	return s, nil
}

// Type returns the challenge type this solver handles.
func (s *DNSSolver) Type() string {
	return string(ChallengeTypeDNS01)
}

// Solve provisions a DNS TXT record for the dns-01 challenge.
// It computes the challenge response value from the key authorization,
// creates the TXT record, and optionally waits for propagation.
//
// A Solve that fails has the provider delete the record again before it
// returns, also when ctx has ended, unless another setup needs the same
// record. If that deletion fails, the record stays tracked, so that Cleanup
// can be called for it, and the failure is joined into the returned error as
// a *DNSCleanupError.
func (s *DNSSolver) Solve(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
	_, err := s.solve(ctx, domain, challenge, keyAuth)
	return err
}

// solve is Solve, and also returns the record it tracks, for rollBack.
func (s *DNSSolver) solve(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) (*recordInfo, error) {
	setup := setupFrom(ctx, challenge)
	if setup != nil {
		setup.tracked.Store(true)
		setup.rollBackEnds.Store(nil)
	}

	if s.closed.Load() {
		return nil, ErrDNSSolverClosed
	}

	if domain == "" {
		return nil, ErrEmptyDomain
	}

	if challenge == nil {
		return nil, ErrNilChallenge
	}

	if keyAuth == "" {
		return nil, ErrEmptyKeyAuth
	}

	record := &recordInfo{
		providerRecord: providerRecord{
			fqdn:  buildACMEChallengeFQDN(domain),
			value: ComputeDNS01ChallengeValue(keyAuth),
		},
		domain: domain,
		key:    buildRecordKey(domain, challenge.Token),
		setup:  setup,
	}
	if err := s.present(ctx, record); err != nil {
		return nil, s.rollBack(ctx, record, err)
	}

	// Wait for propagation if configured
	if s.propagationWait > 0 {
		select {
		case <-ctx.Done():
			return nil, s.rollBack(ctx, record, ctx.Err())
		case <-time.After(s.propagationWait):
		}
	}

	// Check propagation if enabled
	if s.checkPropagation {
		if err := s.waitForPropagation(ctx, record.fqdn, record.value); err != nil {
			return nil, s.rollBack(ctx, record, err)
		}
	}

	return record, nil
}

// present tracks record and has the provider create it, once no other call
// for the same DNS name is running. It is tracked first: a provider
// that reports a failure may have created the record all the same.
func (s *DNSSolver) present(ctx context.Context, record *recordInfo) error {
	unlock, err := s.lockName(ctx, record.fqdn)
	if err != nil {
		return err
	}
	defer unlock()

	s.recordsMu.Lock()
	s.setups = append(s.setups, record)
	s.recordsMu.Unlock()

	if err := s.provider.Present(ctx, record.domain, record.fqdn, record.value); err != nil {
		return caerrors.DNSError("dns-01: failed to present record: %v", err)
	}
	return nil
}

// rollBack releases record because the Solve that tracked it failed with
// cause, and returns cause. It works on a closed solver and after ctx has
// ended. When the deletion fails, the record stays tracked and the failure is
// joined to cause as a *DNSCleanupError.
func (s *DNSSolver) rollBack(ctx context.Context, record *recordInfo, cause error) error {
	// A Solve that ended while it waited for its turn has nothing to delete.
	if !s.letGo(record) {
		return cause
	}
	cleanupCtx, cancel := cleanupContext(ctx)
	defer cancel()
	if ends, ok := cleanupCtx.Deadline(); ok && record.setup != nil {
		record.setup.rollBackEnds.Store(&ends)
	}
	if err := s.release(cleanupCtx, record); err != nil {
		return errors.Join(cause, &DNSCleanupError{Domain: record.domain, Err: err})
	}
	return cause
}

// release lets go of record, and has the provider delete it if no other owner
// needs it. When that fails, record stays tracked and release can be called
// again. A record that is not tracked any more is left alone.
func (s *DNSSolver) release(ctx context.Context, record *recordInfo) error {
	// Checked before waiting for the lock, and again after it: the record may
	// have been deleted, or got another owner, during the wait.
	if !s.letGo(record) {
		return nil
	}
	unlock, err := s.lockName(ctx, record.fqdn)
	if err != nil {
		return err
	}
	defer unlock()
	if !s.letGo(record) {
		return nil
	}

	if err := s.provider.CleanUp(ctx, record.domain, record.fqdn, record.value); err != nil {
		return caerrors.DNSError("DNS record cleanup failed: %v", err)
	}
	// The other owners left, if any, had let go before and failed to delete
	// the record. It is gone for them too.
	s.recordsMu.Lock()
	defer s.recordsMu.Unlock()
	s.setups = slices.DeleteFunc(s.setups, func(other *recordInfo) bool {
		return other.providerRecord == record.providerRecord
	})
	return nil
}

// letGo marks record as released and reports whether it has to be deleted at
// the provider now. If another owner still needs the provider record, the
// deletion is left to that owner and record is not tracked any more.
func (s *DNSSolver) letGo(record *recordInfo) bool {
	s.recordsMu.Lock()
	defer s.recordsMu.Unlock()
	record.released = true
	i := slices.Index(s.setups, record)
	if i < 0 {
		return false
	}
	if slices.ContainsFunc(s.setups, func(other *recordInfo) bool {
		return other.providerRecord == record.providerRecord && !other.released
	}) {
		s.setups = slices.Delete(s.setups, i, i+1)
		return false
	}
	return true
}

// trackedRecords returns the records tracked for recordKey that belong to
// setup, or to no resolver's setup when setup is nil, oldest first. others
// tells whether there are more for recordKey.
func (s *DNSSolver) trackedRecords(recordKey string, setup *solvedChallenge) (records []*recordInfo, others bool) {
	s.recordsMu.RLock()
	defer s.recordsMu.RUnlock()
	for _, record := range s.setups {
		switch {
		case record.key != recordKey:
		case record.setup == setup:
			records = append(records, record)
		default:
			others = true
		}
	}
	return records, others
}

// lockName takes the lock of fqdn and returns the function that releases it.
// While another caller holds the lock it waits, until ctx ends. Other names
// are not affected. A lock nobody uses is dropped.
func (s *DNSSolver) lockName(ctx context.Context, fqdn string) (func(), error) {
	s.recordsMu.Lock()
	lock := s.recordLocks[fqdn]
	if lock == nil {
		lock = &recordLock{held: make(chan struct{}, 1)}
		s.recordLocks[fqdn] = lock
	}
	lock.users++
	s.recordsMu.Unlock()

	leave := func() {
		s.recordsMu.Lock()
		defer s.recordsMu.Unlock()
		if lock.users--; lock.users == 0 {
			delete(s.recordLocks, fqdn)
		}
	}
	unlock := func() {
		<-lock.held
		leave()
	}

	// A free lock is taken whatever the state of ctx: what to do with an
	// ended context is then up to the provider.
	select {
	case lock.held <- struct{}{}:
		return unlock, nil
	default:
	}

	select {
	case lock.held <- struct{}{}:
		return unlock, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}

// Cleanup releases the DNS TXT records created by Solve for domain and the
// token of challenge. The provider deletes a record once no other setup needs
// it: two setups with the same key authorization share one record, and the
// last one to be cleaned up has it deleted. A record stays tracked until the
// provider reports that it deleted it, so a failed Cleanup can be called
// again. That the record is gone rests on the provider's answer; Cleanup does
// not query the DNS for it. While the provider works on the same DNS name for
// another call, Cleanup waits for it, until ctx ends. When a wrapping solver
// passed on only the challenge, the wait and the deletion also end with the
// context of the resolver's call.
//
// A ChallengeResolver cleans up one setup of its own, and only the record of
// that setup is released. If it is gone already, Cleanup succeeds. A Cleanup
// called without a resolver names no setup: it releases every record tracked
// for domain and token, whatever its value, except those a resolver's setup
// owns, which are left to that resolver. If this solver tracks no record at
// all for domain and token, the provider is asked to clean up without a value.
//
// A solver that wraps this one has to pass on the context or the challenge it
// got from the resolver, for Solve and for Cleanup. A record made with neither
// counts as one of no setup. The resolver's Cleanup then fails instead of
// releasing a record that may be another caller's. So does any Cleanup that
// names no setup while a resolver is calling a wrapping solver for the same
// domain and token, because it may come from that solver.
func (s *DNSSolver) Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error {
	if domain == "" {
		return ErrEmptyDomain
	}

	if challenge == nil {
		return ErrNilChallenge
	}

	key := buildRecordKey(domain, challenge.Token)
	setup := setupFrom(ctx, challenge)
	ctx, cancel := withinCall(ctx, challenge)
	defer cancel()
	records, others := s.trackedRecords(key, setup)
	if len(records) == 0 && setup != nil {
		if unowned, _ := s.trackedRecords(key, nil); len(unowned) > 0 && !setup.tracked.Load() {
			return errUnknownOwner
		}
		return nil
	}
	if setup == nil && (len(records) > 0 || others) && wrapperCalledFor(key) {
		return errUnknownOwner
	}
	if s.closed.Load() {
		return ErrDNSSolverClosed
	}
	if len(records) == 0 && !others {
		return s.cleanUpUntracked(ctx, domain)
	}

	var errs []error
	for _, record := range records {
		errs = append(errs, s.release(ctx, record))
	}
	return errors.Join(errs...)
}

// wrapperCalledFor reports whether a resolver is calling a solver that may wrap
// a DNSSolver for recordKey right now. A DNSSolver that is called without a mark
// of the setup cannot tell whether that solver is its caller.
func wrapperCalledFor(recordKey string) bool {
	found := false
	callsByChallenge.Range(func(_, value any) bool {
		call, ok := value.(*solverCall)
		if !ok {
			return true
		}
		solved := call.setup
		if solved.key.challengeType != string(ChallengeTypeDNS01) ||
			buildRecordKey(solved.domain, solved.key.token) != recordKey {
			return true
		}
		switch solved.solver.(type) {
		case *DNSSolver, *PreCheckDNSSolver:
			// These pass the marks on.
			return true
		}
		found = true
		return false
	})
	return found
}

// cleanUpUntracked asks the provider to clean up a record that this solver
// did not create. Its value is not known, so the provider gets an empty one.
func (s *DNSSolver) cleanUpUntracked(ctx context.Context, domain string) error {
	record := providerRecord{fqdn: buildACMEChallengeFQDN(domain)}
	unlock, err := s.lockName(ctx, record.fqdn)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.provider.CleanUp(ctx, domain, record.fqdn, record.value); err != nil {
		return caerrors.DNSError("DNS record cleanup failed: %v", err)
	}
	return nil
}

// waitForPropagation waits until the DNS record is visible from external
// nameservers. It fails as waitForCheck does.
func (s *DNSSolver) waitForPropagation(ctx context.Context, fqdn, expectedValue string) error {
	return waitForCheck(ctx, s.propagationTimeout, s.propagationInterval, func() (bool, error) {
		return providers.CheckDNSPropagation(ctx, fqdn, expectedValue, s.nameservers)
	})
}

// waitForCheck runs check at every interval until it reports true. When ctx
// ends first, or has ended by the time check reports true, the error matches
// ctx.Err(); when the timeout runs out first, it is a timeout. Either names the
// last error check returned, if there was one.
func waitForCheck(ctx context.Context, timeout, interval time.Duration, check func() (bool, error)) error {
	var lastErr error
	err := providers.WaitForCtx(ctx, timeout, interval, func() (bool, error) {
		done, err := check()
		if err != nil {
			lastErr = err
		}
		return done, err
	})
	ctxErr := ctx.Err()
	if ctxErr == nil {
		return err
	}
	if lastErr == nil {
		return ctxErr
	}
	return fmt.Errorf("acme-client: dns-01: stopped waiting: %w (last check: %v)", ctxErr, lastErr)
}

// Close marks the solver as closed and prevents further operations. A Solve
// that is running still rolls its record back when it fails; other tracked
// records are not deleted, so call Cleanup for them first.
func (s *DNSSolver) Close() error {
	s.closed.Store(true)
	return nil
}

// IsClosed returns true if the solver has been closed.
func (s *DNSSolver) IsClosed() bool {
	return s.closed.Load()
}

// ActiveRecordCount returns the number of active records being tracked. A
// record that several setups share counts once for each of them.
func (s *DNSSolver) ActiveRecordCount() int {
	s.recordsMu.RLock()
	defer s.recordsMu.RUnlock()
	return len(s.setups)
}

// ComputeDNS01ChallengeValue computes the value for a DNS TXT record.
// Per RFC 8555 Section 8.4, the value is: base64url(SHA-256(keyAuthorization))
func ComputeDNS01ChallengeValue(keyAuth string) string {
	hash := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// canonicalDomain returns the one spelling used to compare domains: in lower
// case and without the trailing dot. DNS does not tell the others apart.
func canonicalDomain(domain string) string {
	return strings.ToLower(strings.TrimSuffix(domain, "."))
}

// buildACMEChallengeFQDN builds the FQDN for an ACME challenge TXT record from
// the canonical domain. This is the name the provider gets.
func buildACMEChallengeFQDN(domain string) string {
	return fmt.Sprintf("_acme-challenge.%s.", canonicalDomain(domain))
}

// buildRecordKey creates the key that Cleanup finds the records of a challenge
// by, whichever way the domain is spelled.
func buildRecordKey(domain, token string) string {
	return fmt.Sprintf("%s:%s", canonicalDomain(domain), token)
}

// PreCheckFunc is a function that runs before the ACME server is notified
// that the challenge is ready. It can be used to verify DNS propagation
// from specific nameservers or perform custom validation.
type PreCheckFunc func(ctx context.Context, fqdn, value string) error

// PreCheckOption configures the pre-check behavior
type PreCheckOption struct {
	// CheckFunc is the pre-check function to run
	CheckFunc PreCheckFunc

	// Timeout is the maximum time to wait for pre-check to succeed
	// Default: 120s
	Timeout time.Duration

	// Interval is the polling interval for pre-check retries
	// Default: 4s
	Interval time.Duration

	// AllowFailure allows the challenge to proceed even if pre-check fails.
	// It does not cover a caller whose context ended: Solve then fails.
	// Default: false
	AllowFailure bool
}

// DefaultPreCheckOption returns default pre-check options
func DefaultPreCheckOption() *PreCheckOption {
	return &PreCheckOption{
		Timeout:      providers.PropagationTimeout,
		Interval:     providers.PropagationPoll,
		AllowFailure: false,
	}
}

// WrapPreCheck wraps a DNS solver with a pre-check function.
// The pre-check runs after the DNS record is provisioned but before
// returning from Solve(), allowing verification that the record is
// visible from specific nameservers or satisfies custom conditions.
//
// Example usage:
//
//	// Create solver with pre-check that verifies from Google DNS
//	solver := WrapPreCheck(baseSolver, &PreCheckOption{
//	    CheckFunc: func(ctx context.Context, fqdn, value string) error {
//	        return providers.CheckDNSPropagationWithNameservers(ctx, fqdn, value, []string{"8.8.8.8:53"})
//	    },
//	    Timeout:  2 * time.Minute,
//	    Interval: 5 * time.Second,
//	})
func WrapPreCheck(solver *DNSSolver, option *PreCheckOption) *PreCheckDNSSolver {
	if option == nil {
		option = DefaultPreCheckOption()
	}
	if option.Timeout <= 0 {
		option.Timeout = providers.PropagationTimeout
	}
	if option.Interval <= 0 {
		option.Interval = providers.PropagationPoll
	}

	return &PreCheckDNSSolver{
		solver: solver,
		option: option,
	}
}

// PreCheckDNSSolver wraps a DNSSolver with pre-check functionality
type PreCheckDNSSolver struct {
	solver *DNSSolver
	option *PreCheckOption
}

// Type returns the challenge type this solver handles.
func (s *PreCheckDNSSolver) Type() string {
	return s.solver.Type()
}

// Solve provisions a DNS TXT record and runs the pre-check function. When it
// fails, the record is rolled back as DNSSolver.Solve does it, also when the
// pre-check failed because ctx ended; the error then matches ctx.Err().
func (s *PreCheckDNSSolver) Solve(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
	// First, run the underlying solver to provision the record
	record, err := s.solver.solve(ctx, domain, challenge, keyAuth)
	if err != nil {
		return err
	}

	// Run pre-check if configured
	if s.option.CheckFunc == nil {
		return nil
	}
	err = s.runPreCheck(ctx, record.fqdn, record.value)
	if err == nil || s.option.AllowFailure && ctx.Err() == nil {
		return nil
	}
	return s.solver.rollBack(ctx, record, &caerrors.TrustedCAError{
		Type:   caerrors.DNS,
		Detail: fmt.Sprintf("dns-01: pre-check failed: %v", err),
		Cause:  err,
	})
}

// runPreCheck runs the pre-check function until it succeeds, the time is up or
// ctx ends. It fails as waitForCheck does.
func (s *PreCheckDNSSolver) runPreCheck(ctx context.Context, fqdn, value string) error {
	return waitForCheck(ctx, s.option.Timeout, s.option.Interval, func() (bool, error) {
		if err := s.option.CheckFunc(ctx, fqdn, value); err != nil {
			return false, err // Keep retrying
		}
		return true, nil // Success
	})
}

// Cleanup releases the DNS TXT records created by Solve, as DNSSolver.Cleanup
// does.
func (s *PreCheckDNSSolver) Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error {
	return s.solver.Cleanup(ctx, domain, challenge)
}

// Close marks the solver as closed.
func (s *PreCheckDNSSolver) Close() error {
	return s.solver.Close()
}

// IsClosed returns true if the solver has been closed.
func (s *PreCheckDNSSolver) IsClosed() bool {
	return s.solver.IsClosed()
}

// ActiveRecordCount returns the number of active records being tracked.
func (s *PreCheckDNSSolver) ActiveRecordCount() int {
	return s.solver.ActiveRecordCount()
}

// NameserverLookup returns the authoritative nameservers for fqdn.
//
// It is the seam that keeps a DNS pre-check testable. The default reaches the
// system resolver, so a test using it queries the public internet -- which is
// how the Unit Tests gate came to depend on DNS reachability from the runner
// (go-xkms#243), failing on any hiccup, on an air-gapped runner, and on any
// host with egress filtering, always looking like a defect in whatever PR
// happened to be running.
type NameserverLookup func(fqdn string) ([]string, error)

// PropagationQuery reports whether value is published at fqdn by the given
// nameservers. The default queries them over the network; see NameserverLookup
// for why that is injectable.
type PropagationQuery func(ctx context.Context, fqdn, value string, nameservers []string) (bool, error)

// dnsCheckConfig holds the resolved dependencies of a DNS pre-check.
type dnsCheckConfig struct {
	lookupNameservers NameserverLookup
	queryPropagation  PropagationQuery
	nameserverPort    string
	lookupNS          nsLookup
}

// DefaultDNSPort is the port authoritative nameservers are queried on when
// WithNameserverPort is not given.
const DefaultDNSPort = "53"

// WithNameserverPort sets the port the authoritative nameservers found for a
// domain are queried on, for zones served on a port other than DefaultDNSPort
// (a test resolver, a split-horizon forwarder). An empty port keeps the
// default. Only the default lookup consults it: WithNameserverLookup returns
// complete host:port addresses of its own (#140).
func WithNameserverPort(port string) DNSCheckOption {
	return func(c *dnsCheckConfig) {
		if port != "" {
			c.nameserverPort = port
		}
	}
}

// withNSResolver replaces the NS-record resolver behind the default lookup,
// so a test can exercise the default lookup without the network.
func withNSResolver(lookup nsLookup) DNSCheckOption {
	return func(c *dnsCheckConfig) {
		if lookup != nil {
			c.lookupNS = lookup
		}
	}
}

// DNSCheckOption configures a DNS pre-check function.
//
// Every option is optional and the zero configuration is the production one:
// the system resolver and a real propagation query. Passing none leaves
// behaviour exactly as it was before the seam existed.
type DNSCheckOption func(*dnsCheckConfig)

// WithNameserverLookup replaces how a pre-check finds a domain's authoritative
// nameservers. Only CheckDNSFromAuthoritative consults it.
func WithNameserverLookup(lookup NameserverLookup) DNSCheckOption {
	return func(c *dnsCheckConfig) {
		if lookup != nil {
			c.lookupNameservers = lookup
		}
	}
}

// WithPropagationQuery replaces how a pre-check queries nameservers for the
// expected TXT value.
func WithPropagationQuery(query PropagationQuery) DNSCheckOption {
	return func(c *dnsCheckConfig) {
		if query != nil {
			c.queryPropagation = query
		}
	}
}

// newDNSCheckConfig applies opts over the production defaults.
func newDNSCheckConfig(opts ...DNSCheckOption) dnsCheckConfig {
	cfg := dnsCheckConfig{
		queryPropagation: providers.CheckDNSPropagation,
		nameserverPort:   DefaultDNSPort,
		lookupNS:         net.LookupNS,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.lookupNameservers == nil {
		// The default lookup queries the zone's NS records on the configured
		// port; it is built after the options so both are in effect.
		resolver, port := cfg.lookupNS, cfg.nameserverPort
		cfg.lookupNameservers = func(fqdn string) ([]string, error) {
			return authoritativeNameservers(fqdn, resolver, port)
		}
	}
	return cfg
}

// CheckDNSFromAuthoritative creates a pre-check function that verifies
// DNS propagation by querying the authoritative nameservers for the domain.
//
// With no options it behaves exactly as before: the system resolver finds the
// nameservers and they are queried over the network.
func CheckDNSFromAuthoritative(opts ...DNSCheckOption) PreCheckFunc {
	cfg := newDNSCheckConfig(opts...)

	return func(ctx context.Context, fqdn, value string) error {
		// Get authoritative nameservers for the domain
		ns, err := cfg.lookupNameservers(fqdn)
		if err != nil {
			return caerrors.DNSError("failed to get authoritative nameservers: %v", err)
		}

		// Check propagation from authoritative servers
		ok, err := cfg.queryPropagation(ctx, fqdn, value, ns)
		if err != nil {
			return err
		}
		if !ok {
			return ErrDNSRecordNotPresent
		}
		return nil
	}
}

// CheckDNSFromPublic creates a pre-check function that verifies
// DNS propagation by querying public DNS resolvers (Google, Cloudflare).
func CheckDNSFromPublic(opts ...DNSCheckOption) PreCheckFunc {
	cfg := newDNSCheckConfig(opts...)

	publicDNS := []string{
		"8.8.8.8:53",        // Google
		"8.8.4.4:53",        // Google
		"1.1.1.1:53",        // Cloudflare
		"1.0.0.1:53",        // Cloudflare
		"208.67.222.222:53", // OpenDNS
	}

	return func(ctx context.Context, fqdn, value string) error {
		ok, err := cfg.queryPropagation(ctx, fqdn, value, publicDNS)
		if err != nil {
			return err
		}
		if !ok {
			return ErrDNSRecordNotPresent
		}
		return nil
	}
}

// CheckDNSFromNameservers creates a pre-check function that verifies
// DNS propagation from the specified nameservers.
func CheckDNSFromNameservers(nameservers []string, opts ...DNSCheckOption) PreCheckFunc {
	cfg := newDNSCheckConfig(opts...)

	return func(ctx context.Context, fqdn, value string) error {
		ok, err := cfg.queryPropagation(ctx, fqdn, value, nameservers)
		if err != nil {
			return err
		}
		if !ok {
			return ErrDNSRecordNotPresent
		}
		return nil
	}
}

// nsLookup has the signature of net.LookupNS.
//
// It is the innermost DNS seam, and it exists so the interesting part of
// authoritativeNameservers -- stripping the _acme-challenge label and the
// trailing dot, appending the port, refusing an empty answer -- can be tested
// without asking the internet. A test that asserts "google.com has
// nameservers" measures Google's DNS, not this code, and it is how the Unit
// Tests gate came to need egress (go-xkms#243).
type nsLookup func(name string) ([]*net.NS, error)

// authoritativeNameservers finds the zone's nameservers through lookupNS and
// joins each host with port. The resolver is a parameter so tests can supply
// one that does not use the network.
func authoritativeNameservers(fqdn string, lookupNS nsLookup, port string) ([]string, error) {
	// Extract the base domain from the FQDN
	// _acme-challenge.example.com. -> example.com.
	domain := strings.TrimPrefix(fqdn, "_acme-challenge.")

	// Use the supplied resolver to find NS records
	// In a production implementation, you might want to walk up
	// the DNS hierarchy to find the actual zone
	ns, err := lookupNS(strings.TrimSuffix(domain, "."))
	if err != nil {
		return nil, err
	}

	servers := make([]string, 0, len(ns))
	for _, n := range ns {
		servers = append(servers, net.JoinHostPort(n.Host, port))
	}

	if len(servers) == 0 {
		return nil, caerrors.DNSError("no nameservers found for domain")
	}

	return servers, nil
}

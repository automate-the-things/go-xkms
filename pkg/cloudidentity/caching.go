// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package cloudidentity

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// cachingSource holds the last credential of each scope.
type cachingSource struct {
	source Source
	margin time.Duration

	// bridges reports whether the held credential is served in the place of
	// a failed refresh. After any other failure it is dropped. Nil bridges
	// every failure.
	bridges func(error) bool

	mu       sync.Mutex
	held     map[string]*Credential // by scope
	inFlight map[string]*exchange   // by scope
}

// exchange is one call to the wrapped source, shared by the callers that
// arrive while it runs. The fields below done are guarded by cachingSource.mu.
type exchange struct {
	done chan struct{}

	refs      int         // callers still to take the outcome
	abandoned bool        // the caller that ran it gave up: ask again
	cred      *Credential // the outcome, wiped when refs drops to zero
	err       error       // beside a cred: the failed refresh that cred stands in for
}

// NewCachingSource returns a Source that serves the credential source last
// returned for a scope, and asks source again once that credential's Expires
// is within margin. Concurrent callers of one scope share one exchange.
//
// While a refresh fails, the held credential is served until it expires; from
// then on the failure is returned. Expiry is judged as each caller is served,
// so one that was held up gets an error and no expired credential. A credential with no expiry is not held, so
// one rotated behind source is taken up by the next call. A negative margin
// counts as zero. With a nil source every call returns ErrNoSource.
func NewCachingSource(source Source, margin time.Duration) Source {
	return newCachingSource(source, margin, nil)
}

// newCachingSource is NewCachingSource with the choice of the failures that
// the held credential bridges.
func newCachingSource(source Source, margin time.Duration, bridges func(error) bool) Source {
	return &cachingSource{
		source:   source,
		margin:   max(margin, 0),
		bridges:  bridges,
		held:     make(map[string]*Credential),
		inFlight: make(map[string]*exchange),
	}
}

// Credential implements Source.
func (s *cachingSource) Credential(ctx context.Context, scope string) (*Credential, error) {
	if s.source == nil {
		return nil, ErrNoSource
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("cloudidentity: credential for scope %q: %w", scope, err)
		}

		s.mu.Lock()
		if held := s.held[scope]; held != nil && held.usable(s.margin) {
			out := held.clone()
			s.mu.Unlock()
			return out, nil
		}
		ex, joined := s.inFlight[scope]
		if !joined {
			ex = &exchange{done: make(chan struct{})}
			s.inFlight[scope] = ex
		}
		ex.refs++
		s.mu.Unlock()

		if !joined {
			s.run(ctx, scope, ex)
			cred, _, err := s.take(ex)
			return cred, err
		}

		select {
		case <-ex.done:
			cred, abandoned, err := s.take(ex)
			if !abandoned {
				return cred, err
			}
		case <-ctx.Done():
			s.mu.Lock()
			s.release(ex)
			s.mu.Unlock()
			return nil, fmt.Errorf("cloudidentity: credential for scope %q: %w", scope, ctx.Err())
		}
	}
}

// run asks the wrapped source and publishes the outcome to ex. It publishes
// on a panic of the source too, so no caller waits for ever.
func (s *cachingSource) run(ctx context.Context, scope string, ex *exchange) {
	var (
		cred     *Credential
		err      error
		returned bool
	)
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if returned {
			ex.abandoned = gaveUp(ctx, err)
			ex.cred, ex.err = s.settle(scope, cred, err, ex.abandoned)
		} else {
			ex.abandoned = true
		}
		delete(s.inFlight, scope)
		close(ex.done)
	}()
	cred, err = s.source.Credential(ctx, scope)
	returned = true
}

// gaveUp reports whether err, from a source asked with ctx, was caused by the
// end of ctx. Any other error is the source's own answer, though ctx may have
// ended since. net/http reports the end of a context by its cause.
func gaveUp(ctx context.Context, err error) bool {
	return ctx.Err() != nil && (errors.Is(err, ctx.Err()) || errors.Is(err, context.Cause(ctx)))
}

// settle turns what the wrapped source returned into the outcome of the
// exchange, and holds a new credential. When the refresh failed and a held
// credential stands in, it returns both that credential and the failure.
// abandoned says that err is the end of the asking caller's context. The
// caller holds s.mu.
func (s *cachingSource) settle(scope string, cred *Credential, err error, abandoned bool) (*Credential, error) {
	switch {
	case err != nil:
		cred.Zero()
	case cred == nil:
		err = errNoCredential
	case !cred.usable(0):
		cred.Zero()
		err = expired(cred)
	}

	// Nothing that has expired stays in memory, whatever its scope.
	for name, held := range s.held {
		if !held.usable(0) {
			held.Zero()
			delete(s.held, name)
		}
	}

	held := s.held[scope]
	if err != nil {
		err = fmt.Errorf("cloudidentity: credential for scope %q: %w", scope, err)
		if held != nil {
			// A caller that gave up learned nothing about the credential: it
			// stays held, and a caller that waits asks again.
			switch {
			case s.bridges == nil, !abandoned && s.bridges(err):
				return held.clone(), err
			case !abandoned:
				held.Zero()
				delete(s.held, scope)
			}
		}
		return nil, err
	}
	if held != nil {
		held.Zero()
		delete(s.held, scope)
	}
	if !cred.Expires.IsZero() {
		s.held[scope] = cred.clone()
	}
	return cred, nil
}

// take returns the caller's own copy of the outcome of ex. The credential may
// have expired since it was published: the caller then gets the error of the
// refresh it stood in for, or one that says it expired.
func (s *cachingSource) take(ex *exchange) (cred *Credential, abandoned bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.release(ex)
	switch {
	case ex.cred != nil && ex.cred.usable(0):
		return ex.cred.clone(), false, nil
	case ex.cred != nil && ex.err == nil:
		return nil, false, expired(ex.cred)
	}
	return nil, ex.abandoned, ex.err
}

// expired returns the error for a credential that is past its expiry.
func expired(cred *Credential) error {
	return &AuthError{Provider: cred.Provider, Account: cred.Account, Err: errExpired}
}

// release drops one caller of ex and wipes the outcome after the last one.
// The caller holds s.mu.
func (s *cachingSource) release(ex *exchange) {
	ex.refs--
	if ex.refs == 0 {
		ex.cred.Zero()
	}
}

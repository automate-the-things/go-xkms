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

package handlers

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/circuitbreaker"
)

// A tenant CA key or certificate one tenant lacks reaches the caller but is
// never counted by the KMS breaker all tenants share; a KMS fault is.
func TestWithKMSBreaker_MissingTenantKeyIsNotAFault(t *testing.T) {
	ctx := context.Background()
	// One failure opens it; it stays open for the whole test.
	cb := circuitbreaker.New(&circuitbreaker.Config{
		Name: "kms", MaxFailures: 1, ResetTimeout: time.Hour, HalfOpenMaxRequests: 1, SuccessThreshold: 1,
	})
	service := &RestService{kmsBreaker: cb}

	for _, missing := range []error{kms.ErrKeyNotFound, kms.ErrNotFound} {
		err := service.withKMSBreaker(ctx, func(context.Context) error {
			return fmt.Errorf("%w: tenant t1 CA root", missing)
		})
		assert.ErrorIs(t, err, missing)
		require.Equal(t, circuitbreaker.StateClosed, cb.State(), "a missing key opened the shared breaker")
	}

	fault := errors.New("kms backend down")
	assert.ErrorIs(t, service.withKMSBreaker(ctx, func(context.Context) error { return fault }), fault)
	assert.Equal(t, circuitbreaker.StateOpen, cb.State(), "a KMS fault must still open the breaker")

	ran := false
	err := service.withKMSBreaker(ctx, func(context.Context) error { ran = true; return nil })
	assert.Error(t, err)
	assert.False(t, ran, "an open breaker must not run the call")
}

// withKMSBreaker returns only after the KMS call it wraps has returned: the
// call writes the caller's signer or certificate, so a call still running
// after a breaker timeout would race the caller that reads them.
func TestWithKMSBreaker_NeverReturnsBeforeTheCall(t *testing.T) {
	s := &RestService{kmsBreaker: circuitbreaker.New(&circuitbreaker.Config{
		Name:    "kms-test",
		Timeout: 10 * time.Millisecond,
	})}
	var done atomic.Bool
	err := s.withKMSBreaker(context.Background(), func(context.Context) error {
		time.Sleep(100 * time.Millisecond)
		done.Store(true)
		return kms.ErrKeyNotFound
	})
	assert.True(t, done.Load(), "withKMSBreaker returned while the KMS call was still running")
	assert.ErrorIs(t, err, kms.ErrKeyNotFound)
}

// A tenant CA key call that waits on a stalled backend is bounded by the
// KMS breaker's configured operation timeout: its context is cancelled at
// the deadline, the call returns, and the admission settles as a failure.
func TestWithKMSBreaker_AppliesTheOperationTimeout(t *testing.T) {
	cb := circuitbreaker.New(&circuitbreaker.Config{
		Name: "kms-timeout", MaxFailures: 1, ResetTimeout: time.Hour, HalfOpenMaxRequests: 1, SuccessThreshold: 1,
		Timeout: 20 * time.Millisecond,
	})
	s := &RestService{kmsBreaker: cb, kmsTimeout: 20 * time.Millisecond}
	stalled := make(chan struct{})
	defer close(stalled)
	start := time.Now()
	err := s.withKMSBreaker(context.Background(), func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-stalled:
			return nil
		}
	})
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second, "the call outlived the operation timeout")
	assert.Equal(t, circuitbreaker.StateOpen, cb.State(), "a timed-out KMS call must settle as a failure")
}

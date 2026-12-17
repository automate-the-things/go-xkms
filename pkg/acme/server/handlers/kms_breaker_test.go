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
		err := service.withKMSBreaker(ctx, func() error {
			return fmt.Errorf("%w: tenant t1 CA root", missing)
		})
		assert.ErrorIs(t, err, missing)
		require.Equal(t, circuitbreaker.StateClosed, cb.State(), "a missing key opened the shared breaker")
	}

	fault := errors.New("kms backend down")
	assert.ErrorIs(t, service.withKMSBreaker(ctx, func() error { return fault }), fault)
	assert.Equal(t, circuitbreaker.StateOpen, cb.State(), "a KMS fault must still open the breaker")

	ran := false
	err := service.withKMSBreaker(ctx, func() error { ran = true; return nil })
	assert.Error(t, err)
	assert.False(t, ran, "an open breaker must not run the call")
}

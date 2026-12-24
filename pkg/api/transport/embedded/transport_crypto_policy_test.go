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

package embedded

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

func (m *mockService) CryptoPolicyGet(_ context.Context, req *transport.CryptoPolicyRequest) (*transport.CryptoPolicy, error) {
	if m.shouldFail {
		return nil, errMock
	}
	return &transport.CryptoPolicy{Scope: req.Scope}, nil
}

func (m *mockService) CryptoPolicySet(_ context.Context, req *transport.CryptoPolicySetRequest) (*transport.CryptoPolicy, error) {
	if m.shouldFail {
		return nil, errMock
	}
	return &transport.CryptoPolicy{Scope: req.Scope, Revision: req.Revision + 1, Policy: req.Policy}, nil
}

// cryptoPolicyCalls returns one call per crypto-policy method of svc.
func cryptoPolicyCalls(ctx context.Context, svc transport.CryptoPolicyService) map[string]func() error {
	return map[string]func() error{
		"get": func() error {
			_, err := svc.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator})
			return err
		},
		"set": func() error {
			_, err := svc.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{Scope: transport.CryptoPolicyScopeOperator, Policy: &transport.CryptoPolicyDocument{}})
			return err
		},
	}
}

// TestCryptoPolicy_PassesThrough proves every crypto-policy method returns the
// service's answer, or its error unchanged.
func TestCryptoPolicy_PassesThrough(t *testing.T) {
	ok, err := New(&mockService{})
	require.NoError(t, err)
	got, err := ok.CryptoPolicySet(context.Background(), &transport.CryptoPolicySetRequest{Scope: transport.CryptoPolicyScopeTenant, Revision: 2})
	require.NoError(t, err)
	assert.Equal(t, uint64(3), got.Revision)
	assert.Equal(t, transport.CryptoPolicyScopeTenant, got.Scope)

	failing, err := New(&mockService{shouldFail: true})
	require.NoError(t, err)
	for name, call := range cryptoPolicyCalls(context.Background(), failing) {
		t.Run(name+" fails", func(t *testing.T) { assert.ErrorIs(t, call(), errMock) })
	}
}

// TestCryptoPolicy_NotConnected proves every crypto-policy method refuses once
// the transport is closed.
func TestCryptoPolicy_NotConnected(t *testing.T) {
	tr, err := New(&mockService{})
	require.NoError(t, err)
	require.NoError(t, tr.Close())
	for name, call := range cryptoPolicyCalls(context.Background(), tr) {
		t.Run(name, func(t *testing.T) { assert.ErrorIs(t, call(), ErrNotConnected) })
	}
}

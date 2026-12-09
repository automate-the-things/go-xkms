// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package xkms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestAutoInitialize_WiresAuthorizer proves the authorizer an embedder hands
// AutoConfig is the one the production service decides with.
func TestAutoInitialize_WiresAuthorizer(t *testing.T) {
	Reset()
	t.Cleanup(func() { Reset() })

	a := auth.NewAuthorizer(&recordingRBAC{grant: "audit:read"})
	require.NoError(t, AutoInitialize(&AutoConfig{Authorizer: a}))

	svc, err := Get()
	require.NoError(t, err)
	assert.Same(t, a, svc.Authorizer())
	enabled, ok := svc.EnabledAuthorizer().(*auth.Authorizer)
	require.True(t, ok, "EnabledAuthorizer must return the wired *auth.Authorizer")
	assert.Same(t, a, enabled)
}

// TestAutoInitialize_NoAuthorizerStaysNil proves a missing or disabled
// authorizer never surfaces as an enabled one: a caller that refuses on nil
// keeps refusing.
func TestAutoInitialize_NoAuthorizerStaysNil(t *testing.T) {
	cases := map[string]*AutoConfig{
		"no authorizer":       {},
		"disabled authorizer": {Authorizer: auth.NewAuthorizer(nil)},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			Reset()
			t.Cleanup(func() { Reset() })

			require.NoError(t, AutoInitialize(cfg))
			svc, err := Get()
			require.NoError(t, err)
			assert.True(t, svc.EnabledAuthorizer() == nil,
				"EnabledAuthorizer must be the nil interface")
		})
	}
}

// TestNewService_WiresConfigAuthorizer proves ServiceConfig.Authorizer is the
// authorizer the built service decides with.
func TestNewService_WiresConfigAuthorizer(t *testing.T) {
	a := auth.NewAuthorizer(&recordingRBAC{grant: "audit:read"})
	svc, err := NewService(&ServiceConfig{
		Backends:   map[string]Backend{"software": newRealSoftwareBackend(t)},
		Authorizer: a,
	})
	require.NoError(t, err)
	assert.Same(t, a, svc.Authorizer())
}

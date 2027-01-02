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

//go:build awskms || gcpkms || azurekv

package xkms

import (
	"context"
	"maps"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
)

// credentialSourceCase is one KMS backend's entry in credentialSourceCases.
type credentialSourceCase struct {
	backend  BackendType
	settings map[string]interface{}
	build    func(settings map[string]interface{}) (cloudidentity.Source, error)
}

// credentialSourceCases holds the KMS backends this test binary was built
// with; each backend's tagged test file adds its own.
var credentialSourceCases []credentialSourceCase

// noSource is a credential source that has no credential.
type noSource struct{ name string }

func (*noSource) Credential(context.Context, string) (*cloudidentity.Credential, error) {
	return nil, cloudidentity.ErrNoSource
}

// sourceFunc is a credential source backed by a function.
type sourceFunc func(ctx context.Context, scope string) (*cloudidentity.Credential, error)

func (f sourceFunc) Credential(ctx context.Context, scope string) (*cloudidentity.Credential, error) {
	return f(ctx, scope)
}

// TestCloudFactories_TakeCredentialSource proves each KMS factory hands the
// "credential_source" setting to its backend's configuration, needs none, and
// refuses a value that is not a source instead of leaving it out, which would
// make the backend use another credential. A nil pointer or function of a
// source type is refused too: it would panic at the first request. A null is
// the setting left out, as in an xkmsd block.
func TestCloudFactories_TakeCredentialSource(t *testing.T) {
	require.NotEmpty(t, credentialSourceCases)
	for _, tc := range credentialSourceCases {
		t.Run(string(tc.backend), func(t *testing.T) {
			got, err := tc.build(tc.settings)
			require.NoError(t, err)
			require.Nil(t, got)

			source := &noSource{name: string(tc.backend)}
			own := maps.Clone(tc.settings)
			own["credential_source"] = source
			got, err = tc.build(own)
			require.NoError(t, err)
			require.Same(t, source, got)

			own["credential_source"] = nil
			got, err = tc.build(own)
			require.NoError(t, err)
			require.Nil(t, got)

			factory, err := RequireBackend(tc.backend)
			require.NoError(t, err)
			for name, value := range map[string]interface{}{
				"wrong type":   "AKIA",
				"nil pointer":  (*noSource)(nil),
				"nil function": sourceFunc(nil),
			} {
				own["credential_source"] = value
				kp, err := factory(own)
				require.ErrorIs(t, err, ErrInvalidBackendConfigValue, name)
				require.ErrorContains(t, err, "credential_source", name)
				require.True(t, kp == nil, "the factory must return a nil KeyProvider, got %#v", kp)
			}
		})
	}
}

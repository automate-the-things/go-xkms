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
	"testing"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestACMEConfigValidate_ExternalURLShape proves the advertised URL is https
// with a host and holds no user, query or fragment, wherever it is
// configured: Validate checks acme.external_url and New checks
// WithExternalURL by the same rule. No error repeats a password.
func TestACMEConfigValidate_ExternalURLShape(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr string
	}{
		{"host", "https://ca.example.com", ""},
		{"host and port", "https://ca.example.com:9443", ""},
		{"path", "https://ca.example.com/pki", ""},
		{"IPv6 host", "https://[2001:db8::1]:9443", ""},
		{"scheme in capitals", "HTTPS://ca.example.com", ""},
		{"user", "https://operator@ca.example.com", "must not include a user"},
		{"user and password", "https://operator:s3cret@ca.example.com", "must not include a user"},
		{"empty user", "https://@ca.example.com", "must not include a user"},
		{"query", "https://ca.example.com?tenant=a", "must not include a query"},
		{"query after a path", "https://ca.example.com/pki?tenant=a", "must not include a query"},
		{"empty query", "https://ca.example.com?", "must not include a query"},
		{"fragment", "https://ca.example.com#top", "must not include a fragment"},
		{"empty fragment", "https://ca.example.com#", "must not include a fragment"},
		{"port without a host", "https://:9443", "must include a host"},
		{"no host", "https:///pki", "must include a host"},
		{"http", "http://ca.example.com", "must use https scheme"},
		{"not a URL", "https://operator:s3cret@ca.example.com:port", "is not a valid URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.ACME.ExternalURL = tt.url
			validateErr := cfg.ACME.Validate()

			_, newErr := New(
				WithCA(newMockCA()),
				WithStorageFactory(newMockStorageFactory()),
				WithConfig(validConfig()),
				WithExternalURL(tt.url),
			)

			for source, err := range map[string]error{"acme.external_url": validateErr, "WithExternalURL": newErr} {
				if tt.wantErr == "" {
					require.NoError(t, err, source)
					continue
				}
				require.ErrorIs(t, err, caerrors.Malformed, source)
				assert.Contains(t, err.Error(), tt.wantErr, source)
				assert.NotContains(t, err.Error(), "s3cret", source)
			}
		})
	}
}

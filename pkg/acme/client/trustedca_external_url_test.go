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
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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
		{"IPv6 zone", "https://[fe80::1%251]:8443", "must not include an IPv6 zone"},
		{"IPv6 zone by name", "https://[fe80::1%25eth0]:8443/pki", "must not include an IPv6 zone"},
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

// TestServe_ChecksTheExternalURLOfEachRun proves a run neither publishes nor
// logs an acme.external_url that was changed after New to one New refuses,
// and that a change to a valid URL reaches the next run.
func TestServe_ChecksTheExternalURLOfEachRun(t *testing.T) {
	cfg := validConfig()
	cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
	cfg.ACME.ExternalURL = "https://first.example.com"
	var logs bytes.Buffer
	tca, err := New(
		WithCA(newMockCA()),
		WithStorageFactory(newMockStorageFactory()),
		WithConfig(cfg),
		WithLogger(slog.New(slog.NewTextHandler(&logs, nil))),
	)
	require.NoError(t, err)
	serveOnce(t, tca, cfg.ACME.HTTPSAddr)
	require.Contains(t, logs.String(), "external_url=https://first.example.com")

	// A Serve that starts nonetheless ends with this context.
	logs.Reset()
	tca.Config().ACME.ExternalURL = "https://operator:s3cret@second.example.com"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = tca.Serve(ctx)
	require.ErrorIs(t, err, caerrors.Malformed)
	assert.ErrorContains(t, err, "must not include a user")
	assert.NotContains(t, err.Error(), "s3cret")
	assert.NotContains(t, logs.String(), "s3cret")

	tca.Config().ACME.ExternalURL = "https://third.example.com"
	serveOnce(t, tca, cfg.ACME.HTTPSAddr)
	assert.Contains(t, logs.String(), "external_url=https://third.example.com")
}

// TestExternalURL_ZoneIsTheCause proves Validate, New and Serve keep
// ErrAdvertisedURLZone as the cause of a refused zone, under the type and the
// text of their own error, and name it for no other percent sign.
func TestExternalURL_ZoneIsTheCause(t *testing.T) {
	const refused = " must not include an IPv6 zone or another percent sign in its host"
	newTCA := func(cfg *TrustedCAConfig, opts ...Option) (*TrustedCA, error) {
		return New(append([]Option{WithCA(newMockCA()), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg)}, opts...)...)
	}
	serve := func(t *testing.T, change func(*TCAACMEConfig)) error {
		t.Helper()
		tca, err := newTCA(validConfig())
		require.NoError(t, err)
		change(&tca.Config().ACME)
		// A Serve that starts nonetheless ends with this context.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return tca.Serve(ctx)
	}
	for _, tt := range []struct {
		name, url string
		zone      bool
	}{
		{"zone", "https://[fe80::1%25eth0]:8443", true},
		{"zone that reads as an escape", "https://[fe80::1%251]:8443", true},
		{"another percent sign", "https://ca%25a.example.com", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.ACME.ExternalURL = tt.url
			_, newErr := newTCA(validConfig(), WithExternalURL(tt.url))
			_, configErr := newTCA(cfg)
			for source, err := range map[string]error{
				"Validate":                   cfg.Validate(),
				"New with the configuration": configErr,
				"New with WithExternalURL":   newErr,
				"Serve":                      serve(t, func(acme *TCAACMEConfig) { acme.ExternalURL = tt.url }),
			} {
				require.ErrorIs(t, err, caerrors.Malformed, source)
				assert.ErrorContains(t, err, refused, source)
				assert.Equal(t, tt.zone, errors.Is(err, ErrAdvertisedURLZone), source)
			}
		})
	}

	t.Run("derived from the listen address", func(t *testing.T) {
		const listenAddr = "[fe80::1%eth0]:8443"
		err := serve(t, func(acme *TCAACMEConfig) { acme.ExternalURL, acme.HTTPSAddr = "", listenAddr })
		require.ErrorIs(t, err, caerrors.InternalServer)
		require.ErrorIs(t, err, ErrAdvertisedURLZone)
		var derived *AdvertisedURLError
		require.ErrorAs(t, err, &derived)
		assert.Equal(t, listenAddr, derived.ListenAddr)
		assert.EqualError(t, err, "failed to derive external URL: "+derived.Error())
	})
}

// TestServe_DerivesTheURLFromTheListenAddress proves the URL derived from the
// listen address passes the check a configured one does: the directory holds
// the number of a port given by its service name, the certificate is the one
// for the URL's host, and an address no URL can hold does not start.
func TestServe_DerivesTheURLFromTheListenAddress(t *testing.T) {
	for _, tt := range []struct {
		name       string
		listenAddr string
		wantURL    string
		wantHost   string
		wantErr    string
	}{
		{name: "service name", listenAddr: "localhost:https", wantURL: "https://localhost:443", wantHost: "localhost"},
		{name: "service name on every address", listenAddr: ":https", wantURL: "https://localhost:443", wantHost: "localhost"},
		{name: "IPv6 address", listenAddr: "[::1]:8443", wantURL: "https://[::1]:8443", wantHost: "::1"},
		{name: "IPv6 address with a service name", listenAddr: "[::1]:https", wantURL: "https://[::1]:443", wantHost: "::1"},
		{name: "unknown service name", listenAddr: "localhost:no-such-service", wantErr: "failed to derive external URL"},
		{name: "no port", listenAddr: "localhost:", wantErr: ErrAdvertisedURLMissingPort.Error()},
		{name: "IPv6 zone", listenAddr: "[fe80::1%eth0]:8443", wantErr: ErrAdvertisedURLZone.Error()},
		{name: "IPv6 zone that reads as an escape", listenAddr: "[fe80::1%251]:8443", wantErr: ErrAdvertisedURLZone.Error()},
		{name: "IPv6 zone with a service name", listenAddr: "[fe80::1%251]:https", wantErr: ErrAdvertisedURLZone.Error()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.ACME.HTTPSAddr = tt.listenAddr
			cfg.ACME.ExternalURL = ""
			authority := newMockCAWithTLSConfig(adminServerTLS(t, tls.NoClientCert))
			tca, err := New(WithCA(authority), WithStorageFactory(newMockStorageFactory()), WithConfig(cfg))
			require.NoError(t, err)
			// The run listens on a free port: the wanted one may be privileged.
			freeAddr := fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
			setLogHook(tca, startingMsg("ACME"), func() {
				tca.mu.RLock()
				defer tca.mu.RUnlock()
				tca.acmeServer.Addr = freeAddr
			})
			// A Serve that starts nonetheless ends with this context.
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if tt.wantErr != "" {
				require.ErrorContains(t, tca.Serve(ctx), tt.wantErr)
				return
			}

			done := make(chan error, 1)
			go func() { done <- tca.Serve(ctx) }()
			waitForListener(t, freeAddr)
			client := acmeClient(t, (&net.Dialer{}).DialContext)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+freeAddr+"/acme/directory", nil)
			require.NoError(t, err)
			resp, err := client.Do(req)
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			var directory common.Directory
			require.NoError(t, json.Unmarshal(body, &directory))
			assert.Equal(t, tt.wantURL+"/acme/new-nonce", directory.NewNonce)
			cancel()
			require.NoError(t, <-done)

			looked := false
			for _, call := range authority.Calls {
				if call.Method != "Certificate" {
					continue
				}
				for _, arg := range call.Arguments {
					if attrs, ok := arg.(*types.KeyAttributes); ok {
						looked = true
						assert.Equal(t, tt.wantHost, attrs.CN)
					}
				}
			}
			assert.True(t, looked, "no listener certificate was looked up")
		})
	}
}

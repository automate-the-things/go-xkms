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

//go:build integration && awskms

package integration

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file check the emulator check itself. They need no
// emulator: an httptest server stands in for it.

func TestFlociEndpoint_HostRule(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		want     error
	}{
		{"default", flociDefaultEndpoint, nil},
		{"localhost in capitals", "http://LOCALHOST:4566", nil},
		{"IPv4 loopback with a published port", "http://127.0.0.1:32768", nil},
		{"IPv6 loopback", "http://[::1]:4566", nil},
		{"compose service", "http://floci:4566", nil},
		{"trailing slash", "http://floci:4566/", nil},

		{"live KMS", "https://kms.us-east-1.amazonaws.com", errFlociEndpointHost},
		{"begins with localhost", "http://localhost.example.com:4566", errFlociEndpointHost},
		{"ends with localhost", "http://notlocalhost:4566", errFlociEndpointHost},
		{"subdomain of localhost", "http://kms.localhost:4566", errFlociEndpointHost},
		{"begins with floci", "http://floci.example.com:4566", errFlociEndpointHost},
		{"ends with floci", "http://example-floci:4566", errFlociEndpointHost},
		{"begins with the loopback address", "http://127.0.0.1.example.com:4566", errFlociEndpointHost},
		{"unspecified address", "http://0.0.0.0:4566", errFlociEndpointHost},
		{"other address", "http://192.0.2.1:4566", errFlociEndpointHost},
		{"other IPv6 address", "http://[2001:db8::1]:4566", errFlociEndpointHost},
		{"allowed name in the path", "https://kms.us-east-1.amazonaws.com/localhost", errFlociEndpointHost},
		{"no host", "http://", errFlociEndpointHost},

		{"allowed name as user info", "http://localhost:4566@kms.us-east-1.amazonaws.com", errFlociEndpointURL},
		{"user info before an allowed host", "http://user@localhost:4566", errFlociEndpointURL},
		{"name without a scheme", "localhost:4566", errFlociEndpointURL},
		{"address without a scheme", "127.0.0.1:4566", errFlociEndpointURL},
		{"scheme-relative", "//localhost:4566", errFlociEndpointURL},
		{"other scheme", "ftp://localhost:4566", errFlociEndpointURL},
		{"empty", "", errFlociEndpointURL},
		{"query", "http://localhost:4566/?x=", errFlociEndpointURL},
		{"query without a path", "http://localhost:4566?x=", errFlociEndpointURL},
		{"empty query", "http://localhost:4566/?", errFlociEndpointURL},
		{"fragment", "http://localhost:4566/#x", errFlociEndpointURL},
		{"empty fragment", "http://localhost:4566/#", errFlociEndpointURL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := checkFlociURL(tt.endpoint)
			if tt.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.want)
		})
	}
}

func TestFlociEndpoint_Health(t *testing.T) {
	var redirectFollowed atomic.Bool
	tests := []struct {
		name    string
		health  http.HandlerFunc
		healthy bool
	}{
		{"200", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }, true},
		{"404", http.NotFound, false},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc(flociHealthPath, tt.health)
			mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, _ *http.Request) {
				redirectFollowed.Store(true)
				w.WriteHeader(http.StatusOK)
			})
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			t.Setenv("AWS_ENDPOINT_URL", srv.URL)

			endpoint, err := resolveFlociEndpoint(t.Context())
			if tt.healthy {
				require.NoError(t, err)
				assert.Equal(t, srv.URL, endpoint)
				return
			}
			require.ErrorIs(t, err, errFlociHealth)
			assert.Empty(t, endpoint)
			assert.False(t, redirectFollowed.Load(), "a redirect must not be followed")
		})
	}

	t.Run("nothing listens", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		srv.Close()
		t.Setenv("AWS_ENDPOINT_URL", srv.URL)
		_, err := resolveFlociEndpoint(t.Context())
		require.ErrorIs(t, err, errFlociHealth)
	})
}

// A local server that answers 200 on the endpoint's own path, and not on the
// health path below it, is not the emulator. A query or a fragment must not
// make it pass by taking up the health path.
func TestFlociEndpoint_HealthPathIsAsked(t *testing.T) {
	for _, suffix := range []string{"", "/", "/app", "/app/", "/?x=", "?x=", "/app?", "/#", "/app#x"} {
		t.Run("endpoint"+suffix, func(t *testing.T) {
			asked := make(chan string, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				asked <- r.URL.Path
				if strings.HasSuffix(r.URL.Path, flociHealthPath) {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(srv.Close)

			u, err := url.Parse(srv.URL + suffix)
			require.NoError(t, err)
			require.ErrorIs(t, checkFlociHealth(t.Context(), u), errFlociHealth)
			assert.Equal(t, strings.TrimRight(u.Path, "/")+flociHealthPath, <-asked)

			t.Setenv("AWS_ENDPOINT_URL", srv.URL+suffix)
			_, err = resolveFlociEndpoint(t.Context())
			if strings.ContainsAny(suffix, "?#") {
				require.ErrorIs(t, err, errFlociEndpointURL)
				assert.Empty(t, asked, "a refused endpoint must not be asked")
				return
			}
			require.ErrorIs(t, err, errFlociHealth)
		})
	}
}

// A refused variable is an error that names it: the choice does not fall
// through to the next variable or to the default.
func TestFlociEndpoint_Variables(t *testing.T) {
	srv := newFlociStandIn(t, nil)
	const live = "https://kms.us-east-1.amazonaws.com"

	t.Run("FLOCI_ENDPOINT is used without AWS_ENDPOINT_URL", func(t *testing.T) {
		t.Setenv("AWS_ENDPOINT_URL", "")
		t.Setenv("FLOCI_ENDPOINT", srv.URL)
		endpoint, err := resolveFlociEndpoint(t.Context())
		require.NoError(t, err)
		assert.Equal(t, srv.URL, endpoint)
	})
	t.Run("live AWS_ENDPOINT_URL", func(t *testing.T) {
		t.Setenv("AWS_ENDPOINT_URL", live)
		t.Setenv("FLOCI_ENDPOINT", srv.URL)
		_, err := resolveFlociEndpoint(t.Context())
		require.ErrorIs(t, err, errFlociEndpointHost)
		assert.ErrorContains(t, err, "AWS_ENDPOINT_URL is refused")
	})
	t.Run("live FLOCI_ENDPOINT", func(t *testing.T) {
		t.Setenv("AWS_ENDPOINT_URL", "")
		t.Setenv("FLOCI_ENDPOINT", live)
		_, err := resolveFlociEndpoint(t.Context())
		require.ErrorIs(t, err, errFlociEndpointHost)
		assert.ErrorContains(t, err, "FLOCI_ENDPOINT is refused")
		assert.ErrorContains(t, err, "set AWS_ENDPOINT_URL")
	})
}

// The shared client signs with the emulator's credentials and calls the
// checked endpoint, whatever the machine's own AWS settings say.
func TestFlociKMSClient_IgnoresMachineSettings(t *testing.T) {
	authorization := make(chan string, 1)
	srv := newFlociStandIn(t, authorization)
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_ENDPOINT_URL_KMS", "http://127.0.0.1:1")
	t.Setenv("AWS_ACCESS_KEY_ID", "machine-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "machine-secret")
	t.Setenv("AWS_SESSION_TOKEN", "machine-token")
	t.Setenv("AWS_PROFILE", "no-such-profile")
	t.Setenv("AWS_REGION", "eu-west-1")

	client, region := flociKMSClient(t)
	assert.Equal(t, "eu-west-1", region)
	_, err := client.ListKeys(t.Context(), &kms.ListKeysInput{})
	require.NoError(t, err)
	got := <-authorization
	assert.Contains(t, got, "Credential="+flociCredential+"/")
	assert.Contains(t, got, "/eu-west-1/kms/")
}

// newFlociStandIn starts a server that answers the emulator's health path and
// an empty key list, and sends the Authorization header of each KMS request
// to authorization.
func newFlociStandIn(t *testing.T, authorization chan<- string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc(flociHealthPath, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /{$}", func(w http.ResponseWriter, r *http.Request) {
		if authorization != nil {
			authorization <- r.Header.Get("Authorization")
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, err := w.Write([]byte(`{"Keys":[],"Truncated":false}`))
		assert.NoError(t, err)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

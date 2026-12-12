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

package rest

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRedirect_RefusesCrossHostHTTPS proves a credential-bearing request is
// never replayed to another host, even over HTTPS: the redirect is refused
// with ErrCrossOriginRedirect and the other host receives nothing.
func TestRedirect_RefusesCrossHostHTTPS(t *testing.T) {
	guardOn(t)

	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var requests atomic.Int32
			landing := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				requests.Add(1)
			}))
			t.Cleanup(landing.Close)
			landingURL, err := url.Parse(landing.URL)
			require.NoError(t, err)
			otherHost := "https://localhost:" + landingURL.Port() + "/landing"

			tr := connectOverTLS(t, redirectingServer(t, status, otherHost), false)

			_, err = tr.DoRawRequest(context.Background(), http.MethodPost, "/redirect", registryCredential)
			require.ErrorIs(t, err, ErrCrossOriginRedirect)
			assert.Equal(t, int32(0), requests.Load(), "the other host must receive nothing")
		})
	}
}

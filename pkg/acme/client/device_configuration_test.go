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
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// deviceConfigRequest is what the mock saw in one device-configuration POST.
type deviceConfigRequest struct {
	kid, url, nonce string
	nonceIssued     bool
	verified        bool
	payload         []byte
}

// deviceConfigEndpoint adds the order's device-configuration resource to a
// mockACMEServer: it wraps the mock's handler, issues a fresh nonce on every
// new-nonce request, records each device-configuration POST and answers it
// with the next of its answers.
type deviceConfigEndpoint struct {
	server *mockACMEServer
	client *Client

	mu       sync.Mutex
	issued   map[string]bool
	count    int
	answers  []http.HandlerFunc
	requests []deviceConfigRequest
}

func newDeviceConfigEndpoint(t *testing.T, answers ...http.HandlerFunc) *deviceConfigEndpoint {
	t.Helper()
	server := newMockACMEServer(t)
	t.Cleanup(server.Close)
	e := &deviceConfigEndpoint{server: server, issued: map[string]bool{}, answers: answers}
	next := server.Config.Handler
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/acme/new-nonce":
			w.Header().Set("Replay-Nonce", e.issue())
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/device-configuration"):
			e.serve(t, w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
	e.client = newTestClientForMockACMEServer(t, server)
	return e
}

// issue returns a nonce the mock has not issued before and records it.
func (e *deviceConfigEndpoint) issue() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.count++
	nonce := "device-config-nonce-" + strconv.Itoa(e.count)
	e.issued[nonce] = true
	return nonce
}

func (e *deviceConfigEndpoint) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req := deviceConfigRequest{}
	jws, err := jose.ParseSignedJSON(string(body), []jose.SignatureAlgorithm{jose.ES256})
	if err == nil && len(jws.Signatures) == 1 {
		header := jws.Signatures[0].Protected
		req.kid = header.KeyID
		req.nonce = header.Nonce
		if u, ok := header.ExtraHeaders["url"].(string); ok {
			req.url = u
		}
		if payload, verr := jws.Verify(e.client.AccountSigner().Public()); verr == nil {
			req.verified = true
			req.payload = payload
		}
	}
	e.mu.Lock()
	req.nonceIssued = e.issued[req.nonce]
	delete(e.issued, req.nonce)
	n := len(e.requests)
	e.requests = append(e.requests, req)
	e.mu.Unlock()
	if n >= len(e.answers) {
		t.Errorf("unexpected device-configuration request %d", n+1)
		http.Error(w, "unexpected request", http.StatusInternalServerError)
		return
	}
	e.answers[n](w, r)
}

func (e *deviceConfigEndpoint) seen() []deviceConfigRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]deviceConfigRequest(nil), e.requests...)
}

func (e *deviceConfigEndpoint) orderURL() string {
	return e.server.URL + "/acme/order/7"
}

// problemAnswer answers an RFC 7807 problem document with a fresh nonce.
func (e *deviceConfigEndpoint) problemAnswer(status int, problemType, detail string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", e.issue())
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": problemType, "detail": detail, "status": status})
	}
}

func templateAnswer(template []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(template)
	}
}

// testMAC returns a random locally administered unicast MAC.
func testMAC(t *testing.T) net.HardwareAddr {
	t.Helper()
	mac := make(net.HardwareAddr, 6)
	_, err := rand.Read(mac)
	require.NoError(t, err)
	mac[0] = (mac[0] | 0x02) &^ 0x01
	return mac
}

func TestClient_DeviceConfiguration_DownloadsTheTemplate(t *testing.T) {
	template := []byte("hostname: device-1\n")
	e := newDeviceConfigEndpoint(t, templateAnswer(template))
	mac := testMAC(t)

	got, err := e.client.DeviceConfiguration(t.Context(), e.orderURL(), mac)
	require.NoError(t, err)
	assert.Equal(t, template, got)

	seen := e.seen()
	require.Len(t, seen, 1)
	req := seen[0]
	assert.True(t, req.verified, "the JWS is signed by the account key")
	assert.Equal(t, e.server.URL+"/acme/account/1", req.kid, "kid is the account URL")
	assert.Equal(t, e.orderURL()+"/device-configuration", req.url, "url is the request URL")
	assert.True(t, req.nonceIssued, "nonce %q was issued by the server", req.nonce)
	var payload map[string]string
	require.NoError(t, json.Unmarshal(req.payload, &payload))
	assert.Equal(t, map[string]string{"mac": mac.String()}, payload)
}

func TestClient_DeviceConfiguration_NoConfiguration(t *testing.T) {
	const detail = "no device configuration for this order; endorse the device with endorse-01"
	e := newDeviceConfigEndpoint(t)
	e.answers = []http.HandlerFunc{e.problemAnswer(http.StatusNotFound, ErrTypeMalformed, detail)}

	got, err := e.client.DeviceConfiguration(t.Context(), e.orderURL(), testMAC(t))
	require.Error(t, err)
	assert.Nil(t, got)
	assert.True(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
	assert.Contains(t, err.Error(), "endorse-01")
}

func TestClient_DeviceConfiguration_OtherProblemIsAnError(t *testing.T) {
	e := newDeviceConfigEndpoint(t)
	e.answers = []http.HandlerFunc{e.problemAnswer(http.StatusForbidden, ErrTypeUnauthorized, "enroll-01 did not validate this order")}

	got, err := e.client.DeviceConfiguration(t.Context(), e.orderURL(), testMAC(t))
	require.Error(t, err)
	assert.Nil(t, got)
	assert.False(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
	assert.True(t, IsUnauthorized(err), "err = %v", err)
}

func TestClient_DeviceConfiguration_RetriesOnceOnBadNonce(t *testing.T) {
	t.Run("retry succeeds", func(t *testing.T) {
		template := []byte("hostname: device-2\n")
		e := newDeviceConfigEndpoint(t)
		e.answers = []http.HandlerFunc{
			e.problemAnswer(http.StatusBadRequest, ErrTypeBadNonce, "stale nonce"),
			templateAnswer(template),
		}

		got, err := e.client.DeviceConfiguration(t.Context(), e.orderURL(), testMAC(t))
		require.NoError(t, err)
		assert.Equal(t, template, got)
		seen := e.seen()
		require.Len(t, seen, 2)
		assert.True(t, seen[1].nonceIssued, "the retry uses the nonce the badNonce answer carried")
		assert.NotEqual(t, seen[0].nonce, seen[1].nonce)
	})
	t.Run("second badNonce is an error", func(t *testing.T) {
		e := newDeviceConfigEndpoint(t)
		e.answers = []http.HandlerFunc{
			e.problemAnswer(http.StatusBadRequest, ErrTypeBadNonce, "stale nonce"),
			e.problemAnswer(http.StatusBadRequest, ErrTypeBadNonce, "stale nonce again"),
		}

		got, err := e.client.DeviceConfiguration(t.Context(), e.orderURL(), testMAC(t))
		require.Error(t, err)
		assert.Nil(t, got)
		assert.True(t, IsBadNonce(err), "err = %v", err)
		assert.Len(t, e.seen(), 2, "one retry, no loop")
	})
}

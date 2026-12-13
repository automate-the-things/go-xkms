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
	"crypto/ecdsa"
	"crypto/elliptic"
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

	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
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


// htmlAnswer is what a proxy's login or fallback page looks like: a 200 that
// is neither the probe's 204 nor a template.
func htmlAnswer(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<html><body>Sign in</body></html>"))
}

func TestClient_DeviceConfiguration_HTMLPageIsNotATemplate(t *testing.T) {
	e := newDeviceConfigEndpoint(t, htmlAnswer)
	got, err := e.client.DeviceConfiguration(t.Context(), e.orderURL(), testMAC(t))
	require.Error(t, err)
	assert.Nil(t, got)
	assert.False(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
}

func TestClient_DeviceConfigurationDefined_HTMLPageIsNotAMatch(t *testing.T) {
	e := newDeviceConfigEndpoint(t, htmlAnswer)
	err := e.client.DeviceConfigurationDefined(t.Context(), e.orderURL(), testMAC(t))
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
}

// A template at the client's download bound downloads.
func TestClient_DeviceConfiguration_DownloadsTheLargestTemplate(t *testing.T) {
	template := bytes.Repeat([]byte("a"), maxDeviceConfigurationSize)

	e := newDeviceConfigEndpoint(t, templateAnswer(template))
	got, err := e.client.DeviceConfiguration(t.Context(), e.orderURL(), testMAC(t))
	require.NoError(t, err)
	assert.Equal(t, template, got)
}

func TestClient_DeviceConfiguration_NoConfiguration(t *testing.T) {
	const detail = "no device configuration for this order; endorse the device with endorse-01"
	e := newDeviceConfigEndpoint(t)
	e.answers = []http.HandlerFunc{e.problemAnswer(http.StatusNotFound, deviceconfig.ProblemTypeNoConfiguration, detail)}

	got, err := e.client.DeviceConfiguration(t.Context(), e.orderURL(), testMAC(t))
	require.Error(t, err)
	assert.Nil(t, got)
	assert.True(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
	assert.Contains(t, err.Error(), "endorse-01")
}

// TestClient_DeviceConfiguration_OtherNotFoundIsAnError pins that only the
// no-configuration problem type means "no configuration": a 404 with any
// other problem type, or a plain 404 page from a server or proxy without
// the route, is an error the caller sees as one.
func TestClient_DeviceConfiguration_OtherNotFoundIsAnError(t *testing.T) {
	htmlNotFound := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<html><body>404 page not found</body></html>"))
	}
	for name, answer := range map[string]func(e *deviceConfigEndpoint) http.HandlerFunc{
		"other problem type": func(e *deviceConfigEndpoint) http.HandlerFunc {
			return e.problemAnswer(http.StatusNotFound, ErrTypeMalformed, "no such order")
		},
		"html page": func(*deviceConfigEndpoint) http.HandlerFunc { return htmlNotFound },
	} {
		t.Run(name, func(t *testing.T) {
			e := newDeviceConfigEndpoint(t)
			e.answers = []http.HandlerFunc{answer(e)}

			got, err := e.client.DeviceConfiguration(t.Context(), e.orderURL(), testMAC(t))
			require.Error(t, err)
			assert.Nil(t, got)
			assert.False(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)

			e.answers = append(e.answers, answer(e))
			err = e.client.DeviceConfigurationDefined(t.Context(), e.orderURL(), testMAC(t))
			require.Error(t, err)
			assert.False(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
		})
	}
}

// TestClient_DeviceConfigurationDefined pins the probe enroll-01 makes
// before finalize: a ready order's 204 (or a 200) means the device has a
// configuration, the no-configuration problem means endorse-01.
func TestClient_DeviceConfigurationDefined(t *testing.T) {
	noContent := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	t.Run("204 is defined", func(t *testing.T) {
		e := newDeviceConfigEndpoint(t, noContent)
		require.NoError(t, e.client.DeviceConfigurationDefined(t.Context(), e.orderURL(), testMAC(t)))
		require.Len(t, e.seen(), 1)
		assert.True(t, e.seen()[0].verified)
	})
	t.Run("only 204 is defined", func(t *testing.T) {
		e := newDeviceConfigEndpoint(t, templateAnswer([]byte("x")))
		require.Error(t, e.client.DeviceConfigurationDefined(t.Context(), e.orderURL(), testMAC(t)))
	})
	t.Run("no configuration", func(t *testing.T) {
		e := newDeviceConfigEndpoint(t)
		e.answers = []http.HandlerFunc{e.problemAnswer(http.StatusNotFound, deviceconfig.ProblemTypeNoConfiguration, "none")}
		err := e.client.DeviceConfigurationDefined(t.Context(), e.orderURL(), testMAC(t))
		assert.True(t, errors.Is(err, ErrNoDeviceConfiguration), "err = %v", err)
	})
	t.Run("204 is no template", func(t *testing.T) {
		e := newDeviceConfigEndpoint(t, noContent)
		got, err := e.client.DeviceConfiguration(t.Context(), e.orderURL(), testMAC(t))
		require.Error(t, err)
		assert.Nil(t, got)
	})
}

// TestClient_SignJWS_ConcurrentKeyRollover signs while another goroutine
// swaps the account key the way AccountKeyRollover does (under the client's
// mutex). Under -race an unsynchronized read of the signer fails the test;
// every signature must verify under one of the two keys.
func TestClient_SignJWS_ConcurrentKeyRollover(t *testing.T) {
	e := newDeviceConfigEndpoint(t)
	c := e.client
	oldKey := c.AccountSigner()
	newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
			}
			c.mutex.Lock()
			if i%2 == 0 {
				c.accountSigner = newKey
			} else {
				c.accountSigner = oldKey
			}
			c.mutex.Unlock()
		}
	}()
	for i := 0; i < 50; i++ {
		signed, err := c.signJWS(e.orderURL(), "kid", "nonce-"+strconv.Itoa(i), []byte(`{}`))
		require.NoError(t, err)
		jws, err := jose.ParseSignedJSON(signed, []jose.SignatureAlgorithm{jose.ES256})
		require.NoError(t, err)
		_, errOld := jws.Verify(oldKey.Public())
		_, errNew := jws.Verify(newKey.Public())
		assert.True(t, errOld == nil || errNew == nil, "signature %d verifies under neither key", i)
	}
	close(done)
	wg.Wait()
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

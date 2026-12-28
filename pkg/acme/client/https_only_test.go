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

package client

import (
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestClient_RequireHTTPS_RefusesPlainHTTP proves a client configured with
// RequireHTTPS never talks to a plain-HTTP directory, endpoint or redirect
// target, so the trusted roots cannot be bypassed by an http:// URL.
func TestClient_RequireHTTPS_RefusesPlainHTTP(t *testing.T) {
	var plainHits int64
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&plainHits, 1)
		_, _ = w.Write([]byte("{}"))
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, plain.URL+"/directory", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("{}"))
	}))
	defer secure.Close()
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw}))

	newClient := func() *Client {
		cfg := DefaultConfig()
		cfg.RequireHTTPS = true
		cfg.TrustedRoots = []string{rootPEM}
		return &Client{config: cfg, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	}

	if _, err := newClient().createHTTPClient(plain.URL + "/directory"); err == nil {
		t.Fatal("createHTTPClient accepted a plain-HTTP directory with RequireHTTPS")
	}

	hc, err := newClient().createHTTPClient(secure.URL + "/directory")
	if err != nil {
		t.Fatalf("createHTTPClient(https): %v", err)
	}
	resp, err := hc.Get(secure.URL + "/directory")
	if err != nil {
		t.Fatalf("https request: %v", err)
	}
	_ = resp.Body.Close()

	if resp, err := hc.Get(plain.URL + "/new-nonce"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("plain-HTTP request succeeded with RequireHTTPS")
	}
	if resp, err := hc.Get(secure.URL + "/redirect"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("redirect to plain HTTP followed with RequireHTTPS")
	}
	if n := atomic.LoadInt64(&plainHits); n != 0 {
		t.Fatalf("plain-HTTP server reached %d times", n)
	}
}

// TestClient_RequireHTTPS_CABundleRedirectRefused proves the CA-bundle fetch
// of a RequireHTTPS client does not follow a redirect to plain HTTP.
// TestClose_HTTPSOnlyClosesIdle proves Close reaches the connections of a
// RequireHTTPS client: the idle one is closed, the one in use is not.
func TestClose_HTTPSOnlyClosesIdle(t *testing.T) {
	release := make(chan struct{})
	finishBusy := sync.OnceFunc(func() { close(release) })
	idleClosed := make(chan struct{})
	var idleAddr atomic.Value
	secure := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/busy" {
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush()
			<-release
			_, _ = w.Write([]byte("done"))
			return
		}
		idleAddr.Store(r.RemoteAddr)
	}))
	secure.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateClosed && idleAddr.Load() == conn.RemoteAddr().String() {
			close(idleClosed)
		}
	}
	secure.StartTLS()
	defer secure.Close()
	defer finishBusy()

	cfg := DefaultConfig()
	cfg.RequireHTTPS = true
	cfg.TrustedRoots = []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw}))}
	c := &Client{config: cfg, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	hc, err := c.createHTTPClient(secure.URL + "/directory")
	if err != nil {
		t.Fatalf("createHTTPClient: %v", err)
	}
	c.httpClient = hc

	busy, err := hc.Get(secure.URL + "/busy")
	if err != nil {
		t.Fatalf("busy request: %v", err)
	}
	defer func() { _ = busy.Body.Close() }()
	idle, err := hc.Get(secure.URL + "/idle")
	if err != nil {
		t.Fatalf("idle request: %v", err)
	}
	_, _ = io.Copy(io.Discard, idle.Body)
	_ = idle.Body.Close()

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-idleClosed:
	case <-time.After(10 * time.Second):
		t.Error("Close left the idle connection open")
	}

	finishBusy()
	body, err := io.ReadAll(busy.Body)
	if err != nil || string(body) != "done" {
		t.Errorf("the connection in use was cut: body %q, error %v", body, err)
	}
}

func TestClient_RequireHTTPS_CABundleRedirectRefused(t *testing.T) {
	var plainHits int64
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&plainHits, 1)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/ca-bundle", http.StatusFound)
	}))
	defer secure.Close()
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw}))

	cfg := DefaultConfig()
	cfg.RequireHTTPS = true
	cfg.RequestServerBundle = true
	cfg.TrustedRoots = []string{rootPEM}
	c := &Client{config: cfg, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := c.createHTTPClient(secure.URL + "/acme/directory"); err == nil {
		t.Fatal("CA bundle fetch followed a redirect to plain HTTP with RequireHTTPS")
	}
	if n := atomic.LoadInt64(&plainHits); n != 0 {
		t.Fatalf("plain-HTTP server reached %d times", n)
	}
}

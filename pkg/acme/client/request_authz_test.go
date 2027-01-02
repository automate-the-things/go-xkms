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
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	http01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/http-01"
)

const orderTestToken = "tok-1"

// orderTestServer is an ACME server with one order over one authorization
// for a.example. The authorization starts in authzStatus; accepting its
// http-01 challenge calls validate, whose result decides whether the
// authorization turns valid or invalid.
type orderTestServer struct {
	*httptest.Server
	mu       sync.Mutex
	status   string
	accepts  int
	validate func() error
}

func newOrderTestServer(t *testing.T, authzStatus string, validate func() error) *orderTestServer {
	t.Helper()
	s := &orderTestServer{status: authzStatus, validate: validate}
	certKey := renewTestKey(t)
	leaf := renewTestCert(t, certKey, "a.example")
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", time.Now().UnixNano()))
		url := s.URL
		order := map[string]any{
			"status":         "pending",
			"identifiers":    []map[string]string{{"type": "dns", "value": "a.example"}},
			"authorizations": []string{url + "/authz/1"},
			"finalize":       url + "/finalize/1",
		}
		writeJSON := func(code int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(v)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		challenge := func() map[string]string {
			return map[string]string{"type": "http-01", "url": url + "/chall/1", "token": orderTestToken, "status": s.status}
		}
		switch r.URL.Path {
		case "/directory":
			writeJSON(http.StatusOK, map[string]string{
				"newNonce": url + "/new-nonce", "newAccount": url + "/new-account", "newOrder": url + "/new-order",
			})
		case "/new-nonce":
		case "/new-account":
			w.Header().Set("Location", url+"/acct/1")
			writeJSON(http.StatusCreated, map[string]string{"status": "valid"})
		case "/new-order":
			w.Header().Set("Location", url+"/order/1")
			writeJSON(http.StatusCreated, order)
		case "/authz/1":
			writeJSON(http.StatusOK, map[string]any{
				"status":     s.status,
				"identifier": map[string]string{"type": "dns", "value": "a.example"},
				"challenges": []map[string]string{challenge()},
			})
		case "/chall/1":
			s.accepts++
			s.status = "valid"
			if s.validate != nil {
				s.mu.Unlock()
				err := s.validate()
				s.mu.Lock()
				if err != nil {
					s.status = "invalid"
				}
			}
			writeJSON(http.StatusOK, challenge())
		case "/finalize/1", "/order/1":
			order["status"] = "valid"
			order["certificate"] = url + "/cert/1"
			w.Header().Set("Location", url+"/order/1")
			writeJSON(http.StatusOK, order)
		case "/cert/1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *orderTestServer) acceptCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepts
}

func orderTestClient(t *testing.T, s *orderTestServer) (*Client, string) {
	t.Helper()
	accountKey := renewTestKey(t)
	config := DefaultConfig()
	config.DirectoryURL = s.URL + "/directory"
	config.TrustedRoots = []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))}
	client, err := NewClient(&Params{
		AccountSigner: accountKey,
		Config:        config,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Storage:       newMockStorage(),
	})
	if err != nil {
		t.Fatal(err)
	}
	thumb, err := acme.JWKThumbprint(accountKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	return client, orderTestToken + "." + thumb
}

func fetchKeyAuth(addr string) (string, error) {
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/.well-known/acme-challenge/" + orderTestToken)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

// assertStopped fails when the serve loop of the client's own responder, which
// closes the listener when it ends, still runs. It sends nothing to the
// address: another process may hold the freed port by now.
func assertStopped(t *testing.T, responder *http01.Responder) {
	t.Helper()
	select {
	case <-responder.Done():
	case <-time.After(10 * time.Second):
		t.Fatalf("the http-01 responder on %s still runs", responder.Addr())
	}
}

// pendingThenValid returns an authorization status that reads "pending" on
// the first fetch and "valid" on every later one, as a server reports an
// authorization before and after its challenge is solved.
func pendingThenValid() func() string {
	var fetches atomic.Int32
	return func() string {
		if fetches.Add(1) == 1 {
			return "pending"
		}
		return "valid"
	}
}

// TestClient_RequestCertificate_SkipsValidAuthorization: an authorization
// the server already holds as valid needs no challenge, so the client
// neither sets one up nor accepts it, and goes on to finalize.
func TestClient_RequestCertificate_SkipsValidAuthorization(t *testing.T) {
	server := newOrderTestServer(t, "valid", nil)
	client, _ := orderTestClient(t, server)
	setups := 0
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cert, err := client.RequestCertificate(ctx, &CertificateRequest{
		AuthzType: "dns", AuthzValue: "a.example", ChallengeType: "http-01",
		CSR:            renewTestCSR(t, renewTestKey(t), "a.example"),
		ChallengeSetup: func(string, string, string) error { setups++; return nil },
	})
	if err != nil {
		t.Fatalf("request with a valid authorization failed: %v", err)
	}
	if cert == nil {
		t.Fatal("no certificate")
	}
	if setups != 0 {
		t.Fatalf("challenge set up %d times for a valid authorization", setups)
	}
	if n := server.acceptCount(); n != 0 {
		t.Fatalf("challenge accepted %d times for a valid authorization", n)
	}
}

// TestClient_RequestCertificate_ServesHTTP01: given only the challenge type
// and a listen address, the client serves the http-01 key authorization
// while the server validates, and stops serving once the request returns,
// on success and on failure alike.
func TestClient_RequestCertificate_ServesHTTP01(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wantErr bool
	}{{"validated", false}, {"refused", true}} {
		t.Run(tc.name, func(t *testing.T) {
			responders := make(chan *http01.Responder, 1)
			// The handler may outlive the request, so the test reads what it
			// found only from this channel.
			type validation struct {
				responder *http01.Responder
				served    string
				err       error
			}
			validations := make(chan validation, 1)
			server := newOrderTestServer(t, "pending", func() error {
				var responder *http01.Responder
				select {
				case responder = <-responders:
				default:
					return errors.New("no http-01 responder runs")
				}
				served, err := fetchKeyAuth(responder.Addr().String())
				validations <- validation{responder, served, err}
				if err != nil {
					return err
				}
				if tc.wantErr {
					return errors.New("refused")
				}
				return nil
			})
			client, keyAuth := orderTestClient(t, server)
			client.http01Responders = responders
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, err := client.RequestCertificate(ctx, &CertificateRequest{
				AuthzType: "dns", AuthzValue: "a.example", ChallengeType: "http-01",
				CSR:        renewTestCSR(t, renewTestKey(t), "a.example"),
				HTTP01Addr: "127.0.0.1:0",
			})
			if tc.wantErr != (err != nil) {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			var got validation
			select {
			case got = <-validations:
			case <-time.After(10 * time.Second):
				t.Fatalf("the server fetched no key authorization (request error: %v)", err)
			}
			if got.err != nil || got.served != keyAuth {
				t.Fatalf("responder served %q (fetch error: %v), want the key authorization %q (request error: %v)", got.served, got.err, keyAuth, err)
			}
			if host, _, err := net.SplitHostPort(got.responder.Addr().String()); err != nil || host != "127.0.0.1" {
				t.Fatalf("responder listened on %s, want the host of HTTP01Addr", got.responder.Addr())
			}
			assertStopped(t, got.responder)
		})
	}
}

// TestClient_Comparable: callers may compare Client values, so no field may
// have a type that == refuses.
func TestClient_Comparable(t *testing.T) {
	if !reflect.TypeFor[Client]().Comparable() {
		t.Fatal("Client values do not compare")
	}
}

// TestClient_SetUpChallenge_UnreadResponders: handing over a responder never
// holds up a challenge, whether or not anybody reads the channel.
func TestClient_SetUpChallenge_UnreadResponders(t *testing.T) {
	client := &Client{http01Responders: make(chan *http01.Responder, 1)}
	done := make(chan error, 1)
	go func() {
		for range 2 {
			cleanup, err := client.setUpChallenge(&CertificateRequest{HTTP01Addr: "127.0.0.1:0"},
				&acme.Challenge{Type: "http-01", Token: orderTestToken}, orderTestToken+".thumb")
			if err != nil {
				done <- err
				return
			}
			cleanup()
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a full responder channel blocks the challenge")
	}
}

// TestClient_RequestCertificate_NoSolver: a listen address without a
// ChallengeSetup solves only http-01; any other type is refused before the
// server is asked for an order.
func TestClient_RequestCertificate_NoSolver(t *testing.T) {
	client, hits := renewTestClient(t)
	_, err := client.RequestCertificate(context.Background(), &CertificateRequest{
		AuthzType: "dns", AuthzValue: "a.example", ChallengeType: "dns-01",
		CSR:        renewTestCSR(t, renewTestKey(t), "a.example"),
		HTTP01Addr: "127.0.0.1:0",
	})
	if !errors.Is(err, ErrNoChallengeSolver) {
		t.Fatalf("err = %v, want ErrNoChallengeSolver", err)
	}
	if *hits != 0 {
		t.Fatalf("%d requests reached the server", *hits)
	}
}

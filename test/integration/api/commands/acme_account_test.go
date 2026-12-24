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

package commands

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeACMEServer serves the RFC 8555 directory, newNonce and newAccount
// resources; newAccount answers with accountLocation (relative to the server).
func fakeACMEServer(t *testing.T, accountLocation string, accountStatus int) (*httptest.Server, string, *atomic.Int32) {
	t.Helper()
	var registered atomic.Int32
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("/acme/directory", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   base + "/acme/new-nonce",
			"newAccount": base + "/acme/new-account",
			"newOrder":   base + "/acme/new-order",
		})
	})
	mux.HandleFunc("/acme/new-nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-1")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/acme/new-account", func(w http.ResponseWriter, r *http.Request) {
		registered.Add(1)
		w.Header().Set("Replay-Nonce", "nonce-2")
		if accountStatus != http.StatusCreated {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(accountStatus)
			_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:unauthorized","detail":"refused"}`))
			return
		}
		w.Header().Set("Location", base+accountLocation)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	base = srv.URL
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	return srv, caFile, &registered
}

func TestRegisterACMEAccount_ReturnsAccountID(t *testing.T) {
	srv, caFile, registered := fakeACMEServer(t, "/acme/account/42", http.StatusCreated)
	id, err := RegisterACMEAccount(context.Background(), srv.URL+"/acme/directory", caFile)
	if err != nil {
		t.Fatalf("RegisterACMEAccount: %v", err)
	}
	if id != "42" {
		t.Errorf("account ID = %q, want 42", id)
	}
	if registered.Load() != 1 {
		t.Errorf("newAccount called %d times, want 1", registered.Load())
	}
}

func TestRegisterACMEAccount_Refusals(t *testing.T) {
	t.Run("server refuses", func(t *testing.T) {
		srv, caFile, _ := fakeACMEServer(t, "", http.StatusForbidden)
		if _, err := RegisterACMEAccount(context.Background(), srv.URL+"/acme/directory", caFile); err == nil {
			t.Fatal("registration the server refused returned no error")
		}
	})
	t.Run("non-numeric account URL", func(t *testing.T) {
		srv, caFile, _ := fakeACMEServer(t, "/acme/account/abc", http.StatusCreated)
		_, err := RegisterACMEAccount(context.Background(), srv.URL+"/acme/directory", caFile)
		if err == nil || !strings.Contains(err.Error(), "not numeric") {
			t.Fatalf("err = %v, want a not-numeric error", err)
		}
	})
	t.Run("untrusted server", func(t *testing.T) {
		srv, _, registered := fakeACMEServer(t, "/acme/account/1", http.StatusCreated)
		// httptest servers share one certificate: a fresh self-signed
		// certificate is a CA that does not sign the server.
		dir := t.TempDir()
		if err := SeedAdminCertificate(dir); err != nil {
			t.Fatalf("seed certificate: %v", err)
		}
		otherCA := filepath.Join(dir, MatrixAdminCertFile)
		if _, err := RegisterACMEAccount(context.Background(), srv.URL+"/acme/directory", otherCA); err == nil {
			t.Fatal("registration on a server the CA does not sign returned no error")
		}
		if registered.Load() != 0 {
			t.Error("newAccount reached over an untrusted connection")
		}
	})
	t.Run("missing CA file", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "none.crt")
		if _, err := RegisterACMEAccount(context.Background(), "https://127.0.0.1:1/acme/directory", missing); err == nil {
			t.Fatal("missing CA file returned no error")
		}
	})
	t.Run("CA file without PEM", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad.crt")
		if err := os.WriteFile(bad, []byte("not pem"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := RegisterACMEAccount(context.Background(), "https://127.0.0.1:1/acme/directory", bad); err == nil {
			t.Fatal("CA file without PEM returned no error")
		}
	})
}

func TestACMEAccountIDFromURL(t *testing.T) {
	cases := map[string]string{
		"https://xkms-server:8555/acme/account/7":     "7",
		"https://h/acme/account/18446744073709551615": "18446744073709551615",
	}
	for in, want := range cases {
		got, err := acmeAccountIDFromURL(in)
		if err != nil || got != want {
			t.Errorf("acmeAccountIDFromURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "https://h/acme/account/", "https://h/acme/order/7", "https://h/acme/account/-1", "https://h/acme/account/7x", "://bad"} {
		if got, err := acmeAccountIDFromURL(bad); err == nil {
			t.Errorf("acmeAccountIDFromURL(%q) = %q, want an error", bad, got)
		}
	}
}

func TestRunPrepare(t *testing.T) {
	r := NewTestRunner()
	prep := func(values map[string]string, err error) CommandDefinition {
		return CommandDefinition{Name: "c", Prepare: func(context.Context, *TestRunner) (map[string]string, error) { return values, err }}
	}
	t.Run("no prepare", func(t *testing.T) {
		if msg, ok := r.runPrepare(CommandDefinition{}, map[string]string{}); !ok {
			t.Fatalf("no Prepare failed: %s", msg)
		}
	})
	t.Run("stores values", func(t *testing.T) {
		captured := map[string]string{}
		if msg, ok := r.runPrepare(prep(map[string]string{acmeAccountIDPlaceholder: "9"}, nil), captured); !ok {
			t.Fatalf("runPrepare: %s", msg)
		}
		if captured[acmeAccountIDPlaceholder] != "9" {
			t.Errorf("captured = %v", captured)
		}
	})
	for name, cmd := range map[string]CommandDefinition{
		"error":       prep(nil, errors.New("boom")),
		"no values":   prep(nil, nil),
		"empty value": prep(map[string]string{acmeAccountIDPlaceholder: ""}, nil),
	} {
		t.Run(name, func(t *testing.T) {
			captured := map[string]string{}
			msg, ok := r.runPrepare(cmd, captured)
			if ok || !strings.HasPrefix(msg, "setup: ") {
				t.Errorf("runPrepare ok=%v msg=%q, want a setup failure", ok, msg)
			}
			if _, set := captured[acmeAccountIDPlaceholder]; set {
				t.Error("a failed prepare stored a value")
			}
		})
	}
}

// TestMatrix_ACMEAccountChain: account get registers the account it names
// and runs before disable, which sets up through it; both name the
// registered account, never a fixed ID.
func TestMatrix_ACMEAccountChain(t *testing.T) {
	pos := map[string]int{}
	defs := map[string]CommandDefinition{}
	for i, cmd := range AllCommands() {
		pos[cmd.Name] = i
		defs[cmd.Name] = cmd
	}
	get, disable := defs["acme-account-get"], defs["acme-account-disable"]
	if get.Prepare == nil {
		t.Error("acme-account-get has no Prepare step registering its account")
	}
	if strings.Join(disable.SetupSteps, ",") != "acme-account-get" {
		t.Errorf("acme-account-disable SetupSteps = %v, want [acme-account-get]", disable.SetupSteps)
	}
	if pos["acme-account-disable"] <= pos["acme-account-get"] {
		t.Error("acme-account-disable runs before acme-account-get")
	}
	for _, def := range []CommandDefinition{get, disable} {
		found := false
		for _, arg := range def.RequiredArgs {
			if arg.IsPositional && arg.Value == acmeAccountIDPlaceholder {
				found = true
			}
		}
		if !found {
			t.Errorf("%s does not name the registered account (%s)", def.Name, acmeAccountIDPlaceholder)
		}
	}
}

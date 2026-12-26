package client

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rolloverFakeServer answers the requests of an account key rollover and
// records the finalize posts sent beside it.
type rolloverFakeServer struct {
	*httptest.Server

	mu        sync.Mutex
	finalizes [][]byte
}

func newRolloverFakeServer(t *testing.T) *rolloverFakeServer {
	t.Helper()
	s := &rolloverFakeServer{}
	mux := http.NewServeMux()
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce")
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	mux.HandleFunc("/directory", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   s.URL + "/new-nonce",
			"newAccount": s.URL + "/new-account",
			"newOrder":   s.URL + "/new-order",
			"keyChange":  s.URL + "/key-change",
		})
	})
	mux.HandleFunc("/new-nonce", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/new-account", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", s.URL+"/account/1")
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	mux.HandleFunc("/key-change", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	mux.HandleFunc("/finalize", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.finalizes = append(s.finalizes, body)
		s.mu.Unlock()
	})
	return s
}

// rolloverKeys returns n fresh account keys.
func rolloverKeys(t *testing.T, n int) []crypto.Signer {
	t.Helper()
	keys := make([]crypto.Signer, 0, n)
	for range n {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		keys = append(keys, key)
	}
	return keys
}

// TestClient_FinalizeBesideAccountKeyRollover posts endorsement finalizes and
// reads the account signer while the account key is rolled over. Under -race
// a read of the signer outside the client's mutex fails the test; each post
// is signed by one of the account's keys.
func TestClient_FinalizeBesideAccountKeyRollover(t *testing.T) {
	const rounds = 25
	server := newRolloverFakeServer(t)
	client := createTestARIClientSimple(t, server.URL+"/directory")
	newKeys := rolloverKeys(t, rounds)
	accountKeys := append([]crypto.Signer{client.AccountSigner()}, newKeys...)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rolled := make(chan error, 1)
	go func() {
		for _, key := range newKeys {
			if err := client.AccountKeyRollover(ctx, key); err != nil {
				rolled <- err
				return
			}
		}
		rolled <- nil
	}()
	for range rounds {
		_, err := client.postFinalize(ctx, server.URL+"/finalize", "kid", "nonce", []byte(`{}`))
		require.NoError(t, err)
		assert.Contains(t, accountKeys, client.AccountSigner())
	}
	require.NoError(t, <-rolled)
	assert.Equal(t, newKeys[rounds-1], client.AccountSigner())

	server.mu.Lock()
	defer server.mu.Unlock()
	require.Len(t, server.finalizes, rounds)
	for i, body := range server.finalizes {
		jws, err := jose.ParseSignedJSON(string(body), []jose.SignatureAlgorithm{jose.ES256})
		require.NoError(t, err)
		verified := false
		for _, key := range accountKeys {
			if _, err := jws.Verify(key.Public()); err == nil {
				verified = true
				break
			}
		}
		assert.True(t, verified, "finalize %d verifies under no account key", i)
	}
}

// TestRequestEndorsementKeyCertificate_CSRBesideKeySwap runs an endorsement
// enrollment while the account signer is replaced under the client's mutex,
// as AccountKeyRollover replaces it. Under -race an unsynchronized read of
// the signer for the CSR fails the test; the CSR is signed by the key it
// names, which is one of the account's.
func TestRequestEndorsementKeyCertificate_CSRBesideKeySwap(t *testing.T) {
	server := newEndorseFakeServer(t)
	client := createTestARIClientSimple(t, server.DirectoryURL())
	keys := append(rolloverKeys(t, 1), client.AccountSigner())

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			case <-time.After(50 * time.Microsecond):
			}
			client.mutex.Lock()
			client.accountSigner = keys[i%len(keys)]
			client.mutex.Unlock()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := client.RequestEndorsementKeyCertificate(ctx, endorseTestConfig(endorseTestEK(t), ""))
	close(done)
	wg.Wait()
	require.NoError(t, err)

	_, body := server.recorded()
	csrDER, err := base64.RawURLEncoding.DecodeString(jwsPayload(body)["csr"])
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	assert.Contains(t, []crypto.PublicKey{keys[0].Public(), keys[1].Public()}, csr.PublicKey)
}

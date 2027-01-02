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

//go:build vault

package vault

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSigner_PSSSaltLength checks that Transit is asked for the RSA-PSS salt
// length of the request, so that the signature verifies with that length, and
// that a length the key has no room for is refused with
// backend.ErrInvalidAlgorithm before a request is sent.
func TestSigner_PSSSaltLength(t *testing.T) {
	double := &transitDouble{keys: make(map[string]*transitKey)}
	var signCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/sign/") {
			signCalls.Add(1)
		}
		double.serveHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	b := newVaultSignerBackend(t, server.URL)

	attrs := &types.KeyAttributes{
		CN:            "pss-salt",
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_VAULT,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
	_, err := b.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	signer, err := b.Signer(context.Background(), attrs)
	require.NoError(t, err)
	pub, ok := signer.Public().(*rsa.PublicKey)
	require.True(t, ok)

	digest := sha256.Sum256([]byte("message"))
	// A 2048-bit modulus encodes 256 bytes: the hash, the salt and two more.
	const longest = 256 - sha256.Size - 2
	for requested, made := range map[int]int{
		rsa.PSSSaltLengthEqualsHash: sha256.Size,
		rsa.PSSSaltLengthAuto:       longest,
		sha256.Size:                 sha256.Size,
		20:                          20,
		longest:                     longest,
	} {
		sig, err := signer.Sign(rand.Reader, digest[:], &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: requested})
		require.NoError(t, err, "salt length %d", requested)
		require.NoError(t, rsa.VerifyPSS(pub, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: made}), "salt length %d", requested)
	}

	signCalls.Store(0)
	for _, length := range []int{-2, longest + 1} {
		_, err := signer.Sign(rand.Reader, digest[:], &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: length})
		require.ErrorIs(t, err, backend.ErrInvalidAlgorithm, "salt length %d", length)
	}
	require.Zero(t, signCalls.Load(), "a refused salt length must not reach Vault")
}

// TestSigner_HonoursRequestedHash signs through the SSH signer bridge with
// each RSA SSH algorithm and checks that the hash named in the Transit sign
// path is the one the caller asked for (crypto.SignerOpts), not the key's
// default, and that the signature verifies. A hash Transit cannot sign with
// (SHA-1 for ssh-rsa) is refused with backend.ErrInvalidAlgorithm.
func TestSigner_HonoursRequestedHash(t *testing.T) {
	double := &transitDouble{keys: make(map[string]*transitKey)}
	var mu sync.Mutex
	var signHashes []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/sign/") {
			mu.Lock()
			signHashes = append(signHashes, path.Base(r.URL.Path))
			mu.Unlock()
		}
		double.serveHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	b, err := NewBackend(&Config{
		Address:     server.URL,
		Token:       "test-token",
		TransitPath: "transit",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })

	attrs := &types.KeyAttributes{
		CN:            "ssh-rsa-hash",
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_VAULT,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
	_, err = b.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	cs, err := b.Signer(context.Background(), attrs)
	require.NoError(t, err)
	sshSigner, err := gossh.NewSignerFromSigner(cs)
	require.NoError(t, err)
	as, ok := sshSigner.(gossh.AlgorithmSigner)
	require.True(t, ok)

	data := []byte("ssh session data")
	for algorithm, wantHash := range map[string]string{
		gossh.KeyAlgoRSASHA256: "sha2-256",
		gossh.KeyAlgoRSASHA512: "sha2-512",
	} {
		mu.Lock()
		signHashes = nil
		mu.Unlock()
		sig, err := as.SignWithAlgorithm(rand.Reader, data, algorithm)
		require.NoError(t, err, algorithm)
		require.Equal(t, algorithm, sig.Format)
		require.NoError(t, sshSigner.PublicKey().Verify(data, sig), algorithm)
		mu.Lock()
		require.Equal(t, []string{wantHash}, signHashes, algorithm)
		mu.Unlock()
	}

	// The backend guard itself, on a SHA-1 digest: the x/crypto ssh-rsa path
	// would hash SHA-1 first, which GODEBUG=fips140=only refuses before
	// Sign runs (the SDK's FIPS test covers that refusal).
	mu.Lock()
	signHashes = nil
	mu.Unlock()
	_, err = cs.Sign(rand.Reader, make([]byte, crypto.SHA1.Size()), crypto.SHA1)
	require.ErrorIs(t, err, backend.ErrInvalidAlgorithm)
	mu.Lock()
	require.Empty(t, signHashes, "a refused hash must not reach Vault")
	mu.Unlock()
}

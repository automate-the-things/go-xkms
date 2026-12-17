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

package ca

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// barrierMissKeyStore holds every caller's first Signer lookup until all
// callers have reached it (or the barrier times out), so the lookups of
// several get-or-generate callers overlap.
type barrierMissKeyStore struct {
	xkms.Backend

	callers int
	timeout time.Duration

	mu      sync.Mutex
	seen    map[string]bool
	waiting int
	release chan struct{}
}

func (s *barrierMissKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if !strings.HasPrefix(attrs.CN, concurrentNamePrefix) {
		// The CA's own key, and anything else not under test.
		return s.Backend.Signer(ctx, attrs)
	}
	s.mu.Lock()
	first := !s.seen[attrs.CN]
	if first {
		s.seen[attrs.CN] = true
		s.waiting++
		if s.waiting == s.callers {
			close(s.release)
		}
	}
	s.mu.Unlock()
	if !first {
		return s.Backend.Signer(ctx, attrs)
	}
	select {
	case <-s.release:
	case <-time.After(s.timeout):
	}
	return nil, backend.ErrKeyNotFound
}

// concurrentNamePrefix prefixes the names whose key lookups the barrier holds.
const concurrentNamePrefix = "concurrent-"

// TestIssueCertificateWithProfile_ConcurrentNamesDoNotBlockEachOther proves
// concurrent issuances for different names never wait on one another: each
// issuance takes its name's issuance lock and then reaches its key lookup,
// and the barrier there releases only once every name has reached it. One
// lock shared by all names would let a single issuance reach the lookup at
// a time, and the barrier would never release.
func TestIssueCertificateWithProfile_ConcurrentNamesDoNotBlockEachOther(t *testing.T) {
	t.Parallel()
	const callers = 4
	ca := setupTestCA(t)
	store := &barrierMissKeyStore{
		Backend: ca.keyStore,
		callers: callers,
		timeout: 3 * time.Second,
		seen:    map[string]bool{},
		release: make(chan struct{}),
	}
	ca.keyStore = store

	done := make(chan error, callers)
	start := time.Now()
	for i := range callers {
		go func() {
			cn := fmt.Sprintf("%s%d.example.com", concurrentNamePrefix, i)
			req := &CertificateRequest{
				TenantID: testTenant,
				Subject:  Subject{CommonName: cn},
				Valid:    365,
				KeyAttributes: &types.KeyAttributes{
					CN:            cn,
					StoreType:     types.StoreSoftware,
					KeyType:       types.KeyTypeTLS,
					KeyAlgorithm:  x509.ECDSA,
					ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
				},
			}
			_, err := ca.IssueCertificateWithProfile(context.Background(), req, "")
			done <- err
		}()
	}
	deadline := time.After(20 * time.Second)
	for range callers {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-deadline:
			t.Fatal("issuances for different names blocked each other")
		}
	}
	select {
	case <-store.release:
	default:
		t.Fatal("issuances for different names were serialized: their key lookups never overlapped")
	}
	require.Less(t, time.Since(start), 3*time.Second, "callers waited for the barrier timeout")
}

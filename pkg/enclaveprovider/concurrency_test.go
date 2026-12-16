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

package enclaveprovider

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// overlapSealer wraps a sealer that is not safe for concurrent use and
// records whether two calls into it ever overlapped.
type overlapSealer struct {
	types.Sealer
	inFlight atomic.Int32
	overlap  atomic.Bool
}

func (s *overlapSealer) enter() func() {
	if s.inFlight.Add(1) > 1 {
		s.overlap.Store(true)
	}
	// Widen the window so overlapping callers are seen reliably.
	time.Sleep(time.Millisecond)
	return func() { s.inFlight.Add(-1) }
}

func (s *overlapSealer) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	defer s.enter()()
	return s.Sealer.Seal(ctx, data, opts)
}

func (s *overlapSealer) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	defer s.enter()()
	return s.Sealer.Unseal(ctx, sealed, opts)
}

func TestKeyProtector_SerialisesSealerCalls(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := &overlapSealer{Sealer: sb}
	p, err := NewKeyProtector(s, attrs)
	require.NoError(t, err)

	var wg sync.WaitGroup
	errc := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := make([]byte, enclave.RootKeyBytes)
			for i := range key {
				key[i] = byte(i)
			}
			blob, err := p.Protect(context.Background(), key)
			if err != nil {
				errc <- err
				return
			}
			dst := make([]byte, enclave.RootKeyBytes)
			if err := p.Unprotect(context.Background(), blob, dst); err != nil {
				errc <- err
			}
		}()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		require.NoError(t, err)
	}
	require.False(t, s.overlap.Load(), "calls into the sealer overlapped")
}

func TestRootUnsealer_SerialisesSealerCalls(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := &overlapSealer{Sealer: sb}
	sealedRoot, err := ProvisionRoot(context.Background(), s, attrs)
	require.NoError(t, err)
	u, err := NewRootUnsealer(s, attrs, sealedRoot)
	require.NoError(t, err)

	var wg sync.WaitGroup
	errc := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dst := make([]byte, enclave.RootKeyBytes)
			if err := u.UnsealRoot(context.Background(), dst); err != nil {
				errc <- err
			}
		}()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		require.NoError(t, err)
	}
	require.False(t, s.overlap.Load(), "calls into the sealer overlapped")
}

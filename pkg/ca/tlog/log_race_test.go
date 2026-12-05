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

//go:build qrdb_vlog

package tlog

import (
	"context"
	"math/big"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/require"
)

// signRaceClient makes the first VlogSignHead lose a race: another signer
// checkpoints the current size, an append advances the tree, and only then
// does the original request fail with go-qrdb's checkpoint conflict.
type signRaceClient struct {
	transport.VlogClient
	once    sync.Once
	advance func(ctx context.Context) error
}

func (c *signRaceClient) VlogSignHead(ctx context.Context, req *vlogwire.LogRequest) (*vlogwire.SignHeadResult, error) {
	var (
		raced bool
		err   error
	)
	c.once.Do(func() {
		raced = true
		if _, err = c.VlogClient.VlogSignHead(ctx, req); err != nil {
			return
		}
		// Signing the same size again is the conflict the losing reader sees.
		if _, err = c.VlogClient.VlogSignHead(ctx, req); err == nil {
			return
		}
		conflict := err
		if err = c.advance(ctx); err != nil {
			return
		}
		err = conflict
	})
	if raced {
		return nil, err
	}
	return c.VlogClient.VlogSignHead(ctx, req)
}

func TestSignedTreeHead_ConflictAfterTheLogAdvances(t *testing.T) {
	signer := newEd25519(t)
	p := newProvider(t, signer)
	inner, ctx := newVlogClient(t, p)
	writer, err := Create(ctx, inner, Config{Name: "certs", Origin: testOrigin}, p)
	require.NoError(t, err)
	_, err = writer.AppendRevoked(ctx, Revoked{Serial: big.NewInt(9), Reason: 0})
	require.NoError(t, err)

	client := &signRaceClient{VlogClient: inner, advance: func(ctx context.Context) error {
		_, err := writer.AppendRevoked(ctx, Revoked{Serial: big.NewInt(10), Reason: 0})
		return err
	}}
	reader, err := Open(client, Config{Name: "certs", Origin: testOrigin}, writer.verifier)
	require.NoError(t, err)

	head, err := reader.SignedTreeHead(ctx)
	require.NoError(t, err, "a checkpoint conflict while the log advances is retried")
	c, err := reader.VerifyCheckpoint(head.Note)
	require.NoError(t, err)
	require.Equal(t, uint64(2), c.Size)
}

// missingHeadBarrier holds each of the first n VlogHead reads until all n
// have read, so every opener sees the log missing before any creates it.
type missingHeadBarrier struct {
	transport.VlogClient
	mu      sync.Mutex
	pending int
	read    sync.WaitGroup
}

func newMissingHeadBarrier(inner transport.VlogClient, n int) *missingHeadBarrier {
	b := &missingHeadBarrier{VlogClient: inner, pending: n}
	b.read.Add(n)
	return b
}

func (b *missingHeadBarrier) VlogHead(ctx context.Context, req *vlogwire.LogRequest) (*vlogwire.Head, error) {
	b.mu.Lock()
	held := b.pending > 0
	if held {
		b.pending--
	}
	b.mu.Unlock()
	h, err := b.VlogClient.VlogHead(ctx, req)
	if held {
		b.read.Done()
		b.read.Wait()
	}
	return h, err
}

func TestOpenOrCreate_ConcurrentFirstOpens(t *testing.T) {
	signer := newEd25519(t)
	p := newProvider(t, signer)
	inner, ctx := newVlogClient(t, p)
	const openers = 2
	client := newMissingHeadBarrier(inner, openers)
	cfg := Config{Name: "certs", Origin: testOrigin}

	logs := make([]*Log, openers)
	failures := make([]error, openers)
	var wg sync.WaitGroup
	for i := range openers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			logs[i], failures[i] = OpenOrCreate(ctx, client, cfg, p)
		}()
	}
	wg.Wait()
	for i := range openers {
		require.NoError(t, failures[i], "opener %d", i)
	}
	_, err := logs[0].AppendRevoked(ctx, Revoked{Serial: big.NewInt(9), Reason: 0})
	require.NoError(t, err)
	head, err := logs[1].SignedTreeHead(ctx)
	require.NoError(t, err)
	require.Equal(t, uint64(1), head.Checkpoint.Size)
}

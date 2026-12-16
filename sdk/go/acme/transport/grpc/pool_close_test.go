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

package grpc

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// heldRequest is an admin request body whose encoding waits for release. Sent
// as a CreateTenantUser request, whose fields the transport renames before the
// call, it parks the request after it has leased a pooled connection and
// before it reaches the wire, so Close lands while the request is in flight.
// entered records that the encoding began, which is after the lease.
type heldRequest struct {
	release <-chan struct{}
	entered *atomic.Bool
}

func (h heldRequest) MarshalJSON() ([]byte, error) {
	h.entered.Store(true)
	<-h.release
	return []byte("{}"), nil
}

// TestAdminRequest_CloseDuringPooledRequest closes a pooled transport while an
// admin request holds a leased connection. Run with -race: the request must
// read the pool only under the transport lock, because Close clears it.
//
// The request is given time to lease its connection by sleeping, not by a
// signal back to the test: a signal would order the request's reads before
// Close and hide an unlocked read from the race detector. That the request
// did lease a connection (and so did not fail on a closed transport before
// leasing one) is asserted from heldRequest.entered once it has returned.
func TestAdminRequest_CloseDuringPooledRequest(t *testing.T) {
	tr := serveAdminServer(t, statusAdmin{}, transport.Config{PoolEnabled: true})

	release := make(chan struct{})
	done := make(chan struct{})
	var entered atomic.Bool
	go func() {
		defer close(done)
		_, _ = tr.Request(context.Background(), "admin.user", "create", heldRequest{release: release, entered: &entered})
	}()

	time.Sleep(200 * time.Millisecond)
	require.NoError(t, tr.Close())
	close(release)

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the in-flight request did not return after Close")
	}
	require.True(t, entered.Load(), "the request never leased a connection: Close won the race, so no in-flight release was exercised")
}

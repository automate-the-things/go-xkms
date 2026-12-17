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
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// heldRequest is an admin request body whose encoding waits for release. Sent
// as a CreateTenantUser request, whose fields the transport renames before the
// call, it parks the request after it has leased a pooled connection and
// before it reaches the wire, so Close lands while the request is in flight.
// entered is closed when the encoding begins, which is after the lease.
type heldRequest struct {
	release <-chan struct{}
	entered chan<- struct{}
	once    *sync.Once
}

func (h heldRequest) MarshalJSON() ([]byte, error) {
	h.once.Do(func() { close(h.entered) })
	<-h.release
	return []byte("{}"), nil
}

// TestAdminRequest_CloseDuringPooledRequest closes a pooled transport while an
// admin request holds a leased connection. Run with -race: the request must
// read the pool only under the transport lock, because Close clears it.
//
// The test waits on the request's lease (entered) instead of sleeping, then
// lets the request go on (release) while Close runs on its own goroutine: the
// request's release of its connection and Close's clearing of the pool are
// left unordered, so an unlocked read of the pool is still a race the
// detector reports.
func TestAdminRequest_CloseDuringPooledRequest(t *testing.T) {
	tr := serveAdminServer(t, statusAdmin{}, transport.Config{PoolEnabled: true})

	release := make(chan struct{})
	entered := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = tr.Request(context.Background(), "admin.user", "create",
			heldRequest{release: release, entered: entered, once: &sync.Once{}})
	}()

	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the request never leased a connection")
	}
	closed := make(chan error, 1)
	go func() { closed <- tr.Close() }()
	close(release)

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the in-flight request did not return after Close")
	}
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return")
	}
}

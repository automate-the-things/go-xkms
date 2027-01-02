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

package server

import (
	"context"
	"sync"

	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/preseal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// heldTPM is the TPM connection this server owns, whichever part of it opened
// the TPM: the node seal, the platform store or the tpm2 key backend. A cloud
// seal reads its credential from the pre-barrier store while the server runs,
// and a second open of a TPM in use hangs or is refused, so such a read goes
// over this connection. mu is held for a whole open and for a whole read: no
// two parts open the TPM at once, and no connection closes under a read.
type heldTPM struct {
	mu      sync.Mutex
	backend *tpm2backend.Backend
}

// open runs open and holds the connection it returns.
func (h *heldTPM) open(open func() (*tpm2backend.Backend, error)) (*tpm2backend.Backend, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	backend, err := open()
	if err == nil && h.backend == nil {
		h.backend = backend
	}
	return backend, err
}

// hold holds sealer's connection when sealer is a TPM.
func (h *heldTPM) hold(sealer types.Sealer) {
	if backend, ok := sealer.(*tpm2backend.Backend); ok {
		_, _ = h.open(func() (*tpm2backend.Backend, error) { return backend, nil })
	}
}

// release lets go of provider's connection, which the caller closes next. It
// waits for a read in progress and does nothing for any other provider.
func (h *heldTPM) release(provider any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if backend, ok := provider.(*tpm2backend.Backend); ok && backend == h.backend {
		h.backend = nil
	}
}

// readPresealed releases the secret sealed under name from the pre-barrier
// store, over the TPM connection the server holds, else over one it opens and
// closes itself.
func (s *Server) readPresealed(ctx context.Context, name string) ([]byte, error) {
	s.heldTPM.mu.Lock()
	defer s.heldTPM.mu.Unlock()
	var (
		store      *preseal.Store
		closeStore func() error
	)
	if held := s.heldTPM.backend; held != nil {
		dir, err := embeddednode.ResolvePresealDir(s.config)
		if err != nil {
			return nil, err
		}
		store, err = preseal.Open(held.TPM(), dir, s.logger)
		if err != nil {
			return nil, err
		}
		closeStore = store.Close
	} else {
		var err error
		store, closeStore, err = embeddednode.OpenPreseal(s.config, s.logger)
		if err != nil {
			return nil, err
		}
	}
	secret, err := store.Get(ctx, name)
	if closeErr := closeStore(); closeErr != nil {
		s.logger.Warn("closing the pre-barrier secret store failed", "error", closeErr)
	}
	return secret, err
}

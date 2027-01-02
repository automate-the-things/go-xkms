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
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"

	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/preseal"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// errHeldTPMClosed refuses an open of the TPM, and a read of the pre-barrier
// store, once this server closed its TPM connection.
var errHeldTPMClosed = errors.New("server: the TPM is closed: the server is stopping")

// heldTPM is the TPM connection this server owns, whichever part of it opened
// the TPM: the node seal, the platform store or the tpm2 key backend. A cloud
// seal reads its credential from the pre-barrier store while the server runs,
// and a second open of a TPM in use hangs or is refused, so such a read goes
// over this connection. mu is held for a whole open, a whole read and a whole
// close: no two parts open the TPM at once, no connection closes under a
// read, and no read finds the connection gone while the TPM is still open.
type heldTPM struct {
	mu sync.Mutex

	// backend is stored under mu. holds loads it without mu, so a shutdown
	// does not wait there for a read.
	backend atomic.Pointer[tpm2backend.Backend]

	// closed is set under mu, once and for good.
	closed bool
}

// open runs open and holds the connection it returns.
func (h *heldTPM) open(open func() (*tpm2backend.Backend, error)) (*tpm2backend.Backend, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errHeldTPMClosed
	}
	backend, err := open()
	if err == nil && h.backend.Load() == nil {
		h.backend.Store(backend)
	}
	return backend, err
}

// hold holds sealer's connection when sealer is a TPM.
func (h *heldTPM) hold(sealer types.Sealer) {
	if backend, ok := sealer.(*tpm2backend.Backend); ok {
		_, _ = h.open(func() (*tpm2backend.Backend, error) { return backend, nil })
	}
}

// holds reports whether provider's connection is the held one.
func (h *heldTPM) holds(provider any) bool {
	backend, ok := provider.(*tpm2backend.Backend)
	return ok && backend != nil && backend == h.backend.Load()
}

// close runs closeProvider, which closes provider. When provider's connection
// is the held one, it waits for a read in progress, and every later read and
// open is refused.
func (h *heldTPM) close(provider any, closeProvider func() error) error {
	h.mu.Lock()
	if !h.holds(provider) {
		// Closing another provider can wait for one of its requests, which
		// can wait for a read.
		h.mu.Unlock()
		return closeProvider()
	}
	defer h.mu.Unlock()
	h.backend.Store(nil)
	h.closed = true
	return closeProvider()
}

// refuse refuses every later read and open. It waits for a read in progress.
func (h *heldTPM) refuse() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
}

// presealReader reads the pre-barrier store for the cloud seals of one
// server, for as long as they run. It keeps the logger the server started with
// and its own copy of the settings a read needs: a reload, or a caller that
// changes the configuration it passed in, leaves a seal that runs on the store
// it started on.
type presealReader struct {
	held   *heldTPM
	cfg    *config.Config
	logger *slog.Logger
}

// presealReader returns the reader of the pre-barrier store the current
// configuration names. Only the start of the server calls it.
func (s *Server) presealReader() *presealReader {
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Path: s.config.Datastore.Path},
		Barrier:   config.BarrierConfig{Strategy: s.config.Barrier.Strategy},
	}
	if tpm := s.config.Backends.TPM2; tpm != nil {
		cfg.Backends.TPM2 = &config.TPM2Config{
			DevicePath:    tpm.DevicePath,
			UseSimulator:  tpm.UseSimulator,
			SimulatorHost: tpm.SimulatorHost,
			SimulatorPort: tpm.SimulatorPort,
			SRKHandle:     tpm.SRKHandle,
			PlatformPCRSelection: tpm2.PlatformPCRSelection{
				PlatformPCRs:    slices.Clone(tpm.PlatformPCRs),
				PlatformPCRBank: tpm.PlatformPCRBank,
			},
		}
	}
	return &presealReader{held: &s.heldTPM, cfg: cfg, logger: s.logger}
}

// read releases the secret sealed under name, over the TPM connection the
// server holds, else over one it opens and closes itself.
func (r *presealReader) read(ctx context.Context, name string) ([]byte, error) {
	r.held.mu.Lock()
	defer r.held.mu.Unlock()
	if r.held.closed {
		return nil, errHeldTPMClosed
	}
	secrets, closeSecrets, err := r.open()
	if err != nil {
		return nil, err
	}
	secret, err := secrets.Get(ctx, name)
	if closeErr := closeSecrets(); closeErr != nil {
		r.logger.Warn("closing the pre-barrier secret store failed", "error", closeErr)
	}
	return secret, err
}

// RetrieveCredentialBuffer implements cloudidentity.CredentialReader.
func (r *presealReader) RetrieveCredentialBuffer(ctx context.Context, name string) (*secure.Buffer, error) {
	secret, err := r.read(ctx, name)
	defer secure.Wipe(secret)
	if err != nil {
		return nil, err
	}
	return secure.NewBufferFromBytes(secret)
}

// open opens the pre-barrier store. The returned func closes what open
// opened, and never the held connection. The caller holds r.held.mu.
func (r *presealReader) open() (*preseal.Store, func() error, error) {
	held := r.held.backend.Load()
	if held == nil {
		return embeddednode.OpenPreseal(r.cfg, r.logger)
	}
	dir, err := embeddednode.ResolvePresealDir(r.cfg)
	if err != nil {
		return nil, nil, err
	}
	keyDir, err := embeddednode.ResolveTPM2KeyDir(r.cfg)
	if err != nil {
		return nil, nil, err
	}
	keys, closeKeys, err := openPresealKeys(keyDir, r.logger)
	if err != nil {
		return nil, nil, err
	}
	secrets, err := preseal.Open(&presealTPM{TPM: held.TPM(), keys: keys}, dir, r.logger)
	if err != nil {
		return nil, nil, errors.Join(err, closeKeys())
	}
	return secrets, func() error { return errors.Join(secrets.Close(), closeKeys()) }, nil
}

// openPresealKeys opens the TPM key store of the pre-barrier store, the one
// embeddednode.OpenPreseal seals with, under the directory lock its writers
// take. Tests replace it to hold a read.
var openPresealKeys = func(dir string, logger *slog.Logger) (store.KeyBackend, func() error, error) {
	files, err := store.NewStorageFactory(logger, dir)
	if err != nil {
		return nil, nil, err
	}
	return files.KeyBackend(), files.Close, nil
}

// presealTPM is a TPM that looks up key records in keys, not in the key store
// its connection was opened with. The tpm2 key backend's store is in the
// datastore, behind the barrier a cloud seal's credential opens.
type presealTPM struct {
	preseal.TPM
	keys store.KeyBackend
}

// PlatformSRKAttributes implements preseal.TPM. It returns a copy without the
// PIN a user verified on the connection: a parent with a PIN is authorized with
// a policy record of the connection's own key store, one without with the
// platform measurements, as when the secret was sealed.
func (t *presealTPM) PlatformSRKAttributes() (*types.KeyAttributes, error) {
	attrs, err := t.TPM.PlatformSRKAttributes()
	if err != nil || attrs == nil || attrs.TPMPolicy != types.TPMPolicyPlatform {
		return attrs, err
	}
	srk := *attrs
	srk.Password = nil
	if attrs.TPMAttributes != nil {
		own := *attrs.TPMAttributes
		srk.TPMAttributes = &own
	}
	return &srk, nil
}

// Unseal implements types.Sealer.
func (t *presealTPM) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	var own types.UnsealOptions
	if opts != nil {
		own = *opts
	}
	own.Backend = t.keys
	return t.TPM.Unseal(ctx, sealed, &own)
}

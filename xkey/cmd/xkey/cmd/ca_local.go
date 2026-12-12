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

package cmd

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"

	"github.com/spf13/cobra"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// ErrCALocalOpenFailed is returned when the local trusted-CA store cannot be opened.
var ErrCALocalOpenFailed = errors.New("ca: opening the local CA store failed")

// ErrCALocalNoBarrier is returned when local mode is asked for but no
// barrier is initialised: the CA root key is never kept unencrypted.
var ErrCALocalNoBarrier = errors.New("ca: local mode needs an initialised barrier (run \"xkey barrier init\")")

// ErrCALocalBarrierSealed is returned when the barrier that holds the
// local CA root key will not unseal.
var ErrCALocalBarrierSealed = errors.New("ca: the barrier holding the local CA is sealed")

// localCACommonName is the subject common name of the local root CA.
const localCACommonName = "xKey Local CA"

// localCAEmbeddedKeysPrefix is where, behind the barrier, the embedded
// service keeps its own key material.
const localCAEmbeddedKeysPrefix = "ca/embedded/keys/"

// localCAEmbeddedDir, under the xkey data directory, holds only the
// embedded service's non-secret state (certificates, attestation data).
const localCAEmbeddedDir = "ca-embedded"

// openLocalCA serves the local trusted CA from store, the barrier backend
// that holds the root key; dir keeps only non-secret embedded-service
// state. The returned func closes the store.
func openLocalCA(ctx context.Context, store xkms.StorageBackend, dir string) (transport.Client, func() error, error) {
	fail := func(cause error) (transport.Client, func() error, error) {
		return nil, nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: errors.Join(cause, store.Close())}
	}

	root, err := xkms.NewLocalTrustedCA(ctx, store, localCACommonName)
	if err != nil {
		return fail(err)
	}
	// The embedded service's own key material sits behind the barrier too.
	keyStorage, err := xkms.NewStoragePrefixBackend(store, localCAEmbeddedKeysPrefix)
	if err != nil {
		return fail(err)
	}
	svc, err := xkms.NewEmbeddedService(xkms.EmbeddedServiceConfig{
		KeyDir:     dir,
		KeyStorage: keyStorage,
		CA:         root,
	})
	if err != nil {
		return fail(err)
	}
	client, err := xkms.NewEmbedded(svc)
	if err != nil {
		xkms.Reset()
		return fail(err)
	}
	closeStore := func() error {
		xkms.Reset()
		return store.Close()
	}
	return client, closeStore, nil
}

// caLocalMode reports whether the CA commands use the local store.
func caLocalMode(cmd *cobra.Command) bool {
	// Local mode is only chosen by the --local flag on a real command.
	if cmd == nil {
		return false
	}
	local, err := cmd.Flags().GetBool("local")
	return err == nil && local
}

// localCAClient closes the local store together with the client.
type localCAClient struct {
	transport.Client
	closeStore func() error
}

// Close closes the client and then the local store.
func (c *localCAClient) Close() error {
	return errors.Join(c.Client.Close(), c.closeStore())
}

// connectLocalCA opens the local CA through the xkey barrier, refusing when
// no barrier is initialised or it will not unseal.
func connectLocalCA(cmd *cobra.Command) (transport.Client, error) {
	dataDir, err := resolveDataDir("")
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: err}
	}
	// The CA root private key is kept only behind the barrier: with no
	// barrier there is nowhere to keep it sealed, so local mode refuses.
	if !barrierRootKeyExists(dataDir) {
		return nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: ErrCALocalNoBarrier}
	}
	store, _, err := resolveSecretStoreBackend(cmd, dataDir, "CA", slog.Default())
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: errors.Join(ErrCALocalBarrierSealed, err)}
	}
	if store == nil {
		return nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: ErrCALocalNoBarrier}
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	client, closeStore, err := openLocalCA(ctx, store, filepath.Join(dataDir, localCAEmbeddedDir))
	if err != nil {
		return nil, err
	}
	return &localCAClient{Client: client, closeStore: closeStore}, nil
}

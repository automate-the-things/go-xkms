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
	"path/filepath"

	"github.com/spf13/cobra"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// ErrCALocalOpenFailed is returned when the local trusted-CA store cannot be opened.
var ErrCALocalOpenFailed = errors.New("ca: opening the local CA store failed")

// localCACommonName is the subject common name of the local root CA.
const localCACommonName = "xKey Local CA"

// openLocalCA opens the embedded trusted-CA store rooted at dir; the returned func closes it.
func openLocalCA(ctx context.Context, dir string) (transport.Client, func() error, error) {
	store, err := openEngineStore(dir)
	if err != nil {
		return nil, nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: err}
	}
	fail := func(cause error) (transport.Client, func() error, error) {
		return nil, nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: errors.Join(cause, store.Close())}
	}

	root, err := xkms.NewLocalTrustedCA(ctx, store, localCACommonName)
	if err != nil {
		return fail(err)
	}
	svc, err := xkms.NewEmbeddedService(xkms.EmbeddedServiceConfig{
		KeyDir: filepath.Join(dir, "embedded"),
		CA:     root,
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

// connectLocalCA opens the local CA in the xkey data directory.
func connectLocalCA(cmd *cobra.Command) (transport.Client, error) {
	dir, err := featureDataDir("ca")
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: err}
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	client, closeStore, err := openLocalCA(ctx, dir)
	if err != nil {
		return nil, err
	}
	return &localCAClient{Client: client, closeStore: closeStore}, nil
}

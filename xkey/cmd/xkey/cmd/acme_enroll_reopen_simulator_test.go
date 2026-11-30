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

//go:build tpm_simulator

package cmd

import (
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
)

// sharedSimTPM is a GUI-provisioned simulator TPM whose transport and
// stores a second opener can reuse.
type sharedSimTPM struct {
	sim xkms.TPMParams
}

func provisionGUISimTPM(t *testing.T) *sharedSimTPM {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sim, err := xkms.OpenSimulator()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, sim.Close()) })
	factory, err := xkms.NewTPMStorageFactory(logger, filepath.Join(t.TempDir(), "tpm"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, factory.Close()) })
	keys := factory.KeyBackend()
	certs := xkms.NewTPMBlobCertStore(logger, keys)
	params := xkms.TPMParams{Logger: logger, Backend: keys, CertStore: certs, Transport: sim.Transport()}
	guiParams := params
	guiParams.Config = guiTPMConfig()
	gui, err := xkms.NewTPM2(&guiParams)
	if err != nil && !errors.Is(err, xkms.ErrTPMNotInitialized) {
		require.NoError(t, err)
	}
	require.NotNil(t, gui)
	require.NoError(t, gui.Provision(nil))
	return &sharedSimTPM{sim: params}
}

// openCLI opens the shared TPM the way `xkey acme enroll` does.
func (s *sharedSimTPM) openCLI(t *testing.T) xkms.TrustedPlatformModule {
	t.Helper()
	params := s.sim
	params.Config = cliEnrollTPMConfig(t)
	tpm, err := newACMETPM(&params)
	require.NoError(t, err)
	return tpm
}

// TestNewACMETPM_ReopenedTPMServesTheEK checks that the adapter over a
// reopened provisioned TPM returns the EK public key.
func TestNewACMETPM_ReopenedTPMServesTheEK(t *testing.T) {
	shared := provisionGUISimTPM(t)
	tpm := shared.openCLI(t)

	adapter := sdkacme.NewACMEXKMSTPMAdapter(tpm, shared.sim.Backend)
	assert.NotNil(t, adapter.EK())
}

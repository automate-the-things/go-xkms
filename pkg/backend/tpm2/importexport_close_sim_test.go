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

package tpm2

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// pausingTPM holds the unwrap between TPM2_Load and its next command.
type pausingTPM struct {
	pkgtpm2.TrustedPlatformModule
	once    sync.Once
	loaded  chan struct{}
	release chan struct{}
}

// pausingTransport is the transport of a pausingTPM.
type pausingTransport struct {
	transport.TPM
	tpm *pausingTPM
}

func (p pausingTransport) Send(cmd []byte) ([]byte, error) {
	rsp, err := p.TPM.Send(cmd)
	if gotpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])) == gotpm2.TPMCCLoad {
		p.tpm.once.Do(func() {
			close(p.tpm.loaded)
			<-p.tpm.release
		})
	}
	return rsp, err
}

func (p *pausingTPM) Transport() transport.TPM {
	return pausingTransport{TPM: p.TrustedPlatformModule.Transport(), tpm: p}
}

func (p *pausingTPM) UnderParent(keyAttrs *types.KeyAttributes, use func(t transport.TPM, session gotpm2.Session) error) error {
	return p.TrustedPlatformModule.UnderParent(keyAttrs, func(t transport.TPM, session gotpm2.Session) error {
		return use(pausingTransport{TPM: t, tpm: p}, session)
	})
}

// TestUnwrapKey_CloseWaitsForTheLoadedObject: Close of a TPM that is shared
// waits for an unwrap that loaded its object, and the unwrap succeeds.
func TestUnwrapKey_CloseWaitsForTheLoadedObject(t *testing.T) {
	b := newSimBackend(t)
	material := bytes.Repeat([]byte("import-secret-4f2a"), 2)
	params, wrapped := wrapMaterial(t, b, material)
	inner := b.tpm
	paused := &pausingTPM{TrustedPlatformModule: inner, loaded: make(chan struct{}), release: make(chan struct{})}
	b.tpm = paused
	t.Cleanup(func() { b.tpm = inner })

	type result struct {
		material []byte
		err      error
	}
	unwrapped := make(chan result, 1)
	go func() {
		recovered, err := b.UnwrapKey(context.Background(), wrapped, params)
		unwrapped <- result{recovered, err}
	}()
	select {
	case <-paused.loaded:
	case early := <-unwrapped:
		require.FailNow(t, "the unwrap loaded nothing", "%v", early.err)
	}
	closed := make(chan error, 1)
	go func() { closed <- inner.Close() }()

	select {
	case err := <-closed:
		closed <- err
		assert.Fail(t, "Close did not wait for the unwrap")
	case <-time.After(200 * time.Millisecond):
	}
	close(paused.release)

	got := <-unwrapped
	require.NoError(t, got.err)
	assert.Equal(t, material, got.material)
	require.NoError(t, <-closed)
}

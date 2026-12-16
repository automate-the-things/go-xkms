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

package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/vtpm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newSWTPMInstanceFixture is newSWTPMFixture with named vTPM instances
// enabled: a swtpm stands in for the physical TPM, and the Service's own
// supervisor runs the instances.
func newSWTPMInstanceFixture(t *testing.T) *fixture {
	t.Helper()
	manager, err := vtpm.NewManager(vtpm.Config{StateDir: t.TempDir(), RunDir: shortDir(t), Logger: quietLogger},
		fixedStateKey(bytes.Repeat([]byte{0x5a}, vtpm.StateKeySize)))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	require.NoError(t, manager.Start(context.Background(), physicalTenant))
	conn, err := manager.Transport(physicalTenant)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })

	keys := memoryBlobs(t)
	cfg := pkgtpm2.DefaultConfig
	cfg.UseSimulator = false
	tpm := provisionedTPM(t, &pkgtpm2.Params{Config: &cfg, Backend: keys, Logger: quietLogger, Transport: conn})
	return newFixture(t, tpm, keys, &vtpm.Config{StateDir: t.TempDir(), RunDir: shortDir(t), InstanceDir: shortDir(t), Logger: quietLogger})
}

// testInstanceSpec returns a spec run by a user the test can run it as: its
// own user, or nobody when it runs as root (root is refused).
func testInstanceSpec(name string) vtpm.InstanceSpec {
	if os.Geteuid() == 0 {
		return vtpm.InstanceSpec{Name: name, Mode: vtpm.InstanceModeServer, UID: 65534, GID: 65534}
	}
	return vtpm.InstanceSpec{Name: name, Mode: vtpm.InstanceModeServer, UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}
}

// TestService_VTPMInstanceKeySealedUnderVTPMState proves a named instance's
// random AES-256 state key is sealed in the system scope under vtpm-state,
// is the same on every start, and that a host boot outside the vtpm-state
// policy fails the start with *HostBootError before the key is unsealed.
func TestService_VTPMInstanceKeySealedUnderVTPMState(t *testing.T) {
	f := newSWTPMInstanceFixture(t)
	spec := testInstanceSpec("vm1")

	require.NoError(t, f.svc.StartInstance(f.ctx, spec, nil))
	assert.True(t, f.svc.InstanceStatus("vm1").Running)
	conn, err := f.svc.InstanceTransport("vm1")
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	_, err = f.svc.InstanceTransport("other")
	var connErr *InstanceError
	require.ErrorAs(t, err, &connErr)
	assert.ErrorIs(t, err, vtpm.ErrNotRunning)
	objects, err := f.svc.ObjectsOf(f.ctx, "", VTPMStatePolicy)
	require.NoError(t, err)
	assert.Contains(t, objects, "sealed/vtpm-instance-state-vm1")
	key, err := f.svc.InstanceStateKey("vm1")
	require.NoError(t, err)
	assert.Len(t, key, vtpm.StateKeySize)
	assert.NotEqual(t, make([]byte, vtpm.StateKeySize), key)
	require.NoError(t, f.svc.StopInstance("vm1"))
	assert.False(t, f.svc.InstanceStatus("vm1").Running)

	// The second start opens the saved state with the same sealed key.
	require.NoError(t, f.svc.StartInstance(f.ctx, spec, nil))
	again, err := f.svc.InstanceStateKey("vm1")
	require.NoError(t, err)
	assert.Equal(t, key, again)
	require.NoError(t, f.svc.StopInstance("vm1"))

	// The host boots something the policy does not allow: a platform PCR
	// changes.
	measurement := sha256.Sum256([]byte("unexpected boot component"))
	require.NoError(t, f.tpm.ExtendPCR(int(pkgtpm2.DefaultPlatformPCRs()[1]), pkgtpm2.PCRBankSHA256, measurement[:]))

	err = f.svc.StartInstance(f.ctx, spec, nil)
	var boot *HostBootError
	require.ErrorAs(t, err, &boot)
	assert.Equal(t, HostBootError{Instance: "vm1", Policy: VTPMStatePolicy}, *boot)
	assert.Contains(t, err.Error(), "outside the vtpm-state policy")
	var instErr *InstanceError
	require.ErrorAs(t, err, &instErr)
	assert.Equal(t, "start", instErr.Op)
	assert.False(t, f.svc.InstanceStatus("vm1").Running)
	_, err = f.svc.InstanceStateKey("vm1")
	require.ErrorAs(t, err, &boot)
}

// TestService_VTPMInstanceRefusals proves the instance calls refuse a
// service without a vTPM supervisor and an invalid name, and that a stop of
// an instance that is not running fails.
func TestService_VTPMInstanceRefusals(t *testing.T) {
	ctx := context.Background()
	none := &Service{}
	assert.ErrorIs(t, none.StartInstance(ctx, testInstanceSpec("vm1"), nil), ErrVTPMUnavailable)
	assert.ErrorIs(t, none.StopInstance("vm1"), ErrVTPMUnavailable)
	_, err := none.InstanceTransport("vm1")
	assert.ErrorIs(t, err, ErrVTPMUnavailable)
	assert.Equal(t, vtpm.InstanceStatus{Name: "vm1"}, none.InstanceStatus("vm1"))
	_, err = none.InstanceStateKey("../vm1")
	assert.ErrorIs(t, err, vtpm.ErrInvalidInstance)

	f := newSWTPMInstanceFixture(t)
	assert.ErrorIs(t, f.svc.StartInstance(f.ctx, testInstanceSpec("Bad/Name"), nil), vtpm.ErrInvalidInstance)
	err = f.svc.StopInstance("vm1")
	var instErr *InstanceError
	require.ErrorAs(t, err, &instErr)
	assert.True(t, errors.Is(err, vtpm.ErrNotRunning))
	assert.Contains(t, err.Error(), `vTPM instance "vm1": stop`)

	// Without the vtpm-state policy nothing judges the host's boot: refused.
	_, err = f.svc.InstanceStateKey("never")
	require.ErrorAs(t, err, &instErr)
	assert.ErrorIs(t, err, ErrPolicyNotFound)

	// An instance whose key was never sealed cannot be unsealed.
	require.NoError(t, f.svc.StartInstance(f.ctx, testInstanceSpec("vm1"), nil))
	require.NoError(t, f.svc.StopInstance("vm1"))
	_, err = f.svc.InstanceStateKey("never")
	var secrets *SecretsError
	require.ErrorAs(t, err, &secrets)
}

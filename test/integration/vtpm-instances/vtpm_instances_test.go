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

//go:build integration

// Package vtpminstances drives the SPEC row vtpm-instances end to end: the
// TPM policy service runs named vTPM instances (real swtpm processes) beside
// tenant vTPMs, with each state key sealed under the vtpm-state policy of a
// swtpm standing in for the physical TPM. It proves the row's acceptance:
// the state files hold no plaintext TPM structure, a host boot outside the
// policy fails the start with a typed error, and a swapped older state file
// is refused.
package vtpminstances

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/vtpm"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// physicalKey is the state key of the swtpm standing in for the physical
// TPM.
type physicalKey struct{}

func (physicalKey) StateKey(string) ([]byte, error) {
	return bytes.Repeat([]byte{0x5a}, vtpm.StateKeySize), nil
}

// node is a policy service over a swtpm "physical" TPM, with named
// instances under instanceDir.
type node struct {
	svc         *policy.Service
	physical    *pkgtpm2.TPM2
	instanceDir string
}

// shortDir returns a temporary directory with a short path, for sockets.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vtpmi")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	return dir
}

// blobs returns an in-memory key store.
func blobs(t *testing.T) *store.BlobStore {
	t.Helper()
	factory, err := store.NewMemoryStorageFactory(quiet)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, factory.Close()) })
	return factory.KeyBackend()
}

// newNode provisions a swtpm as the physical TPM and builds the policy
// service with named instances enabled.
func newNode(t *testing.T) *node {
	t.Helper()
	physicalManager, err := vtpm.NewManager(vtpm.Config{StateDir: t.TempDir(), RunDir: shortDir(t), Logger: quiet}, physicalKey{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, physicalManager.Close()) })
	require.NoError(t, physicalManager.Start(context.Background(), "physical"))
	conn, err := physicalManager.Transport("physical")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })

	keys := blobs(t)
	cfg := pkgtpm2.DefaultConfig
	cfg.UseSimulator = false
	opened, err := pkgtpm2.NewTPM2(&pkgtpm2.Params{Config: &cfg, Backend: keys, Logger: quiet, Transport: conn})
	require.ErrorIs(t, err, pkgtpm2.ErrNotInitialized)
	physical, ok := opened.(*pkgtpm2.TPM2)
	require.True(t, ok)
	t.Cleanup(func() { require.NoError(t, physical.Close()) })
	require.NoError(t, pkgtpm2.ProvisionFresh(physical, physical.Config()))
	srk, err := physical.PlatformSRKAttributes()
	require.NoError(t, err)

	registry, err := policy.NewRegistry(testutil.NewMemoryDAOFactory(), 0)
	require.NoError(t, err)
	instanceDir := shortDir(t)
	svc, err := policy.NewService(policy.Config{
		Registry:    registry,
		TPM:         physical,
		PlatformSRK: srk,
		Keys:        keys,
		TenantKeys:  blobs(t),
		Sealer:      physical,
		VTPM:        &vtpm.Config{StateDir: t.TempDir(), RunDir: shortDir(t), InstanceDir: instanceDir, Logger: quiet},
		Logger:      quiet,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, svc.Close()) })
	return &node{svc: svc, physical: physical, instanceDir: instanceDir}
}

// spec returns an instance spec run by a user the test can run it as: its
// own, or nobody when the test runs as root (root is refused).
func spec(name string, mode vtpm.InstanceMode) vtpm.InstanceSpec {
	if os.Geteuid() == 0 {
		return vtpm.InstanceSpec{Name: name, Mode: mode, UID: 65534, GID: 65534}
	}
	return vtpm.InstanceSpec{Name: name, Mode: mode, UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}
}

// stateDir is the named instance's state directory (InstanceDir/state/<name>).
func (n *node) stateDir(name string) string {
	return filepath.Join(n.instanceDir, "state", name)
}

// stateFiles returns the instance's state files, without swtpm's lock file.
func (n *node) stateFiles(t *testing.T, name string) []string {
	t.Helper()
	entries, err := os.ReadDir(n.stateDir(name))
	require.NoError(t, err)
	var files []string
	for _, e := range entries {
		if e.Name() != ".lock" {
			files = append(files, filepath.Join(n.stateDir(name), e.Name()))
		}
	}
	require.NotEmpty(t, files)
	return files
}

// defineNV writes data into a new owner NV index of tpm.
func defineNV(t *testing.T, tpm transport.TPM, index tpm2.TPMHandle, data []byte) {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex:    index,
		NameAlg:    tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerWrite: true, OwnerRead: true, NT: tpm2.TPMNTOrdinary, NoDA: true},
		DataSize:   uint16(len(data)),
	}
	_, err := tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}.Execute(tpm)
	require.NoError(t, err)
	name, err := tpm2.NVName(&pub)
	require.NoError(t, err)
	_, err = tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    tpm2.NamedHandle{Handle: index, Name: *name},
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: data},
	}.Execute(tpm)
	require.NoError(t, err)
}

// TestVTPMInstances_StateHoldsNoPlaintextTPMStructure writes a marker into
// an instance's NV and proves no state file holds it once the instance has
// stopped and saved its state, and that the state and sockets are 0600.
func TestVTPMInstances_StateHoldsNoPlaintextTPMStructure(t *testing.T) {
	n := newNode(t)
	ctx := context.Background()
	marker := []byte("vtpm-instances integration marker held in an NV index")

	require.NoError(t, n.svc.StartInstance(ctx, spec("web", vtpm.InstanceModeServer), nil))
	status := n.svc.InstanceStatus("web")
	require.True(t, status.Running)
	for _, socket := range []string{status.Socket, status.Ctrl} {
		info, err := os.Stat(socket)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	tpm, err := n.svc.InstanceTransport("web")
	require.NoError(t, err)
	defineNV(t, tpm, 0x01500010, marker)
	require.NoError(t, tpm.Close())
	require.NoError(t, n.svc.StopInstance("web"))

	for _, file := range n.stateFiles(t, "web") {
		info, err := os.Stat(file)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), file)
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.False(t, bytes.Contains(data, marker[:16]), "%s holds plaintext NV contents", file)
	}
}

// TestVTPMInstances_QEMUControlMode proves an instance runs in QEMU control
// mode beside a server-mode one, each under its own key.
func TestVTPMInstances_QEMUControlMode(t *testing.T) {
	n := newNode(t)
	ctx := context.Background()
	require.NoError(t, n.svc.StartInstance(ctx, spec("vm", vtpm.InstanceModeQEMU), nil))
	status := n.svc.InstanceStatus("vm")
	require.True(t, status.Running)
	assert.Equal(t, vtpm.InstanceModeQEMU, status.Mode)
	_, err := n.svc.InstanceTransport("vm")
	assert.ErrorIs(t, err, vtpm.ErrNoCommandSocket)
	require.NoError(t, n.svc.StopInstance("vm"))

	vmKey, err := n.svc.InstanceStateKey("vm")
	require.NoError(t, err)
	require.NoError(t, n.svc.StartInstance(ctx, spec("srv", vtpm.InstanceModeServer), nil))
	srvKey, err := n.svc.InstanceStateKey("srv")
	require.NoError(t, err)
	assert.NotEqual(t, vmKey, srvKey, "each instance has a key of its own")
	require.NoError(t, n.svc.StopInstance("srv"))
}

// TestVTPMInstances_HostBootOutsidePolicyFailsTheStart changes a platform
// PCR of the physical TPM and proves the next start fails with
// *policy.HostBootError.
func TestVTPMInstances_HostBootOutsidePolicyFailsTheStart(t *testing.T) {
	n := newNode(t)
	ctx := context.Background()
	s := spec("boot", vtpm.InstanceModeServer)
	require.NoError(t, n.svc.StartInstance(ctx, s, nil))
	require.NoError(t, n.svc.StopInstance("boot"))

	measurement := sha256.Sum256([]byte("a bootloader the policy does not allow"))
	require.NoError(t, n.physical.ExtendPCR(int(pkgtpm2.DefaultPlatformPCRs()[0]), pkgtpm2.PCRBankSHA256, measurement[:]))

	err := n.svc.StartInstance(ctx, s, nil)
	var boot *policy.HostBootError
	require.ErrorAs(t, err, &boot)
	assert.Equal(t, "boot", boot.Instance)
	assert.False(t, n.svc.InstanceStatus("boot").Running)
}

// TestVTPMInstances_SwappedOlderStateIsRefused keeps an instance's state
// from one generation, changes the TPM in the next, swaps the older state
// file back and proves the start is refused with *vtpm.StateMismatchError.
func TestVTPMInstances_SwappedOlderStateIsRefused(t *testing.T) {
	n := newNode(t)
	ctx := context.Background()
	s := spec("db", vtpm.InstanceModeServer)

	require.NoError(t, n.svc.StartInstance(ctx, s, nil))
	require.NoError(t, n.svc.StopInstance("db"))
	older := map[string][]byte{}
	for _, file := range n.stateFiles(t, "db") {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		older[file] = data
	}

	require.NoError(t, n.svc.StartInstance(ctx, s, nil))
	tpm, err := n.svc.InstanceTransport("db")
	require.NoError(t, err)
	defineNV(t, tpm, 0x01500011, []byte("the second generation"))
	require.NoError(t, tpm.Close())
	require.NoError(t, n.svc.StopInstance("db"))

	changed := false
	for file, data := range older {
		now, err := os.ReadFile(file)
		require.NoError(t, err)
		changed = changed || !bytes.Equal(now, data)
		require.NoError(t, os.WriteFile(file, data, 0o600))
	}
	require.True(t, changed, "the second generation changed the state")

	err = n.svc.StartInstance(ctx, s, nil)
	var mismatch *vtpm.StateMismatchError
	require.ErrorAs(t, err, &mismatch)
	assert.Equal(t, uint64(2), mismatch.Generation)
	assert.False(t, n.svc.InstanceStatus("db").Running)
}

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

// Package vtpminstances drives the SPEC row vtpm-instances end to end: a vTPM
// Manager runs named instances (real swtpm processes), and the TPM policy
// service is its state key provider, sealing each key under the vtpm-state
// policy of a swtpm standing in for the physical TPM. It proves the row's
// acceptance: the state files hold no plaintext TPM structure, a host boot
// outside the policy fails the start with a typed error, and a swapped older
// state file is refused.
//
// A named instance runs as its own user, which only root can switch to:
// `make integration-test-vtpm-instances` runs the suite as root in the
// devcontainer and fails if a test is skipped. Run without root, only the
// state key's seal and its refusal on another host boot are proven, and the
// tests that start an instance are skipped.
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

// node is a policy service over a swtpm "physical" TPM, and the Manager whose
// named instances get their state keys from it.
type node struct {
	svc      *policy.Service
	physical *pkgtpm2.TPM2
	manager  *vtpm.Manager
	stateDir string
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

// newNode provisions a swtpm as the physical TPM, builds the policy service
// over it, and a Manager of named instances keyed by the service.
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
	svc, err := policy.NewService(policy.Config{
		Registry:    registry,
		TPM:         physical,
		PlatformSRK: srk,
		Keys:        keys,
		TenantKeys:  blobs(t),
		Sealer:      physical,
		Logger:      quiet,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, svc.Close()) })

	// An instance's user reaches its socket by path, so it must be able to
	// search the run directory.
	stateDir, runDir := t.TempDir(), shortDir(t)
	require.NoError(t, os.Chmod(runDir, 0o711))
	manager, err := vtpm.NewManager(vtpm.Config{StateDir: stateDir, RunDir: runDir, Logger: quiet}, svc)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	return &node{svc: svc, physical: physical, manager: manager, stateDir: stateDir}
}

// requireRoot skips a test that starts a named instance when the suite cannot
// switch to the instance's user.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("a named instance runs as its own user, which only root can switch to")
	}
}

// spec returns the spec of an instance run by the user uid, which is neither
// root nor any other instance's.
func spec(name string, mode vtpm.Mode, uid uint32) vtpm.InstanceSpec {
	return vtpm.InstanceSpec{Name: name, Mode: mode, RunAs: &vtpm.Credential{UID: uid, GID: uid}}
}

// start seals the instance's state key if it has none and starts it.
func (n *node) start(t *testing.T, s vtpm.InstanceSpec) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, n.svc.EnsureInstanceStateKey(ctx, s.Name, nil))
	require.NoError(t, n.manager.StartInstance(ctx, s))
	require.True(t, n.manager.InstanceStatus(s.Name).Running)
}

// connect opens the instance's command channel. A test closes it before it
// stops the instance; the cleanup closes it when an assertion failed first, and
// a second Close does nothing.
func (n *node) connect(t *testing.T, name string) transport.TPMCloser {
	t.Helper()
	tpm, err := n.manager.InstanceTransport(name)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tpm.Close()) })
	return tpm
}

// instanceDir is the named instance's state directory.
func (n *node) instanceDir(name string) string {
	return filepath.Join(n.stateDir, ":instances", name)
}

// stateFiles returns the instance's state files, without swtpm's lock file.
func (n *node) stateFiles(t *testing.T, name string) []string {
	t.Helper()
	entries, err := os.ReadDir(n.instanceDir(name))
	require.NoError(t, err)
	var files []string
	for _, e := range entries {
		if e.Name() != ".lock" {
			files = append(files, filepath.Join(n.instanceDir(name), e.Name()))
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

// readNV reads the owner NV index of tpm.
func readNV(t *testing.T, tpm transport.TPM, index tpm2.TPMHandle, size int) []byte {
	t.Helper()
	public, err := tpm2.NVReadPublic{NVIndex: index}.Execute(tpm)
	require.NoError(t, err)
	read, err := tpm2.NVRead{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    tpm2.NamedHandle{Handle: index, Name: public.NVName},
		Size:       uint16(size),
	}.Execute(tpm)
	require.NoError(t, err)
	return read.Data.Buffer
}

// TestVTPMInstances_StateHoldsNoPlaintextTPMStructure writes a marker into
// an instance's NV and proves no state file holds it once the instance has
// stopped, though the state carries it to the next start, and that the state
// and the command socket are 0600.
func TestVTPMInstances_StateHoldsNoPlaintextTPMStructure(t *testing.T) {
	requireRoot(t)
	n := newNode(t)
	s := spec("web", vtpm.ModeServer, 65534)
	const index = tpm2.TPMHandle(0x01500010)
	marker := []byte("vtpm-instances integration marker held in an NV index")

	n.start(t, s)
	info, err := os.Stat(n.manager.InstanceStatus("web").Socket)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	tpm := n.connect(t, "web")
	defineNV(t, tpm, index, marker)
	require.NoError(t, tpm.Close())
	require.NoError(t, n.manager.StopInstance("web"))

	for _, file := range n.stateFiles(t, "web") {
		info, err := os.Stat(file)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), file)
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.False(t, bytes.Contains(data, marker[:16]), "%s holds plaintext NV contents", file)
	}

	n.start(t, s)
	tpm = n.connect(t, "web")
	assert.Equal(t, marker, readNV(t, tpm, index, len(marker)), "the saved state holds the NV index")
	require.NoError(t, tpm.Close())
	require.NoError(t, n.manager.StopInstance("web"))
}

// TestVTPMInstances_QEMUControlMode proves an instance runs in QEMU control
// mode, with no command channel, beside a server-mode one.
func TestVTPMInstances_QEMUControlMode(t *testing.T) {
	requireRoot(t)
	n := newNode(t)
	n.start(t, spec("vm", vtpm.ModeQEMU, 65534))
	n.start(t, spec("srv", vtpm.ModeServer, 65533))

	status := n.manager.InstanceStatus("vm")
	assert.True(t, status.Running)
	assert.Equal(t, vtpm.ModeQEMU, status.Mode)
	info, err := os.Stat(status.Control)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	_, err = n.manager.InstanceTransport("vm")
	require.ErrorIs(t, err, vtpm.ErrControlMode)

	require.NoError(t, n.manager.StopInstance("vm"))
	assert.False(t, n.manager.InstanceStatus("vm").Running)
	assert.True(t, n.manager.InstanceStatus("srv").Running, "stopping one instance leaves the other running")
	require.NoError(t, n.manager.StopInstance("srv"))
}

// TestVTPMInstances_EachInstanceHasItsOwnKey proves two instances never share
// a state key, and an instance with no sealed key gets none.
func TestVTPMInstances_EachInstanceHasItsOwnKey(t *testing.T) {
	n := newNode(t)
	ctx := context.Background()
	require.NoError(t, n.svc.EnsureInstanceStateKey(ctx, "a", nil))
	require.NoError(t, n.svc.EnsureInstanceStateKey(ctx, "b", nil))
	a, err := n.svc.StateKey(vtpm.InstanceID("a"))
	require.NoError(t, err)
	assert.Len(t, a, vtpm.StateKeySize)
	b, err := n.svc.StateKey(vtpm.InstanceID("b"))
	require.NoError(t, err)
	assert.NotEqual(t, a, b)

	_, err = n.svc.StateKey(vtpm.InstanceID("unsealed"))
	var secretsErr *policy.SecretsError
	require.ErrorAs(t, err, &secretsErr)
}

// TestVTPMInstances_HostBootOutsidePolicyFailsTheStart changes a platform
// PCR of the physical TPM and proves the state key no longer unseals and, as
// root, that the next start fails with *vtpm.StateKeyError.
func TestVTPMInstances_HostBootOutsidePolicyFailsTheStart(t *testing.T) {
	n := newNode(t)
	s := spec("boot", vtpm.ModeServer, 65534)
	root := os.Geteuid() == 0
	if root {
		n.start(t, s)
		require.NoError(t, n.manager.StopInstance("boot"))
	} else {
		require.NoError(t, n.svc.EnsureInstanceStateKey(context.Background(), "boot", nil))
	}
	_, err := n.svc.StateKey(vtpm.InstanceID("boot"))
	require.NoError(t, err, "the key unseals on the allowed boot")

	measurement := sha256.Sum256([]byte("a bootloader the policy does not allow"))
	require.NoError(t, n.physical.ExtendPCR(int(pkgtpm2.DefaultPlatformPCRs()[0]), pkgtpm2.PCRBankSHA256, measurement[:]))

	_, err = n.svc.StateKey(vtpm.InstanceID("boot"))
	var secretsErr *policy.SecretsError
	require.ErrorAs(t, err, &secretsErr)
	if !root {
		t.Log("not root: the start on the disallowed boot is not exercised")
		return
	}
	err = n.manager.StartInstance(context.Background(), s)
	var keyErr *vtpm.StateKeyError
	require.ErrorAs(t, err, &keyErr)
	assert.Equal(t, vtpm.InstanceID("boot"), keyErr.Tenant)
	require.ErrorAs(t, err, &secretsErr)
	assert.False(t, n.manager.InstanceStatus("boot").Running)
}

// TestVTPMInstances_SwappedOlderStateIsRefused keeps an instance's state
// from one generation, changes the TPM in the next, swaps the older state
// file back and proves the start is refused with *vtpm.StateMismatchError.
func TestVTPMInstances_SwappedOlderStateIsRefused(t *testing.T) {
	requireRoot(t)
	n := newNode(t)
	s := spec("db", vtpm.ModeServer, 65534)

	n.start(t, s)
	require.NoError(t, n.manager.StopInstance("db"))
	older := map[string][]byte{}
	for _, file := range n.stateFiles(t, "db") {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		older[file] = data
	}

	n.start(t, s)
	tpm := n.connect(t, "db")
	defineNV(t, tpm, 0x01500011, []byte("the second generation"))
	require.NoError(t, tpm.Close())
	require.NoError(t, n.manager.StopInstance("db"))

	changed := false
	for file, data := range older {
		now, err := os.ReadFile(file)
		require.NoError(t, err)
		changed = changed || !bytes.Equal(now, data)
		require.NoError(t, os.WriteFile(file, data, 0o600))
	}
	require.True(t, changed, "the second generation changed the state")

	err := n.manager.StartInstance(context.Background(), s)
	var mismatch *vtpm.StateMismatchError
	require.ErrorAs(t, err, &mismatch)
	assert.Equal(t, uint64(2), mismatch.Generation)
	assert.False(t, mismatch.Unrecorded)
	assert.False(t, n.manager.InstanceStatus("db").Running)
}

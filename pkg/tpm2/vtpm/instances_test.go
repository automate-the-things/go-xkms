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

package vtpm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// plaintextMarker is written into a vTPM's NV, which libtpms keeps in its
// permanent state file.
var plaintextMarker = []byte("vtpm-2888-plaintext-marker")

// newStateManager returns a Manager and its state directory.
func newStateManager(t *testing.T, keys *fixedKeys) (*Manager, string) {
	t.Helper()
	runDir, err := os.MkdirTemp("", "vtpm")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(runDir)) })
	// Searchable, as a RunDir the Manager creates is: a qemu-mode instance's
	// user reaches its socket below it, also when that is not the test's.
	require.NoError(t, os.Chmod(runDir, 0o711))
	stateDir := t.TempDir()
	m, err := NewManager(Config{StateDir: stateDir, RunDir: runDir}, keys)
	require.NoError(t, err)
	m.ownUserAllowed = true
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	return m, stateDir
}

// startNamed starts the named server instance name as the test's own user.
func startNamed(t *testing.T, m *Manager, name string) error {
	t.Helper()
	return m.StartInstance(context.Background(), InstanceSpec{Name: name, Mode: ModeServer, RunAs: self()})
}

// self is the user the tests run named instances as: the test process's
// own, the only user it can run swtpm as -- or, when the tests run as root,
// which a named instance never runs as (ErrRunAsRoot), nobody (65534), whom
// root can switch to.
func self() *Credential {
	if os.Geteuid() == 0 {
		return &Credential{UID: 65534, GID: 65534}
	}
	return &Credential{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}
}

// stateFiles returns the TPM state files of dir by name.
func stateFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	files := map[string][]byte{}
	for _, e := range entries {
		if e.Name() == swtpmLockFile || !e.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		require.NoError(t, err)
		files[e.Name()] = data
	}
	require.NotEmpty(t, files, "the vTPM left no state in %s", dir)
	return files
}

// holdsPlaintext reports whether any state file carries plaintextMarker.
func holdsPlaintext(files map[string][]byte) bool {
	for _, data := range files {
		if bytes.Contains(data, plaintextMarker) {
			return true
		}
	}
	return false
}

// runPlainSWTPM runs swtpm with no state key over dir, writes the marker
// into its NV and stops it: the control that shows the marker is visible in
// state that is not encrypted.
func runPlainSWTPM(t *testing.T, dir string) {
	t.Helper()
	runDir, err := os.MkdirTemp("", "plain")
	require.NoError(t, err)
	defer func() { require.NoError(t, os.RemoveAll(runDir)) }()
	sock := filepath.Join(runDir, "s")
	binary, err := exec.LookPath(defaultBinary)
	require.NoError(t, err)
	// #nosec G204 -- the test's own swtpm, resolved from PATH.
	cmd := exec.Command(binary, "socket", "--tpm2", "--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+sock, "--flags", "not-need-init,startup-clear")
	require.NoError(t, cmd.Start())
	require.Eventually(t, func() bool { return probeReady(sock) == nil }, readyTimeout, readyPoll)
	tpm := &socketTransport{dial: func() (net.Conn, error) { return net.Dial("unix", sock) }}
	defineNV(t, tpm, plaintextMarker)
	require.NoError(t, tpm.Close())
	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	require.NoError(t, cmd.Wait())
}

func TestManager_StateFilesHoldNoPlaintextTPMStructure(t *testing.T) {
	// Control: the same NV write over unencrypted state is visible on disk,
	// so the assertion below can fail.
	plainDir := t.TempDir()
	runPlainSWTPM(t, plainDir)
	require.True(t, holdsPlaintext(stateFiles(t, plainDir)), "control: unencrypted state must show the marker")

	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	require.NoError(t, startNamed(t, m, "acme"))
	tpm, err := m.InstanceTransport("acme")
	require.NoError(t, err)
	defineNV(t, tpm, plaintextMarker)
	require.NoError(t, tpm.Close())
	require.NoError(t, m.StopInstance("acme"))

	dir := filepath.Join(stateDir, instancesDir, "acme")
	files := stateFiles(t, dir)
	assert.False(t, holdsPlaintext(files), "a vTPM's state file holds its NV contents in plaintext")
	plain := stateFiles(t, plainDir)
	for name, data := range files {
		if p, ok := plain[name]; ok && len(p) >= 16 {
			assert.False(t, bytes.HasPrefix(data, p[:16]), "%s starts with the plaintext state's header", name)
		}
		info, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "%s", name)
	}
}

// changeOwnerAuth changes the vTPM's owner authorization: a change to its
// permanent state.
func changeOwnerAuth(t *testing.T, tpm transport.TPM, auth string) {
	t.Helper()
	_, err := tpm2.HierarchyChangeAuth{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		NewAuth:    tpm2.TPM2BAuth{Buffer: []byte(auth)},
	}.Execute(tpm)
	require.NoError(t, err)
}

// writeStateFiles replaces the state files of dir with files.
func writeStateFiles(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for name, data := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
	}
}

func TestManager_SwappedOlderStateFileIsRefused(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	dir := filepath.Join(stateDir, instancesDir, "acme")

	require.NoError(t, startNamed(t, m, "acme"))
	tpm, err := m.InstanceTransport("acme")
	require.NoError(t, err)
	defineNV(t, tpm, []byte("generation-1"))
	require.NoError(t, tpm.Close())
	require.NoError(t, m.StopInstance("acme"))
	older := stateFiles(t, dir)

	require.NoError(t, startNamed(t, m, "acme"))
	tpm, err = m.InstanceTransport("acme")
	require.NoError(t, err)
	changeOwnerAuth(t, tpm, "generation-2")
	require.NoError(t, tpm.Close())
	require.NoError(t, m.StopInstance("acme"))
	current := stateFiles(t, dir)
	require.NotEqual(t, older, current, "the second run must change the state")

	rec, ok, err := m.generations.Load(InstanceID("acme"))
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, uint64(2), rec.Generation, "every stop records a generation")

	writeStateFiles(t, dir, older)
	err = startNamed(t, m, "acme")
	var mismatch *StateMismatchError
	require.True(t, errors.As(err, &mismatch), "an older state file must be refused, got %v", err)
	assert.ErrorIs(t, err, ErrStateMismatch)
	assert.Equal(t, uint64(2), mismatch.Generation)
	assert.False(t, m.InstanceStatus("acme").Running)

	writeStateFiles(t, dir, current)
	require.NoError(t, startNamed(t, m, "acme"), "the recorded state starts")
	require.NoError(t, m.StopInstance("acme"))
}

// twoGenerations runs acme twice, changing its TPM each time, and returns
// the state each run left.
func twoGenerations(t *testing.T, m *Manager, dir string) (older, current map[string][]byte) {
	t.Helper()
	require.NoError(t, startNamed(t, m, "acme"))
	tpm, err := m.InstanceTransport("acme")
	require.NoError(t, err)
	defineNV(t, tpm, []byte("generation-1"))
	require.NoError(t, tpm.Close())
	require.NoError(t, m.StopInstance("acme"))
	older = stateFiles(t, dir)

	require.NoError(t, startNamed(t, m, "acme"))
	tpm, err = m.InstanceTransport("acme")
	require.NoError(t, err)
	changeOwnerAuth(t, tpm, "generation-2")
	require.NoError(t, tpm.Close())
	require.NoError(t, m.StopInstance("acme"))
	current = stateFiles(t, dir)
	require.NotEqual(t, older, current, "the second run must change the state")
	return older, current
}

// TestManager_ForgedGenerationRecordIsRefused proves a record rewritten to
// vouch for older state is refused: whoever can write the record and the
// state cannot seal the record without the instance's sealed state key.
func TestManager_ForgedGenerationRecordIsRefused(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	dir := filepath.Join(stateDir, instancesDir, "acme")
	id := InstanceID("acme")
	older, current := twoGenerations(t, m, dir)
	rec, ok, err := m.generations.Load(id)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, self().UID, rec.UID, "the record binds the name to its user")
	assert.True(t, rec.authentic(recordKey(key(1), id), id), "the Manager seals what it records")

	writeStateFiles(t, dir, older)
	olderDigest, _, err := stateDigest(dir)
	require.NoError(t, err)
	forged := rec
	forged.Digest = olderDigest
	require.NoError(t, m.generations.Save(id, forged))
	err = startNamed(t, m, "acme")
	var genErr *GenerationError
	require.True(t, errors.As(err, &genErr), "a record edited without the key must be refused, got %v", err)
	assert.Equal(t, "verify", genErr.Op)
	assert.ErrorIs(t, err, ErrRecordNotAuthentic)

	forged.seal(recordKey(key(9), id), id)
	require.NoError(t, m.generations.Save(id, forged))
	assert.ErrorIs(t, startNamed(t, m, "acme"), ErrRecordNotAuthentic, "a record sealed under another key is refused")
	assert.False(t, m.InstanceStatus("acme").Running)

	require.NoError(t, m.generations.Save(id, rec))
	writeStateFiles(t, dir, current)
	require.NoError(t, startNamed(t, m, "acme"), "the authentic record and its state start")
	require.NoError(t, m.StopInstance("acme"))
}

// swapKeys is a StateKeyProvider that runs swap while it unseals.
type swapKeys struct {
	*fixedKeys
	swap atomic.Pointer[func()]
}

func (k *swapKeys) StateKey(id string) ([]byte, error) {
	if swap := k.swap.Load(); swap != nil {
		(*swap)()
	}
	return k.fixedKeys.StateKey(id)
}

// TestManager_StateSwappedDuringTheUnsealIsRefused proves the state is
// checked after the state key is unsealed: a swap made while the unseal
// runs is still refused.
func TestManager_StateSwappedDuringTheUnsealIsRefused(t *testing.T) {
	keys := &swapKeys{fixedKeys: &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}}}
	m, stateDir := newStateManager(t, keys.fixedKeys)
	m.keys = keys
	dir := filepath.Join(stateDir, instancesDir, "acme")
	older, current := twoGenerations(t, m, dir)

	swap := func() { writeStateFiles(t, dir, older) }
	keys.swap.Store(&swap)
	assert.ErrorIs(t, startNamed(t, m, "acme"), ErrStateMismatch)
	assert.False(t, m.InstanceStatus("acme").Running)

	keys.swap.Store(nil)
	writeStateFiles(t, dir, current)
	require.NoError(t, startNamed(t, m, "acme"))
	require.NoError(t, m.StopInstance("acme"))
}

// TestManager_GenerationRecordBindsTheNameToItsUser proves the record's
// user binds the name: neither the name nor that user is taken by another.
func TestManager_GenerationRecordBindsTheNameToItsUser(t *testing.T) {
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1), InstanceID("beta"): key(2)}})
	id := InstanceID("acme")
	require.NoError(t, startNamed(t, m, "acme"))
	require.NoError(t, m.StopInstance("acme"))

	rec, ok, err := m.generations.Load(id)
	require.NoError(t, err)
	require.True(t, ok)
	other := self().UID + 1
	rec.UID = other
	rec.seal(recordKey(key(1), id), id)
	require.NoError(t, m.generations.Save(id, rec))

	assert.ErrorIs(t, startNamed(t, m, "acme"), ErrRunAsShared, "acme is bound to another user")
	err = m.StartInstance(context.Background(), InstanceSpec{Name: "beta", Mode: ModeServer,
		RunAs: &Credential{UID: other, GID: self().GID}})
	assert.ErrorIs(t, err, ErrRunAsShared, "acme's user runs nothing else")
	assert.False(t, m.InstanceStatus("beta").Running)
}

// TestManager_StartInstanceRefusesTheManagersGroup proves an instance never
// runs in the Manager's own group.
func TestManager_StartInstanceRefusesTheManagersGroup(t *testing.T) {
	if os.Getegid() == 0 {
		t.Skip("the Manager's group is root's, refused as root")
	}
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	m.ownUserAllowed = false
	err := m.StartInstance(context.Background(), InstanceSpec{Name: "acme", Mode: ModeServer,
		RunAs: &Credential{UID: uint32(os.Geteuid()) + 1, GID: uint32(os.Getegid())}})
	assert.ErrorIs(t, err, ErrRunAsShared)
	assert.False(t, m.InstanceStatus("acme").Running)
}

// TestManager_StartAsAnotherUserOfARunningInstanceIsRefused proves a start
// of a running instance with the same mode but another user is a conflict,
// not a no-op.
func TestManager_StartAsAnotherUserOfARunningInstanceIsRefused(t *testing.T) {
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	require.NoError(t, startNamed(t, m, "acme"))
	pid := m.InstanceStatus("acme").PID
	err := m.StartInstance(context.Background(), InstanceSpec{Name: "acme", Mode: ModeServer,
		RunAs: &Credential{UID: self().UID, GID: self().GID + 1}})
	assert.ErrorIs(t, err, ErrRunAsConflict)
	require.NoError(t, startNamed(t, m, "acme"), "the same user and mode is a no-op")
	assert.Equal(t, pid, m.InstanceStatus("acme").PID)
	require.NoError(t, m.StopInstance("acme"))
}

// TestManager_StrayFileWithTheInstancePrefixBlocksNoStart proves a file
// under StateDir whose name has the instance prefix names no instance.
func TestManager_StrayFileWithTheInstancePrefixBlocksNoStart(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	require.NoError(t, os.MkdirAll(filepath.Join(stateDir, instancesDir), 0o711))
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, instancesDir, "stray"), []byte("x"), 0o600))
	require.NoError(t, startNamed(t, m, "acme"))
	require.NoError(t, m.StopInstance("acme"))
}

func TestManager_StateWithoutItsRecordOrRecordWithoutStateIsRefused(t *testing.T) {
	// acme's record is gone: its state is no longer vouched for.
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	require.NoError(t, startNamed(t, m, "acme"))
	require.NoError(t, m.StopInstance("acme"))
	require.NoError(t, os.Remove(filepath.Join(stateDir, generationsDir, InstanceID("acme")+".json")))
	err := startNamed(t, m, "acme")
	var mismatch *StateMismatchError
	require.True(t, errors.As(err, &mismatch), "state with no record must be refused, got %v", err)
	assert.Empty(t, mismatch.Recorded)

	// globex's state is gone: starting fresh would roll it back to nothing.
	m, stateDir = newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("globex"): key(2)}})
	require.NoError(t, startNamed(t, m, "globex"))
	require.NoError(t, m.StopInstance("globex"))
	dir := filepath.Join(stateDir, instancesDir, "globex")
	for name := range stateFiles(t, dir) {
		require.NoError(t, os.Remove(filepath.Join(dir, name)))
	}
	assert.ErrorIs(t, startNamed(t, m, "globex"), ErrStateMismatch)
}

// TestManager_TenantStateWithoutARecordStarts proves the generation record
// is scoped to named instances: a tenant vTPM's state, written by a version
// that kept no record, still starts.
func TestManager_TenantStateWithoutARecordStarts(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{"acme": key(1)}})
	ctx := context.Background()
	require.NoError(t, m.Start(ctx, "acme"))
	require.NoError(t, m.Stop("acme"))
	stateFiles(t, filepath.Join(stateDir, "acme"))
	_, ok, err := m.generations.Load("acme")
	require.NoError(t, err)
	require.False(t, ok, "a tenant vTPM keeps no record")
	require.NoError(t, m.Start(ctx, "acme"), "a tenant's existing state starts")
	require.NoError(t, m.Stop("acme"))
}

func TestManager_UnreadableGenerationRecordRefusesTheStart(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	require.NoError(t, startNamed(t, m, "acme"))
	require.NoError(t, m.StopInstance("acme"))

	require.NoError(t, os.WriteFile(filepath.Join(stateDir, generationsDir, InstanceID("acme")+".json"), []byte("{"), 0o600))
	err := startNamed(t, m, "acme")
	var genErr *GenerationError
	require.True(t, errors.As(err, &genErr), "an unreadable record must refuse the start, got %v", err)
	assert.Equal(t, "load", genErr.Op)
}

// failingGenerations is a generationStore whose Save fails.
type failingGenerations struct {
	fileGenerations
	saves atomic.Int64
}

func (f *failingGenerations) Save(string, generation) error {
	f.saves.Add(1)
	return errors.New("disk full")
}

func TestManager_StopReportsAGenerationItCannotRecord(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	m.generations = &failingGenerations{fileGenerations: fileGenerations{dir: filepath.Join(stateDir, generationsDir)}}

	require.NoError(t, startNamed(t, m, "acme"))
	err := m.StopInstance("acme")
	var stopErr *StopError
	require.True(t, errors.As(err, &stopErr), "got %v", err)
	var genErr *GenerationError
	require.True(t, errors.As(err, &genErr))
	assert.Equal(t, "save", genErr.Op)
}

// TestManager_StopDuringBackoffReportsAGenerationItCannotRecord proves the
// recording failure of a crash survives into the result of a Stop that
// arrives while the supervisor waits to restart.
func TestManager_StopDuringBackoffReportsAGenerationItCannotRecord(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	gens := &failingGenerations{fileGenerations: fileGenerations{dir: filepath.Join(stateDir, generationsDir)}}
	m.generations = gens

	require.NoError(t, startNamed(t, m, "acme"))
	proc, err := os.FindProcess(m.InstanceStatus("acme").PID)
	require.NoError(t, err)
	require.NoError(t, proc.Signal(syscall.SIGKILL))
	require.Eventually(t, func() bool { return gens.saves.Load() > 0 && !m.InstanceStatus("acme").Running },
		readyTimeout, readyPoll)

	err = m.StopInstance("acme")
	var genErr *GenerationError
	require.True(t, errors.As(err, &genErr), "a crash's lost record must be reported, got %v", err)
	assert.Equal(t, "save", genErr.Op)
}

func TestManager_NamedServerInstanceRunsBesideTheTenantAsItsOwnUser(t *testing.T) {
	keys := &fixedKeys{keys: map[string][]byte{"web": key(1), InstanceID("web"): key(2)}}
	m, stateDir := newStateManager(t, keys)
	ctx := context.Background()

	require.NoError(t, m.Start(ctx, "web"))
	require.NoError(t, m.StartInstance(ctx, InstanceSpec{Name: "web", Mode: ModeServer, RunAs: self()}))

	st := m.InstanceStatus("web")
	assert.True(t, st.Running)
	assert.Equal(t, "web", st.Instance)
	assert.Empty(t, st.Tenant)
	assert.Equal(t, ModeServer, st.Mode)
	assert.NotEqual(t, m.Status("web").Socket, st.Socket, "the instance and the tenant are separate vTPMs")

	info, err := os.Stat(st.Socket)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the socket is 0600")
	procStatus, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", st.PID))
	require.NoError(t, err)
	assert.Contains(t, string(procStatus), fmt.Sprintf("Uid:\t%d\t", self().UID))

	tpm, err := m.InstanceTransport("web")
	require.NoError(t, err)
	defineNV(t, tpm, []byte("instance"))
	require.NoError(t, tpm.Close())
	tenantTPM, err := m.Transport("web")
	require.NoError(t, err)
	_, err = tpm2.NVReadPublic{NVIndex: testNVIndex}.Execute(tenantTPM)
	assert.Error(t, err, "the instance's NV must not appear in the tenant's vTPM")
	require.NoError(t, tenantTPM.Close())

	require.NoError(t, m.StopInstance("web"))
	assert.False(t, m.InstanceStatus("web").Running)
	assert.True(t, m.Status("web").Running, "stopping the instance leaves the tenant's vTPM")
	rec, ok, err := m.generations.Load(InstanceID("web"))
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, uint64(1), rec.Generation)
	for name := range stateFiles(t, filepath.Join(stateDir, instancesDir, "web")) {
		info, err := os.Stat(filepath.Join(stateDir, instancesDir, "web", name))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "%s", name)
	}
	require.NoError(t, m.Stop("web"))
}

func TestManager_QEMUInstanceExposesOnlyItsControlChannel(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("vm1"): key(3)}})
	ctx := context.Background()

	require.NoError(t, m.StartInstance(ctx, InstanceSpec{Name: "vm1", Mode: ModeQEMU, RunAs: self()}))
	st := m.InstanceStatus("vm1")
	assert.True(t, st.Running)
	assert.Equal(t, ModeQEMU, st.Mode)
	assert.Empty(t, st.Socket)
	require.NotEmpty(t, st.Control)
	info, err := os.Stat(st.Control)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the control socket is 0600")
	require.NoError(t, probeCtrl(st.Control))

	_, err = m.InstanceTransport("vm1")
	assert.ErrorIs(t, err, ErrControlMode)
	err = m.StartInstance(ctx, InstanceSpec{Name: "vm1", Mode: ModeServer, RunAs: self()})
	assert.ErrorIs(t, err, ErrModeConflict)
	require.NoError(t, m.StartInstance(ctx, InstanceSpec{Name: "vm1", Mode: ModeQEMU, RunAs: self()}), "same mode is a no-op")

	require.NoError(t, m.StopInstance("vm1"))
	_, ok, err := m.generations.Load(InstanceID("vm1"))
	require.NoError(t, err)
	assert.True(t, ok, "a qemu-mode stop records its generation")
	_, err = os.Stat(filepath.Join(stateDir, instancesDir, "vm1"))
	require.NoError(t, err)
}

func TestManager_StartInstanceRefusesBadSpecs(t *testing.T) {
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{}})
	ctx := context.Background()
	cases := map[string]struct {
		spec InstanceSpec
		want error
	}{
		"empty name":   {InstanceSpec{Mode: ModeServer, RunAs: self()}, ErrInvalidTenant},
		"path name":    {InstanceSpec{Name: "a/b", Mode: ModeServer, RunAs: self()}, ErrInvalidTenant},
		"no mode":      {InstanceSpec{Name: "a", RunAs: self()}, ErrInvalidMode},
		"unknown mode": {InstanceSpec{Name: "a", Mode: "kvm", RunAs: self()}, ErrInvalidMode},
		"no user":      {InstanceSpec{Name: "a", Mode: ModeServer}, ErrRunAsRequired},
		"root user":    {InstanceSpec{Name: "a", Mode: ModeServer, RunAs: &Credential{UID: 0, GID: 1000}}, ErrRunAsRoot},
		"root group":   {InstanceSpec{Name: "a", Mode: ModeServer, RunAs: &Credential{UID: 1000, GID: 0}}, ErrRunAsRoot},
		"comma name":   {InstanceSpec{Name: "a,dir=/x", Mode: ModeServer, RunAs: self()}, ErrInvalidTenant},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, m.StartInstance(ctx, tc.spec), tc.want)
		})
	}
	for _, reserved := range []string{InstanceID("x"), generationsDir} {
		assert.ErrorIs(t, m.Start(ctx, reserved), ErrInvalidTenant, "a tenant cannot take the reserved ID %q", reserved)
	}
	assert.ErrorIs(t, m.StopInstance("a"), ErrNotRunning)
	_, err := m.InstanceTransport("a")
	assert.ErrorIs(t, err, ErrNotRunning)
}

func TestInstanceArgs_SelectTheControlMode(t *testing.T) {
	server := (&instance{mode: ModeServer, stateDir: "/s", socket: "/r/tpm.sock", ctrl: "/r/ctrl.sock"}).args()
	qemu := (&instance{mode: ModeQEMU, stateDir: "/s", socket: "/r/tpm.sock", ctrl: "/r/ctrl.sock"}).args()
	joined := func(a []string) string { return strings.Join(a, " ") }
	assert.Contains(t, joined(server), "--server type=unixio,fd=4")
	assert.NotContains(t, joined(server), "--ctrl")
	assert.Contains(t, joined(qemu), "--ctrl type=unixio,fd=4")
	for _, a := range [][]string{server, qemu} {
		assert.NotContains(t, joined(a), "path=", "swtpm binds no socket: it inherits the Manager's")
	}
	assert.NotContains(t, joined(qemu), "--server")
	assert.NotContains(t, joined(qemu), "startup-clear", "QEMU initializes the TPM itself")
	for _, a := range [][]string{server, qemu} {
		assert.Contains(t, joined(a), "--key fd=3,mode=aes-256-cbc,format=binary")
		assert.Contains(t, joined(a), "dir=/s,mode=0600")
	}
}

// TestValidateTenant_ReservesOnlyIDsNoTenantCanTake proves the Manager's
// reserved names are exactly those with a ':', which storage refuses in
// every tenant ID as well: tenant IDs the old "_instance-" and
// "_generations" reservations refused are valid again.
func TestValidateTenant_ReservesOnlyIDsNoTenantCanTake(t *testing.T) {
	for _, id := range []string{"_instance-vm1", "_instance-", "_generations", "instance-vm1", "acme"} {
		assert.NoError(t, validateTenant(id), "%q is a valid tenant ID", id)
		assert.NoError(t, storage.ValidateTenantID(id))
	}
	for _, id := range []string{InstanceID("vm1"), generationsDir, instancesDir} {
		assert.ErrorIs(t, validateTenant(id), ErrInvalidTenant, "%q is the Manager's", id)
		assert.Error(t, storage.ValidateTenantID(id), "%q is no tenant ID storage accepts", id)
	}
}

// countingListener accepts connections at a socket of its own and counts
// them, answering none.
func countingListener(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	dir, err := os.MkdirTemp("", "other")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	var accepted atomic.Int64
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	return path, &accepted
}

// plantLink replaces the socket at path with a link to target, as a user
// who could write the socket's directory would.
func plantLink(t *testing.T, path, target string) {
	t.Helper()
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Symlink(target, path))
}

func TestManager_InstanceTransportNeverReachesALinkedSocket(t *testing.T) {
	keys := &fixedKeys{keys: map[string][]byte{"other": key(1), InstanceID("a"): key(2)}}
	m, _ := newStateManager(t, keys)
	ctx := context.Background()
	require.NoError(t, m.Start(ctx, "other"))
	require.NoError(t, startNamed(t, m, "a"))
	defer func() { require.NoError(t, m.StopInstance("a")) }()

	plantLink(t, m.InstanceStatus("a").Socket, m.Status("other").Socket)
	tpm, err := m.InstanceTransport("a")
	require.NoError(t, err)
	_, err = tpm2.GetRandom{BytesRequested: 1}.Execute(tpm)
	assert.ErrorIs(t, err, ErrSocketNotManaged, "a command must never reach another tenant's vTPM")
	require.NoError(t, tpm.Close())
}

func TestInstanceProbe_RefusesALinkedSocket(t *testing.T) {
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{"other": key(1)}})
	require.NoError(t, m.Start(context.Background(), "other"))
	other := m.Status("other").Socket
	dir, err := os.MkdirTemp("", "probe")
	require.NoError(t, err)
	defer func() { require.NoError(t, os.RemoveAll(dir)) }()
	link := filepath.Join(dir, "tpm.sock")
	require.NoError(t, os.Symlink(other, link))
	require.NoError(t, probeReady(link), "control: the linked TPM answers a plain probe")

	inst := &instance{mode: ModeServer, socket: link}
	assert.ErrorIs(t, inst.probe(), ErrSocketNotManaged, "readiness must never be another TPM's answer")
	ctrlInst := &instance{mode: ModeQEMU, ctrl: link}
	assert.ErrorIs(t, ctrlInst.probe(), ErrSocketNotManaged)
}

func TestManager_StartBindsTheInstanceSocketItself(t *testing.T) {
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	other, accepted := countingListener(t)
	sock := filepath.Join(m.cfg.RunDir, instancesDir, "a", "tpm.sock")
	require.NoError(t, os.MkdirAll(filepath.Dir(sock), 0o700))
	require.NoError(t, os.Symlink(other, sock))

	require.NoError(t, startNamed(t, m, "a"))
	defer func() { require.NoError(t, m.StopInstance("a")) }()
	info, err := os.Lstat(m.InstanceStatus("a").Socket)
	require.NoError(t, err)
	assert.Equal(t, os.ModeSocket, info.Mode().Type(), "the planted link is replaced by the Manager's socket")
	assert.Zero(t, accepted.Load(), "neither the probe nor a command reaches the planted link's target")
	conn, err := dialManaged(m.InstanceStatus("a").Socket, time.Second)
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	owner, err := dirOwner(filepath.Dir(m.InstanceStatus("a").Socket))
	require.NoError(t, err)
	assert.Equal(t, os.Geteuid(), owner, "the socket directory is the Manager's")
}

func TestProbeCtrl_NoSocketIsNotReady(t *testing.T) {
	err := probeCtrl(filepath.Join(t.TempDir(), "none"))
	assert.Error(t, err)
}

func TestManager_CommaNeverEntersSwtpmOptions(t *testing.T) {
	assert.ErrorIs(t, ValidateName("a,b"), ErrInvalidTenant)
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{}})
	assert.ErrorIs(t, m.Start(context.Background(), "a,mode=0666"), ErrInvalidTenant)
	_, err := NewManager(Config{StateDir: t.TempDir() + ",x", RunDir: t.TempDir()}, &fixedKeys{})
	assert.ErrorIs(t, err, ErrInvalidDir)
	_, err = NewManager(Config{StateDir: t.TempDir(), RunDir: t.TempDir() + ",x"}, &fixedKeys{})
	assert.ErrorIs(t, err, ErrInvalidDir)
}

func TestManager_NamedInstanceUserIsItsOwn(t *testing.T) {
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1), InstanceID("b"): key(2)}})
	m.ownUserAllowed = false
	own := &Credential{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
	refused := ErrRunAsShared
	if os.Geteuid() == 0 {
		refused = ErrRunAsRoot // root's own user is refused as root
	}
	assert.ErrorIs(t, m.StartInstance(context.Background(), InstanceSpec{Name: "a", Mode: ModeServer, RunAs: own}),
		refused, "the Manager's own user is refused")
	m.ownUserAllowed = true

	require.NoError(t, startNamed(t, m, "a"))
	assert.ErrorIs(t, startNamed(t, m, "b"), ErrRunAsShared, "a user running one instance is refused for another")
	require.NoError(t, m.StopInstance("a"))
	assert.ErrorIs(t, startNamed(t, m, "b"), ErrRunAsShared, "the binding outlives the process")
	require.NoError(t, startNamed(t, m, "a"), "the instance's own user starts it again")
	require.NoError(t, m.StopInstance("a"))
}

func TestManager_NamedInstancesLeaveStateDirAndRunDirAsTheyAre(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	require.NoError(t, os.Chmod(stateDir, 0o700))
	require.NoError(t, os.Chmod(m.cfg.RunDir, 0o700))
	require.NoError(t, startNamed(t, m, "a"), "the default layout starts")
	defer func() { require.NoError(t, m.StopInstance("a")) }()
	for _, root := range []string{stateDir, m.cfg.RunDir} {
		info, err := os.Stat(root)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "%s is never opened up", root)
		parent := filepath.Join(root, instancesDir)
		info, err = os.Lstat(parent)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o711), info.Mode().Perm(), "%s: search only", parent)
		owner, err := dirOwner(parent)
		require.NoError(t, err)
		assert.Equal(t, os.Geteuid(), owner, "%s is the Manager's", parent)
	}
	for _, dir := range []string{filepath.Join(stateDir, instancesDir, "a"), filepath.Join(m.cfg.RunDir, instancesDir, "a")} {
		info, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "%s", dir)
	}
	info, err := os.Stat(filepath.Join(stateDir, generationsDir))
	if err == nil {
		assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "the records stay the Manager's")
	}
}

func TestManager_InstanceParentWritableByOthersIsRefused(t *testing.T) {
	for _, root := range []string{"state", "run"} {
		t.Run(root, func(t *testing.T) {
			m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
			dir := stateDir
			if root == "run" {
				dir = m.cfg.RunDir
			}
			parent := filepath.Join(dir, instancesDir)
			require.NoError(t, os.Mkdir(parent, 0o700))
			require.NoError(t, os.Chmod(parent, 0o733))
			assert.ErrorIs(t, startNamed(t, m, "a"), ErrUnsafeInstanceDir)

			require.NoError(t, os.Remove(parent))
			require.NoError(t, os.Symlink(t.TempDir(), parent))
			assert.ErrorIs(t, startNamed(t, m, "a"), ErrUnsafeInstanceDir, "a link in place of the parent is refused")
			assert.False(t, m.InstanceStatus("a").Running)
		})
	}
}

func TestManager_InstanceReachesItsStateThroughAnInheritedDescriptor(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	require.NoError(t, startNamed(t, m, "a"))
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", m.InstanceStatus("a").PID))
	require.NoError(t, err)
	assert.Contains(t, string(cmdline), "dir=/proc/self/fd/5,", "swtpm gets no path under StateDir")
	assert.NotContains(t, string(cmdline), stateDir)
	require.NoError(t, m.StopInstance("a"))
	stateFiles(t, filepath.Join(stateDir, instancesDir, "a"))
}

// TestManager_NamedInstanceRunsAsADistinctUser runs an instance as another
// user from fresh default directories, which only root can do.
func TestManager_NamedInstanceRunsAsADistinctUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("switching to another user needs root")
	}
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1), InstanceID("b"): key(2)}})
	m.ownUserAllowed = false
	require.NoError(t, os.Remove(stateDir))
	require.NoError(t, os.Remove(m.cfg.RunDir))
	nobody := &Credential{UID: 65534, GID: 65534}
	ctx := context.Background()
	require.NoError(t, m.StartInstance(ctx, InstanceSpec{Name: "a", Mode: ModeServer, RunAs: nobody}))
	dir := filepath.Join(stateDir, instancesDir, "a")
	owner, err := dirOwner(dir)
	require.NoError(t, err)
	assert.Equal(t, 65534, owner, "the running instance's user holds its state")
	procStatus, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", m.InstanceStatus("a").PID))
	require.NoError(t, err)
	assert.Contains(t, string(procStatus), "Uid:\t65534\t")
	assert.ErrorIs(t, m.StartInstance(ctx, InstanceSpec{Name: "b", Mode: ModeServer, RunAs: nobody}), ErrRunAsShared)
	require.NoError(t, m.StopInstance("a"))
	owner, err = dirOwner(dir)
	require.NoError(t, err)
	assert.Equal(t, os.Geteuid(), owner, "a stopped instance's state is parked with the Manager")
	assert.ErrorIs(t, m.StartInstance(ctx, InstanceSpec{Name: "b", Mode: ModeServer, RunAs: nobody}), ErrRunAsShared,
		"the record keeps the parked name's user bound")
	other := &Credential{UID: 65533, GID: 65533}
	assert.ErrorIs(t, m.StartInstance(ctx, InstanceSpec{Name: "a", Mode: ModeServer, RunAs: other}), ErrRunAsShared,
		"the name stays bound to its user")
}

func TestManager_CloseStopsNamedInstances(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	require.NoError(t, startNamed(t, m, "a"))
	pid := m.InstanceStatus("a").PID
	require.NoError(t, m.Close())
	proc, err := os.FindProcess(pid)
	require.NoError(t, err)
	assert.Error(t, proc.Signal(syscall.Signal(0)), "Close leaves no named instance running")
	g := &fileGenerations{dir: filepath.Join(stateDir, generationsDir)}
	_, ok, err := g.Load(InstanceID("a"))
	require.NoError(t, err)
	assert.True(t, ok, "Close records the final generation")
}

// TestManager_InstancesStartWithoutTheManagersEnvironment proves a named
// instance's process does not inherit the Manager's environment -- a
// credential the daemon holds in a variable must not cross into a process
// that runs as the instance's own user -- while a tenant vTPM, which runs as
// the Manager, keeps it as it did before named instances.
func TestManager_InstancesStartWithoutTheManagersEnvironment(t *testing.T) {
	const sentinel = "XKMS_VTPM_TEST_SENTINEL_SECRET"
	t.Setenv(sentinel, "manager-only-credential")
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1), "acme": key(2)}})
	require.NoError(t, startNamed(t, m, "a"))
	require.NoError(t, m.Start(context.Background(), "acme"))
	environOf := func(pid int) map[string]bool {
		environ, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
		require.NoError(t, err)
		keys := map[string]bool{}
		for _, kv := range strings.Split(strings.TrimRight(string(environ), "\x00"), "\x00") {
			if kv != "" {
				name, _, _ := strings.Cut(kv, "=")
				keys[name] = true
			}
		}
		return keys
	}
	for name := range environOf(m.InstanceStatus("a").PID) {
		assert.NotEqual(t, sentinel, name, "the named instance inherits the Manager's environment")
		assert.Contains(t, childEnvAllowlist, name, "the named instance carries %q, which is not on the allowlist", name)
	}
	assert.True(t, environOf(m.Status("acme").PID)[sentinel], "a tenant vTPM keeps the Manager's environment, as before named instances")
}

// blockingGenerations is a generationStore whose Save waits for release.
type blockingGenerations struct {
	fileGenerations
	saving  chan struct{}
	release chan struct{}
	err     error // when set, Save fails with it once released
}

func (b *blockingGenerations) Save(id string, g generation) error {
	close(b.saving)
	<-b.release
	if b.err != nil {
		return b.err
	}
	return b.fileGenerations.Save(id, g)
}

func TestManager_StopHoldsTheIDUntilTheGenerationIsRecorded(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	gens := &blockingGenerations{fileGenerations: fileGenerations{dir: filepath.Join(stateDir, generationsDir)},
		saving: make(chan struct{}), release: make(chan struct{})}
	m.generations = gens
	require.NoError(t, startNamed(t, m, "a"))

	stopped := make(chan error, 1)
	go func() { stopped <- m.StopInstance("a") }()
	<-gens.saving
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := m.StartInstance(ctx, InstanceSpec{Name: "a", Mode: ModeServer, RunAs: self()})
	assert.ErrorIs(t, err, context.DeadlineExceeded, "a start waits while the last exit is recorded")
	assert.NotErrorIs(t, err, ErrStateMismatch)

	close(gens.release)
	require.NoError(t, <-stopped)
	m.generations = &gens.fileGenerations
	require.NoError(t, startNamed(t, m, "a"), "the recorded state starts once the ID is released")
	require.NoError(t, m.StopInstance("a"))
}

// TestManager_CloseWaitsForAStopInFlight proves Close returns only once a
// Stop that was already running has recorded the instance's last exit.
func TestManager_CloseWaitsForAStopInFlight(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	gens := &blockingGenerations{fileGenerations: fileGenerations{dir: filepath.Join(stateDir, generationsDir)},
		saving: make(chan struct{}), release: make(chan struct{})}
	m.generations = gens
	require.NoError(t, startNamed(t, m, "a"))

	stopped := make(chan error, 1)
	go func() { stopped <- m.StopInstance("a") }()
	<-gens.saving
	closed := make(chan error, 1)
	go func() { closed <- m.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close returned (%v) while a stop was still recording", err)
	case <-time.After(200 * time.Millisecond):
	}

	close(gens.release)
	require.NoError(t, <-closed)
	require.NoError(t, <-stopped)
	_, ok, err := gens.Load(InstanceID("a"))
	require.NoError(t, err)
	assert.True(t, ok, "the last exit is recorded by the time Close returns")
}

// TestManager_CloseReportsAStopInFlightThatFailedToRecord proves Close, which
// waits for a concurrent StopInstance, reports that stop's failure to record
// the generation rather than a clean shutdown.
func TestManager_CloseReportsAStopInFlightThatFailedToRecord(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	saveErr := errors.New("disk full")
	gens := &blockingGenerations{fileGenerations: fileGenerations{dir: filepath.Join(stateDir, generationsDir)},
		saving: make(chan struct{}), release: make(chan struct{}), err: saveErr}
	m.generations = gens
	require.NoError(t, startNamed(t, m, "a"))

	stopped := make(chan error, 1)
	go func() { stopped <- m.StopInstance("a") }()
	<-gens.saving
	closed := make(chan error, 1)
	go func() { closed <- m.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close returned (%v) while a stop was still recording", err)
	case <-time.After(200 * time.Millisecond):
	}

	close(gens.release)
	require.ErrorIs(t, <-closed, saveErr, "Close reports the failed record of the stop it waited for")
	require.ErrorIs(t, <-stopped, saveErr)
}

// TestManager_AnExitThatWasNotRecordedRefusesEveryLaterStart proves a
// failed generation write is never forgotten: the next start -- also by a
// new Manager, and also when the failure could only be kept in memory -- is
// refused with a *StateMismatchError marked Unrecorded.
func TestManager_AnExitThatWasNotRecordedRefusesEveryLaterStart(t *testing.T) {
	keys := &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1), InstanceID("beta"): key(2)}}
	m, stateDir := newStateManager(t, keys)
	gensDir := filepath.Join(stateDir, generationsDir)
	working := m.generations
	m.generations = &failingGenerations{fileGenerations: fileGenerations{dir: gensDir}}

	require.NoError(t, startNamed(t, m, "acme"))
	require.Error(t, m.StopInstance("acme"))
	m.generations = working
	refusedUnrecorded := func(err error) {
		t.Helper()
		var mismatch *StateMismatchError
		require.True(t, errors.As(err, &mismatch), "got %v", err)
		assert.True(t, mismatch.Unrecorded)
		assert.ErrorIs(t, err, ErrStateMismatch)
	}
	refusedUnrecorded(startNamed(t, m, "acme"))

	require.NoError(t, m.Close())
	again, err := NewManager(Config{StateDir: stateDir, RunDir: m.cfg.RunDir}, keys)
	require.NoError(t, err)
	again.ownUserAllowed = true
	t.Cleanup(func() { require.NoError(t, again.Close()) })
	refusedUnrecorded(startNamed(t, again, "acme"))

	// beta's failure cannot be marked again on disk: the mark its start
	// wrote stays, and the failure is also kept in memory. beta runs as the
	// test's user too, which acme holds while its state exists.
	require.NoError(t, os.RemoveAll(filepath.Join(stateDir, instancesDir, "acme")))
	require.NoError(t, startNamed(t, again, "beta"))
	betaMark := filepath.Join(gensDir, InstanceID("beta")+unrecordedSuffix)
	again.generations = &failingGenerations{fileGenerations: fileGenerations{dir: gensDir}}
	require.NoError(t, os.Chmod(betaMark, 0o400))
	require.Error(t, again.StopInstance("beta"))
	assert.FileExists(t, betaMark, "the start's mark stays")
	again.generations = &fileGenerations{dir: gensDir}
	refusedUnrecorded(startNamed(t, again, "beta"))
	if os.Geteuid() != 0 {
		// The mark could not be written again: the Manager keeps it in
		// memory, also once the file is gone.
		require.NoError(t, os.Remove(betaMark))
		refusedUnrecorded(startNamed(t, again, "beta"))
	}
}

// recordingFS is a recordFS that logs each step of a record write and
// fails the step named fail.
type recordingFS struct {
	osRecordFS
	steps []string
	fail  string
}

func (r *recordingFS) step(name string) error {
	r.steps = append(r.steps, name)
	if name == r.fail {
		return fmt.Errorf("injected %s failure", name)
	}
	return nil
}

func (r *recordingFS) CreateTemp(dir, pattern string) (recordFile, error) {
	if err := r.step("create"); err != nil {
		return nil, err
	}
	f, err := r.osRecordFS.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	return &recordingFile{recordFile: f, fs: r}, nil
}

func (r *recordingFS) Rename(oldpath, newpath string) error {
	if err := r.step("rename"); err != nil {
		return err
	}
	return r.osRecordFS.Rename(oldpath, newpath)
}

func (r *recordingFS) SyncDir(dir string) error {
	if err := r.step("syncdir"); err != nil {
		return err
	}
	return r.osRecordFS.SyncDir(dir)
}

type recordingFile struct {
	recordFile
	fs *recordingFS
}

func (f *recordingFile) Write(p []byte) (int, error) {
	if err := f.fs.step("write"); err != nil {
		return 0, err
	}
	return f.recordFile.Write(p)
}

func (f *recordingFile) Sync() error {
	if err := f.fs.step("sync"); err != nil {
		return err
	}
	return f.recordFile.Sync()
}

func (f *recordingFile) Close() error {
	_ = f.fs.step("close")
	return f.recordFile.Close()
}

// TestFileGenerations_SaveIsDurableAndLeavesTheOldRecordOnFailure proves a
// record is written to a temporary file, synced, closed, renamed into place
// and the directory synced -- in that order -- and that a failure before
// the rename leaves the previous record, with no temporary file behind.
func TestFileGenerations_SaveIsDurableAndLeavesTheOldRecordOnFailure(t *testing.T) {
	dir := t.TempDir()
	rec := &recordingFS{}
	g := &fileGenerations{dir: dir, fs: rec}
	require.NoError(t, g.Save("instance:a", generation{Generation: 1, Digest: "one"}))
	assert.Equal(t, []string{"create", "write", "sync", "close", "rename", "syncdir"}, rec.steps)

	for _, fail := range []string{"write", "sync", "rename", "syncdir"} {
		rec := &recordingFS{fail: fail}
		g := &fileGenerations{dir: dir, fs: rec}
		require.Error(t, g.Save("instance:a", generation{Generation: 2, Digest: "two"}), fail)
		got, ok, err := g.Load("instance:a")
		require.NoError(t, err)
		require.True(t, ok)
		if fail == "syncdir" {
			assert.Equal(t, uint64(2), got.Generation, "the rename happened; only its durability failed")
			continue
		}
		assert.Equal(t, uint64(1), got.Generation, "a failed %s keeps the previous record", fail)
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Len(t, entries, 1, "no temporary file is left after a failed %s", fail)
	}
}

func TestManager_StartRefusesAnInstanceWhoseRestartFailed(t *testing.T) {
	keys := &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}}
	m, _ := newStateManager(t, keys)
	require.NoError(t, startNamed(t, m, "acme"))
	keys.mu.Lock()
	keys.err = errors.New("unseal refused")
	keys.mu.Unlock()
	proc, err := os.FindProcess(m.InstanceStatus("acme").PID)
	require.NoError(t, err)
	require.NoError(t, proc.Signal(syscall.SIGKILL))

	var keyErr *StateKeyError
	require.Eventually(t, func() bool {
		return errors.As(startNamed(t, m, "acme"), &keyErr)
	}, readyTimeout, readyPoll, "a start over a failed restart reports the failure")
	assert.ErrorIs(t, startNamed(t, m, "acme"), ErrNotRunning)
	require.NoError(t, m.StopInstance("acme"))
}

// TestManager_StateKeyLeavesTheProvidersSliceIntact proves the Manager
// never writes the slice a StateKeyProvider returned: it clears only its own
// copy, so a provider that keeps its key and returns the same slice again
// still holds it after a start that succeeded and after one that failed.
func TestManager_StateKeyLeavesTheProvidersSliceIntact(t *testing.T) {
	keys := &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1), "acme": key(2)}}
	m, _ := newStateManager(t, keys)
	require.NoError(t, startNamed(t, m, "a"))
	require.NoError(t, m.Start(context.Background(), "acme"))

	keys.mu.Lock()
	issued := keys.issued
	keys.mu.Unlock()
	require.Len(t, issued, 2)
	assert.Equal(t, key(1), issued[0], "the Manager wrote the provider's slice")
	assert.Equal(t, key(2), issued[1], "the Manager wrote the provider's slice")
	require.NoError(t, m.StopInstance("a"))
	require.NoError(t, startNamed(t, m, "a"), "the provider's own key is untouched")
	require.NoError(t, m.StopInstance("a"))

	// A provider that returns the same backing slice at every start, as
	// one that keeps its key may, supplies it intact again after a start
	// that failed and after one that succeeded.
	stable := stableKey(key(3))
	sm, err := NewManager(Config{StateDir: t.TempDir(), RunDir: shortRunDir(t)}, stable)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sm.Close()) })
	require.NoError(t, sm.Start(context.Background(), "globex"))
	require.NoError(t, sm.Stop("globex"))
	assert.Equal(t, key(3), []byte(stable), "a successful start cleared the provider's key")
	require.NoError(t, sm.Start(context.Background(), "globex"), "the state written under the key opens again")
	require.NoError(t, sm.Stop("globex"))

	short := stableKey(key(4)[:StateKeySize-1])
	fm, err := NewManager(Config{StateDir: t.TempDir(), RunDir: shortRunDir(t)}, short)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, fm.Close()) })
	var sizeErr *StateKeySizeError
	require.ErrorAs(t, fm.Start(context.Background(), "globex"), &sizeErr)
	assert.Equal(t, key(4)[:StateKeySize-1], []byte(short), "a failed start cleared the provider's key")
}

// stableKey is a StateKeyProvider that keeps its key and returns the same
// backing slice at every call.
type stableKey []byte

// StateKey returns the key itself, not a copy.
func (k stableKey) StateKey(string) ([]byte, error) { return k, nil }

// shortRunDir returns a run directory whose path leaves room for a socket
// name.
func shortRunDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vtpm")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	return dir
}

func TestManager_TenantMethodsRefuseNamedInstanceIDs(t *testing.T) {
	m, _ := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	require.NoError(t, startNamed(t, m, "a"))
	defer func() { require.NoError(t, m.StopInstance("a")) }()
	_, err := m.Transport(InstanceID("a"))
	assert.ErrorIs(t, err, ErrInvalidTenant)
	st := m.Status(InstanceID("a"))
	assert.False(t, st.Running)
	assert.Zero(t, st.PID)
	assert.Empty(t, st.Socket)
	assert.ErrorIs(t, m.Stop(InstanceID("a")), ErrInvalidTenant)
	assert.False(t, m.InstanceStatus("a,b").Running)
}

func TestStateDigest_RefusesALinkAndAnOversizedFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tpm2-00.permall"), []byte("state"), 0o600))
	_, files, err := stateDigest(dir)
	require.NoError(t, err)
	assert.Equal(t, 1, files)

	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.WriteFile(target, []byte("other"), 0o600))
	linked := t.TempDir()
	require.NoError(t, os.Symlink(target, filepath.Join(linked, "tpm2-00.permall")))
	_, _, err = stateDigest(linked)
	assert.ErrorIs(t, err, errNotRegular, "a link at a state filename is refused")

	big := t.TempDir()
	f, err := os.Create(filepath.Join(big, "tpm2-00.permall"))
	require.NoError(t, err)
	require.NoError(t, f.Truncate(maxStateFileSize+1))
	require.NoError(t, f.Close())
	_, _, err = stateDigest(big)
	assert.ErrorIs(t, err, errStateFileTooLarge)
}

// TestManager_ParkGivesEveryStateFileToTheManager proves that once a named
// instance stops, every state file is the Manager's, mode 0600 -- also a
// file the instance's user added, with a mode of its own, while it ran.
func TestManager_ParkGivesEveryStateFileToTheManager(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("acme"): key(1)}})
	require.NoError(t, startNamed(t, m, "acme"))
	dir := filepath.Join(stateDir, instancesDir, "acme")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0o600))
	require.NoError(t, os.Chmod(filepath.Join(dir, "extra"), 0o644))
	require.NoError(t, m.StopInstance("acme"))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	for _, e := range entries {
		info, err := os.Lstat(filepath.Join(dir, e.Name()))
		require.NoError(t, err)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "%s after park", e.Name())
		assert.Equal(t, uint32(os.Geteuid()), st.Uid, "%s after park", e.Name())
	}
	require.NoError(t, startNamed(t, m, "acme"), "the parked state is the state recorded")
	require.NoError(t, m.StopInstance("acme"))
}

// TestStateDigest_RefusesAHardLinkedFile proves a state file with a second
// link -- one its holder could write after the park -- is refused, and that
// parking leaves such a file as it is.
func TestStateDigest_RefusesAHardLinkedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tpm2-00.permall")
	require.NoError(t, os.WriteFile(path, []byte("state"), 0o600))
	require.NoError(t, os.Chmod(path, 0o644))
	require.NoError(t, os.Link(path, filepath.Join(t.TempDir(), "kept")))
	_, _, err := stateDigest(dir)
	assert.ErrorIs(t, err, errLinkedStateFile)

	require.NoError(t, ownStateFiles(dir, os.Geteuid(), os.Getegid()))
	info, err := os.Lstat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(), "a linked file is not changed through its other link")
}

// TestManager_InstanceUserIsBoundForAsLongAsItsStateExists proves a named
// instance's user stays its own from the start that created its state --
// before any exit is recorded -- until that state is gone: another instance
// cannot take the user, nor the instance another user.
func TestManager_InstanceUserIsBoundForAsLongAsItsStateExists(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{})
	named := func(name string, uid uint32) *instance {
		inst := m.newInstance(InstanceID(name), ModeServer)
		inst.name = name
		inst.runAs = &Credential{UID: uid, GID: uid}
		inst.stateDir = filepath.Join(stateDir, instancesDir, name)
		return inst
	}
	check := func(inst *instance) error {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.checkRunAs(inst)
	}

	// a's first start passed its checks and created its state; no exit of
	// it was ever recorded, and the parked directory is the Manager's.
	require.NoError(t, check(named("a", 4242)))
	require.NoError(t, os.Mkdir(filepath.Join(stateDir, instancesDir, "a"), 0o700))

	assert.ErrorIs(t, check(named("b", 4242)), ErrRunAsShared, "another instance cannot take a's user")
	assert.ErrorIs(t, check(named("a", 4243)), ErrRunAsShared, "a cannot move to another user")
	require.NoError(t, check(named("a", 4242)), "a keeps its own user")

	require.NoError(t, os.RemoveAll(filepath.Join(stateDir, instancesDir, "a")))
	assert.NoError(t, check(named("b", 4242)), "once a's state is gone its user is free")
}

// TestManager_AFailedFirstStartReservesNothing proves a named instance's
// first start that fails before any state is written -- here for want of its
// state key -- leaves no state directory and no uid binding: the name is not
// kept bound to a user it never ran as.
func TestManager_AFailedFirstStartReservesNothing(t *testing.T) {
	keys := &fixedKeys{err: errors.New("unseal refused")}
	m, stateDir := newStateManager(t, keys)
	require.Error(t, startNamed(t, m, "a"))
	assert.NoDirExists(t, filepath.Join(stateDir, instancesDir, "a"), "the failed start leaves no state directory")
	assert.NoFileExists(t, m.uidBindingPath(InstanceID("a")), "the failed start leaves no uid binding")

	// Once the key is there, the first start that succeeds keeps both.
	keys.mu.Lock()
	keys.err, keys.keys = nil, map[string][]byte{InstanceID("a"): key(1)}
	keys.mu.Unlock()
	require.NoError(t, startNamed(t, m, "a"))
	require.NoError(t, m.StopInstance("a"))
	assert.DirExists(t, filepath.Join(stateDir, instancesDir, "a"))
	assert.FileExists(t, m.uidBindingPath(InstanceID("a")))

	// A later start that fails keeps the state and the binding.
	keys.mu.Lock()
	keys.err = errors.New("unseal refused")
	keys.mu.Unlock()
	require.Error(t, startNamed(t, m, "a"))
	assert.DirExists(t, filepath.Join(stateDir, instancesDir, "a"))
	assert.FileExists(t, m.uidBindingPath(InstanceID("a")))
}

// TestManager_ARunIsMarkedUntilItsExitIsRecorded proves a named instance's
// run is durably marked in progress while its swtpm may change the state:
// a Manager that dies before recording the exit leaves the mark, so the
// next start is refused as an unrecorded exit. The mark goes once the exit
// is recorded, and a start that cannot write it is refused.
func TestManager_ARunIsMarkedUntilItsExitIsRecorded(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	gensDir := filepath.Join(stateDir, generationsDir)
	marker := filepath.Join(gensDir, InstanceID("a")+unrecordedSuffix)

	require.NoError(t, startNamed(t, m, "a"))
	assert.FileExists(t, marker, "a running instance is marked")
	require.NoError(t, m.StopInstance("a"))
	assert.NoFileExists(t, marker, "the mark goes once the exit is recorded")

	if os.Geteuid() == 0 {
		t.Log("root writes a read-only directory: the refused mark is not checked")
		return
	}
	require.NoError(t, os.Chmod(gensDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(gensDir, 0o700) })
	err := startNamed(t, m, "a")
	var genErr *GenerationError
	require.ErrorAs(t, err, &genErr, "a start that cannot mark its run is refused")
	assert.Equal(t, "mark", genErr.Op)
	assert.False(t, m.InstanceStatus("a").Running)
	require.NoError(t, os.Chmod(gensDir, 0o700))
	require.NoError(t, startNamed(t, m, "a"))
	require.NoError(t, m.StopInstance("a"))
}

// TestManager_ADescriptorOpenedBeforeTheStartWritesNothingSwtpmSees proves
// the start check moves each state file to a fresh inode: a descriptor the
// instance's user opened before the park writes only the old, unlinked
// inode, never the state swtpm was handed or the next record.
func TestManager_ADescriptorOpenedBeforeTheStartWritesNothingSwtpmSees(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	require.NoError(t, startNamed(t, m, "a"))
	require.NoError(t, m.StopInstance("a"))
	state := filepath.Join(stateDir, instancesDir, "a", "tpm2-00.permall")
	before, err := os.ReadFile(state)
	require.NoError(t, err)

	// Opened while the user still held the state, i.e. before the park.
	require.NoError(t, os.Chmod(state, 0o600))
	held, err := os.OpenFile(state, os.O_WRONLY, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = held.Close() })
	var oldIno uint64
	if info, err := held.Stat(); assert.NoError(t, err) {
		oldIno = info.Sys().(*syscall.Stat_t).Ino
	}

	require.NoError(t, startNamed(t, m, "a"))
	info, err := os.Stat(state)
	require.NoError(t, err)
	assert.NotEqual(t, oldIno, info.Sys().(*syscall.Stat_t).Ino, "the start check moved the state to a fresh inode")
	_, err = held.WriteAt(bytes.Repeat([]byte{0xA5}, len(before)), 0)
	require.NoError(t, err)
	require.NoError(t, m.StopInstance("a"))
	after, err := os.ReadFile(state)
	require.NoError(t, err)
	assert.NotContains(t, string(after), string(bytes.Repeat([]byte{0xA5}, len(before))), "the held descriptor's write reached the state")
	require.NoError(t, startNamed(t, m, "a"), "the state recorded at the stop opens again")
	require.NoError(t, m.StopInstance("a"))
}

// TestManager_SecondManagerOnTheSameStateDirIsRefused proves only one
// Manager starts named instances under a StateDir at a time.
func TestManager_SecondManagerOnTheSameStateDirIsRefused(t *testing.T) {
	keys := &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}}
	first, stateDir := newStateManager(t, keys)
	require.NoError(t, startNamed(t, first, "a"))

	second, err := NewManager(Config{StateDir: stateDir, RunDir: first.cfg.RunDir}, keys)
	require.NoError(t, err)
	second.ownUserAllowed = true
	t.Cleanup(func() { require.NoError(t, second.Close()) })
	assert.ErrorIs(t, startNamed(t, second, "a"), ErrManagerLocked)
	assert.True(t, first.InstanceStatus("a").Running, "the first Manager's instance is untouched")

	require.NoError(t, first.Close())
	require.NoError(t, startNamed(t, second, "a"), "the lock is released by Close")
	require.NoError(t, second.StopInstance("a"))
}

// TestManager_SecondManagerOnTheSameRunDirIsRefused proves a Manager over
// another StateDir but the same RunDir is refused too: it would bind and
// remove the same instances' sockets.
func TestManager_SecondManagerOnTheSameRunDirIsRefused(t *testing.T) {
	keys := &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}}
	first, _ := newStateManager(t, keys)
	require.NoError(t, startNamed(t, first, "a"))

	second, err := NewManager(Config{StateDir: t.TempDir(), RunDir: first.cfg.RunDir}, keys)
	require.NoError(t, err)
	second.ownUserAllowed = true
	t.Cleanup(func() { require.NoError(t, second.Close()) })
	assert.ErrorIs(t, startNamed(t, second, "a"), ErrManagerLocked)
	assert.True(t, first.InstanceStatus("a").Running, "the first Manager's instance is untouched")
	require.NoError(t, first.StopInstance("a"))
}

// TestManager_ANamedInstanceHoldsTheLocksWhileItRuns proves the locks live
// as long as a named instance's process: with the Manager's own copies
// closed, as when it dies, neither StateDir's nor RunDir's lock can be taken
// until that process has exited.
func TestManager_ANamedInstanceHoldsTheLocksWhileItRuns(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	require.NoError(t, startNamed(t, m, "a"))
	m.mu.Lock()
	for _, f := range m.instancesLocks {
		require.NoError(t, f.Close())
	}
	m.instancesLocks = nil
	m.mu.Unlock()

	paths := []string{
		filepath.Join(stateDir, instancesDir, managerLockFile),
		filepath.Join(m.cfg.RunDir, instancesDir, managerLockFile),
	}
	for _, path := range paths {
		_, err := lockFile(path)
		assert.ErrorIs(t, err, ErrManagerLocked, "%s is held by the running instance", path)
	}
	require.NoError(t, m.StopInstance("a"))
	for _, path := range paths {
		f, err := lockFile(path)
		require.NoError(t, err, "%s is free once the instance has exited", path)
		require.NoError(t, f.Close())
	}
}

func TestManager_LinkInStateDirectoryRefusesTheStart(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{InstanceID("a"): key(1)}})
	dir := filepath.Join(stateDir, instancesDir, "a")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.WriteFile(target, []byte("other"), 0o600))
	require.NoError(t, os.Symlink(target, filepath.Join(dir, "tpm2-00.permall")))
	err := startNamed(t, m, "a")
	var genErr *GenerationError
	require.True(t, errors.As(err, &genErr), "got %v", err)
	assert.ErrorIs(t, err, errNotRegular)
	assert.False(t, m.InstanceStatus("a").Running)
}

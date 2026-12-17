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
	"syscall"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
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
	stateDir := t.TempDir()
	m, err := NewManager(Config{StateDir: stateDir, RunDir: runDir}, keys)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	return m, stateDir
}

// self is the test process's own user, the only user it can run swtpm as.
func self() *Credential {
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

	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{"acme": key(1)}})
	ctx := context.Background()
	require.NoError(t, m.Start(ctx, "acme"))
	tpm, err := m.Transport("acme")
	require.NoError(t, err)
	defineNV(t, tpm, plaintextMarker)
	require.NoError(t, tpm.Close())
	require.NoError(t, m.Stop("acme"))

	files := stateFiles(t, filepath.Join(stateDir, "acme"))
	assert.False(t, holdsPlaintext(files), "a vTPM's state file holds its NV contents in plaintext")
	plain := stateFiles(t, plainDir)
	for name, data := range files {
		if p, ok := plain[name]; ok && len(p) >= 16 {
			assert.False(t, bytes.HasPrefix(data, p[:16]), "%s starts with the plaintext state's header", name)
		}
		info, err := os.Stat(filepath.Join(stateDir, "acme", name))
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
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{"acme": key(1)}})
	ctx := context.Background()
	dir := filepath.Join(stateDir, "acme")

	require.NoError(t, m.Start(ctx, "acme"))
	tpm, err := m.Transport("acme")
	require.NoError(t, err)
	defineNV(t, tpm, []byte("generation-1"))
	require.NoError(t, tpm.Close())
	require.NoError(t, m.Stop("acme"))
	older := stateFiles(t, dir)

	require.NoError(t, m.Start(ctx, "acme"))
	tpm, err = m.Transport("acme")
	require.NoError(t, err)
	changeOwnerAuth(t, tpm, "generation-2")
	require.NoError(t, tpm.Close())
	require.NoError(t, m.Stop("acme"))
	current := stateFiles(t, dir)
	require.NotEqual(t, older, current, "the second run must change the state")

	rec, ok, err := m.generations.Load("acme")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, uint64(2), rec.Generation, "every stop records a generation")

	writeStateFiles(t, dir, older)
	err = m.Start(ctx, "acme")
	var mismatch *StateMismatchError
	require.True(t, errors.As(err, &mismatch), "an older state file must be refused, got %v", err)
	assert.ErrorIs(t, err, ErrStateMismatch)
	assert.Equal(t, uint64(2), mismatch.Generation)
	assert.False(t, m.Status("acme").Running)

	writeStateFiles(t, dir, current)
	require.NoError(t, m.Start(ctx, "acme"), "the recorded state starts")
	require.NoError(t, m.Stop("acme"))
}

func TestManager_StateWithoutItsRecordOrRecordWithoutStateIsRefused(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{"acme": key(1), "globex": key(2)}})
	ctx := context.Background()
	for _, tenant := range []string{"acme", "globex"} {
		require.NoError(t, m.Start(ctx, tenant))
		require.NoError(t, m.Stop(tenant))
	}

	// acme's record is gone: its state is no longer vouched for.
	require.NoError(t, os.Remove(filepath.Join(stateDir, generationsDir, "acme.json")))
	err := m.Start(ctx, "acme")
	var mismatch *StateMismatchError
	require.True(t, errors.As(err, &mismatch), "state with no record must be refused, got %v", err)
	assert.Empty(t, mismatch.Recorded)

	// globex's state is gone: starting fresh would roll it back to nothing.
	for name := range stateFiles(t, filepath.Join(stateDir, "globex")) {
		require.NoError(t, os.Remove(filepath.Join(stateDir, "globex", name)))
	}
	assert.ErrorIs(t, m.Start(ctx, "globex"), ErrStateMismatch)
}

func TestManager_UnreadableGenerationRecordRefusesTheStart(t *testing.T) {
	m, stateDir := newStateManager(t, &fixedKeys{keys: map[string][]byte{"acme": key(1)}})
	ctx := context.Background()
	require.NoError(t, m.Start(ctx, "acme"))
	require.NoError(t, m.Stop("acme"))

	require.NoError(t, os.WriteFile(filepath.Join(stateDir, generationsDir, "acme.json"), []byte("{"), 0o600))
	err := m.Start(ctx, "acme")
	var genErr *GenerationError
	require.True(t, errors.As(err, &genErr), "an unreadable record must refuse the start, got %v", err)
	assert.Equal(t, "load", genErr.Op)
}

// failingGenerations is a GenerationStore whose Save fails.
type failingGenerations struct{ fileGenerations }

func (f *failingGenerations) Save(string, Generation) error { return errors.New("disk full") }

func TestManager_StopReportsAGenerationItCannotRecord(t *testing.T) {
	runDir, err := os.MkdirTemp("", "vtpm")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(runDir)) })
	stateDir := t.TempDir()
	gens := &failingGenerations{fileGenerations{dir: filepath.Join(stateDir, generationsDir)}}
	m, err := NewManager(Config{StateDir: stateDir, RunDir: runDir, Generations: gens},
		&fixedKeys{keys: map[string][]byte{"acme": key(1)}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })

	require.NoError(t, m.Start(context.Background(), "acme"))
	err = m.Stop("acme")
	var stopErr *StopError
	require.True(t, errors.As(err, &stopErr), "got %v", err)
	var genErr *GenerationError
	require.True(t, errors.As(err, &genErr))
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
	assert.Contains(t, string(procStatus), fmt.Sprintf("Uid:\t%d\t", os.Getuid()))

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
	for name := range stateFiles(t, filepath.Join(stateDir, InstanceID("web"))) {
		info, err := os.Stat(filepath.Join(stateDir, InstanceID("web"), name))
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
	_, err = os.Stat(filepath.Join(stateDir, InstanceID("vm1")))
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

func TestRunAsAttr_DropsGroupsForAnotherUser(t *testing.T) {
	assert.Nil(t, runAsAttr(nil))
	attr := runAsAttr(&Credential{UID: uint32(os.Getuid()) + 1, GID: uint32(os.Getgid()) + 1})
	require.NotNil(t, attr.Credential)
	assert.Equal(t, uint32(os.Getuid())+1, attr.Credential.Uid)
	assert.Equal(t, uint32(os.Getgid())+1, attr.Credential.Gid)
	assert.Empty(t, attr.Credential.Groups)
	assert.NotNil(t, attr.Credential.Groups, "an empty, non-nil list drops every supplementary group")
	assert.False(t, attr.Credential.NoSetGroups)
}

func TestInstanceArgs_SelectTheControlMode(t *testing.T) {
	server := (&instance{mode: ModeServer, stateDir: "/s", socket: "/r/tpm.sock", ctrl: "/r/ctrl.sock"}).args()
	qemu := (&instance{mode: ModeQEMU, stateDir: "/s", socket: "/r/tpm.sock", ctrl: "/r/ctrl.sock"}).args()
	joined := func(a []string) string { return strings.Join(a, " ") }
	assert.Contains(t, joined(server), "--server type=unixio,path=/r/tpm.sock,mode=0600")
	assert.NotContains(t, joined(server), "--ctrl")
	assert.Contains(t, joined(qemu), "--ctrl type=unixio,path=/r/ctrl.sock,mode=0600")
	assert.NotContains(t, joined(qemu), "--server")
	assert.NotContains(t, joined(qemu), "startup-clear", "QEMU initializes the TPM itself")
	for _, a := range [][]string{server, qemu} {
		assert.Contains(t, joined(a), "--key fd=3,mode=aes-256-cbc,format=binary")
		assert.Contains(t, joined(a), "dir=/s,mode=0600")
	}
}

func TestProbeCtrl_NoSocketIsNotReady(t *testing.T) {
	err := probeCtrl(filepath.Join(t.TempDir(), "none"))
	assert.Error(t, err)
}

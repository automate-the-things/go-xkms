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
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// InstanceStateKey makes fixedKeys an InstanceKeyProvider: an instance's
// key is the one set for "instance:<name>".
func (f *fixedKeys) InstanceStateKey(name string) ([]byte, error) {
	return f.StateKey("instance:" + name)
}

// tenantOnlyKeys is a StateKeyProvider that supplies no instance keys.
type tenantOnlyKeys struct{}

func (tenantOnlyKeys) StateKey(string) ([]byte, error) { return key(1), nil }

// newInstanceManager returns a Manager with named instances enabled and a
// key for each of names.
func newInstanceManager(t *testing.T, names ...string) (*Manager, *fixedKeys) {
	t.Helper()
	keys := &fixedKeys{keys: map[string][]byte{}}
	for i, name := range names {
		keys.set("instance:"+name, key(byte(0x40+i)))
	}
	runDir := shortTempDir(t)
	instanceDir := shortTempDir(t)
	m, err := NewManager(Config{StateDir: t.TempDir(), RunDir: runDir, InstanceDir: instanceDir}, keys)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	return m, keys
}

// shortTempDir returns a temporary directory with a short path, for sockets.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vti")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	return dir
}

// instanceSpec returns a spec run by a user the test can run it as: the
// test's own user, or nobody when the test runs as root (root is refused).
func instanceSpec(name string, mode InstanceMode) InstanceSpec {
	if os.Geteuid() == 0 {
		return InstanceSpec{Name: name, Mode: mode, UID: 65534, GID: 65534}
	}
	return InstanceSpec{Name: name, Mode: mode, UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}
}

// ownerUID returns the owner of path.
func ownerUID(t *testing.T, path string) uint32 {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	return st.Uid
}

// stateFiles returns the instance's state files (not swtpm's lock file).
func stateFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var files []string
	for _, e := range entries {
		if e.Name() != swtpmLockFile {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	return files
}

// TestInstance_ServerModeRunsAsItsUserWithPrivateStateAndSockets proves a
// server-mode instance answers TPM commands, runs as its own user, keeps
// its state and both sockets 0600 and owned by that user, and that its stop
// records generation 1 with the digest of the state it left.
func TestInstance_ServerModeRunsAsItsUserWithPrivateStateAndSockets(t *testing.T) {
	m, _ := newInstanceManager(t, "web")
	spec := instanceSpec("web", InstanceModeServer)
	require.NoError(t, m.StartInstance(context.Background(), spec))
	require.NoError(t, m.StartInstance(context.Background(), spec), "starting a running instance is a no-op")

	status := m.InstanceStatus("web")
	require.True(t, status.Running)
	assert.Equal(t, InstanceModeServer, status.Mode)
	assert.Equal(t, spec.UID, ownerUID(t, "/proc/"+strconv.Itoa(status.PID)), "the swtpm process runs as the instance's user")
	for _, socket := range []string{status.Socket, status.Ctrl} {
		info, err := os.Stat(socket)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), socket)
		assert.Equal(t, spec.UID, ownerUID(t, socket), socket)
	}
	require.NoError(t, probeCtrl(status.Ctrl))

	tpm, err := m.InstanceTransport("web")
	require.NoError(t, err)
	getRandom(t, tpm)
	require.NoError(t, tpm.Close())
	assert.Equal(t, InstanceStatus{Name: "other"}, m.InstanceStatus("other"))

	require.NoError(t, m.StopInstance("web"))
	assert.False(t, m.InstanceStatus("web").Running)
	files := stateFiles(t, m.InstanceStateDir("web"))
	require.NotEmpty(t, files)
	for _, file := range files {
		info, err := os.Stat(file)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), file)
		assert.Equal(t, spec.UID, ownerUID(t, file), file)
	}
	record, err := m.InstanceStateRecord("web")
	require.NoError(t, err)
	require.NotNil(t, record)
	digest, _, err := stateDigest(m.InstanceStateDir("web"))
	require.NoError(t, err)
	assert.Equal(t, StateRecord{Generation: 1, StateDigest: digest}, *record)
	assert.ErrorIs(t, m.StopInstance("web"), ErrNotRunning)
}

// TestInstance_QEMUModeServesTheControlChannel proves a qemu-mode instance
// serves only the control socket QEMU connects to, 0600, and that every
// stop advances the recorded generation.
func TestInstance_QEMUModeServesTheControlChannel(t *testing.T) {
	m, _ := newInstanceManager(t, "vm1")
	spec := instanceSpec("vm1", InstanceModeQEMU)
	for generation := uint64(1); generation <= 2; generation++ {
		require.NoError(t, m.StartInstance(context.Background(), spec))
		status := m.InstanceStatus("vm1")
		require.True(t, status.Running)
		assert.Equal(t, generation-1, status.Generation)
		assert.Empty(t, status.Ctrl)
		require.NoError(t, probeCtrl(status.Socket))
		info, err := os.Stat(status.Socket)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		_, err = m.InstanceTransport("vm1")
		assert.ErrorIs(t, err, ErrNoCommandSocket)

		require.NoError(t, m.StopInstance("vm1"))
		record, err := m.InstanceStateRecord("vm1")
		require.NoError(t, err)
		require.NotNil(t, record)
		assert.Equal(t, generation, record.Generation)
	}
}

// TestInstance_StateFilesHoldNoPlaintext writes a marker into an NV index
// and proves it appears in a plaintext swtpm's state files but in none of an
// instance's: the instance's state is encrypted under its key.
func TestInstance_StateFilesHoldNoPlaintext(t *testing.T) {
	marker := []byte("vtpm-instances plaintext marker: NV index contents, 0123456789")

	// Control: the same swtpm without --key writes the marker in the clear,
	// so the search below can find a plaintext TPM structure.
	plainDir := t.TempDir()
	plainSocket := filepath.Join(shortTempDir(t), "plain.sock")
	plain := exec.Command("swtpm", "socket", "--tpm2", "--tpmstate", "dir="+plainDir,
		"--server", "type=unixio,path="+plainSocket, "--flags", "not-need-init,startup-clear")
	require.NoError(t, plain.Start())
	require.Eventually(t, func() bool { return probeReady(plainSocket) == nil }, readyTimeout, readyPoll)
	plainTPM := &socketTransport{dial: func() (net.Conn, error) { return net.Dial("unix", plainSocket) }}
	defineNV(t, plainTPM, marker)
	require.NoError(t, plainTPM.Close())
	require.NoError(t, plain.Process.Signal(syscall.SIGTERM))
	require.NoError(t, plain.Wait())
	assert.True(t, filesContain(t, stateFiles(t, plainDir), marker), "a plaintext state file holds the marker")

	m, _ := newInstanceManager(t, "enc")
	require.NoError(t, m.StartInstance(context.Background(), instanceSpec("enc", InstanceModeServer)))
	tpm, err := m.InstanceTransport("enc")
	require.NoError(t, err)
	defineNV(t, tpm, marker)
	assert.Equal(t, marker, readNV(t, tpm, uint16(len(marker))))
	require.NoError(t, tpm.Close())
	require.NoError(t, m.StopInstance("enc"))

	files := stateFiles(t, m.InstanceStateDir("enc"))
	require.NotEmpty(t, files)
	assert.False(t, filesContain(t, files, marker), "an instance's state files hold no plaintext TPM structure")
	assert.False(t, filesContain(t, files, marker[:16]), "not even a block of it")
}

// filesContain reports whether any of files contains needle.
func filesContain(t *testing.T, files []string, needle []byte) bool {
	t.Helper()
	for _, file := range files {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		if bytes.Contains(data, needle) {
			return true
		}
	}
	return false
}

// copyStateFiles copies the state files of src into dst, replacing them.
func copyStateFiles(t *testing.T, src, dst string) {
	t.Helper()
	for _, file := range stateFiles(t, src) {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dst, filepath.Base(file)), data, 0o600))
	}
}

// TestInstance_SwappedOlderStateIsRefused proves a start refuses state
// files that are not the ones the last stop recorded: an older generation's
// state swapped back in, state with no record, and an edited state file.
func TestInstance_SwappedOlderStateIsRefused(t *testing.T) {
	m, _ := newInstanceManager(t, "db")
	spec := instanceSpec("db", InstanceModeServer)
	stateDir := m.InstanceStateDir("db")

	// Generation 1: a fresh TPM. Keep a copy of its state.
	require.NoError(t, m.StartInstance(context.Background(), spec))
	require.NoError(t, m.StopInstance("db"))
	older := t.TempDir()
	copyStateFiles(t, stateDir, older)
	first, err := m.InstanceStateRecord("db")
	require.NoError(t, err)

	// Generation 2: the TPM's NV changed.
	require.NoError(t, m.StartInstance(context.Background(), spec))
	tpm, err := m.InstanceTransport("db")
	require.NoError(t, err)
	defineNV(t, tpm, []byte("generation two"))
	require.NoError(t, tpm.Close())
	require.NoError(t, m.StopInstance("db"))
	second, err := m.InstanceStateRecord("db")
	require.NoError(t, err)
	require.Equal(t, uint64(2), second.Generation)
	require.NotEqual(t, first.StateDigest, second.StateDigest, "the state changed between the generations")
	current := t.TempDir()
	copyStateFiles(t, stateDir, current)

	// The older state swapped in is refused, and nothing runs.
	copyStateFiles(t, older, stateDir)
	err = m.StartInstance(context.Background(), spec)
	var mismatch *StateMismatchError
	require.ErrorAs(t, err, &mismatch)
	assert.Equal(t, StateMismatchError{Name: "db", Generation: 2, Want: second.StateDigest, Got: first.StateDigest}, *mismatch)
	assert.Contains(t, err.Error(), "generation 2")
	assert.False(t, m.InstanceStatus("db").Running)

	// An edited state file is refused.
	copyStateFiles(t, current, stateDir)
	files := stateFiles(t, stateDir)
	data, err := os.ReadFile(files[0])
	require.NoError(t, err)
	data[len(data)-1] ^= 0xff
	require.NoError(t, os.WriteFile(files[0], data, 0o600))
	require.ErrorAs(t, m.StartInstance(context.Background(), spec), &mismatch)
	data[len(data)-1] ^= 0xff
	require.NoError(t, os.WriteFile(files[0], data, 0o600))

	// The recorded state starts again.
	require.NoError(t, m.StartInstance(context.Background(), spec))
	require.NoError(t, m.StopInstance("db"))

	// State with no record is refused.
	require.NoError(t, os.Remove(m.recordPath("db")))
	err = m.StartInstance(context.Background(), spec)
	require.ErrorAs(t, err, &mismatch)
	assert.Empty(t, mismatch.Want)
	assert.Contains(t, err.Error(), "no stop record")

	// A malformed record is refused.
	require.NoError(t, os.WriteFile(m.recordPath("db"), []byte(`{"generation":0}`), 0o600))
	assert.ErrorIs(t, m.StartInstance(context.Background(), spec), errMalformedRecord)

	// A symlink in the state directory is refused.
	require.NoError(t, os.Remove(m.recordPath("db")))
	for _, file := range stateFiles(t, stateDir) {
		require.NoError(t, os.Remove(file))
	}
	require.NoError(t, os.Symlink(older, filepath.Join(stateDir, "tpm2-00.permall")))
	assert.ErrorIs(t, m.StartInstance(context.Background(), spec), errNotRegularStateFile)
}

// TestInstance_CrashIsRecordedAndRestarted proves an instance that exits on
// its own is restarted over the state it left: the exit is recorded, so the
// restart's state check passes.
func TestInstance_CrashIsRecordedAndRestarted(t *testing.T) {
	m, _ := newInstanceManager(t, "crash")
	require.NoError(t, m.StartInstance(context.Background(), instanceSpec("crash", InstanceModeServer)))
	pid := m.InstanceStatus("crash").PID
	require.NoError(t, syscall.Kill(pid, syscall.SIGKILL))
	require.Eventually(t, func() bool {
		status := m.InstanceStatus("crash")
		return status.Running && status.Restarts == 1 && status.PID != pid
	}, 15*time.Second, 20*time.Millisecond)
	assert.Equal(t, uint64(1), m.InstanceStatus("crash").Generation)
	require.NoError(t, m.StopInstance("crash"))
	record, err := m.InstanceStateRecord("crash")
	require.NoError(t, err)
	assert.Equal(t, uint64(2), record.Generation)
}

// TestInstance_KeyFailureRefusesTheStart proves a start whose key provider
// refuses (for xkms: a host boot outside the vtpm-state policy) fails with
// the provider's error and starts nothing.
func TestInstance_KeyFailureRefusesTheStart(t *testing.T) {
	m, keys := newInstanceManager(t, "k")
	refused := errors.New("host boot outside policy")
	keys.mu.Lock()
	keys.err = refused
	keys.mu.Unlock()
	err := m.StartInstance(context.Background(), instanceSpec("k", InstanceModeServer))
	var keyErr *StateKeyError
	require.ErrorAs(t, err, &keyErr)
	assert.ErrorIs(t, err, refused)
	assert.False(t, m.InstanceStatus("k").Running)

	keys.mu.Lock()
	keys.err = nil
	keys.keys["instance:k"] = key(1)[:16]
	keys.mu.Unlock()
	var sizeErr *StateKeySizeError
	require.ErrorAs(t, m.StartInstance(context.Background(), instanceSpec("k", InstanceModeServer)), &sizeErr)
}

// TestInstance_RefusesBadSpecs proves the Manager refuses an instance it
// cannot run safely as its own user.
func TestInstance_RefusesBadSpecs(t *testing.T) {
	ctx := context.Background()
	m, _ := newInstanceManager(t, "one", "two")
	good := instanceSpec("one", InstanceModeServer)

	for _, name := range []string{"", "Upper", "../x", "a/b", "-dash", "this-name-is-far-too-long-for-a-socket-path"} {
		bad := good
		bad.Name = name
		assert.ErrorIs(t, m.StartInstance(ctx, bad), ErrInvalidInstance, name)
	}
	assert.ErrorIs(t, m.StopInstance("../x"), ErrInvalidInstance)

	bad := good
	bad.Mode = "kvm"
	var modeErr *InstanceModeError
	require.ErrorAs(t, m.StartInstance(ctx, bad), &modeErr)
	assert.Contains(t, modeErr.Error(), "kvm")

	var userErr *InstanceUserError
	bad = good
	bad.UID, bad.GID = 0, 0
	require.ErrorAs(t, m.StartInstance(ctx, bad), &userErr)
	assert.Contains(t, userErr.Error(), "root")
	if os.Geteuid() != 0 {
		bad = good
		bad.UID++
		require.ErrorAs(t, m.StartInstance(ctx, bad), &userErr)
		assert.Contains(t, userErr.Error(), "cannot run another user")
	}

	require.NoError(t, m.StartInstance(ctx, good))
	other := good
	other.Mode = InstanceModeQEMU
	var conflict *InstanceConflictError
	require.ErrorAs(t, m.StartInstance(ctx, other), &conflict)
	assert.Contains(t, conflict.Error(), "different spec")
	shared := instanceSpec("two", InstanceModeServer)
	require.ErrorAs(t, m.StartInstance(ctx, shared), &userErr, "two running instances never share a user")
	assert.Contains(t, userErr.Error(), `"one"`)
	assert.False(t, m.InstanceStatus("two").Running)

	noDir, err := NewManager(Config{StateDir: t.TempDir(), RunDir: shortTempDir(t)}, &fixedKeys{keys: map[string][]byte{}})
	require.NoError(t, err)
	assert.ErrorIs(t, noDir.StartInstance(ctx, good), ErrInstanceDirRequired)
	_, err = noDir.InstanceStateRecord("one")
	assert.ErrorIs(t, err, ErrInstanceDirRequired)
	_, err = noDir.InstanceStateRecord("..")
	assert.ErrorIs(t, err, ErrInvalidInstance)
	_, err = noDir.InstanceTransport("one")
	assert.ErrorIs(t, err, ErrNotRunning)
	require.NoError(t, noDir.Close())
	assert.ErrorIs(t, noDir.StartInstance(ctx, good), ErrManagerClosed)
	_, err = noDir.InstanceTransport("one")
	assert.ErrorIs(t, err, ErrManagerClosed)

	tenantOnly, err := NewManager(Config{StateDir: t.TempDir(), RunDir: shortTempDir(t), InstanceDir: shortTempDir(t)}, tenantOnlyKeys{})
	require.NoError(t, err)
	assert.ErrorIs(t, tenantOnly.StartInstance(ctx, good), ErrInstanceKeysUnavailable)
	_, err = tenantOnly.instanceKey("one")
	assert.ErrorIs(t, err, ErrInstanceKeysUnavailable)
	require.NoError(t, tenantOnly.Close())
}

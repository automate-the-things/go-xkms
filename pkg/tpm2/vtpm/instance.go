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
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
)

// InstanceMode is how a named vTPM instance is driven.
type InstanceMode string

const (
	// InstanceModeServer serves TPM commands on the instance's command
	// socket and swtpm control commands on its control socket. The TPM is
	// started (TPM2_Startup(CLEAR)) by swtpm itself.
	InstanceModeServer InstanceMode = "server"

	// InstanceModeQEMU serves only the swtpm control channel, the socket
	// QEMU's tpm-emulator backend connects to (-chardev socket,path=...).
	// QEMU initializes the TPM and passes commands over that channel.
	InstanceModeQEMU InstanceMode = "qemu"
)

const (
	// instanceStateDirName, instanceRunDirName and instanceRecordDirName
	// are the subdirectories of Config.InstanceDir.
	instanceStateDirName  = "state"
	instanceRunDirName    = "run"
	instanceRecordDirName = "records"

	// instanceSocketName and instanceCtrlName name the sockets in an
	// instance's run directory.
	instanceSocketName = "tpm.sock"
	instanceCtrlName   = "ctrl.sock"

	// swtpmLockFile is the lock file swtpm keeps in its state directory; it
	// holds no state and is not part of the state digest.
	swtpmLockFile = ".lock"

	// ctrlGetCapability is swtpm's CMD_GET_CAPABILITY control command.
	ctrlGetCapability = 0x00000001
)

// instanceNamePattern is the instance names the Manager accepts: short
// enough for every socket path and safe as a file name.
var instanceNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// InstanceKeyProvider supplies a named instance's state-encryption key. The
// key must be StateKeySize bytes and the same on every start. xkms's
// provider unseals it under the system scope's "vtpm-state" policy, so a
// host that did not boot as that policy allows cannot start the instance.
type InstanceKeyProvider interface {
	InstanceStateKey(name string) ([]byte, error)
}

// InstanceSpec names and configures one vTPM instance.
type InstanceSpec struct {
	// Name identifies the instance: 1 to 32 of [a-z0-9_-], starting with a
	// letter or digit.
	Name string

	// Mode is InstanceModeServer or InstanceModeQEMU.
	Mode InstanceMode

	// UID and GID are the instance's own user and group: the swtpm process
	// runs as them and owns the instance's state and sockets. The user is
	// never root and never shared with another running instance.
	UID uint32
	GID uint32
}

// InstanceStatus describes one named instance.
type InstanceStatus struct {
	Name    string
	Mode    InstanceMode
	Running bool
	PID     int
	UID     uint32

	// Socket is the command socket in server mode and the control socket
	// QEMU connects to in qemu mode. Ctrl is the control socket in server
	// mode, and empty in qemu mode.
	Socket string
	Ctrl   string

	Restarts int64

	// Generation is the number of stops recorded for the instance's state.
	Generation uint64
}

// StateRecord is what every stop of an instance records: the generation (the
// count of recorded stops) and the SHA-256 digest of the state files swtpm
// left. It is kept in Config.InstanceDir/records, which only the Manager's
// user can write, never in the state directory the instance's user owns.
type StateRecord struct {
	Generation  uint64 `json:"generation"`
	StateDigest string `json:"state_digest"`
}

// ValidateInstanceName refuses a name that cannot name an instance.
func ValidateInstanceName(name string) error {
	if !instanceNamePattern.MatchString(name) {
		return ErrInvalidInstance
	}
	return nil
}

// StartInstance starts the named instance and returns once it answers: in
// server mode a TPM command, in qemu mode a control command. Before swtpm
// starts, the state directory must match the state record of the last stop
// (generation and digest), or the start is refused with *StateMismatchError.
// Starting a running instance with the same spec is a no-op.
func (m *Manager) StartInstance(ctx context.Context, spec InstanceSpec) error {
	if m.closed.Load() {
		return ErrManagerClosed
	}
	if m.cfg.InstanceDir == "" {
		return ErrInstanceDirRequired
	}
	if _, ok := m.keys.(InstanceKeyProvider); !ok {
		return ErrInstanceKeysUnavailable
	}
	if err := m.validateSpec(spec); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if running, ok := m.named[spec.Name]; ok {
		if *running.named != spec {
			return &InstanceConflictError{Name: spec.Name}
		}
		return nil
	}
	for _, other := range m.named {
		if other.named.UID == spec.UID {
			return &InstanceUserError{Name: spec.Name, UID: spec.UID, Reason: "the user runs instance " + strconv.Quote(other.named.Name)}
		}
	}

	inst, err := m.prepareInstance(spec)
	if err != nil {
		return err
	}
	proc, err := m.spawn(inst)
	if err != nil {
		return err
	}
	if err := m.awaitReady(ctx, inst, proc); err != nil {
		return errors.Join(err, m.kill(inst, proc))
	}
	inst.running.Store(true)

	m.named[spec.Name] = inst
	go m.supervise(inst, proc)
	m.logger.Info("vTPM instance started", slog.String("instance", spec.Name),
		slog.String("mode", string(spec.Mode)), slog.Int64("pid", inst.pid.Load()))
	return nil
}

// StopInstance stops the named instance, which saves its state, and records
// the new generation and the state digest for the next start.
func (m *Manager) StopInstance(name string) error {
	if err := ValidateInstanceName(name); err != nil {
		return err
	}
	m.mu.Lock()
	inst, ok := m.named[name]
	if ok {
		delete(m.named, name)
	}
	m.mu.Unlock()
	if !ok {
		return ErrNotRunning
	}
	if err := m.stopInst(inst); err != nil {
		return err
	}
	if inst.recordErr != nil {
		return &StopError{Tenant: name, Err: inst.recordErr}
	}
	m.logger.Info("vTPM instance stopped", slog.String("instance", name), slog.Uint64("generation", inst.generation.Load()))
	return nil
}

// InstanceStatus reports the named instance. An instance that is not
// running reports Running false.
func (m *Manager) InstanceStatus(name string) InstanceStatus {
	m.mu.Lock()
	inst, ok := m.named[name]
	m.mu.Unlock()
	if !ok {
		return InstanceStatus{Name: name}
	}
	return InstanceStatus{
		Name:       name,
		Mode:       inst.named.Mode,
		Running:    inst.running.Load(),
		PID:        int(inst.pid.Load()),
		UID:        inst.named.UID,
		Socket:     inst.socket,
		Ctrl:       inst.ctrl,
		Restarts:   inst.restarts.Load(),
		Generation: inst.generation.Load(),
	}
}

// InstanceTransport returns a connection to a server-mode instance's
// command socket. It follows the instance across restarts. The caller
// closes it.
func (m *Manager) InstanceTransport(name string) (transport.TPMCloser, error) {
	if m.closed.Load() {
		return nil, ErrManagerClosed
	}
	m.mu.Lock()
	inst, ok := m.named[name]
	m.mu.Unlock()
	if !ok {
		return nil, ErrNotRunning
	}
	if inst.named.Mode != InstanceModeServer {
		return nil, ErrNoCommandSocket
	}
	socket := inst.socket
	return &socketTransport{dial: func() (net.Conn, error) {
		return net.Dial("unix", socket)
	}}, nil
}

// InstanceStateRecord returns the record of the named instance's last stop,
// or nil when it has never stopped.
func (m *Manager) InstanceStateRecord(name string) (*StateRecord, error) {
	if err := ValidateInstanceName(name); err != nil {
		return nil, err
	}
	if m.cfg.InstanceDir == "" {
		return nil, ErrInstanceDirRequired
	}
	return readRecord(m.recordPath(name))
}

// InstanceStateDir returns the directory holding the named instance's
// state files.
func (m *Manager) InstanceStateDir(name string) string {
	return filepath.Join(m.cfg.InstanceDir, instanceStateDirName, name)
}

// recordPath returns the path of the named instance's state record.
func (m *Manager) recordPath(name string) string {
	return filepath.Join(m.cfg.InstanceDir, instanceRecordDirName, name+".json")
}

// validateSpec refuses a spec the Manager cannot run as its own user.
func (m *Manager) validateSpec(spec InstanceSpec) error {
	if err := ValidateInstanceName(spec.Name); err != nil {
		return err
	}
	if spec.Mode != InstanceModeServer && spec.Mode != InstanceModeQEMU {
		return &InstanceModeError{Name: spec.Name, Mode: spec.Mode}
	}
	if spec.UID == 0 || spec.GID == 0 {
		return &InstanceUserError{Name: spec.Name, UID: spec.UID, Reason: "an instance never runs as root"}
	}
	// Without root the Manager cannot switch users: the instance must be
	// the Manager's own (non-root) user.
	if !runsAsRoot() && (int64(spec.UID) != int64(os.Getuid()) || int64(spec.GID) != int64(os.Getgid())) {
		return &InstanceUserError{Name: spec.Name, UID: spec.UID, Reason: "the manager is not root and cannot run another user"}
	}
	return nil
}

// runsAsRoot reports whether the Manager can run a process as another user
// and give it files.
func runsAsRoot() bool { return os.Geteuid() == 0 }

// prepareInstance creates the instance's directories: its state and run
// directories (0700, owned by the instance's user) and the record directory
// (0700, the Manager's own).
func (m *Manager) prepareInstance(spec InstanceSpec) (*instance, error) {
	spec2 := spec
	runDir := filepath.Join(m.cfg.InstanceDir, instanceRunDirName, spec.Name)
	inst := &instance{
		tenant:     spec.Name,
		named:      &spec2,
		stateDir:   m.InstanceStateDir(spec.Name),
		recordPath: m.recordPath(spec.Name),
		stop:       make(chan struct{}),
		stopped:    make(chan struct{}),
	}
	switch spec.Mode {
	case InstanceModeServer:
		inst.socket = filepath.Join(runDir, instanceSocketName)
		inst.ctrl = filepath.Join(runDir, instanceCtrlName)
	case InstanceModeQEMU:
		inst.socket = filepath.Join(runDir, instanceCtrlName)
	}

	// The parents are traversable (0711) so the instance's user reaches its
	// own directories; they list nothing to it.
	for _, dir := range []struct {
		path  string
		mode  os.FileMode
		owned bool
	}{
		{m.cfg.InstanceDir, 0o711, false},
		{filepath.Join(m.cfg.InstanceDir, instanceStateDirName), 0o711, false},
		{filepath.Join(m.cfg.InstanceDir, instanceRunDirName), 0o711, false},
		{filepath.Join(m.cfg.InstanceDir, instanceRecordDirName), 0o700, false},
		{inst.stateDir, 0o700, true},
		{runDir, 0o700, true},
	} {
		if err := ensureDir(dir.path, dir.mode, dir.owned, spec); err != nil {
			return nil, &StartError{Tenant: spec.Name, Err: err}
		}
	}
	return inst, nil
}

// ensureDir creates path with mode, or sets the mode of an existing
// directory, and gives it to spec's user when owned.
func ensureDir(path string, mode os.FileMode, owned bool, spec InstanceSpec) error {
	if err := os.Mkdir(path, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create %s: %w", path, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s: %w", path, errNotADirectory)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if owned && runsAsRoot() {
		if err := os.Lchown(path, int(spec.UID), int(spec.GID)); err != nil {
			return fmt.Errorf("chown %s: %w", path, err)
		}
	}
	return nil
}

// instanceArgs returns the swtpm arguments of a named instance.
func instanceArgs(inst *instance) []string {
	args := []string{"socket", "--tpm2",
		"--tpmstate", "dir=" + inst.stateDir + ",mode=0600",
		"--key", "fd=3,mode=aes-256-cbc,format=binary",
		"--log", "level=0"}
	if inst.named.Mode == InstanceModeQEMU {
		return append(args, "--ctrl", "type=unixio,path="+inst.socket+",mode=0600")
	}
	return append(args,
		"--server", "type=unixio,path="+inst.socket+",mode=0600",
		"--ctrl", "type=unixio,path="+inst.ctrl+",mode=0600",
		"--flags", "not-need-init,startup-clear")
}

// instanceCredential runs the process as the instance's user when the
// Manager can switch users; otherwise the instance's user is the Manager's
// own (validateSpec).
func instanceCredential(spec *InstanceSpec) *syscall.SysProcAttr {
	if !runsAsRoot() {
		return nil
	}
	return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: spec.UID, Gid: spec.GID, NoSetGroups: true}}
}

// instanceKey obtains the named instance's state key.
func (m *Manager) instanceKey(name string) ([]byte, error) {
	provider, ok := m.keys.(InstanceKeyProvider)
	if !ok {
		return nil, ErrInstanceKeysUnavailable
	}
	return provider.InstanceStateKey(name)
}

// checkState refuses to start inst over state that is not what its last
// stop recorded: a missing record over existing state, or a digest that
// differs from the recorded one (an older, swapped or edited state file).
func checkState(inst *instance) error {
	record, err := readRecord(inst.recordPath)
	if err != nil {
		return &StartError{Tenant: inst.named.Name, Err: err}
	}
	digest, files, err := stateDigest(inst.stateDir)
	if err != nil {
		return &StartError{Tenant: inst.named.Name, Err: err}
	}
	if record == nil {
		if files > 0 {
			return &StateMismatchError{Name: inst.named.Name, Got: digest}
		}
		inst.generation.Store(0)
		return nil
	}
	if digest != record.StateDigest {
		return &StateMismatchError{Name: inst.named.Name, Generation: record.Generation, Want: record.StateDigest, Got: digest}
	}
	inst.generation.Store(record.Generation)
	return nil
}

// recordStop records the next generation and the digest of the state inst's
// process left when it exited.
func recordStop(inst *instance) error {
	digest, _, err := stateDigest(inst.stateDir)
	if err != nil {
		return err
	}
	record := StateRecord{Generation: inst.generation.Load() + 1, StateDigest: digest}
	if err := writeRecord(inst.recordPath, record); err != nil {
		return err
	}
	inst.generation.Store(record.Generation)
	return nil
}

// stateDigest returns the hex SHA-256 digest over the names and contents of
// the state files in dir, in name order, and how many there are. Anything
// but a regular file (a symlink, a directory) is refused.
func stateDigest(dir string) (string, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", 0, fmt.Errorf("read state directory %s: %w", dir, err)
	}
	h := sha256.New()
	files := 0
	for _, entry := range entries {
		if entry.Name() == swtpmLockFile {
			continue
		}
		if !entry.Type().IsRegular() {
			return "", 0, fmt.Errorf("state file %s: %w", entry.Name(), errNotRegularStateFile)
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return "", 0, fmt.Errorf("read state file %s: %w", entry.Name(), err)
		}
		var lengths [16]byte
		binary.BigEndian.PutUint64(lengths[:8], uint64(len(entry.Name())))
		binary.BigEndian.PutUint64(lengths[8:], uint64(len(data)))
		h.Write(lengths[:8])
		h.Write([]byte(entry.Name()))
		h.Write(lengths[8:])
		h.Write(data)
		files++
	}
	return hex.EncodeToString(h.Sum(nil)), files, nil
}

// readRecord reads a state record; a missing record is nil.
func readRecord(path string) (*StateRecord, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state record %s: %w", path, err)
	}
	var record StateRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, fmt.Errorf("parse state record %s: %w", path, err)
	}
	if record.Generation == 0 || len(record.StateDigest) != hex.EncodedLen(sha256.Size) {
		return nil, fmt.Errorf("state record %s: %w", path, errMalformedRecord)
	}
	return &record, nil
}

// writeRecord replaces the state record at path atomically (0600).
func writeRecord(path string, record StateRecord) (err error) {
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode state record: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".record-*")
	if err != nil {
		return fmt.Errorf("create state record: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp.Name()))
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write state record: %w", err), tmp.Close())
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync state record: %w", err), tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close state record: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("replace state record %s: %w", path, err)
	}
	return nil
}

// probeCtrl reports whether swtpm answers CMD_GET_CAPABILITY on its control
// socket.
func probeCtrl(socket string) error {
	conn, err := net.DialTimeout("unix", socket, readyProbeTimeout)
	if err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Now().Add(readyProbeTimeout)); err != nil {
		return errors.Join(err, conn.Close())
	}
	var cmd [4]byte
	binary.BigEndian.PutUint32(cmd[:], ctrlGetCapability)
	if _, err := conn.Write(cmd[:]); err != nil {
		return errors.Join(err, conn.Close())
	}
	// The response is a 4-byte result code and the 4-byte capability mask.
	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return errors.Join(err, conn.Close())
	}
	if code := binary.BigEndian.Uint32(resp[:4]); code != 0 {
		return errors.Join(&CtrlError{Code: code}, conn.Close())
	}
	return conn.Close()
}


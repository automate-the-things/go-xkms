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
	"errors"
	"fmt"
)

var (
	// ErrStateDirRequired is returned by NewManager when Config.StateDir is
	// empty: a vTPM's state must persist somewhere the node controls.
	ErrStateDirRequired = errors.New("vtpm: Config.StateDir is required")

	// ErrRunDirRequired is returned by NewManager when Config.RunDir is
	// empty: the vTPM sockets need a private directory.
	ErrRunDirRequired = errors.New("vtpm: Config.RunDir is required")

	// ErrKeyProviderRequired is returned by NewManager when no StateKeyProvider
	// is supplied: a vTPM's state is never written unencrypted.
	ErrKeyProviderRequired = errors.New("vtpm: a StateKeyProvider is required")

	// ErrInvalidTenant is returned for a tenant ID that cannot name a vTPM
	// (empty, or containing a path separator).
	ErrInvalidTenant = errors.New("vtpm: invalid tenant ID")

	// ErrNotRunning is returned when a tenant's vTPM is not running.
	ErrNotRunning = errors.New("vtpm: the tenant's vTPM is not running")

	// ErrManagerClosed is returned by every call after Close.
	ErrManagerClosed = errors.New("vtpm: manager is closed")

	// ErrConnectionLost is returned by a Transport when the vTPM connection
	// dropped after a command was sent, so whether the command ran is
	// unknown. The next Send reconnects.
	ErrConnectionLost = errors.New("vtpm: connection to the vTPM was lost mid-command")

	// ErrResponseTooLarge is returned when a vTPM response header declares a
	// size beyond the TPM 2.0 maximum.
	ErrResponseTooLarge = errors.New("vtpm: response exceeds the maximum TPM response size")

	// ErrStateMismatch is the cause of a StateMismatchError: a vTPM's state
	// is not the state recorded at its last stop, so it is not started.
	ErrStateMismatch = errors.New("vtpm: state does not match its recorded generation")

	// ErrInvalidMode is returned for an instance mode other than ModeServer
	// or ModeQEMU.
	ErrInvalidMode = errors.New("vtpm: instance mode must be server or qemu")

	// ErrModeConflict is returned when a running instance is started again
	// in another mode.
	ErrModeConflict = errors.New("vtpm: the instance is running in another mode")

	// ErrRunAsConflict is returned when a running instance is started again
	// as another user.
	ErrRunAsConflict = errors.New("vtpm: the instance is running as another user")

	// ErrRecordNotAuthentic is the cause of a GenerationError whose record
	// does not carry the MAC of the instance's sealed state key: it was
	// written or edited by something other than the Manager.
	ErrRecordNotAuthentic = errors.New("vtpm: the generation record is not authentic")

	// ErrRunAsRequired is returned for a named instance with no own user.
	ErrRunAsRequired = errors.New("vtpm: a named instance needs its own user")

	// ErrRunAsRoot is returned for a named instance whose user or group is
	// root. A group shared with the Manager is refused with ErrRunAsShared.
	ErrRunAsRoot = errors.New("vtpm: a named instance never runs as root")

	// ErrRunAsShared is returned for a named instance whose user is not its
	// own: the Manager's user, the user of another named instance, or a user
	// other than the one its state directory is bound to.
	ErrRunAsShared = errors.New("vtpm: a named instance's user runs nothing else")

	// ErrRunAsUnsupported is returned for a named instance on a platform
	// that cannot run a process as another user.
	ErrRunAsUnsupported = errors.New("vtpm: named instances are not supported on this platform")

	// ErrInvalidDir is returned by NewManager for a Config.StateDir or
	// Config.RunDir containing a comma, swtpm's option delimiter.
	ErrInvalidDir = errors.New("vtpm: Config.StateDir and Config.RunDir must not contain a comma")

	// ErrSocketUnreachable is returned for a ModeQEMU instance whose user
	// cannot search every directory from / down to its socket directory:
	// QEMU, running as that user, could never connect to the control
	// channel.
	ErrSocketUnreachable = errors.New("vtpm: the instance's user cannot reach its socket directory")

	// ErrControlMode is returned for the command channel of a ModeQEMU
	// instance: its data channel belongs to QEMU.
	ErrControlMode = errors.New("vtpm: a qemu-mode instance has no command channel")

	// ErrSocketNotManaged refuses a connection to a vTPM socket whose peer
	// is not the listener the Manager bound at that path: something put a
	// link or another socket in its place.
	ErrSocketNotManaged = errors.New("vtpm: the socket is not the one the Manager bound")

	// ErrUnsafeInstanceDir refuses named instances while a parent of their
	// directories is not a directory owned by the Manager and writable by
	// it alone.
	ErrUnsafeInstanceDir = errors.New("vtpm: the named-instance parent directory is not the Manager's alone")

	// ErrManagerLocked refuses a named instance's start while another
	// Manager holds the lock on the same StateDir: two Managers would park,
	// hand over and record the same state.
	ErrManagerLocked = errors.New("vtpm: another Manager holds the named-instance lock on this StateDir")

	// errBinaryNotExecutable is BinaryError's sentinel cause when the
	// resolved path exists but is not a regular, executable file (a
	// directory, a socket, a file with no execute bit).
	errBinaryNotExecutable = errors.New("not a regular, executable file")

	// errNotDirectory refuses a named instance's state directory that is not
	// a directory (a link put in its place).
	errNotDirectory = errors.New("not a directory")

	// errProcessNotEnded is the cause of a stop or a start that found a
	// vTPM's process not known to have ended: it may still run, or its exit
	// is not recorded yet. The Manager keeps the ID until it has ended.
	errProcessNotEnded = errors.New("the vTPM's process is not known to have ended")
)

// BinaryError reports that Config.Binary could not be resolved to a regular,
// executable file at Manager construction: a bare name exec.LookPath could
// not find on PATH, or an absolute path that does not exist, is a directory,
// or lacks an execute bit. NewManager checks this once, at construction,
// rather than deferring to the first Start, so a vTPM-enabled node fails
// closed at startup instead of launching whatever a later PATH lookup
// resolves the name to.
type BinaryError struct {
	Binary string
	Err    error
}

// Error implements the error interface.
func (e *BinaryError) Error() string {
	return fmt.Sprintf("vtpm: Config.Binary %q: %v", e.Binary, e.Err)
}

// Unwrap returns the underlying cause.
func (e *BinaryError) Unwrap() error { return e.Err }

// StateKeyError wraps a failure obtaining a tenant's state-encryption key.
type StateKeyError struct {
	Tenant string
	Err    error
}

// Error implements the error interface.
func (e *StateKeyError) Error() string {
	return fmt.Sprintf("vtpm: state key for tenant %q: %v", e.Tenant, e.Err)
}

// Unwrap returns the underlying cause.
func (e *StateKeyError) Unwrap() error { return e.Err }

// StateKeySizeError reports a state key that is not an AES-256 key.
type StateKeySizeError struct {
	Tenant string
	Size   int
}

// Error implements the error interface.
func (e *StateKeySizeError) Error() string {
	return fmt.Sprintf("vtpm: state key for tenant %q is %d bytes, want %d", e.Tenant, e.Size, StateKeySize)
}

// StartError wraps a failure starting a tenant's swtpm process.
type StartError struct {
	Tenant string
	Err    error
}

// Error implements the error interface.
func (e *StartError) Error() string {
	return fmt.Sprintf("vtpm: starting the vTPM for tenant %q: %v", e.Tenant, e.Err)
}

// Unwrap returns the underlying cause.
func (e *StartError) Unwrap() error { return e.Err }

// StopError wraps a failure stopping a tenant's swtpm process.
type StopError struct {
	Tenant string
	Err    error
}

// Error implements the error interface.
func (e *StopError) Error() string {
	return fmt.Sprintf("vtpm: stopping the vTPM for tenant %q: %v", e.Tenant, e.Err)
}

// Unwrap returns the underlying cause.
func (e *StopError) Unwrap() error { return e.Err }

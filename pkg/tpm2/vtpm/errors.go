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

	// errBinaryNotExecutable is BinaryError's sentinel cause when the
	// resolved path exists but is not a regular, executable file (a
	// directory, a socket, a file with no execute bit).
	errBinaryNotExecutable = errors.New("not a regular, executable file")

	// ErrInvalidInstance is returned for an instance name that is not 1 to
	// 32 of [a-z0-9_-] starting with a letter or digit.
	ErrInvalidInstance = errors.New("vtpm: invalid instance name")

	// ErrInstanceDirRequired is returned for an instance call on a Manager
	// whose Config.InstanceDir is empty.
	ErrInstanceDirRequired = errors.New("vtpm: Config.InstanceDir is required for named instances")

	// ErrInstanceKeysUnavailable is returned when the Manager's key provider
	// is not an InstanceKeyProvider: an instance's state is never written
	// unencrypted.
	ErrInstanceKeysUnavailable = errors.New("vtpm: the key provider supplies no instance state keys")

	// ErrNoCommandSocket is returned by InstanceTransport for a qemu-mode
	// instance, whose only socket is QEMU's control channel.
	ErrNoCommandSocket = errors.New("vtpm: a qemu-mode instance has no command socket")

	// errNotADirectory, errNotRegularStateFile and errMalformedRecord are
	// the causes of instance directory, state and record refusals.
	errNotADirectory       = errors.New("not a directory")
	errNotRegularStateFile = errors.New("not a regular file")
	errMalformedRecord     = errors.New("malformed state record")
)

// InstanceConflictError reports a start of a running instance with a
// different spec (mode or user).
type InstanceConflictError struct {
	Name string
}

// Error implements the error interface.
func (e *InstanceConflictError) Error() string {
	return fmt.Sprintf("vtpm: instance %q is running with a different spec", e.Name)
}

// InstanceUserError reports an instance user the Manager refuses: root, a
// user another running instance has, or, when the Manager is not root, any
// user but its own.
type InstanceUserError struct {
	Name   string
	UID    uint32
	Reason string
}

// Error implements the error interface.
func (e *InstanceUserError) Error() string {
	return fmt.Sprintf("vtpm: instance %q user %d refused: %s", e.Name, e.UID, e.Reason)
}

// InstanceModeError reports an instance mode other than server or qemu.
type InstanceModeError struct {
	Name string
	Mode InstanceMode
}

// Error implements the error interface.
func (e *InstanceModeError) Error() string {
	return fmt.Sprintf("vtpm: instance %q mode %q is not %q or %q", e.Name, e.Mode, InstanceModeServer, InstanceModeQEMU)
}

// StateMismatchError refuses a start whose state files are not the ones the
// instance's last stop recorded: an older or swapped state file, an edit,
// or state with no record. Generation is the recorded generation (0 for no
// record), Want the recorded digest and Got the digest of the files found.
type StateMismatchError struct {
	Name       string
	Generation uint64
	Want       string
	Got        string
}

// Error implements the error interface.
func (e *StateMismatchError) Error() string {
	if e.Want == "" {
		return fmt.Sprintf("vtpm: instance %q has state but no stop record (digest %s)", e.Name, e.Got)
	}
	return fmt.Sprintf("vtpm: instance %q state does not match generation %d: digest %s, recorded %s", e.Name, e.Generation, e.Got, e.Want)
}

// CtrlError reports a non-zero result code on swtpm's control channel.
type CtrlError struct {
	Code uint32
}

// Error implements the error interface.
func (e *CtrlError) Error() string {
	return fmt.Sprintf("vtpm: control command failed with result 0x%08x", e.Code)
}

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

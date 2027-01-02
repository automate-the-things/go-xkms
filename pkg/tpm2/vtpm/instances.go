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
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
)

// Mode is how a vTPM is controlled.
type Mode string

const (
	// ModeServer serves TPM commands on the vTPM's own socket; the node
	// initializes the TPM at start (swtpm --server, startup-clear). Tenant
	// vTPMs always run in this mode.
	ModeServer Mode = "server"

	// ModeQEMU exposes only swtpm's control channel, for a QEMU guest's
	// tpm-emulator chardev: QEMU passes the data channel over it and
	// initializes the TPM itself.
	ModeQEMU Mode = "qemu"
)

const (
	// instancePrefix starts the ID of every named instance. It holds a ':',
	// which no tenant ID may (validateTenant, like storage.ValidateTenantID,
	// refuses it), so an instance ID is never a valid tenant ID and no valid
	// tenant ID is reserved by it: a named instance never shares a tenant's
	// state key or generation record.
	instancePrefix = "instance:"

	// ctrlGetCapability is swtpm's control-channel CMD_GET_CAPABILITY.
	ctrlGetCapability = 1

	// ctrlCapabilitySize is the size of CMD_GET_CAPABILITY's answer.
	ctrlCapabilitySize = 8

	// keyFD and listenFD are the descriptors swtpm inherits: the pipe its
	// state key is read from, and the socket the Manager bound for it.
	keyFD    = 3
	listenFD = 4

	// stateFD is the descriptor of a named instance's state directory, which
	// swtpm opens as /proc/self/fd/<stateFD>: it reaches its state without
	// search access to StateDir or any directory above it.
	stateFD = 5

	// instancesDir is the Manager's own parent, under StateDir and under
	// RunDir, of every named instance's directory. A tenant ID cannot
	// contain its ':', so no tenant's directory is ever it.
	instancesDir = ":instances"

	// managerLockFile, in instancesDir, is the file the Manager starting
	// named instances holds an exclusive flock on (lockInstances).
	managerLockFile = ":manager.lock"
)

// Credential is the user and group a named instance's swtpm runs as.
type Credential struct {
	UID uint32
	GID uint32
}

// InstanceSpec describes a named vTPM instance.
type InstanceSpec struct {
	// Name names the instance. It must be a valid tenant-style ID.
	Name string

	// Mode is ModeServer or ModeQEMU. Empty is refused.
	Mode Mode

	// RunAs is the instance's own user: its swtpm runs as this user, its
	// state directory is owned by it while its process runs, and its socket
	// (in a directory of the Manager's) is owned by it. Required; never root, never the Manager's own user or
	// group, and never the user of another named instance. The generation
	// record binds the name to the user across restarts.
	RunAs *Credential
}

// ValidateName refuses a tenant ID or instance name that cannot name a vTPM:
// empty, "." or "..", one with a path separator or a comma (swtpm's option
// delimiter), or one reserved for the Manager (ErrInvalidTenant).
func ValidateName(name string) error {
	return validateTenant(name)
}

// InstanceID is the ID under which a named instance's state key is
// requested from the StateKeyProvider and its generation is recorded.
func InstanceID(name string) string {
	return instancePrefix + name
}

// StartInstance starts the named instance and returns once it is ready: in
// ModeServer once it answers a TPM command, in ModeQEMU once its control
// channel answers. Starting a running instance with the same mode is a
// no-op; with another mode it is refused with ErrModeConflict, and as
// another user with ErrRunAsConflict.
func (m *Manager) StartInstance(ctx context.Context, spec InstanceSpec) error {
	if err := validateTenant(spec.Name); err != nil {
		return err
	}
	if spec.Mode != ModeServer && spec.Mode != ModeQEMU {
		return ErrInvalidMode
	}
	if spec.RunAs == nil {
		return ErrRunAsRequired
	}
	if spec.RunAs.UID == 0 || spec.RunAs.GID == 0 {
		return ErrRunAsRoot
	}
	if (int(spec.RunAs.UID) == os.Geteuid() || int(spec.RunAs.GID) == os.Getegid()) && !m.ownUserAllowed {
		return ErrRunAsShared
	}
	id := InstanceID(spec.Name)
	runAs := *spec.RunAs
	sockDir := filepath.Join(m.cfg.RunDir, instancesDir, spec.Name)
	inst := m.newInstance(id, spec.Mode)
	inst.name = spec.Name
	inst.runAs = &runAs
	inst.stateDir = filepath.Join(m.cfg.StateDir, instancesDir, spec.Name)
	inst.sockDir = sockDir
	inst.socket = filepath.Join(sockDir, "tpm.sock")
	inst.ctrl = filepath.Join(sockDir, "ctrl.sock")
	return m.start(ctx, inst)
}

// StopInstance stops the named instance, records its generation and state
// digest, and ends its supervision. Like Stop it takes about 10 seconds at
// most, counted from the moment a start in progress, of any vTPM, is over.
// Its errors are Stop's too: after a *StopError, InstanceStatus reports PID 0
// if the process has ended. An instance whose process may still run is kept:
// its state is not handed to a new start, and StopInstance can be called
// again.
func (m *Manager) StopInstance(name string) error {
	if err := validateTenant(name); err != nil {
		return err
	}
	return m.stop(InstanceID(name))
}

// InstanceStatus reports the named instance. An instance that is not
// running reports Running false.
func (m *Manager) InstanceStatus(name string) Status {
	if validateTenant(name) != nil {
		return Status{Instance: name}
	}
	st := m.status(InstanceID(name))
	st.Tenant = ""
	st.Instance = name
	return st
}

// InstanceTransport returns a connection to a ModeServer instance's command
// channel. A ModeQEMU instance has none: its data channel belongs to QEMU,
// and ErrControlMode is returned.
func (m *Manager) InstanceTransport(name string) (transport.TPMCloser, error) {
	if err := validateTenant(name); err != nil {
		return nil, err
	}
	return m.transport(InstanceID(name))
}

// probeCtrl reports whether swtpm's control channel at socket answers
// CMD_GET_CAPABILITY.
func probeCtrl(socket string) error {
	return probeCtrlOn(net.DialTimeout("unix", socket, readyProbeTimeout))
}

// probeCtrlOn is probeCtrl over the connection conn, or the dial error err.
func probeCtrlOn(conn net.Conn, err error) error {
	if err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Now().Add(readyProbeTimeout)); err != nil {
		return errors.Join(err, conn.Close())
	}
	cmd := binary.BigEndian.AppendUint32(nil, ctrlGetCapability)
	if _, err := conn.Write(cmd); err != nil {
		return errors.Join(err, conn.Close())
	}
	answer := make([]byte, ctrlCapabilitySize)
	if _, err := io.ReadFull(conn, answer); err != nil {
		return errors.Join(err, conn.Close())
	}
	return conn.Close()
}

// reservedID reports whether id is reserved for the Manager's own use.
func reservedID(id string) bool {
	return id == generationsDir || strings.HasPrefix(id, instancePrefix)
}

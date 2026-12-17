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
	"syscall"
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
	// instancePrefix starts the ID of every named instance. A tenant ID with
	// this prefix is refused, so a named instance never shares a tenant's
	// state directory, socket, state key or generation record.
	instancePrefix = "_instance-"

	// ctrlGetCapability is swtpm's control-channel CMD_GET_CAPABILITY.
	ctrlGetCapability = 1

	// ctrlCapabilitySize is the size of CMD_GET_CAPABILITY's answer.
	ctrlCapabilitySize = 8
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

	// RunAs is the instance's own user: its swtpm runs as this user, and its
	// state and socket directories are owned by it. Required, and never
	// root.
	RunAs *Credential
}

// ValidateName refuses a tenant ID or instance name that cannot name a vTPM:
// empty, "." or "..", one with a path separator, or one reserved for the
// Manager (ErrInvalidTenant).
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
// no-op; with another mode it is refused with ErrModeConflict.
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
	id := InstanceID(spec.Name)
	runAs := *spec.RunAs
	sockDir := filepath.Join(m.cfg.RunDir, id)
	inst := m.newInstance(id, spec.Mode)
	inst.name = spec.Name
	inst.runAs = &runAs
	inst.sockDir = sockDir
	inst.socket = filepath.Join(sockDir, "tpm.sock")
	inst.ctrl = filepath.Join(sockDir, "ctrl.sock")
	return m.start(ctx, inst)
}

// StopInstance stops the named instance, records its generation and state
// digest, and ends its supervision.
func (m *Manager) StopInstance(name string) error {
	if err := validateTenant(name); err != nil {
		return err
	}
	return m.stop(InstanceID(name))
}

// InstanceStatus reports the named instance. An instance that is not
// running reports Running false.
func (m *Manager) InstanceStatus(name string) Status {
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
	return m.Transport(InstanceID(name))
}

// prepareRunAs gives inst's own user its state directory and a private
// socket directory. The caller has created the state directory.
func prepareRunAs(inst *instance) error {
	if inst.runAs == nil {
		return nil
	}
	uid, gid := int(inst.runAs.UID), int(inst.runAs.GID)
	if err := os.MkdirAll(inst.sockDir, 0o700); err != nil {
		return err
	}
	for _, dir := range []string{inst.stateDir, inst.sockDir} {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chown(dir, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// runAsAttr returns the process attributes that run swtpm as cred. Every
// supplementary group is dropped, unless cred is the node's own user and
// group, which has nothing to drop.
func runAsAttr(cred *Credential) *syscall.SysProcAttr {
	if cred == nil {
		return nil
	}
	c := &syscall.Credential{Uid: cred.UID, Gid: cred.GID, Groups: []uint32{}}
	if int(cred.UID) == os.Geteuid() && int(cred.GID) == os.Getegid() {
		c.NoSetGroups = true
	}
	return &syscall.SysProcAttr{Credential: c}
}

// probeCtrl reports whether swtpm's control channel at socket answers
// CMD_GET_CAPABILITY.
func probeCtrl(socket string) error {
	conn, err := net.DialTimeout("unix", socket, readyProbeTimeout)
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

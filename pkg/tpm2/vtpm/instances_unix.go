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

//go:build !windows

package vtpm

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// checkRunAs refuses inst's user unless it is the instance's alone: the
// user its last generation record names (or the owner of a state directory
// not parked) is the user the name is bound to, and no other named instance
// may be bound to the user. It
// runs before anything is created, so a refused start binds nothing. The
// caller holds m.mu.
func (m *Manager) checkRunAs(inst *instance) error {
	uid := int(inst.runAs.UID)
	owner, err := dirOwner(inst.stateDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case owner != uid && owner != os.Geteuid():
		return fmt.Errorf("%w: %q is bound to uid %d", ErrRunAsShared, inst.name, owner)
	}
	bound, ok, err := m.boundUID(inst.tenant)
	if err != nil {
		return err
	}
	if ok && int(bound) != uid {
		return fmt.Errorf("%w: %q is bound to uid %d", ErrRunAsShared, inst.name, bound)
	}
	return m.refuseSharedUser(inst, uid)
}

// prepareRunAs gives inst's own user a private socket directory and parks
// its state directory: the user gets the state directory only from spawn,
// once its state is checked (handState). The shared parents get search
// access only, so the user reaches its own directories but lists nothing:
// once a named instance has started, StateDir and RunDir are 0711, and each
// tenant's socket (0600) and state directory (0700) is what keeps it
// private. The caller holds m.mu, has
// checked the user with checkRunAs and has created the state directory.
func (m *Manager) prepareRunAs(inst *instance) error {
	for _, parent := range []string{m.cfg.StateDir, m.cfg.RunDir} {
		if err := allowSearch(parent); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(inst.sockDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(inst.sockDir, 0o700); err != nil {
		return err
	}
	// The socket directory is the Manager's: the Manager binds the sockets
	// in it (listen), and a user who could write it could replace a socket
	// with a link to another tenant's.
	if err := os.Lchown(inst.sockDir, os.Geteuid(), os.Getegid()); err != nil {
		return err
	}
	return m.parkState(inst)
}

// parkState gives inst's state directory to the Manager while no process of
// inst runs: from the exit of one process until the next start has checked
// the state and handed it over, the instance's user can neither read nor
// change it.
func (m *Manager) parkState(inst *instance) error {
	if err := os.Lchown(inst.stateDir, os.Geteuid(), os.Getegid()); err != nil {
		return fmt.Errorf("vtpm: park %s: %w", inst.stateDir, err)
	}
	if err := os.Chmod(inst.stateDir, 0o700); err != nil {
		return fmt.Errorf("vtpm: park %s: %w", inst.stateDir, err)
	}
	return nil
}

// handState gives inst's checked state directory to its user, just before
// its swtpm starts.
func (m *Manager) handState(inst *instance) error {
	if err := os.Lchown(inst.stateDir, int(inst.runAs.UID), int(inst.runAs.GID)); err != nil {
		return fmt.Errorf("vtpm: hand over %s: %w", inst.stateDir, err)
	}
	return nil
}

// refuseSharedUser returns ErrRunAsShared when a named instance other than
// inst has a state directory owned by uid or a record bound to uid.
func (m *Manager) refuseSharedUser(inst *instance, uid int) error {
	entries, err := os.ReadDir(m.cfg.StateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		// Only a directory can be a named instance's state; a stray file
		// with the prefix names no instance and blocks no start.
		if !e.IsDir() || !strings.HasPrefix(e.Name(), instancePrefix) || e.Name() == inst.tenant {
			continue
		}
		name := strings.TrimPrefix(e.Name(), instancePrefix)
		owner, err := dirOwner(filepath.Join(m.cfg.StateDir, e.Name()))
		if err != nil {
			return err
		}
		if owner == uid {
			return fmt.Errorf("%w: uid %d runs %q", ErrRunAsShared, uid, name)
		}
		bound, ok, err := m.boundUID(e.Name())
		if err != nil {
			return err
		}
		if ok && int(bound) == uid {
			return fmt.Errorf("%w: uid %d runs %q", ErrRunAsShared, uid, name)
		}
	}
	return nil
}

// dirOwner returns the owner of the directory dir, which must not be a link.
func dirOwner(dir string) (int, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return 0, err
	}
	if !info.IsDir() {
		return 0, fmt.Errorf("vtpm: %s: %w", dir, errNotDirectory)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("vtpm: %s: %w", dir, ErrRunAsUnsupported)
	}
	return int(st.Uid), nil
}

// allowSearch adds search (execute) permission for group and others to dir,
// and nothing else.
func allowSearch(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	perm := info.Mode().Perm()
	if perm&0o011 == 0o011 {
		return nil
	}
	return os.Chmod(dir, perm|0o011)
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

// openNoFollow opens path for reading without following a final symbolic
// link, and without blocking on a FIFO put in its place.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- a file of the Manager's own state directory, opened without following links
}

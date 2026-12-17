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
	"runtime"
	"syscall"
)

// checkRunAs refuses inst's user unless it is the instance's alone: the
// user its last generation record names (or the owner of a state directory
// not parked) is the user the name is bound to, and no other named instance
// may be bound to the user. It
// runs before anything is created, so a refused start binds nothing. The
// caller holds m.mu.
func (m *Manager) checkRunAs(inst *instance) error {
	if runtime.GOOS != "linux" {
		// swtpm reaches its state through /proc/self/fd (stateFD).
		return ErrRunAsUnsupported
	}
	if err := m.instanceParents(); err != nil {
		return err
	}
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

// prepareRunAs makes inst's socket directory the Manager's and parks its
// state directory: the user gets the state directory only from spawn, once
// its state is checked (handState). Neither StateDir nor RunDir is changed:
// swtpm reaches its state directory through an inherited descriptor
// (stateFD), and its sockets are bound by the Manager, so the user needs no
// access to either parent. The caller holds m.mu, has checked the user with
// checkRunAs and has created the state directory.
func (m *Manager) prepareRunAs(inst *instance) error {
	if err := privateDir(inst.sockDir); err != nil {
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

// parkState gives inst's state directory, and every regular file in it, to
// the Manager (each file 0600) while no process of inst runs: from the exit
// of one process until the next start has checked the state and handed it
// over, the instance's user can open nothing in it. A file with another
// link is left as it is (the link may be anyone's file) and refused by the
// next digest. What parking cannot take back is a descriptor a process of
// the user opened before the park: it keeps the access it was opened with.
func (m *Manager) parkState(inst *instance) error {
	if err := os.Lchown(inst.stateDir, os.Geteuid(), os.Getegid()); err != nil {
		return fmt.Errorf("vtpm: park %s: %w", inst.stateDir, err)
	}
	if err := os.Chmod(inst.stateDir, 0o700); err != nil {
		return fmt.Errorf("vtpm: park %s: %w", inst.stateDir, err)
	}
	if err := ownStateFiles(inst.stateDir, os.Geteuid(), os.Getegid()); err != nil {
		return fmt.Errorf("vtpm: park %s: %w", inst.stateDir, err)
	}
	return nil
}

// handState gives inst's checked state directory and its files to its user,
// just before its swtpm starts: the files first, while the directory is
// still the Manager's.
func (m *Manager) handState(inst *instance) error {
	uid, gid := int(inst.runAs.UID), int(inst.runAs.GID)
	if err := ownStateFiles(inst.stateDir, uid, gid); err != nil {
		return fmt.Errorf("vtpm: hand over %s: %w", inst.stateDir, err)
	}
	if err := os.Lchown(inst.stateDir, uid, gid); err != nil {
		return fmt.Errorf("vtpm: hand over %s: %w", inst.stateDir, err)
	}
	return nil
}

// refuseSharedUser returns ErrRunAsShared when a named instance other than
// inst has a state directory owned by uid or a record bound to uid.
func (m *Manager) refuseSharedUser(inst *instance, uid int) error {
	parent := filepath.Join(m.cfg.StateDir, instancesDir)
	entries, err := os.ReadDir(parent)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		// Only a directory can be a named instance's state; a stray file
		// names no instance and blocks no start.
		if !e.IsDir() || e.Name() == inst.name || validateTenant(e.Name()) != nil {
			continue
		}
		owner, err := dirOwner(filepath.Join(parent, e.Name()))
		if err != nil {
			return err
		}
		if owner == uid {
			return fmt.Errorf("%w: uid %d runs %q", ErrRunAsShared, uid, e.Name())
		}
		bound, ok, err := m.boundUID(InstanceID(e.Name()))
		if err != nil {
			return err
		}
		if ok && int(bound) == uid {
			return fmt.Errorf("%w: uid %d runs %q", ErrRunAsShared, uid, e.Name())
		}
	}
	return nil
}

// dirOwner returns the owner of the directory dir, which must not be a link.
// ownStateFiles gives every regular file of the state directory dir to uid
// and gid, mode 0600. Each file is changed through a descriptor opened
// without following a link; one with more than one link is left alone.
// Entries that are not regular files are left for stateDigest to refuse.
func ownStateFiles(dir string, uid, gid int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if err := ownStateFile(filepath.Join(dir, e.Name()), uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// ownStateFile gives the state file at path to uid and gid, mode 0600,
// unless it is not a regular file or has another link.
func ownStateFile(path string, uid, gid int) error {
	f, err := openNoFollow(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !singleLink(info) {
		return nil
	}
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	return f.Chmod(0o600)
}

// singleLink reports whether the file info describes has exactly one link.
// When the link count cannot be read the answer is false.
func singleLink(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}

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

// instanceParents creates, or checks, the Manager's own parents of the named
// instances' directories: <StateDir>/:instances and <RunDir>/:instances. Each
// is a directory, not a link, owned by the Manager and writable by nobody
// else (ErrUnsafeInstanceDir), so no instance's user can put a link or a
// directory of its own in place of another instance's. Each is 0711: QEMU,
// running as an instance's user, reaches the control socket through it.
// StateDir and RunDir themselves are created 0700 if missing and are
// otherwise left as they are.
func (m *Manager) instanceParents() error {
	for _, root := range []string{m.cfg.StateDir, m.cfg.RunDir} {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return err
		}
		parent := filepath.Join(root, instancesDir)
		err := os.Mkdir(parent, 0o711)
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		info, err := os.Lstat(parent)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		switch {
		case !info.IsDir():
			return fmt.Errorf("%w: %s is not a directory", ErrUnsafeInstanceDir, parent)
		case !ok || int(st.Uid) != os.Geteuid():
			return fmt.Errorf("%w: %s is not owned by the Manager", ErrUnsafeInstanceDir, parent)
		case info.Mode().Perm()&0o022 != 0:
			return fmt.Errorf("%w: %s is writable by others", ErrUnsafeInstanceDir, parent)
		}
		if info.Mode().Perm() != 0o711 {
			if err := os.Chmod(parent, 0o711); err != nil {
				return err
			}
		}
	}
	return nil
}

// privateDir creates dir 0700 if it is missing, and refuses it if it is not
// a directory (a link put in its place).
func privateDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("vtpm: %s: %w", dir, errNotDirectory)
	}
	return nil
}

// openStateDir opens the parked state directory dir for swtpm to inherit,
// without following a link.
func openStateDir(dir string) (*os.File, error) {
	return os.OpenFile(filepath.Clean(dir), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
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

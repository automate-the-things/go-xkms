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
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
)

// checkRunAs refuses inst's user unless it is the instance's alone: while
// the instance's state directory exists, the user bindUID recorded for it,
// the user its last generation record names, and the owner of the directory
// when it is not parked are the user the name is bound to, and no other
// named instance with state may be bound to the user. It first takes this
// Manager's lock on StateDir (ErrManagerLocked when another Manager holds
// it). Once every check passes it binds the name to the user; a refused
// start binds nothing and creates no instance directory. The caller holds
// m.mu.
func (m *Manager) checkRunAs(inst *instance) error {
	if runtime.GOOS != "linux" {
		// swtpm reaches its state through /proc/self/fd (stateFD).
		return ErrRunAsUnsupported
	}
	if err := m.instanceParents(); err != nil {
		return err
	}
	if err := m.lockInstances(); err != nil {
		return err
	}
	if inst.mode == ModeQEMU {
		// The socket directory itself is opened to the user once the
		// socket is bound (ownSocket); every directory above it must
		// already be searchable by the user.
		if err := searchableBy(filepath.Dir(inst.sockDir), *inst.runAs); err != nil {
			return err
		}
	}
	uid := int(inst.runAs.UID)
	owner, err := dirOwner(inst.stateDir)
	exists := err == nil
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case owner != uid && owner != os.Geteuid():
		return fmt.Errorf("%w: %q is bound to uid %d", ErrRunAsShared, inst.name, owner)
	}
	if exists {
		bound, ok, err := m.uidBinding(inst.tenant)
		if err != nil {
			return err
		}
		if ok && int(bound) != uid {
			return fmt.Errorf("%w: %q is bound to uid %d", ErrRunAsShared, inst.name, bound)
		}
	}
	bound, ok, err := m.boundUID(inst.tenant)
	if err != nil {
		return err
	}
	if ok && int(bound) != uid {
		return fmt.Errorf("%w: %q is bound to uid %d", ErrRunAsShared, inst.name, bound)
	}
	if err := m.refuseSharedUser(inst, uid); err != nil {
		return err
	}
	return m.bindUID(inst.tenant, inst.runAs.UID)
}

// lockInstances takes, once, the exclusive flocks on StateDir's and RunDir's
// named-instance lock files, which this Manager then holds until Close and
// every named instance's process holds while it runs. A second Manager on
// the same StateDir is refused with ErrManagerLocked: it would park, hand
// over and record the same instances' state. So is one on the same RunDir:
// it would bind and remove the same instances' sockets. The caller holds
// m.mu.
func (m *Manager) lockInstances() error {
	if m.instancesLocks != nil {
		return nil
	}
	var locks []*os.File
	for _, root := range []string{m.cfg.StateDir, m.cfg.RunDir} {
		f, err := lockFile(filepath.Join(root, instancesDir, managerLockFile))
		if err != nil {
			for _, l := range locks {
				err = errors.Join(err, l.Close())
			}
			return err
		}
		locks = append(locks, f)
	}
	m.instancesLocks = locks
	return nil
}

// lockFile opens path, read-only (a named instance's process inherits it,
// and must not write it), and takes an exclusive flock on it:
// ErrManagerLocked when another open of it holds one.
func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		closeErr := f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.Join(ErrManagerLocked, closeErr)
		}
		return nil, errors.Join(err, closeErr)
	}
	return f, nil
}

// bindUID records, in the Manager's generations directory, that the named
// instance id runs as uid. checkRunAs writes it once every check has passed
// and before the state directory is created, so an instance whose state
// exists is always bound, also before its first exit is recorded and after
// a record failed. The binding counts only while the state directory
// exists: a name whose state was removed may be taken by another user. A
// binding already to uid is left as it is.
func (m *Manager) bindUID(id string, uid uint32) error {
	if bound, ok, err := m.uidBinding(id); err == nil && ok && bound == uid {
		return nil
	}
	dir := filepath.Join(m.cfg.StateDir, generationsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, id+".*.uid.tmp")
	if err != nil {
		return err
	}
	_, writeErr := tmp.WriteString(strconv.FormatUint(uint64(uid), 10))
	if err := errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	if err := os.Rename(tmp.Name(), m.uidBindingPath(id)); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	return nil
}

// uidBinding returns the uid bindUID last bound the named instance id to,
// and false when it has none.
func (m *Manager) uidBinding(id string) (uint32, bool, error) {
	f, err := openNoFollow(m.uidBindingPath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, 16))
	if err != nil {
		return 0, false, err
	}
	uid, err := strconv.ParseUint(string(data), 10, 32)
	if err != nil {
		return 0, false, fmt.Errorf("vtpm: uid binding of %q: %w", id, err)
	}
	return uint32(uid), true, nil
}

// uidBindingPath is the file bindUID writes for the named instance id.
func (m *Manager) uidBindingPath(id string) string {
	return filepath.Join(m.cfg.StateDir, generationsDir, id+".uid")
}

// unreserve undoes what a failed first start of inst reserved: its state
// directory, if still empty, and with it the uid binding checkRunAs wrote. A
// directory the instance wrote state into is kept, and with it the binding,
// since that state is the user's. The caller holds m.mu.
func (m *Manager) unreserve(inst *instance) error {
	if err := os.Remove(inst.stateDir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		if errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
			return nil
		}
		return err
	}
	if err := os.Remove(m.uidBindingPath(inst.tenant)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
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
// inst, whose state directory exists, has that directory owned by uid, a
// uid binding (bindUID) to uid, or a record bound to uid.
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
		for _, binding := range []func(string) (uint32, bool, error){m.uidBinding, m.boundUID} {
			bound, ok, err := binding(InstanceID(e.Name()))
			if err != nil {
				return err
			}
			if ok && int(bound) == uid {
				return fmt.Errorf("%w: uid %d runs %q", ErrRunAsShared, uid, e.Name())
			}
		}
	}
	return nil
}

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
		// A RunDir the Manager creates is searchable (0711): QEMU, running
		// as a ModeQEMU instance's user, connects to a socket below it.
		perm := os.FileMode(0o700)
		if root == m.cfg.RunDir {
			perm = 0o711
		}
		if err := os.MkdirAll(root, perm); err != nil {
			return err
		}
		parent := filepath.Join(root, instancesDir)
		// Created closed (0700) and opened to 0711 by the Chmod below only
		// after the type, owner and write-bit checks pass.
		err := os.Mkdir(parent, 0o700)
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

// searchableBy refuses, with ErrSocketUnreachable, a dir that cred cannot
// reach: one of the directories from / down to dir, links resolved, grants
// cred no search (x) permission by its owner, group or other bits. cred's
// groups are its GID and, where the user database lists them, the user's
// supplementary groups. Root reaches every directory.
func searchableBy(dir string, cred Credential) error {
	if cred.UID == 0 {
		return nil
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	groups := map[uint32]bool{cred.GID: true}
	if u, err := user.LookupId(strconv.FormatUint(uint64(cred.UID), 10)); err == nil {
		if ids, err := u.GroupIds(); err == nil {
			for _, id := range ids {
				if gid, err := strconv.ParseUint(id, 10, 32); err == nil {
					groups[uint32(gid)] = true
				}
			}
		}
	}
	for p := resolved; ; p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%w: %s has no owner", ErrSocketUnreachable, p)
		}
		var bit os.FileMode
		switch {
		case st.Uid == cred.UID:
			bit = 0o100
		case groups[st.Gid]:
			bit = 0o010
		default:
			bit = 0o001
		}
		if info.Mode().Perm()&bit == 0 {
			return fmt.Errorf("%w: uid %d cannot search %s", ErrSocketUnreachable, cred.UID, p)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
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

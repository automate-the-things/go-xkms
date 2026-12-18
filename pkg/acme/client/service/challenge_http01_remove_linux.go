//go:build linux

package service

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// http01RenameAside, http01RestoreAside and http01UnlinkAside are the move
// of the token's entry into the staging directory, the move of a
// replacement back to the token's name, and the removal of the entry in the
// staging directory. Each names both of its directories by held descriptor,
// never by path, and neither move replaces an existing entry. Tests replace
// them to fail or race each step; http01AfterIdentityCheck and
// http01BeforeRestore (tests only) run just before the removal and the
// restore.
var (
	http01RenameAside = func(dirfd int, token string, stagingfd int, aside string) error {
		return renameNoReplace(dirfd, token, stagingfd, aside)
	}
	http01RestoreAside = func(stagingfd int, aside string, dirfd int, token string) error {
		return renameNoReplace(stagingfd, aside, dirfd, token)
	}
	http01UnlinkAside = func(stagingfd int, aside string) error {
		return unix.Unlinkat(stagingfd, aside, 0)
	}
	http01AfterIdentityCheck func()
	http01BeforeRestore      func()
)

// http01StagingLockWait bounds the wait for the staging directory's lock;
// a removal that cannot take it in time stays pending for a retry, so a
// stalled writer delays only this registration. Tests shorten it.
var http01StagingLockWait = 5 * time.Second

// lockStaging takes the exclusive flock(2) lock of the held staging
// directory, polling without blocking until http01StagingLockWait. Every
// writer that changes entries of the staging directory takes this lock
// first: the solver holds it from the move of an entry into the directory
// until that entry is removed or restored, so no cooperating writer of the
// same user can replace the entry between its identity check and its
// removal. The lock stays held until unlockStaging.
func (tf *http01TokenFile) lockStaging() error {
	if tf.stagingLocked {
		return nil
	}
	fd := int(tf.staging.Fd())
	deadline := time.Now().Add(http01StagingLockWait)
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			tf.stagingLocked = true
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return fmt.Errorf("lock staging directory %s: %w", tf.staging.Name(), err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("lock staging directory %s: held by another writer for %s: %w", tf.staging.Name(), http01StagingLockWait, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// unlockStaging releases the lock lockStaging took, if any.
func (tf *http01TokenFile) unlockStaging() {
	if !tf.stagingLocked {
		return
	}
	_ = unix.Flock(int(tf.staging.Fd()), unix.LOCK_UN)
	tf.stagingLocked = false
}

// renameNoReplace renames from (relative to fromfd) to to (relative to
// tofd), failing with EEXIST rather than replacing an entry at to.
func renameNoReplace(fromfd int, from string, tofd int, to string) error {
	for {
		err := unix.Renameat2(fromfd, from, tofd, to, unix.RENAME_NOREPLACE)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// sameHTTP01File reports whether st names the file info describes.
func sameHTTP01File(info os.FileInfo, st *unix.Stat_t) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && uint64(s.Dev) == uint64(st.Dev) && uint64(s.Ino) == uint64(st.Ino) //nolint:unconvert // widths differ by architecture
}

// removeOwned removes the token file only if the entry it removes is the
// file created, and never touches an entry it did not create:
//
//   - an entry at the token's name that is not the file created is left
//     where it is, still served, without being moved;
//   - the file created is moved by one atomic rename, which never replaces
//     an entry, from the held challenge directory into the held private
//     staging directory (owned by this user, mode 0700), and its identity
//     is checked and its name removed there, all under the staging
//     directory's exclusive lock (see lockStaging), so a writer of the same
//     user that takes the lock cannot change the entry in between;
//   - an entry swapped in at the token's name during the move is renamed
//     back the same way, which never replaces an entry that took the name
//     meanwhile; if the name was taken it stays in the staging directory.
//
// Each stage is recorded, so a retry after a transient failure resumes where
// the last call stopped. It returns nil once the outcome is final and an
// error when it could not finish. The caller holds tf.mu.
func (tf *http01TokenFile) removeOwned(logger *slog.Logger) error {
	if tf.file == nil || tf.stage == http01Settled {
		return nil
	}
	defer tf.unlockStaging()
	if tf.info == nil {
		info, err := http01StatTokenFile(tf.file)
		if err != nil {
			return fmt.Errorf("stat token file %s: %w", tf.path, err)
		}
		tf.info = info
	}
	if tf.stage == http01NothingMoved {
		moved, err := tf.moveAside(logger)
		if err != nil {
			return err
		}
		if !moved {
			tf.stage = http01Settled
			return nil
		}
	}
	return tf.settleMoved(logger)
}

// moveAside moves the token file into the staging directory if the token's
// name still holds it. It reports whether it moved the entry; a final
// outcome without a move (gone, or another entry at the name) returns false
// and nil.
func (tf *http01TokenFile) moveAside(logger *slog.Logger) (bool, error) {
	dirfd := int(tf.dir.Fd())
	var st unix.Stat_t
	err := unix.Fstatat(dirfd, tf.token, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat token file %s: %w", tf.path, err)
	}
	if !sameHTTP01File(tf.info, &st) {
		logger.Warn("token file was replaced; leaving the replacement in place", slog.String("path", tf.path))
		return false, nil
	}
	if err := tf.openStaging(); err != nil {
		return false, err
	}
	if err := tf.lockStaging(); err != nil {
		return false, err
	}
	tf.aside = tf.token + "." + rand.Text()
	err = http01RenameAside(dirfd, tf.token, int(tf.staging.Fd()), tf.aside)
	if err == nil {
		tf.stage = http01Moved
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		// The token's name was emptied meanwhile; confirm it is not the
		// staging directory that was missing.
		if serr := unix.Fstatat(dirfd, tf.token, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(serr, fs.ErrNotExist) {
			return false, nil
		}
	}
	return false, fmt.Errorf("move token file %s into %s: %w", tf.path, http01StagingDir, err)
}

// openStaging opens the staging directory, creating it if missing, and
// holds it. It refuses a staging directory that is not a directory (a
// symlink is not followed), is not owned by this user or is accessible to
// anyone else: other users could then replace entries in it.
func (tf *http01TokenFile) openStaging() error {
	if tf.staging != nil {
		return nil
	}
	dirfd := int(tf.dir.Fd())
	path := filepath.Join(filepath.Dir(tf.path), http01StagingDir)
	if err := unix.Mkdirat(dirfd, http01StagingDir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create staging directory %s: %w", path, err)
	}
	fd, err := unix.Openat(dirfd, http01StagingDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open staging directory %s: %w", path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("stat staging directory %s: %w", path, err)
	}
	if int(st.Uid) != os.Geteuid() || st.Mode&0o077 != 0 {
		_ = unix.Close(fd)
		return fmt.Errorf("staging directory %s is not private to this user (uid %d, mode %#o); the token file is left in place", path, st.Uid, st.Mode&0o777)
	}
	tf.staging = os.NewFile(uintptr(fd), path)
	return nil
}

// settleMoved checks the identity of the entry moved into the staging
// directory: the file created is removed there; a replacement swapped in
// during the move is renamed back to the token's name unless that name was
// taken again.
func (tf *http01TokenFile) settleMoved(logger *slog.Logger) error {
	if err := tf.lockStaging(); err != nil {
		return err
	}
	stagingfd := int(tf.staging.Fd())
	asidePath := filepath.Join(tf.staging.Name(), tf.aside)
	var st unix.Stat_t
	err := unix.Fstatat(stagingfd, tf.aside, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, fs.ErrNotExist) {
		tf.stage = http01Settled
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat %s: %w", asidePath, err)
	}
	if sameHTTP01File(tf.info, &st) {
		if http01AfterIdentityCheck != nil {
			http01AfterIdentityCheck()
		}
		if err := http01UnlinkAside(stagingfd, tf.aside); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", asidePath, err)
		}
		tf.stage = http01Settled
		if after, err := tf.file.Stat(); err == nil {
			if s, ok := after.Sys().(*syscall.Stat_t); ok && s.Nlink != 0 {
				logger.Error("token file is still linked after its removal: another writer changed the staging directory", slog.String("path", tf.path), slog.String("staging", tf.staging.Name()))
				return nil
			}
		}
		logger.Debug("HTTP-01 challenge token file removed", slog.String("path", tf.path))
		return nil
	}
	if http01BeforeRestore != nil {
		http01BeforeRestore()
	}
	err = http01RestoreAside(stagingfd, tf.aside, int(tf.dir.Fd()), tf.token)
	switch {
	case err == nil:
		logger.Warn("token file was replaced; leaving the replacement in place", slog.String("path", tf.path))
	case errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, fs.ErrExist):
		tf.kept = true
		logger.Warn("token file was replaced during cleanup and could not be put back without replacing another entry; kept in the staging directory",
			slog.String("path", tf.path), slog.String("kept_at", asidePath))
	default:
		return fmt.Errorf("restore %s to %s: %w", asidePath, tf.path, err)
	}
	tf.stage = http01Settled
	return nil
}

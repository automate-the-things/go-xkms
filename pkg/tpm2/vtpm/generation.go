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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
)

// generationsDir is the directory, under Config.StateDir, of the
// generation records. Its ':' keeps every tenant ID from naming it.
const generationsDir = ":generations"

// swtpmLockFile is the lock swtpm holds in a state directory. It carries no
// TPM state, so it is not part of the state digest.
const swtpmLockFile = ".lock"

// maxStateFileSize bounds each file of a named instance's state directory.
// libtpms keeps its permanent and volatile state in files of tens of
// kilobytes; a larger file is not state swtpm wrote, and is refused rather
// than read.
const maxStateFileSize = 16 << 20

// generation is what the Manager records each time a named instance's
// process exits: a counter of exits, the user the name is bound to, the
// SHA-256 digest of the state it left, and an HMAC-SHA256 over all three
// under a key derived from the instance's sealed state key (recordKey). Only
// a host that can unseal that key under the vtpm-state policy can write a
// record a start accepts.
type generation struct {
	Generation uint64 `json:"generation"`
	UID        uint32 `json:"uid"`
	Digest     string `json:"digest"`
	MAC        string `json:"mac"`
}

// generationStore keeps the last generation of each named instance. Calls
// for different IDs may run concurrently; calls for one ID never do: the
// Manager holds the ID from its start until its last exit is recorded.
type generationStore interface {
	// Load returns id's last generation, and false when none was recorded.
	Load(id string) (generation, bool, error)
	// Save records id's generation.
	Save(id string, g generation) error
}

// fileGenerations is the generationStore: one 0600 JSON file per instance
// in a 0700 directory. fs is the file system it writes through; nil is the
// host's (osRecordFS).
type fileGenerations struct {
	dir string
	fs  recordFS
}

// recordFS is what fileGenerations.Save writes a record through, in this
// order: CreateTemp, the file's Write, Sync and Close, Rename, SyncDir.
// Tests replace it to see that order and to fail any step.
type recordFS interface {
	CreateTemp(dir, pattern string) (recordFile, error)
	Rename(oldpath, newpath string) error
	SyncDir(dir string) error
	Remove(name string) error
}

// recordFile is the temporary file a record is written to.
type recordFile interface {
	io.Writer
	Sync() error
	Close() error
	Name() string
}

// osRecordFS is the host's recordFS.
type osRecordFS struct{}

// CreateTemp implements recordFS.
func (osRecordFS) CreateTemp(dir, pattern string) (recordFile, error) {
	return os.CreateTemp(dir, pattern)
}

// Rename implements recordFS.
func (osRecordFS) Rename(oldpath, newpath string) error {
	return os.Rename(oldpath, newpath)
}

// SyncDir implements recordFS: it makes the directory's entries, such as a
// rename into it, durable.
func (osRecordFS) SyncDir(dir string) error {
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// Remove implements recordFS.
func (osRecordFS) Remove(name string) error {
	return os.Remove(name)
}

// files returns f's recordFS.
func (f *fileGenerations) files() recordFS {
	if f.fs == nil {
		return osRecordFS{}
	}
	return f.fs
}

// Load implements generationStore.
func (f *fileGenerations) Load(id string) (generation, bool, error) {
	data, err := os.ReadFile(f.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return generation{}, false, nil
	}
	if err != nil {
		return generation{}, false, err
	}
	var g generation
	if err := json.Unmarshal(data, &g); err != nil {
		return generation{}, false, err
	}
	return g, true, nil
}

// Save implements generationStore. The record is written to a temporary
// file, which is synced, closed and renamed over the record; the directory
// is then synced, so the rename survives a crash. A failure before the
// rename leaves the previous record in place; a failure of the directory
// sync is returned, though the new record may already be visible.
func (f *fileGenerations) Save(id string, g generation) error {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(g)
	if err != nil {
		return err
	}
	files := f.files()
	tmp, err := files.CreateTemp(f.dir, id+".*.tmp")
	if err != nil {
		return err
	}
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
		return errors.Join(err, files.Remove(tmp.Name()))
	}
	if err := files.Rename(tmp.Name(), f.path(id)); err != nil {
		return errors.Join(err, files.Remove(tmp.Name()))
	}
	return files.SyncDir(f.dir)
}

func (f *fileGenerations) path(id string) string {
	return filepath.Join(f.dir, id+".json")
}

// stateDigest returns the SHA-256 digest of the TPM state in dir -- every
// file but swtpm's lock, by name, length and content -- and how many files it
// covered. An entry that is not a regular file, a file with more than one
// link, or a file larger than maxStateFileSize, is refused: the instance's
// own user wrote dir while its process ran, and nothing but swtpm's own
// files may stand in its state. A second link would let whoever holds it
// change the file after parkState gave it to the Manager.
func stateDigest(dir string) (string, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", 0, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	h := sha256.New()
	files := 0
	for _, e := range entries {
		if !e.Type().IsRegular() {
			return "", 0, fmt.Errorf("vtpm: state file %q: %w", e.Name(), errNotRegular)
		}
		if e.Name() == swtpmLockFile {
			continue
		}
		if err := digestFile(h, dir, e.Name()); err != nil {
			return "", 0, err
		}
		files++
	}
	return hex.EncodeToString(h.Sum(nil)), files, nil
}

// digestFile writes name's length, name, size and content to h. The file is
// opened without following a link, checked to be the regular file of at most
// maxStateFileSize the directory listed, and read through a bounded buffer.
func digestFile(h io.Writer, dir, name string) error {
	f, err := openNoFollow(filepath.Join(dir, name))
	if err != nil {
		return fmt.Errorf("vtpm: state file %q: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("vtpm: state file %q: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("vtpm: state file %q: %w", name, errNotRegular)
	}
	if !singleLink(info) {
		return fmt.Errorf("vtpm: state file %q: %w", name, errLinkedStateFile)
	}
	if info.Size() > maxStateFileSize {
		return fmt.Errorf("vtpm: state file %q: %w", name, errStateFileTooLarge)
	}
	_, _ = h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(name))))
	_, _ = h.Write([]byte(name))
	_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(info.Size())))
	n, err := io.Copy(h, io.LimitReader(f, maxStateFileSize+1))
	if err != nil {
		return fmt.Errorf("vtpm: state file %q: %w", name, err)
	}
	if n != info.Size() {
		return fmt.Errorf("vtpm: state file %q: %w", name, errStateFileChanged)
	}
	return nil
}

// snapshotState is stateDigest for the start check: it also moves every
// state file to a fresh inode, a copy of the bytes it hashed, so the digest
// describes exactly the state swtpm is handed. A descriptor a process of the
// instance's user opened before the park refers to the old inode, which is
// no longer in the directory: what it writes after the check is never seen.
func snapshotState(dir string) (string, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", 0, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	h := sha256.New()
	files := 0
	for _, e := range entries {
		if !e.Type().IsRegular() {
			return "", 0, fmt.Errorf("vtpm: state file %q: %w", e.Name(), errNotRegular)
		}
		if e.Name() == swtpmLockFile {
			continue
		}
		if err := snapshotFile(h, dir, e.Name()); err != nil {
			return "", 0, err
		}
		files++
	}
	if files > 0 {
		if err := (osRecordFS{}).SyncDir(dir); err != nil {
			return "", 0, err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), files, nil
}

// snapshotFile is digestFile for snapshotState: it reads the file once,
// hashes the bytes read, and renames a durable copy of exactly those bytes
// over it.
func snapshotFile(h io.Writer, dir, name string) error {
	f, err := openNoFollow(filepath.Join(dir, name))
	if err != nil {
		return fmt.Errorf("vtpm: state file %q: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("vtpm: state file %q: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("vtpm: state file %q: %w", name, errNotRegular)
	}
	if !singleLink(info) {
		return fmt.Errorf("vtpm: state file %q: %w", name, errLinkedStateFile)
	}
	if info.Size() > maxStateFileSize {
		return fmt.Errorf("vtpm: state file %q: %w", name, errStateFileTooLarge)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxStateFileSize+1))
	if err != nil {
		return fmt.Errorf("vtpm: state file %q: %w", name, err)
	}
	if int64(len(data)) != info.Size() {
		return fmt.Errorf("vtpm: state file %q: %w", name, errStateFileChanged)
	}
	_, _ = h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(name))))
	_, _ = h.Write([]byte(name))
	_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(data))))
	_, _ = h.Write(data)

	tmp, err := os.CreateTemp(dir, "."+name+".*.snap")
	if err != nil {
		return fmt.Errorf("vtpm: state file %q: %w", name, err)
	}
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("vtpm: state file %q: %w", name, errors.Join(err, os.Remove(tmp.Name())))
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("vtpm: state file %q: %w", name, errors.Join(err, os.Remove(tmp.Name())))
	}
	return nil
}

// recordKeyLabel separates the record MAC key from every other use of a
// named instance's state key.
const recordKeyLabel = "go-xkms vtpm generation record v1"

// boundUID returns the user id's last record binds its name to, and false
// when it has no record. The record is authenticated only once the start
// unseals the state key (checkGeneration); a forged binding refuses there.
func (m *Manager) boundUID(id string) (uint32, bool, error) {
	rec, ok, err := m.generations.Load(id)
	if err != nil {
		return 0, false, &GenerationError{ID: id, Op: "load", Err: err}
	}
	return rec.UID, ok, nil
}

// recordKey derives the key that authenticates id's generation records from
// its state key, which is sealed under the vtpm-state policy and never
// stored in the clear.
func recordKey(stateKey []byte, id string) []byte {
	mac := hmac.New(sha256.New, stateKey)
	_, _ = mac.Write([]byte(recordKeyLabel))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(id))
	return mac.Sum(nil)
}

// sum returns g's MAC for id under key.
func (g generation) sum(key []byte, id string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(binary.BigEndian.AppendUint32(nil, uint32(len(id))))
	_, _ = mac.Write([]byte(id))
	_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, g.Generation))
	_, _ = mac.Write(binary.BigEndian.AppendUint32(nil, g.UID))
	_, _ = mac.Write([]byte(g.Digest))
	return mac.Sum(nil)
}

// seal sets g's MAC for id under key.
func (g *generation) seal(key []byte, id string) {
	g.MAC = hex.EncodeToString(g.sum(key, id))
}

// authentic reports whether g carries its MAC for id under key.
func (g generation) authentic(key []byte, id string) bool {
	got, err := hex.DecodeString(g.MAC)
	return err == nil && hmac.Equal(got, g.sum(key, id))
}

// checkGeneration refuses to start the named instance inst over state that
// is not the state its last exit recorded: an exit that was never recorded
// (markUnrecorded), a different (older, swapped)
// state, state with no record, a record whose state is gone, a record that
// does not carry its MAC under key (recordKey of the state key just
// unsealed), or a record bound to another user. The caller has unsealed the
// key first and parked the state directory: the directory and each of its
// files are the Manager's, mode 0700 and 0600, and every file has one link,
// so the instance's user can no longer open, add, remove or rename one
// between this check and swtpm's start. A descriptor a process of the user
// opened before the park still writes to the inode it opened, so the check
// moves every state file to a fresh inode holding the bytes it digested
// (snapshotState): what such a descriptor writes later is never seen.
func (m *Manager) checkGeneration(inst *instance, key []byte) error {
	rec, ok, err := m.generations.Load(inst.tenant)
	if err != nil {
		return &GenerationError{ID: inst.tenant, Op: "load", Err: err}
	}
	unrecorded, err := m.unrecordedExit(inst.tenant)
	if err != nil {
		return &GenerationError{ID: inst.tenant, Op: "load", Err: err}
	}
	if unrecorded {
		// An exit whose state was never recorded: the record describes an
		// older state, and nothing vouches for the one now in place.
		found, _, _ := stateDigest(inst.stateDir)
		return &StateMismatchError{ID: inst.tenant, Generation: rec.Generation, Recorded: rec.Digest, Found: found, Unrecorded: true}
	}
	if ok {
		if !rec.authentic(key, inst.tenant) {
			return &GenerationError{ID: inst.tenant, Op: "verify", Err: ErrRecordNotAuthentic}
		}
		if rec.UID != inst.runAs.UID {
			return &GenerationError{ID: inst.tenant, Op: "verify",
				Err: fmt.Errorf("%w: %q is bound to uid %d", ErrRunAsShared, inst.name, rec.UID)}
		}
	}
	digest, files, err := snapshotState(inst.stateDir)
	if err != nil {
		return &GenerationError{ID: inst.tenant, Op: "digest", Err: err}
	}
	if !ok {
		if files == 0 {
			return nil
		}
		return &StateMismatchError{ID: inst.tenant, Found: digest}
	}
	if digest != rec.Digest {
		return &StateMismatchError{ID: inst.tenant, Generation: rec.Generation, Recorded: rec.Digest, Found: digest}
	}
	return nil
}

// recordGeneration records the next generation of inst, sealed with key, and
// the digest of the state its process left. It runs after every exit of the
// process, once the state directory is parked.
func (m *Manager) recordGeneration(inst *instance, key []byte) error {
	rec, ok, err := m.generations.Load(inst.tenant)
	if err != nil {
		return &GenerationError{ID: inst.tenant, Op: "load", Err: err}
	}
	if ok && !rec.authentic(key, inst.tenant) {
		return &GenerationError{ID: inst.tenant, Op: "verify", Err: ErrRecordNotAuthentic}
	}
	digest, _, err := stateDigest(inst.stateDir)
	if err != nil {
		return &GenerationError{ID: inst.tenant, Op: "digest", Err: err}
	}
	next := generation{Generation: rec.Generation + 1, UID: inst.runAs.UID, Digest: digest}
	next.seal(key, inst.tenant)
	if err := m.generations.Save(inst.tenant, next); err != nil {
		return &GenerationError{ID: inst.tenant, Op: "save", Err: err}
	}
	return nil
}

// endRun ends a run of the named instance inst once no process of it runs:
// it parks the state directory, records the generation, and only then
// clears the in-progress mark spawn wrote. When a step fails the mark stays
// (markUnrecorded), so every later start is refused until an operator has
// checked the state.
func (m *Manager) endRun(inst *instance, recKey []byte) error {
	err := m.parkState(inst)
	if err != nil {
		err = &GenerationError{ID: inst.tenant, Op: "park", Err: err}
	} else {
		err = m.recordGeneration(inst, recKey)
	}
	if err == nil {
		if clearErr := m.clearUnrecorded(inst.tenant); clearErr != nil {
			err = &GenerationError{ID: inst.tenant, Op: "unmark", Err: clearErr}
		}
	}
	if err != nil {
		m.markUnrecorded(inst.tenant)
		m.logger.Error("vTPM generation not recorded", slog.String("tenant", inst.tenant), slog.Any("error", err))
	}
	return err
}

// StateMismatchError reports a vTPM whose state is not the state recorded
// at its last stop. Generation 0 with an empty Recorded means state was
// found with no record at all. Unrecorded means a later exit of the
// instance could not be recorded (markUnrecorded): Generation and Recorded
// are the last record's, which no longer describes the state.
type StateMismatchError struct {
	ID         string
	Generation uint64
	Recorded   string
	Found      string
	Unrecorded bool
}

// unrecordedSuffix ends the marker file, in the generations directory, of a
// named instance that is running, or whose last exit could not be recorded:
// spawn writes it before the state is handed to swtpm and endRun removes it
// once the exit is recorded, so it survives a Manager that died first.
const unrecordedSuffix = ".unrecorded"

// markUnrecorded records that the last exit of the named instance id was
// not recorded, so that every later start of it is refused with a
// *StateMismatchError (Unrecorded) until an operator has checked its state
// and removed the marker file. When even the marker cannot be written, the
// Manager keeps the mark in memory instead, for as long as it runs.
func (m *Manager) markUnrecorded(id string) {
	err := writeMarker(filepath.Join(m.cfg.StateDir, generationsDir), id+unrecordedSuffix)
	if err == nil {
		return
	}
	m.logger.Error("vTPM unrecorded exit kept in memory only", slog.String("tenant", id), slog.Any("error", err))
	m.unrecordedMu.Lock()
	defer m.unrecordedMu.Unlock()
	if m.unrecorded == nil {
		m.unrecorded = make(map[string]bool)
	}
	m.unrecorded[id] = true
}

// unrecordedExit reports whether markUnrecorded marked the named instance id.
func (m *Manager) unrecordedExit(id string) (bool, error) {
	m.unrecordedMu.Lock()
	marked := m.unrecorded[id]
	m.unrecordedMu.Unlock()
	if marked {
		return true, nil
	}
	_, err := os.Lstat(filepath.Join(m.cfg.StateDir, generationsDir, id+unrecordedSuffix))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// clearUnrecorded removes, durably, the marker file of the named instance
// id. Only endRun, after the exit is recorded, and a start that failed
// before its state was handed over call it: the marker of an exit that was
// not recorded is the operator's to remove.
func (m *Manager) clearUnrecorded(id string) error {
	dir := filepath.Join(m.cfg.StateDir, generationsDir)
	if err := os.Remove(filepath.Join(dir, id+unrecordedSuffix)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return osRecordFS{}.SyncDir(dir)
}

// writeMarker creates the empty file name in dir, durably.
func writeMarker(dir, name string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Clean(filepath.Join(dir, name)), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	return osRecordFS{}.SyncDir(dir)
}

// errNotRegular, errStateFileTooLarge and errStateFileChanged refuse an
// entry of a named instance's state directory that is not state swtpm wrote.
var (
	errNotRegular        = errors.New("not a regular file")
	errLinkedStateFile   = errors.New("has more than one link")
	errStateFileTooLarge = errors.New("larger than any vTPM state file")
	errStateFileChanged  = errors.New("changed size while it was read")
)

// Error implements the error interface.
func (e *StateMismatchError) Error() string {
	if e.Unrecorded {
		return fmt.Sprintf("vtpm: %q exited after generation %d without its state being recorded; its state (digest %s) is not vouched for", e.ID, e.Generation, e.Found)
	}
	if e.Recorded == "" {
		return fmt.Sprintf("vtpm: %q has state (digest %s) but no recorded generation", e.ID, e.Found)
	}
	return fmt.Sprintf("vtpm: %q state digest %s does not match generation %d (digest %s)", e.ID, e.Found, e.Generation, e.Recorded)
}

// Unwrap returns ErrStateMismatch.
func (e *StateMismatchError) Unwrap() error { return ErrStateMismatch }

// GenerationError wraps a failure loading, digesting or saving a vTPM's
// generation record. A start that cannot check the record is refused.
type GenerationError struct {
	ID  string
	Op  string
	Err error
}

// Error implements the error interface.
func (e *GenerationError) Error() string {
	return fmt.Sprintf("vtpm: %s generation of %q: %v", e.Op, e.ID, e.Err)
}

// Unwrap returns the underlying cause.
func (e *GenerationError) Unwrap() error { return e.Err }

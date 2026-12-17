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
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// generationsDir is the directory, under Config.StateDir, of the
// generation records. A tenant ID equal to it is refused.
const generationsDir = "_generations"

// swtpmLockFile is the lock swtpm holds in a state directory. It carries no
// TPM state, so it is not part of the state digest.
const swtpmLockFile = ".lock"

// maxStateFileSize bounds each file of a named instance's state directory.
// libtpms keeps its permanent and volatile state in files of tens of
// kilobytes; a larger file is not state swtpm wrote, and is refused rather
// than read.
const maxStateFileSize = 16 << 20

// generation is what the Manager records each time a named instance's
// process exits: a counter of exits and the SHA-256 digest of the state it
// left.
type generation struct {
	Generation uint64 `json:"generation"`
	Digest     string `json:"digest"`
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
// in a 0700 directory.
type fileGenerations struct {
	dir string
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

// Save implements generationStore. The record is replaced atomically.
func (f *fileGenerations) Save(id string, g generation) error {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(g)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(f.dir, id+".*.tmp")
	if err != nil {
		return err
	}
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	if err := os.Rename(tmp.Name(), f.path(id)); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	return nil
}

func (f *fileGenerations) path(id string) string {
	return filepath.Join(f.dir, id+".json")
}

// stateDigest returns the SHA-256 digest of the TPM state in dir -- every
// file but swtpm's lock, by name, length and content -- and how many files it
// covered. An entry that is not a regular file, or a file larger than
// maxStateFileSize, is refused: the instance's own user owns dir, and
// nothing but swtpm's own files may stand in its state.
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

// checkGeneration refuses to start the named instance inst over state that is not the state its
// last exit recorded: a different (older, swapped) state, state with no
// record, or a record whose state is gone.
func (m *Manager) checkGeneration(inst *instance) error {
	rec, ok, err := m.generations.Load(inst.tenant)
	if err != nil {
		return &GenerationError{ID: inst.tenant, Op: "load", Err: err}
	}
	digest, files, err := stateDigest(inst.stateDir)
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

// recordGeneration records the next generation of inst and the digest of the
// state its process left. It runs after every exit of the process.
func (m *Manager) recordGeneration(inst *instance) error {
	rec, _, err := m.generations.Load(inst.tenant)
	if err != nil {
		return &GenerationError{ID: inst.tenant, Op: "load", Err: err}
	}
	digest, _, err := stateDigest(inst.stateDir)
	if err != nil {
		return &GenerationError{ID: inst.tenant, Op: "digest", Err: err}
	}
	next := generation{Generation: rec.Generation + 1, Digest: digest}
	if err := m.generations.Save(inst.tenant, next); err != nil {
		return &GenerationError{ID: inst.tenant, Op: "save", Err: err}
	}
	return nil
}

// StateMismatchError reports a vTPM whose state is not the state recorded
// at its last stop. Generation 0 with an empty Recorded means state was
// found with no record at all.
type StateMismatchError struct {
	ID         string
	Generation uint64
	Recorded   string
	Found      string
}

// errNotRegular, errStateFileTooLarge and errStateFileChanged refuse an
// entry of a named instance's state directory that is not state swtpm wrote.
var (
	errNotRegular        = errors.New("not a regular file")
	errStateFileTooLarge = errors.New("larger than any vTPM state file")
	errStateFileChanged  = errors.New("changed size while it was read")
)

// Error implements the error interface.
func (e *StateMismatchError) Error() string {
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

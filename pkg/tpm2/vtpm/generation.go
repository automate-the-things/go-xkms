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
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// generationsDir is the directory, under Config.StateDir, of the default
// GenerationStore. A tenant ID equal to it is refused.
const generationsDir = "_generations"

// swtpmLockFile is the lock swtpm holds in a state directory. It carries no
// TPM state, so it is not part of the state digest.
const swtpmLockFile = ".lock"

// Generation is what the Manager records each time a vTPM's process exits:
// a counter of exits and the SHA-256 digest of the state it left.
type Generation struct {
	Generation uint64 `json:"generation"`
	Digest     string `json:"digest"`
}

// GenerationStore keeps the last Generation of each vTPM. Calls for
// different IDs may run concurrently; calls for one ID never do.
type GenerationStore interface {
	// Load returns id's last Generation, and false when none was recorded.
	Load(id string) (Generation, bool, error)
	// Save records id's Generation.
	Save(id string, g Generation) error
}

// fileGenerations is the default GenerationStore: one 0600 JSON file per
// vTPM in a 0700 directory.
type fileGenerations struct {
	dir string
}

// Load implements GenerationStore.
func (f *fileGenerations) Load(id string) (Generation, bool, error) {
	data, err := os.ReadFile(f.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return Generation{}, false, nil
	}
	if err != nil {
		return Generation{}, false, err
	}
	var g Generation
	if err := json.Unmarshal(data, &g); err != nil {
		return Generation{}, false, err
	}
	return g, true, nil
}

// Save implements GenerationStore. The record is replaced atomically.
func (f *fileGenerations) Save(id string, g Generation) error {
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
// regular file but swtpm's lock, by name, length and content -- and how many
// files it covered.
func stateDigest(dir string) (string, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", 0, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	h := sha256.New()
	files := 0
	for _, e := range entries {
		if e.Name() == swtpmLockFile || !e.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return "", 0, err
		}
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(e.Name()))))
		h.Write([]byte(e.Name()))
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(data))))
		h.Write(data)
		files++
	}
	return hex.EncodeToString(h.Sum(nil)), files, nil
}

// checkGeneration refuses to start inst over state that is not the state its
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
	next := Generation{Generation: rec.Generation + 1, Digest: digest}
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

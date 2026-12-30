// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package commands

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	// matrixUnwrappedFile is where the key-unwrap cell writes the material.
	matrixUnwrappedFile = "unwrapped.bin"
	// matrixExportedFile is where the key-export cell writes the wrapped key.
	matrixExportedFile = "exported.json"
)

// withVerifyOutput sets the output check of a command definition.
func withVerifyOutput(def CommandDefinition, verify func(workDir string) error) CommandDefinition {
	def.VerifyOutput = verify
	return def
}

// VerifyUnwrappedMaterial checks that the key-unwrap cell wrote exactly the
// key material the run seeded and wrapped.
func VerifyUnwrappedMaterial(workDir string) error {
	want, err := os.ReadFile(filepath.Join(workDir, MatrixKeyMaterialFile))
	if err != nil {
		return fmt.Errorf("read seeded key material: %w", err)
	}
	got, err := os.ReadFile(filepath.Join(workDir, matrixUnwrappedFile))
	if err != nil {
		return fmt.Errorf("read unwrapped key material: %w", err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("unwrapped key material (%d bytes) differs from the seeded material (%d bytes)", len(got), len(want))
	}
	return nil
}

// VerifyExportedWrappedKey checks that the key-export cell wrote a wrapped
// key file with nonempty wrapped material.
func VerifyExportedWrappedKey(workDir string) error {
	data, err := os.ReadFile(filepath.Join(workDir, matrixExportedFile))
	if err != nil {
		return fmt.Errorf("read exported key: %w", err)
	}
	var exported struct {
		WrappedKey []byte
		Algorithm  string
	}
	if err := json.Unmarshal(data, &exported); err != nil {
		return fmt.Errorf("parse exported key: %w", err)
	}
	if len(exported.WrappedKey) == 0 {
		return errors.New("exported key carries no wrapped material")
	}
	// key import reads the wrapping algorithm from the file; the
	// key-import-exported cell then proves the file opens.
	if exported.Algorithm == "" {
		return errors.New("exported key names no wrapping algorithm, so key import cannot read it")
	}
	return nil
}

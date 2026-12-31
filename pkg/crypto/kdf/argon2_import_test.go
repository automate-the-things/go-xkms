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

package kdf

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// argon2Importers returns the directories below root, relative to it, that hold
// a non-test Go file importing golang.org/x/crypto/argon2. Build constraints are
// not looked at: a file that only some builds compile counts too.
func argon2Importers(t *testing.T, root string) []string {
	t.Helper()
	var importers []string
	files := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			// The directories the go command does not read packages from.
			if path != root && (name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(files, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if imported != "golang.org/x/crypto/argon2" {
				continue
			}
			dir, err := filepath.Rel(root, filepath.Dir(path))
			if err != nil {
				return err
			}
			importers = append(importers, filepath.ToSlash(dir))
		}
		return nil
	})
	require.NoError(t, err)
	return importers
}

// TestArgon2_OnlyThisPackageImportsIt holds that every other package derives a
// key from a password through this one, which picks the algorithm by the mode
// and pins its costs. A package that calls Argon2 itself runs it in FIPS mode.
func TestArgon2_OnlyThisPackageImportsIt(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	require.FileExists(t, filepath.Join(root, "go.mod"))
	assert.Equal(t, []string{"pkg/crypto/kdf"}, argon2Importers(t, root),
		"derive the key with NewFIPSAwareHasher instead of importing golang.org/x/crypto/argon2")
}

// TestArgon2Importers_FindsAnImporter plants an importer and the files that
// must not count.
func TestArgon2Importers_FindsAnImporter(t *testing.T) {
	root := t.TempDir()
	const source = "//go:build never\n\npackage p\n\nimport a \"golang.org/x/crypto/argon2\"\n\nvar _ = a.IDKey\n"
	for _, path := range []string{"other/hash.go", "tested/hash_test.go", "tested/testdata/hash.go"} {
		file := filepath.Join(root, path)
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
		require.NoError(t, os.WriteFile(file, []byte(source), 0o600))
	}
	assert.Equal(t, []string{"other"}, argon2Importers(t, root))
}

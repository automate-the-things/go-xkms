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

package kmsprovenance

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// minters are the only non-test files that may call New: the signers of the
// backends that hold keys out of process, the XKMS service's repository
// signer, and the Go SDK's XKMSSigner, which names a store only over its
// own transports. A new caller must be reviewed as a way to claim a store
// and added here.
var minters = map[string]bool{
	"pkg/backend/awskms/awskms.go":       true,
	"pkg/backend/azurekv/azurekv.go":     true,
	"pkg/backend/gcpkms/gcpkms.go":       true,
	"pkg/backend/pkcs11/pkcs11.go":       true,
	"pkg/backend/pkcs11/signer_ecdsa.go": true,
	"pkg/backend/pkcs11/signer_rsa.go":   true,
	"pkg/backend/tpm2/backend.go":        true,
	"pkg/xkms/release_signing.go":        true,
	"sdk/go/crypto.go":                   true,
}

// TestNew_CalledOnlyByTheBackendSigners proves no other non-test file in
// the tree mints a Key, so a store claim comes only from a backend.
func TestNew_CalledOnlyByTheBackendSigners(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	call := []byte("kmsprovenance.New(")
	var unexpected []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Contains(src, call) {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if !minters[filepath.ToSlash(rel)] {
			unexpected = append(unexpected, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(unexpected)
	if len(unexpected) > 0 {
		t.Fatalf("kmsprovenance.New is called outside the backend signers: %v", unexpected)
	}
}

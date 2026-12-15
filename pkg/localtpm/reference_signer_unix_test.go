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

//go:build unix

package localtpm

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// signerFileInfo is an fs.FileInfo with a chosen mode and owner.
type signerFileInfo struct {
	mode fs.FileMode
	sys  any
}

func (i signerFileInfo) Name() string       { return ReferenceSignerFile }
func (i signerFileInfo) Size() int64        { return 0 }
func (i signerFileInfo) Mode() fs.FileMode  { return i.mode }
func (i signerFileInfo) ModTime() time.Time { return time.Time{} }
func (i signerFileInfo) IsDir() bool        { return false }
func (i signerFileInfo) Sys() any           { return i.sys }

// TestCheckSignerFileOwner_RefusesAnotherOwner proves a signer file another
// user owns is refused even when its mode is the owner's alone, and that a
// file whose owner cannot be read is refused too.
func TestCheckSignerFileOwner_RefusesAnotherOwner(t *testing.T) {
	uid := uint32(os.Getuid())
	assert.NoError(t, checkSignerFileOwner(signerFileInfo{mode: 0o600, sys: &syscall.Stat_t{Uid: uid}}))
	assert.ErrorIs(t, checkSignerFileOwner(signerFileInfo{mode: 0o600, sys: &syscall.Stat_t{Uid: uid + 1}}), ErrReferenceSignerUnsafe)
	assert.ErrorIs(t, checkSignerFileOwner(signerFileInfo{mode: 0o600, sys: nil}), ErrReferenceSignerUnsafe)
	assert.ErrorIs(t, checkSignerFileOwner(signerFileInfo{mode: 0o660, sys: &syscall.Stat_t{Uid: uid}}), ErrReferenceSignerUnsafe)
}


// TestLoadReferenceSigner_RefusesAFIFOWithoutBlocking proves a FIFO in place
// of the signer file is refused as not a regular file at once: a blocking
// open would wait for a writer that never comes and hang xKey's startup.
func TestLoadReferenceSigner_RefusesAFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, ReferenceSignerFile), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := LoadReferenceSigner(dir)
		done <- err
	}()
	select {
	case err := <-done:
		assert.ErrorIs(t, err, ErrReferenceSignerUnsafe)
	case <-time.After(10 * time.Second):
		t.Fatal("LoadReferenceSigner blocked on a FIFO")
	}
}

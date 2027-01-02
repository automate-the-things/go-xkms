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

package service

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestReadInspectedFile_ChecksWhatItOpened: what comes to the path after its
// inspection is neither waited for nor followed nor read.
func TestReadInspectedFile_ChecksWhatItOpened(t *testing.T) {
	away := func(t *testing.T, path string) {
		require.NoError(t, os.Rename(path, path+".kept"))
	}
	for name, change := range map[string]func(*testing.T, string){
		"named pipe": func(t *testing.T, path string) {
			away(t, path)
			require.NoError(t, unix.Mkfifo(path, 0o600))
		},
		// The link leads to the inspected file itself.
		"link": func(t *testing.T, path string) {
			away(t, path)
			require.NoError(t, os.Symlink(path+".kept", path))
		},
		"another file": func(t *testing.T, path string) {
			away(t, path)
			require.NoError(t, os.WriteFile(path, []byte("other"), 0o600))
		},
		"open to writes": func(t *testing.T, path string) {
			require.NoError(t, os.Chmod(path, 0o666))
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cert.pem")
			require.NoError(t, os.WriteFile(path, []byte("certificate"), 0o600))
			inspected, err := inspectDeployedFile(path, false)
			require.NoError(t, err)
			content, err := readInspectedFile(path, inspected, false)
			require.NoError(t, err)
			require.Equal(t, "certificate", string(content))
			change(t, path)

			done := make(chan error, 1)
			go func() {
				_, err := readInspectedFile(path, inspected, false)
				done <- err
			}()
			select {
			case err := <-done:
				var unsafe unsafeDeployedFileError
				require.ErrorAs(t, err, &unsafe)
				assert.Equal(t, path, unsafe.Path)
			case <-time.After(10 * time.Second):
				// A writer lets the reader go on.
				writer, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0)
				require.NoError(t, err)
				require.NoError(t, writer.Close())
				<-done
				t.Fatal("the open waited for a writer")
			}
		})
	}
}

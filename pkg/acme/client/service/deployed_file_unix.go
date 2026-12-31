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

	"golang.org/x/sys/unix"
)

// openDeployedFile opens path to read it. It does not wait for the writer of a
// named pipe and fails on a symbolic link, so the caller can check what it opened.
func openDeployedFile(path string) (*os.File, error) {
	return os.OpenFile(filepath.Clean(path), os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
}

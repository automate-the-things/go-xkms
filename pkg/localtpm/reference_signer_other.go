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

//go:build !unix

package localtpm

import (
	"io/fs"
	"os"
)

// openSignerFile opens path read-only; this platform has no FIFO that an
// open could block on.
func openSignerFile(path string) (*os.File, error) { return os.Open(path) }

// checkSignerFileOwner has no owner or mode bits to read on this platform:
// the data directory's access control list is what protects the file.
func checkSignerFileOwner(fs.FileInfo) error { return nil }

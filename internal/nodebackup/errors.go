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

package nodebackup

import (
	"fmt"
	"io/fs"
)

// UnknownEntryError reports an entry of the data directory that is neither in
// Inventory nor owned by the go-qrdb store, or that carries a
// listed name but is not the kind of file listed (a symlink, say). Leaving it
// out of a backup silently could lose data, so it is refused.
type UnknownEntryError struct {
	// Path is the entry's path.
	Path string
	// Mode holds the entry's type bits.
	Mode fs.FileMode
}

// Error implements error.
func (e *UnknownEntryError) Error() string {
	return fmt.Sprintf("nodebackup: unknown entry %q (%s) in the data directory", e.Path, kindName(e.Mode))
}

// kindName names the kind of file mode's type bits stand for.
func kindName(mode fs.FileMode) string {
	switch {
	case mode.IsRegular():
		return "regular file"
	case mode.IsDir():
		return "directory"
	case mode&fs.ModeSymlink != 0:
		return "symbolic link"
	case mode&fs.ModeNamedPipe != 0:
		return "named pipe"
	case mode&fs.ModeSocket != 0:
		return "socket"
	case mode&fs.ModeCharDevice != 0:
		return "character device"
	case mode&fs.ModeDevice != 0:
		return "device"
	default:
		return "irregular file"
	}
}

// InterruptedWriteError reports the temporary file an atomic write leaves
// when the node stops before renaming it into place. It never became the file
// it was meant for. The backup neither skips nor removes it.
type InterruptedWriteError struct {
	// Path is the temporary file's path.
	Path string
}

// Error implements error.
func (e *InterruptedWriteError) Error() string {
	return fmt.Sprintf("nodebackup: %q was left by an interrupted write; with the node stopped it may be removed", e.Path)
}

// VTPMStateError reports virtual TPM state in the data directory. A node
// backup does not carry it.
type VTPMStateError struct {
	// Path is the vTPM directory's path.
	Path string
}

// Error implements error.
func (e *VTPMStateError) Error() string {
	return fmt.Sprintf("nodebackup: %q holds virtual TPM state, which a node backup does not carry", e.Path)
}

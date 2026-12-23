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
// Inventory nor owned by the go-qrdb store, or that carries an Inventory name
// but is not the kind of file the table expects (a symlink, say). Leaving it
// out of a backup silently could lose data, so it is refused.
type UnknownEntryError struct {
	// Path is the entry's path.
	Path string
	// Mode holds the entry's type bits.
	Mode fs.FileMode
}

// Error implements error.
func (e *UnknownEntryError) Error() string {
	return fmt.Sprintf("nodebackup: unknown entry %q (type %s) in the data directory", e.Path, e.Mode)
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

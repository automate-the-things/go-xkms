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
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// checkSignerFileOwner refuses a reference signer file that its group or
// others may write, or that a user other than this process's owns.
func checkSignerFileOwner(info fs.FileInfo) error {
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%w: mode %#o", ErrReferenceSignerUnsafe, perm)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: owner unknown", ErrReferenceSignerUnsafe)
	}
	if uid := os.Getuid(); int(st.Uid) != uid {
		return fmt.Errorf("%w: owner uid %d, reader uid %d", ErrReferenceSignerUnsafe, st.Uid, uid)
	}
	return nil
}

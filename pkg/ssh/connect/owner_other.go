//go:build !unix

package connect

import "io/fs"

// dirOwner reports that ownership is not visible on this platform, so no
// XDG_RUNTIME_DIR or short base is trusted: a default work dir uses the
// temp dir when it fits sun_path and otherwise fails closed.
func dirOwner(fs.FileInfo) (int, bool) {
	return 0, false
}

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

//go:build !noui

package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Assets returns the embedded web UI filesystem rooted at the vite dist
// output. The boolean reports whether a console is available: it is false
// when the embedded tree is unreadable or holds no index.html (the console
// is built in automate-the-things/xkms-console; see MissingBundle).
func Assets() (fs.FS, bool) {
	return assetsFrom(dist)
}

// MissingBundle returns MissingBundleMessage when this build embeds no
// console (web/dist held no index.html at build time), and "" when it does.
func MissingBundle() string {
	if _, ok := Assets(); ok {
		return ""
	}
	return MissingBundleMessage
}

// assetsFrom roots root at its dist directory and reports whether a console
// entry point (index.html) is there.
func assetsFrom(root fs.FS) (fs.FS, bool) {
	sub, err := fs.Sub(root, "dist")
	if err != nil {
		return nil, false
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil, false
	}
	return sub, true
}

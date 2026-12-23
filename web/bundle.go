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

package web

// ConsoleRepository is where the web and desktop console is built.
const ConsoleRepository = "https://github.com/automate-the-things/xkms-console"

// MissingBundleMessage is what a build without the "noui" tag reports when
// web/dist held no index.html: the console is not built in this repository.
const MissingBundleMessage = "no web console embedded: web/dist holds no index.html; " +
	"the console is built in " + ConsoleRepository +
	" (copy its dist/ into web/dist and rebuild, or build with -tags noui to serve the API only)"

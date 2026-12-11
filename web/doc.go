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

// Package web hosts the compiled single-page web UI embedded into xkmsd.
//
// The vite dist output is embedded by default: embed.go carries the
// //go:embed directive for every build without the "noui" tag, using the
// committed web/dist tree (refreshed by the web build). Builds with the
// "noui" tag compile embed_stub.go instead, whose Assets returns
// (nil, false), giving the headless binary for installers and appliances.
// cmd/xkmsd calls Assets and installs the returned filesystem on the server
// via SetUIAssets when ok is true.
package web

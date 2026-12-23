// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

//go:build !imx_edgelock

package imxedgelock

// Config configures the i.MX EdgeLock backend. A binary built without the
// imx_edgelock tag accepts none of its settings.
type Config struct{}

// Backend is the i.MX EdgeLock key backend. A binary built without the
// imx_edgelock tag never constructs one.
type Backend struct{}

// New refuses with ErrNotCompiledIn: this binary was built without the
// imx_edgelock tag.
func New(_ *Config) (*Backend, error) {
	return nil, ErrNotCompiledIn
}

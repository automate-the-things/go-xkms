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

//go:build imx_edgelock

package imxedgelock

// Config configures the i.MX EdgeLock backend. It has no settings yet.
type Config struct{}

// Backend is the i.MX EdgeLock key backend. Without a driver for the
// EdgeLock Enclave in the binary, New never constructs one.
type Backend struct{}

// New refuses with ErrDeviceUnsupported: no driver for the EdgeLock Enclave
// is in the binary, and no software key store stands in for it.
func New(_ *Config) (*Backend, error) {
	return nil, ErrDeviceUnsupported
}

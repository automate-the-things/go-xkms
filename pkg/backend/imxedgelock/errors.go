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

package imxedgelock

import "errors"

// ErrNotCompiledIn is returned by New in a binary built without the
// imx_edgelock build tag. It cannot wrap the xkms feature-not-compiled
// sentinel, because pkg/xkms imports the backend packages; xkms.RequireBackend
// reports the same condition as *xkms.FeatureNotCompiledError.
var ErrNotCompiledIn = errors.New(`imxedgelock: i.MX EdgeLock backend not compiled into this binary; build with WITH_IMX_EDGELOCK=1 (build tag "imx_edgelock")`)

// ErrDeviceUnsupported is returned by New in a binary built with the
// imx_edgelock build tag that has no driver for the EdgeLock Enclave.
var ErrDeviceUnsupported = errors.New("imxedgelock: this binary has no driver for the i.MX EdgeLock Enclave")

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

// Package imxedgelock is the key backend on the NXP EdgeLock Enclave (ELE) of
// the i.MX 95, following the ELE HSM API.
//
// The backend is compiled in with the build tag imx_edgelock. A binary built
// without it carries only a stub whose New refuses with ErrNotCompiledIn, so
// a configuration that names the backend fails closed instead of falling
// back to a software key store under the ELE's name.
//
// No driver for the ELE is in the package yet, so with the tag New refuses
// too, with ErrDeviceUnsupported.
//
// The implementation lands in slices; see docs/plans/2227.md.
package imxedgelock

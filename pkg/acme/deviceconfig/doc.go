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

// Package deviceconfig holds the device configurations an operator
// pre-defines for enroll-01 devices: the device MAC, its TPM endorsement
// key (the PKIX public key or the SHA-256 of its DER) and a configuration
// template, stored on a go-qrdb DAO and scoped to a tenant. A device's
// configuration is found only when both its EK and its MAC match.
package deviceconfig

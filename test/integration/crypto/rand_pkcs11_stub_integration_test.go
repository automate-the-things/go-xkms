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

//go:build integration && !pkcs11

package crypto_test

// pkcs11Compiled: this build has no PKCS#11 support.
const pkcs11Compiled = false

// pkcs11TokenSlot looks nothing up: rand.NewResolver refuses the PKCS#11 mode
// in this build whatever the slot is.
func pkcs11TokenSlot(_, _ string) (uint, error) {
	return 0, nil
}

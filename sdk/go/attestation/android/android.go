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

package android

import (
	"github.com/jeremyhahn/go-xkms/pkg/attestation/android"
)

const (
	SecurityLevelSoftware           = android.SecurityLevelSoftware
	SecurityLevelStrongBox          = android.SecurityLevelStrongBox
	SecurityLevelTrustedEnvironment = android.SecurityLevelTrustedEnvironment
)

type (
	SecurityLevel = android.SecurityLevel

	// StatusList is an Android key attestation revocation status list.
	StatusList = android.StatusList
)

var (
	ErrNonceMismatch = android.ErrNonceMismatch
)

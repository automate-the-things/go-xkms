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

package xkms

import (
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

type (
	Backend       = xkms.Backend
	BackendConfig = xkms.BackendConfig
	XKMSService   = xkms.XKMSService
)

var (
	New       = xkms.New
	PivSlotCN = xkms.PivSlotCN
	Reset     = xkms.Reset
	ResetPIV  = xkms.ResetPIV
)

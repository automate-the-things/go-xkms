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

package tpm2

import (
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

const (
	NVOwnerIndexFirst = tpm2.NVOwnerIndexFirst
	NVOwnerIndexLast  = tpm2.NVOwnerIndexLast
)

type (
	Params                = tpm2.Params
	PropertiesFixed       = tpm2.PropertiesFixed
	Quote                 = tpm2.Quote
	TCG_CSR_IDEVID        = tpm2.TCG_CSR_IDEVID
	TrustedPlatformModule = tpm2.TrustedPlatformModule
)

var (
	DefaultConfig      = tpm2.DefaultConfig
	NewTPM2            = tpm2.NewTPM2
	OpenSimulator      = tpm2.OpenSimulator
	ProvisionFresh     = tpm2.ProvisionFresh
	UnmarshalIDevIDCSR = tpm2.UnmarshalIDevIDCSR
	UnpackIDevIDCSR    = tpm2.UnpackIDevIDCSR

	ErrNotInitialized        = tpm2.ErrNotInitialized
	ErrSimulatorNotAvailable = tpm2.ErrSimulatorNotAvailable
)

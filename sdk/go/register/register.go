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

// Package register is the SDK surface of the measurement register: one
// interface a launch is measured into, whatever the platform. Every name here
// is an alias of the go-xkms implementation, so values pass between this
// package and the implementation without conversion.
//
// A register's class and boundary are stated by its backend; no caller sets
// them. In evidence both are labels, which a Verifier checks against what it
// derives from the signed body.
package register

import (
	pkgregister "github.com/jeremyhahn/go-xkms/pkg/attestation/register"
)

type (
	// Class names a kind of measurement register.
	Class = pkgregister.Class
	// Owner says whose platform holds a register.
	Owner = pkgregister.Owner
	// Boundary says who can change a register other than by extending it.
	Boundary = pkgregister.Boundary
	// Evidence is what a register gives over a Verifier's nonce.
	Evidence = pkgregister.Evidence
	// Register is one open measurement register.
	Register = pkgregister.Register
	// Backend opens registers of one class.
	Backend = pkgregister.Backend
	// Registry holds the registered backends by class.
	Registry = pkgregister.Registry
	// TPMDevice is the part of a TPM the tpm backend drives.
	TPMDevice = pkgregister.TPMDevice
	// TPMConfig configures the tpm backend.
	TPMConfig = pkgregister.TPMConfig
	// Error is a refusal or a failure that names the register class.
	Error = pkgregister.Error
)

// Classes.
const (
	ClassTPM         = pkgregister.ClassTPM
	ClassSVSMVTPM    = pkgregister.ClassSVSMVTPM
	ClassReportBound = pkgregister.ClassReportBound
	ClassTDXRTMR     = pkgregister.ClassTDXRTMR
)

// Owners.
const (
	OwnerHost  = pkgregister.OwnerHost
	OwnerGuest = pkgregister.OwnerGuest
)

// Sentinels carried by *Error.
var (
	ErrUnknownClass     = pkgregister.ErrUnknownClass
	ErrInvalidBackend   = pkgregister.ErrInvalidBackend
	ErrDuplicateClass   = pkgregister.ErrDuplicateClass
	ErrBoundaryMismatch = pkgregister.ErrBoundaryMismatch
	ErrRegisterMismatch = pkgregister.ErrRegisterMismatch
	ErrUnknownBank      = pkgregister.ErrUnknownBank
	ErrNoData           = pkgregister.ErrNoData
	ErrNoNonce          = pkgregister.ErrNoNonce
	ErrInvalidConfig    = pkgregister.ErrInvalidConfig
	ErrDevice           = pkgregister.ErrDevice
	ErrEvidence         = pkgregister.ErrEvidence
)

// NewRegistry returns an empty registry: no class can be opened until its
// backend is registered.
var NewRegistry = pkgregister.NewRegistry

// FormatTPM is the evidence format of the tpm backend: a TPM2_Quote.
const FormatTPM = pkgregister.FormatTPM

// NewTPMBackend returns the tpm backend over a TPM device; *xkms.TPM2 is one.
var NewTPMBackend = pkgregister.NewTPMBackend

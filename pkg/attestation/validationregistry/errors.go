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

package validationregistry

import "errors"

// Errors returned by Check. A Records implementation returns
// ErrRecordNotFound for a Ref it holds no record of.
var (
	// ErrNoCertificateNumber refuses a claim or record that names no
	// certificate.
	ErrNoCertificateNumber = errors.New("validationregistry: no certificate number")
	// ErrRecordNotFound refuses a claim that cites a record the registry
	// does not hold.
	ErrRecordNotFound = errors.New("validationregistry: record not found")
	// ErrRecordNotActive refuses a claim that cites a record whose status is
	// not active, or whose sunset date has passed whatever its status says.
	ErrRecordNotActive = errors.New("validationregistry: record not active")
	// ErrNoTie refuses a claim that does not state how the key's module is
	// tied to the certificate.
	ErrNoTie = errors.New("validationregistry: no tie to the certificate")
)

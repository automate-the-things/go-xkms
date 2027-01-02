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

// Errors returned by Check, MeasuredTie and EndorsedTie. A Records implementation returns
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
	// tied to the certificate, and a tie that lacks its source, such as one
	// from an endorsement-key certificate that does not state the model and
	// the firmware version once each, in one name.
	ErrNoTie = errors.New("validationregistry: no tie to the certificate")
	// ErrEKNotHardwareRooted refuses a measured tie from an endorsement-key
	// certificate that does not chain to a manufacturer root.
	ErrEKNotHardwareRooted = errors.New("validationregistry: endorsement-key certificate is not hardware-rooted")
	// ErrNotTested refuses a measured tie to a record that does not list the
	// module's model and firmware version, and a claim whose measured tie the
	// record no longer lists.
	ErrNotTested = errors.New("validationregistry: version not tested")
)

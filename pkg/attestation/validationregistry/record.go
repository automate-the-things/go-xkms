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

// Package validationregistry holds records of module validations (FIPS 140-3,
// Common Criteria) and checks the claims that cite them.
//
// A module validation is a claim only by reference to a Record. A Claim names
// the record by its Ref and states separately, in its Tie, how the key's
// module is tied to the certificate. Check refuses a claim that names no
// certificate or no tie, whose record is absent or not active, or whose
// measured tie is to a version the record does not list.
//
// See docs/plans/3499.md for the design.
package validationregistry

import (
	"fmt"
	"strings"
	"time"
)

// Scheme is a validation scheme that issues certificates.
type Scheme string

// The validation schemes.
const (
	SchemeFIPS1403       Scheme = "fips-140-3"
	SchemeCommonCriteria Scheme = "common-criteria"
)

// Status is the standing of a certificate on its scheme's list.
type Status string

// The certificate statuses. Only an active record supports a claim.
const (
	StatusActive     Status = "active"
	StatusHistorical Status = "historical"
	StatusRevoked    Status = "revoked"
)

// Ref names one record: a certificate number within its scheme.
type Ref struct {
	Scheme            Scheme `json:"scheme"`
	CertificateNumber string `json:"certificate_number"`
}

// TestedVersion is a model and firmware version the certificate covers. For a
// TPM both are written as its endorsement-key certificate writes them, such as
// "id:00070055" for the firmware version: MeasuredTie and Check compare them
// exactly.
type TestedVersion struct {
	Model           string `json:"model"`
	FirmwareVersion string `json:"firmware_version"`
}

// Record is one module validation, as read from its scheme's page.
type Record struct {
	Ref
	Module string `json:"module"`
	Vendor string `json:"vendor"`
	// Level is the level in the scheme's own terms, such as "3" or "EAL4+".
	Level  string `json:"level"`
	Status Status `json:"status"`
	// Sunset is the last UTC calendar day the certificate is active.
	Sunset         time.Time       `json:"sunset"`
	TestedVersions []TestedVersion `json:"tested_versions"`
	// Source is where the record was read, such as the certificate's page.
	Source   string    `json:"source"`
	DateRead time.Time `json:"date_read"`
}

// Validate refuses a record that lacks any of its fields, or whose scheme or
// status is unknown. A blank string counts as absent. It does not judge
// whether the record is active: a historical or revoked record is valid.
func (r Record) Validate() error {
	switch r.Scheme {
	case SchemeFIPS1403, SchemeCommonCriteria:
	default:
		return fmt.Errorf("validationregistry: record %q: unknown scheme %q", r.CertificateNumber, r.Scheme)
	}
	if blank(r.CertificateNumber) {
		return fmt.Errorf("%w in %s record", ErrNoCertificateNumber, r.Scheme)
	}
	switch r.Status {
	case StatusActive, StatusHistorical, StatusRevoked:
	default:
		return r.invalid(fmt.Sprintf("unknown status %q", r.Status))
	}
	switch {
	case blank(r.Module):
		return r.invalid("no module")
	case blank(r.Vendor):
		return r.invalid("no vendor")
	case blank(r.Level):
		return r.invalid("no level")
	case r.Sunset.IsZero():
		return r.invalid("no sunset date")
	case len(r.TestedVersions) == 0:
		return r.invalid("no tested versions")
	case blank(r.Source):
		return r.invalid("no source")
	case r.DateRead.IsZero():
		return r.invalid("no date read")
	}
	for i, v := range r.TestedVersions {
		if blank(v.Model) {
			return r.invalid(fmt.Sprintf("tested version %d has no model", i))
		}
		if blank(v.FirmwareVersion) {
			return r.invalid(fmt.Sprintf("tested version %d has no firmware version", i))
		}
	}
	return nil
}

// invalid is the error of a record that names its certificate.
func (r Record) invalid(reason string) error {
	return fmt.Errorf("validationregistry: %s record %q: %s", r.Scheme, r.CertificateNumber, reason)
}

// activeAt refuses, with ErrRecordNotActive, a record whose status is not
// active, and one whose sunset day has ended at now whatever its status says:
// a registry that was not refreshed must not keep a certificate alive.
func (r Record) activeAt(now time.Time) error {
	if r.Status != StatusActive {
		return fmt.Errorf("%w: %s certificate %q has status %q", ErrRecordNotActive, r.Scheme, r.CertificateNumber, r.Status)
	}
	year, month, day := r.Sunset.UTC().Date()
	if end := time.Date(year, month, day+1, 0, 0, 0, 0, time.UTC); !now.Before(end) {
		return fmt.Errorf("%w: %s certificate %q passed its sunset date %s", ErrRecordNotActive,
			r.Scheme, r.CertificateNumber, r.Sunset.UTC().Format(time.DateOnly))
	}
	return nil
}

func blank(s string) bool { return strings.TrimSpace(s) == "" }

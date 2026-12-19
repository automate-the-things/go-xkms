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

package compose

import (
	"sync"

	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// AttestationFormats is the list of evidence formats the server registers
// when it starts. A new hardware platform is one more entry here: there is no
// build tag and no init, so this list decides what a server takes.
func AttestationFormats() []format.Entry {
	var entries []format.Entry
	entries = append(entries, deviceattest01.Formats()...)
	entries = append(entries, androidKeyAttestation())
	return entries
}

// androidKeyAttestation is Android key attestation. Its verifier is the
// SignCSR gate's (xkms.AndroidKeyFormatVerifier); the appraiser checks the
// same evidence itself against android-root endorsements, and the entry's
// root purpose makes android-root an endorsement kind.
func androidKeyAttestation() format.Entry {
	return format.Entry{
		Name:         format.Name(attestation.FormatAndroidKey),
		Class:        "trustzone",
		RootPurposes: []string{string(appraisal.EndorsementAndroidRoot)},
		Verifier:     xkms.AndroidKeyFormatVerifier(),
	}
}

var (
	startupFormatsOnce sync.Once
	startupFormats     *format.Registry
	startupFormatsErr  error
)

// BuildAttestationFormats returns the process's attestation format registry,
// holding AttestationFormats. It is built once, at the first call, and every
// later call returns the same registry: the ACME device-attest-01 verifier and
// the appraiser read it live, so a format registered at run time is taken by
// both at once.
func BuildAttestationFormats() (*format.Registry, error) {
	startupFormatsOnce.Do(func() {
		reg, err := format.NewRegistry(AttestationFormats()...)
		if err != nil {
			startupFormatsErr = &FeatureBuildError{Feature: FeatureAttestationAppraisal, Err: err}
			return
		}
		startupFormats = reg
	})
	return startupFormats, startupFormatsErr
}

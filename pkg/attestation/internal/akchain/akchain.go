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

// Package akchain shares the attestation key certificate verification that
// also returns the verified trust anchor between the attestation packages,
// without making it part of the public evidence API: evidence.VerifyAKCertificate
// stays the one public entry point.
package akchain

import (
	"crypto"
	"crypto/x509"
	"time"
)

// Options are the evidence.AKCertificateOptions fields the verification
// reads.
type Options struct {
	Roots             *x509.CertPool
	Intermediates     *x509.CertPool
	Now               time.Time
	AllowUnrestricted bool
}

// Verify verifies the attestation key certificate as
// evidence.VerifyAKCertificate does and also returns the trust anchor that
// ends the verified path, so a caller names the root that admitted the key
// without validating the path a second time. Its errors are the evidence
// package's classified errors.
//
// Package evidence sets it when it is initialised; a package that imports
// evidence may call it.
var Verify func(leaf *x509.Certificate, extra []*x509.Certificate, opts Options) (crypto.PublicKey, *x509.Certificate, error)

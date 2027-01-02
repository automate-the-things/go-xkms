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

package keyuse

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
)

// verifyPIV verifies the certificate a card made over the key of a slot. Its
// PIN policy is the card's own word: the card writes the certificate and
// signs it with a key its maker certified.
func (v *Verifier) verifyPIV(ctx context.Context, ev Evidence, enrolled EnrolledKey) (*Result, error) {
	slot, err := x509.ParseCertificate(ev.Statement)
	if err != nil {
		return nil, fmt.Errorf("%w: slot attestation: %w", ErrStatement, err)
	}
	chain, err := parseChain(ev.Chain)
	if err != nil {
		return nil, err
	}
	attestation, err := pivcert.ParseAttestation(slot)
	if err != nil {
		return nil, fmt.Errorf("%w: slot attestation: %w", ErrStatement, err)
	}
	// Every slot attestation names the card's firmware. The parser takes any
	// certificate, and a maker's root signs other kinds too.
	if attestation.FirmwareVersion == nil {
		return nil, fmt.Errorf("%w: slot attestation: no readable firmware version, so not a PIV attestation", ErrStatement)
	}
	result, err := v.result(ctx, FormatPIV, slot, chain, pivNeedsPIN(attestation.PINPolicy))
	if err != nil {
		return nil, err
	}
	attested, ok := slot.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !attested.Equal(enrolled.PublicKey) {
		return nil, fmt.Errorf("%w: the attested public key differs", ErrOtherKey)
	}
	return result, nil
}

// pivNeedsPIN reports whether policy asks for the PIN. It is nil when the
// attestation has no policy or one that cannot be read.
func pivNeedsPIN(policy *pivcert.PINPolicy) bool {
	return policy != nil && (*policy == pivcert.PINPolicyOnce || *policy == pivcert.PINPolicyAlways)
}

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

package format

import "crypto/x509"

// HardwareRoot is what an endorse-01 answer and a hardware-root format's
// verifier exchange through Evidence.Body and Result.Detail. Both carry it by
// value.
//
// The caller sets Payload and Anchors in Evidence.Body. The verifier must
// refuse a Body that is not a HardwareRoot, or one with no anchors, and
// returns a HardwareRoot whose Device names the device in Result.Detail. A
// Detail of another type, or with no Device, is a refusal.
type HardwareRoot struct {
	// Payload is the evidence as the device sent it.
	Payload []byte
	// Anchors are the trusted hardware roots the evidence must chain to.
	Anchors []*x509.Certificate
	// Device is the hardware identity the verified evidence proves.
	Device string
}

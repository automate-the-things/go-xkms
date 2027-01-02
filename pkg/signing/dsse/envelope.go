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

// Package dsse signs and verifies the stack's signed documents: a DSSE
// envelope over a JSON payload, an in-toto statement among them, whose
// top-level member signatureAlgorithm names the algorithm it is signed with
// (docs/crypto-agility/engineering.md section 5).
package dsse

import (
	"encoding/json"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// paeHeader opens DSSE's pre-authentication encoding.
const paeHeader = "DSSEv1"

// Envelope is a DSSE envelope. encoding/json writes Payload and every
// signature in standard base64, the encoding DSSE specifies.
type Envelope struct {
	// PayloadType identifies how to interpret Payload.
	PayloadType string `json:"payloadType"`

	// Payload is the signed content.
	Payload []byte `json:"payload"`

	// Signatures are the signatures over PAE(PayloadType, Payload).
	Signatures []Signature `json:"signatures"`
}

// Signature is one signature of a DSSE envelope.
type Signature struct {
	// KeyID names the signer's key and key version. No signature covers it:
	// it helps to find a key and proves nothing about it.
	KeyID string `json:"keyid"`

	// Sig is the signature over the envelope's pre-authentication encoding.
	Sig []byte `json:"sig"`
}

// PAE returns DSSE's pre-authentication encoding of payload, the bytes an
// envelope signature covers:
// "DSSEv1" SP len(payloadType) SP payloadType SP len(payload) SP payload.
func PAE(payloadType string, payload []byte) []byte {
	pae := make([]byte, 0, len(paeHeader)+len(payloadType)+len(payload)+24)
	pae = append(pae, paeHeader...)
	pae = append(pae, ' ')
	pae = strconv.AppendInt(pae, int64(len(payloadType)), 10)
	pae = append(pae, ' ')
	pae = append(pae, payloadType...)
	pae = append(pae, ' ')
	pae = strconv.AppendInt(pae, int64(len(payload)), 10)
	pae = append(pae, ' ')
	return append(pae, payload...)
}

// Parse decodes a signed envelope of payloadType. It verifies nothing.
func Parse(data []byte, payloadType string) (*Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, &errs.Joined{Lead: ErrInvalidEnvelope, Cause: err}
	}
	if env.PayloadType != payloadType {
		return nil, &errs.Detail{Err: ErrInvalidEnvelope, Detail: "payload type " + strconv.Quote(env.PayloadType)}
	}
	if len(env.Signatures) == 0 {
		return nil, ErrUnsigned
	}
	return &env, nil
}

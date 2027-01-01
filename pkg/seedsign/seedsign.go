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

// Package seedsign signs and verifies first-boot seed documents: DSSE
// envelopes of payload type PayloadType that name their signature scheme
// inside the signed payload (docs/crypto-agility/engineering.md section 5).
// The verifier holds pinned public keys only.
package seedsign

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// PayloadType is the DSSE payload type of a first-boot seed.
const PayloadType = "application/vnd.qrdb.firstboot-seed+json"

// schemeField is the document's top-level member that names the scheme.
const schemeField = "signature_scheme"

var (
	// ErrSchemeRefused is returned for a scheme outside the verifier's
	// policy, or one no DSSE seed signature exists for here, even when the
	// signature would verify.
	ErrSchemeRefused = errors.New("seedsign: signature scheme refused")
	// ErrSchemeKeyMismatch is returned when the pinned key cannot produce
	// the scheme the seed names.
	ErrSchemeKeyMismatch = errors.New("seedsign: signature scheme does not fit the pinned key")
	// ErrNoPinnedSignature is returned when no signature verifies under a
	// pinned key.
	ErrNoPinnedSignature = errors.New("seedsign: no signature by a pinned key")
	// ErrSchemeMismatch is returned when the document names no scheme, more
	// than one, or another than the one it is signed with.
	ErrSchemeMismatch = errors.New("seedsign: document does not name its signature scheme")
	// ErrPrivateKeyPin is returned for a pin that holds a private key.
	ErrPrivateKeyPin = errors.New("seedsign: pin holds a private key")
	// ErrInvalidPin is returned for an empty pin list, a pin named twice and
	// a pin whose key cannot be used.
	ErrInvalidPin = errors.New("seedsign: invalid pin")
	// ErrInvalidKeyRef is returned for a key reference that is not
	// "<id>@<version>".
	ErrInvalidKeyRef = errors.New("seedsign: invalid key reference")
	// ErrInvalidEnvelope is returned for bytes that are not a DSSE envelope
	// of a first-boot seed.
	ErrInvalidEnvelope = errors.New("seedsign: invalid envelope")
	// ErrInvalidDocument is returned for a document that is not one JSON
	// object.
	ErrInvalidDocument = errors.New("seedsign: invalid document")
	// ErrSignFailed is returned when the key store does not sign.
	ErrSignFailed = errors.New("seedsign: signing failed")
)

// KeyRef names a signing key and its version.
type KeyRef struct {
	ID      string
	Version uint32
}

// String returns "<id>@<version>", the DSSE keyid.
func (r KeyRef) String() string {
	return r.ID + "@" + strconv.FormatUint(uint64(r.Version), 10)
}

// ParseKeyRef parses "<id>@<version>". Only the form String writes is
// accepted, so one key has one keyid.
func ParseKeyRef(ref string) (KeyRef, error) {
	at := strings.LastIndexByte(ref, '@')
	if at <= 0 {
		return KeyRef{}, &errs.Detail{Err: ErrInvalidKeyRef, Detail: strconv.Quote(ref)}
	}
	version, err := strconv.ParseUint(ref[at+1:], 10, 32)
	if err != nil {
		return KeyRef{}, &errs.Joined{Lead: ErrInvalidKeyRef, Cause: err}
	}
	parsed := KeyRef{ID: ref[:at], Version: uint32(version)}
	if parsed.String() != ref {
		return KeyRef{}, &errs.Detail{Err: ErrInvalidKeyRef, Detail: strconv.Quote(ref)}
	}
	return parsed, nil
}

// Signature is one signature of an envelope.
type Signature struct {
	// KeyID is the KeyRef of the signing key.
	KeyID string `json:"keyid"`
	// Sig is the signature over the pre-authentication encoding.
	Sig []byte `json:"sig"`
}

// Envelope is the DSSE envelope of a seed; byte fields are base64 on the
// wire.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     []byte      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Marshal returns the wire form of env.
func Marshal(env *Envelope) ([]byte, error) {
	if err := env.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

// Unmarshal decodes a seed envelope and refuses any other payload type. It
// verifies nothing.
func Unmarshal(data []byte) (*Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, &errs.Joined{Lead: ErrInvalidEnvelope, Cause: err}
	}
	if err := env.validate(); err != nil {
		return nil, err
	}
	return &env, nil
}

func (e *Envelope) validate() error {
	switch {
	case e == nil:
		return &errs.Detail{Err: ErrInvalidEnvelope, Detail: "no envelope"}
	case e.PayloadType != PayloadType:
		return &errs.Detail{Err: ErrInvalidEnvelope, Detail: "payload type " + strconv.Quote(e.PayloadType)}
	case len(e.Payload) == 0:
		return &errs.Detail{Err: ErrInvalidEnvelope, Detail: "no payload"}
	case len(e.Signatures) == 0:
		return &errs.Detail{Err: ErrInvalidEnvelope, Detail: "no signatures"}
	}
	return nil
}

// documentFields returns the top-level members of a JSON object and the
// scheme it names, "" when it names none. A second spelling of the scheme
// member is refused: encoding/json matches member names without case and
// keeps the last, so another reader could take another scheme from it.
func documentFields(document []byte) (map[string]json.RawMessage, string, error) {
	dec := json.NewDecoder(bytes.NewReader(document))
	if start, err := dec.Token(); err != nil {
		return nil, "", &errs.Joined{Lead: ErrInvalidDocument, Cause: err}
	} else if start != json.Delim('{') {
		return nil, "", &errs.Detail{Err: ErrInvalidDocument, Detail: "not a JSON object"}
	}
	fields := make(map[string]json.RawMessage)
	scheme := ""
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, "", &errs.Joined{Lead: ErrInvalidDocument, Cause: err}
		}
		name, ok := token.(string)
		if !ok {
			return nil, "", &errs.Detail{Err: ErrInvalidDocument, Detail: "member name is not a string"}
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, "", &errs.Joined{Lead: ErrInvalidDocument, Cause: err}
		}
		if _, dup := fields[name]; dup {
			return nil, "", &errs.Detail{Err: ErrInvalidDocument, Detail: "member " + strconv.Quote(name) + " twice"}
		}
		if name != schemeField && strings.EqualFold(name, schemeField) {
			return nil, "", &errs.Detail{Err: ErrSchemeMismatch, Detail: "member " + strconv.Quote(name)}
		}
		if name == schemeField {
			if err := json.Unmarshal(value, &scheme); err != nil {
				return nil, "", &errs.Joined{Lead: ErrSchemeMismatch, Cause: err}
			}
		}
		fields[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, "", &errs.Joined{Lead: ErrInvalidDocument, Cause: err}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, "", &errs.Detail{Err: ErrInvalidDocument, Detail: "data after the JSON object"}
	}
	return fields, scheme, nil
}

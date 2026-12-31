// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package endorse01

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// NonceSize is the length in bytes of the nonce an endorse-01 challenge
// carries. Hardware evidence binds the nonce, so a recorded answer cannot be
// replayed against another challenge.
const NonceSize = 16

// ErrMalformedEvidence reports a challenge answer that is not an Evidence
// object.
var ErrMalformedEvidence = errors.New("endorse-01: malformed evidence")

// Evidence is the endorse-01 challenge answer that carries hardware evidence.
// Format names the evidence format in the server's registry, Evidence is the
// base64url payload, and Key is the endorsement key identifier (the order's
// identifier) the evidence vouches for.
type Evidence struct {
	Format   string `json:"format"`
	Evidence string `json:"evidence"`
	Key      string `json:"key"`
}

// NewNonce returns a fresh base64url (unpadded) nonce of NonceSize bytes.
func NewNonce() (string, error) {
	raw := make([]byte, NonceSize)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("endorse-01: nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// activationFields are the members of an endorse-01 answer that complete the
// EK credential activation. They travel beside the evidence and are not part
// of it.
var activationFields = []string{"challengeId", "secret"}

// ParseEvidence reads a challenge answer. An answer that is empty, the empty
// object, or only the completion of the EK credential activation carries no
// evidence: present is false.
func ParseEvidence(payload []byte) (ev Evidence, present bool, err error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return Evidence{}, false, nil
	}
	// Anything beside the activation's own members claims to carry evidence,
	// so a payload that does not decode, or names a field Evidence has not,
	// is malformed evidence and never passes for an answer without any.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return Evidence{}, true, fmt.Errorf("%w: %v", ErrMalformedEvidence, err)
	}
	if fields == nil {
		// JSON null decodes without an error, to no object at all.
		return Evidence{}, true, fmt.Errorf("%w: null is not an object", ErrMalformedEvidence)
	}
	for _, name := range activationFields {
		delete(fields, name)
	}
	if len(fields) == 0 {
		return Evidence{}, false, nil
	}
	rest, err := json.Marshal(fields)
	if err != nil {
		return Evidence{}, true, fmt.Errorf("%w: %v", ErrMalformedEvidence, err)
	}
	dec := json.NewDecoder(bytes.NewReader(rest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		return Evidence{}, true, fmt.Errorf("%w: %v", ErrMalformedEvidence, err)
	}
	if ev.Format == "" || ev.Evidence == "" || ev.Key == "" {
		return Evidence{}, true, fmt.Errorf("%w: format, evidence and key are all required", ErrMalformedEvidence)
	}
	return ev, true, nil
}

// Payload decodes the base64url evidence payload.
func (e *Evidence) Payload() ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(e.Evidence)
	if err != nil {
		return nil, fmt.Errorf("%w: evidence is not base64url: %v", ErrMalformedEvidence, err)
	}
	return raw, nil
}

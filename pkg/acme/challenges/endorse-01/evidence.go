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

// ParseEvidence reads a challenge answer. An empty answer, or the empty
// object, carries no evidence: present is false.
func ParseEvidence(payload []byte) (ev Evidence, present bool, err error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return Evidence{}, false, nil
	}
	if err := json.Unmarshal(trimmed, &ev); err != nil {
		return Evidence{}, false, fmt.Errorf("%w: %v", ErrMalformedEvidence, err)
	}
	if ev == (Evidence{}) {
		return Evidence{}, false, nil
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

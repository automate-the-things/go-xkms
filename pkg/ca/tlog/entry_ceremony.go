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

package tlog

import (
	"encoding/json"
	"errors"
	"time"
)

// LogCeremony is the log of the key ceremonies of a CA key under a custody
// rule (docs/SPEC.md, threshold-ca).
const LogCeremony = "ceremony"

// KindCeremony is the kind of a Ceremony entry.
const KindCeremony = "ca-ceremony"

// ErrKeyIDEmpty refuses a Ceremony entry that names no CA key.
var ErrKeyIDEmpty = errors.New("key id is empty")

// Ceremony records one ceremony of a CA key held by a quorum. An entry can
// never be removed, so it counts the share holders and never names them.
type Ceremony struct {
	// Ceremony is what ran: keygen, sign, issue, refresh or reshare.
	Ceremony string `json:"ceremony"`
	KeyID    string `json:"key_id"`
	// Suite is a threshold key's FROST suite, Algorithm a whole key's
	// public-key algorithm.
	Suite     string `json:"suite,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	// Epoch, Threshold and Holders are the key's state after the ceremony.
	Epoch     uint64 `json:"epoch"`
	Threshold uint32 `json:"threshold"`
	Holders   int    `json:"holders"`
	// Participants is how many holders took part, Removed how many the
	// ceremony removed.
	Participants int `json:"participants"`
	Removed      int `json:"removed"`
	// SHA256 is the hex SHA-256 of the signed message or the issued
	// certificate's DER, and Serial that certificate's lower-case hex
	// serial, in the form a cert-issued entry uses.
	SHA256 string    `json:"sha256,omitempty"`
	Serial string    `json:"serial,omitempty"`
	Time   time.Time `json:"time"`
}

// Kind returns KindCeremony.
func (Ceremony) Kind() string { return KindCeremony }

// Log returns LogCeremony.
func (Ceremony) Log() string { return LogCeremony }

// Validate refuses an empty or malformed ceremony name, an empty key id and
// a malformed digest.
func (e Ceremony) Validate() error {
	if err := checkEvent(e.Ceremony); err != nil {
		return &InvalidEntryError{Kind: KindCeremony, Field: "ceremony", Err: err}
	}
	if e.KeyID == "" {
		return &InvalidEntryError{Kind: KindCeremony, Field: "key_id", Err: ErrKeyIDEmpty}
	}
	if e.SHA256 == "" {
		return nil
	}
	if err := checkSHA256(e.SHA256); err != nil {
		return &InvalidEntryError{Kind: KindCeremony, Field: "sha256", Err: err}
	}
	return nil
}

// MarshalJSON encodes the entry with its kind after Validate passes.
func (e Ceremony) MarshalJSON() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	type fields Ceremony
	return json.Marshal(struct {
		Kind string `json:"kind"`
		fields
	}{KindCeremony, fields(e)})
}

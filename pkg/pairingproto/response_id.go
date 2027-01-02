// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package pairingproto

import (
	"encoding/json"
	"errors"
)

var (
	errResponseIDMember  = errors.New(`the response names its ID twice, or not as "id"`)
	errResponseIDMissing = errors.New("the response has no ID, or a null one")
)

// responseEnvelope takes the ID of a JSON response and nothing else.
// encoding/json gives a member to the field of exactly its name, else to the
// first one that matches without regard to case. Misspelled therefore stands
// before ID: it gets every spelling but "id".
type responseEnvelope struct {
	Misspelled misspelledID `json:"ID"`
	ID         responseID   `json:"id"`
}

// misspelledID refuses the member it is decoded from.
type misspelledID struct{}

// UnmarshalJSON implements json.Unmarshaler.
func (*misspelledID) UnmarshalJSON([]byte) error {
	return errResponseIDMember
}

// responseID is an ID that is given once and is not null.
type responseID struct {
	value uint64
	seen  bool
}

// UnmarshalJSON implements json.Unmarshaler. It is called for each member
// named "id", a null one included.
func (id *responseID) UnmarshalJSON(data []byte) error {
	if id.seen {
		return errResponseIDMember
	}
	id.seen = true
	if string(data) == "null" {
		return errResponseIDMissing
	}
	return json.Unmarshal(data, &id.value)
}

// decodeResponseID returns the ID of a JSON response. A response without one,
// or with a null one, is an error, so that neither reads as the ID zero.
// encoding/json matches member names without regard to case and keeps the
// last of several, so on its own it would let a second member replace the ID;
// here one that is repeated or spelled otherwise is an error. So is anything
// but white space after the object.
//
// The other members can hold a password or a recovery code. They are checked
// and skipped in data itself, never copied.
func decodeResponseID(data []byte) (uint64, error) {
	var envelope responseEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return 0, err
	}
	if !envelope.ID.seen {
		return 0, errResponseIDMissing
	}
	return envelope.ID.value, nil
}

// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package pairingproto

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// responseIDMember is the one spelling of the member that carries the ID.
const responseIDMember = "id"

var (
	errResponseNotObject = errors.New("the response is not a JSON object")
	errResponseIDMember  = errors.New(`the response names its ID twice, or not as "id"`)
	errResponseIDMissing = errors.New("the response has no ID, or a null one")
)

// decodeResponseID returns the ID of a JSON response. A response without one,
// or with a null one, is an error, so that neither reads as the ID zero.
// encoding/json matches member names without regard to case
// and keeps the last of several, so on its own it would let a second member
// replace the ID; here one that is repeated or spelled otherwise is an error.
func decodeResponseID(data []byte) (uint64, error) {
	// The decoder below stops at the end of the object; this reads all of it.
	var whole json.RawMessage
	if err := json.Unmarshal(data, &whole); err != nil {
		return 0, err
	}

	dec := json.NewDecoder(bytes.NewReader(whole))
	start, err := dec.Token()
	if err != nil {
		return 0, err
	}
	if start != json.Delim('{') {
		return 0, errResponseNotObject
	}

	var id uint64
	seen := false
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return 0, err
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return 0, err
		}
		member, _ := name.(string)
		if !strings.EqualFold(member, responseIDMember) {
			continue
		}
		if seen || member != responseIDMember {
			return 0, errResponseIDMember
		}
		seen = true
		if bytes.Equal(value, []byte("null")) {
			return 0, errResponseIDMissing
		}
		if err := json.Unmarshal(value, &id); err != nil {
			return 0, err
		}
	}
	if !seen {
		return 0, errResponseIDMissing
	}
	return id, nil
}

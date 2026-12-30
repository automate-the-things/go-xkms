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

package keypolicy

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Entity is the DAO entity of one key's policy record. Name, the record's
// "{tenant}/{backend}/{keyID}" triple, is its natural key: the entity ID is
// derived from it, so a record is read and written by name.
type Entity struct {
	ID   uint64 `json:"id"`
	Name string `json:"name"`
	Record
}

// EntityID returns the entity's unique identifier.
func (e *Entity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *Entity) SetEntityID(id uint64) { e.ID = id }

// UnmarshalJSON decodes a stored record in place of all e held. A release
// condition stored in bytes this build would not write (an old form, another
// field order, a field this build does not know) keeps them, and encodes back
// to them while it is unchanged (ReleaseCondition.MarshalJSON).
//
// encoding/json reads a member named twice into the same field, so of two
// release members the last would replace the first, and a policy of null
// would drop it. The record still loads, and can be listed, retired and
// deleted, but with a condition that keeps every occurrence and releases
// nothing (wholeCondition).
func (e *Entity) UnmarshalJSON(data []byte) error {
	type plain Entity
	var read plain
	if err := json.Unmarshal(data, &read); err != nil {
		return err
	}
	occurrences, err := releaseOccurrences(data)
	if err != nil {
		return err
	}
	raw, err := wholeCondition(occurrences)
	if err != nil {
		return err
	}
	if raw != nil {
		c := &ReleaseCondition{}
		if err := json.Unmarshal(raw, c); err != nil {
			return err
		}
		c.stored = nil
		current, err := json.Marshal(c)
		if err != nil {
			return err
		}
		if !bytes.Equal(current, raw) {
			c.stored = raw
		}
		if read.Policy == nil {
			read.Policy = &Policy{}
		}
		read.Policy.Release = c
	}
	*e = Entity(read)
	return nil
}

// releaseOccurrences returns the value of each release member of each policy
// member of the record data, in order, comparing names as encoding/json does.
func releaseOccurrences(data []byte) ([]json.RawMessage, error) {
	values := []json.RawMessage{data}
	for _, name := range []string{"policy", "release"} {
		var next []json.RawMessage
		for _, v := range values {
			members, err := objectMembers(v)
			if err != nil {
				return nil, err
			}
			for _, m := range members {
				if strings.EqualFold(m.name, name) {
					next = append(next, m.value)
				}
			}
		}
		values = next
	}
	return values, nil
}

func newEntity() *Entity { return &Entity{} }

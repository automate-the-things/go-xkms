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
// nothing (wholeCondition). The same holds for a condition under a policy
// member named twice, null or not: the other occurrence may have held the
// principals, expiry and limits the condition was written with.
func (e *Entity) UnmarshalJSON(data []byte) error {
	type plain Entity
	var read plain
	if err := json.Unmarshal(data, &read); err != nil {
		return err
	}
	policies, err := membersNamed("policy", data)
	if err != nil {
		return err
	}
	occurrences, err := membersNamed("release", policies...)
	if err != nil {
		return err
	}
	raw, err := wholeCondition(occurrences, len(policies) > 1)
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

// membersNamed returns the value of each member called name of each of the
// objects, in order, comparing names as encoding/json does.
func membersNamed(name string, objects ...json.RawMessage) ([]json.RawMessage, error) {
	var values []json.RawMessage
	for _, o := range objects {
		members, err := objectMembers(o)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if strings.EqualFold(m.name, name) {
				values = append(values, m.value)
			}
		}
	}
	return values, nil
}

func newEntity() *Entity { return &Entity{} }

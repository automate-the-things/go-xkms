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
	"slices"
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

// UnmarshalJSON decodes a stored record in place of all e held, its policy's
// release condition as Record.UnmarshalJSON does.
func (e *Entity) UnmarshalJSON(data []byte) error {
	var doc entityDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	rec, err := doc.record(data)
	if err != nil {
		return err
	}
	*e = Entity{ID: doc.ID, Name: doc.Name, Record: rec}
	return nil
}

// UnmarshalJSON decodes a record as encoding/json does, except for the
// release condition of its policy. A condition stored in bytes this build
// would not write (an old form, another field order, a field this build does
// not know) keeps them, and encodes back to them while it is unchanged
// (ReleaseCondition.MarshalJSON).
//
// encoding/json reads a member named twice into the same field, so of two
// release members the last would replace the first, and a policy of null
// would drop it. The record still loads, and can be listed, retired and
// deleted, but with a condition that keeps every occurrence and releases
// nothing (wholeCondition). The same holds for a condition under a policy
// member named twice, null or not: the other occurrence may have held the
// principals, expiry and limits the condition was written with.
func (r *Record) UnmarshalJSON(data []byte) error {
	doc := recordDoc{plainRecord: plainRecord(*r), Policy: (*plainPolicy)(r.Policy)}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	rec, err := doc.record(data)
	if err != nil {
		return err
	}
	*r = rec
	return nil
}

// UnmarshalJSON decodes a policy as encoding/json does, except for its
// release condition, which it reads as Record.UnmarshalJSON does.
func (p *Policy) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, (*plainPolicy)(p)); err != nil {
		return err
	}
	c, err := statedCondition(data)
	if err != nil {
		return err
	}
	if c != nil {
		p.Release = c
	}
	return nil
}

// plainRecord and plainPolicy are Record and Policy without their methods,
// so encoding/json decodes them field by field.
type (
	plainRecord Record
	plainPolicy Policy
)

// recordDoc is the document of a Record, with a Policy that takes the place
// of plainRecord's.
type recordDoc struct {
	plainRecord
	Policy *plainPolicy `json:"policy,omitempty"`
}

// entityDoc is the document of an Entity. A strict decoder finds in it every
// member this build has no field for, outside the release condition.
type entityDoc struct {
	ID   uint64 `json:"id"`
	Name string `json:"name"`
	recordDoc
}

// record returns the record d was decoded to from data, with the release
// condition data states.
func (d *recordDoc) record(data []byte) (Record, error) {
	rec := Record(d.plainRecord)
	rec.Policy = (*Policy)(d.Policy)
	policies, err := membersNamed("policy", data)
	if err != nil {
		return Record{}, err
	}
	c, err := statedCondition(policies...)
	if err != nil {
		return Record{}, err
	}
	if c != nil {
		if rec.Policy == nil {
			rec.Policy = &Policy{}
		}
		rec.Policy.Release = c
	}
	return rec, nil
}

// statedCondition returns the release condition of a record with the policy
// members policies, nil when none states one. It is ambiguous, and releases
// nothing, when there is more than one policy or release member.
func statedCondition(policies ...json.RawMessage) (*ReleaseCondition, error) {
	occurrences, err := membersNamed("release", policies...)
	if err != nil {
		return nil, err
	}
	raw, err := wholeCondition(occurrences, len(policies) > 1)
	if raw == nil || err != nil {
		return nil, err
	}
	c := &ReleaseCondition{}
	if err := json.Unmarshal(raw, c); err != nil {
		return nil, err
	}
	c.stored = nil
	current, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(current, raw) {
		c.stored = slices.Clone(raw)
	}
	return c, nil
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

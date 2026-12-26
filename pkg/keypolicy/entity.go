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

// UnmarshalJSON decodes a stored record. A release condition stored in
// bytes this build would not write (an old form, another field order, a
// field this build does not know) keeps them, and encodes back to them
// while it is unchanged (ReleaseCondition.MarshalJSON).
func (e *Entity) UnmarshalJSON(data []byte) error {
	type plain Entity
	if err := json.Unmarshal(data, (*plain)(e)); err != nil {
		return err
	}
	if e.Policy == nil || e.Policy.Release == nil {
		return nil
	}
	var doc struct {
		Policy struct {
			Release json.RawMessage `json:"release"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	e.Policy.Release.stored = nil
	current, err := json.Marshal(e.Policy.Release)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, doc.Policy.Release) {
		e.Policy.Release.stored = doc.Policy.Release
	}
	return nil
}

func newEntity() *Entity { return &Entity{} }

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
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// storedConditions are release conditions in bytes this build does not
// write, but another build may have stored.
var storedConditions = map[string]string{
	"unknown field": `{"platform_classes":["tpm"],"reference_values":["golden"],"min_firmware":"7"}`,
	"field order":   `{"reference_values":["golden"],"platform_classes":["tpm"]}`,
	"empty list":    `{"platform_classes":["tpm"],"reference_values":["golden"],"launch_measurements":[]}`,
	"escaped text":  `{"platform_classes":["\u0074pm"],"reference_values":["golden"]}`,
	"old forms and an unknown field": `{"platform_classes":["tpm"],"reference_values":["golden"],` +
		`"launch_measurements":[{"name":"kernel","digest":"AQID"},{"name":"copy","digest":"AQID"}],` +
		`"min_firmware":"7","max_evidence_age_seconds":0}`,
}

// rawConditionEntity is a stored record whose release condition is read and
// written as the bytes in Condition.
type rawConditionEntity struct {
	Entity
	Condition string
}

func (e *rawConditionEntity) MarshalJSON() ([]byte, error) {
	enc, err := json.Marshal(&e.Entity)
	if err != nil {
		return nil, err
	}
	cur, err := json.Marshal(e.Policy.Release)
	if err != nil {
		return nil, err
	}
	return []byte(strings.Replace(string(enc), string(cur), e.Condition, 1)), nil
}

func (e *rawConditionEntity) UnmarshalJSON(data []byte) error {
	var doc struct {
		Policy struct {
			Release json.RawMessage `json:"release"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	e.Condition = string(doc.Policy.Release)
	return json.Unmarshal(data, &e.Entity)
}

// newRawConditionStore returns a Store holding key k of tenant acme with its
// release condition stored as condition, and a read of the stored bytes.
func newRawConditionStore(t *testing.T, condition string) (s *Store, storedCondition func() string) {
	t.Helper()
	ctx := context.Background()
	daos := testutil.NewMemoryDAOFactory()
	s, err := NewStore(daos)
	require.NoError(t, err)
	raw, err := dao.New(daos, DatabaseName, entityType, func() *rawConditionEntity { return &rawConditionEntity{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
	require.NoError(t, err)
	rec := Implicit("k", "software")
	rec.Policy = &Policy{Version: 1, MaxUsageCount: 5, Release: validCondition()}
	name, err := recordName("acme", rec.Backend, rec.KeyID)
	require.NoError(t, err)
	require.NoError(t, raw.Save(ctx, &rawConditionEntity{Entity: Entity{Name: name, Record: *rec}, Condition: condition}))
	read := func() string {
		t.Helper()
		e, err := raw.GetByNaturalKey(ctx, name)
		require.NoError(t, err)
		return e.Condition
	}
	require.Equal(t, condition, read(), "the condition is stored in the bytes given")
	return s, read
}

// A guarded write of a loaded record compares equal to the stored record
// whatever bytes its release condition is stored in, and a write that
// leaves the condition as it was stores those bytes again, so the record
// written can be the expected one of the next write.
func TestStoreWritesAnUnchangedConditionInItsStoredBytes(t *testing.T) {
	ctx := context.Background()
	for name, condition := range storedConditions {
		t.Run(name, func(t *testing.T) {
			s, storedCondition := newRawConditionStore(t, condition)
			loaded, found, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			require.True(t, found)

			counted := loaded.Clone()
			counted.Use(OpSign, 0, time.Unix(1_700_000_000, 0))
			swapped, err := s.CompareAndPut(ctx, "acme", loaded, counted)
			require.NoError(t, err)
			require.True(t, swapped, "a usage count of the record as loaded is written")
			assert.Equal(t, condition, storedCondition())

			swapped, err = s.CompareAndPut(ctx, "acme", loaded, counted)
			require.NoError(t, err)
			assert.False(t, swapped, "a write from a stale read is refused")

			disabled := counted.Clone()
			disabled.Status = StatusDisabled
			swapped, err = s.CompareAndPut(ctx, "acme", counted, disabled)
			require.NoError(t, err)
			require.True(t, swapped, "the record written is the one stored")

			disabled.Status = StatusRevoked
			require.NoError(t, s.Put(ctx, "acme", disabled))
			assert.Equal(t, condition, storedCondition())
		})
	}
}

// A changed condition replaces the stored bytes with the current form. One
// with a field this build does not know is refused instead, and the stored
// bytes stay: the change would leave a restriction nobody checks.
func TestStoreWritesAChangedConditionInTheCurrentForm(t *testing.T) {
	ctx := context.Background()
	for name, condition := range storedConditions {
		t.Run(name, func(t *testing.T) {
			s, storedCondition := newRawConditionStore(t, condition)
			loaded, _, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			changed := loaded.Clone()
			changed.Policy.Release.LaunchMeasurements = [][]byte{{4, 5, 6}}
			changed.Policy.Release.MaxEvidenceAgeSeconds = 60
			swapped, err := s.CompareAndPut(ctx, "acme", loaded, changed)
			if strings.Contains(condition, "min_firmware") {
				var invalid *InvalidReleaseConditionError
				require.ErrorAs(t, err, &invalid)
				assert.False(t, swapped)
				require.ErrorAs(t, s.Put(ctx, "acme", changed), &invalid)
				assert.Equal(t, condition, storedCondition())
				return
			}
			require.NoError(t, err)
			require.True(t, swapped)
			assert.Equal(t, `{"platform_classes":["tpm"],"reference_values":["golden"],`+
				`"launch_measurements":["BAUG"],"max_evidence_age_seconds":60}`, storedCondition())
		})
	}
}

// The stored bytes belong to the store: a condition decoded from anywhere
// else is stored in the current form, so a caller's document is not.
func TestStoreKeepsNoBytesOfACallersCondition(t *testing.T) {
	ctx := context.Background()
	s, storedCondition := newRawConditionStore(t, `{"platform_classes":["tpm"],"reference_values":["golden"]}`)
	loaded, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	next := loaded.Clone()
	next.Policy.Release = &ReleaseCondition{}
	require.NoError(t, json.Unmarshal([]byte(storedConditions["field order"]), next.Policy.Release))
	require.NoError(t, s.Put(ctx, "acme", next))
	assert.Equal(t, `{"platform_classes":["tpm"],"reference_values":["golden"]}`, storedCondition())

	// A caller's condition with a field this build does not know is refused.
	require.NoError(t, json.Unmarshal([]byte(storedConditions["unknown field"]), next.Policy.Release))
	var invalid *InvalidReleaseConditionError
	require.ErrorAs(t, s.Put(ctx, "acme", next), &invalid)
	assert.Equal(t, `{"platform_classes":["tpm"],"reference_values":["golden"]}`, storedCondition())
}

// A caller cannot change or drop a stored field this build does not know:
// another value of it is another condition, and the same one keeps it. A
// new condition without the field replaces it.
func TestStoreKeepsAnUnknownFieldOfTheStoredCondition(t *testing.T) {
	ctx := context.Background()
	condition := storedConditions["unknown field"]
	s, storedCondition := newRawConditionStore(t, condition)
	loaded, _, err := s.Load(ctx, "acme", "software", "k")
	require.NoError(t, err)
	next := loaded.Clone()

	next.Policy.Release = &ReleaseCondition{}
	require.NoError(t, json.Unmarshal([]byte(strings.Replace(condition, `"7"`, `"6"`, 1)), next.Policy.Release))
	var invalid *InvalidReleaseConditionError
	require.ErrorAs(t, s.Put(ctx, "acme", next), &invalid)
	assert.Equal(t, condition, storedCondition())

	next.Policy.Release = &ReleaseCondition{}
	require.NoError(t, json.Unmarshal([]byte(condition), next.Policy.Release))
	require.NoError(t, s.Put(ctx, "acme", next))
	assert.Equal(t, condition, storedCondition())

	next.Policy.Release = &ReleaseCondition{PlatformClasses: []string{"tpm"}, ReferenceValues: []string{"golden"}}
	require.NoError(t, s.Put(ctx, "acme", next))
	assert.Equal(t, `{"platform_classes":["tpm"],"reference_values":["golden"]}`, storedCondition())
}

// Field names compare without regard to case, as encoding/json compares
// them, so a known field in another case is not an unknown one.
func TestReleaseCondition_KnownFieldInAnotherCaseIsKnown(t *testing.T) {
	var c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(`{"PLATFORM_CLASSES":["tpm"],"Reference_Values":["golden"]}`), &c))
	require.NoError(t, c.Validate())
}

// A condition in an old form with another field changed still encodes the
// old launch measurements and the zero age, and one with an unknown field
// that field, so it never reads back as one that releases.
func TestReleaseCondition_PartlyChangedOldFormStaysInvalid(t *testing.T) {
	for name, change := range map[string]struct {
		stored string
		edit   func(*ReleaseCondition)
	}{
		"named launch measurements": {
			`{"platform_classes":["tpm"],"reference_values":["golden"],"launch_measurements":[{"name":"kernel","digest":"AQID"}],"max_evidence_age_seconds":60}`,
			func(c *ReleaseCondition) { c.ReferenceValues = []string{"other"} },
		},
		"zero age": {
			`{"platform_classes":["tpm"],"reference_values":["golden"],"launch_measurements":["AQID"],"max_evidence_age_seconds":0}`,
			func(c *ReleaseCondition) { c.LaunchMeasurements = [][]byte{{4, 5, 6}} },
		},
		"unknown field": {
			`{"platform_classes":["tpm"],"min_firmware":"7","reference_values":["golden"]}`,
			func(c *ReleaseCondition) { c.ReferenceValues = []string{"other"} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			var c, back ReleaseCondition
			require.NoError(t, json.Unmarshal([]byte(change.stored), &c))
			change.edit(&c)
			requireInvalidCondition(t, &c)
			enc, err := json.Marshal(c)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(enc, &back))
			requireInvalidCondition(t, &back)
			assert.Equal(t, c.ReferenceValues, back.ReferenceValues)
			assert.Equal(t, c.LaunchMeasurements, back.LaunchMeasurements)
		})
	}
}

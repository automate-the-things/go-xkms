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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// repeatedRelease are the ways a record can name its release condition more
// than once, each with a first occurrence of FIRST and a last one of LAST.
var repeatedRelease = map[string]string{
	"release twice":                 `"policy":{"version":1,"release":FIRST,"release":LAST}`,
	"release twice in another case": `"policy":{"version":1,"release":FIRST,"RELEASE":LAST}`,
	"policy twice":                  `"policy":{"version":1,"release":FIRST},"policy":{"version":1,"release":LAST}`,
	"policy twice in another case":  `"Policy":{"version":1,"release":FIRST},"policy":{"version":1,"release":LAST}`,
	"then a release of null":        `"policy":{"version":1,"release":FIRST,"release":LAST,"release":null}`,
	"then a policy of null":         `"policy":{"version":1,"release":FIRST,"release":LAST},"policy":null`,
}

// repeatedEntity returns the document of key k's record with policy as its
// policy members.
func repeatedEntity(policy, first, last string) string {
	return `{"id":1,"name":"acme/software/k","key_id":"k","backend":"software","status":"enabled",` +
		strings.NewReplacer("FIRST", first, "LAST", last).Replace(policy) + `}`
}

// newRepeatedStore returns a Store holding key k of tenant acme with the
// policy members of policy, next to a record of key other.
func newRepeatedStore(t *testing.T, policy, first, last string) *Store {
	t.Helper()
	s, _ := newRepeatedRawStore(t, policy, first, last)
	return s
}

// newRepeatedRawStore is newRepeatedStore with a read of the stored bytes.
func newRepeatedRawStore(t *testing.T, policy, first, last string) (s *Store, stored func() string) {
	t.Helper()
	s, stored = newRawRecordStore(t, func(raw string) string {
		var e Entity
		require.NoError(t, json.Unmarshal([]byte(raw), &e))
		e.Policy = nil
		enc, err := json.Marshal(&e)
		require.NoError(t, err)
		members := strings.NewReplacer("FIRST", first, "LAST", last).Replace(policy)
		return strings.TrimSuffix(string(enc), "}") + "," + members + "}"
	})
	require.NoError(t, s.Put(context.Background(), "acme", Implicit("other", "software")))
	return s, stored
}

// refusedByEarlierReader reports whether a reader that takes the last of two
// members named alike releases nothing under the record doc: it sees no
// condition, or one with a field it does not know.
func refusedByEarlierReader(t *testing.T, doc string) bool {
	t.Helper()
	var rec struct {
		Policy struct {
			Release json.RawMessage `json:"release"`
		} `json:"policy"`
	}
	require.NoError(t, json.Unmarshal([]byte(doc), &rec))
	if len(rec.Policy.Release) == 0 || string(rec.Policy.Release) == "null" {
		return true
	}
	type condition ReleaseCondition
	dec := json.NewDecoder(strings.NewReader(string(rec.Policy.Release)))
	dec.DisallowUnknownFields()
	return dec.Decode(new(condition)) != nil
}

func loadKey(t *testing.T, s *Store) *Record {
	t.Helper()
	rec, found, err := s.Load(context.Background(), "acme", "software", "k")
	require.NoError(t, err)
	require.True(t, found)
	return rec
}

// A record that names its release condition twice releases nothing, and keeps
// what only the first occurrence states through a guarded write and a reload.
// Its owner can still list, disable, revoke and delete it.
func TestStoreKeepsEveryOccurrenceOfARepeatedCondition(t *testing.T) {
	const last = `{"platform_classes":["tpm"],"reference_values":["golden"]}`
	for restriction, tc := range map[string]struct {
		first string
		check func(*testing.T, *ReleaseCondition)
	}{
		"maximum evidence age": {`{"max_evidence_age_seconds":60}`, func(t *testing.T, c *ReleaseCondition) {
			assert.Equal(t, int64(60), c.MaxEvidenceAgeSeconds)
		}},
		"unknown member": {`{"min_firmware":"<7"}`, func(t *testing.T, c *ReleaseCondition) {
			assert.JSONEq(t, `"<7"`, string(c.unknown["min_firmware"]))
		}},
		"launch measurements": {`{"launch_measurements":["AQID"]}`, func(t *testing.T, c *ReleaseCondition) {
			assert.Equal(t, [][]byte{{1, 2, 3}}, c.LaunchMeasurements)
		}},
	} {
		for name, policy := range repeatedRelease {
			for _, how := range []string{"put", "compare and put"} {
				t.Run(restriction+"/"+name+"/"+how, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					s := newRepeatedStore(t, policy, tc.first, last)
					check := func(rec *Record) {
						t.Helper()
						require.NotNil(t, rec.Policy)
						require.NotNil(t, rec.Policy.Release)
						tc.check(t, rec.Policy.Release)
						assert.Equal(t, []string{"tpm"}, rec.Policy.Release.PlatformClasses)
						requireInvalidCondition(t, rec.Policy.Release)
					}
					read := loadKey(t, s)
					check(read)

					for _, status := range []Status{StatusDisabled, StatusRevoked} {
						read = loadKey(t, s)
						next := read.Clone()
						next.Status = status
						if how == "put" {
							require.NoError(t, s.Put(ctx, "acme", next))
						} else {
							swapped, err := s.CompareAndPut(ctx, "acme", read, next)
							require.NoError(t, err)
							require.True(t, swapped)
						}
						got := loadKey(t, s)
						assert.Equal(t, status, got.Status)
						check(got)
					}

					listed, err := s.List(ctx, "acme")
					require.NoError(t, err)
					assert.Len(t, listed, 2)

					enabled := loadKey(t, s)
					enabled.Status = StatusEnabled
					requireInvalidWrite(t, s.Put(ctx, "acme", enabled))
					require.NoError(t, s.Delete(ctx, "acme", "software", "k"))
				})
			}
		}
	}
}

// A caller that disables and then revokes the record it loaded once holds the
// unknown values of a repeated condition in the bytes they were read in. The
// first write stores them in those bytes, so the second is no change of a
// condition this build cannot check.
func TestStoreRetiresARepeatedConditionWithoutReloading(t *testing.T) {
	const first = `{"min_firmware": "<7", "limits": { "n": 1.10e2, "of": "a&b" }}`
	const last = `{"platform_classes":["tpm"],"reference_values":["golden"],"zone":">1"}`
	for name, policy := range repeatedRelease {
		for _, how := range []string{"put", "compare and put"} {
			t.Run(name+"/"+how, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				s := newRepeatedStore(t, policy, first, last)
				rec := loadKey(t, s)
				assert.Equal(t, `{ "n": 1.10e2, "of": "a&b" }`, string(rec.Policy.Release.unknown["limits"]))
				for _, status := range []Status{StatusDisabled, StatusRevoked} {
					read := rec.Clone()
					rec.Status = status
					if how == "put" {
						require.NoError(t, s.Put(ctx, "acme", rec), status)
					} else {
						swapped, err := s.CompareAndPut(ctx, "acme", read, rec)
						require.NoError(t, err, status)
						require.True(t, swapped, status)
					}
					assert.Equal(t, rec, loadKey(t, s))
				}
			})
		}
	}
}

// Both occurrences naming one member leaves two readings of it, so the
// condition releases nothing whichever is the stricter, until its owner writes
// a new one.
func TestStoreRefusesAConditionThatNamesAMemberTwice(t *testing.T) {
	ctx := context.Background()
	const known = `"platform_classes":["tpm"],"reference_values":["golden"]`
	const first, last = `{` + known + `,"max_evidence_age_seconds":60}`, `{` + known + `,"max_evidence_age_seconds":600}`
	docs := map[string]string{
		"within one release": strings.Replace(`"policy":{"version":1,"release":LAST}`, "LAST",
			`{`+known+`,"max_evidence_age_seconds":60,"Max_Evidence_Age_Seconds":600}`, 1),
	}
	for name, policy := range repeatedRelease {
		docs[name] = policy
	}
	for name, policy := range docs {
		t.Run(name, func(t *testing.T) {
			s := newRepeatedStore(t, policy, first, last)
			read := loadKey(t, s)
			requireInvalidCondition(t, read.Policy.Release)

			counted := read.Clone()
			counted.Use(OpSign, 0, time.Unix(1_700_000_000, 0))
			swapped, err := s.CompareAndPut(ctx, "acme", read, counted)
			require.NoError(t, err)
			require.True(t, swapped)
			got := loadKey(t, s)
			requireInvalidCondition(t, got.Policy.Release)

			edited := got.Clone()
			edited.Policy.Release.MaxEvidenceAgeSeconds = 6000
			requireInvalidWrite(t, s.Put(ctx, "acme", edited))
			enc, err := json.Marshal(edited.Policy.Release)
			require.NoError(t, err)
			var back ReleaseCondition
			require.NoError(t, json.Unmarshal(enc, &back))
			requireInvalidCondition(t, &back)

			got.Policy.Release = validCondition()
			require.NoError(t, s.Put(ctx, "acme", got))
			require.NoError(t, loadKey(t, s).Policy.Release.Validate())
		})
	}
}

// Decoding into a variable that already holds a record or a condition leaves
// nothing of the old one behind.
// repeatedPolicy are the ways a record can name its policy more than once
// with only one occurrence, FIRST, that states a release condition.
var repeatedPolicy = map[string]string{
	"null last":                  `"policy":RESTRICTED,"policy":null`,
	"null last in another case":  `"policy":RESTRICTED,"POLICY":null`,
	"null last, escaped":         `"policy":RESTRICTED,"\u0070olicy":null`,
	"null first":                 `"policy":null,"policy":RESTRICTED`,
	"null first in another case": `"Policy":null,"policy":RESTRICTED`,
	"one without a release":      `"policy":RESTRICTED,"policy":{"version":2}`,
	"one without a release before it in another case": `"PoLiCy":{"version":2,"denied_principals":["mallory"]},"policy":RESTRICTED`,
}

// A record that names its policy twice may have lost the restrictions of one
// occurrence, so its one valid condition releases nothing, and no later write
// makes it a condition that does. Its owner can still retire and delete it.
func TestStoreReleasesNothingUnderAPolicyNamedTwice(t *testing.T) {
	valid, err := json.Marshal(validCondition())
	require.NoError(t, err)
	restricted := `{"version":1,"denied_principals":["alice"],"expires_at":1,"max_usage_count":5,"release":FIRST}`
	for name, policy := range repeatedPolicy {
		policy = strings.Replace(policy, "RESTRICTED", restricted, 1)
		for _, how := range []string{"put", "compare and put"} {
			t.Run(name+"/"+how, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				s := newRepeatedStore(t, policy, string(valid), "")
				check := func() *Record {
					t.Helper()
					rec := loadKey(t, s)
					require.NotNil(t, rec.Policy)
					requireInvalidCondition(t, rec.Policy.Release)
					assert.Equal(t, validCondition().LaunchMeasurements, rec.Policy.Release.LaunchMeasurements)
					return rec
				}
				for _, change := range []func(*Record){
					func(r *Record) { r.Use(OpSign, 0, time.Unix(1_700_000_000, 0)) },
					func(r *Record) { r.Status = StatusDisabled },
					func(r *Record) { r.Status = StatusRevoked },
				} {
					read := check()
					next := read.Clone()
					change(next)
					if how == "put" {
						require.NoError(t, s.Put(ctx, "acme", next))
					} else {
						swapped, err := s.CompareAndPut(ctx, "acme", read, next)
						require.NoError(t, err)
						require.True(t, swapped)
					}
					assert.Equal(t, next, check())
				}

				enabled := check()
				enabled.Status = StatusEnabled
				requireInvalidWrite(t, s.Put(ctx, "acme", enabled))
				listed, err := s.List(ctx, "acme")
				require.NoError(t, err)
				assert.Len(t, listed, 2)
				require.NoError(t, s.Delete(ctx, "acme", "software", "k"))
			})
		}
	}
}

// A write under an ambiguous condition stores it in a form that a reader which
// takes the last of two members refuses too: a usage count must not enable a
// release there that the two occurrences it read before did not.
func TestStoreWritesARepeatedConditionEveryReaderRefuses(t *testing.T) {
	const valid = `{"platform_classes":["tpm"],"reference_values":["golden"]}`
	require.False(t, refusedByEarlierReader(t, `{"policy":{"release":`+valid+`}}`))
	docs := map[string]string{"valid then null": `"policy":{"version":1,"release":FIRST,"release":null}`}
	for name, policy := range repeatedRelease {
		docs[name] = policy
	}
	for name, policy := range repeatedPolicy {
		docs["policy "+name] = strings.Replace(policy, "RESTRICTED", `{"version":1,"release":FIRST}`, 1)
	}
	for name, policy := range docs {
		for _, how := range []string{"put", "compare and put"} {
			t.Run(name+"/"+how, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				s, stored := newRepeatedRawStore(t, policy, valid, valid)
				for uses := uint64(1); uses <= 2; uses++ {
					read := loadKey(t, s)
					counted := read.Clone()
					counted.Use(OpSign, 0, time.Unix(1_700_000_000, 0))
					if how == "put" {
						require.NoError(t, s.Put(ctx, "acme", counted))
					} else {
						swapped, err := s.CompareAndPut(ctx, "acme", read, counted)
						require.NoError(t, err)
						require.True(t, swapped)
					}
					assert.True(t, refusedByEarlierReader(t, stored()), stored())
					got := loadKey(t, s)
					assert.Equal(t, uses, got.Usage.Uses)
					requireInvalidCondition(t, got.Policy.Release)
				}
			})
		}
	}
}

// A Record and a Policy decoded directly find the repeated members an Entity
// finds, so the first Put of such a record is refused instead of storing its
// last occurrence, and an Entity still decodes its own fields.
func TestRecordAndPolicyDecodeEveryOccurrence(t *testing.T) {
	ctx := context.Background()
	const first = `{"max_evidence_age_seconds":60,"min_firmware":"<7"}`
	const last = `{"platform_classes":["tpm"],"reference_values":["golden"]}`
	docs := map[string]string{}
	for name, policy := range repeatedRelease {
		docs[name] = repeatedEntity(policy, first, last)
	}
	for name, policy := range repeatedPolicy {
		docs["policy "+name] = repeatedEntity(strings.Replace(policy, "RESTRICTED", `{"version":1,"release":FIRST}`, 1), last, "")
	}
	for name, doc := range docs {
		t.Run(name, func(t *testing.T) {
			var e Entity
			require.NoError(t, json.Unmarshal([]byte(doc), &e))
			assert.Equal(t, uint64(1), e.ID)
			assert.Equal(t, "acme/software/k", e.Name)

			var rec Record
			require.NoError(t, json.Unmarshal([]byte(doc), &rec))
			assert.Equal(t, e.Record, rec)
			assert.Equal(t, "k", rec.KeyID)
			requireInvalidCondition(t, rec.Policy.Release)

			s, _ := newTestStore(t)
			requireInvalidWrite(t, s.Put(ctx, "acme", &rec))
			_, found, err := s.Load(ctx, "acme", "software", "k")
			require.NoError(t, err)
			assert.False(t, found)
		})
	}

	var p Policy
	require.NoError(t, json.Unmarshal([]byte(`{"version":3,"release":`+first+`,"Release":`+last+`}`), &p))
	assert.Equal(t, uint64(3), p.Version)
	assert.Equal(t, int64(60), p.Release.MaxEvidenceAgeSeconds)
	assert.Equal(t, []string{"tpm"}, p.Release.PlatformClasses)
	requireInvalidCondition(t, p.Release)
	require.NoError(t, json.Unmarshal([]byte(`{"version":3,"release":`+last+`,"release":null}`), &p))
	requireInvalidCondition(t, p.Release)

	require.NoError(t, json.Unmarshal([]byte(`{"version":4,"release":`+last+`}`), &p))
	require.NoError(t, p.Release.Validate())
	require.NoError(t, json.Unmarshal([]byte(`null`), &p))
	assert.Equal(t, uint64(4), p.Version, "null changes nothing, as for any struct")
}

func TestDecodingReplacesWhatTheVariableHeld(t *testing.T) {
	const last = `{"platform_classes":["tpm"],"reference_values":["golden"]}`
	const full = `{"platform_classes":["sev"],"reference_values":["old"],"max_evidence_age_seconds":60,` +
		`"min_root_class":"virtual","vtpm_boundaries":["x"],"min_tcb":{"sev":{"fw":1}},"min_firmware":"7"}`
	var want, c ReleaseCondition
	require.NoError(t, json.Unmarshal([]byte(last), &want))
	require.NoError(t, json.Unmarshal([]byte(full), &c))
	require.NoError(t, json.Unmarshal([]byte(last), &c))
	assert.Equal(t, want, c)

	var wantRec, e Entity
	doc := repeatedEntity(`"policy":{"version":1,"release":LAST}`, "", last)
	require.NoError(t, json.Unmarshal([]byte(doc), &wantRec))
	require.NoError(t, json.Unmarshal([]byte(repeatedEntity(repeatedRelease["release twice"], full, last)), &e))
	require.NoError(t, json.Unmarshal([]byte(doc), &e))
	assert.Equal(t, wantRec, e)
	require.NoError(t, e.Policy.Release.Validate())

	none := repeatedEntity(`"policy":null`, "", "")
	require.NoError(t, json.Unmarshal([]byte(none), &e))
	assert.Nil(t, e.Policy)
}

// Only null occurrences state no condition.
func TestEntityWithOnlyNullReleasesHasNoCondition(t *testing.T) {
	var e Entity
	require.NoError(t, json.Unmarshal([]byte(repeatedEntity(repeatedRelease["release twice"], "null", "null")), &e))
	require.NotNil(t, e.Policy)
	assert.Nil(t, e.Policy.Release)

	require.NoError(t, json.Unmarshal([]byte(repeatedEntity(repeatedRelease["release twice"], "{}", "{}")), &e))
	requireInvalidCondition(t, e.Policy.Release)
}

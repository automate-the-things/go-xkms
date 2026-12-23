package keypolicy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestSafety_RotateThreshold(t *testing.T) {
	assert.Equal(t, float64(CriticalPercent), (&Safety{}).RotateThreshold(), "0 is the critical level")
	assert.Equal(t, float64(60), (&Safety{RotateAtPercent: 60}).RotateThreshold())
}

// Only the use that crosses the threshold marks the key due, once; a key
// already due, one the scheduler does not rotate, or one without limits is
// left as it is.
func TestRecord_CrossedMarksDueOnce(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	scheduled := now.Unix() + 3600
	record := func(ops uint64, rot *Rotation) *Record {
		return &Record{
			KeyID:    "k",
			Safety:   &Safety{MaxOperations: 100},
			Usage:    Usage{Operations: ops},
			Rotation: rot,
		}
	}
	auto := func() *Rotation {
		return &Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: scheduled}
	}

	r := record(95, auto())
	c := r.Crossed(94, now)
	assert.True(t, c.RotationDue)
	assert.Equal(t, LevelCritical, c.Level)
	assert.Equal(t, now.Unix(), r.Rotation.NextRotation)
	assert.Equal(t, scheduled, r.Rotation.Deadline)

	r.Usage.Operations = 96
	c = r.Crossed(95, now.Add(time.Minute))
	assert.False(t, c.RotationDue, "a use past the threshold does not mark it again")
	assert.Empty(t, c.Level)
	assert.Equal(t, now.Unix(), r.Rotation.NextRotation)

	cases := map[string]*Record{
		"below the threshold": record(94, auto()),
		"no auto_rotate":      record(95, &Rotation{Enabled: true, IntervalSeconds: 3600, NextRotation: scheduled}),
		"disabled policy":     record(95, &Rotation{AutoRotate: true, IntervalSeconds: 3600, NextRotation: scheduled}),
		"no rotation policy":  record(95, nil),
	}
	for name, r := range cases {
		c := r.Crossed(90, now)
		assert.False(t, c.RotationDue, name)
		if r.Rotation != nil {
			assert.Equal(t, scheduled, r.Rotation.NextRotation, name)
			assert.Zero(t, r.Rotation.Deadline, name)
		}
	}

	due := record(95, auto())
	due.Rotation.NextRotation = now.Unix() - 10
	assert.False(t, due.Crossed(90, now).RotationDue, "a key already due is left as it is")
	assert.Equal(t, now.Unix()-10, due.Rotation.NextRotation)
	assert.Zero(t, due.Rotation.Deadline)

	assert.Equal(t, SafetyCrossing{}, (&Record{Rotation: auto()}).Crossed(0, now), "no limits")
}

// Crossed reports the level the uses raised the key to, and nothing when
// they raised none.
func TestRecord_CrossedReportsEachRise(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	r := &Record{Safety: &Safety{MaxOperations: 100}}
	for _, tc := range []struct {
		before float64
		ops    uint64
		want   string
	}{
		{0, 79, ""},
		{79, 80, LevelWarning},
		{80, 81, ""},
		{81, 95, LevelCritical},
		{95, 99, ""},
		{99, 100, LevelExceeded},
		{0, 100, LevelExceeded},
	} {
		r.Usage.Operations = tc.ops
		assert.Equal(t, tc.want, r.Crossed(tc.before, now).Level, "%v -> %d", tc.before, tc.ops)
	}
}

// rotation_required enforces the schedule's deadline, kept when a use marked
// the key due earlier, so the key is not refused before then.
func TestRecord_RotationRequiredUsesTheKeptDeadline(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	r := &Record{
		KeyID:    "k",
		Policy:   &Policy{RotationRequired: true},
		Rotation: &Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: now.Unix(), Deadline: now.Unix() + 60},
	}
	assert.NoError(t, r.Check("alice", OpDecrypt, 0, now), "marked due by use, not overdue")
	assert.Equal(t, now.Unix()+60, r.Rotation.RequiredBy())
	assert.Error(t, r.Check("alice", OpDecrypt, 0, now.Add(time.Minute)), "overdue at the kept deadline")

	r.Rotation.Deadline = 0
	assert.Equal(t, now.Unix(), r.Rotation.RequiredBy())
	assert.Error(t, r.Check("alice", OpDecrypt, 0, now), "without one, NextRotation is the deadline")
}

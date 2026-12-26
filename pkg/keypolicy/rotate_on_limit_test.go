package keypolicy

import (
	"math"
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
	c := r.Crossed(Usage{Operations: 94}, now)
	assert.True(t, c.RotationDue)
	assert.Equal(t, []string{LevelCritical}, c.Level)
	assert.Equal(t, now.Unix(), r.Rotation.NextRotation)
	assert.Equal(t, scheduled, r.Rotation.Deadline)

	r.Usage.Operations = 96
	c = r.Crossed(Usage{Operations: 95}, now.Add(time.Minute))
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
		c := r.Crossed(Usage{Operations: 90}, now)
		assert.False(t, c.RotationDue, name)
		if r.Rotation != nil {
			assert.Equal(t, scheduled, r.Rotation.NextRotation, name)
			assert.Zero(t, r.Rotation.Deadline, name)
		}
	}

	due := record(95, auto())
	due.Rotation.NextRotation = now.Unix() - 10
	assert.False(t, due.Crossed(Usage{Operations: 90}, now).RotationDue, "a key already due is left as it is")
	assert.Equal(t, now.Unix()-10, due.Rotation.NextRotation)
	assert.Zero(t, due.Rotation.Deadline)

	assert.Equal(t, SafetyCrossing{}, (&Record{Rotation: auto()}).Crossed(Usage{}, now), "no limits")
}

// Crossed reports the level the uses raised the key to, and nothing when
// they raised none.
func TestRecord_CrossedReportsEachRise(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	r := &Record{Safety: &Safety{MaxOperations: 100}}
	for _, tc := range []struct {
		before uint64
		ops    uint64
		want   []string
	}{
		{0, 79, nil},
		{79, 80, []string{LevelWarning}},
		{80, 81, nil},
		{81, 95, []string{LevelCritical}},
		{95, 99, nil},
		{99, 100, []string{LevelExceeded}},
		{0, 100, []string{LevelWarning, LevelCritical, LevelExceeded}},
	} {
		r.Usage.Operations = tc.ops
		assert.Equal(t, tc.want, r.Crossed(Usage{Operations: tc.before}, now).Level, "%d -> %d", tc.before, tc.ops)
	}
}

// For every whole percentage of a limit of 100, the use that reaches it
// marks the key due and the use before it does not: the comparison is exact,
// where ops/max*100 in floating point falls just short at 29, 57 and 58.
// The same holds near the top of uint64 and for a bytes limit.
func TestRecord_CrossedAtTheExactPercentage(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	auto := func() *Rotation {
		return &Rotation{Enabled: true, AutoRotate: true, IntervalSeconds: 3600, NextRotation: now.Unix() + 3600}
	}
	for p := int32(1); p <= 99; p++ {
		ops := uint64(p)
		at := &Record{Safety: &Safety{MaxOperations: 100, RotateAtPercent: p}, Usage: Usage{Operations: ops}, Rotation: auto()}
		assert.True(t, at.Crossed(Usage{Operations: ops - 1}, now).RotationDue, "use %d of 100 reaches %d%%", ops, p)
		if p == 1 {
			continue // no use comes before the one short of 1%
		}
		short := &Record{Safety: &Safety{MaxOperations: 100, RotateAtPercent: p}, Usage: Usage{Operations: ops - 1}, Rotation: auto()}
		assert.False(t, short.Crossed(Usage{Operations: ops - 2}, now).RotationDue, "use %d of 100 is short of %d%%", ops-1, p)
	}

	// 90% of a limit near the top of uint64: max*90 and used*100 overflow 64 bits.
	const limit uint64 = math.MaxUint64 - 5 // divisible by 10
	mark := limit / 10 * 9
	top := &Record{Safety: &Safety{MaxOperations: limit, RotateAtPercent: 90}, Usage: Usage{Operations: mark - 1}, Rotation: auto()}
	assert.False(t, top.Crossed(Usage{Operations: mark - 2}, now).RotationDue, "one use short of 90%")
	top.Usage.Operations = mark
	assert.True(t, top.Crossed(Usage{Operations: mark - 1}, now).RotationDue, "at 90%")

	bytes := &Record{Safety: &Safety{MaxBytes: 100, RotateAtPercent: 29}, Usage: Usage{Bytes: 28}, Rotation: auto()}
	assert.False(t, bytes.Crossed(Usage{Bytes: 20}, now).RotationDue, "28 of 100 bytes")
	bytes.Usage.Bytes = 29
	assert.True(t, bytes.Crossed(Usage{Bytes: 28}, now).RotationDue, "29 of 100 bytes")

	warn := &Record{Safety: &Safety{MaxOperations: 100, WarningPercent: 57}, Usage: Usage{Operations: 57}}
	assert.Equal(t, LevelWarning, warn.Level(), "57 of 100 is the warning level of 57%")
	assert.Equal(t, []string{LevelWarning}, warn.Crossed(Usage{Operations: 56}, now).Level)
}

// One batch of uses that passes two levels reports both, in rising order.
func TestRecord_CrossedReportsBothLevelsOfOneBatch(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	r := &Record{Safety: &Safety{MaxOperations: 100}, Usage: Usage{Operations: 96}}
	assert.Equal(t, []string{LevelWarning, LevelCritical}, r.Crossed(Usage{Operations: 70}, now).Level, "70% -> 96%")
	r.Usage.Operations = 100
	assert.Equal(t, []string{LevelWarning, LevelCritical, LevelExceeded}, r.Crossed(Usage{Operations: 70}, now).Level, "70% -> 100%")
	assert.Equal(t, []string{LevelCritical, LevelExceeded}, r.Crossed(Usage{Operations: 90}, now).Level, "90% -> 100%")
}

// A warning threshold above the critical one is reported only by uses that
// reach it: 90% to 96% with a warning at 99% reports critical alone.
func TestRecord_CrossedSkipsAWarningNotReached(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	r := &Record{Safety: &Safety{MaxOperations: 100, WarningPercent: 99}, Usage: Usage{Operations: 96}}
	assert.Equal(t, []string{LevelCritical}, r.Crossed(Usage{Operations: 90}, now).Level, "90% -> 96%")
	r.Usage.Operations = 99
	assert.Empty(t, r.Crossed(Usage{Operations: 96}, now).Level, "96% -> 99%: critical already")
	r.Usage.Operations = 100
	assert.Equal(t, []string{LevelWarning, LevelCritical, LevelExceeded}, r.Crossed(Usage{Operations: 90}, now).Level, "90% -> 100%")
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

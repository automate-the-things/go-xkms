package vmevidence

import "time"

// SetClock replaces the clock v reads the time from.
func SetClock(v *Verifier, now func() time.Time) { v.now = now }

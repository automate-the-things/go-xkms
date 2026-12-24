package main

import (
	"testing"
	"time"
)

// TestParseImportExpiry: an import-parameters file never carries a null
// expiry for an expiring token. An empty value means "no expiry"; a value
// that does not parse is an error, never silently dropped (Codex P1, PR
// #2324 round 9).
func TestParseImportExpiry(t *testing.T) {
	want := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, in := range []string{"2030-01-02T03:04:05Z", "2030-01-02T03:04:05.000000000Z", "2030-01-02T04:04:05+01:00"} {
		got, err := parseImportExpiry(in)
		if err != nil || got == nil || !got.Equal(want) {
			t.Errorf("parseImportExpiry(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if got, err := parseImportExpiry(""); err != nil || got != nil {
		t.Errorf("parseImportExpiry(\"\") = %v, %v; want nil, nil", got, err)
	}
	// The format the adapters used to write (time.Time.String()).
	for _, bad := range []string{"2030-01-02 03:04:05 +0000 UTC", "tomorrow"} {
		if got, err := parseImportExpiry(bad); err == nil {
			t.Errorf("parseImportExpiry(%q) = %v, nil; want an error", bad, got)
		}
	}
}

package commands

import (
	"slices"
	"testing"
)

// TestPIVOccupiedSlots: the PIV workflow mutates slots 9a, 9c and 9d only
// when "piv list" shows them empty, so a certificate or key the run did not
// create is never deleted.
func TestPIVOccupiedSlots(t *testing.T) {
	list := `{"slots":[
		{"slot":"9a","has_cert":true,"has_key":true},
		{"slot":"0x9C","has_cert":false,"has_key":true},
		{"slot":"9d","has_cert":false,"has_key":false},
		{"slot":"9e","has_cert":true,"has_key":true}
	]}`
	got, err := PIVOccupiedSlots(list, SecretsPIVSlot, SecretsPIVStoreSlot, SecretsPIVImportSlot)
	if err != nil {
		t.Fatalf("PIVOccupiedSlots: %v", err)
	}
	if want := []string{"9a", "9c"}; !slices.Equal(got, want) {
		t.Errorf("occupied = %v, want %v", got, want)
	}

	empty, err := PIVOccupiedSlots(`{"slots":[{"slot":"9a"},{"slot":"9c"}]}`, "9a", "9c", "9d")
	if err != nil || len(empty) != 0 {
		t.Errorf("empty slots: occupied = %v, err %v; want none", empty, err)
	}

	// Output that is not the slot list must not read as "all empty".
	for _, bad := range []string{"", "not json", `{"error":"x"}`} {
		if _, err := PIVOccupiedSlots(bad, "9a"); err == nil {
			t.Errorf("PIVOccupiedSlots(%q) returned no error", bad)
		}
	}
}

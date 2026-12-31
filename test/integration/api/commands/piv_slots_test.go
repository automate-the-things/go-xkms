package commands

import (
	"slices"
	"strings"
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

	empty, err := PIVOccupiedSlots(`{"slots":[{"slot":"9a"},{"slot":"9c"},{"slot":"9d"}]}`, "9a", "9c", "9d")
	if err != nil || len(empty) != 0 {
		t.Errorf("empty slots: occupied = %v, err %v; want none", empty, err)
	}

	// A slot the list leaves out has no known state: it is an error, never
	// "empty", or the workflow could overwrite and then delete what it holds.
	missing := `{"slots":[{"slot":"9a","has_cert":false,"has_key":false},{"slot":"9d"}]}`
	if got, err := PIVOccupiedSlots(missing, "9a", "9c", "9d"); err == nil || !strings.Contains(err.Error(), "9c") {
		t.Errorf("slot 9c missing from the list: occupied = %v, err %v; want an error naming 9c", got, err)
	}
	if _, err := PIVOccupiedSlots(`{"slots":[]}`, "9a"); err == nil {
		t.Error("empty slot list: no error for the unlisted slot 9a")
	}

	// Output that is not the slot list must not read as "all empty".
	for _, bad := range []string{"", "not json", `{"error":"x"}`} {
		if _, err := PIVOccupiedSlots(bad, "9a"); err == nil {
			t.Errorf("PIVOccupiedSlots(%q) returned no error", bad)
		}
	}
}

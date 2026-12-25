package buildgates

import (
	"testing"

	"golang.org/x/mod/modfile"
)

// TestInhouseGatesJudgeReplaces drives inhouseFloorProblems and
// goEnclaveReplaceProblems on synthetic go.mod files: a replace that moves
// an in-house module below its floor, or any non-local go-enclave replace,
// is refused even when it carries a dated reason (#2600).
func TestInhouseGatesJudgeReplaces(t *testing.T) {
	const head = "module example.com/m\n\ngo 1.25\n\nrequire github.com/jeremyhahn/go-qrdb v0.58.7-alpha\n\n"
	cases := []struct {
		name        string
		replace     string
		wantFloor   bool
		wantEnclave bool
	}{
		{"qrdb replace below floor", "replace github.com/jeremyhahn/go-qrdb => github.com/jeremyhahn/go-qrdb v0.51.0-alpha // 2026-12-05 pinned for a test", true, false},
		{"qrdb replace at floor", "replace github.com/jeremyhahn/go-qrdb => github.com/jeremyhahn/go-qrdb v0.58.7-alpha // 2026-12-05 pinned for a test", false, false},
		{"qrdb replace to pseudo-version fork", "replace github.com/jeremyhahn/go-qrdb => github.com/fork/go-qrdb v0.0.0-20260101000000-abcdefabcdef // 2026-12-05 fork", true, false},
		{"qrdb replace to absolute directory", "replace github.com/jeremyhahn/go-qrdb => /src/go-qrdb", true, false},
		{"replace onto an in-house module below floor", "replace example.com/other => github.com/jeremyhahn/go-codec v1.0.0 // 2026-12-05 swap", true, false},
		{"qrdb local replace", "replace github.com/jeremyhahn/go-qrdb => ../go-qrdb", false, false},
		{"go-enclave versioned replace", "replace github.com/jeremyhahn/go-enclave => github.com/jeremyhahn/go-enclave v0.13.0-alpha // 2026-12-05 pinned", false, true},
		{"go-enclave below floor", "replace github.com/jeremyhahn/go-enclave => github.com/jeremyhahn/go-enclave v0.1.0 // 2026-12-05 pinned", true, true},
		{"go-enclave submodule fork", "replace github.com/jeremyhahn/go-enclave/tpm => github.com/fork/tpm v1.0.0 // 2026-12-05 fork", false, true},
		{"go-enclave local replace", "replace github.com/jeremyhahn/go-enclave => ../go-enclave", false, false},
		{"unrelated replace", "replace github.com/google/go-tpm => github.com/fork/go-tpm v0.9.0 // 2026-12-05 fork", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := modfile.Parse("go.mod", []byte(head+tc.replace+"\n"), nil)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			floor := inhouseFloorProblems("go.mod", f)
			if got := len(floor) > 0; got != tc.wantFloor {
				t.Errorf("floor problems = %q, want any = %v", floor, tc.wantFloor)
			}
			enclave := goEnclaveReplaceProblems("go.mod", f)
			if got := len(enclave) > 0; got != tc.wantEnclave {
				t.Errorf("go-enclave problems = %q, want any = %v", enclave, tc.wantEnclave)
			}
		})
	}
}

// TestInhouseFloorRequireStillJudged keeps the require check: a require
// below the floor or at a pseudo-version is refused.
func TestInhouseFloorRequireStillJudged(t *testing.T) {
	for _, req := range []string{"v0.50.0-alpha", "v0.0.0-20260101000000-abcdefabcdef"} {
		f, err := modfile.Parse("go.mod", []byte("module example.com/m\n\ngo 1.25\n\nrequire github.com/jeremyhahn/go-qrdb "+req+"\n"), nil)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if len(inhouseFloorProblems("go.mod", f)) == 0 {
			t.Errorf("require go-qrdb %s: no floor problem reported", req)
		}
	}
}

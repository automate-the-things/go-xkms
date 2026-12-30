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

package appraisal

import (
	"bytes"
	"crypto"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// TestEventLogExcluded_ResetRegister10StaysInTheReplay: a quote that shows
// register 10 at its reset value proves nothing extended it, so the
// firmware event log's replay keeps judging it even when the host names it
// a launch register: a firmware log that records an extension of it is
// then a contradiction no launch-register exclusion hides.
func TestEventLogExcluded_ResetRegister10StaysInTheReplay(t *testing.T) {
	launch := []uint32{evidence.IMAPCR, 16}
	for name, j := range map[string]judgedRegisters{
		"no list":         {imaAtReset: true},
		"unanchored list": {imaList: true, imaAtReset: true},
	} {
		t.Run(name, func(t *testing.T) {
			got := j.eventLogExcluded(launch)
			if slices.Contains(got, evidence.IMAPCR) || !slices.Contains(got, 16) {
				t.Fatalf("eventLogExcluded(%v) = %v, want 16 only", launch, got)
			}
			if !slices.Equal(launch, []uint32{evidence.IMAPCR, 16}) {
				t.Fatalf("launch registers changed to %v", launch)
			}
		})
	}
	// An extended register 10 beside a list stays out of the replay.
	if got := (judgedRegisters{imaList: true}).eventLogExcluded([]uint32{16}); !slices.Contains(got, evidence.IMAPCR) {
		t.Fatalf("eventLogExcluded = %v, want register 10 excluded", got)
	}
}

// imaFirmwareLog is a firmware log in bank hash that extends registers 0
// and 10, and the values its replay produces.
func imaFirmwareLog(hash crypto.Hash) ([]byte, map[uint32][]byte) {
	return appraisaltest.BootEventLogBank(hash, []appraisaltest.LogEvent{
		{PCR: 0, Digest: bytes.Repeat([]byte{1}, hash.Size())},
		{PCR: evidence.IMAPCR, Digest: bytes.Repeat([]byte{2}, hash.Size())},
	})
}

// A firmware log that records register 10 only in another bank than the
// quoted one does not contradict a judged IMA list: the check is the
// replay's own absent outcome for a log without the quoted bank, never a
// cryptographic failure.
func TestAppraiseEventLog_Register10InAnotherBankIsNotAContradiction(t *testing.T) {
	log, _ := imaFirmwareLog(crypto.SHA384)
	quote := &evidence.Quote{Bank: tpm2.TPMAlgSHA256}
	proven := map[int][]byte{0: bytes.Repeat([]byte{3}, 32), evidence.IMAPCR: bytes.Repeat([]byte{4}, 32)}
	check, replay := appraiseEventLog(log, quote, proven, []uint32{evidence.IMAPCR}, true, false)
	if check.Outcome != AppraisalAbsent || replay != nil {
		t.Fatalf("check = %+v, want absent: the log carries no SHA-256 digests", check)
	}
	if strings.Contains(check.Reason, "register 10") {
		t.Fatalf("check reason %q blames register 10", check.Reason)
	}

	// In the quoted bank the same log is the contradiction it was.
	log, _ = imaFirmwareLog(crypto.SHA256)
	if check, _ := appraiseEventLog(log, quote, proven, []uint32{evidence.IMAPCR}, true, false); check.Outcome != AppraisalForged {
		t.Fatalf("check in the quoted bank = %+v, want forged", check)
	}
}

// A quote that does not select register 10 leaves the firmware log's
// history of it out of every verdict: an unanchored IMA list beside it
// does not turn a replay that passes into a gap.
func TestAppraiseEventLog_UnquotedRegister10LeavesNoGap(t *testing.T) {
	log, values := imaFirmwareLog(crypto.SHA256)
	quote := &evidence.Quote{Bank: tpm2.TPMAlgSHA256, Selected: []int{0}}
	proven := map[int][]byte{0: values[0]}
	check, replay := appraiseEventLog(log, quote, proven, []uint32{evidence.IMAPCR}, false, true)
	if check.Outcome != AppraisalPass || replay == nil {
		t.Fatalf("check = %+v, want pass", check)
	}

	// With register 10 quoted at a value the log does not reach, the
	// gap stands.
	quote.Selected = []int{0, evidence.IMAPCR}
	proven[evidence.IMAPCR] = bytes.Repeat([]byte{5}, 32)
	if check, _ := appraiseEventLog(log, quote, proven, []uint32{evidence.IMAPCR}, false, true); check.Outcome != AppraisalAbsent {
		t.Fatalf("check with register 10 quoted = %+v, want absent", check)
	}
}

// A folder signed beside the register values of two platforms may have
// been signed for the operating system of only one of them: the Verifier
// cannot tell which platform the attester is, so the os file policy is not
// evaluated, and register 10 stays in the fixed comparison.
func TestOSFilePolicy_TwoPlatformsLeaveItUnevaluated(t *testing.T) {
	osLayer := refvalue.LayerOS
	platform := func(model string) refvalue.ReferenceValue {
		return refvalue.ReferenceValue{
			Environment:  refvalue.Environment{ClassID: model, ClassIDType: "oid", Vendor: "Vendor", Model: model},
			Measurements: []refvalue.Measurement{{Key: refvalue.MeasurementKey{Kind: refvalue.KeyKindUint, Uint: 0}, Digests: []refvalue.Digest{{Algorithm: 1, Value: make([]byte, 32)}}}},
		}
	}
	m := &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{
		platform("A"),
		{
			Environment:  refvalue.Environment{ClassID: "os-a", ClassIDType: "oid", Vendor: "Vendor", Model: "OS A", Layer: &osLayer},
			Measurements: []refvalue.Measurement{{Key: refvalue.MeasurementKey{Kind: refvalue.KeyKindPath, String: "/opt/"}}},
		},
	}}
	if files, folders, why := osFilePolicy(m); why != "" || len(files) != 0 || len(folders) != 1 {
		t.Fatalf("one platform: files = %v, folders = %v, why = %q, want the folder", files, folders, why)
	}
	if !hasOSFilePolicy(m) {
		t.Fatal("one platform: no os file policy")
	}
	m.ReferenceValues = append(m.ReferenceValues, platform("B"))
	files, folders, why := osFilePolicy(m)
	if files != nil || folders != nil || !strings.HasPrefix(why, "not evaluated: ") || !strings.Contains(why, "platform") {
		t.Fatalf("two platforms: files = %v, folders = %v, why = %q, want not evaluated", files, folders, why)
	}
	if hasOSFilePolicy(m) {
		t.Fatal("two platforms: the os file policy replaces register 10")
	}

	// Signed buffers alone are bound to the platform in the same way.
	m.ReferenceValues[1].Measurements = []refvalue.Measurement{{
		Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindPath, String: "kexec-cmdline"},
		Digests: []refvalue.Digest{{Algorithm: 1, Value: make([]byte, 32)}},
	}}
	if files, _, why := osFilePolicy(m); files != nil || !strings.Contains(why, "platform") {
		t.Fatalf("two platforms, buffers alone: files = %v, why = %q, want not evaluated", files, why)
	}
	m.ReferenceValues = m.ReferenceValues[:2]
	if files, _, why := osFilePolicy(m); len(files) != 1 || why != reasonNoFilePolicy {
		t.Fatalf("one platform, buffers alone: files = %v, why = %q, want the buffer and no file policy", files, why)
	}
}

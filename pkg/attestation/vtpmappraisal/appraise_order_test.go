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

package vtpmappraisal

import "testing"

// TestAppraise_StepsInApprovedOrder drives the checks in the order of the
// row's plan (docs/plans/3089.md, "Order of checks"): for each step, the
// evidence fails that step and every step after it, and the appraisal
// reports the earliest step's refusal. A reordered check reports a later
// step's error and fails the test.
func TestAppraise_StepsInApprovedOrder(t *testing.T) {
	steps := []struct {
		name string
		fail func(w *world)
		want error
	}{
		{"1 host result", func(w *world) { w.record.Verified = false }, ErrHostNotVerified},
		{"2 vTPM EK", func(w *world) {
			w.setVTPMEK(w.intermediate, w.ev.VTPMEKCertificate.Subject.CommonName, false)
		}, ErrVTPMEKNotVirtual},
		{"3 vTPM AK", func(w *world) { w.ev.VTPMAKCertificate = nil }, ErrVTPMAKMissing},
		{"4 binding quote", func(w *world) { w.ev.Binding = nil }, ErrBindingQuoteMissing},
		{"5 VM quote", func(w *world) { w.ev.ReferenceValues = "not-stored" }, ErrReferenceValuesMissing},
		{"5 generation", func(w *world) { w.app.Generations = nil }, ErrGenerationSourceMissing},
	}
	for i, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			w := newWorld(t)
			for _, later := range steps[i:] {
				later.fail(w)
			}
			w.refused(step.want)
		})
	}
}

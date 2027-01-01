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

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// The appraisal of the VM's quote is kept as a result of its own, so it runs
// only after the host's binding quote passed: a composed appraisal refused at
// the binding quote leaves no result of the VM's attestation key.
func TestAppraise_NoVMResultBeforeTheBindingQuote(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(w *world)
		want   error
	}{
		"bound": {change: func(*world) {}},
		"bound by another host's key": {
			change: func(w *world) { w.ev.Binding = w.bindingBy(w.otherHostAK) },
			want:   ErrBindingQuoteRefused,
		},
		"bound by the virtual TPM itself": {
			change: func(w *world) { w.ev.Binding = w.bindingBy(w.vtpmAK) },
			want:   ErrBindingQuoteRefused,
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			store := appraisaltest.NewMemoryStore()
			kept, err := appraisal.NewResults(store)
			if err != nil {
				t.Fatal(err)
			}
			appraisal.WithResults(kept)(w.quotes)
			tc.change(w)

			if _, err := w.appraise(); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			records, err := store.Scan(w.ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			if tc.want != nil {
				if len(records) != 0 {
					t.Errorf("%d results kept before the binding quote was accepted: %q", len(records), records)
				}
				return
			}
			latest, found, err := kept.Latest(w.ctx, testTenant, w.vtpmAK.Certificate.Raw)
			if err != nil || !found || !latest.Result.Verified {
				t.Errorf("result of the bound VM quote: found %v, %v, %+v, want a verified one", found, err, latest)
			}
		})
	}
}

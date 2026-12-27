// Copyright (c) 2026 Jeremy Hahn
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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// The refusals of steps 1, 3 and 5 that no other test drives: each
// typed error of the package has a negative test (#3263).

// Step 1: a stored host result whose quote check did not pass refuses
// the appraisal, though its AK, event log and boot checks passed.
func TestAppraise_HostResultWithoutQuoteCheckRefused(t *testing.T) {
	w := newWorld(t)
	w.record.Checks = passing(appraisal.AppraisalCheckAKCertificate, appraisal.AppraisalCheckEventLog, appraisal.AppraisalCheckBaseline)
	w.refused(ErrHostQuoteCheckMissing)
}

// Step 1: without the host EK certificate the host AK cannot be tied to
// an endorsed TPM, so the appraisal is refused.
func TestAppraise_NoHostEKRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.HostEKCertificate = nil
	w.refused(ErrHostEKMissing)
}

// Step 3: a vTPM AK certificate, with the virtual policy and naming the
// vTPM EK, that an authority outside the tenant's AK anchors issued is
// refused.
func TestAppraise_VTPMAKFromUnanchoredIssuerRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.VTPMAKCertificate = akCert(t, w.otherIssuer, &w.vtpmAK.Key.PublicKey, w.ev.VTPMEKCertificate, true)
	w.refused(ErrVTPMAKRefused)
}

// Step 5: the VM quote is refused when it is missing, signed by a key
// other than the vTPM AK, over another nonce, or names a negative
// register.
func TestAppraise_VMQuoteRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		quote func(w *world) *Quote
	}{
		{"missing", func(*world) *Quote { return nil }},
		{"signed by another key", func(w *world) *Quote {
			return pcrMap(w.t, w.otherHostAK, w.ev.Nonce, appraisaltest.PCRValues(0, 4, 7))
		}},
		{"over another nonce", func(w *world) *Quote {
			nonce := append([]byte(nil), w.ev.Nonce...)
			nonce[0] ^= 0xff
			return pcrMap(w.t, w.vtpmAK, nonce, appraisaltest.PCRValues(0, 4, 7))
		}},
		{"negative register", func(w *world) *Quote {
			q := pcrMap(w.t, w.vtpmAK, w.ev.Nonce, appraisaltest.PCRValues(0, 4, 7))
			q.PCRs[-1] = q.PCRs[0]
			return q
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.ev.Quote = tc.quote(w)
			w.refused(ErrVMQuoteRefused)
		})
	}
}

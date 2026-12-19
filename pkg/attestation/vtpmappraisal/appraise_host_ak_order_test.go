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

// The host AK path is part of step 1: a host AK that no longer chains to
// the AK anchors refuses the appraisal before any certificate of the guest
// is read, so a missing vTPM EK certificate is not what it reports.
func TestAppraise_HostAKCheckedBeforeVTPMEK(t *testing.T) {
	w := newWorld(t)
	w.hostAKUnder(newAuthority(t, "host AK intermediate", w.akCA))
	w.ev.VTPMEKCertificate = nil
	w.refused(ErrHostAKRefused)
}

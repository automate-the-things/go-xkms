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
	"encoding/base64"
	"encoding/json"
	"testing"
)

// storedLayer is a compact JWS of one layer result with status, as the
// host's appraisal kept it.
func storedLayer(t *testing.T, id, layer, status string) string {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"jti": id, "layer": layer, "status": status})
	if err != nil {
		t.Fatalf("payload: %v", err)
	}
	return "eyJhbGciOiJFUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
}

// The vm result is never above the verdict the host's appraisal signed and
// kept: a host result whose stored layers include a warning roots no
// affirming vm layer, though its checks read again would affirm.
func TestAppraise_StoredHostVerdictCapsTheVMTier(t *testing.T) {
	w := newWorld(t)
	w.record.Results = []string{
		storedLayer(t, w.record.ID+".hardware", "hardware", "affirming"),
		storedLayer(t, w.record.ID+".boot", "boot", "warning"),
	}
	w.refused(ErrHostNotAffirming)
}

// A stored host verdict of affirming layers admits the vm appraisal.
func TestAppraise_StoredAffirmingHostVerdictAdmitted(t *testing.T) {
	w := newWorld(t)
	w.record.Results = []string{
		storedLayer(t, w.record.ID+".hardware", "hardware", "affirming"),
		storedLayer(t, w.record.ID+".boot", "boot", "affirming"),
	}
	if _, err := w.appraise(); err != nil {
		t.Fatalf("appraise: %v", err)
	}
}

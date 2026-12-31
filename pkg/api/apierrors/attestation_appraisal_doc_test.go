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

package apierrors

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// attestationAppraisalDocSentinels names each entry of
// AttestationAppraisalSentinelClasses as docs/attestation-verifier/api.md
// writes it, in table order.
var attestationAppraisalDocSentinels = []string{
	"`xkms.ErrNotConfigured`",
	"`auth.ErrUnauthenticated`",
	"`qrdbsdk.PermissionDeniedError`",
	"`ErrNilRequest`",
	"`ErrInvalidName`",
	"`ErrInvalidTenant`",
	"`ErrInvalidRepository`",
	"`ErrEndorsementInvalid`",
	"`ErrReferenceValuesRejected`",
	"`ErrInvalidAKIntermediate`",
	"`ErrEvidenceRefused`",
	"`format.ErrUnknownFormat`",
	"`ErrRecordNotFound`",
	"`ErrStoreUnavailable`",
	"`xkms.ErrKeyNotFound`",
}

// TestAttestationAppraisalDocNamesEverySentinel keeps the appraisal error
// table of docs/attestation-verifier/api.md in step with the code: each
// sentinel the shared table classifies is named there.
func TestAttestationAppraisalDocNamesEverySentinel(t *testing.T) {
	require.Len(t, attestationAppraisalDocSentinels, len(AttestationAppraisalSentinelClasses),
		"a sentinel was added to AttestationAppraisalSentinelClasses: name it here and in docs/attestation-verifier/api.md")
	doc, err := os.ReadFile("../../../docs/attestation-verifier/api.md")
	require.NoError(t, err)
	text := string(doc)
	for _, name := range attestationAppraisalDocSentinels {
		assert.True(t, strings.Contains(text, name), "api.md does not name %s", name)
	}
	// The doc must not show a configuration key the server does not read.
	assert.False(t, strings.Contains(text, "android_applications"), "api.md shows attestation.android_applications, which no config reads")
}

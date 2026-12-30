// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package appraisal

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// TestAppraise_TPMEvidenceMustBeRegistered proves an Appraiser asks its
// format registry before it appraises a quote: endorsements stored while the
// TPM format was registered vouch for nothing once it is taken out, for a
// quote request and for a host's evidence. The launch log, a format of the
// same class, does not stand in for it.
func TestAppraise_TPMEvidenceMustBeRegistered(t *testing.T) {
	tpm := format.Entry{
		Name: "tpm", Class: PlatformClassTPM, RootPurposes: []string{string(EndorsementAKRoot)},
		Claims: map[string]claims.Class{"key_origin": claims.ClassVerified},
	}
	for name, tt := range map[string]struct {
		entries []format.Entry
		refused bool
	}{
		"registered":       {entries: []format.Entry{tpm, LaunchLogEntry()}},
		"taken out":        {entries: []format.Entry{LaunchLogEntry()}, refused: true},
		"no format at all": {refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newVerifierWorld(t)
			w.endorse(t) // the store is filled by an Appraiser of the shipped formats

			reg := format.NewRegistry()
			for _, entry := range tt.entries {
				require.NoError(t, reg.Register(entry))
			}
			app, err := NewAppraiser(w.app.store, WithFormats(reg))
			require.NoError(t, err)

			result, err := app.AppraiseQuote(w.ctx, w.tenant, w.quoteRequest(t))
			host, hostErr := app.AppraiseHost(w.ctx, w.tenant, w.hostEvidence(t, w.pcrs, "golden"))
			if !tt.refused {
				require.NoError(t, err)
				assert.True(t, result.Verified)
				require.NoError(t, hostErr)
				assert.True(t, host.Verified)
				return
			}
			assert.Nil(t, result)
			assert.Nil(t, host)
			for _, err := range []error{err, hostErr} {
				require.ErrorIs(t, err, ErrEvidenceRefused)
				require.ErrorIs(t, err, format.ErrUnknownFormat)
				var refused *EvidenceRefusedError
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, AppraisalCheckQuote, refused.Check)
			}
		})
	}
}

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

package appraisal

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With a format registry, ak-root, ek-root and android-root are endorsement
// kinds because an entry names them; reference-signer stays; a kind no entry
// names is refused by its name.
func TestEndorsementKinds_ComeFromTheRegistry(t *testing.T) {
	reg, err := format.NewRegistry(format.Entry{Name: "tpm", Class: "tpm", RootPurposes: []string{"ak-root"}})
	require.NoError(t, err)
	kinds := kindsOf(reg)
	assert.Equal(t, map[EndorsementKind]bool{
		EndorsementReferenceSigner: true,
		EndorsementAKRoot:          true,
	}, kinds)

	_, _, err = canonicalEndorsementOf(kinds, &PutEndorsementRequest{Name: "r", Kind: EndorsementAndroidRoot, CertificatePEM: []byte("x")})
	var androidInvalid *EndorsementInvalidError
	require.ErrorAs(t, err, &androidInvalid, "android-root is a kind only when a registered format names it")
	assert.Contains(t, androidInvalid.Reason, `"android-root"`)

	_, _, err = canonicalEndorsementOf(kinds, &PutEndorsementRequest{Name: "r", Kind: EndorsementEKRoot, CertificatePEM: []byte("x")})
	var invalid *EndorsementInvalidError
	require.ErrorAs(t, err, &invalid)
	assert.Contains(t, invalid.Reason, `"ek-root"`)

	full, err := format.NewRegistry(
		format.Entry{Name: "tpm", Class: "tpm", RootPurposes: []string{"ak-root", "ek-root"}},
		format.Entry{Name: "android-key-attestation", Class: "trustzone", RootPurposes: []string{"android-root"}},
	)
	require.NoError(t, err)
	assert.Equal(t, endorsementKinds, kindsOf(full), "the registered formats keep every stored kind")
}

// The appraiser reads its format registry when an endorsement arrives, not
// when it was built: a format registered later makes its root purpose an
// endorsement kind at once.
func TestEndorsementKinds_FollowTheRegistryLive(t *testing.T) {
	w := newVerifierWorld(t)
	reg, err := format.NewRegistry(format.Entry{Name: "tpm", Class: "tpm", RootPurposes: []string{"ak-root"}})
	require.NoError(t, err)
	app, err := NewAppraiser(w.app.store, WithFormats(reg))
	require.NoError(t, err)

	req := &PutEndorsementRequest{Name: "test-ca", Kind: "test-root", CertificatePEM: w.akCA.CertificatePEM()}
	_, err = app.PutEndorsement(w.ctx, w.tenant, req)
	var invalid *EndorsementInvalidError
	require.ErrorAs(t, err, &invalid)

	require.NoError(t, reg.Register(format.Entry{Name: "test-format", Class: "test", RootPurposes: []string{"test-root"}}))
	_, err = app.PutEndorsement(w.ctx, w.tenant, req)
	require.NoError(t, err)
}

// An ak-root stored before the configured registry dropped every format that
// names ak-root anchors no attestation key: the quote's AK certificate check
// is absent, never passed.
func TestAppraiseQuote_AKRootTheRegistryExcludesAnchorsNothing(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	reg, err := format.NewRegistry(format.Entry{Name: "dice", Class: "trustzone"})
	require.NoError(t, err)
	w.app, err = NewAppraiser(w.app.store, WithFormats(reg))
	require.NoError(t, err)

	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	assert.False(t, result.Verified, "a quote chained to an ak-root no registered format takes verified")
	assert.Equal(t, AppraisalAbsent, outcomeOf(result, AppraisalCheckAKCertificate))

	require.NoError(t, reg.Register(format.Entry{Name: "tpm", Class: "tpm", RootPurposes: []string{"ak-root"}}))
	result = w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	assert.Equal(t, AppraisalPass, outcomeOf(result, AppraisalCheckAKCertificate), "a format naming ak-root again takes the stored root")
}

// Listing by a kind the appraiser does not take is refused by the kind's
// name, not answered with an empty list.
func TestListEndorsements_UnknownKindIsRefusedByName(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	_, err := w.app.ListEndorsements(w.ctx, w.tenant, &ListEndorsementsRequest{Kind: "no-such-kind"})
	var invalid *EndorsementInvalidError
	require.ErrorAs(t, err, &invalid)
	assert.Contains(t, invalid.Reason, `"no-such-kind"`)

	reg, err := format.NewRegistry(format.Entry{Name: "dice", Class: "trustzone"})
	require.NoError(t, err)
	app, err := NewAppraiser(w.app.store, WithFormats(reg))
	require.NoError(t, err)
	_, err = app.ListEndorsements(w.ctx, w.tenant, &ListEndorsementsRequest{Kind: EndorsementAKRoot})
	require.ErrorAs(t, err, &invalid, "ak-root is no kind while no registered format names it")
	assert.Contains(t, invalid.Reason, `"ak-root"`)

	listed, err := w.app.ListEndorsements(w.ctx, w.tenant, &ListEndorsementsRequest{Kind: EndorsementAKRoot})
	require.NoError(t, err)
	assert.Len(t, listed.Endorsements, 1)
}

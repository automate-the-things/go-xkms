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
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// TestEndorsementKinds_ComeFromTheFormatRegistry pins plan 2819 slice 1: an
// Appraiser given a format registry stores endorsements of the root purposes
// its entries declare, beside reference-signer, and refuses a kind no entry
// declares; a format registered after the Appraiser was built adds its kind.
func TestEndorsementKinds_ComeFromTheFormatRegistry(t *testing.T) {
	reg := format.NewRegistry()
	require.NoError(t, reg.Register(LaunchLogEntry())) // ak-root, ek-root
	store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(newFaultKV())})
	require.NoError(t, err)
	app, err := NewAppraiser(store, WithFormats(reg))
	require.NoError(t, err)

	ca, err := appraisaltest.NewAuthority("device root")
	require.NoError(t, err)
	put := func(kind EndorsementKind) error {
		_, err := app.PutEndorsement(t.Context(), "acme", &PutEndorsementRequest{Name: "root", Kind: kind, CertificatePEM: ca.CertificatePEM()})
		return err
	}

	for _, kind := range []EndorsementKind{EndorsementReferenceSigner, EndorsementAKRoot, EndorsementEKRoot} {
		assert.NoError(t, put(kind), kind)
	}

	// No registered format declares android-root or a new purpose.
	for _, kind := range []EndorsementKind{EndorsementAndroidRoot, "test-root"} {
		err := put(kind)
		require.ErrorIs(t, err, ErrEndorsementInvalid, kind)
		assert.Contains(t, err.Error(), "reference-signer, ak-root, ek-root")
	}

	// A format registered at run time adds its root purpose, and a root
	// purpose is a CA certificate, never a pinned key.
	require.NoError(t, reg.Register(format.Entry{
		Name: "test-tee", Class: "test-tee", RootPurposes: []string{"test-root"},
		Claims: map[string]claims.Class{"key_origin": claims.ClassVerified},
	}))
	require.NoError(t, put("test-root"))
	pub, err := ca.PublicKeyPEM()
	require.NoError(t, err)
	_, err = app.PutEndorsement(t.Context(), "acme", &PutEndorsementRequest{Name: "key", Kind: "test-root", PublicKeyPEM: pub})
	require.ErrorIs(t, err, ErrEndorsementInvalid)
	assert.Contains(t, err.Error(), "CA certificate")
}

// An Appraiser given no format registry stores the shipped formats' root
// purposes, and one given a nil registry is refused rather than read as
// the shipped formats.
func TestEndorsementKinds_WithoutARegistry(t *testing.T) {
	store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(newFaultKV())})
	require.NoError(t, err)
	app, err := NewAppraiser(store)
	require.NoError(t, err)
	assert.Equal(t, []EndorsementKind{EndorsementAKRoot, EndorsementAndroidRoot, EndorsementEKRoot}, app.rootKinds())

	_, err = NewAppraiser(store, WithFormats(nil))
	var cfg *ConfigError
	require.ErrorAs(t, err, &cfg)
	assert.Equal(t, "formats", cfg.Field)
}

// reopen returns an Appraiser over w's store that reads formats.
func (w *verifierWorld) reopen(t *testing.T, formats *format.Registry) *Appraiser {
	t.Helper()
	store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(w.kv)})
	require.NoError(t, err)
	app, err := NewAppraiser(store, WithFormats(formats))
	require.NoError(t, err)
	return app
}

// formatsAnchoring returns a registry of one evidence format whose evidence
// chains to endorsements of purposes, without LaunchLogFormat.
func formatsAnchoring(t *testing.T, purposes ...string) *format.Registry {
	t.Helper()
	reg := format.NewRegistry()
	require.NoError(t, reg.Register(format.Entry{
		Name: "test-tpm", Class: PlatformClassTPM, RootPurposes: purposes,
		Claims: map[string]claims.Class{"key_origin": claims.ClassVerified},
	}))
	return reg
}

// The registry decides when evidence is judged, not only when an endorsement
// is stored: a store populated under the shipped formats and reopened with an
// empty registry verifies no TPM quote.
func TestAppraiser_StoredRootNeedsARegisteredFormat(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	nonce := []byte("registry-nonce")
	require.True(t, w.appraise(t, w.pcrs, nonce, nonce).Verified, "the shipped formats")

	w.app = w.reopen(t, formatsAnchoring(t, string(EndorsementAKRoot)))
	require.True(t, w.appraise(t, w.pcrs, nonce, nonce).Verified, "a format anchored in ak-root")

	w.app = w.reopen(t, format.NewRegistry())
	result := w.appraise(t, w.pcrs, nonce, nonce)
	assert.False(t, result.Verified)
	assert.Equal(t, AppraisalAbsent, outcomeOf(result, AppraisalCheckAKCertificate))
	assert.Empty(t, result.RootClass)
}

// A stored ek-root endorsement classes the platform root only while a
// registered format anchors in one.
func TestAppraiser_StoredEKRootNeedsARegisteredFormat(t *testing.T) {
	w := newRootClassWorld(t)
	ek := issueEK(t, w.manufacturer, false)
	w.akNamingEK(t, ek, false)
	require.Equal(t, claims.RootHardwareRooted, w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))))

	w.app = w.reopen(t, formatsAnchoring(t, string(EndorsementAKRoot), string(EndorsementEKRoot)))
	assert.Equal(t, claims.RootHardwareRooted, w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))))

	w.app = w.reopen(t, formatsAnchoring(t, string(EndorsementAKRoot)))
	assert.Empty(t, w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))))
}

// A launch log is judged only while its format is registered. One that is not
// passes no check, is not taken as proof of the launches it lists, and leaves
// the launch register to the event log's replay.
func TestAppraiser_LaunchLogNeedsItsFormat(t *testing.T) {
	w := newHostWorld(t)
	log, launched := realLaunchLog(t)
	bootLog, boot := appraisaltest.BootEventLog([]appraisaltest.LogEvent{
		{PCR: 0, Digest: bytes.Repeat([]byte{0x01}, sha256.Size)},
	})
	pcrs := map[uint32][]byte{0: boot[0], 16: launched}
	w.putReferenceValues(t, "launch-one", pcrs)
	ev := w.hostEvidence(t, pcrs, "launch-one")
	ev.PCRBank, ev.LaunchPCRs, ev.LaunchLog = "sha256", []uint32{16}, log
	ev.EventLog = bootLog
	req := launchQuoteRequest(ev, log)
	req.EventLog = bootLog

	reg := format.NewRegistry()
	require.NoError(t, reg.Register(LaunchLogEntry()))
	w.app = w.reopen(t, reg)
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	require.NoError(t, err)
	require.Equal(t, AppraisalPass, launchLogCheck(t, result.Checks).Outcome)
	require.Equal(t, AppraisalPass, outcomeOf(result, AppraisalCheckEventLog))
	host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
	require.NoError(t, err)
	require.Nil(t, failureOf(host, AppraisalCheckEventLog))

	w.app = w.reopen(t, formatsAnchoring(t, string(EndorsementAKRoot)))
	result, err = w.app.AppraiseQuote(w.ctx, w.tenant, req)
	require.NoError(t, err)
	assert.False(t, result.Verified)
	check := launchLogCheck(t, result.Checks)
	assert.Equal(t, AppraisalAbsent, check.Outcome)
	assert.Contains(t, check.Reason, string(LaunchLogFormat))
	assert.Equal(t, AppraisalForged, outcomeOf(result, AppraisalCheckEventLog))

	host, err = w.app.AppraiseHost(w.ctx, w.tenant, ev)
	require.NoError(t, err)
	assert.False(t, host.Verified)
	assert.Empty(t, host.LaunchEntries)
	assert.NotNil(t, failureOf(host, AppraisalCheckEventLog))
}

// reference-signer is the kind of the key that signs reference values, never
// a format's root purpose: no format can take it, so a pinned public key of
// that kind is stored whatever is registered.
func TestEndorsementKinds_ReferenceSignerIsNoRootPurpose(t *testing.T) {
	reg := formatsAnchoring(t, string(EndorsementAKRoot))
	require.ErrorIs(t, reg.Register(format.Entry{
		Name: "test-tee", Class: "test-tee", RootPurposes: []string{string(EndorsementReferenceSigner)},
		Claims: map[string]claims.Class{"key_origin": claims.ClassVerified},
	}), format.ErrInvalidEntry)

	w := newVerifierWorld(t)
	w.app = w.reopen(t, reg)
	pub, err := w.rvCA.PublicKeyPEM()
	require.NoError(t, err)
	_, err = w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "signer", Kind: EndorsementReferenceSigner, PublicKeyPEM: pub})
	require.NoError(t, err)
}

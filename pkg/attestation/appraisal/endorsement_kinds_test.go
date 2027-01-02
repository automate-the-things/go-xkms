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
	"context"
	"crypto/sha256"
	"errors"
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
	require.NoError(t, reg.Register(quoteEntry("test-tpm", purposes...)))
	return reg
}

// quoteEntry is a format that carries TPM quotes, which its verifier says of
// it, anchored in endorsements of purposes.
func quoteEntry(name format.Name, purposes ...string) format.Entry {
	return format.Entry{
		Name: name, Class: PlatformClassTPM, RootPurposes: purposes,
		Claims: map[string]claims.Class{"key_origin": claims.ClassVerified},
		Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
			return nil, errors.New("the fixture appraises nothing")
		}),
	}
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

	// A TPM format that does not anchor in ak-root still judges the quote.
	w.app = w.reopen(t, formatsAnchoring(t, string(EndorsementEKRoot)))
	result := w.appraise(t, w.pcrs, nonce, nonce)
	assert.False(t, result.Verified)
	assert.Equal(t, AppraisalAbsent, outcomeOf(result, AppraisalCheckAKCertificate))
	assert.Empty(t, result.RootClass)

	w.app = w.reopen(t, format.NewRegistry())
	refuseTPMClass(t, w, w.quoteRequest(t))
}

// refuseTPMClass requires that the world's Appraiser refuses req because no
// TPM format is registered, and that it signs, keeps and records nothing.
func refuseTPMClass(t *testing.T, w *verifierWorld, req *AppraiseQuoteRequest) {
	t.Helper()
	issuer := &fakeResultIssuer{}
	kept, err := NewResults(appraisaltest.NewMemoryStore())
	require.NoError(t, err)
	WithResultIssuer(issuer)(w.app)
	WithResults(kept)(w.app)

	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	var refusal *format.Error
	require.ErrorAs(t, err, &refusal)
	require.ErrorIs(t, err, format.ErrUnknownFormat)
	assert.Equal(t, format.Name(PlatformClassTPM), refusal.Format)
	assert.Nil(t, result)
	assert.Nil(t, issuer.seen, "a refused quote is not signed")
	records, err := kept.List(w.ctx, w.tenant)
	require.NoError(t, err)
	assert.Empty(t, records, "a refused quote is not recorded")
}

// A build whose format registry holds no TPM format appraises no TPM quote.
// The refusal does not depend on what the request carries, and it comes after
// the refusals of an unusable request.
func TestAppraiser_NoTPMFormatRefusesEveryQuote(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	formats := format.NewRegistry()
	w.app = w.reopen(t, formats)

	t.Run("without an AK certificate", func(t *testing.T) {
		req := w.quoteRequest(t)
		req.AKCertificatePEM = nil
		refuseTPMClass(t, w, req)
	})
	t.Run("without reference values", func(t *testing.T) {
		req := w.quoteRequest(t)
		req.ReferenceValues = ""
		refuseTPMClass(t, w, req)
	})
	t.Run("host evidence", func(t *testing.T) {
		req := w.quoteRequest(t)
		_, err := w.app.AppraiseHost(w.ctx, w.tenant, &HostEvidence{
			AKCertificate: w.ak.Certificate, Quoted: req.Quote, Signature: req.Signature,
			Nonce: req.Nonce, PCRs: req.PCRs, ReferenceValues: req.ReferenceValues,
		})
		var refusal *format.Error
		require.ErrorAs(t, err, &refusal)
	})
	t.Run("an unusable request first", func(t *testing.T) {
		_, err := w.app.AppraiseQuote(w.ctx, w.tenant, nil)
		require.ErrorIs(t, err, ErrNilRequest)
	})
	// The launch log is of the TPM class and declares ak-root and ek-root, but
	// it is a log: it carries no quote, so alone it admits none.
	t.Run("with the launch log alone", func(t *testing.T) {
		logOnly := format.NewRegistry()
		require.NoError(t, logOnly.Register(LaunchLogEntry()))
		w.app = w.reopen(t, logOnly)
		refuseTPMClass(t, w, w.quoteRequest(t))
	})
	t.Run("a format registered later is used", func(t *testing.T) {
		w.app = w.reopen(t, formats)
		require.NoError(t, formats.Register(quoteEntry("test-tpm", string(EndorsementAKRoot))))
		assert.True(t, w.appraise(t, w.pcrs, []byte("later"), []byte("later")).Verified)
	})
}

// With a TPM format registered and no stored ak-root, the quote keeps its
// ordinary result: unverified, with the certificate check absent.
func TestAppraiser_TPMFormatWithoutAStoredRootKeepsTheResult(t *testing.T) {
	w := newVerifierWorld(t)
	w.app = w.reopen(t, formatsAnchoring(t, string(EndorsementAKRoot)))
	req := w.quoteRequest(t)
	req.ReferenceValues = ""
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	require.NoError(t, err)
	assert.False(t, result.Verified)
	assert.Equal(t, AppraisalAbsent, outcomeOf(result, AppraisalCheckAKCertificate))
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

// Only a format of TPM evidence lets a TPM quote chain to a stored root. One of
// another class that declares the same root purposes does not, for the
// attestation key (ak-root) and for the endorsement key (ek-root) alike.
func TestAppraiser_AnotherClassAnchorsNoTPMQuote(t *testing.T) {
	otherClass := func(purposes ...string) format.Entry {
		return format.Entry{
			Name: "tpm-like-tee", Class: "test-tee", RootPurposes: purposes,
			Claims: map[string]claims.Class{"key_origin": claims.ClassVerified},
		}
	}

	t.Run("ak-root", func(t *testing.T) {
		w := newVerifierWorld(t)
		w.endorse(t)
		nonce := []byte("class-nonce")
		formats := format.NewRegistry()
		require.NoError(t, formats.Register(otherClass(string(EndorsementAKRoot), string(EndorsementEKRoot))))
		w.app = w.reopen(t, formats)
		refuseTPMClass(t, w, w.quoteRequest(t))

		// The TPM format beside it is what anchors the quote.
		w.app = w.reopen(t, formats)
		require.NoError(t, formats.Register(quoteEntry("test-tpm", string(EndorsementAKRoot))))
		assert.True(t, w.appraise(t, w.pcrs, nonce, nonce).Verified)
	})

	t.Run("ek-root", func(t *testing.T) {
		w := newRootClassWorld(t)
		ek := issueEK(t, w.manufacturer, false)
		w.akNamingEK(t, ek, false)
		formats := formatsAnchoring(t, string(EndorsementAKRoot))
		require.NoError(t, formats.Register(otherClass(string(EndorsementEKRoot))))
		w.app = w.reopen(t, formats)
		assert.Empty(t, w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))))

		// Nor does the launch log's ek-root: a log anchors no quote.
		require.NoError(t, formats.Register(LaunchLogEntry()))
		assert.Empty(t, w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))))

		require.NoError(t, formats.Register(quoteEntry("test-tpm-ek", string(EndorsementEKRoot))))
		assert.Equal(t, claims.RootHardwareRooted, w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))))
	})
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

	reg := formatsAnchoring(t, string(EndorsementAKRoot))
	require.NoError(t, reg.Register(LaunchLogEntry()))
	w.app = w.reopen(t, reg)
	WithLaunchRegisters(16)(w.app)
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	require.NoError(t, err)
	require.Equal(t, AppraisalPass, launchLogCheck(t, result.Checks).Outcome)
	require.Equal(t, AppraisalPass, outcomeOf(result, AppraisalCheckEventLog))
	host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
	require.NoError(t, err)
	require.Nil(t, failureOf(host, AppraisalCheckEventLog))

	w.app = w.reopen(t, formatsAnchoring(t, string(EndorsementAKRoot)))
	WithLaunchRegisters(16)(w.app)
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

// The coverage speaks only for a log the Appraiser read. A log that covers
// every launch since boot, on a configured launch register, proves none of
// them while its format is not registered: the result says so and is not
// silent, as it is without a log.
func TestAppraiser_UnregisteredLaunchLogCoversNothing(t *testing.T) {
	launch := workloadLaunch("01", "covered")
	policy := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: 15, MeasurementBank: "sha256", AllowUnsigned: "grant-dev"}
	launch.PCR, launch.AllowUnsigned, launch.PolicyDigest = 15, policy.AllowUnsigned, policy.Digest()
	launch.Measurement = LaunchMeasurementRecord(launch.ImageDigest, launch.ConfigDigest, launch.PolicyDigest, launch.TrustLabel)
	log := chainedLog(t, []MeasurementLogEntry{
		{Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 15, Bank: "sha256"}, launch,
	})
	event := sha256.Sum256(launch.Measurement)
	pcrs := map[uint32][]byte{15: appraisaltest.ExtendSHA256(make([]byte, sha256.Size), event[:])}

	registered := formatsAnchoring(t, string(EndorsementAKRoot))
	require.NoError(t, registered.Register(LaunchLogEntry()))
	for _, tc := range []struct {
		name         string
		formats      *format.Registry
		coverage     string
		launches     int
		launchLog    AppraisalOutcome
		reasonNaming string
	}{
		{"Registered", registered, LaunchCoverageSinceBoot, 1, AppraisalPass, "PCR 15"},
		{"Unregistered", formatsAnchoring(t, string(EndorsementAKRoot)), LaunchCoverageUnproven, 0, AppraisalAbsent, string(LaunchLogFormat)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newHostWorld(t)
			w.app = w.reopen(t, tc.formats)
			WithLaunchRegisters(15)(w.app)
			w.putReferenceValues(t, "launched", pcrs)
			ev := w.hostEvidence(t, pcrs, "launched")
			ev.PCRBank, ev.LaunchPCRs, ev.LaunchLog = "sha256", []uint32{15}, log

			req := launchQuoteRequest(ev, log)
			result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
			require.NoError(t, err)
			assert.Equal(t, tc.coverage, result.LaunchCoverage)
			assert.Len(t, result.LaunchEntries, tc.launches)
			assert.Len(t, result.PolicyExceptions, tc.launches)
			check := launchLogCheck(t, result.Checks)
			assert.Equal(t, tc.launchLog, check.Outcome)
			assert.Contains(t, check.Reason, tc.reasonNaming)

			host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
			require.NoError(t, err)
			assert.Equal(t, tc.coverage, host.LaunchCoverage)
			assert.Len(t, host.LaunchEntries, tc.launches)
			assert.Len(t, host.PolicyExceptions, tc.launches)

			// A PCR set no quote can carry ends the appraisal early, and the
			// submitted log is answered there too.
			req.PCRs = map[uint32][]byte{15: pcrs[15], 24: pcrs[15]}
			result, err = w.app.AppraiseQuote(w.ctx, w.tenant, req)
			require.NoError(t, err)
			assert.Equal(t, LaunchCoverageUnproven, result.LaunchCoverage)
			assert.Equal(t, AppraisalAbsent, launchLogCheck(t, result.Checks).Outcome)

			req.PCRs, req.LaunchLog = pcrs, nil
			result, err = w.app.AppraiseQuote(w.ctx, w.tenant, req)
			require.NoError(t, err)
			assert.Empty(t, result.LaunchCoverage, "no log was submitted")
		})
	}
}

// The registry is asked before a submitted log is walked: of a log whose
// format is not registered only the fact that it was submitted is kept, and
// no launch register is read off it or taken from the configuration.
func TestAppraiser_UnregisteredLaunchLogIsNotWalked(t *testing.T) {
	req := &AppraiseQuoteRequest{
		PCRs:      map[uint32][]byte{16: make([]byte, sha256.Size)},
		LaunchLog: []MeasurementLogEntry{{Kind: MeasurementLogLaunch, PCR: 16, Bank: "sha256"}},
	}
	w := newHostWorld(t)
	w.app = w.reopen(t, formatsAnchoring(t, string(EndorsementAKRoot)))
	WithLaunchRegisters(15)(w.app)
	host, refused := w.app.submittedLaunchLog(req)
	assert.Equal(t, &HostEvidence{launchLogSubmitted: true}, host)
	require.Len(t, refused, 1)
	assert.Equal(t, AppraisalAbsent, refused[0].Outcome)

	registered := formatsAnchoring(t, string(EndorsementAKRoot))
	require.NoError(t, registered.Register(LaunchLogEntry()))
	w.app = w.reopen(t, registered)
	host, refused = w.app.submittedLaunchLog(req)
	assert.Empty(t, refused)
	assert.Equal(t, []uint32{16}, host.LaunchPCRs)
	assert.Equal(t, req.LaunchLog, host.LaunchLog)

	for _, none := range []*AppraiseQuoteRequest{nil, {}} {
		host, refused = w.app.submittedLaunchLog(none)
		assert.Nil(t, host)
		assert.Empty(t, refused)
	}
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

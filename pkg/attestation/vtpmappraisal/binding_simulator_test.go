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

//go:build tpm_simulator

package vtpmappraisal

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	xkmstpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/tpm2test"
)

// simulatorBindingPCRs are the host registers a binding quote selects, in
// the SHA-256 bank.
var simulatorBindingPCRs = []uint{0, 7}

// openSimulatorTPM provisions a software TPM: the TPM simulator.
func openSimulatorTPM(t *testing.T) xkmstpm2.TrustedPlatformModule {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sim, err := xkmstpm2.OpenSimulator()
	if err != nil {
		t.Fatalf("OpenSimulator: %v", err)
	}
	t.Cleanup(func() {
		if err := sim.Close(); err != nil {
			t.Errorf("closing the TPM simulator: %v", err)
		}
	})
	factory, err := store.NewMemoryStorageFactory(logger)
	if err != nil {
		t.Fatalf("NewMemoryStorageFactory: %v", err)
	}
	t.Cleanup(func() {
		if err := factory.Close(); err != nil {
			t.Errorf("closing the storage factory: %v", err)
		}
	})
	config := xkmstpm2.DefaultConfig
	config.UseSimulator = false // the transport is supplied explicitly
	config.Device = ""
	tpm, err := xkmstpm2.NewTPM2(&xkmstpm2.Params{
		Config:    &config,
		Logger:    logger,
		Backend:   factory.KeyBackend(),
		CertStore: store.NewMemoryCertStore(logger),
		Transport: sim.Transport(),
	})
	if tpm != nil {
		t.Cleanup(func() {
			if err := tpm.Close(); err != nil {
				t.Errorf("closing the TPM: %v", err)
			}
		})
	}
	if errors.Is(err, xkmstpm2.ErrNotInitialized) {
		err = tpm.Provision(nil)
	}
	if err != nil {
		t.Fatalf("provisioning the simulator: %v", err)
	}
	if err := tpm2test.EnrollPlatformSRK(tpm, &config); err != nil {
		t.Fatalf("EnrollPlatformSRK: %v", err)
	}
	return tpm
}

// simulatorQuote is tpm's quote of the binding registers over qualifying,
// with the SHA-256 values of the quoted registers.
func simulatorQuote(t *testing.T, tpm xkmstpm2.TrustedPlatformModule, qualifying []byte) *Quote {
	t.Helper()
	q, err := tpm.Quote(simulatorBindingPCRs, qualifying)
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	banks, err := tpm.ReadPCRs(simulatorBindingPCRs)
	if err != nil {
		t.Fatalf("ReadPCRs: %v", err)
	}
	values := map[uint32][]byte{}
	for _, bank := range banks {
		if !strings.EqualFold(bank.Algorithm, "sha256") {
			continue
		}
		for _, pcr := range bank.PCRs {
			if pcr.ID >= 0 {
				values[uint32(pcr.ID)] = bytes.Clone(pcr.Value)
			}
		}
	}
	if len(values) != len(simulatorBindingPCRs) {
		t.Fatalf("the simulator reported %d SHA-256 registers, want %d", len(values), len(simulatorBindingPCRs))
	}
	return toQuote(q.Quoted, q.Signature, values)
}

// simulatorHost is a world whose host TPM is the TPM simulator: the host
// AK certificate certifies the simulator's IAK and names the host EK, and
// the stored host result was recorded at the clock of the simulator's own
// quote.
type simulatorHost struct {
	tpm xkmstpm2.TrustedPlatformModule
	w   *world
}

func newSimulatorHost(t *testing.T) *simulatorHost {
	t.Helper()
	tpm := openSimulatorTPM(t)
	w := newWorld(t)
	iak, err := tpm.IAK()
	if err != nil {
		t.Fatalf("IAK: %v", err)
	}
	w.hostAK = &appraisaltest.AttestationKey{Certificate: akCert(t, w.akCA, iak, w.ev.HostEKCertificate, false)}
	w.ev.HostAKCertificate = w.hostAK.Certificate

	// The host's own appraisal quote: its TPM clock is the stored result's.
	own := simulatorQuote(t, tpm, bytes.Repeat([]byte{0x3c}, 32))
	parsed, err := evidence.ParseQuote(own.Attest)
	if err != nil {
		t.Fatalf("parse the host's own quote: %v", err)
	}
	w.recordClock = appraisal.QuoteClock{
		ResetCount:   parsed.Clock.ResetCount,
		RestartCount: parsed.Clock.RestartCount,
		Clock:        parsed.Clock.Clock,
	}
	h := &simulatorHost{tpm: tpm, w: w}
	w.ev.Binding = h.binding(t, w.ev.Nonce, &w.vtpmAK.Key.PublicKey)
	return h
}

// binding is the simulator's binding quote of vtpmAK over nonce.
func (h *simulatorHost) binding(t *testing.T, nonce []byte, vtpmAK any) *Quote {
	t.Helper()
	return simulatorQuote(t, h.tpm, h.w.bindingQualifying(nonce, vtpmAK))
}

func TestAppraise_SimulatorBindingQuoteAffirms(t *testing.T) {
	h := newSimulatorHost(t)
	r, err := h.w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if r.Status != results.TierAffirming || r.HostResult != results.TierAffirming {
		t.Fatalf("status %q host.result %q, want affirming", r.Status, r.HostResult)
	}
	if r.HostSubject != appraisal.AttestationSubject(h.w.hostAK.Certificate.Raw) {
		t.Fatalf("result is not linked to the simulator host's result: %+v", r)
	}
}

// Another host's TPM quotes the right binding qualifying data; the
// evidence names the stored host, whose key did not sign it.
func TestAppraise_SimulatorOtherHostQuoteRefused(t *testing.T) {
	w := newWorld(t)
	other := openSimulatorTPM(t)
	w.ev.Binding = simulatorQuote(t, other, w.bindingQualifying(w.ev.Nonce, &w.vtpmAK.Key.PublicKey))
	w.refused(ErrBindingQuoteRefused)
}

// The host binds an attestation key that is not the vTPM's.
func TestAppraise_SimulatorOtherAKRefused(t *testing.T) {
	h := newSimulatorHost(t)
	otherAK := newKey(t)
	h.w.ev.Binding = h.binding(t, h.w.ev.Nonce, &otherAK.PublicKey)
	h.w.refused(ErrBindingQuoteRefused)
}

// The host's binding quote answers an earlier challenge's nonce.
func TestAppraise_SimulatorOldNonceRefused(t *testing.T) {
	h := newSimulatorHost(t)
	old := bytes.Repeat([]byte{0x01}, len(h.w.ev.Nonce))
	h.w.ev.Binding = h.binding(t, old, &h.w.vtpmAK.Key.PublicKey)
	h.w.refused(ErrBindingQuoteRefused)
}

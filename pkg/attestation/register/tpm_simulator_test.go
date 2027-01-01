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

package register

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/tpm2test"
)

// The TPM of pkg/tpm2 is a device of the backend as it is.
var _ TPMDevice = (*tpm2.TPM2)(nil)

// openSimulatorTPM provisions the TPM simulator.
func openSimulatorTPM(t *testing.T) tpm2.TrustedPlatformModule {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sim, err := tpm2.OpenSimulator()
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
	config := tpm2.DefaultConfig
	config.UseSimulator = false // the transport is supplied explicitly
	config.Device = ""
	tpm, err := tpm2.NewTPM2(&tpm2.Params{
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
	if errors.Is(err, tpm2.ErrNotInitialized) {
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

// TestTPMSimulator_ExtendReadEvidence drives the tpm backend on a TPM: the
// value follows each extend, and the evidence verifies under the TPM's
// attestation key with the nonce and the read value bound to it.
func TestTPMSimulator_ExtendReadEvidence(t *testing.T) {
	tpm := openSimulatorTPM(t)
	backend, err := NewTPMBackend(TPMConfig{Device: tpm, PCR: 14, AlsoQuoted: []uint{0, 7}})
	if err != nil {
		t.Fatalf("NewTPMBackend: %v", err)
	}
	registry := NewRegistry()
	if err := registry.Register(backend); err != nil {
		t.Fatalf("Register: %v", err)
	}
	reg, err := registry.Open(t.Context(), ClassTPM)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	want, err := reg.Read(t.Context(), crypto.SHA256)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	for _, data := range []string{"container image", "container config"} {
		if err := reg.Extend(t.Context(), []byte(data)); err != nil {
			t.Fatalf("Extend: %v", err)
		}
		digest := sha256.Sum256([]byte(data))
		next := sha256.Sum256(append(bytes.Clone(want), digest[:]...))
		want = next[:]
		got, err := reg.Read(t.Context(), crypto.SHA256)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("after %q Read = %x, %v, want %x", data, got, err, want)
		}
	}

	nonce := bytes.Repeat([]byte{0x5a}, 32)
	ev, err := reg.Evidence(t.Context(), nonce)
	if err != nil {
		t.Fatalf("Evidence: %v", err)
	}
	if ev.Class != ClassTPM || ev.Boundary.Owner != OwnerHost || ev.Format != FormatTPM {
		t.Fatalf("evidence is labelled %q %+v %q", ev.Class, ev.Boundary, ev.Format)
	}
	if !bytes.Equal(ev.Values[14], want) {
		t.Fatalf("evidence value = %x, want %x", ev.Values[14], want)
	}
	iak, err := tpm.IAK()
	if err != nil {
		t.Fatalf("IAK: %v", err)
	}
	in := evidence.QuoteInput{Attest: ev.Body, Signature: ev.Signature, Key: iak, QualifyingData: nonce, PCRs: ev.Values}
	if _, err := evidence.VerifyQuote(in); err != nil {
		t.Fatalf("VerifyQuote: %v", err)
	}
	ev.Values[14] = make([]byte, 32)
	if _, err := evidence.VerifyQuote(in); !errors.Is(err, evidence.ErrForged) {
		t.Fatalf("VerifyQuote with another value = %v, want ErrForged", err)
	}
}

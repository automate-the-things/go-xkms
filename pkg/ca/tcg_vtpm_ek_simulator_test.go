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

package ca

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	gotpm "github.com/google/go-tpm/tpm2"

	xkmstpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
)

// newVTPMSimulator provisions the TPM simulator that stands in for the
// vTPM.
func newVTPMSimulator(t *testing.T) xkmstpm2.TrustedPlatformModule {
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
		t.Fatalf("TPM: %v", err)
	}
	return tpm
}

// A real TPM answers the vTPM EK residency challenge with
// TPM2_ActivateCredential, and only the secret it recovers issues the
// certificate.
func TestVTPMEK_SimulatorAnswersResidencyChallenge(t *testing.T) {
	tpm := newVTPMSimulator(t)
	ek, err := tpm.EKRSA()
	if err != nil {
		t.Fatalf("EKRSA: %v", err)
	}
	key, err := tpm.CreateActivationKey()
	if err != nil {
		t.Fatalf("CreateActivationKey: %v", err)
	}

	f := newVTPMFixture(t, generateVTPMRSAEK(t))
	f.req.EKPublic = ek
	f.req.ActivationKeyPublic = gotpm.Marshal(&key.Public)
	ctx := context.Background()
	ch, err := f.issuer.Begin(ctx, f.req)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	secret, err := tpm.AnswerCredentialChallenge(key, &xkmstpm2.CredentialChallenge{
		CredentialBlob:  ch.CredentialBlob,
		EncryptedSecret: ch.EncryptedSecret,
	})
	if err != nil {
		t.Fatalf("AnswerCredentialChallenge: %v", err)
	}
	cert, err := f.issuer.Complete(ctx, ch.ChallengeID, secret, f.activateHost(t, ch), vtpmTestTenant)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if !ek.Equal(cert.PublicKey) {
		t.Error("certified key is not the simulator's EK")
	}
}

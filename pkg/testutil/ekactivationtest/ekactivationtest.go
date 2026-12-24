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

// Package ekactivationtest runs EK credential activation (#2875) for tests
// that need an EK certificate from a CA: a provisioned in-process simulator
// TPM answers the CA's TPM2_MakeCredential challenge, as a device does.
package ekactivationtest

import (
	"context"
	"crypto"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
)

// Activator is the CA capability Activate drives; ca.TCGCA provides it.
type Activator interface {
	BeginEKActivation(ctx context.Context, tenantID string, ekPub crypto.PublicKey, activationKeyPublic []byte) (*ca.EKActivationChallenge, error)
	CompleteEKActivation(ctx context.Context, challengeID string, activatedSecret []byte, tenantID string) (string, error)
}

// Activate runs EK credential activation for a fresh simulator TPM against
// issuer in tenantID: the TPM creates an activation key, issuer challenges
// the EK with TPM2_MakeCredential, and the TPM recovers the secret with
// TPM2_ActivateCredential. It returns the EK and the single-use token
// IssueEKCertificate requires for it. The simulator is closed when the test
// ends.
func Activate(t testing.TB, issuer Activator, tenantID string) (crypto.PublicKey, string) {
	t.Helper()
	tpm := openSimulator(t)
	if _, err := tpm.EKAttributes(); err != nil {
		t.Fatalf("ekactivationtest: load the EK: %v", err)
	}
	ek, err := tpm.EK()
	if err != nil {
		t.Fatalf("ekactivationtest: read the EK: %v", err)
	}
	key, err := tpm.CreateActivationKey()
	if err != nil {
		t.Fatalf("ekactivationtest: create the activation key: %v", err)
	}
	ctx := context.Background()
	challenge, err := issuer.BeginEKActivation(ctx, tenantID, ek, key.PublicBytes())
	if err != nil {
		tpm.Flush(key.Handle)
		t.Fatalf("ekactivationtest: begin EK activation: %v", err)
	}
	secret, err := tpm.AnswerCredentialChallenge(key, &tpm2.CredentialChallenge{
		CredentialBlob:  challenge.CredentialBlob,
		EncryptedSecret: challenge.EncryptedSecret,
	})
	if err != nil {
		t.Fatalf("ekactivationtest: answer the credential challenge: %v", err)
	}
	token, err := issuer.CompleteEKActivation(ctx, challenge.ChallengeID, secret, tenantID)
	if err != nil {
		t.Fatalf("ekactivationtest: complete EK activation: %v", err)
	}
	return ek, token
}

// openSimulator opens and provisions a fresh simulator TPM.
func openSimulator(t testing.TB) tpm2.TrustedPlatformModule {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	factory, err := store.NewStorageFactory(logger, t.TempDir())
	if err != nil {
		t.Fatalf("ekactivationtest: open the key store: %v", err)
	}
	cfg := tpm2.DefaultConfig
	cfg.UseSimulator = true
	tpm, err := tpm2.NewTPM2(&tpm2.Params{
		Logger:    logger,
		Config:    &cfg,
		Backend:   factory.KeyBackend(),
		CertStore: store.NewBlobCertStore(logger, factory.KeyBackend()),
	})
	if err != nil && (!errors.Is(err, tpm2.ErrNotInitialized) || tpm == nil) {
		_ = factory.Close()
		t.Fatalf("ekactivationtest: open the simulator: %v", err)
	}
	t.Cleanup(func() {
		_ = tpm.Close()
		_ = factory.Close()
	})
	if err := tpm2.ProvisionFresh(tpm, &cfg); err != nil {
		t.Fatalf("ekactivationtest: provision the simulator: %v", err)
	}
	return tpm
}

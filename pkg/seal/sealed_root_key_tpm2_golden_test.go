// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package seal

import (
	"errors"
	"testing"

	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmblobtest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const sealedRootKeyTPM2Golden = "testdata/stored-format/sealed-root-key-tpm2-v1.json"

// The TPM2 sealer's SealedData: its public and private areas, the sealed
// object's name, and the persistent handle it was created under.
var (
	sealedRootKeyTPM2Fields   = []string{"backend", "ciphertext", "key_id", "metadata", "tpm_public", "tpm_private"}
	sealedRootKeyTPM2Metadata = []string{"tpm:handle"}
)

// openGoldenTPM2Backend provisions the fixed-seed TPM simulator through the
// TPM2 backend's first-boot path. Every simulator opened this way derives
// the same Platform SRK, so a blob sealed under one opens under the next.
// The simulator is a process-wide singleton: the caller closes the backend
// before opening another.
func openGoldenTPM2Backend(t *testing.T) *tpm2backend.Backend {
	t.Helper()
	b, err := tpm2backend.NewBackend(&tpm2backend.Config{
		UseSimulator: true,
		Keys:         tpmblobtest.New(t),
		CN:           "golden-root-seal",
	})
	if err != nil {
		t.Fatalf("TPM2 backend on the simulator: %v", err)
	}
	return b
}

// withGoldenTPM2Strategy runs fn with a TPM2 strategy over a freshly
// provisioned simulator backend, closed when fn returns.
func withGoldenTPM2Strategy(t *testing.T, fn func(rootKeyStrategy)) {
	t.Helper()
	b := openGoldenTPM2Backend(t)
	defer func() {
		if err := b.Close(); err != nil {
			t.Errorf("close TPM2 backend: %v", err)
		}
	}()
	fn(NewTPM2Strategy(b, nil))
}

// TestSealedRootKeyGolden_TPM2BackendOpensTheGoldenBlob reads the committed
// TPM2 sealed root key with the TPM2 backend's own unseal: the payload is
// the TPM2 sealer's SealedData, its tpm_public and tpm_private areas.
func TestSealedRootKeyGolden_TPM2BackendOpensTheGoldenBlob(t *testing.T) {
	if *updateSealedBlobGolden {
		withGoldenTPM2Strategy(t, func(s rootKeyStrategy) {
			writeSealedRootKeyGolden(t, sealedRootKeyTPM2Golden, s)
		})
	}
	sealed := readSealedRootKeyGolden(t, sealedRootKeyTPM2Golden, StrategyTPM2,
		sealedRootKeyTPM2Fields, sealedRootKeyTPM2Metadata)
	withGoldenTPM2Strategy(t, func(s rootKeyStrategy) {
		requireGoldenRootKey(t, s, sealed)
	})
}

// TestSealedRootKeyGolden_TPM2RenamedAreaRefuses shows the TPM2 reader
// depends on the field names: the golden with tpm_public under another name
// decodes without its public area and the backend refuses it as sealed data
// that does not authenticate.
func TestSealedRootKeyGolden_TPM2RenamedAreaRefuses(t *testing.T) {
	sealed := readSealedRootKeyGolden(t, sealedRootKeyTPM2Golden, StrategyTPM2,
		sealedRootKeyTPM2Fields, sealedRootKeyTPM2Metadata)
	renamed := renamePayloadField(t, sealed, "tpm_public", "tpm_public_area")
	withGoldenTPM2Strategy(t, func(s rootKeyStrategy) {
		_, err := s.UnsealRootKey(t.Context(), renamed, Credentials{})
		if !errors.Is(err, types.ErrSealedDataAuthentication) {
			t.Fatalf("UnsealRootKey with tpm_public renamed: err = %v, want a sealed-data authentication error", err)
		}
	})
}

// TestSealedRootKeyGolden_TPM2SealerWritesTheGoldenFields holds the TPM2
// sealer's fresh output to the golden's payload fields and metadata keys.
func TestSealedRootKeyGolden_TPM2SealerWritesTheGoldenFields(t *testing.T) {
	withGoldenTPM2Strategy(t, func(s rootKeyStrategy) {
		requireSealerWritesFields(t, s, StrategyTPM2, sealedRootKeyTPM2Fields, sealedRootKeyTPM2Metadata)
	})
}

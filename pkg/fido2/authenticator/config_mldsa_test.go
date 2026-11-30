// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

package authenticator

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator/keybackend"
)

// capsOnlyKeyBackend reports fixed capabilities; other methods are unused.
type capsOnlyKeyBackend struct {
	keybackend.FIDO2KeyBackend
	algs []int
}

func (b *capsOnlyKeyBackend) Capabilities() keybackend.FIDO2KeyCapabilities {
	return keybackend.FIDO2KeyCapabilities{SupportedAlgorithms: b.algs}
}

// TestConfigValidate_MLDSARequiresCapableBackend checks that an ML-DSA
// algorithm is accepted only with a key backend advertising it.
func TestConfigValidate_MLDSARequiresCapableBackend(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		algs    []int
		backend keybackend.FIDO2KeyBackend
		wantErr bool
	}{
		{name: "no backend", algs: []int{COSEAlgMLDSA65, COSEAlgES256}, wantErr: true},
		{name: "backend without ML-DSA", algs: []int{COSEAlgMLDSA65, COSEAlgES256},
			backend: &capsOnlyKeyBackend{algs: []int{COSEAlgES256}}, wantErr: true},
		{name: "backend with another ML-DSA set", algs: []int{COSEAlgMLDSA87},
			backend: &capsOnlyKeyBackend{algs: []int{COSEAlgMLDSA44}}, wantErr: true},
		{name: "backend with ML-DSA-65", algs: []int{COSEAlgMLDSA65, COSEAlgES256},
			backend: &capsOnlyKeyBackend{algs: []int{COSEAlgMLDSA65, COSEAlgES256}}, wantErr: false},
		{name: "no backend, classical only", algs: []int{COSEAlgES256}, wantErr: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := DefaultConfig()
			cfg.Storage = NewMemoryStorage()
			cfg.UserPresenceHandler = NewAutoGrantHandler()
			cfg.SupportedAlgorithms = tt.algs
			cfg.KeyBackend = tt.backend

			err := cfg.Validate()
			if tt.wantErr {
				if !errors.Is(err, ErrUnsupportedAlgorithm) {
					t.Fatalf("Validate() = %v, want ErrUnsupportedAlgorithm", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

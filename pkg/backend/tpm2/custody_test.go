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

package tpm2

import (
	"context"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestObjectCustody: only a TPM-generated object fixed to its TPM is sealed,
// and a simulated TPM holds even that in software.
func TestObjectCustody(t *testing.T) {
	for _, tc := range []struct {
		name      string
		attrs     tpm2.TPMAObject
		simulated bool
		want      types.KeyCustody
	}{
		{"generated and fixed", tpm2.TPMAObject{FixedTPM: true, SensitiveDataOrigin: true}, false, types.KeyCustodyNonExportable},
		{"generated and fixed on a simulator", tpm2.TPMAObject{FixedTPM: true, SensitiveDataOrigin: true}, true, types.KeyCustodySoftwareNonExportable},
		{"imported", tpm2.TPMAObject{FixedTPM: true}, false, types.KeyCustodyExportable},
		{"duplicable", tpm2.TPMAObject{SensitiveDataOrigin: true}, false, types.KeyCustodyExportable},
		{"duplicable on a simulator", tpm2.TPMAObject{SensitiveDataOrigin: true}, true, types.KeyCustodyExportable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := objectCustody(tc.attrs, tc.simulated); got != tc.want {
				t.Fatalf("objectCustody = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestKeyCustodyRefusesWithoutAKey(t *testing.T) {
	b := &Backend{}
	if _, err := b.KeyCustody(context.Background(), nil); !errors.Is(err, ErrInvalidKeyAttributes) {
		t.Fatalf("nil attrs: err = %v, want ErrInvalidKeyAttributes", err)
	}
	b.closed = true
	if _, err := b.KeyCustody(context.Background(), &types.KeyAttributes{CN: "k"}); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("closed backend: err = %v, want ErrNotInitialized", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := b.KeyCustody(ctx, &types.KeyAttributes{CN: "k"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: err = %v, want context.Canceled", err)
	}
}

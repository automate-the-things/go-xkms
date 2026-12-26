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

package register_test

import (
	"errors"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/register"
)

// The SDK's TPM is a device of the tpm backend as it is.
var _ register.TPMDevice = (*xkms.TPM2)(nil)

func TestUnknownClassIsATypedError(t *testing.T) {
	_, err := register.NewRegistry().Open(t.Context(), register.ClassTDXRTMR)
	var e *register.Error
	if !errors.As(err, &e) || !errors.Is(err, register.ErrUnknownClass) || e.Class != register.ClassTDXRTMR {
		t.Fatalf("Open = %v, want an *Error naming the unknown class", err)
	}
}

func TestTPMBackendRefusesAResettablePCR(t *testing.T) {
	_, err := register.NewTPMBackend(register.TPMConfig{Device: (*xkms.TPM2)(nil), PCR: 23})
	if !errors.Is(err, register.ErrInvalidConfig) {
		t.Fatalf("NewTPMBackend = %v, want ErrInvalidConfig", err)
	}
}

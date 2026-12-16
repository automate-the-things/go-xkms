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

package tpm2

import (
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// TestResolveIAKHandle_ReadFailureKeepsTheConfiguredKey proves a failed IAK
// probe that is not a confirmed missing handle is returned to the caller and
// never switches the device to another signing key.
func TestResolveIAKHandle_ReadFailureKeepsTheConfiguredKey(t *testing.T) {
	cfg := testConfigForPKS(false)
	cfg.IAK = &IAKConfig{Handle: 0x81010042}
	mock := &mockTPMForPKS{config: cfg, readHandleErr: errors.New("transport: resource busy")}

	handle, err := ResolveIAKHandle(mock, cfg)
	if err == nil {
		t.Fatalf("ResolveIAKHandle hid a TPM read failure and returned %#x", handle)
	}
	if cfg.IAK.Handle != 0x81010042 {
		t.Fatalf("IAK handle switched to %#x after a failed probe", cfg.IAK.Handle)
	}
}

// TestResolveIAKHandle_MissingHandleKeepsTheConfiguredKey proves a TPM that
// confirms no object at any candidate handle leaves the config unchanged.
func TestResolveIAKHandle_MissingHandleKeepsTheConfiguredKey(t *testing.T) {
	cfg := testConfigForPKS(false)
	cfg.IAK = &IAKConfig{Handle: 0x81010042}
	mock := &mockTPMForPKS{config: cfg, readHandleErr: tpm2.TPMRC(0x18b)}

	handle, err := ResolveIAKHandle(mock, cfg)
	if err != nil {
		t.Fatalf("ResolveIAKHandle: %v", err)
	}
	if handle != 0x81010042 || cfg.IAK.Handle != 0x81010042 {
		t.Fatalf("handle = %#x, config = %#x, want the configured 0x81010042", handle, cfg.IAK.Handle)
	}
}

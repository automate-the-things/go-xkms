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

package conformance_test

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/conformance"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// newSoftware returns a software backend over memory storage.
func newSoftware(t *testing.T) types.SymmetricKeyProvider {
	t.Helper()
	kp, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	if err != nil {
		t.Fatalf("software.NewBackend: %v", err)
	}
	return kp
}

// TestConformance_Software runs the suite against the software backend.
func TestConformance_Software(t *testing.T) {
	conformance.Run(t, conformance.Target{
		New: func(t *testing.T) types.KeyProvider { return newSoftware(t) },
	})
}

// lyingBackend wraps the software backend with a Capabilities answer and
// method overrides that break the contract, one way per mode.
type lyingBackend struct {
	types.SymmetricKeyProvider
	mode string
}

func (l *lyingBackend) Capabilities() types.Capabilities {
	caps := l.SymmetricKeyProvider.Capabilities()
	switch l.mode {
	case "signing-denied-but-works":
		caps.Signing = false
	case "rotation-denied-but-works":
		caps.KeyRotation = false
	case "symmetric-claimed-undeclared":
		caps.KeyAlgorithms.Symmetric = nil
	case "keys-false":
		caps.Keys = false
	case "quantum-signing-denied-but-works":
		caps.QuantumSigning = false
	case "kem-denied-but-declared":
		caps.KeyEncapsulation = false
		caps.KeyAlgorithms.MLKEM = []types.QuantumAlgorithm{types.QuantumAlgorithmMLKEM768}
	case "kem-claimed-undrivable":
		caps.KeyAlgorithms.MLKEM = []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA65}
	}
	return caps
}

func (l *lyingBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if l.mode == "signing-denied-other-error" {
		return nil, errors.New("some other failure")
	}
	return l.SymmetricKeyProvider.Signer(ctx, attrs)
}

func (l *lyingBackend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if l.mode == "rotation-claimed-fails" {
		return errors.New("rotation broke")
	}
	return l.SymmetricKeyProvider.RotateKey(ctx, attrs)
}

func (l *lyingBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if l.mode == "missing-key-wrong-error" {
		key, err := l.SymmetricKeyProvider.GetKey(ctx, attrs)
		if errors.Is(err, backend.ErrKeyNotFound) {
			return nil, errors.New("unreachable")
		}
		return key, err
	}
	return l.SymmetricKeyProvider.GetKey(ctx, attrs)
}

const lyingModeEnv = "XKMS_CONFORMANCE_LYING_MODE"

// TestConformance_LyingHelper runs the suite against a lying backend when
// the parent test re-executes this binary with lyingModeEnv set; otherwise
// it does nothing.
func TestConformance_LyingHelper(t *testing.T) {
	mode := os.Getenv(lyingModeEnv)
	if mode == "" {
		return
	}
	if mode == "signing-denied-other-error" {
		// Deny Signing too, so the suite drives the denial path.
		conformance.Run(t, conformance.Target{New: func(t *testing.T) types.KeyProvider {
			return &deniedSigning{lyingBackend{SymmetricKeyProvider: newSoftware(t), mode: mode}}
		}})
		return
	}
	conformance.Run(t, conformance.Target{New: func(t *testing.T) types.KeyProvider {
		return &lyingBackend{SymmetricKeyProvider: newSoftware(t), mode: mode}
	}})
}

// deniedSigning denies Signing and fails Signer with an error that is not
// the typed unsupported error.
type deniedSigning struct{ lyingBackend }

func (d *deniedSigning) Capabilities() types.Capabilities {
	caps := d.lyingBackend.Capabilities()
	caps.Signing = false
	return caps
}

// TestConformance_FailsBrokenBackend proves the suite fails a backend whose
// claim fails, whose denial is not the typed unsupported error, or whose
// working capability is denied.
func TestConformance_FailsBrokenBackend(t *testing.T) {
	if os.Getenv(lyingModeEnv) != "" {
		t.Skip("running as the lying-backend helper")
	}
	cases := []struct {
		mode string
		want string
	}{
		{"signing-denied-but-works", "Signing is denied but Signer returned <nil>"},
		{"signing-denied-other-error", "Signing is denied but Signer returned some other failure"},
		{"rotation-denied-but-works", "KeyRotation is denied but RotateKey returned <nil>"},
		{"rotation-claimed-fails", "RotateKey ECDSA-P-256: rotation broke"},
		{"symmetric-claimed-undeclared", "SymmetricEncryption is claimed but KeyAlgorithms declares no symmetric algorithm"},
		{"keys-false", "Capabilities().Keys is false"},
		{"quantum-signing-denied-but-works", "QuantumSigning is denied but GenerateKey ML-DSA-65 returned <nil>"},
		{"kem-denied-but-declared", "KeyEncapsulation is denied but KeyAlgorithms declares ML-KEM [ML-KEM-768]"},
		{"kem-claimed-undrivable", "cannot decapsulate"},
		{"missing-key-wrong-error", "GetKey of a key never created: got unreachable, want backend.ErrKeyNotFound"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestConformance_LyingHelper$", "-test.count=1")
			cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s", lyingModeEnv, tc.mode))
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("suite against the %s backend: want a failing exit, got err=%v\n%s", tc.mode, err, out)
			}
			if !strings.Contains(string(out), tc.want) {
				t.Fatalf("suite against the %s backend: output lacks %q:\n%s", tc.mode, tc.want, out)
			}
		})
	}
}

// TestIsUnsupported pins the typed unsupported error the suite accepts for
// a denied capability.
func TestIsUnsupported(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("other"), false},
		{backend.ErrKeyNotFound, false},
		{backend.ErrNotSupported, true},
		{backend.ErrOperationNotSupported, true},
		{fmt.Errorf("wrapped: %w", backend.ErrNotSupported), true},
	} {
		if got := conformance.IsUnsupported(tc.err); got != tc.want {
			t.Errorf("IsUnsupported(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

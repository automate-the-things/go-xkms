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
	"crypto/x509"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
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

// TestKeyCustodyRefusesPersistentHandle: custody and ECDH load a key from
// its blobs, but DeleteKey evicts a persistent handle the attributes name,
// which may be another object, so a key with both is refused (#3131).
func TestKeyCustodyRefusesPersistentHandle(t *testing.T) {
	b := &Backend{}
	attrs := &types.KeyAttributes{
		CN: "k",
		TPMAttributes: &types.TPMAttributes{
			Handle:     tpm2.TPMHandle(0x81000010),
			HandleType: tpm2.TPMHTPersistent,
		},
	}
	got, err := b.KeyCustody(context.Background(), attrs)
	if !errors.Is(err, ErrCustodyPersistentHandle) {
		t.Fatalf("KeyCustody err = %v, want ErrCustodyPersistentHandle", err)
	}
	if got != types.KeyCustodyUnknown {
		t.Fatalf("KeyCustody = %v, want %v", got, types.KeyCustodyUnknown)
	}
}

// configTPM is a TPM that states only its Config.
type configTPM struct {
	pkgtpm2.TrustedPlatformModule
	config *pkgtpm2.Config
}

func (c configTPM) Config() *pkgtpm2.Config { return c.config }

// transportTPM is a TPM that also states its transport, as *pkgtpm2.TPM2
// does.
type transportTPM struct {
	configTPM
	onDevice, simulated bool
}

func (t transportTPM) OnDevice() bool  { return t.onDevice }
func (t transportTPM) Simulated() bool { return t.simulated }

// TestLoadedInSoftware: custody follows the TPM that loaded the key, never
// the outer backend's config; a simulator is software, and any other TPM,
// one opened on a device included, has no trusted provenance and is
// refused (#3131, #3216).
func TestLoadedInSoftware(t *testing.T) {
	device := &pkgtpm2.Config{Device: "/dev/tpmrm0"}
	for _, tc := range []struct {
		name     string
		tpm      pkgtpm2.TrustedPlatformModule
		software bool
		err      error
	}{
		// A TPM device file is no evidence of hardware: a VM on a software
		// TPM exposes an ordinary /dev/tpmrm0 (#3216).
		{"opened on a device", transportTPM{configTPM: configTPM{config: device}, onDevice: true}, false, ErrCustodyProvenance},
		{"on the simulator", transportTPM{configTPM: configTPM{config: device}, simulated: true}, true, nil},
		{"simulator reused without a backend config", transportTPM{configTPM: configTPM{config: &pkgtpm2.Config{UseSimulator: true}}}, true, nil},
		{"TCP simulator", configTPM{config: &pkgtpm2.Config{CommandAddress: "127.0.0.1:2321"}}, true, nil},
		{"vTPM transport with a copied device config", transportTPM{configTPM: configTPM{config: device}}, false, ErrCustodyProvenance},
		{"device config without transport evidence", configTPM{config: device}, false, ErrCustodyProvenance},
		{"no config", configTPM{}, false, ErrCustodyProvenance},
	} {
		t.Run(tc.name, func(t *testing.T) {
			software, err := loadedInSoftware(tc.tpm)
			if !errors.Is(err, tc.err) {
				t.Fatalf("loadedInSoftware err = %v, want %v", err, tc.err)
			}
			if tc.err == nil && software != tc.software {
				t.Fatalf("loadedInSoftware = %v, want %v", software, tc.software)
			}
		})
	}
}

// TestDeletesAs: DeleteKey loads RSA and ECDSA attributes and unseals any
// other, so custody is reported only for attributes whose algorithm sends
// the object's destruction down the branch that destroys it (#3216).
func TestDeletesAs(t *testing.T) {
	for _, tc := range []struct {
		name string
		alg  x509.PublicKeyAlgorithm
		typ  tpm2.TPMAlgID
		want bool
	}{
		{"EC key named ECDSA", x509.ECDSA, tpm2.TPMAlgECC, true},
		{"EC key with no algorithm", x509.UnknownPublicKeyAlgorithm, tpm2.TPMAlgECC, false},
		{"EC key named RSA", x509.RSA, tpm2.TPMAlgECC, false},
		{"EC key named Ed25519", x509.Ed25519, tpm2.TPMAlgECC, false},
		{"RSA key named RSA", x509.RSA, tpm2.TPMAlgRSA, true},
		{"RSA key with no algorithm", x509.UnknownPublicKeyAlgorithm, tpm2.TPMAlgRSA, false},
		{"RSA key named ECDSA", x509.ECDSA, tpm2.TPMAlgRSA, false},
		{"sealed object with no algorithm", x509.UnknownPublicKeyAlgorithm, tpm2.TPMAlgKeyedHash, true},
		{"sealed object named ECDSA", x509.ECDSA, tpm2.TPMAlgKeyedHash, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := deletesAs(tc.alg, tc.typ); got != tc.want {
				t.Fatalf("deletesAs(%v, 0x%04x) = %v, want %v", tc.alg, uint16(tc.typ), got, tc.want)
			}
		})
	}
}

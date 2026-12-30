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
// a simulated TPM holds even that in software, and only a sealed object
// needs the TPM's provenance.
func TestObjectCustody(t *testing.T) {
	sealed := tpm2.TPMAObject{FixedTPM: true, SensitiveDataOrigin: true}
	device := configTPM{config: &pkgtpm2.Config{Device: "/dev/tpmrm0"}}
	sim := configTPM{config: &pkgtpm2.Config{UseSimulator: true}}
	tcp := configTPM{config: &pkgtpm2.Config{CommandAddress: "127.0.0.1:2321"}}
	for _, tc := range []struct {
		name  string
		attrs tpm2.TPMAObject
		tpm   pkgtpm2.TrustedPlatformModule
		want  types.KeyCustodyReport
		err   error
	}{
		{"generated and fixed on a device", sealed, device, types.KeyCustodyReport{}, errCustodyProvenance},
		{"generated and fixed on a simulator", sealed, sim, unlocatedReport(types.KeyNonExportable), nil},
		{"imported on a device", tpm2.TPMAObject{FixedTPM: true}, device, unlocatedReport(types.KeyExportable), nil},
		{"duplicable on a device", tpm2.TPMAObject{SensitiveDataOrigin: true}, device, unlocatedReport(types.KeyExportable), nil},
		{"duplicable on a simulator", tpm2.TPMAObject{SensitiveDataOrigin: true}, sim, unlocatedReport(types.KeyExportable), nil},
		{"duplicable without a config", tpm2.TPMAObject{SensitiveDataOrigin: true}, configTPM{}, unlocatedReport(types.KeyExportable), nil},
		{"generated and fixed on a TCP simulator", sealed, tcp, unlocatedReport(types.KeyNonExportable), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := objectCustody(tpm2.TPMTPublic{Type: tpm2.TPMAlgECC, ObjectAttributes: tc.attrs}, tc.tpm)
			if !errors.Is(err, tc.err) || got != tc.want {
				t.Fatalf("objectCustody = %v, %v; want %v, %v", got, err, tc.want, tc.err)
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
	if !errors.Is(err, errCustodyPersistentHandle) {
		t.Fatalf("KeyCustody err = %v, want errCustodyPersistentHandle", err)
	}
	if got != (types.KeyCustodyReport{}) {
		t.Fatalf("KeyCustody = %v, want %v", got, types.KeyCustodyReport{})
	}
}

// softwareReport is the report of a key on a TPM the backend opened on this
// host and that nothing shows to be more than software.
func softwareReport(exportability types.KeyExportability) types.KeyCustodyReport {
	return types.KeyCustodyReport{
		StorageClass:  types.StorageSoftware,
		Locality:      types.KeyLocalitySameHost,
		Exportability: exportability,
	}
}

// unlocatedReport is softwareReport for a TPM whose transport does not say
// where it leads.
func unlocatedReport(exportability types.KeyExportability) types.KeyCustodyReport {
	r := softwareReport(exportability)
	r.Locality = types.KeyLocalityUnknown
	return r
}

// TestTPMLocality: only a transport the backend opened itself is the one the
// TPM's Config names, and of those only the simulator and a device file are
// known to be on this host.
func TestTPMLocality(t *testing.T) {
	device := configTPM{config: &pkgtpm2.Config{Device: "/dev/tpmrm0"}}
	tenant := configTPM{config: &pkgtpm2.Config{Device: "/dev/tpmrm0"}}
	const remote = "tpm.example.com:2321"
	for _, tc := range []struct {
		name string
		cfg  *pkgtpm2.Config
		want types.KeyLocality
	}{
		{"device path", &pkgtpm2.Config{Device: "/dev/tpmrm0"}, types.KeyLocalitySameHost},
		{"simulator", &pkgtpm2.Config{UseSimulator: true}, types.KeyLocalitySameHost},
		{"simulator beside a socket path", &pkgtpm2.Config{UseSimulator: true, Device: "/run/swtpm/tpm.sock"}, types.KeyLocalitySameHost},
		{"Unix socket", &pkgtpm2.Config{Device: "/run/swtpm/tpm.sock"}, types.KeyLocalityUnknown},
		{"command address on this host", &pkgtpm2.Config{CommandAddress: "127.0.0.1:2321"}, types.KeyLocalityUnknown},
		{"command address on another host", &pkgtpm2.Config{CommandAddress: remote}, types.KeyLocalityUnknown},
		{"command address beside a device path", &pkgtpm2.Config{CommandAddress: remote, Device: "/dev/tpmrm0"}, types.KeyLocalityUnknown},
		{"nothing named", &pkgtpm2.Config{}, types.KeyLocalityUnknown},
		{"no config", nil, types.KeyLocalityUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tpm := configTPM{config: tc.cfg}
			b := &Backend{config: &Config{}, tpm: tpm}
			if got := b.tpmLocality(tpm); got != tc.want {
				t.Fatalf("tpmLocality = %q, want %q", got, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name string
		b    *Backend
		tpm  pkgtpm2.TrustedPlatformModule
	}{
		{"TPM handed to the constructor", &Backend{tpm: device, externalTPM: true}, device},
		{"TPM that replaced the opened one", &Backend{config: &Config{}, tpm: device, externalTPM: true}, device},
		{"backend without a config", &Backend{tpm: device}, device},
		{"tenant scope's TPM", &Backend{config: &Config{}, tpm: device}, tenant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.b.tpmLocality(tc.tpm); got != types.KeyLocalityUnknown {
				t.Fatalf("tpmLocality = %q, want %q", got, types.KeyLocalityUnknown)
			}
		})
	}
}

// configTPM is a TPM that states only its Config.
type configTPM struct {
	pkgtpm2.TrustedPlatformModule
	config *pkgtpm2.Config
}

func (c configTPM) Config() *pkgtpm2.Config { return c.config }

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
		{"device config", configTPM{config: device}, false, errCustodyProvenance},
		{"Unix socket config", configTPM{config: &pkgtpm2.Config{Device: "/run/swtpm/tpm.sock"}}, false, errCustodyProvenance},
		{"simulator", configTPM{config: &pkgtpm2.Config{UseSimulator: true}}, true, nil},
		{"TCP simulator", configTPM{config: &pkgtpm2.Config{CommandAddress: "127.0.0.1:2321"}}, true, nil},
		{"no config", configTPM{}, false, errCustodyProvenance},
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
		name  string
		alg   x509.PublicKeyAlgorithm
		typ   tpm2.TPMAlgID
		attrs tpm2.TPMAObject
		want  bool
	}{
		{"EC key named ECDSA", x509.ECDSA, tpm2.TPMAlgECC, tpm2.TPMAObject{}, true},
		{"EC key with no algorithm", x509.UnknownPublicKeyAlgorithm, tpm2.TPMAlgECC, tpm2.TPMAObject{}, false},
		{"EC key named RSA", x509.RSA, tpm2.TPMAlgECC, tpm2.TPMAObject{}, false},
		{"EC key named Ed25519", x509.Ed25519, tpm2.TPMAlgECC, tpm2.TPMAObject{}, false},
		{"RSA key named RSA", x509.RSA, tpm2.TPMAlgRSA, tpm2.TPMAObject{}, true},
		{"RSA key with no algorithm", x509.UnknownPublicKeyAlgorithm, tpm2.TPMAlgRSA, tpm2.TPMAObject{}, false},
		{"RSA key named ECDSA", x509.ECDSA, tpm2.TPMAlgRSA, tpm2.TPMAObject{}, false},
		{"sealed object with no algorithm", x509.UnknownPublicKeyAlgorithm, tpm2.TPMAlgKeyedHash, tpm2.TPMAObject{}, true},
		{"sealed object named ECDSA", x509.ECDSA, tpm2.TPMAlgKeyedHash, tpm2.TPMAObject{}, false},
		{"HMAC key", x509.UnknownPublicKeyAlgorithm, tpm2.TPMAlgKeyedHash, tpm2.TPMAObject{SignEncrypt: true}, false},
		{"keyedHash decryption key", x509.UnknownPublicKeyAlgorithm, tpm2.TPMAlgKeyedHash, tpm2.TPMAObject{Decrypt: true}, false},
		{"restricted keyedHash", x509.UnknownPublicKeyAlgorithm, tpm2.TPMAlgKeyedHash, tpm2.TPMAObject{Restricted: true}, false},
		{"symmetric cipher key", x509.UnknownPublicKeyAlgorithm, tpm2.TPMAlgSymCipher, tpm2.TPMAObject{Decrypt: true, SignEncrypt: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := deletesAs(tc.alg, tpm2.TPMTPublic{Type: tc.typ, ObjectAttributes: tc.attrs}); got != tc.want {
				t.Fatalf("deletesAs(%v, 0x%04x) = %v, want %v", tc.alg, uint16(tc.typ), got, tc.want)
			}
		})
	}
}

// objectTPM is a TPM that states its Config and answers TPM2_ReadPublic
// for the loaded key with pub.
type objectTPM struct {
	*mockTPM
	config *pkgtpm2.Config
	pub    tpm2.TPMTPublic
}

func (o objectTPM) Config() *pkgtpm2.Config { return o.config }

func (o objectTPM) ReadHandle(tpm2.TPMHandle) (tpm2.TPM2BName, tpm2.TPMTPublic, error) {
	return tpm2.TPM2BName{}, o.pub, nil
}

// TestKeyCustodyReportsExportableOnAnyTPM: an imported or duplicable object
// had a copy outside the TPM whatever answers on the transport, so its
// custody is exportable on a TPM of unknown provenance as well;
// provenance is asked only of a sealed object (#3216).
func TestKeyCustodyReportsExportableOnAnyTPM(t *testing.T) {
	device := &pkgtpm2.Config{Device: "/dev/tpmrm0"}
	for _, tc := range []struct {
		name  string
		attrs tpm2.TPMAObject
		want  types.KeyCustodyReport
		err   error
	}{
		{"duplicable", tpm2.TPMAObject{SensitiveDataOrigin: true, Decrypt: true}, unlocatedReport(types.KeyExportable), nil},
		{"imported", tpm2.TPMAObject{FixedTPM: true, Decrypt: true}, unlocatedReport(types.KeyExportable), nil},
		{"sealed", tpm2.TPMAObject{FixedTPM: true, SensitiveDataOrigin: true, Decrypt: true}, types.KeyCustodyReport{}, errCustodyProvenance},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &Backend{tpm: objectTPM{
				mockTPM: &mockTPM{},
				config:  device,
				pub:     tpm2.TPMTPublic{Type: tpm2.TPMAlgECC, ObjectAttributes: tc.attrs},
			}}
			got, err := b.KeyCustody(context.Background(), &types.KeyAttributes{CN: "k", KeyAlgorithm: x509.ECDSA})
			if !errors.Is(err, tc.err) {
				t.Fatalf("KeyCustody err = %v, want %v", err, tc.err)
			}
			if got != tc.want {
				t.Fatalf("KeyCustody = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestKeyCustodyRefusesObjectsDeleteKeyCannotUnseal: DeleteKey unseals
// every object not named RSA or ECDSA, and TPM2_Unseal accepts only a
// sealed data object (a keyedHash object with neither sign, decrypt nor
// restricted set), so no custody is reported for any other object, a
// symmetric cipher key CreateSecretKey makes included (#3216), and the
// sealed data object itself is never reported non-exportable.
func TestKeyCustodyRefusesObjectsDeleteKeyCannotUnseal(t *testing.T) {
	sealed := tpm2.TPMAObject{FixedTPM: true, SensitiveDataOrigin: true}
	for _, tc := range []struct {
		name string
		pub  tpm2.TPMTPublic
	}{
		{"symmetric cipher key", tpm2.TPMTPublic{Type: tpm2.TPMAlgSymCipher, ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, SensitiveDataOrigin: true, Decrypt: true, SignEncrypt: true}}},
		{"HMAC key", tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash, ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, SensitiveDataOrigin: true, SignEncrypt: true}}},
		{"keyedHash decryption key", tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash, ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, SensitiveDataOrigin: true, Decrypt: true}}},
		{"restricted keyedHash", tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash, ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, SensitiveDataOrigin: true, Restricted: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &Backend{tpm: objectTPM{
				mockTPM: &mockTPM{},
				config:  &pkgtpm2.Config{UseSimulator: true},
				pub:     tc.pub,
			}}
			got, err := b.KeyCustody(context.Background(), &types.KeyAttributes{CN: "k"})
			if !errors.Is(err, errCustodyKeyAlgorithm) {
				t.Fatalf("KeyCustody = %v, %v; want errCustodyKeyAlgorithm", got, err)
			}
		})
	}

	// A sealed data object is what DeleteKey unseals and then deletes. Its
	// secret reaches process memory there, and TPM2_Unseal hands it to any
	// holder of its authorization, so it is exportable on any TPM even when
	// the TPM generated it and it is fixed to the TPM (#3348).
	for _, tpm := range []pkgtpm2.TrustedPlatformModule{
		configTPM{config: &pkgtpm2.Config{UseSimulator: true}},
		configTPM{config: &pkgtpm2.Config{Device: "/dev/tpmrm0"}},
	} {
		b := &Backend{tpm: objectTPM{
			mockTPM: &mockTPM{},
			config:  tpm.Config(),
			pub:     tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash, ObjectAttributes: sealed},
		}}
		got, err := b.KeyCustody(context.Background(), &types.KeyAttributes{CN: "k"})
		if err != nil || got != unlocatedReport(types.KeyExportable) {
			t.Fatalf("KeyCustody of a sealed data object = %v, %v; want %v", got, err, unlocatedReport(types.KeyExportable))
		}
	}
}

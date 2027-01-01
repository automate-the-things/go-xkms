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
	"github.com/google/go-tpm/tpm2/transport"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestObjectCustody: only a TPM-generated object fixed to its TPM is sealed,
// a simulated TPM holds even that in software, and only a sealed object
// needs the TPM's provenance.
func TestObjectCustody(t *testing.T) {
	sealed := tpm2.TPMAObject{FixedTPM: true, SensitiveDataOrigin: true}
	device := openTransport{generation: 1, sameHost: true}
	sim := openTransport{generation: 2, sameHost: true, software: true}
	tcp := openTransport{generation: 3, software: true}
	for _, tc := range []struct {
		name  string
		attrs tpm2.TPMAObject
		open  openTransport
		want  types.KeyCustodyReport
		err   error
	}{
		{"generated and fixed on a device", sealed, device, types.KeyCustodyReport{}, errCustodyProvenance},
		{"generated and fixed on a simulator", sealed, sim, unlocatedReport(types.KeyNonExportable), nil},
		{"imported on a device", tpm2.TPMAObject{FixedTPM: true}, device, unlocatedReport(types.KeyExportable), nil},
		{"duplicable on a device", tpm2.TPMAObject{SensitiveDataOrigin: true}, device, unlocatedReport(types.KeyExportable), nil},
		{"duplicable on a simulator", tpm2.TPMAObject{SensitiveDataOrigin: true}, sim, unlocatedReport(types.KeyExportable), nil},
		{"duplicable on a transport that states nothing", tpm2.TPMAObject{SensitiveDataOrigin: true}, openTransport{}, unlocatedReport(types.KeyExportable), nil},
		{"generated and fixed on a TCP simulator", sealed, tcp, unlocatedReport(types.KeyNonExportable), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := objectCustody(tpm2.TPMTPublic{Type: tpm2.TPMAlgECC, ObjectAttributes: tc.attrs}, tc.open)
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

// TestTPMLocality: a TPM the backend opened is where its open transport is,
// whatever its Config names, and any other TPM is at an unknown place.
func TestTPMLocality(t *testing.T) {
	here := openedTransport{generation: 1, sameHost: true}
	elsewhere := openedTransport{generation: 2}
	const remote = "tpm.example.com:2321"
	for _, tc := range []struct {
		name string
		cfg  *pkgtpm2.Config
	}{
		{"device path", &pkgtpm2.Config{Device: "/dev/tpmrm0"}},
		{"simulator", &pkgtpm2.Config{UseSimulator: true}},
		{"simulator beside a socket path", &pkgtpm2.Config{UseSimulator: true, Device: "/run/swtpm/tpm.sock"}},
		{"Unix socket", &pkgtpm2.Config{Device: "/run/swtpm/tpm.sock"}},
		{"command address on this host", &pkgtpm2.Config{CommandAddress: "127.0.0.1:2321"}},
		{"command address on another host", &pkgtpm2.Config{CommandAddress: remote}},
		{"command address beside a device path", &pkgtpm2.Config{CommandAddress: remote, Device: "/dev/tpmrm0"}},
		{"nothing named", &pkgtpm2.Config{}},
		{"no config", nil},
	} {
		for _, open := range []struct {
			name      string
			transport transport.TPM
			want      types.KeyLocality
		}{
			{"open on this host", here, types.KeyLocalitySameHost},
			{"open elsewhere", elsewhere, types.KeyLocalityUnknown},
			{"open on a transport that states nothing", struct{ transport.TPM }{}, types.KeyLocalityUnknown},
			{"closed", nil, types.KeyLocalityUnknown},
		} {
			t.Run(tc.name+", "+open.name, func(t *testing.T) {
				tpm := configTPM{config: tc.cfg, transport: open.transport}
				b := &Backend{config: &Config{}, tpm: tpm}
				if got := locality(t, b, tpm); got != open.want {
					t.Fatalf("locality = %q, want %q", got, open.want)
				}
			})
		}
	}

	device := configTPM{config: &pkgtpm2.Config{Device: "/dev/tpmrm0"}, transport: here}
	tenant := configTPM{config: &pkgtpm2.Config{Device: "/dev/tpmrm0"}, transport: here}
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
			if got := locality(t, tc.b, tc.tpm); got != types.KeyLocalityUnknown {
				t.Fatalf("locality = %q, want %q", got, types.KeyLocalityUnknown)
			}
		})
	}
}

// locality returns the locality b puts in a report read from tpm.
func locality(t *testing.T, b *Backend, tpm pkgtpm2.TrustedPlatformModule) types.KeyLocality {
	t.Helper()
	report, err := b.locatedCustody(tpm, func(openTransport) (types.KeyCustodyReport, error) {
		return types.KeyCustodyReport{}, nil
	})
	if err != nil {
		t.Fatalf("locatedCustody: %v", err)
	}
	return report.Locality
}

// openedTransport is a transport that states what it was opened on.
type openedTransport struct {
	transport.TPM
	generation uint64
	sameHost   bool
	software   bool
}

func (o openedTransport) Opened() (uint64, bool, bool) {
	return o.generation, o.sameHost, o.software
}

// reopenedTPM is an objectTPM whose transport is replaced by next when the
// key's public area is read.
type reopenedTPM struct {
	objectTPM
	open, next transport.TPM
}

func (r *reopenedTPM) Transport() transport.TPM { return r.open }

func (r *reopenedTPM) ReadHandle(h tpm2.TPMHandle) (tpm2.TPM2BName, tpm2.TPMTPublic, error) {
	r.open = r.next
	return r.objectTPM.ReadHandle(h)
}

// TestKeyCustodyRefusesAReplacedTransport: a report joins the key and the
// place of one TPM. When the transport is replaced or closed between them
// there is no report, also when both transports are on this host.
func TestKeyCustodyRefusesAReplacedTransport(t *testing.T) {
	first := openedTransport{generation: 1, sameHost: true}
	for _, tc := range []struct {
		name string
		next transport.TPM
		want types.KeyCustodyReport
		err  error
	}{
		{"kept", first, softwareReport(types.KeyExportable), nil},
		{"replaced on this host", openedTransport{generation: 2, sameHost: true}, types.KeyCustodyReport{}, errCustodyTransportReplaced},
		{"replaced by a socket", openedTransport{generation: 2}, types.KeyCustodyReport{}, errCustodyTransportReplaced},
		{"closed", nil, types.KeyCustodyReport{}, errCustodyTransportReplaced},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &Backend{config: &Config{}, tpm: &reopenedTPM{
				objectTPM: objectTPM{
					mockTPM: &mockTPM{},
					pub:     tpm2.TPMTPublic{Type: tpm2.TPMAlgECC, ObjectAttributes: tpm2.TPMAObject{SensitiveDataOrigin: true, Decrypt: true}},
				},
				open: first,
				next: tc.next,
			}}
			got, err := b.KeyCustody(context.Background(), &types.KeyAttributes{CN: "k", KeyAlgorithm: x509.ECDSA})
			if !errors.Is(err, tc.err) || got != tc.want {
				t.Fatalf("KeyCustody = %v, %v; want %v, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

// foreignTransport is a transport of another package whose Opened names it by
// a value that cannot be compared.
type foreignTransport struct {
	transport.TPM
	parts []string
}

func (f foreignTransport) Opened() (any, bool) { return f.parts, true }

// TestKeyCustodyOverAForeignTransport: a transport that does not state its
// generation as this module's transports do states nothing: the key is
// reported at an unknown place, and what the transport returns is not
// compared.
func TestKeyCustodyOverAForeignTransport(t *testing.T) {
	foreign := foreignTransport{parts: []string{"a", "b"}}
	b := &Backend{config: &Config{}, tpm: &reopenedTPM{
		objectTPM: objectTPM{
			mockTPM: &mockTPM{},
			pub:     tpm2.TPMTPublic{Type: tpm2.TPMAlgECC, ObjectAttributes: tpm2.TPMAObject{SensitiveDataOrigin: true, Decrypt: true}},
		},
		open: foreign,
		next: foreign,
	}}
	got, err := b.KeyCustody(context.Background(), &types.KeyAttributes{CN: "k", KeyAlgorithm: x509.ECDSA})
	if want := unlocatedReport(types.KeyExportable); err != nil || got != want {
		t.Fatalf("KeyCustody = %v, %v; want %v", got, err, want)
	}
}

// configTPM is a TPM that states only its Config and its transport.
type configTPM struct {
	pkgtpm2.TrustedPlatformModule
	config    *pkgtpm2.Config
	transport transport.TPM
}

func (c configTPM) Config() *pkgtpm2.Config { return c.config }

func (c configTPM) Transport() transport.TPM { return c.transport }

// TestLoadedInSoftware: custody follows the transport the key was loaded over,
// never a Config, which may have been changed since; a simulator is software, and any other TPM,
// one opened on a device included, has no trusted provenance and is
// refused (#3131, #3216).
func TestLoadedInSoftware(t *testing.T) {
	device := &pkgtpm2.Config{Device: "/dev/tpmrm0"}
	simulator := &pkgtpm2.Config{UseSimulator: true}
	hardware := openedTransport{generation: 1, sameHost: true}
	software := openedTransport{generation: 2, sameHost: true, software: true}
	for _, tc := range []struct {
		name     string
		tpm      pkgtpm2.TrustedPlatformModule
		software bool
		err      error
	}{
		// A TPM device file is no evidence of hardware: a VM on a software
		// TPM exposes an ordinary /dev/tpmrm0 (#3216).
		{"device", configTPM{config: device, transport: hardware}, false, errCustodyProvenance},
		{"device after the config changed to the simulator", configTPM{config: simulator, transport: hardware}, false, errCustodyProvenance},
		{"Unix socket", configTPM{config: &pkgtpm2.Config{Device: "/run/swtpm/tpm.sock"}, transport: openedTransport{generation: 3}}, false, errCustodyProvenance},
		{"simulator", configTPM{config: simulator, transport: software}, true, nil},
		{"simulator after the config changed to a device", configTPM{config: device, transport: software}, true, nil},
		{"TCP simulator", configTPM{config: &pkgtpm2.Config{CommandAddress: "127.0.0.1:2321"}, transport: openedTransport{generation: 4, software: true}}, true, nil},
		{"closed simulator", configTPM{config: simulator}, false, errCustodyProvenance},
		{"no config", configTPM{}, false, errCustodyProvenance},
	} {
		t.Run(tc.name, func(t *testing.T) {
			software, err := loadedInSoftware(openTransportOf(tc.tpm))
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

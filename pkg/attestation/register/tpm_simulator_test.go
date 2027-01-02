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

//go:build tpm_simulator

package register

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	gotpm "github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/tpm2test"
)

// The TPM of pkg/tpm2 is a device of the backend as it is.
var _ TPMDevice = (*tpm2.TPM2)(nil)

// openSimulatorTPM provisions the TPM simulator. The attestation key's
// certificate is kept at the NV index certHandle, or in the certificate store
// when it is 0.
func openSimulatorTPM(t *testing.T, certHandle uint32) tpm2.TrustedPlatformModule {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sim, err := tpm2.OpenSimulator()
	if err != nil {
		t.Fatalf("OpenSimulator: %v", err)
	}
	t.Cleanup(func() {
		if err := sim.Close(); err != nil {
			t.Errorf("closing the TPM simulator: %v", err)
		}
	})
	factory, err := store.NewMemoryStorageFactory(logger)
	if err != nil {
		t.Fatalf("NewMemoryStorageFactory: %v", err)
	}
	t.Cleanup(func() {
		if err := factory.Close(); err != nil {
			t.Errorf("closing the storage factory: %v", err)
		}
	})
	config := tpm2.DefaultConfig
	config.UseSimulator = false // the transport is supplied explicitly
	config.Device = ""
	iak := *config.IAK
	iak.CertHandle = certHandle
	config.IAK = &iak
	tpm, err := tpm2.NewTPM2(&tpm2.Params{
		Config:    &config,
		Logger:    logger,
		Backend:   factory.KeyBackend(),
		CertStore: store.NewMemoryCertStore(logger),
		Transport: sim.Transport(),
	})
	if tpm != nil {
		t.Cleanup(func() {
			if err := tpm.Close(); err != nil {
				t.Errorf("closing the TPM: %v", err)
			}
		})
	}
	if errors.Is(err, tpm2.ErrNotInitialized) {
		err = tpm.Provision(nil)
	}
	if err != nil {
		t.Fatalf("provisioning the simulator: %v", err)
	}
	if err := tpm2test.EnrollPlatformSRK(tpm, &config); err != nil {
		t.Fatalf("EnrollPlatformSRK: %v", err)
	}
	return tpm
}

// TestTPMSimulator_ExtendReadEvidence drives the tpm backend on a TPM: the
// value follows each extend, and the evidence verifies under the TPM's
// attestation key with the nonce and the read value bound to it.
func TestTPMSimulator_ExtendReadEvidence(t *testing.T) {
	for name, certHandle := range map[string]uint32{"certificate in the store": 0, "certificate in NV": 0x01C90110} {
		t.Run(name, func(t *testing.T) { extendReadEvidence(t, openSimulatorTPM(t, certHandle)) })
	}
}

func extendReadEvidence(t *testing.T, tpm tpm2.TrustedPlatformModule) {
	t.Helper()
	backend, err := NewTPMBackend(TPMConfig{Device: tpm, PCR: 14, AlsoQuoted: []uint{0, 7}})
	if err != nil {
		t.Fatalf("NewTPMBackend: %v", err)
	}
	registry := NewRegistry()
	if err := registry.Register(backend); err != nil {
		t.Fatalf("Register: %v", err)
	}
	reg, err := registry.Open(t.Context(), ClassTPM)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	want, err := reg.Read(t.Context(), crypto.SHA256)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	for _, data := range []string{"container image", "container config"} {
		if err := reg.Extend(t.Context(), []byte(data)); err != nil {
			t.Fatalf("Extend: %v", err)
		}
		digest := sha256.Sum256([]byte(data))
		next := sha256.Sum256(append(bytes.Clone(want), digest[:]...))
		want = next[:]
		got, err := reg.Read(t.Context(), crypto.SHA256)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("after %q Read = %x, %v, want %x", data, got, err, want)
		}
	}

	nonce := bytes.Repeat([]byte{0x5a}, 32)
	ev, err := reg.Evidence(t.Context(), nonce)
	if err != nil {
		t.Fatalf("Evidence: %v", err)
	}
	if ev.Class != ClassTPM || ev.Boundary.Owner != OwnerHost || ev.Format != FormatTPM {
		t.Fatalf("evidence is labelled %q %+v %q", ev.Class, ev.Boundary, ev.Format)
	}
	if !bytes.Equal(ev.Values[14], want) {
		t.Fatalf("evidence value = %x, want %x", ev.Values[14], want)
	}
	iak, err := tpm.IAK()
	if err != nil {
		t.Fatalf("IAK: %v", err)
	}
	in := evidence.QuoteInput{Attest: ev.Body, Signature: ev.Signature, Key: iak, QualifyingData: nonce, PCRs: ev.Values}
	if _, err := evidence.VerifyQuote(in); err != nil {
		t.Fatalf("VerifyQuote: %v", err)
	}
	if ev.Index == nil || *ev.Index != 14 || len(ev.Certificates) != 0 {
		t.Fatalf("Index = %v, %d certificates, want 14 and none before enrolment", ev.Index, len(ev.Certificates))
	}

	cert := certify(t, iak)
	if err := tpm.ProvisionIAKCert(nil, cert); err != nil {
		t.Fatalf("ProvisionIAKCert: %v", err)
	}
	enrolled, err := reg.Evidence(t.Context(), nonce)
	if err != nil {
		t.Fatalf("Evidence after enrolment: %v", err)
	}
	if len(enrolled.Certificates) != 1 || !bytes.Equal(enrolled.Certificates[0], cert.Raw) {
		t.Fatalf("Certificates = %x, want the attestation key's", enrolled.Certificates)
	}

	ev.Values[14] = make([]byte, 32)
	if _, err := evidence.VerifyQuote(in); !errors.Is(err, evidence.ErrForged) {
		t.Fatalf("VerifyQuote with another value = %v, want ErrForged", err)
	}
}

// hidingTPM disables a hierarchy after the quote, before the certificate is
// looked up.
type hidingTPM struct {
	tpm2.TrustedPlatformModule
	hide func()
}

func (h *hidingTPM) IAKCertificate() (*x509.Certificate, error) {
	h.hide()
	return h.TrustedPlatformModule.IAKCertificate()
}

// TestTPMSimulator_HiddenCertificateRefusesEvidence proves evidence is refused,
// and none is returned without its certificate, while the TPM hides the NV
// index that holds the certificate. shEnable hides the persistent attestation
// key too, so the hierarchy is disabled between the quote and the lookup.
func TestTPMSimulator_HiddenCertificateRefusesEvidence(t *testing.T) {
	const certHandle = 0x01C90110
	for name, tc := range map[string]struct {
		enable    gotpm.TPMHandle
		provision func(*testing.T, tpm2.TrustedPlatformModule, *x509.Certificate)
	}{
		"shEnable": {gotpm.TPMRHOwner, func(t *testing.T, tpm tpm2.TrustedPlatformModule, cert *x509.Certificate) {
			t.Helper()
			if err := tpm.ProvisionIAKCert(nil, cert); err != nil {
				t.Fatalf("ProvisionIAKCert: %v", err)
			}
		}},
		"phEnableNV": {gotpm.TPMRHPlatformNV, func(t *testing.T, tpm tpm2.TrustedPlatformModule, cert *x509.Certificate) {
			t.Helper()
			definePlatformCert(t, tpm, certHandle, cert.Raw)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			tpm := openSimulatorTPM(t, certHandle)
			iak, err := tpm.IAK()
			if err != nil {
				t.Fatalf("IAK: %v", err)
			}
			cert := certify(t, iak)
			tc.provision(t, tpm, cert)

			device := &hidingTPM{TrustedPlatformModule: tpm, hide: func() { hierarchyControl(t, tpm, tc.enable, false) }}
			backend, err := NewTPMBackend(TPMConfig{Device: device, PCR: 14})
			if err != nil {
				t.Fatalf("NewTPMBackend: %v", err)
			}
			reg, err := backend.Open(t.Context())
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			nonce := bytes.Repeat([]byte{0x5a}, 32)
			ev, err := reg.Evidence(t.Context(), nonce)
			hierarchyControl(t, tpm, tc.enable, true)
			if !errors.Is(err, ErrDevice) || errors.Is(err, tpm2.ErrIAKCertNotFound) || ev != nil {
				t.Fatalf("Evidence over a hidden certificate = %v, %v, want none and ErrDevice", ev, err)
			}
			if !strings.Contains(err.Error(), ": "+name+" CLEAR") {
				t.Fatalf("Evidence = %v, want it to name %s", err, name)
			}

			device.hide = func() {}
			ev, err = reg.Evidence(t.Context(), nonce)
			if err != nil {
				t.Fatalf("Evidence with the hierarchy enabled: %v", err)
			}
			if len(ev.Certificates) != 1 || !bytes.Equal(ev.Certificates[0], cert.Raw) {
				t.Fatalf("Certificates = %x, want the attestation key's", ev.Certificates)
			}
		})
	}
}

// definePlatformCert writes a certificate to an NV index the platform creates.
func definePlatformCert(t *testing.T, tpm tpm2.TrustedPlatformModule, index gotpm.TPMHandle, der []byte) {
	t.Helper()
	platform := gotpm.AuthHandle{Handle: gotpm.TPMRHPlatform, Auth: gotpm.PasswordAuth(nil)}
	if _, err := (gotpm.NVDefineSpace{
		AuthHandle: platform,
		PublicInfo: gotpm.New2B(gotpm.TPMSNVPublic{
			NVIndex: index,
			NameAlg: gotpm.TPMAlgSHA256,
			Attributes: gotpm.TPMANV{
				PPWrite: true, PPRead: true, AuthRead: true, NoDA: true, PlatformCreate: true,
				NT: gotpm.TPMNTOrdinary,
			},
			DataSize: uint16(len(der)),
		}),
	}).Execute(tpm.Transport()); err != nil {
		t.Fatalf("TPM2_NV_DefineSpace: %v", err)
	}
	for offset := 0; offset < len(der); offset += 512 {
		pub, err := gotpm.NVReadPublic{NVIndex: index}.Execute(tpm.Transport()) // the first write changes the Name
		if err != nil {
			t.Fatalf("TPM2_NV_ReadPublic: %v", err)
		}
		if _, err := (gotpm.NVWrite{
			AuthHandle: platform,
			NVIndex:    gotpm.NamedHandle{Handle: index, Name: pub.NVName},
			Data:       gotpm.TPM2BMaxNVBuffer{Buffer: der[offset:min(offset+512, len(der))]},
			Offset:     uint16(offset),
		}).Execute(tpm.Transport()); err != nil {
			t.Fatalf("TPM2_NV_Write: %v", err)
		}
	}
}

// hierarchyControl sends TPM2_HierarchyControl, which go-tpm does not have,
// under the platform's empty authValue (TCG Part 3 §24.2.2).
func hierarchyControl(t *testing.T, tpm tpm2.TrustedPlatformModule, enable gotpm.TPMHandle, on bool) {
	t.Helper()
	cmd := binary.BigEndian.AppendUint16(nil, uint16(gotpm.TPMSTSessions))
	// The size, the command, its handle, and a password session of 9 bytes.
	for _, v := range []uint32{32, uint32(gotpm.TPMCCHierarchyControl), uint32(gotpm.TPMRHPlatform), 9, uint32(gotpm.TPMRSPW)} {
		cmd = binary.BigEndian.AppendUint32(cmd, v)
	}
	cmd = append(cmd, 0, 0, 0, 0, 0)
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(enable))
	state := byte(0)
	if on {
		state = 1
	}
	rsp, err := tpm.Transport().Send(append(cmd, state))
	if err != nil || len(rsp) < 10 || binary.BigEndian.Uint32(rsp[6:]) != 0 {
		t.Fatalf("TPM2_HierarchyControl = %x, %v", rsp, err)
	}
}

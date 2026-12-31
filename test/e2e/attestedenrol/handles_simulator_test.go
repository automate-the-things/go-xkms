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

package main

import (
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/require"

	xkmstpm "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// commandLog counts the commands that reach the TPM.
type commandLog struct {
	transport.TPM
	sent map[tpm2.TPMCC]int
}

func (c *commandLog) Send(input []byte) ([]byte, error) {
	c.sent[tpm2.TPMCC(binary.BigEndian.Uint32(input[6:10]))]++
	return c.TPM.Send(input)
}

// newSimulatedTPM is an empty TPM with the configuration the program uses.
func newSimulatedTPM(t *testing.T) (xkmssdk.TrustedPlatformModule, *xkmssdk.TPMConfig, *commandLog) {
	t.Helper()
	sim, err := xkmstpm.OpenSimulator()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sim.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	factory, err := store.NewMemoryStorageFactory(logger)
	require.NoError(t, err)
	t.Cleanup(func() { _ = factory.Close() })
	cfg, err := tpmConfig("tpm.sock", "device")
	require.NoError(t, err)
	log := &commandLog{TPM: sim.Transport(), sent: map[tpm2.TPMCC]int{}}
	tpm, err := xkmssdk.NewTPM2(&xkmssdk.TPMParams{
		Config:    cfg,
		Backend:   factory.KeyBackend(),
		CertStore: store.NewBlobCertStore(logger, factory.KeyBackend()),
		Logger:    logger,
		Transport: log,
	})
	require.ErrorIs(t, err, xkmssdk.ErrTPMNotInitialized)
	t.Cleanup(func() { _ = tpm.Close() })
	return tpm, cfg, log
}

// persistPrimary puts the primary key of a template at a persistent handle
// and returns its name.
func persistPrimary(t *testing.T, tpm xkmssdk.TrustedPlatformModule, hierarchy, handle tpm2.TPMHandle, template tpm2.TPMTPublic) tpm2.TPM2BName {
	t.Helper()
	var name tpm2.TPM2BName
	require.NoError(t, withPrimary(tpm, hierarchy, template, func(key *tpm2.CreatePrimaryResponse) error {
		name = key.Name
		_, err := tpm2.EvictControl{
			Auth:             tpm2.TPMRHOwner,
			ObjectHandle:     &tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
			PersistentHandle: handle,
		}.Execute(tpm.Transport())
		return err
	}))
	return name
}

func requireHeld(t *testing.T, tpm xkmssdk.TrustedPlatformModule, handle tpm2.TPMHandle, want tpm2.TPM2BName) {
	t.Helper()
	held, occupied, err := readSlot(tpm, handle)
	require.NoError(t, err)
	require.True(t, occupied, "handle 0x%08x is free", uint32(handle))
	require.Equal(t, want, held, "handle 0x%08x holds another key", uint32(handle))
}

func requireNoTransient(t *testing.T, tpm xkmssdk.TrustedPlatformModule) {
	t.Helper()
	loaded, err := tpm2.GetCapability{
		Capability:    tpm2.TPMCapHandles,
		Property:      uint32(tpm2.TPMHTTransient) << 24,
		PropertyCount: 8,
	}.Execute(tpm.Transport())
	require.NoError(t, err)
	handles, err := loaded.CapabilityData.Data.Handles()
	require.NoError(t, err)
	require.Empty(t, handles.Handle, "a derived key stays loaded")
}

// foreignDevID is a key with the usage and the parameters of the device's
// own, derived for another device string.
func foreignDevID(t *testing.T, spec xkmstpm.DevIDTemplateSpec) tpm2.TPMTPublic {
	t.Helper()
	spec.Algorithm = x509.RSA
	spec.DeviceString = "another device"
	template, err := devIDTemplate(spec)
	require.NoError(t, err)
	return template
}

// TestEnsureIdentityKeys_KeepsItsOwnKeys verifies that a second run accepts
// the three keys the library made in the first and makes none.
func TestEnsureIdentityKeys_KeepsItsOwnKeys(t *testing.T) {
	tpm, cfg, log := newSimulatedTPM(t)
	require.NoError(t, ensureIdentityKeys(tpm, cfg))
	made := log.sent[tpm2.TPMCCEvictControl]
	require.Equal(t, 3, made)
	require.NoError(t, ensureIdentityKeys(tpm, cfg))
	require.Equal(t, made, log.sent[tpm2.TPMCCEvictControl])
	requireNoTransient(t, tpm)
}

// TestEnsureIdentityKeys_RefusesAForeignKeyOfTheSameKind verifies for each
// handle that a key with the usage of the expected one is still refused,
// before any key is made.
func TestEnsureIdentityKeys_RefusesAForeignKeyOfTheSameKind(t *testing.T) {
	storage := func(attrs *xkmssdk.TPMConfig) tpm2.TPMTPublic {
		srk, err := xkmssdk.SRKAttributesFromConfig(*attrs.SSRK)
		require.NoError(t, err)
		return srk.TPMAttributes.Template
	}
	tests := []struct {
		name      string
		hierarchy tpm2.TPMHandle
		handle    func(*xkmssdk.TPMConfig) uint32
		foreign   func(*xkmssdk.TPMConfig) tpm2.TPMTPublic
	}{
		{"EK", tpm2.TPMRHOwner, func(c *xkmssdk.TPMConfig) uint32 { return c.EK.Handle }, storage},
		// The SRK's own template under the endorsement hierarchy: only the
		// name differs.
		{"SRK", tpm2.TPMRHEndorsement, func(c *xkmssdk.TPMConfig) uint32 { return c.SSRK.Handle }, storage},
		{"IAK", tpm2.TPMRHEndorsement, func(c *xkmssdk.TPMConfig) uint32 { return c.IAK.Handle },
			func(*xkmssdk.TPMConfig) tpm2.TPMTPublic {
				return foreignDevID(t, xkmstpm.DevIDTemplateSpec{Kind: xkmstpm.DevIDKeyAttestation, Scheme: tpm2.TPMAlgRSAPSS})
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tpm, cfg, log := newSimulatedTPM(t)
			handle := tpm2.TPMHandle(tt.handle(cfg))
			name := persistPrimary(t, tpm, tt.hierarchy, handle, tt.foreign(cfg))
			made := log.sent[tpm2.TPMCCEvictControl]

			require.ErrorIs(t, ensureIdentityKeys(tpm, cfg), errForeignKey)
			require.Equal(t, made, log.sent[tpm2.TPMCCEvictControl], "a key was made before the refusal")
			requireHeld(t, tpm, handle, name)
			requireNoTransient(t, tpm)
		})
	}
}

// answeringTPM gives a fixed answer to a read of a handle.
type answeringTPM struct {
	xkmssdk.TrustedPlatformModule
	err error
}

func (a *answeringTPM) ReadHandle(tpm2.TPMHandle) (tpm2.TPM2BName, tpm2.TPMTPublic, error) {
	return tpm2.TPM2BName{}, tpm2.TPMTPublic{}, a.err
}

// TestReadSlot_FreeHandle verifies which answers of a TPM mean a free handle.
func TestReadSlot_FreeHandle(t *testing.T) {
	for _, code := range []tpm2.TPMRC{0x18b, 0x184} {
		_, occupied, err := readSlot(&answeringTPM{err: code}, idevidHandle)
		require.NoError(t, err, "code 0x%x", uint32(code))
		require.False(t, occupied)
	}
	// TPM_RC_VALUE without a position, for the second handle and for the
	// first parameter, and TPM_RC_FAILURE.
	for _, code := range []tpm2.TPMRC{0x084, 0x284, 0x1c4, 0x101} {
		_, _, err := readSlot(&answeringTPM{err: code}, idevidHandle)
		require.ErrorIs(t, err, code, "code 0x%x", uint32(code))
	}
}

func identities(t *testing.T) (*keepingTPM, *xkmssdk.TPMConfig, *commandLog) {
	t.Helper()
	tpm, cfg, log := newSimulatedTPM(t)
	require.NoError(t, ensureIdentityKeys(tpm, cfg))
	return &keepingTPM{tpm}, cfg, log
}

func createIDevID(t *testing.T, tpm *keepingTPM) (*xkmstpm.TCG_CSR_IDEVID, error) {
	t.Helper()
	iak, err := tpm.IAKAttributes()
	require.NoError(t, err)
	_, csr, err := tpm.CreateIDevID(iak, &x509.Certificate{Raw: []byte("EK certificate")}, []byte("nonce"))
	return csr, err
}

// TestCreateIDevID_ReusesItsOwnKey verifies that the IDevID is made once and
// kept, that each CSR verifies, and that it is the key the library derives.
func TestCreateIDevID_ReusesItsOwnKey(t *testing.T) {
	tpm, cfg, log := identities(t)
	before := log.sent[tpm2.TPMCCEvictControl]
	for range 2 {
		csr, err := createIDevID(t, tpm)
		require.NoError(t, err)
		_, _, err = tpm.VerifyTCGCSR(csr, x509.SHA256WithRSAPSS)
		require.NoError(t, err)
		require.Equal(t, before+1, log.sent[tpm2.TPMCCEvictControl], "the IDevID is made persistent once, and never evicted")
		requireNoTransient(t, tpm)
	}

	iak, err := tpm.IAKAttributes()
	require.NoError(t, err)
	own, _, err := tpm.ReadHandle(idevidHandle)
	require.NoError(t, err)
	library, _, err := tpm.TrustedPlatformModule.CreateIDevID(iak, &x509.Certificate{Raw: []byte("EK certificate")}, nil)
	require.NoError(t, err)
	require.Equal(t, library.TPMAttributes.Name, own)
	require.NoError(t, checkIDevIDSlot(tpm, cfg))
}

// TestCreateIDevID_KeepsAKeyPlacedAfterTheCheck verifies that a key put in
// the handle after the check at the start of the step is refused and kept.
func TestCreateIDevID_KeepsAKeyPlacedAfterTheCheck(t *testing.T) {
	tpm, cfg, _ := identities(t)
	require.NoError(t, checkIDevIDSlot(tpm, cfg))
	name := persistPrimary(t, tpm, tpm2.TPMRHEndorsement, idevidHandle,
		foreignDevID(t, xkmstpm.DevIDTemplateSpec{Kind: xkmstpm.DevIDKeySigning}))

	_, err := createIDevID(t, tpm)
	require.ErrorIs(t, err, errForeignKey)
	requireHeld(t, tpm, idevidHandle, name)
	requireNoTransient(t, tpm)
	require.ErrorIs(t, checkIDevIDSlot(tpm, cfg), errForeignKey)
}

// TestPersist_OccupiedHandleIsAnErrorOfTheTPM verifies the time between the
// read of the handle and the write: the TPM refuses, and the key stays.
func TestPersist_OccupiedHandleIsAnErrorOfTheTPM(t *testing.T) {
	tpm, cfg, _ := identities(t)
	name := persistPrimary(t, tpm, tpm2.TPMRHEndorsement, idevidHandle,
		foreignDevID(t, xkmstpm.DevIDTemplateSpec{Kind: xkmstpm.DevIDKeySigning}))
	slot, err := idevidSlot(cfg)
	require.NoError(t, err)

	late := &answeringTPM{TrustedPlatformModule: tpm, err: tpm2.TPMRC(0x18b)}
	err = withPrimary(tpm, slot.hierarchy, slot.template, func(own *tpm2.CreatePrimaryResponse) error {
		return slot.persist(late, own)
	})
	require.ErrorIs(t, err, tpm2.TPMRCNVDefined)
	require.False(t, errors.Is(err, errForeignKey))
	requireHeld(t, tpm, idevidHandle, name)
}

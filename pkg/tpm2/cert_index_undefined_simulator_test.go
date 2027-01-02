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

package tpm2

import (
	"crypto/x509"
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// handleRefusingTransport answers every command cc with TPM_RC_HANDLE and
// passes the others to the TPM.
type handleRefusingTransport struct {
	inner   transport.TPM
	cc      tpm2.TPMCC
	refused int
}

func (f *handleRefusingTransport) Send(input []byte) ([]byte, error) {
	if len(input) < tpmCCOffset+4 || tpm2.TPMCC(binary.BigEndian.Uint32(input[tpmCCOffset:])) != f.cc {
		return f.inner.Send(input)
	}
	f.refused++
	// A response header: tag, size and response code (TCG Part 1 §18).
	rsp := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTNoSessions))
	rsp = binary.BigEndian.AppendUint32(rsp, 10)
	return binary.BigEndian.AppendUint32(rsp, uint32(tpmRCHandle)), nil
}

// TestIAKCertificate_NVIndexUndefined proves an NV index that is not defined
// is a key without a certificate, before provisioning and after deletion,
// with the TPM's response kept as the cause.
func TestIAKCertificate_NVIndexUndefined(t *testing.T) {
	tpm := newNVRAMCertTPM(t)

	_, err := tpm.IAKCertificate()
	require.ErrorIs(t, err, ErrIAKCertNotFound)
	assert.ErrorIs(t, err, tpmRCHandle)

	iakAttrs, err := tpm.IAKAttributes()
	require.NoError(t, err)
	require.NoError(t, tpm.ProvisionIAKCert(nil, certForTPMKey(t, iakAttrs, "device-id-001")))
	require.NoError(t, tpm.DeleteIAKCertificate(nil))
	_, err = tpm.IAKCertificate()
	assert.ErrorIs(t, err, ErrIAKCertNotFound)
}

// TestIDevIDCertificate_NVIndexUndefinedIsNotTheIAKs proves the shared read
// does not name the IAK for another key's index.
func TestIDevIDCertificate_NVIndexUndefinedIsNotTheIAKs(t *testing.T) {
	tpm := newNVRAMCertTPM(t)

	_, err := tpm.IDevIDCertificate()
	require.ErrorIs(t, err, tpmRCHandle)
	assert.NotErrorIs(t, err, ErrIAKCertNotFound)
}

// TestIAKCertificate_HandleErrorIsNotAbsence proves TPM_RC_HANDLE says that
// there is no certificate only as the answer to the read of the index's
// public area: from the key lookup, and from the read of an index that was
// found, it is a failure.
func TestIAKCertificate_HandleErrorIsNotAbsence(t *testing.T) {
	for name, cc := range map[string]tpm2.TPMCC{
		"key lookup": tpm2.TPMCCReadPublic,
		"NV read":    tpm2.TPMCCNVRead,
	} {
		t.Run(name, func(t *testing.T) {
			tpm := newNVRAMCertTPM(t)
			iakAttrs, err := tpm.IAKAttributes()
			require.NoError(t, err)
			require.NoError(t, tpm.ProvisionIAKCert(nil, certForTPMKey(t, iakAttrs, "device-id-001")))

			tpm.iakAttrs = nil // the key is looked up on the TPM again
			refusing := &handleRefusingTransport{inner: tpm.transport, cc: cc}
			tpm.transport = refusing
			t.Cleanup(func() { tpm.transport = refusing.inner })

			_, err = tpm.IAKCertificate()
			require.ErrorIs(t, err, tpmRCHandle)
			assert.NotErrorIs(t, err, ErrIAKCertNotFound)
			assert.Positive(t, refusing.refused)
		})
	}
}

// hierarchyControl sends TPM2_HierarchyControl under the platform's empty
// authValue: enable is what is changed, on its new state (TCG Part 3 §24.2.2).
// go-tpm has no such command.
func hierarchyControl(t *testing.T, tr transport.TPM, enable tpm2.TPMHandle, on bool) {
	t.Helper()
	cmd := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTSessions))
	cmd = binary.BigEndian.AppendUint32(cmd, 32)
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMCCHierarchyControl))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMRHPlatform))
	// The authorization area: a password session with an empty password.
	cmd = binary.BigEndian.AppendUint32(cmd, 9)
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMRSPW))
	cmd = append(cmd, 0, 0, 0, 0, 0)
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(enable))
	state := byte(0)
	if on {
		state = 1
	}
	rsp, err := tr.Send(append(cmd, state))
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(rsp), 10)
	require.Equal(t, tpm2.TPMRCSuccess, tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:])), "TPM2_HierarchyControl")
}

// definePlatformCert writes a certificate to an NV index the platform creates.
func definePlatformCert(t *testing.T, tr transport.TPM, index tpm2.TPMHandle, der []byte) {
	t.Helper()
	platform := tpm2.AuthHandle{Handle: tpm2.TPMRHPlatform, Auth: tpm2.PasswordAuth(nil)}
	_, err := tpm2.NVDefineSpace{
		AuthHandle: platform,
		PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex: index,
			NameAlg: tpm2.TPMAlgSHA256,
			Attributes: tpm2.TPMANV{
				PPWrite:        true,
				PPRead:         true,
				AuthRead:       true,
				NoDA:           true,
				PlatformCreate: true,
				NT:             tpm2.TPMNTOrdinary,
			},
			DataSize: uint16(len(der)),
		}),
	}.Execute(tr)
	require.NoError(t, err)
	for offset := 0; offset < len(der); offset += 512 {
		pub, err := tpm2.NVReadPublic{NVIndex: index}.Execute(tr) // the first write changes the Name
		require.NoError(t, err)
		_, err = tpm2.NVWrite{
			AuthHandle: platform,
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: pub.NVName},
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: der[offset:min(offset+512, len(der))]},
			Offset:     uint16(offset),
		}.Execute(tr)
		require.NoError(t, err)
	}
}

// TestIAKCertificate_HiddenIndexIsNotAbsence proves a certificate index the
// TPM hides, because the hierarchy of its creator is disabled, is a failed
// lookup that names the hierarchy, and that the certificate is read again once
// the hierarchy is enabled.
func TestIAKCertificate_HiddenIndexIsNotAbsence(t *testing.T) {
	for name, tc := range map[string]struct {
		enable    tpm2.TPMHandle
		disabled  string
		provision func(*testing.T, *TPM2, *x509.Certificate)
	}{
		"owner created": {tpm2.TPMRHOwner, "shEnable", func(t *testing.T, tpm *TPM2, cert *x509.Certificate) {
			require.NoError(t, tpm.ProvisionIAKCert(nil, cert))
		}},
		"platform created": {tpm2.TPMRHPlatformNV, "phEnableNV", func(t *testing.T, tpm *TPM2, cert *x509.Certificate) {
			definePlatformCert(t, tpm.transport, tpm2.TPMHandle(tpm.config.IAK.CertHandle), cert.Raw)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			tpm := newNVRAMCertTPM(t)
			// The attributes stay cached: the persistent key is hidden with
			// shEnable too, and its lookup would fail before the index is read.
			iakAttrs, err := tpm.IAKAttributes()
			require.NoError(t, err)
			cert := certForTPMKey(t, iakAttrs, "device-id-001")
			tc.provision(t, tpm, cert)

			hierarchyControl(t, tpm.transport, tc.enable, false)
			_, err = tpm.IAKCertificate()
			require.ErrorIs(t, err, errCertIndexHidden)
			assert.ErrorIs(t, err, tpmRCHandle)
			assert.NotErrorIs(t, err, ErrIAKCertNotFound)
			assert.NotErrorIs(t, err, errCertIndexUndefined)
			assert.ErrorContains(t, err, ": "+tc.disabled+" CLEAR: ")

			hierarchyControl(t, tpm.transport, tc.enable, true)
			got, err := tpm.IAKCertificate()
			require.NoError(t, err)
			assert.Equal(t, cert.Raw, got.Raw)
		})
	}
}

// TestIAKCertificate_UndefinedIndexWhileDisabled proves an index that was never
// defined is absent only while both hierarchies are enabled, that every
// disabled one is named, and that the endorsement hierarchy hides no index.
func TestIAKCertificate_UndefinedIndexWhileDisabled(t *testing.T) {
	tpm := newNVRAMCertTPM(t)
	_, err := tpm.IAKAttributes()
	require.NoError(t, err)

	hierarchyControl(t, tpm.transport, tpm2.TPMRHEndorsement, false)
	_, err = tpm.IAKCertificate()
	require.ErrorIs(t, err, ErrIAKCertNotFound)

	hierarchyControl(t, tpm.transport, tpm2.TPMRHOwner, false)
	hierarchyControl(t, tpm.transport, tpm2.TPMRHPlatformNV, false)
	_, err = tpm.IAKCertificate()
	require.ErrorIs(t, err, errCertIndexHidden)
	assert.NotErrorIs(t, err, ErrIAKCertNotFound)
	assert.ErrorContains(t, err, "shEnable and phEnableNV CLEAR")

	hierarchyControl(t, tpm.transport, tpm2.TPMRHOwner, true)
	hierarchyControl(t, tpm.transport, tpm2.TPMRHPlatformNV, true)
	_, err = tpm.IAKCertificate()
	assert.ErrorIs(t, err, ErrIAKCertNotFound)
}

// propertySkippingTransport answers a read of TPM_PT_STARTUP_CLEAR as a TPM
// without that property does: with the next one.
type propertySkippingTransport struct{ inner transport.TPM }

func (p *propertySkippingTransport) Send(input []byte) ([]byte, error) {
	const property = tpmCCOffset + 8 // after the command code and the capability
	if len(input) >= property+4 &&
		tpm2.TPMCC(binary.BigEndian.Uint32(input[tpmCCOffset:])) == tpm2.TPMCCGetCapability &&
		tpm2.TPMPT(binary.BigEndian.Uint32(input[property:])) == tpm2.TPMPTStartupClear {
		input = append([]byte(nil), input...)
		binary.BigEndian.PutUint32(input[property:], uint32(tpm2.TPMPTStartupClear)+1)
	}
	return p.inner.Send(input)
}

// TestIAKCertificate_UnreadableEnablesAreNotAbsence proves that a TPM that does
// not say which hierarchies are enabled gives a failed lookup, not a key
// without a certificate.
func TestIAKCertificate_UnreadableEnablesAreNotAbsence(t *testing.T) {
	for name, tc := range map[string]struct {
		wrap func(transport.TPM) transport.TPM
		want error
	}{
		"refused": {func(inner transport.TPM) transport.TPM {
			return &handleRefusingTransport{inner: inner, cc: tpm2.TPMCCGetCapability}
		}, tpmRCHandle},
		"property missing": {func(inner transport.TPM) transport.TPM {
			return &propertySkippingTransport{inner: inner}
		}, errStartupClearMissing},
	} {
		t.Run(name, func(t *testing.T) {
			tpm := newNVRAMCertTPM(t)
			_, err := tpm.IAKAttributes()
			require.NoError(t, err)
			inner := tpm.transport
			tpm.transport = tc.wrap(inner)
			t.Cleanup(func() { tpm.transport = inner })

			_, err = tpm.IAKCertificate()
			require.ErrorIs(t, err, errCertIndexEnables)
			assert.ErrorIs(t, err, tc.want)
			assert.NotErrorIs(t, err, ErrIAKCertNotFound)
			assert.NotErrorIs(t, err, errCertIndexUndefined)
		})
	}
}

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

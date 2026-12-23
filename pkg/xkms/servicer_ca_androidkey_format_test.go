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

package xkms

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Evidence given with anchors that are not a server's (another carrier's,
// such as device-attest-01's) is refused naming the format.
func TestAndroidKeyFormatVerifier_RefusesAnchorsThatAreNotAServer(t *testing.T) {
	_, err := AndroidKeyFormatVerifier().Verify(context.Background(), format.Evidence{Payload: []byte("{}"), Anchors: "not a server"})
	require.ErrorIs(t, err, ErrAttestationNotConfigured)
	require.ErrorIs(t, err, format.ErrNoVerifier)
	name, ok := format.UnsupportedName(err)
	require.True(t, ok)
	assert.Equal(t, format.Name(AttestationFormatAndroidKey), name)
}

func TestAndroidKeyFormatVerifier_RefusesEvidenceThatIsNotASignCSRRequest(t *testing.T) {
	_, err := AndroidKeyFormatVerifier().Verify(context.Background(), format.Evidence{Payload: []byte("not json"), Anchors: androidAnchoredService(t)})
	require.ErrorIs(t, err, ErrAttestationVerificationFailed)
}

func TestAndroidKeyFormatVerifier_RefusesAnotherFormatsEvidence(t *testing.T) {
	payload, err := json.Marshal(&transport.SignCSRRequest{AttestationFormat: "yubikey-piv", AttestationChain: loadRealAndroidChain(t)})
	require.NoError(t, err)
	_, err = AndroidKeyFormatVerifier().Verify(context.Background(), format.Evidence{Payload: payload, Anchors: androidAnchoredService(t)})
	require.ErrorIs(t, err, ErrAttestationVerificationFailed)
}

// The SignCSR gate runs: the real capture's chain, anchored and for its own
// challenge, with a CSR for another key is refused as not bound.
func TestAndroidKeyFormatVerifier_RunsTheSignCSRGate(t *testing.T) {
	svc := androidAnchoredService(t)
	svc.SetAndroidEnrollmentPolicy(permissivePolicy())
	payload, err := json.Marshal(&transport.SignCSRRequest{CSRPEM: csrForForeignKey(t), AttestationChain: loadRealAndroidChain(t)})
	require.NoError(t, err)
	_, err = AndroidKeyFormatVerifier().Verify(context.Background(), format.Evidence{Payload: payload, Nonce: []byte(realChallenge), Anchors: svc})
	require.ErrorIs(t, err, ErrAttestationKeyNotBound)
}

// The device is the attestation key that certified the leaf; a leaf a root
// certified names none.
func TestAndroidAttestingDevice(t *testing.T) {
	chain := loadRealAndroidChain(t)
	require.GreaterOrEqual(t, len(chain), 3)
	attester, err := x509.ParseCertificate(chain[1])
	require.NoError(t, err)
	sum := sha256.Sum256(attester.RawSubjectPublicKeyInfo)

	device, err := androidAttestingDevice(chain)
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(sum[:]), device)

	root := chain[len(chain)-1]
	_, err = androidAttestingDevice([][]byte{chain[0], root})
	require.ErrorIs(t, err, ErrAttestationVerificationFailed)
	_, err = androidAttestingDevice(chain[:1])
	require.ErrorIs(t, err, ErrAttestationVerificationFailed)
}

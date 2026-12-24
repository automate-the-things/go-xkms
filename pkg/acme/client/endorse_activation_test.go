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

package client

import (
	"errors"
	"testing"

	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// activationSpyTPM records the TPM commands AnswerEKActivation runs. Any
// method it does not override panics through the nil embedded interface.
type activationSpyTPM struct {
	xkmssdk.TrustedPlatformModule
	flushed  []gotpm2.TPMHandle
	answered int
}

func (s *activationSpyTPM) CreateActivationKey() (*tpm2.ActivationKey, error) {
	return &tpm2.ActivationKey{
		Handle: 0x80000042,
		Public: gotpm2.TPMTPublic{
			Type:    gotpm2.TPMAlgECC,
			NameAlg: gotpm2.TPMAlgSHA256,
			Parameters: gotpm2.NewTPMUPublicParms(gotpm2.TPMAlgECC, &gotpm2.TPMSECCParms{
				CurveID: gotpm2.TPMECCNistP256,
			}),
			Unique: gotpm2.NewTPMUPublicID(gotpm2.TPMAlgECC, &gotpm2.TPMSECCPoint{}),
		},
	}, nil
}

func (s *activationSpyTPM) AnswerCredentialChallenge(*tpm2.ActivationKey, *tpm2.CredentialChallenge) ([]byte, error) {
	s.answered++
	return nil, errors.New("activation attempted")
}

func (s *activationSpyTPM) Flush(handle gotpm2.TPMHandle) {
	s.flushed = append(s.flushed, handle)
}

// TestAnswerEKActivation_BeginFailureOnlyFlushes is finding 11 of the #3613
// review: when the begin step fails, the activation key is flushed and no
// other TPM command (no credential activation) runs.
func TestAnswerEKActivation_BeginFailureOnlyFlushes(t *testing.T) {
	spy := &activationSpyTPM{}
	adapter := &XKMSTPMAdapter{tpm: spy}
	beginErr := errors.New("network down")

	_, err := adapter.AnswerEKActivation(func([]byte) (*tpm2.CredentialChallenge, error) {
		return nil, beginErr
	})

	require.ErrorIs(t, err, beginErr)
	require.Zero(t, spy.answered, "a failed begin must not attempt credential activation")
	require.Equal(t, []gotpm2.TPMHandle{0x80000042}, spy.flushed)
}

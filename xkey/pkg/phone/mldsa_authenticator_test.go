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

package phone

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An authenticator on the phone backend accepts each advertised ML-DSA
// algorithm in its config and creates a credential with it.
func TestAuthenticator_PhoneBackend_MLDSACredential(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}

	for _, alg := range []int{
		pairingproto.COSEAlgMLDSA44, pairingproto.COSEAlgMLDSA65, pairingproto.COSEAlgMLDSA87,
	} {
		backend, responder := setupNoiseSessionPair(t)

		auth, err := authenticator.NewAuthenticator(&authenticator.Config{
			UserPresenceHandler:    authenticator.NewAutoGrantHandler(),
			AAGUID:                 authenticator.DefaultAAGUID,
			SupportedAlgorithms:    []int{alg},
			MaxCredentials:         100,
			MaxResidentCredentials: 25,
			PINMinLength:           4,
			PINMaxRetries:          8,
			AttestationFormat:      authenticator.AttestationFormatNone,
			KeyBackend:             backend,
			Storage:                authenticator.NewMemoryStorage(),
		})
		require.NoError(t, err, "COSE id %d must be a valid authenticator algorithm", alg)

		go responder.handleOne()

		resp, err := auth.MakeCredential(
			make([]byte, authenticator.ClientDataHashSize),
			authenticator.RelyingParty{ID: "example.com", Name: "Example"},
			authenticator.User{ID: []byte("user-mldsa"), Name: "pq@example.com"},
			[]authenticator.PublicKeyCredentialParam{{Type: "public-key", Alg: alg}},
			nil,
		)
		require.NoError(t, err, "COSE id %d", alg)
		require.NotNil(t, resp)
		assert.Equal(t, authenticator.AttestationFormatNone, resp.Fmt)

		_ = auth.Close()
		_ = backend.Close()
	}
}

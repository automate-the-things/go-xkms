package phone

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
)

// A symmetric key listed by the phone carries its symmetric algorithm, so the
// service classifies a phone-backed AES-GCM key as an AEAD key and meters its
// encryptions against the key's safety limit.
func TestMapKeyInfoToAttributes_SymmetricAlgorithm(t *testing.T) {
	for phoneAlgo, want := range phoneAlgorithmToSymmetric {
		t.Run(phoneAlgo, func(t *testing.T) {
			attrs := mapKeyInfoToAttributes(&pairingproto.KeyInfo{KeyID: "k", Algorithm: phoneAlgo})
			assert.Equal(t, want, attrs.SymmetricAlgorithm)
		})
	}
}

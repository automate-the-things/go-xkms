//go:build tpm_simulator

package tpm2

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// commandHook passes commands on to a TPM and calls before with the command
// code of each.
type commandHook struct {
	transport.TPM
	before func(code tpm2.TPMCC)
}

func (c *commandHook) Send(input []byte) ([]byte, error) {
	c.before(tpm2.TPMCC(binary.BigEndian.Uint32(input[6:10])))
	return c.TPM.Send(input)
}

// replaceKeyAt evicts the key at handle and puts another of the same template
// there, as another process on the machine can.
func replaceKeyAt(t *testing.T, tpm transport.TPM, handle tpm2.TPMHandle) {
	t.Helper()
	held, err := tpm2.ReadPublic{ObjectHandle: handle}.Execute(tpm)
	require.NoError(t, err)
	template, err := held.OutPublic.Contents()
	require.NoError(t, err)
	owner := tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}
	made, err := tpm2.CreatePrimary{PrimaryHandle: owner, InPublic: tpm2.New2B(*template)}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.EvictControl{
		Auth:             owner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: handle, Name: held.Name},
		PersistentHandle: handle,
	}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.EvictControl{
		Auth:             owner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: made.ObjectHandle, Name: made.Name},
		PersistentHandle: handle,
	}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.FlushContext{FlushHandle: made.ObjectHandle}.Execute(tpm)
	require.NoError(t, err)
}

// TestSign_DeviceKeyReplacedBeforeSign puts another key at the handle of an
// identity key before Sign reads it, and after the read, right before
// TPM2_Sign. The key's authorization is an empty password, which the other key
// accepts too, so only the Name in the attributes tells the two apart. Nothing
// may be signed with the other key.
func TestSign_DeviceKeyReplacedBeforeSign(t *testing.T) {
	for name, key := range map[string]func(*testing.T) (*simHarness, *types.KeyAttributes){
		"RSA IDevID": func(t *testing.T) (*simHarness, *types.KeyAttributes) {
			h := newSignHarness(t)
			return h.simHarness, h.IDevID
		},
		"RSA IAK": func(t *testing.T) (*simHarness, *types.KeyAttributes) {
			h := newSignHarness(t)
			h.IAK.Hash = crypto.SHA256
			return h.simHarness, h.IAK
		},
		"ECDSA LAK": newECCLAK,
	} {
		for moment, replaceAt := range map[string]tpm2.TPMCC{
			"before the read":          tpm2.TPMCCReadPublic,
			"before the sign command":  tpm2.TPMCCSign,
			"not at all (the control)": 0,
		} {
			t.Run(name+"/"+moment, func(t *testing.T) {
				h, attrs := key(t)
				require.NotEmpty(t, attrs.TPMAttributes.Name.Buffer)
				digest := sha256.Sum256([]byte("payload"))
				inner, replaced := h.TPM.transport, false
				h.TPM.transport = &commandHook{TPM: inner, before: func(code tpm2.TPMCC) {
					if !replaced && code == replaceAt {
						replaced = true
						replaceKeyAt(t, inner, attrs.TPMAttributes.Handle)
					}
				}}
				t.Cleanup(func() { h.TPM.transport = inner })

				signature, err := h.TPM.Sign(rand.Reader, digest[:], &store.SignerOpts{
					KeyAttributes: attrs,
					Backend:       h.Backend,
				})
				if replaceAt == 0 {
					require.NoError(t, err)
					assert.NotEmpty(t, signature)
					return
				}
				require.True(t, replaced)
				require.Error(t, err)
				assert.Empty(t, signature, "nothing may be signed with the other key")
			})
		}
	}
}

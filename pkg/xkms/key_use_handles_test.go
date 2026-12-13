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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestKeyHandles_EveryUseIsGated pins that a Signer or Decrypter handle the
// package helpers return audits each operation when it runs: a handle
// obtained while the sink worked is refused once the sink fails or is
// removed, and a recorded use names the key.
func TestKeyHandles_EveryUseIsGated(t *testing.T) {
	software, _ := setupExtendedService(t)
	ctx := context.Background()
	svc, err := Get()
	require.NoError(t, err)

	attrs := &types.KeyAttributes{CN: "handle-key"}
	_, err = software.GenerateRSA(ctx, attrs)
	require.NoError(t, err)

	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	digest := sha256.Sum256([]byte("data"))

	handles := map[string]func() (crypto.Signer, crypto.Decrypter){
		"attrs": func() (crypto.Signer, crypto.Decrypter) {
			s, err := Signer(ctx, attrs)
			require.NoError(t, err)
			d, err := Decrypter(ctx, attrs)
			require.NoError(t, err)
			return s, d
		},
		"by id": func() (crypto.Signer, crypto.Decrypter) {
			s, err := SignerByID(ctx, "handle-key")
			require.NoError(t, err)
			d, err := DecrypterByID(ctx, "handle-key")
			require.NoError(t, err)
			return s, d
		},
	}
	for name, get := range handles {
		t.Run(name, func(t *testing.T) {
			svc.SetKeyUseAuditLogger(rec)
			signer, decrypter := get()
			ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, decrypter.Public().(*rsa.PublicKey), []byte("secret"), nil)
			require.NoError(t, err)
			oaep := &rsa.OAEPOptions{Hash: crypto.SHA256}

			before := len(keyUseEvents(rec, "handle-key"))
			sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.NoError(t, err)
			require.NoError(t, rsa.VerifyPKCS1v15(signer.Public().(*rsa.PublicKey), crypto.SHA256, digest[:], sig))
			plaintext, err := decrypter.Decrypt(rand.Reader, ciphertext, oaep)
			require.NoError(t, err)
			assert.Equal(t, []byte("secret"), plaintext)
			events := keyUseEvents(rec, "handle-key")[before:]
			require.Len(t, events, 2, "one event per use through a handle")
			for _, ev := range events {
				assert.Equal(t, audit.OutcomeAllow, ev.Outcome)
			}

			sinkErr := errors.New("audit chain unavailable")
			svc.SetKeyUseAuditLogger(&audittest.Failing{Err: sinkErr})
			_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.ErrorIs(t, err, sinkErr)
			_, err = decrypter.Decrypt(rand.Reader, ciphertext, oaep)
			require.ErrorIs(t, err, sinkErr)

			svc.SetKeyUseAuditLogger(nil)
			_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.ErrorIs(t, err, ErrKeyUseAuditNotConfigured)
			_, err = decrypter.Decrypt(rand.Reader, ciphertext, oaep)
			require.ErrorIs(t, err, ErrKeyUseAuditNotConfigured)
		})
	}
}

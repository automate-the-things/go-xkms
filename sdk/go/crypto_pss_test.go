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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/embedded"
)

// TestNewSignRequest_RSAPadding checks the padding and the salt length a
// request states for each option an RSA caller can give, and that a key of
// another family states neither.
func TestNewSignRequest_RSAPadding(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tests := map[string]struct {
		pub     crypto.PublicKey
		opts    crypto.SignerOpts
		padding string
		salt    int
		refusal error
	}{
		"PKCS#1 v1.5":             {pub: rsaKey.Public(), opts: crypto.SHA256},
		"PSS, automatic salt":     {pub: rsaKey.Public(), opts: &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthAuto}, padding: "pss"},
		"PSS, salt equals SHA256": {pub: rsaKey.Public(), opts: &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash}, padding: "pss", salt: 32},
		"PSS, salt equals SHA512": {pub: rsaKey.Public(), opts: &rsa.PSSOptions{Hash: crypto.SHA512, SaltLength: rsa.PSSSaltLengthEqualsHash}, padding: "pss", salt: 64},
		"PSS, salt of 20 bytes":   {pub: rsaKey.Public(), opts: &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 20}, padding: "pss", salt: 20},
		"PSS, unknown salt":       {pub: rsaKey.Public(), opts: &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: -2}, refusal: errPSSOptions},
		"PSS without a hash":      {pub: rsaKey.Public(), opts: &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}, refusal: errPSSOptions},
		"ECDSA":                   {pub: ecKey.Public(), opts: &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 20}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			digest := make([]byte, 32)
			if tt.opts.HashFunc() == crypto.SHA512 {
				digest = make([]byte, 64)
			}
			req, err := newSignRequest("hsm", "k", tt.pub, digest, tt.opts)
			if tt.refusal != nil {
				require.ErrorIs(t, err, tt.refusal)
				require.Nil(t, req)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.padding, req.Padding)
			assert.Equal(t, tt.salt, req.SaltLength)
			assert.True(t, req.DataIsDigest)
		})
	}
}

// TestXKMSSigner_PSSVerifiesWithTheCallersOptions signs through the embedded
// transport over a service with a software RSA key, and verifies with the
// options the caller signed with.
func TestXKMSSigner_PSSVerifiesWithTheCallersOptions(t *testing.T) {
	client, err := embedded.New(hostdeps.NewService(t))
	require.NoError(t, err)
	_, err = client.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: hostdeps.BackendName, KeyID: "pss-key", KeyType: "signing", Algorithm: "RSA", KeySize: 2048,
	})
	require.NoError(t, err)
	signer, err := NewXKMSSigner(client, hostdeps.BackendName, "pss-key")
	require.NoError(t, err)
	public, ok := signer.Public().(*rsa.PublicKey)
	require.True(t, ok)

	sum256, sum512 := sha256.Sum256([]byte("message")), sha512.Sum512([]byte("message"))
	for name, tt := range map[string]struct {
		digest []byte
		opts   *rsa.PSSOptions
	}{
		"salt equals SHA-256": {sum256[:], &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash}},
		"salt equals SHA-512": {sum512[:], &rsa.PSSOptions{Hash: crypto.SHA512, SaltLength: rsa.PSSSaltLengthEqualsHash}},
		"salt of 20 bytes":    {sum256[:], &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 20}},
		"automatic salt":      {sum256[:], &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthAuto}},
	} {
		t.Run(name, func(t *testing.T) {
			signature, err := signer.Sign(nil, tt.digest, tt.opts)
			require.NoError(t, err)
			require.NoError(t, rsa.VerifyPSS(public, tt.opts.Hash, tt.digest, signature, tt.opts))
		})
	}
}

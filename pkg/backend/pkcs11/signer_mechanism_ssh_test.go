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

//go:build pkcs11

package pkcs11

import (
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// refuseMechanisms makes every C_SignInit fail with CKR_MECHANISM_INVALID,
// as a token that does not offer the signer's mechanism does.
func refuseMechanisms(t *testing.T) {
	t.Helper()
	prev := ctxSignInit
	ctxSignInit = func(*pkcs11.Ctx, pkcs11.SessionHandle, []*pkcs11.Mechanism, pkcs11.ObjectHandle) error {
		return pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID)
	}
	t.Cleanup(func() { ctxSignInit = prev })
}

// A token that refuses CKM_ECDSA or CKM_EDDSA at C_SignInit is an algorithm
// refusal for every supported key type, so the shared SSH check returns the
// typed *UnsupportedSignatureAlgorithmError, not an internal error.
func TestSignInit_NonRSAMechanismRefusalIsTypedThroughSSH(t *testing.T) {
	b := newProvisionedBackend(t, "signinit-refusal")

	ecdsaSigner, err := b.GenerateECDSA(&types.KeyAttributes{
		CN:            "signinit-ecdsa",
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     types.StorePKCS11,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	})
	require.NoError(t, err)
	ed25519Signer, err := b.GenerateEd25519(ed25519KeyAttrs("signinit-ed25519"))
	require.NoError(t, err)

	refuseMechanisms(t)
	for name, tc := range map[string]struct {
		signer    crypto.Signer
		algorithm string
	}{
		"ecdsa":   {ecdsaSigner, gossh.KeyAlgoECDSA256},
		"ed25519": {ed25519Signer, gossh.KeyAlgoED25519},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := tc.signer.Sign(rand.Reader, make([]byte, 32), crypto.Hash(0))
			if !errors.Is(err, backend.ErrInvalidAlgorithm) {
				t.Fatalf("Sign: err = %v, want backend.ErrInvalidAlgorithm", err)
			}

			sshSigner, err := gossh.NewSignerFromSigner(tc.signer)
			require.NoError(t, err)
			_, err = sshclient.SignWithAlgorithm(sshSigner, rand.Reader, []byte("message"), tc.algorithm)
			var unsupported *sshclient.UnsupportedSignatureAlgorithmError
			if !errors.As(err, &unsupported) {
				t.Fatalf("SignWithAlgorithm: err = %v (%T), want *UnsupportedSignatureAlgorithmError", err, err)
			}
			if unsupported.Algorithm != tc.algorithm {
				t.Fatalf("refusal algorithm = %q, want %q", unsupported.Algorithm, tc.algorithm)
			}
		})
	}
}

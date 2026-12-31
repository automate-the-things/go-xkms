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

//go:build integration && pkcs11 && pkcs11_external

package module

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"

	backendpkcs11 "github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ckaParameterSet is CKA_PARAMETER_SET of PKCS#11 v3.2, which the binding does
// not declare.
const ckaParameterSet = 0x0000061d

// pqTokenKey is a post-quantum key the tests create on the module's token.
type pqTokenKey struct {
	algorithm    types.QuantumAlgorithm
	keyType      uint
	generate     uint
	parameterSet uint
	private      uint // the attribute the private key is used with
	public       uint // the attribute the public key is used with
}

// mldsaTokenKeys lists the ML-DSA parameter sets with the standard library's
// name for each.
var mldsaTokenKeys = []struct {
	key    pqTokenKey
	params mldsa.Parameters
}{
	{mldsaTokenKey(types.QuantumAlgorithmMLDSA44, 1), mldsa.MLDSA44()},
	{mldsaTokenKey(types.QuantumAlgorithmMLDSA65, 2), mldsa.MLDSA65()},
	{mldsaTokenKey(types.QuantumAlgorithmMLDSA87, 3), mldsa.MLDSA87()},
}

func mldsaTokenKey(algorithm types.QuantumAlgorithm, parameterSet uint) pqTokenKey {
	return pqTokenKey{
		algorithm:    algorithm,
		keyType:      backendpkcs11.CKK_ML_DSA,
		generate:     backendpkcs11.CKM_ML_DSA_KEY_PAIR_GEN,
		parameterSet: parameterSet,
		private:      pkcs11.CKA_SIGN,
		public:       pkcs11.CKA_VERIFY,
	}
}

// newModuleBackend returns the PKCS#11 backend logged in to a token of its own
// on the module the harness built: each backend loads a private copy of the
// library, which holds its own state, and keeps its token in a directory of its
// own, because the token is initialized here (see newConcInstance).
func newModuleBackend(t *testing.T) *backendpkcs11.Backend {
	t.Helper()

	const label = "mldsa-backend"
	soPIN, userPIN := concPINs(t)
	library := filepath.Join(t.TempDir(), "libxkms_pkcs11.so")
	concCopyFile(t, requireModulePath(t), library)
	storagePath := filepath.Join(t.TempDir(), "storage")
	require.NoError(t, os.MkdirAll(storagePath, 0o700))
	t.Setenv("XKMS_PKCS11_STORAGE_TYPE", "file")
	t.Setenv("XKMS_PKCS11_STORAGE_PATH", storagePath)
	initModuleToken(t, library, label, soPIN, userPIN)

	pin, err := types.NewLiteralSecretValue(context.Background(), []byte(userPIN))
	require.NoError(t, err)
	b, err := backendpkcs11.NewBackend(&backendpkcs11.Config{
		CN:          label,
		Library:     library,
		TokenLabel:  label,
		PIN:         pin,
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	})
	require.NoError(t, err)
	require.NoError(t, b.Login(), "the backend must log in to the module's token")
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	return b
}

// TestNewModuleBackend_KeepsTheConfiguredTokenStore proves the fixture does not
// initialize the token in the store the environment names, which may hold keys.
func TestNewModuleBackend_KeepsTheConfiguredTokenStore(t *testing.T) {
	configured := t.TempDir()
	t.Setenv("XKMS_PKCS11_STORAGE_TYPE", "file")
	t.Setenv("XKMS_PKCS11_STORAGE_PATH", configured)
	soPIN, userPIN := concPINs(t)
	library := filepath.Join(t.TempDir(), "libxkms_pkcs11.so")
	concCopyFile(t, requireModulePath(t), library)
	initModuleToken(t, library, "configured", soPIN, userPIN)
	before := readStore(t, configured)
	require.NotEmpty(t, before, "the configured store must hold a token")

	newModuleBackend(t)

	require.Equal(t, before, readStore(t, configured), "the configured token store changed")
}

// readStore returns the content of every file below dir by its path.
func readStore(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		files[path] = string(content)
		return err
	}))
	return files
}

// initModuleToken initializes the token of library and leaves the library
// initialized until the test ends, because the module may keep its token in
// memory only. The backend then attaches to the initialized library.
func initModuleToken(t *testing.T, library, label, soPIN, userPIN string) {
	t.Helper()

	p := pkcs11.New(library)
	require.NotNil(t, p, "the library must load")
	require.NoError(t, p.Initialize())
	t.Cleanup(func() {
		require.NoError(t, p.Finalize())
		p.Destroy()
	})

	slots, err := p.GetSlotList(true)
	require.NoError(t, err)
	require.NotEmpty(t, slots)
	require.NoError(t, p.InitToken(slots[0], soPIN, label))
	session, err := p.OpenSession(slots[0], pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	require.NoError(t, err)
	require.NoError(t, p.Login(session, pkcs11.CKU_SO, soPIN))
	require.NoError(t, p.InitPIN(session, userPIN))
	require.NoError(t, p.Logout(session))
	require.NoError(t, p.CloseSession(session))
}

// newTokenSigner creates key on the token of b and returns the signer the
// backend gives for it with the public value the token holds.
//
// The key pair is generated with C_GenerateKeyPair here, not with the backend's
// GenerateKey: the backend asks for a sensitive private key, which the module
// refuses to keep on its token (TestModuleRefusesProtectedMLDSATokenKey).
func newTokenSigner(t *testing.T, b *backendpkcs11.Backend, key pqTokenKey) (crypto.Signer, []byte) {
	t.Helper()

	attrs := &types.KeyAttributes{
		CN:                "contract",
		StoreType:         types.StorePKCS11,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: key.algorithm},
	}
	id := attrs.CN + "." + strings.ToLower(string(key.algorithm))
	common := func(class uint) []*pkcs11.Attribute {
		return []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, key.keyType),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(id)),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, []byte(id)),
		}
	}

	var value []byte
	err := b.Pool().WithSession(func(session pkcs11.SessionHandle) error {
		public, _, err := b.Pool().Ctx().GenerateKeyPair(session,
			[]*pkcs11.Mechanism{pkcs11.NewMechanism(key.generate, nil)},
			append(common(pkcs11.CKO_PUBLIC_KEY),
				pkcs11.NewAttribute(ckaParameterSet, key.parameterSet),
				pkcs11.NewAttribute(key.public, true)),
			append(common(pkcs11.CKO_PRIVATE_KEY),
				pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
				pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, false),
				pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, true),
				pkcs11.NewAttribute(key.private, true)))
		if err != nil {
			return err
		}
		read, err := b.Pool().Ctx().GetAttributeValue(session, public, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil),
		})
		if err != nil {
			return err
		}
		value = read[0].Value
		return nil
	})
	require.NoError(t, err, "the module must generate an %s key pair", key.algorithm)

	signer, err := b.Signer(context.Background(), attrs)
	require.NoError(t, err)
	return signer, value
}

// TestModuleRefusesProtectedMLDSATokenKey: the backend's GenerateKey names the
// parameter set, so all that keeps its request from the module is the sensitive
// private key: the module's token store cannot protect a post-quantum seed.
// When the module can, newTokenSigner has to go through GenerateKey.
func TestModuleRefusesProtectedMLDSATokenKey(t *testing.T) {
	b := newModuleBackend(t)
	for _, tc := range mldsaTokenKeys {
		t.Run(string(tc.key.algorithm), func(t *testing.T) {
			_, err := b.GenerateKey(context.Background(), &types.KeyAttributes{
				CN:                "protected",
				KeyType:           types.KeyTypeSigning,
				StoreType:         types.StorePKCS11,
				QuantumAttributes: &types.QuantumAttributes{Algorithm: tc.key.algorithm},
			})
			require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_TEMPLATE_INCONSISTENT))
		})
	}
}

// mldsaPublicKey returns the public key of signer as the standard library's
// type, through the method every ML-DSA handle has.
func mldsaPublicKey(t *testing.T, signer crypto.Signer) (*mldsa.PublicKey, error) {
	t.Helper()
	public, ok := signer.Public().(interface {
		MLDSA() (*mldsa.PublicKey, error)
	})
	require.True(t, ok, "%T has no MLDSA method", signer.Public())
	return public.MLDSA()
}

// TestPKCS11Backend_MLDSAContext signs through the backend on the built module
// and checks each signature with the standard library: a signature is valid
// under the context the caller gave and under no other.
func TestPKCS11Backend_MLDSAContext(t *testing.T) {
	b := newModuleBackend(t)
	message := []byte("the message itself, not a digest of it")

	for _, tc := range mldsaTokenKeys {
		t.Run(string(tc.key.algorithm), func(t *testing.T) {
			signer, value := newTokenSigner(t, b, tc.key)
			// The key comes from the token's own bytes, so this test does not
			// depend on MLDSA.
			public, err := mldsa.NewPublicKey(tc.params, value)
			require.NoError(t, err)

			for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0), &mldsa.Options{}} {
				signature, err := signer.Sign(rand.Reader, message, opts)
				require.NoError(t, err)
				require.NoError(t, mldsa.Verify(public, message, signature, nil))
			}

			for _, contextString := range []string{"xkms/test", "nul\x00inside", strings.Repeat("c", 255)} {
				opts := &mldsa.Options{Context: contextString}
				signature, err := signer.Sign(rand.Reader, message, opts)
				require.NoError(t, err)
				require.NoError(t, mldsa.Verify(public, message, signature, opts),
					"the token must sign under the context %q", contextString)
				require.Error(t, mldsa.Verify(public, message, signature, nil),
					"a signature under a context must not verify without it")
				require.Error(t, mldsa.Verify(public, message, signature, &mldsa.Options{Context: "other"}))
			}

			_, err = signer.Sign(rand.Reader, message, &mldsa.Options{Context: strings.Repeat("c", 256)})
			require.ErrorIs(t, err, quantum.ErrSigningFailed)
			digest := make([]byte, crypto.SHA256.Size())
			_, err = signer.Sign(rand.Reader, digest, crypto.SHA256)
			require.ErrorIs(t, err, quantum.ErrSigningFailed)
		})
	}
}

// TestPKCS11Backend_MLDSAPublicKey reads the public key of a token key as the
// standard library's type, which an ML-KEM key does not offer.
func TestPKCS11Backend_MLDSAPublicKey(t *testing.T) {
	b := newModuleBackend(t)

	for _, tc := range mldsaTokenKeys {
		t.Run(string(tc.key.algorithm), func(t *testing.T) {
			signer, value := newTokenSigner(t, b, tc.key)

			public, err := mldsaPublicKey(t, signer)
			require.NoError(t, err)
			require.Equal(t, tc.params, public.Parameters())
			require.Equal(t, value, public.Bytes())
		})
	}

	t.Run("ML-KEM is refused", func(t *testing.T) {
		signer, _ := newTokenSigner(t, b, pqTokenKey{
			algorithm:    types.QuantumAlgorithmMLKEM768,
			keyType:      backendpkcs11.CKK_ML_KEM,
			generate:     backendpkcs11.CKM_ML_KEM_KEY_PAIR_GEN,
			parameterSet: 2, // CKP_ML_KEM_768
			private:      pkcs11.CKA_DECRYPT,
			public:       pkcs11.CKA_ENCRYPT,
		})

		_, ok := signer.Public().(interface {
			MLDSA() (*mldsa.PublicKey, error)
		})
		require.False(t, ok, "%T is taken for an ML-DSA key", signer.Public())
	})
}

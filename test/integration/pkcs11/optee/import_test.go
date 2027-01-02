//go:build integration && pkcs11 && optee

package optee

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"testing"

	p11 "github.com/miekg/pkcs11"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const importedMessage = "said by the imported key"

// wrapAsKeyOwner wraps material the way the key's owner does. The wrap runs
// outside the FIPS 140 enforcement of this process, which refuses SHA-1: the
// owner is a remote party.
func wrapAsKeyOwner(t *testing.T, b *pkcs11.Backend, material []byte, params *backend.ImportParameters) *backend.WrappedKeyMaterial {
	t.Helper()

	var wrapped *backend.WrappedKeyMaterial
	var err error
	fips140.WithoutEnforcement(func() {
		wrapped, err = b.WrapKey(context.Background(), material, params)
	})
	if err != nil {
		t.Fatalf("WrapKey: %v", err)
	}
	return wrapped
}

// importKey wraps material the way the key's owner does and imports it.
func importKey(t *testing.T, b *pkcs11.Backend, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm, material []byte) {
	t.Helper()
	ctx := context.Background()

	params, err := b.GetImportParameters(ctx, attrs, algorithm)
	if err != nil {
		t.Fatalf("GetImportParameters: %v", err)
	}
	if err := b.ImportKey(ctx, attrs, wrapAsKeyOwner(t, b, material, params)); err != nil {
		t.Fatalf("ImportKey: %v", err)
	}
}

// privateKeys returns the handles of the private keys on the token.
func privateKeys(t *testing.T, pool *pkcs11.SessionPool) []p11.ObjectHandle {
	t.Helper()
	var all []p11.ObjectHandle
	err := pool.WithSession(func(session p11.SessionHandle) (err error) {
		if err := pool.Ctx().FindObjectsInit(session, []*p11.Attribute{
			p11.NewAttribute(p11.CKA_CLASS, p11.CKO_PRIVATE_KEY),
		}); err != nil {
			return err
		}
		defer func() { err = errors.Join(err, pool.Ctx().FindObjectsFinal(session)) }()
		for {
			found, _, err := pool.Ctx().FindObjects(session, 16)
			if err != nil || len(found) == 0 {
				return err
			}
			all = append(all, found...)
		}
	})
	if err != nil {
		t.Fatalf("listing the private keys: %v", err)
	}
	return all
}

// signWithImported imports a private key and has the token sign with the
// object the import added.
func signWithImported(t *testing.T, b *pkcs11.Backend, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm, key crypto.Signer, mechanism uint, data []byte) []byte {
	t.Helper()
	pool := b.Pool()

	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	// The first import also makes the wrapping key, which is not the one to
	// look for.
	if _, err := b.GetImportParameters(context.Background(), attrs, algorithm); err != nil {
		t.Fatalf("GetImportParameters: %v", err)
	}
	before := privateKeys(t, pool)
	importKey(t, b, attrs, algorithm, pkcs8)
	added := slices.DeleteFunc(privateKeys(t, pool), func(h p11.ObjectHandle) bool {
		return slices.Contains(before, h)
	})
	if len(added) != 1 {
		t.Fatalf("the import added %d private keys, want 1", len(added))
	}

	var signature []byte
	err = pool.WithSession(func(session p11.SessionHandle) error {
		if err := pool.Ctx().SignInit(session, []*p11.Mechanism{p11.NewMechanism(mechanism, nil)}, added[0]); err != nil {
			return fmt.Errorf("SignInit: %w", err)
		}
		signature, err = pool.Ctx().Sign(session, data)
		return err
	})
	if err != nil {
		t.Fatalf("signing with the imported key: %v", err)
	}
	return signature
}

// refuseECDSA asks for the import of an ECDSA key, which this token does not
// unwrap: both halves of the ceremony refuse by type, the second one for a key
// wrapped under the wrapping key that an RSA import received.
func refuseECDSA(t *testing.T, b *pkcs11.Backend, algorithm backend.WrappingAlgorithm) {
	t.Helper()
	ctx := context.Background()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	attrs := &types.KeyAttributes{
		CN:            "import-ec-" + algorithm.String(),
		KeyType:       backend.KEY_TYPE_TLS,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		StoreType:     backend.STORE_PKCS11,
	}
	if _, err := b.GetImportParameters(ctx, attrs, algorithm); !errors.Is(err, backend.ErrOperationNotSupported) {
		t.Errorf("GetImportParameters: got %v, want %v", err, backend.ErrOperationNotSupported)
	}

	params, err := b.GetImportParameters(ctx, &types.KeyAttributes{
		CN:            "import-ec-as-rsa-" + algorithm.String(),
		KeyType:       backend.KEY_TYPE_TLS,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
		StoreType:     backend.STORE_PKCS11,
	}, algorithm)
	if err != nil {
		t.Fatalf("GetImportParameters for an RSA key: %v", err)
	}
	err = b.ImportKey(ctx, attrs, wrapAsKeyOwner(t, b, pkcs8, params))
	if !errors.Is(err, backend.ErrOperationNotSupported) {
		t.Errorf("ImportKey: got %v, want %v", err, backend.ErrOperationNotSupported)
	}
}

// TestImport_OnOPTEE imports an RSA and an AES key, each wrapped by the
// caller's side of go-xkms with SHA-256 and with SHA-1. What the token does
// with the key is checked in software with the key that went in. An ECDSA key
// is refused by type.
func TestImport_OnOPTEE(t *testing.T) {
	b := sharedToken(t)
	if !b.Capabilities().Import {
		t.Fatal("Capabilities().Import is false on a token that unwraps in one step")
	}
	digest := sha256.Sum256([]byte(importedMessage))

	for _, algorithm := range []backend.WrappingAlgorithm{
		backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256,
		backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_1,
	} {
		t.Run("ECDSA/"+algorithm.String(), func(t *testing.T) {
			refuseECDSA(t, b, algorithm)
		})

		t.Run("RSA/"+algorithm.String(), func(t *testing.T) {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			signature := signWithImported(t, b, &types.KeyAttributes{
				CN:            "import-rsa-" + algorithm.String(),
				KeyType:       backend.KEY_TYPE_TLS,
				KeyAlgorithm:  x509.RSA,
				RSAAttributes: &types.RSAAttributes{KeySize: 2048},
				StoreType:     backend.STORE_PKCS11,
			}, algorithm, key, p11.CKM_SHA256_RSA_PKCS, []byte(importedMessage))
			if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
				t.Errorf("the signature does not verify with the key that was imported: %v", err)
			}
		})

		t.Run("AES/"+algorithm.String(), func(t *testing.T) {
			attrs := &types.KeyAttributes{
				CN:                 "import-aes-" + algorithm.String(),
				KeyType:            backend.KEY_TYPE_ENCRYPTION,
				SymmetricAlgorithm: types.SymmetricAES256GCM,
				StoreType:          backend.STORE_PKCS11,
			}
			key := make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				t.Fatal(err)
			}
			importKey(t, b, attrs, algorithm, key)
			checkAES(t, b, attrs, key)
		})
	}
}

// checkAES has the token encrypt under the key of attrs and opens the result
// in software with key.
func checkAES(t *testing.T, b *pkcs11.Backend, attrs *types.KeyAttributes, key []byte) {
	t.Helper()
	encrypter, err := b.SymmetricEncrypter(context.Background(), attrs)
	if err != nil {
		t.Fatalf("SymmetricEncrypter: %v", err)
	}
	encrypted, err := encrypter.Encrypt([]byte(importedMessage), nil)
	if err != nil {
		t.Fatalf("encrypting with the imported key: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := gcm.Open(nil, encrypted.Nonce, append(slices.Clone(encrypted.Ciphertext), encrypted.Tag...), nil)
	if err != nil {
		t.Fatalf("opening with the key that was imported: %v", err)
	}
	if string(opened) != importedMessage {
		t.Errorf("opened %q, want %q", opened, importedMessage)
	}
}

// TestExport_UnsupportedOnOPTEE asks a token that does not wrap with RSA-OAEP
// for an export: the backend says that it has none, and refuses one by name.
func TestExport_UnsupportedOnOPTEE(t *testing.T) {
	b := sharedToken(t)
	if b.Capabilities().Export {
		t.Error("Capabilities().Export is true on a token that does not wrap with RSA-OAEP")
	}
	_, err := b.ExportKey(context.Background(), &types.KeyAttributes{
		CN:                 "export-aes",
		KeyType:            backend.KEY_TYPE_ENCRYPTION,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
		StoreType:          backend.STORE_PKCS11,
		Exportable:         true,
	}, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	if !errors.Is(err, backend.ErrOperationNotSupported) {
		t.Errorf("ExportKey: got %v, want %v", err, backend.ErrOperationNotSupported)
	}
}

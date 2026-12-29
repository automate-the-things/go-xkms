//go:build integration && pkcs11 && optee

package optee

import (
	"bytes"
	"context"
	"errors"
	"testing"

	p11 "github.com/miekg/pkcs11"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var (
	tamperPlaintext = []byte("a secret the secure world opens")
	tamperAAD       = []byte("tenant=acme,purpose=barrier")
)

// alteration is one way to change what an AES-GCM decryption reads. Each
// function returns a new slice and leaves its argument as it is.
type alteration struct {
	name       string
	ciphertext func([]byte) []byte
	tag        func([]byte) []byte
	aad        func([]byte) []byte
}

// flipFirst returns a copy of b with one bit of its first byte changed.
func flipFirst(b []byte) []byte {
	c := bytes.Clone(b)
	c[0] ^= 0x01
	return c
}

// alterations are the changes the token itself has to find: the nonce and the
// tag keep their lengths, which the backend checks before it asks the token.
var alterations = []alteration{
	{name: "ciphertext", ciphertext: flipFirst, tag: bytes.Clone, aad: bytes.Clone},
	{name: "tag", ciphertext: bytes.Clone, tag: flipFirst, aad: bytes.Clone},
	{name: "additional data", ciphertext: bytes.Clone, tag: bytes.Clone, aad: flipFirst},
	{name: "cut", ciphertext: func(b []byte) []byte { return bytes.Clone(b[:len(b)-1]) }, tag: bytes.Clone, aad: bytes.Clone},
	{name: "lengthened", ciphertext: func(b []byte) []byte { return append(bytes.Clone(b), 0) }, tag: bytes.Clone, aad: bytes.Clone},
}

// tamperKey makes an AES-256-GCM key in the token and removes it with the test.
func tamperKey(t *testing.T, b *pkcs11.Backend, cn string) *types.KeyAttributes {
	t.Helper()
	attrs := &types.KeyAttributes{
		CN:                 cn,
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_PKCS11,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	if _, err := b.GenerateSymmetricKey(t.Context(), attrs); err != nil {
		t.Fatalf("GenerateSymmetricKey: %v", err)
	}
	t.Cleanup(func() {
		if err := b.DeleteKey(context.Background(), attrs); err != nil {
			t.Errorf("DeleteKey: %v", err)
		}
	})
	return attrs
}

// requireRejected fails the test unless the token refused the ciphertext and
// its own return value is still reachable, which it logs.
func requireRejected(t *testing.T, plaintext []byte, err error) {
	t.Helper()
	if plaintext != nil {
		t.Error("a refused ciphertext gave a plaintext")
	}
	if !errors.Is(err, pkcs11.ErrCiphertextRejected) {
		t.Fatalf("got %v, want %v", err, pkcs11.ErrCiphertextRejected)
	}
	var native p11.Error
	if !errors.As(err, &native) {
		t.Fatalf("the token's return value is not in the error: %v", err)
	}
	t.Logf("C_Decrypt answered %v", native)
}

// TestDecrypt_AlteredOnOPTEE proves that the token refuses each alteration of
// an AES-GCM ciphertext, and that the backend reports it as one.
func TestDecrypt_AlteredOnOPTEE(t *testing.T) {
	b := sharedToken(t)
	encrypter, err := b.SymmetricEncrypter(t.Context(), tamperKey(t, b, "optee-tamper-decrypt"))
	if err != nil {
		t.Fatalf("SymmetricEncrypter: %v", err)
	}
	encrypted, err := encrypter.Encrypt(tamperPlaintext, &types.EncryptOptions{AdditionalData: tamperAAD})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	for _, a := range alterations {
		t.Run(a.name, func(t *testing.T) {
			altered := *encrypted
			altered.Ciphertext = a.ciphertext(encrypted.Ciphertext)
			altered.Tag = a.tag(encrypted.Tag)
			plaintext, err := encrypter.Decrypt(&altered, &types.DecryptOptions{AdditionalData: a.aad(tamperAAD)})
			requireRejected(t, plaintext, err)
		})
	}

	plaintext, err := encrypter.Decrypt(encrypted, &types.DecryptOptions{AdditionalData: tamperAAD})
	if err != nil {
		t.Fatalf("Decrypt of the unaltered ciphertext: %v", err)
	}
	if !bytes.Equal(plaintext, tamperPlaintext) {
		t.Error("the unaltered ciphertext gave another plaintext")
	}
}

// TestUnseal_AlteredOnOPTEE proves that Unseal reports each alteration as
// sealed data that does not authenticate.
func TestUnseal_AlteredOnOPTEE(t *testing.T) {
	b := sharedToken(t)
	attrs := tamperKey(t, b, "optee-tamper-unseal")
	sealed, err := b.Seal(t.Context(), tamperPlaintext, &types.SealOptions{KeyAttributes: attrs, AAD: tamperAAD})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	for _, a := range alterations {
		t.Run(a.name, func(t *testing.T) {
			altered := *sealed
			altered.Ciphertext = a.ciphertext(sealed.Ciphertext)
			altered.Tag = a.tag(sealed.Tag)
			plaintext, err := b.Unseal(t.Context(), &altered, &types.UnsealOptions{KeyAttributes: attrs, AAD: a.aad(tamperAAD)})
			requireRejected(t, plaintext, err)
			if !errors.Is(err, types.ErrSealedDataAuthentication) {
				t.Errorf("got %v, want %v", err, types.ErrSealedDataAuthentication)
			}
		})
	}

	plaintext, err := b.Unseal(t.Context(), sealed, &types.UnsealOptions{KeyAttributes: attrs, AAD: tamperAAD})
	if err != nil {
		t.Fatalf("Unseal of the unaltered data: %v", err)
	}
	if !bytes.Equal(plaintext, tamperPlaintext) {
		t.Error("the unaltered data gave another plaintext")
	}
}

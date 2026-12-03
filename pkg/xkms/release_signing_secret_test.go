package xkms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"math/big"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// privateKeyTypes are the key types a repository signer must never hold.
var privateKeyTypes = []reflect.Type{
	reflect.TypeOf((*ecdsa.PrivateKey)(nil)),
	reflect.TypeOf((*rsa.PrivateKey)(nil)),
	reflect.TypeOf(ed25519.PrivateKey(nil)),
}

// assertHoldsNoPrivateKey walks v's fields and fails on a private key or a
// crypto.Signer other than v itself.
func assertHoldsNoPrivateKey(t *testing.T, v reflect.Value, depth int) {
	t.Helper()
	if !v.IsValid() || depth > 8 {
		return
	}
	for _, pt := range privateKeyTypes {
		require.NotEqual(t, pt, v.Type(), "the signer holds a private key")
	}
	if depth > 0 && v.Type().Implements(reflect.TypeOf((*crypto.Signer)(nil)).Elem()) && v.Kind() != reflect.Interface {
		t.Fatalf("the signer holds another signer of type %s", v.Type())
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if !v.IsNil() {
			assertHoldsNoPrivateKey(t, v.Elem(), depth+1)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			assertHoldsNoPrivateKey(t, v.Field(i), depth+1)
		}
	}
}

func TestRepositorySigner_HoldsNoPrivateKey(t *testing.T) {
	svc, _, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	generateSigningKey(t, svc, "tenant-a", appraisal.ReleaseSigningKeyID)

	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)

	b, name, err := svc.resolveTenantBackendWithName("software", "tenant-a")
	require.NoError(t, err)
	owner := recordTenant("tenant-a")
	k, err := svc.resolveKeyOf(ctx, b, name, appraisal.ReleaseSigningKeyID, &owner)
	require.NoError(t, err)
	cur, err := k.current()
	require.NoError(t, err)
	backendSigner, err := k.backend.Signer(ctx, cur.attrs)
	require.NoError(t, err)
	priv, ok := backendSigner.(*ecdsa.PrivateKey)
	require.True(t, ok, "the software backend signs with the PKCS#8 private key")

	rawD, err := priv.Bytes()
	require.NoError(t, err)
	d := new(big.Int).SetBytes(rawD)
	for _, format := range []string{"%#v", "%+v", "%v"} {
		out := fmt.Sprintf(format, signer)
		assert.NotContains(t, out, d.String(), format)
		assert.NotContains(t, out, d.Text(16), format)
		assert.NotContains(t, out, fmt.Sprintf("%x", d.Bytes()), format)
	}
	assertHoldsNoPrivateKey(t, reflect.ValueOf(signer), 0)

	digest := sha256.Sum256([]byte("release"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(&priv.PublicKey, digest[:], sig), "signing still verifies")
}

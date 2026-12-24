package xkms

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// modeBlindBackend stands in for a backend such as Vault Transit, whose
// symmetric encrypter ignores EncryptOptions.Mode and always runs the key's
// authenticated encryption.
type modeBlindBackend struct {
	Backend
	provider *modeBlindProvider
}

func (b *modeBlindBackend) KeyProvider() types.KeyProvider { return b.provider }

type modeBlindProvider struct {
	types.SymmetricKeyProvider
	encrypts atomic.Int64
	// onEncrypt, when set, runs inside each encryption, after admission.
	onEncrypt func()
}

func (p *modeBlindProvider) SymmetricEncrypter(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	enc, err := p.SymmetricKeyProvider.SymmetricEncrypter(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return &modeBlindEncrypter{inner: enc, encrypts: &p.encrypts, onEncrypt: p.onEncrypt}, nil
}

type modeBlindEncrypter struct {
	inner     types.SymmetricEncrypter
	encrypts  *atomic.Int64
	onEncrypt func()
}

func (e *modeBlindEncrypter) Encrypt(plaintext []byte, opts *types.EncryptOptions) (*types.EncryptedData, error) {
	e.encrypts.Add(1)
	if e.onEncrypt != nil {
		e.onEncrypt()
	}
	o := types.EncryptOptions{}
	if opts != nil {
		o = *opts
	}
	o.Mode, o.IV = "", nil
	return e.inner.Encrypt(plaintext, &o)
}

func (e *modeBlindEncrypter) Decrypt(data *types.EncryptedData, opts *types.DecryptOptions) ([]byte, error) {
	return e.inner.Decrypt(data, opts)
}

// installModeBlind replaces the "software" backend with one whose encrypter
// ignores the requested cipher mode.
func installModeBlind(t *testing.T, svc *XKMSService) *modeBlindProvider {
	t.Helper()
	b := svc.backends["software"]
	sym, ok := b.KeyProvider().(types.SymmetricKeyProvider)
	require.True(t, ok)
	p := &modeBlindProvider{SymmetricKeyProvider: sym}
	svc.backends["software"] = &modeBlindBackend{Backend: b, provider: p}
	return p
}

// A backend that ignores the requested mode runs authenticated encryption
// anyway, so a mode it cannot honour is refused before admission: it is never
// an unmetered way past an exhausted AEAD limit.
func TestEncrypt_ModeTheBackendIgnoresIsMeteredAsAEAD(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	p := installModeBlind(t, svc)

	// No new provider contract: a mode is passed on, never refused, and the
	// encryption is metered as the AEAD invocation it may be.
	_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, 32), Mode: "cbc"})
	require.NoError(t, err)
	require.Equal(t, int64(1), p.encrypts.Load())
	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	require.Equal(t, uint64(1), got.Metadata.UsageStats.SafetyOperations)
	require.Equal(t, uint64(32), got.Metadata.UsageStats.Bytes)

	// So the safety limit bounds it.
	_, err = svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 1})
	require.NoError(t, err)
	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")})
	require.NoError(t, err)
	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, 32), Mode: "cbc"})
	require.Error(t, err)
	require.Equal(t, int64(2), p.encrypts.Load(), "the backend must not run an encryption the limit forbids")
}

// TestPackageEncrypt_MetersByTheRequestedMode pins that the package Encrypt
// helper meters as XKMSService.Encrypt does: a CBC encryption is a use of
// the key but not an AEAD invocation, and one a backend ran as its AEAD
// anyway is charged to the AEAD allowance late.
func TestPackageEncrypt_MetersByTheRequestedMode(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	safety := func() uint64 {
		got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
		require.NoError(t, err)
		return got.Metadata.UsageStats.SafetyOperations
	}

	_, err := Encrypt(context.Background(), "aead", make([]byte, 32), &types.EncryptOptions{Mode: types.CipherModeCBC})
	require.NoError(t, err)
	require.Equal(t, uint64(0), safety(), "a CBC helper encryption consumes no AEAD allowance")
	_, err = Encrypt(context.Background(), "aead", []byte("secret"), nil)
	require.NoError(t, err)
	require.Equal(t, uint64(1), safety(), "a GCM helper encryption is an AEAD invocation")

	installModeBlind(t, svc)
	_, err = Encrypt(context.Background(), "aead", make([]byte, 32), &types.EncryptOptions{Mode: types.CipherModeCBC})
	require.NoError(t, err)
	require.Equal(t, uint64(2), safety(), "a backend that ran its AEAD anyway is charged late")
}

// TestEncrypt_LateAEADRefusalIsTheUsesFinalEvent pins that an encryption
// allowed under the up-front check whose late AEAD charge is then refused
// (another use took the last operation in between) withholds its
// ciphertext and ends its trail on a denial, not on the allow.
